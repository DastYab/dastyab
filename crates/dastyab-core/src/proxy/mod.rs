//! `proxy` layer — the independent, loopback-only resilience proxy.
//!
//! Why this exists
//! ---------------
//! Earlier builds of the blackout-resilience stack offered a "device" mode that
//! wrote the desktop's system proxy (gsettings / environment) to point at a
//! local port. That is a **fatal** design in practice: when the tunnel dies the
//! system proxy still points at a dead loopback port, and *every* application
//! loses the internet — not just the tunnelled one. Recovering requires a
//! human to open settings and switch the proxy back, which is exactly what a
//! user in a blackout cannot do.
//!
//! This module is the replacement. It owns a **self-contained proxy process**
//! on `127.0.0.1` and *never* touches system-wide network state:
//!
//! * It binds two loopback inbounds — SOCKS5 and HTTP CONNECT — so any app can
//!   opt in per-app (`--proxy-server`, `http_proxy=`, a PAC file) without
//!   changing the machine's configuration.
//! * Nothing outside the loopback interface is ever written: no `gsettings`,
//!   no `/etc/environment`, no `ip rule`, no `iptables`, no env mutation in
//!   the parent shell.
//! * When the tunnel dies, only the apps that explicitly pointed at the proxy
//!   are affected; everything else keeps the direct path it already had.
//!
//! Self-healing
//! ------------
//! [`ensure_proxy`] is the supervisor entry point the daemon calls each tick.
//! It verifies real end-to-end egress through the proxy (not merely that the
//! port accepts TCP), and on failure rotates to the next healthiest node in
//! the pool, blacklisting proven-dead nodes for a cooldown window. The proxy is
//! therefore *independently* resilient: it does not depend on the managed
//! Cloudflare egress, and it degrades to "proxy down, machine's internet
//! untouched" rather than "machine's internet down".

use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::artifact::config_store::{load_node_store, save_node_store, V2RayNode};
use crate::CFError;

/// Loopback SOCKS5 port the proxy listens on.
pub const PROXY_SOCKS_PORT: u16 = 20808;
/// Loopback HTTP-CONNECT port the proxy listens on (for tools that only speak
/// `http_proxy=`).
pub const PROXY_HTTP_PORT: u16 = 20809;

/// How long to wait for both loopback ports to start accepting connections.
const PORT_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
/// A node proven dead for the proxy is retried after this many seconds.
const BAD_NODE_COOLDOWN: f64 = 2.0 * 3600.0;
/// Maximum blacklist entries kept per profile.
const BAD_NODE_CAP: usize = 400;
/// Candidates tried per single spawn attempt (bounded so a tick stays quick).
/// Harvested free-config pools are mostly dead, so the interactive path needs a
/// generous budget to actually land on a live node; the daemon passes its own
/// smaller budget via [`spawn_proxy_budget`].
const MAX_CANDIDATES_PER_ATTEMPT: usize = 24;
/// Smaller budget for the daemon's periodic supervisor, which must not stall a
/// tick for minutes re-testing a dead pool (the refill path handles that).
///
/// Sized from observed behaviour, not guesswork: with 6, a tick where the
/// last-known node had just died would walk six dead candidates and give up,
/// then repeat that every 60s forever while 2000+ healthy-looking nodes sat
/// idle in the pool — the proxy stayed down until a human ran
/// `dastyab proxy start` (24 candidates, which succeeded on the same pool).
/// 12 still bounds a tick to roughly a couple of minutes worst-case.
const MAX_CANDIDATES_DAEMON: usize = 12;
/// Endpoint used to prove real egress. Any HTTP answer proves the path reaches
/// the public internet; a transport error proves it does not.
const EGRESS_PROBE_URL: &str = "https://www.gstatic.com/generate_204";

// ---------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------

/// Durable record of the running proxy, so `status` works across processes and
/// the daemon can detect a stale pid after a crash/reboot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProxyState {
    /// Pid of the proxy child process (xray), if one was spawned.
    #[serde(default)]
    pub pid: Option<u32>,
    /// Pool id of the node currently carrying the tunnel.
    #[serde(default)]
    pub node_id: Option<String>,
    /// Human label of that node.
    #[serde(default)]
    pub node_alias: Option<String>,
    /// When this proxy instance was started (unix secs).
    #[serde(default)]
    pub started_ts: f64,
    /// Last time end-to-end egress was proven through the proxy.
    #[serde(default)]
    pub last_ok_ts: f64,
    /// Number of automatic restarts/rotations performed for this profile.
    #[serde(default)]
    pub restarts: u32,
    /// Last failure reason, for `status` and daemon logs.
    #[serde(default)]
    pub last_error: Option<String>,
}

/// Blacklist of nodes proven dead for this proxy, with the epoch they failed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BadNodeStore {
    #[serde(default)]
    urls: std::collections::HashMap<String, f64>,
}

/// What a spawn/supervise attempt achieved.
#[derive(Debug, Clone, Default)]
pub struct ProxyReport {
    /// True only when the ports are open *and* real egress was proven.
    pub up: bool,
    /// Node alias actually carrying traffic (None when down).
    pub node: Option<String>,
    /// Set when the attempt failed; never a fabricated success.
    pub error: Option<String>,
    /// True when this call rotated away from a node that had just died.
    pub rotated: bool,
}

impl ProxyReport {
    fn fail(msg: impl Into<String>) -> Self {
        Self {
            up: false,
            node: None,
            error: Some(msg.into()),
            rotated: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

fn profile_dir(profile: &str) -> PathBuf {
    crate::store::profiles::profile_dir(profile)
}

fn state_path(profile: &str) -> PathBuf {
    profile_dir(profile).join("proxy_state.json")
}

fn bad_path(profile: &str) -> PathBuf {
    profile_dir(profile).join("proxy_bad.json")
}

fn cfg_path(profile: &str) -> PathBuf {
    profile_dir(profile).join("proxy-xray.json")
}

/// The PAC file a browser can be pointed at without any system change.
pub fn pac_path(profile: &str) -> PathBuf {
    profile_dir(profile).join("proxy.pac")
}

// ---------------------------------------------------------------------------
// State helpers
// ---------------------------------------------------------------------------

/// Read the persisted proxy state (defaults to "nothing running").
pub fn load_state(profile: &str) -> ProxyState {
    crate::store::read_or_default::<ProxyState>(&state_path(profile))
}

fn save_state(profile: &str, st: &ProxyState) {
    let _ = crate::store::atomic_write(
        &state_path(profile),
        &serde_json::to_vec_pretty(st).unwrap_or_default(),
    );
}

fn load_bad(profile: &str) -> BadNodeStore {
    crate::store::read_or_default::<BadNodeStore>(&bad_path(profile))
}

fn is_bad(bad: &BadNodeStore, url: &str) -> bool {
    match bad.urls.get(url) {
        Some(&at) => crate::store::profiles::now_ts() - at < BAD_NODE_COOLDOWN,
        None => false,
    }
}

fn remember_bad(profile: &str, url: &str) {
    let mut s = load_bad(profile);
    s.urls
        .insert(url.to_string(), crate::store::profiles::now_ts());
    while s.urls.len() > BAD_NODE_CAP {
        if let Some(oldest) = s
            .urls
            .iter()
            .min_by(|a, b| a.1.total_cmp(b.1))
            .map(|(k, _)| k.clone())
        {
            s.urls.remove(&oldest);
        }
    }
    let _ = crate::store::atomic_write(
        &bad_path(profile),
        &serde_json::to_vec(&s).unwrap_or_default(),
    );
}

/// Forget a node's dead verdict (called when it proves healthy again).
fn clear_bad(profile: &str, url: &str) {
    let mut s = load_bad(profile);
    if s.urls.remove(url).is_some() {
        let _ = crate::store::atomic_write(
            &bad_path(profile),
            &serde_json::to_vec(&s).unwrap_or_default(),
        );
    }
}

// ---------------------------------------------------------------------------
// Process / port helpers
// ---------------------------------------------------------------------------

/// Whether both loopback proxy ports currently accept TCP connections.
pub async fn ports_open() -> bool {
    let socks = tokio::net::TcpStream::connect(("127.0.0.1", PROXY_SOCKS_PORT))
        .await
        .is_ok();
    let http = tokio::net::TcpStream::connect(("127.0.0.1", PROXY_HTTP_PORT))
        .await
        .is_ok();
    socks && http
}

fn pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::kill(pid as i32, 0) == 0 }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn terminate(pid: u32) {
    #[cfg(unix)]
    {
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
        std::thread::sleep(Duration::from_millis(400));
        if pid_alive(pid) {
            unsafe {
                libc::kill(pid as i32, libc::SIGKILL);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

/// Kill whatever proxy child is recorded for this profile. Idempotent.
pub fn stop_proxy(profile: &str) -> bool {
    let mut st = load_state(profile);
    let mut killed = false;
    if let Some(pid) = st.pid {
        if pid_alive(pid) {
            terminate(pid);
            killed = true;
        }
    }
    st.pid = None;
    st.node_id = None;
    st.node_alias = None;
    save_state(profile, &st);
    let _ = std::fs::remove_file(cfg_path(profile));
    killed
}

// ---------------------------------------------------------------------------
// Config rendering
// ---------------------------------------------------------------------------

/// Render an xray client config whose inbounds are **only** the two loopback
/// proxy listeners. This is the single place the "never expose beyond
/// loopback" invariant is enforced; [`loopback_only`] re-checks it and the unit
/// tests fail the build if a config ever listens on a wider address.
pub fn render_dual_cfg(node_url: &str) -> Result<String, String> {
    let base = crate::tunnel::tunnel_lifeline::render_any_xray_cfg(node_url, PROXY_SOCKS_PORT)?;
    let mut v: serde_json::Value =
        serde_json::from_str(&base).map_err(|e| format!("parse base cfg: {e}"))?;

    // Replace the inbound list with exactly two loopback listeners.
    let inbounds = serde_json::json!([
        {
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": PROXY_SOCKS_PORT,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": true }
        },
        {
            "tag": "http-in",
            "listen": "127.0.0.1",
            "port": PROXY_HTTP_PORT,
            "protocol": "http",
            "settings": { "allowTransparent": false }
        }
    ]);
    v["inbounds"] = inbounds;
    if v.get("log").is_none() {
        v["log"] = serde_json::json!({ "loglevel": "warning" });
    }
    let text = serde_json::to_string_pretty(&v).map_err(|e| format!("serialize dual cfg: {e}"))?;
    if !loopback_only(&text) {
        return Err("refusing to run a config with a non-loopback inbound".to_string());
    }
    Ok(text)
}

/// Guardian for the core safety property: every inbound in this JSON must bind
/// `127.0.0.1` (or `::1`) and never a wildcard / LAN address.
pub fn loopback_only(cfg_json: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(cfg_json) else {
        return false;
    };
    let Some(inbounds) = v.get("inbounds").and_then(|i| i.as_array()) else {
        return false;
    };
    if inbounds.is_empty() {
        return false;
    }
    inbounds.iter().all(|ib| {
        matches!(
            ib.get("listen").and_then(|l| l.as_str()),
            Some("127.0.0.1") | Some("::1")
        )
    })
}

// ---------------------------------------------------------------------------
// Egress verification
// ---------------------------------------------------------------------------

/// How long one egress probe may take. Measured on a live VLESS-over-WS node,
/// a working HTTP-CONNECT request took 6.2s once while the same node answered
/// curl in 0.8–1.9s on five consecutive later tries — so a single timeout must
/// never be read as "the node is dead".
const EGRESS_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Prove real egress through the SOCKS5 inbound.
async fn socks_egress_ok() -> bool {
    let Ok(proxy) = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{PROXY_SOCKS_PORT}")) else {
        return false;
    };
    let Ok(client) = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(EGRESS_PROBE_TIMEOUT)
        .build()
    else {
        return false;
    };
    client.get(EGRESS_PROBE_URL).send().await.is_ok()
}

/// Prove real egress through the HTTP-CONNECT inbound.
async fn http_egress_ok() -> bool {
    let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{PROXY_HTTP_PORT}")) else {
        return false;
    };
    let Ok(client) = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(EGRESS_PROBE_TIMEOUT)
        .build()
    else {
        return false;
    };
    client.get(EGRESS_PROBE_URL).send().await.is_ok()
}

/// A full health verdict for the running proxy: ports open AND both inbounds
/// carry real traffic. Either inbound failing means we rotate, because the
/// user may be relying on whichever one they set.
///
/// Both inbounds are probed concurrently (a sequential check doubled the wall
/// clock the daemon spent per tick) and each one that fails is retried **once**
/// before it is believed. Declaring a node dead tears down a working tunnel and
/// burns a pool candidate, so a single slow round-trip must not be enough to
/// trigger a rotation — that churn is exactly what made `restarts` climb while
/// the tunnel was in fact fine.
pub async fn health() -> bool {
    if !ports_open().await {
        return false;
    }
    let (socks, http) = tokio::join!(socks_egress_ok(), http_egress_ok());
    let socks = match socks {
        true => true,
        false => socks_egress_ok().await,
    };
    let http = match http {
        true => true,
        false => http_egress_ok().await,
    };
    socks && http
}

/// Public, honest status snapshot for `dastyab proxy status`.
#[derive(Debug, Clone, Default)]
pub struct ProxyStatus {
    pub up: bool,
    pub node: Option<String>,
    pub socks_port: u16,
    pub http_port: u16,
    pub uptime_secs: u64,
    pub restarts: u32,
    pub last_ok_secs_ago: Option<u64>,
    pub last_error: Option<String>,
}

/// Current status, verified (not merely "the port is listening").
pub async fn proxy_status(profile: &str) -> ProxyStatus {
    let mut st = load_state(profile);
    let up = health().await;
    let now = crate::store::profiles::now_ts();
    // `health()` just probed real egress this call, so a fresh pass means the
    // timestamp is now — otherwise the report would say "UP (egress verified)"
    // next to a timestamp from an earlier check and read as a lie about
    // freshness. Persist it so the supervisor sees the same truth.
    if up {
        st.last_ok_ts = now;
        save_state(profile, &st);
    }
    ProxyStatus {
        up,
        node: st.node_alias.clone(),
        socks_port: PROXY_SOCKS_PORT,
        http_port: PROXY_HTTP_PORT,
        uptime_secs: if st.started_ts > 0.0 && up {
            (now - st.started_ts).max(0.0) as u64
        } else {
            0
        },
        restarts: st.restarts,
        last_ok_secs_ago: if st.last_ok_ts > 0.0 {
            Some((now - st.last_ok_ts).max(0.0) as u64)
        } else {
            None
        },
        last_error: st.last_error.clone(),
    }
}

// ---------------------------------------------------------------------------
// Candidate ranking
// ---------------------------------------------------------------------------

/// Rank pool nodes best-first. Prefers the previously-working node, then
/// recently-proved-healthy ones, then anything — but never a cooled-down dead
/// node. Mirrors the lifeline ranking so both features share one mental model.
fn ranked_candidates(profile: &str, prefer: Option<&str>) -> Vec<V2RayNode> {
    let store = load_node_store(profile);
    let bad = load_bad(profile);
    let now = crate::store::profiles::now_ts();

    // Only schemes we can render to an xray client config.
    let renderable = |url: &str| {
        let u = url.trim_start().to_ascii_lowercase();
        u.starts_with("vless://")
            || u.starts_with("vmess://")
            || u.starts_with("trojan://")
            || u.starts_with("ss://")
            || u.starts_with("hysteria2://")
            || u.starts_with("hy2://")
            || u.starts_with("tuic://")
    };

    let mut pool: Vec<V2RayNode> = store
        .nodes
        .iter()
        .filter(|n| renderable(&n.url) && !is_bad(&bad, &n.url))
        .cloned()
        .collect();

    // Stable sort by the ranking score so ties keep pool order.
    pool.sort_by(|a, b| {
        let score = |n: &V2RayNode| -> i64 {
            let mut s = 0i64;
            if Some(n.id.as_str()) == prefer {
                s += 10_000;
            }
            if n.healthy == Some(true) {
                s += 5_000;
            }
            // Modern xray (26.x) rejects plaintext VLESS to a public address
            // outright ("vless without TLS or other encryption is prohibited"),
            // and harvested pools are mostly plaintext ws. Rank nodes whose
            // transport is actually encrypted far ahead of those, so a spawn
            // attempt lands on something every xray version accepts instead of
            // burning the whole candidate budget on configs that cannot bind.
            if url_is_encrypted(&n.url) {
                s += 20_000;
            }
            if let Some(t) = n.last_checked_epoch {
                // Fresher probes rank higher, decaying over ~6h.
                let age_h = ((now - t).max(0.0) / 3600.0).min(6.0);
                s += ((6.0 - age_h) * 100.0) as i64;
            }
            s
        };
        score(b).cmp(&score(a))
    });
    pool
}

/// A human-meaningful label for a node.
///
/// Harvested pools carry junk aliases (a bare `[`, an emoji fragment, an empty
/// string). Showing that in `proxy status` is useless, so fall back to the
/// scheme plus `host:port` parsed out of the share link.
///
/// A source name is also not a node name. GitHub/Telegram ingest stores the
/// *source* in `alias` when the config had no name, which made `proxy status`
/// report `node = github` — useless when the thing you actually need to know
/// during a blackout is whether your exit is domestic or foreign.
fn node_label(n: &V2RayNode) -> String {
    let alias = n.alias.trim();
    let usable = alias.len() >= 3
        && alias.chars().any(|c| c.is_ascii_alphanumeric())
        && !alias.chars().all(|c| "[](){}<>#|-_. ".contains(c))
        && !is_source_name(alias);
    if usable {
        return alias.to_string();
    }
    // Extract scheme + host:port from the URL text.
    let after_scheme = n.url.split("://").nth(1).unwrap_or(&n.url);
    let body = after_scheme.split('#').next().unwrap_or(after_scheme);
    let hostport = body.rsplit('@').next().unwrap_or(body);
    let hostport = hostport.split('?').next().unwrap_or(hostport);
    let scheme = n.url.split("://").next().unwrap_or("node");
    format!("{scheme}://{hostport}")
}

/// True when a value is a harvest *source* label, never a node name.
fn is_source_name(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "github"
            | "telegram"
            | "tg"
            | "ct"
            | "ct_anchor"
            | "ct-anchor"
            | "ns_anchor"
            | "ns-anchor"
            | "anchor"
            | "harvest"
            | "refill"
            | "reseed"
            | "manual"
            | "unknown"
            | "import"
    )
}

/// Whether a share link negotiates real transport encryption (TLS / REALITY).
///
/// Used to prefer configs that work across xray versions. A `vless://` link
/// with no `security=tls|reality` (or `tls=1` for vmess) is plaintext and is
/// rejected by xray 26.x when the server is a public address.
fn url_is_encrypted(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let q = lower.split('?').nth(1).unwrap_or("");
    let has = |k: &str, v: &str| q.split('&').any(|p| p == format!("{k}={v}"));

    if lower.starts_with("vless://")
        || lower.starts_with("trojan://")
        || lower.starts_with("tuic://")
    {
        // trojan/tuic are TLS-only by definition.
        if !lower.starts_with("vless://") {
            return true;
        }
        return has("security", "tls") || has("security", "reality") || has("security", "xtls");
    }
    if lower.starts_with("vmess://") {
        // vmess carries its transport in base64 JSON; we can't cheaply inspect
        // it here, so treat it as encrypted-neutral (no boost, no penalty).
        return false;
    }
    if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        return true;
    }
    // ss / ssr: encrypted by design (AEAD cipher).
    lower.starts_with("ss://") || lower.starts_with("ssr://")
}

// ---------------------------------------------------------------------------
// Spawn / supervise
// ---------------------------------------------------------------------------

/// Wait until both loopback ports accept connections (or time out).
async fn wait_ports() -> bool {
    let deadline = std::time::Instant::now() + PORT_OPEN_TIMEOUT;
    while std::time::Instant::now() < deadline {
        if ports_open().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    false
}

/// Wait until neither proxy port accepts a connection, i.e. the previous xray
/// child has fully released them. Rotating to the next candidate without this
/// made the new child fail to bind and looked like a bad config.
async fn wait_ports_released() -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let socks = tokio::net::TcpStream::connect(("127.0.0.1", PROXY_SOCKS_PORT))
            .await
            .is_err();
        let http = tokio::net::TcpStream::connect(("127.0.0.1", PROXY_HTTP_PORT))
            .await
            .is_err();
        if socks && http {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// Start the proxy from scratch: rotate through candidates until one proves
/// real egress through **both** inbounds. Never reports success on a port that
/// merely accepts TCP.
///
/// This is safe to call while the proxy is already running: it stops the old
/// child first so the loopback ports are free.
pub async fn spawn_proxy(profile: &str) -> ProxyReport {
    spawn_proxy_budget(profile, MAX_CANDIDATES_PER_ATTEMPT).await
}

/// Spawn with an explicit candidate budget. Rotates through up to `budget`
/// candidates until one proves real egress through both inbounds.
pub async fn spawn_proxy_budget(profile: &str, budget: usize) -> ProxyReport {
    let Some(xray) = crate::tunnel::multilayer::find_xray_binary() else {
        let mut st = load_state(profile);
        st.last_error = Some("xray binary not found".into());
        save_state(profile, &st);
        return ProxyReport::fail(
            "xray binary not found — install xray or set DASTYAB_XRAY=/path/to/xray",
        );
    };

    // Free the ports from any previous instance before binding again.
    let _ = stop_proxy(profile);
    // A SIGKILLed child releases its listen sockets asynchronously; binding
    // before that completes makes xray fail on the *next* candidate and
    // mis-reports a good config as broken.
    let _ = wait_ports_released().await;

    let prefer = load_state(profile).node_id.clone();
    let candidates: Vec<V2RayNode> = ranked_candidates(profile, prefer.as_deref())
        .into_iter()
        .take(budget)
        .collect();

    if candidates.is_empty() {
        let mut st = load_state(profile);
        st.last_error = Some("node pool is empty".into());
        save_state(profile, &st);
        return ProxyReport::fail(
            "node pool is empty — import configs first (dastyab nodes import / refill)",
        );
    }

    let mut last_error = String::from("no candidate produced working egress");
    for node in &candidates {
        let label = node_label(node);

        let cfg = match render_dual_cfg(&node.url) {
            Ok(c) => c,
            Err(e) => {
                last_error = format!("{label}: render config: {e}");
                continue;
            }
        };
        let cfg_file = cfg_path(profile);
        if let Err(e) = std::fs::write(&cfg_file, &cfg) {
            last_error = format!("{label}: write config: {e}");
            continue;
        }

        // Redirect xray's stderr to a per-profile log file. Piping it without a
        // draining reader would block the child once it writes more than the
        // pipe buffer (xray emits deprecation warnings on startup), and
        // discarding it left users with an opaque "did not open the ports".
        // A file is non-blocking and inspectable after the fact.
        let log_file = profile_dir(profile).join("proxy-xray.log");
        let stderr_out = std::fs::File::create(&log_file)
            .map(std::process::Stdio::from)
            .unwrap_or_else(|_| std::process::Stdio::null());

        let mut child = match std::process::Command::new(&xray)
            .arg("run")
            .arg("-c")
            .arg(&cfg_file)
            .stdout(std::process::Stdio::null())
            .stderr(stderr_out)
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                last_error = format!("{label}: spawn xray: {e}");
                continue;
            }
        };

        if !wait_ports().await {
            let _ = child.kill();
            let _ = child.wait();
            let detail = std::fs::read_to_string(&log_file).unwrap_or_default();
            let tail: String = detail
                .lines()
                .filter(|l| !l.trim().is_empty())
                .rev()
                .take(3)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" | ");
            last_error = if tail.trim().is_empty() {
                format!(
                    "{label}: xray did not open the loopback proxy ports (see {})",
                    log_file.display()
                )
            } else {
                format!("{label}: xray did not open the ports ({tail})")
            };
            // A startup rejection (e.g. "vless without TLS ... prohibited") is
            // a *capability* mismatch, not proof the server is dead. Cool the
            // node down briefly so we don't retry it every cycle, but do NOT
            // record it as unhealthy — that would poison the shared pool that
            // other features (lifeline, export) rely on.
            if tail.to_ascii_lowercase().contains("without tls")
                || tail.to_ascii_lowercase().contains("prohibited")
            {
                remember_bad(profile, &node.url);
            }
            continue;
        }

        // Decisive gate: real traffic through both inbounds.
        if health().await {
            let now = crate::store::profiles::now_ts();
            let mut st = load_state(profile);
            st.pid = Some(child.id());
            st.node_id = Some(node.id.clone());
            st.node_alias = Some(label.clone());
            st.started_ts = now;
            st.last_ok_ts = now;
            st.last_error = None;
            save_state(profile, &st);

            // Mark the node healthy in the pool: proven egress is the only
            // health signal worth recording.
            let mut store = load_node_store(profile);
            store.set_active(&node.id);
            store.set_health(&node.id, true);
            let _ = save_node_store(profile, &store);
            clear_bad(profile, &node.url);

            return ProxyReport {
                up: true,
                node: Some(label),
                error: None,
                rotated: false,
            };
        }

        // Port open but no egress: dead or mismatched upstream. Kill, cool the
        // node down, and try the next candidate.
        remember_bad(profile, &node.url);
        {
            let mut store = load_node_store(profile);
            store.set_health(&node.id, false);
            let _ = save_node_store(profile, &store);
        }
        let _ = child.kill();
        let _ = child.wait();
        // Ensure the sockets are actually free before the next candidate binds.
        let _ = wait_ports_released().await;
        last_error = format!("{label}: ports open but egress failed (dead upstream)");
    }

    let mut st = load_state(profile);
    st.pid = None;
    st.last_error = Some(last_error.clone());
    save_state(profile, &st);
    ProxyReport::fail(last_error)
}

/// Supervisor: the daemon calls this every tick.
///
/// * Proxy healthy → refresh `last_ok_ts`, do nothing else (cheap, one probe).
/// * Proxy down or silently broken → respawn with rotation, incrementing the
///   restart counter so `status` shows the churn honestly.
///
/// Never panics, never blocks the daemon for long (bounded candidates), and
/// never touches system-wide network configuration.
pub async fn ensure_proxy(profile: &str) -> ProxyReport {
    if health().await {
        let now = crate::store::profiles::now_ts();
        let mut st = load_state(profile);
        if st.last_ok_ts <= 0.0 || now - st.last_ok_ts > 30.0 {
            st.last_ok_ts = now;
            save_state(profile, &st);
        }
        return ProxyReport {
            up: true,
            node: st.node_alias.clone(),
            error: None,
            rotated: false,
        };
    }

    // Something is wrong. Tear down any half-dead child before retrying, then
    // record the rotation.
    let had_pid = load_state(profile).pid.is_some();
    let mut report = spawn_proxy_budget(profile, MAX_CANDIDATES_DAEMON).await;
    report.rotated = had_pid;

    let mut st = load_state(profile);
    st.restarts = st.restarts.saturating_add(1);
    if !report.up {
        st.last_error = report.error.clone();
    }
    save_state(profile, &st);
    report
}

// ---------------------------------------------------------------------------
// Helpers handed to the user (no system mutation)
// ---------------------------------------------------------------------------

/// PAC file content that routes all traffic through the loopback SOCKS5 proxy.
///
/// A browser can be launched with `--proxy-pac-url=file://<pac_path>` — an
/// opt-in that affects only that browser process. This is the recommended path
/// because it never edits the machine's proxy settings.
pub fn pac_content() -> String {
    format!(
        "// DastYab independent proxy — loopback only, opt-in per application.\n\
         function FindProxyForURL(url, host) {{\n\
         \x20 return \"SOCKS5 127.0.0.1:{PROXY_SOCKS_PORT}; SOCKS 127.0.0.1:{PROXY_SOCKS_PORT}; DIRECT\";\n\
         }}\n"
    )
}

/// Write the PAC file for a profile and return its path.
pub fn write_pac(profile: &str) -> Result<PathBuf, CFError> {
    let p = pac_path(profile);
    crate::store::atomic_write(&p, pac_content().as_bytes())?;
    Ok(p)
}

/// The shell one-liner a user can paste into a single terminal to opt that
/// shell (and only that shell) into the proxy. Deliberately *not* applied by
/// the app itself.
pub fn env_hint() -> String {
    format!(
        "export http_proxy=http://127.0.0.1:{PROXY_HTTP_PORT}\n\
         export https_proxy=http://127.0.0.1:{PROXY_HTTP_PORT}\n\
         export all_proxy=socks5h://127.0.0.1:{PROXY_SOCKS_PORT}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The safety invariant: every rendered config listens on loopback only.
    /// A regression here would re-introduce the "expose the machine" class of
    /// bug, so this test is intentionally strict.
    #[test]
    fn dual_cfg_binds_loopback_only() {
        let url = "vless://11111111-2222-3333-4444-555555555555@example.com:443\
                   ?encryption=none&security=tls&type=ws&path=%2Fws&host=example.com#t";
        let cfg = render_dual_cfg(url).expect("render");
        assert!(loopback_only(&cfg), "config leaked a non-loopback inbound");
        let v: serde_json::Value = serde_json::from_str(&cfg).unwrap();
        let ib = v["inbounds"].as_array().unwrap();
        assert_eq!(ib.len(), 2, "expected exactly socks + http inbounds");
        assert_eq!(ib[0]["protocol"], "socks");
        assert_eq!(ib[1]["protocol"], "http");
        assert_eq!(ib[0]["port"], PROXY_SOCKS_PORT);
        assert_eq!(ib[1]["port"], PROXY_HTTP_PORT);
    }

    #[test]
    fn loopback_only_rejects_wildcard_and_lan_binds() {
        let wildcard = r#"{"inbounds":[{"listen":"0.0.0.0","port":1,"protocol":"socks"}]}"#;
        let lan = r#"{"inbounds":[{"listen":"192.168.1.5","port":1,"protocol":"http"}]}"#;
        let loopback = r#"{"inbounds":[{"listen":"127.0.0.1","port":1,"protocol":"socks"}]}"#;
        assert!(!loopback_only(wildcard));
        assert!(!loopback_only(lan));
        assert!(loopback_only(loopback));
        // No inbounds at all is not "safe by omission".
        assert!(!loopback_only(r#"{"inbounds":[]}"#));
    }

    #[test]
    fn pac_routes_through_loopback_socks() {
        let pac = pac_content();
        assert!(pac.contains(&format!("127.0.0.1:{PROXY_SOCKS_PORT}")));
        assert!(pac.contains("FindProxyForURL"));
        assert!(pac.contains("DIRECT"), "PAC must fall back to DIRECT");
    }

    #[test]
    fn env_hint_only_mentions_loopback() {
        let h = env_hint();
        assert!(h.contains(&format!("127.0.0.1:{PROXY_HTTP_PORT}")));
        assert!(h.contains(&format!("127.0.0.1:{PROXY_SOCKS_PORT}")));
        assert!(!h.contains("0.0.0.0"));
    }

    /// A cooled-down node must not be offered as a candidate again.
    #[test]
    fn bad_nodes_are_excluded_until_cooldown_expires() {
        let bad = BadNodeStore {
            urls: [("vless://x".to_string(), crate::store::profiles::now_ts())].into(),
        };
        assert!(is_bad(&bad, "vless://x"));
        let old = BadNodeStore {
            urls: [(
                "vless://y".to_string(),
                crate::store::profiles::now_ts() - BAD_NODE_COOLDOWN - 10.0,
            )]
            .into(),
        };
        assert!(!is_bad(&old, "vless://y"), "expired cooldown must retry");
    }

    #[test]
    fn proxy_report_fail_is_never_up() {
        let r = ProxyReport::fail("boom");
        assert!(!r.up);
        assert_eq!(r.error.as_deref(), Some("boom"));
    }

    /// Regression guard for the single most important property of this module:
    /// nothing here may mutate process-global proxy state. A future edit that
    /// re-introduces `set_var("http_proxy", ...)` or a gsettings call would
    /// silently bring back the "dead tunnel kills the machine's internet" bug.
    ///
    /// Only the production half of the file is scanned — the test module below
    /// necessarily contains these tokens in its own assertions.
    #[test]
    fn module_never_mutates_system_proxy_state() {
        let src = include_str!("mod.rs");
        let production = src
            .split("\n#[cfg(test)]\nmod tests")
            .next()
            .expect("file has a test module");
        // Strip comments so the module's own explanation of *why* it avoids
        // gsettings/set_var does not trip the guard. Then look only for
        // executable forms.
        let code: String = production
            .lines()
            .filter(|l| {
                let t = l.trim_start();
                !t.starts_with("//") && !t.starts_with("/*") && !t.starts_with('*')
            })
            .collect::<Vec<_>>()
            .join("\n");
        for needle in [
            "env::set_var",
            "set_var(\"http_proxy",
            "set_var(\"https_proxy",
            "set_var(\"all_proxy",
            "Command::new(\"gsettings\")",
            "gsettings set",
            "/etc/environment",
            "ip rule",
            "iptables",
        ] {
            assert!(
                !code.contains(needle),
                "proxy production code must never mutate system/global network state (found {needle:?})"
            );
        }
    }

    /// Degenerate harvested aliases must not leak into user-facing output.
    #[test]
    fn junk_alias_falls_back_to_host_port() {
        let n = V2RayNode {
            id: "x".into(),
            alias: "[".into(),
            url: "ss://YWVz@1.2.3.4:8080#[".into(),
            source_index: None,
            source: "telegram".into(),
            added_epoch: 0.0,
            published_epoch: None,
            last_checked_epoch: None,
            healthy: None,
        };
        let label = node_label(&n);
        assert_eq!(label, "ss://1.2.3.4:8080");

        let named = V2RayNode {
            alias: "US-fast-01".into(),
            ..n
        };
        assert_eq!(node_label(&named), "US-fast-01");
    }

    /// A source name must never be presented as a node name.
    #[test]
    fn source_name_alias_falls_back_to_host_port() {
        // Real case: GitHub ingest stores `alias: "github"` when a config has
        // no name, and `proxy status` printed `node = github` while carrying
        // foreign traffic. The exit host is the actionable fact.
        let n = V2RayNode {
            id: "y".into(),
            alias: "github".into(),
            url: "vless://uuid@104.20.0.89:2053?security=tls&type=ws#github".into(),
            source_index: None,
            source: "github".into(),
            added_epoch: 0.0,
            published_epoch: None,
            last_checked_epoch: None,
            healthy: Some(false),
        };
        assert_eq!(node_label(&n), "vless://104.20.0.89:2053");
        // A real name that merely contains a source word still survives.
        let named = V2RayNode {
            alias: "github-fra-01".into(),
            ..n
        };
        assert_eq!(node_label(&named), "github-fra-01");
    }

    /// Plaintext VLESS must be recognised as unencrypted so ranking can push it
    /// behind configs that modern xray accepts.
    #[test]
    fn url_is_encrypted_classifies_transports() {
        assert!(!url_is_encrypted(
            "vless://id@host:443?encryption=none&security=none&type=ws"
        ));
        assert!(url_is_encrypted(
            "vless://id@host:443?encryption=none&security=tls&type=ws"
        ));
        assert!(url_is_encrypted(
            "vless://id@host:443?security=reality&pbk=k"
        ));
        assert!(url_is_encrypted("trojan://pw@host:443"));
        assert!(url_is_encrypted("ss://YWVz@host:8080"));
        assert!(url_is_encrypted("hysteria2://pw@host:443"));
    }
}
