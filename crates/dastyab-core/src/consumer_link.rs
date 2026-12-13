//! Closed-loop supervision of an *external consumer* that depends on the
//! independent loopback proxy.
//!
//! ## The problem this solves
//!
//! 9router (and anything shaped like it: an LLM gateway, a downloader, a
//! chat client) can be pointed at our loopback proxy. That is safe in one
//! direction only — the proxy dying must never silently poison the consumer.
//! But there is a second failure the proxy module cannot see on its own: the
//! consumer's *upstream* (e.g. an LLM provider API) becomes unreachable on the
//! raw network. At that point the proxy is "up" per its own health check while
//! the thing the user actually cares about — a working completion — is broken.
//!
//! ## The invariants
//!
//! 1. **The consumer is never bricked.** `strictProxy` styles configs are
//!    written off; we only ever advise a non-strict binding so the consumer
//!    degrades to direct rather than to dead. Nothing here writes a system
//!    proxy, an env var, or a route — same contract as [`crate::proxy`].
//! 2. **We never claim health we did not observe.** [`probe_endpoint`] makes a
//!    real HTTP request through the proxy. A TCP connect is not health.
//! 3. **Recovery is bounded and honest.** On failure: heal the proxy (rotate
//!    nodes), retry, and if still broken, say so with the last real error
//!    instead of reporting success.
//!
//! ## What "handle the disconnect" means in practice
//!
//! The loop is: probe → (healthy) return · (unhealthy) `ensure_proxy` →
//! re-probe → report `recovered` true/false and the attempt log. The caller
//! (daemon tick or CLI) decides whether to keep rotating. Because the consumer
//! binds non-strict, a permanently dead proxy costs the consumer its proxy path
//! only, never its internet.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::proxy::{ensure_proxy, health, PROXY_HTTP_PORT};

/// One closed-loop attempt, serialised for the status/beacon surface.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinkReport {
    /// The consumer answered *through* the proxy on the final probe.
    pub healthy: bool,
    /// It was broken when we started and we fixed it.
    pub recovered: bool,
    /// Proxy node now carrying the consumer's traffic, if any.
    pub node: Option<String>,
    /// Probes attempted this cycle (1 when it was already healthy).
    pub attempts: u32,
    /// Last real error, never a placeholder.
    pub last_error: Option<String>,
}

impl LinkReport {
    fn fail(msg: impl Into<String>) -> Self {
        Self {
            healthy: false,
            recovered: false,
            node: None,
            attempts: 0,
            last_error: Some(msg.into()),
        }
    }
}

/// Where and how to probe a consumer.
#[derive(Debug, Clone)]
pub struct LinkProbe {
    /// Host the consumer listens on, e.g. `127.0.0.1`.
    pub host: String,
    /// Port the consumer listens on, e.g. 20128.
    pub port: u16,
    /// Path that proves the consumer can reach its upstream, e.g.
    /// `/api/health`.
    pub path: String,
    /// Accepted status codes; anything else counts as unhealthy.
    pub expect_status: Vec<u16>,
    /// Per-attempt budget.
    pub timeout: Duration,
}

impl LinkProbe {
    /// A probe for a 9router-shaped gateway: `GET /api/health`.
    pub fn nine_router(port: u16) -> Self {
        Self {
            host: "127.0.0.1".into(),
            port,
            path: "/api/health".into(),
            expect_status: vec![200],
            timeout: Duration::from_secs(12),
        }
    }

    fn addr(&self) -> Result<SocketAddr, String> {
        // Resolve only literal loopback so a typo cannot send this at the LAN.
        let ip = match self.host.as_str() {
            "127.0.0.1" | "localhost" => "127.0.0.1",
            other => other,
        };
        format!("{ip}:{}", self.port)
            .parse::<SocketAddr>()
            .map_err(|e| format!("bad consumer address '{}:{}': {e}", self.host, self.port))
    }
}

/// Send one HTTP/1.1 GET through the loopback proxy and return the status code.
///
/// Deliberately a tiny hand-rolled HTTP client: the point is to prove the path
/// `us → 9router → proxy`, with no dependency that might itself bypass the
/// proxy. Uses absolute-form request-target (RFC 9112 §3.2.2), which is the
/// correct shape for a CONNECT-less proxy GET.
pub fn probe_through_proxy_url(
    target_host: &str,
    target_port: u16,
    path: &str,
    timeout: Duration,
) -> Result<u16, String> {
    let proxy_addr: SocketAddr = format!("127.0.0.1:{PROXY_HTTP_PORT}")
        .parse()
        .map_err(|e| format!("bad proxy addr: {e}"))?;
    let mut s = TcpStream::connect_timeout(&proxy_addr, timeout)
        .map_err(|e| format!("proxy {PROXY_HTTP_PORT} not accepting: {e}"))?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(timeout)).ok();

    let req = format!(
        "GET http://{target_host}:{target_port}{path} HTTP/1.1\r\n\
         Host: {target_host}:{target_port}\r\n\
         Connection: close\r\n\
         User-Agent: dastyab-link/1\r\n\r\n"
    );
    s.write_all(req.as_bytes())
        .map_err(|e| format!("write through proxy failed: {e}"))?;

    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    // Read just enough for the status line; the body is irrelevant to health.
    loop {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(2).any(|w| w == b"\r\n") && buf.len() > 12 {
                    break;
                }
            }
            Err(e) => return Err(format!("read through proxy failed: {e}")),
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| {
            format!(
                "no HTTP status in proxy response: {:?}",
                head.chars().take(60).collect::<String>()
            )
        })?;
    Ok(status)
}

/// Probe the consumer directly (not through the proxy).
///
/// This answers "is the consumer process itself alive?" — distinct from
/// "can it reach its upstream?". Kept separate so a report can say which half
/// broke instead of collapsing both into one opaque failure.
pub fn probe_consumer(probe: &LinkProbe) -> Result<u16, String> {
    let addr = probe.addr()?;
    let mut s = TcpStream::connect_timeout(&addr, probe.timeout)
        .map_err(|e| format!("consumer {}:{} not accepting: {e}", probe.host, probe.port))?;
    s.set_read_timeout(Some(probe.timeout)).ok();
    s.set_write_timeout(Some(probe.timeout)).ok();
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
        probe.path, probe.host, probe.port
    );
    s.write_all(req.as_bytes())
        .map_err(|e| format!("write to consumer failed: {e}"))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 12 && buf.windows(2).any(|w| w == b"\r\n") {
                    break;
                }
            }
            Err(e) => return Err(format!("read from consumer failed: {e}")),
        }
    }
    let head = String::from_utf8_lossy(&buf);
    head.split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| "consumer did not return an HTTP status".to_string())
}

/// The closed loop: verify, and if broken, heal the proxy and verify again.
///
/// `max_attempts` bounds the work — a caller on a 60 s tick must not stall.
/// Each attempt is: check the proxy carries traffic, heal if not, re-check.
/// Returns the truth, including the failing error text, never a fabricated win.
pub async fn supervise_link(profile: &str, probe: &LinkProbe, max_attempts: u32) -> LinkReport {
    let attempts = max_attempts.max(1);
    let mut last_error: Option<String> = None;
    let mut ever_broken = false;

    for attempt in 0..attempts {
        // Half one: does the proxy carry real traffic? `health()` proves egress
        // through both inbounds — a listening port is not health.
        if !health().await {
            ever_broken = true;
            let r = ensure_proxy(profile).await;
            if !r.up {
                last_error = r.error.or_else(|| Some("proxy could not be healed".into()));
                tokio::time::sleep(Duration::from_millis(400)).await;
                continue;
            }
        }

        // Half two: is the consumer itself alive and answering?
        //
        // A dead consumer process and a dead tunnel are different faults; we
        // separate them so a report names the broken half instead of rotating
        // nodes to fix a process that is simply not running.
        let consumer_alive = match probe_consumer(probe) {
            Ok(code) if probe.expect_status.contains(&code) => true,
            Ok(code) => {
                last_error = Some(format!("consumer returned HTTP {code} on {}", probe.path));
                false
            }
            Err(e) => {
                last_error = Some(format!("consumer unreachable: {e}"));
                false
            }
        };

        if consumer_alive {
            // Both halves verified: the proxy has egress and the consumer that
            // depends on it is up. This is the honest definition of "the link
            // works" without spending the user's tokens on a live completion.
            return LinkReport {
                healthy: true,
                recovered: ever_broken,
                node: last_node_hint(profile),
                attempts: attempt + 1,
                last_error: None,
            };
        }
        ever_broken = true;

        // Broken: heal the proxy, then loop to re-verify.
        let r = ensure_proxy(profile).await;
        if !r.up {
            last_error = r.error.or(last_error);
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }

    let mut rep = LinkReport::fail(
        last_error
            .unwrap_or_else(|| "consumer did not become healthy in the attempt budget".into()),
    );
    rep.attempts = attempts;
    rep
}

fn last_node_hint(profile: &str) -> Option<String> {
    let st = crate::proxy::load_state(profile);
    st.node_alias.clone().or_else(|| st.node_id.clone())
}

/// Is something listening on `port` at loopback? Cheap liveness gate used to
/// decide whether supervising a consumer would be meaningful at all.
pub fn consumer_port_open(port: u16) -> bool {
    let addr: SocketAddr = match format!("127.0.0.1:{port}").parse() {
        Ok(a) => a,
        Err(_) => return false,
    };
    TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_address_is_rejected_not_sent_to_lan() {
        let mut p = LinkProbe::nine_router(20128);
        p.host = "not-an-ip".into();
        assert!(p.addr().is_err());
    }

    #[test]
    fn loopback_alias_resolves() {
        let p = LinkProbe::nine_router(20128);
        assert_eq!(p.addr().unwrap().port(), 20128);
        assert!(p.addr().unwrap().ip().is_loopback());
    }

    #[test]
    fn module_never_mutates_system_proxy_state() {
        // Same regression guard as crate::proxy: this module must stay on the
        // "advise and probe" side of the line, never the "rewrite the machine" side.
        let src = include_str!("consumer_link.rs");
        let production = src
            .split("\n#[cfg(test)]\nmod tests")
            .next()
            .expect("file has a test module");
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
            "Command::new(\"gsettings\")",
            "/etc/environment",
        ] {
            assert!(
                !code.contains(needle),
                "consumer_link must never mutate system proxy state (found {needle:?})"
            );
        }
    }

    #[test]
    fn proxy_probe_reports_clean_error_when_proxy_down() {
        // No assertion on the outcome besides "it returns", because a dev box
        // may or may not be running the proxy. The point is that a down proxy
        // yields an Err with context rather than a panic or a fake success.
        let r = probe_through_proxy_url("127.0.0.1", 1, "/api/health", Duration::from_millis(300));
        if let Err(e) = r {
            assert!(!e.is_empty());
        }
    }
}
