//! Resilience Proxy view.
//!
//! The independent, loopback-only proxy you point apps at yourself. This view
//! exists because the whole point of the feature is that it is *per-app*: the
//! machine's system proxy is never written, so a dead tunnel can only ever
//! take down the apps that opted in — never the whole desktop.
//!
//! Everything here is a read of the persisted proxy state or an explicit user
//! action (start / stop / heal / write PAC). Nothing in this file, or in the
//! core `proxy` module it drives, touches gsettings, /etc/environment, ip rule
//! or iptables.

use eframe::egui;

use crate::app::DastYabApp;
use crate::views::{mono_copy_row, section_card, stat_chips, tag, GOLD, GOLD_DIM, SUCCESS, TEXT};

/// Actions the view asks the app to run.
#[derive(Debug)]
pub enum ProxyAction {
    /// Start (or restart) the proxy: rotate until real egress is proven.
    Start,
    /// Stop the proxy child. The system proxy was never modified, so there is
    /// nothing to restore.
    Stop,
    /// Supervisor pass — the same call the daemon makes each tick.
    Heal,
    /// Write the PAC file so one browser can opt in without system settings.
    WritePac,
    /// Re-read the verified status (runs a real egress probe).
    Refresh,
}

pub fn show(ui: &mut egui::Ui, app: &mut DastYabApp) -> Option<ProxyAction> {
    let mut action = None;

    ui.heading(egui::RichText::new("Resilience Proxy").color(GOLD));
    ui.label(
        egui::RichText::new(
            "An independent proxy on 127.0.0.1 that heals itself. Only the apps \
             you point at it use the tunnel — your machine's internet is never \
             routed through it and the system proxy is never changed.",
        )
        .color(GOLD_DIM),
    );
    ui.add_space(6.0);

    // --- Status -------------------------------------------------------------
    let st = app.proxy_ui.status.clone().unwrap_or_default();
    section_card(ui, "Status", |ui| {
        ui.horizontal(|ui| {
            if st.socks_port == 0 {
                tag(ui, "not checked yet", GOLD_DIM);
            } else if st.up {
                tag(ui, "UP · egress verified", SUCCESS);
            } else {
                tag(ui, "DOWN", egui::Color32::from_rgb(210, 90, 90));
            }
            if let Some(node) = &st.node {
                if !node.is_empty() {
                    ui.label(egui::RichText::new(node).color(GOLD_DIM).small());
                }
            }
        });
        ui.add_space(4.0);

        let socks = if st.socks_port > 0 {
            st.socks_port.to_string()
        } else {
            "—".to_string()
        };
        let http = if st.http_port > 0 {
            st.http_port.to_string()
        } else {
            "—".to_string()
        };
        let uptime = if st.up {
            fmt_secs(st.uptime_secs)
        } else {
            "—".to_string()
        };
        let last_ok = match st.last_ok_secs_ago {
            Some(s) => format!("{} ago", fmt_secs(s)),
            None => "never".to_string(),
        };
        stat_chips(
            ui,
            &[
                ("SOCKS5", &socks),
                ("HTTP", &http),
                ("uptime", &uptime),
                ("restarts", &st.restarts.to_string()),
                ("last egress", &last_ok),
            ],
        );

        if let Some(err) = &st.last_error {
            if !err.is_empty() {
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(format!("last error: {err}"))
                        .color(egui::Color32::from_rgb(230, 160, 60))
                        .small(),
                );
            }
        }
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new("system proxy: untouched (independent, opt-in per app)")
                .color(SUCCESS)
                .small(),
        );
    });

    // --- Controls -----------------------------------------------------------
    section_card(ui, "Control", |ui| {
        ui.horizontal(|ui| {
            if ui.button("▶ Start").clicked() {
                action = Some(ProxyAction::Start);
            }
            if ui.button("⏹ Stop").clicked() {
                action = Some(ProxyAction::Stop);
            }
            if ui.button("🩺 Heal now").clicked() {
                action = Some(ProxyAction::Heal);
            }
            if ui.button("🔄 Refresh status").clicked() {
                action = Some(ProxyAction::Refresh);
            }
        });
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(
                "The background daemon already supervises this every minute: it \
                 probes real egress and rotates to a fresh node when the tunnel dies. \
                 Heal now runs that same pass immediately.",
            )
            .color(GOLD_DIM)
            .small(),
        );
        if !app.proxy_ui.note.is_empty() {
            ui.add_space(6.0);
            ui.label(egui::RichText::new(&app.proxy_ui.note).color(GOLD));
        }
    });

    // --- Per-app opt-in -----------------------------------------------------
    section_card(ui, "Point an app at it (no system change)", |ui| {
        ui.label(
            egui::RichText::new(
                "Pick whichever fits the app. Each is scoped to that one program, \
                 shell, or browser — nothing else on the machine is affected.",
            )
            .color(GOLD_DIM)
            .small(),
        );
        ui.add_space(6.0);

        let socks = if st.socks_port > 0 {
            st.socks_port
        } else {
            dastyab_core::proxy::PROXY_SOCKS_PORT
        };
        let http = if st.http_port > 0 {
            st.http_port
        } else {
            dastyab_core::proxy::PROXY_HTTP_PORT
        };

        ui.label(
            egui::RichText::new("Chrome / Chromium")
                .color(GOLD_DIM)
                .small(),
        );
        mono_copy_row(
            ui,
            &format!("google-chrome --proxy-server=\"socks5://127.0.0.1:{socks}\""),
        );
        ui.add_space(4.0);

        ui.label(
            egui::RichText::new("One terminal / shell")
                .color(GOLD_DIM)
                .small(),
        );
        mono_copy_row(
            ui,
            &format!(
                "export http_proxy=http://127.0.0.1:{http} https_proxy=http://127.0.0.1:{http} all_proxy=socks5h://127.0.0.1:{socks}"
            ),
        );
        ui.add_space(4.0);

        ui.label(
            egui::RichText::new("curl (one command)")
                .color(GOLD_DIM)
                .small(),
        );
        mono_copy_row(
            ui,
            &format!("curl --socks5-hostname 127.0.0.1:{socks} https://ifconfig.me"),
        );
        ui.add_space(6.0);

        if ui
            .button("📄 Write PAC file (browser-only auto-config)")
            .clicked()
        {
            action = Some(ProxyAction::WritePac);
        }
        if !app.proxy_ui.pac_path.is_empty() {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(format!(
                    "PAC: {}\nLaunch a browser with --proxy-pac-url=file://{}",
                    app.proxy_ui.pac_path, app.proxy_ui.pac_path
                ))
                .color(TEXT)
                .small(),
            );
        }
    });

    // --- Why it is safe -----------------------------------------------------
    section_card(ui, "Why this cannot break your internet", |ui| {
        for line in [
            "Binds only 127.0.0.1 — a non-loopback inbound is refused by the core.",
            "Never writes gsettings, /etc/environment, ip rule or iptables.",
            "Never exports proxy variables into your shell or any other process.",
            "If the tunnel dies, only apps pointed at it break; the rest stays direct.",
            "The daemon re-probes real egress every minute and rotates nodes on failure.",
        ] {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("•").color(SUCCESS));
                ui.label(egui::RichText::new(line).color(TEXT).small());
            });
        }
    });

    action
}

/// Human-friendly duration ("45s", "12m", "3h 4m").
fn fmt_secs(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        format!("{h}h {m}m")
    }
}
