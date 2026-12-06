use crate::app::Message;
use crate::components::{bento_card, pill_button, protection_orb, sparkline};
use crate::state::{Screen, UiState};
use crate::theme::BackdropMaterial;
use iced::widget::{button, column, container, row, scrollable, text, text_input, toggler, Space};
use iced::{Alignment, Element, Length};
use rustguard_core::flow::ProtectionState;
use rustguard_core::telemetry::FlowAction;

/// Render the active screen body inside the main workspace area.
pub fn render_screen(state: &UiState) -> Element<'_, Message> {
    let content: Element<'_, Message> = match state.active_screen {
        Screen::Dashboard => render_dashboard(state),
        Screen::FilteringLog => render_filtering_log(state),
        Screen::FiltersAndStealth => render_filters_and_stealth(state),
        Screen::DnsAndProfiles => render_dns_and_profiles(state),
        Screen::AppFirewall => render_app_firewall(state),
        Screen::NetworkAnalytics => render_network_analytics(state),
        Screen::Userscripts => render_userscripts(state),
        Screen::ParentalControl => render_parental_control(state),
        Screen::Settings => render_settings(state),
    };

    scrollable(container(content).padding(20).width(Length::Fill))
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn render_dashboard(state: &UiState) -> Element<'_, Message> {
    let t = state.theme();
    let prot = state
        .snapshot
        .status
        .as_ref()
        .map(|s| s.protection_state)
        .unwrap_or(ProtectionState::Active);
    let is_active = prot.is_active();
    let orb_color = if is_active {
        t.accent_shield
    } else {
        t.accent_warn
    };

    let status_line = if !state.snapshot.connected {
        "Service disconnected — start rustguard-service".to_string()
    } else if is_active {
        format!(
            "Protected • Profile: {} • {} MB RSS",
            state.snapshot.config.active_profile,
            state
                .snapshot
                .status
                .as_ref()
                .map(|s| s.memory_rss_mb)
                .unwrap_or(24)
        )
    } else {
        "Protection Paused".to_string()
    };

    let hero = bento_card(
        &t,
        row![
            protection_orb(state.animations.orb_active.value, orb_color),
            Space::with_width(16),
            column![
                text(if is_active {
                    "System Protection Active"
                } else {
                    "Protection Paused"
                })
                .size(22)
                .color(t.text_primary),
                text(status_line).size(13).color(t.text_secondary),
                Space::with_height(8),
                row![
                    pill_button(
                        if is_active { "Pause 5m" } else { "Resume Now" },
                        orb_color,
                        if is_active {
                            Message::Pause5m
                        } else {
                            Message::ResumeProtection
                        }
                    ),
                    pill_button("Update Lists", t.accent_primary, Message::UpdateFiltersNow),
                    pill_button("Silent Gaming", t.accent_warn, Message::ToggleSilentGaming),
                ]
                .spacing(8)
            ]
            .spacing(4)
        ]
        .align_y(Alignment::Center),
    );

    let stats = &state.snapshot.stats;
    let kpi_row = row![
        bento_card(
            &t,
            column![
                text("Ads & Trackers Blocked")
                    .size(12)
                    .color(t.text_secondary),
                text(stats.blocked_flows.to_string())
                    .size(26)
                    .color(t.accent_block),
                sparkline(
                    state.sparkline_blocked.iter().copied().collect(),
                    t.accent_block
                ),
            ]
            .spacing(6)
        ),
        bento_card(
            &t,
            column![
                text("Encrypted DNS Queries")
                    .size(12)
                    .color(t.text_secondary),
                text(
                    state
                        .snapshot
                        .dns_stats
                        .as_ref()
                        .map(|d| d.total_queries.to_string())
                        .unwrap_or_else(|| "0".to_string())
                )
                .size(26)
                .color(t.accent_primary),
                text("DoH / DoT / DoQ Ready")
                    .size(12)
                    .color(t.text_secondary),
            ]
            .spacing(6)
        ),
        bento_card(
            &t,
            column![
                text("Total Flows Processed")
                    .size(12)
                    .color(t.text_secondary),
                text(stats.total_flows.to_string())
                    .size(26)
                    .color(t.accent_shield),
                text("Zero-Extension + Coexistence")
                    .size(12)
                    .color(t.text_secondary),
            ]
            .spacing(6)
        ),
    ]
    .spacing(12);

    let quick_strip = bento_card(
        &t,
        row![
            toggler(state.snapshot.config.proxy.enable_mitm)
                .label("HTTPS MITM (Extensionless)")
                .on_toggle(Message::ToggleMitm),
            toggler(state.snapshot.config.stealth.enabled)
                .label("Stealth Mode")
                .on_toggle(Message::ToggleStealth),
            toggler(state.snapshot.config.firewall.enabled)
                .label("App Firewall")
                .on_toggle(Message::ToggleFirewall),
        ]
        .spacing(20),
    );

    column![hero, kpi_row, quick_strip].spacing(14).into()
}

fn render_filtering_log(state: &UiState) -> Element<'_, Message> {
    let t = state.theme();
    let controls = row![
        text_input("Filter by domain, app, or rule...", &state.log_search)
            .on_input(Message::LogSearchChanged)
            .padding(8),
        toggler(state.log_only_blocked)
            .label("Blocked Only")
            .on_toggle(Message::LogBlockedOnlyChanged),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let mut list = column![].spacing(6);
    let q = state.log_search.to_ascii_lowercase();
    for ev in state.live_logs.iter().take(120) {
        if state.log_only_blocked && ev.action != FlowAction::Blocked {
            continue;
        }
        if !q.is_empty()
            && !ev.url.to_ascii_lowercase().contains(&q)
            && !ev.app_exe.to_ascii_lowercase().contains(&q)
        {
            continue;
        }
        let color = match ev.action {
            FlowAction::Blocked => t.accent_block,
            FlowAction::Modified => t.accent_primary,
            _ => t.accent_shield,
        };
        let row_btn = button(
            row![
                text(ev.timestamp.format("%H:%M:%S").to_string())
                    .size(12)
                    .color(t.text_secondary)
                    .width(Length::Fixed(72.0)),
                text(format!("{:?}", ev.action))
                    .size(12)
                    .color(color)
                    .width(Length::Fixed(78.0)),
                text(ev.host.clone())
                    .size(13)
                    .color(t.text_primary)
                    .width(Length::FillPortion(2)),
                text(ev.matched_rule.clone().unwrap_or_else(|| "-".to_string()))
                    .size(12)
                    .color(t.text_secondary)
                    .width(Length::FillPortion(2)),
            ]
            .spacing(8),
        )
        .width(Length::Fill)
        .on_press(Message::SelectLogEntry(ev.clone()));
        list = list.push(row_btn);
    }

    let mut main_col = column![bento_card(&t, controls), bento_card(&t, list)].spacing(12);

    if let Some(sel) = &state.selected_log {
        main_col = main_col.push(bento_card(
            &t,
            column![
                row![
                    text("Flow Inspector").size(16).color(t.text_primary),
                    Space::with_width(Length::Fill),
                    pill_button("Close", t.text_secondary, Message::CloseDrawer),
                ],
                text(format!("URL: {}", sel.url))
                    .size(12)
                    .color(t.text_primary),
                text(format!("App: {} (PID {})", sel.app_exe, sel.pid))
                    .size(12)
                    .color(t.text_secondary),
                text(format!(
                    "Matched Rule: {}",
                    sel.matched_rule.as_deref().unwrap_or("None")
                ))
                .size(12)
                .color(t.accent_primary),
                text(format!("CNAME Chain: {:?}", sel.cname_chain))
                    .size(12)
                    .color(t.text_secondary),
            ]
            .spacing(6),
        ));
    }

    main_col.into()
}

fn render_filters_and_stealth(state: &UiState) -> Element<'_, Message> {
    let t = state.theme();
    let tester = bento_card(
        &t,
        column![
            text("Live Rule & URL Tester")
                .size(16)
                .color(t.text_primary),
            row![
                text_input("https://...", &state.test_url_input)
                    .on_input(Message::TestUrlChanged)
                    .padding(8),
                pill_button("Test Rule", t.accent_primary, Message::RunUrlTest),
            ]
            .spacing(8),
            if let Some(res) = &state.test_url_result {
                text(format!(
                    "Matched: {} | Rule: {} | Action: {:?}",
                    res.matched,
                    res.rule.as_deref().unwrap_or("None"),
                    res.action
                ))
                .size(13)
                .color(if res.matched {
                    t.accent_block
                } else {
                    t.accent_shield
                })
            } else {
                text("Paste any URL to trace filter matching.")
                    .size(12)
                    .color(t.text_secondary)
            }
        ]
        .spacing(8),
    );

    let mut lists_col = column![row![
        text("Open-Source Filter Subscriptions (Auto-Synced Daily 24h)")
            .size(16)
            .color(t.text_primary),
        Space::with_width(Length::Fill),
        pill_button("Sync Now", t.accent_primary, Message::UpdateFiltersNow),
    ]
    .align_y(Alignment::Center)]
    .spacing(8);

    for f in &state.snapshot.filter_lists {
        lists_col = lists_col.push(
            row![
                column![
                    text(f.name.clone()).size(14).color(t.text_primary),
                    text(f.url.clone()).size(11).color(t.text_secondary),
                ]
                .width(Length::Fill),
                text(if f.enabled { "Enabled" } else { "Disabled" })
                    .size(12)
                    .color(t.accent_shield),
            ]
            .align_y(Alignment::Center),
        );
    }

    column![tester, bento_card(&t, lists_col)]
        .spacing(12)
        .into()
}

fn render_dns_and_profiles(state: &UiState) -> Element<'_, Message> {
    let t = state.theme();
    let mut upstreams = column![row![
        text("Encrypted DNS Upstreams & Profiles")
            .size(16)
            .color(t.text_primary),
        Space::with_width(Length::Fill),
        pill_button("Benchmark", t.accent_primary, Message::BenchmarkDns),
        pill_button("Flush Cache", t.accent_warn, Message::FlushDns),
    ]
    .spacing(8)
    .align_y(Alignment::Center)]
    .spacing(8);

    for u in &state.snapshot.config.dns.upstreams {
        let rtt = state
            .snapshot
            .dns_stats
            .as_ref()
            .and_then(|d| d.upstream_latency_ms.get(&u.id))
            .map(|ms| format!("{} ms", ms))
            .unwrap_or_else(|| "-".to_string());
        upstreams = upstreams.push(row![
            text(u.id.clone())
                .size(14)
                .color(t.text_primary)
                .width(Length::FillPortion(1)),
            text(u.address.clone())
                .size(12)
                .color(t.text_secondary)
                .width(Length::FillPortion(2)),
            text(rtt).size(13).color(t.accent_shield),
        ]);
    }

    let profiles = row![
        pill_button(
            "Default",
            t.accent_primary,
            Message::SwitchProfile("default".to_string())
        ),
        pill_button(
            "Strict Privacy",
            t.accent_shield,
            Message::SwitchProfile("strict".to_string())
        ),
        pill_button(
            "Gaming",
            t.accent_warn,
            Message::SwitchProfile("gaming".to_string())
        ),
        pill_button(
            "Work",
            t.accent_primary,
            Message::SwitchProfile("work".to_string())
        ),
    ]
    .spacing(8);

    column![bento_card(&t, profiles), bento_card(&t, upstreams)]
        .spacing(12)
        .into()
}

fn render_app_firewall(state: &UiState) -> Element<'_, Message> {
    let t = state.theme();
    let mut apps_col = column![
        text("Discovered Windows Applications & Browser Coexistence").size(16).color(t.text_primary),
        text("Toggle Extension Coexistence for browsers running uBlock Origin to skip redundant HTML rewriting.")
            .size(12)
            .color(t.text_secondary),
    ]
    .spacing(8);

    for app in &state.snapshot.apps {
        let exe = app.exe_path.clone();
        apps_col = apps_col.push(
            row![
                column![
                    text(app.display_name.clone())
                        .size(14)
                        .color(t.text_primary),
                    text(app.exe_path.clone()).size(11).color(t.text_secondary),
                ]
                .width(Length::Fill),
                if app.is_browser {
                    Element::from(
                        toggler(app.coexistence_enabled)
                            .label("Extension Coexistence")
                            .on_toggle(move |v| Message::ToggleCoexistence(exe.clone(), v)),
                    )
                } else {
                    Element::from(text("System App").size(12).color(t.text_secondary))
                }
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        );
    }

    bento_card(&t, apps_col)
}

fn render_network_analytics(state: &UiState) -> Element<'_, Message> {
    let t = state.theme();
    let mut companies = column![text("Top Tracker Corporations Blocked")
        .size(16)
        .color(t.text_primary)]
    .spacing(8);
    for (co, hits) in &state.snapshot.stats.filter_hits {
        companies = companies.push(row![
            text(co.clone())
                .size(13)
                .color(t.text_primary)
                .width(Length::Fill),
            text(hits.to_string()).size(13).color(t.accent_block),
        ]);
    }

    let mut auto_bp = column![text("Auto-Bypassed Pinned Domains")
        .size(16)
        .color(t.text_primary)]
    .spacing(6);
    for (app, dom) in &state.snapshot.auto_bypassed {
        auto_bp = auto_bp.push(
            text(format!("{} -> {}", app, dom))
                .size(12)
                .color(t.text_secondary),
        );
    }

    column![bento_card(&t, companies), bento_card(&t, auto_bp)]
        .spacing(12)
        .into()
}

fn render_userscripts(state: &UiState) -> Element<'_, Message> {
    let t = state.theme();
    let installer = bento_card(
        &t,
        column![
            text("Install Userscript or Userstyle")
                .size(16)
                .color(t.text_primary),
            text_input("Paste ==UserScript== source...", &state.userscript_draft)
                .on_input(Message::UserscriptDraftChanged)
                .padding(8),
            pill_button(
                "Install Script",
                t.accent_primary,
                Message::InstallUserscript
            ),
        ]
        .spacing(8),
    );

    let mut list = column![text("Installed Scripts").size(16).color(t.text_primary)].spacing(8);
    for s in &state.snapshot.userscripts {
        let id = s.id.clone();
        list = list.push(
            row![
                column![
                    text(format!("{} ({})", s.name, s.version))
                        .size(14)
                        .color(t.text_primary),
                    text(s.description.clone()).size(11).color(t.text_secondary),
                ]
                .width(Length::Fill),
                toggler(s.enabled).on_toggle(move |v| Message::ToggleUserscript(id.clone(), v)),
            ]
            .align_y(Alignment::Center),
        );
    }

    column![installer, bento_card(&t, list)].spacing(12).into()
}

fn render_parental_control(state: &UiState) -> Element<'_, Message> {
    let t = state.theme();
    bento_card(
        &t,
        column![
            text("Parental Control & Protection Lock (Argon2id + Windows Hello)")
                .size(16)
                .color(t.text_primary),
            text_input("Enter PIN to lock/unlock settings...", &state.pin_input)
                .on_input(Message::PinInputChanged)
                .secure(true)
                .padding(8),
            row![
                pill_button("Set PIN", t.accent_primary, Message::SetPin),
                pill_button("Verify PIN", t.accent_shield, Message::VerifyPin),
                pill_button(
                    "Windows Hello",
                    t.accent_primary,
                    Message::VerifyWindowsHello
                ),
            ]
            .spacing(8),
        ]
        .spacing(10),
    )
}

fn render_settings(state: &UiState) -> Element<'_, Message> {
    let t = state.theme();
    let cert_status = state
        .snapshot
        .cert_status
        .as_ref()
        .map(|c| {
            format!(
                "Installed: {} | Windows Store: {} | Firefox: {}",
                c.installed, c.in_system_store, c.in_firefox_policy
            )
        })
        .unwrap_or_else(|| "Unknown (service offline)".to_string());

    let appearance = bento_card(
        &t,
        column![
            text("Appearance & Native Windows 11 Material")
                .size(16)
                .color(t.text_primary),
            row![
                toggler(state.dark_mode)
                    .label("Dark Mode")
                    .on_toggle(Message::ToggleDarkMode),
                pill_button(
                    "Mica",
                    t.accent_primary,
                    Message::SetBackdrop(BackdropMaterial::Mica)
                ),
                pill_button(
                    "Mica Alt",
                    t.accent_primary,
                    Message::SetBackdrop(BackdropMaterial::MicaAlt)
                ),
                pill_button(
                    "Acrylic",
                    t.accent_primary,
                    Message::SetBackdrop(BackdropMaterial::Acrylic)
                ),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(10),
    );

    let certs = bento_card(
        &t,
        column![
            text("HTTPS Root CA & WFP Diagnostics")
                .size(16)
                .color(t.text_primary),
            text(cert_status).size(12).color(t.text_secondary),
            row![
                pill_button("Install Root CA", t.accent_shield, Message::InstallRootCert),
                pill_button("Remove Root CA", t.accent_warn, Message::RemoveRootCert),
                pill_button("Reset WFP Filters", t.accent_block, Message::ResetWfp),
            ]
            .spacing(8),
        ]
        .spacing(10),
    );

    column![appearance, certs].spacing(12).into()
}
