use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{
        disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen, SetTitle,
    },
};
use ketamin_core::{
    i18n::{self, Lang},
    plain,
    snapshot::{Feature, KillSwitchView, StatusSnapshot, VpnView},
    Mode, Status,
};
use ketamin_protocol::{Command, Payload};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
    Frame, Terminal,
};
use std::{
    collections::VecDeque, io, path::PathBuf, process::Command as Process, sync::mpsc,
    time::Instant,
};
use unicode_width::UnicodeWidthChar;

pub mod background;
pub mod creator;

/// Paleta oficial minimalista estilo CMD: Preto, Branco, Cinza Claro e Rosa (`#FF2D78`).
pub const CMD_BLACK: Color = Color::Rgb(0x00, 0x00, 0x00);
pub const CMD_WHITE: Color = Color::Rgb(0xFF, 0xFF, 0xFF);
pub const CMD_GRAY: Color = Color::Rgb(0x88, 0x88, 0x88);
pub const CMD_PINK: Color = Color::Rgb(0xE5, 0xE5, 0xE5);

pub const ITEMS: &[(&str, &str)] = &[
    ("ketamin start", "menu_start"),
    ("/ativar", "menu_killswitch"),
    ("/firefox", "menu_firefox"),
    ("/tor", "menu_tor"),
    ("/desfazer", "menu_undo"),
    ("/limpar", "menu_cleaner"),
    ("/panico", "menu_panic"),
    ("/help", "menu_help"),
];

pub const ITEMS_EN: &[(&str, &str)] = &[
    ("ketamin start", "menu_start"),
    ("/activate", "menu_killswitch"),
    ("/firefox", "menu_firefox"),
    ("/tor", "menu_tor"),
    ("/undo", "menu_undo"),
    ("/clean", "menu_cleaner"),
    ("/panic", "menu_panic"),
    ("/help", "menu_help"),
];

pub fn items_for_lang(lang: Lang) -> &'static [(&'static str, &'static str)] {
    match lang {
        Lang::PtBr => ITEMS,
        Lang::En => ITEMS_EN,
    }
}
#[allow(clippy::large_enum_variant)]
enum Message {
    Terminal(Event),
    Updated(Box<Status>, Box<StatusSnapshot>, String),
    ServiceReply(Payload),
    Note(String),
    Activity(String),
    NetworkChanged,
    SessionTick,
    BrowserStarted {
        browser: String,
        pid: u32,
    },
    BrowserPreferenceSummary {
        verified: usize,
        failed: usize,
        not_verified: usize,
    },
    BrowserEnded,
    BrowserFinished(String),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pending {
    Firefox,
    Tor,
    Cleaner,
    SessionCleanup,
}
pub struct App {
    pub lang: Lang,
    mode: Mode,
    selected: usize,
    input: String,
    status: Option<Status>,
    pub snapshot: StatusSnapshot,
    pub pending_service_command: Option<Command>,
    transport: String,
    log: VecDeque<String>,
    confirmation: Option<Pending>,
    busy: bool,
    dirty: bool,
    watching: bool,
    log_offset: usize,
    session_browser: String,
    session_state: String,
    session_pid: String,
    session_version: String,
    session_prefs: String,
    session_started: Option<Instant>,
    session_elapsed_secs: Option<u64>,
    pub creator_open: bool,
    pub creator_image: Option<creator::CreatorImage>,
    pub bg_enabled: bool,
    pub bg_filename: Option<String>,
    pub bg_brightness: u8,
    pub bg_image: Option<creator::CreatorImage>,
    pub bg_root_dir: Option<PathBuf>,
    header_icon: Option<creator::CreatorImage>,
}
impl Default for App {
    fn default() -> Self {
        Self::with_lang(Lang::detect_default())
    }
}
impl App {
    pub fn with_lang(lang: Lang) -> Self {
        Self {
            lang,
            mode: Mode::Reduced,
            selected: 0,
            input: String::new(),
            status: None,
            snapshot: StatusSnapshot::initial(),
            pending_service_command: None,
            transport: i18n::t(lang, "boot_transport").into(),
            log: VecDeque::from([
                i18n::t(lang, "boot_log_1").into(),
                i18n::t(lang, "boot_log_2").into(),
                i18n::t(lang, "boot_log_3").into(),
                i18n::t(lang, "boot_log_4").into(),
                i18n::t(lang, "boot_log_5").into(),
            ]),
            confirmation: None,
            busy: false,
            dirty: false,
            watching: false,
            log_offset: 0,
            session_browser: i18n::t(lang, "session_none").into(),
            session_state: i18n::t(lang, "session_state_inactive").into(),
            session_pid: i18n::t(lang, "session_none").into(),
            session_version: i18n::t(lang, "state_not_verified").into(),
            session_prefs: i18n::t(lang, "state_not_verified").into(),
            session_started: None,
            session_elapsed_secs: None,
            creator_open: false,
            creator_image: None,
            bg_enabled: true,
            bg_filename: None,
            bg_brightness: background::DEFAULT_BG_BRIGHTNESS,
            bg_image: background::embedded_fallback_image(),
            bg_root_dir: None,
            header_icon: creator::decode_creator_png(ketamin_core::branding::SQUARE_16_PNG).ok(),
        }
    }

    /// Carrega configuracao local (`.ketamin-ui.json`) e imagem em `assets\backgrounds\`.
    pub fn load_runtime_background(&mut self, root_dir: PathBuf) {
        let cfg = background::load_ui_config(&root_dir);
        let bg_dir = root_dir.join("assets").join("backgrounds");
        self.bg_root_dir = Some(root_dir);
        self.bg_enabled = cfg.bg_enabled;
        self.bg_brightness = cfg.bg_brightness;

        if !cfg.bg_enabled {
            self.bg_filename = cfg.bg_file;
            self.bg_image = None;
            return;
        }

        let loaded = cfg
            .bg_file
            .as_deref()
            .and_then(|name| background::resolve_background_file(&bg_dir, name))
            .and_then(|(name, path)| {
                background::load_background_image_from_path(&path)
                    .ok()
                    .map(|img| (name, img))
            })
            .or_else(|| {
                background::find_default_background_in_dir(&bg_dir).and_then(|name| {
                    let path = bg_dir.join(&name);
                    background::load_background_image_from_path(&path)
                        .ok()
                        .map(|img| (name, img))
                })
            });

        match loaded {
            Some((name, img)) => {
                self.bg_filename = Some(name);
                self.bg_image = Some(img);
            }
            None => {
                self.bg_filename = None;
                self.bg_image = background::embedded_fallback_image();
            }
        }
    }
    fn note(&mut self, value: impl Into<String>) {
        self.log_offset = 0;
        let value = value.into();
        for line in value.lines() {
            if self.log.len() == 80 {
                self.log.pop_front();
            }
            self.log.push_back(plain(line));
        }
    }
}

fn wrapped_log(log: &VecDeque<String>, width: usize) -> Vec<Line<'static>> {
    let mut rows = Vec::new();
    for message in log {
        let mut text = String::new();
        let mut used = 0;
        for c in message.chars() {
            let cells = c.width().unwrap_or(0);
            if used + cells > width && !text.is_empty() {
                rows.push(Line::raw(std::mem::take(&mut text)));
                used = 0;
            }
            text.push(c);
            used += cells;
        }
        rows.push(Line::raw(text));
    }
    rows
}

pub fn format_duration(elapsed: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        elapsed / 3600,
        (elapsed / 60) % 60,
        elapsed % 60
    )
}

pub fn route_summary(assessment: Option<ketamin_core::network::RouteAssessment>) -> &'static str {
    route_summary_in(Lang::PtBr, assessment)
}

pub fn route_summary_in(
    lang: Lang,
    assessment: Option<ketamin_core::network::RouteAssessment>,
) -> &'static str {
    use ketamin_core::network::RouteAssessment;
    match assessment {
        Some(RouteAssessment::Unknown) | None => i18n::t(lang, "route_inconclusive"),
        Some(RouteAssessment::PhysicalEgress) => i18n::t(lang, "route_physical"),
        Some(RouteAssessment::VirtualEgress) => i18n::t(lang, "route_virtual"),
        Some(RouteAssessment::MixedEgress) => i18n::t(lang, "route_mixed"),
        Some(RouteAssessment::Partial) => i18n::t(lang, "route_partial"),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum BrowserStreamEvent {
    Started {
        browser: String,
        pid: u32,
    },
    PreferenceSummary {
        verified: usize,
        failed: usize,
        not_verified: usize,
    },
    Ended,
}

pub fn parse_browser_event(line: &str) -> Option<BrowserStreamEvent> {
    let fields: Vec<_> = line.split('\t').collect();
    match fields.as_slice() {
        ["KETAMIN_SESSION", "START", browser @ ("firefox" | "tor"), pid] => {
            Some(BrowserStreamEvent::Started {
                browser: (*browser).to_string(),
                pid: pid.parse::<u32>().ok().filter(|pid| *pid > 0)?,
            })
        }
        ["KETAMIN_SESSION", "END", "firefox" | "tor"] => Some(BrowserStreamEvent::Ended),
        ["KETAMIN_SESSION", "PREFSUMMARY", verified, failed, not_verified] => {
            let verified = verified
                .parse::<usize>()
                .ok()
                .filter(|count| *count <= 64)?;
            let failed = failed.parse::<usize>().ok().filter(|count| *count <= 64)?;
            let not_verified = not_verified
                .parse::<usize>()
                .ok()
                .filter(|count| *count <= 64)?;
            (verified + failed + not_verified <= 64).then_some(
                BrowserStreamEvent::PreferenceSummary {
                    verified,
                    failed,
                    not_verified,
                },
            )
        }
        _ => None,
    }
}

fn apply_browser_started(app: &mut App, browser: String, pid: u32) {
    let lang = app.lang;
    app.session_browser = if browser == "tor" {
        i18n::t(lang, "session_browser_tor").into()
    } else {
        i18n::t(lang, "session_browser_firefox").into()
    };
    app.session_state = i18n::t(lang, "session_state_running").into();
    app.session_pid = pid.to_string();
    app.session_version = i18n::t(lang, "state_not_verified").into();
    app.session_prefs = if browser == "firefox" {
        i18n::t(lang, "session_prefs_waiting").into()
    } else {
        i18n::t(lang, "session_prefs_tor_na").into()
    };
    app.session_started = Some(Instant::now());
    app.session_elapsed_secs = None;
    app.note(i18n::t(lang, "note_process_started"));
}

fn apply_browser_ended(app: &mut App) {
    let lang = app.lang;
    app.session_elapsed_secs = app
        .session_started
        .take()
        .map(|started| started.elapsed().as_secs());
    app.session_state = i18n::t(lang, "session_state_ended").into();
    app.session_pid = i18n::t(lang, "session_none").into();
}

fn apply_browser_preference_summary(
    app: &mut App,
    verified: usize,
    failed: usize,
    not_verified: usize,
) {
    app.session_prefs = format!("V:{verified} F:{failed} NV:{not_verified}");
}

pub fn format_vpn_line(vpn: &VpnView) -> (String, Color) {
    format_vpn_line_in(Lang::PtBr, vpn)
}

pub fn format_vpn_line_in(lang: Lang, vpn: &VpnView) -> (String, Color) {
    match vpn {
        VpnView::NoRealProbe => (i18n::t(lang, "vpn_no_probe").into(), Color::Yellow),
        VpnView::Disconnected => (i18n::t(lang, "vpn_disconnected").into(), Color::Red),
        VpnView::Connected { name, luid } => (
            format!(
                "{} ({}, LUID {})",
                i18n::t(lang, "vpn_connected_prefix"),
                plain(name),
                luid
            ),
            CMD_WHITE,
        ),
    }
}

pub fn format_vpn_snapshot_line_in(lang: Lang, snapshot: &StatusSnapshot) -> (String, Color) {
    match &snapshot.vpn {
        VpnView::Connected { name, luid } => match snapshot.vpn_ip {
            Feature::Verified => (
                format!(
                    "{} ({}, LUID {}) | IP: {}",
                    i18n::t(lang, "vpn_connected_prefix"),
                    plain(name),
                    luid,
                    i18n::t(lang, "state_verified")
                ),
                Color::Green,
            ),
            Feature::Failed => (
                format!(
                    "{} ({}, LUID {}) | IP: {}",
                    i18n::t(lang, "vpn_connected_prefix"),
                    plain(name),
                    luid,
                    i18n::t(lang, "state_failed")
                ),
                Color::Red,
            ),
            Feature::NotVerified | Feature::NotImplemented => {
                format_vpn_line_in(lang, &snapshot.vpn)
            }
        },
        _ => format_vpn_line_in(lang, &snapshot.vpn),
    }
}

pub fn format_kill_switch_line(snapshot: &StatusSnapshot) -> (String, Color) {
    format_kill_switch_line_in(Lang::PtBr, snapshot)
}

pub fn format_kill_switch_line_in(lang: Lang, snapshot: &StatusSnapshot) -> (String, Color) {
    match snapshot.kill_switch {
        KillSwitchView::Inactive => (i18n::t(lang, "ks_inactive").into(), Color::Yellow),
        KillSwitchView::Armed => (
            format!(
                "{} ({} {})",
                i18n::t(lang, "ks_armed_prefix"),
                snapshot.filters_in_model,
                i18n::t(lang, "ks_armed_suffix")
            ),
            CMD_WHITE,
        ),
        KillSwitchView::Blocking if snapshot.panic_hold => (
            format!(
                "{} {} {})",
                i18n::t(lang, "ks_blocking_panic_prefix"),
                snapshot.filters_in_model,
                i18n::t(lang, "ks_filters_word")
            ),
            Color::Red,
        ),
        KillSwitchView::Blocking => (
            format!(
                "{} {} {})",
                i18n::t(lang, "ks_blocking_drop_prefix"),
                snapshot.filters_in_model,
                i18n::t(lang, "ks_filters_word")
            ),
            Color::Red,
        ),
        KillSwitchView::Failed => (i18n::t(lang, "ks_failed").into(), Color::Red),
    }
}

pub fn format_feature_line(feature: Feature) -> (&'static str, Color) {
    format_feature_line_in(Lang::PtBr, feature)
}

pub fn format_feature_line_in(lang: Lang, feature: Feature) -> (&'static str, Color) {
    match feature {
        Feature::NotImplemented => (i18n::t(lang, "state_not_implemented"), Color::DarkGray),
        Feature::NotVerified => (i18n::t(lang, "state_not_verified"), Color::Yellow),
        Feature::Verified => (i18n::t(lang, "state_verified"), Color::Green),
        Feature::Failed => (i18n::t(lang, "state_failed"), Color::Red),
    }
}

/// Constroi um `StatusSnapshot` local e honesto quando o servico IPC nao esta acessivel.
pub fn local_fallback_snapshot(status: &Status) -> StatusSnapshot {
    let (reading, _) =
        ketamin_core::vpn::classify(&status.host.adapters, &status.host.network.routes);
    StatusSnapshot {
        generation: 1,
        vpn: reading.view(),
        kill_switch: KillSwitchView::Inactive,
        panic_hold: false,
        kill_switch_note: i18n::t(Lang::PtBr, "note_fallback_service_down").into(),
        filters_in_model: 0,
        ..StatusSnapshot::initial()
    }
}

/// Atualiza o estado da TUI a partir da resposta real do servico para `Activate`, `Panic`, `Undo` ou `Snapshot`.
pub fn apply_service_payload(app: &mut App, payload: Payload) {
    let lang = app.lang;
    match payload {
        Payload::Snapshot(snapshot) => {
            let (ks_text, _) = format_kill_switch_line_in(lang, &snapshot);
            let (vpn_text, _) = format_vpn_line_in(lang, &snapshot.vpn);
            app.note(format!(
                "{} {ks_text} | VPN: {vpn_text}",
                i18n::t(lang, "note_service_prefix")
            ));
            if !snapshot.kill_switch_note.is_empty() {
                app.note(format!(
                    "{} {}",
                    i18n::t(lang, "note_model_prefix"),
                    snapshot.kill_switch_note
                ));
            }
            app.snapshot = snapshot;
        }
        Payload::Rejected(reason) => {
            app.note(format!(
                "{} {}",
                i18n::t(lang, "note_rejected_prefix"),
                plain(&reason)
            ));
        }
        Payload::NothingToUndo => {
            app.note(i18n::t(lang, "note_nothing_to_undo"));
        }
        Payload::Status(status) => {
            app.status = Some(status);
        }
        Payload::Plan(plan) => {
            app.note(format!(
                "[servico] Plano recebido: catalogo v{}, {} objetos pretendidos.",
                plan.catalog_version,
                plan.intended.len()
            ));
        }
    }
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    let lang = app.lang;
    let area = frame.area();
    frame.render_widget(Clear, area);
    frame.render_widget(
        Block::default().style(Style::default().bg(CMD_BLACK).fg(CMD_WHITE)),
        area,
    );
    if area.width < 68 || area.height < 24 {
        frame.render_widget(
            Paragraph::new(i18n::t(lang, "small_terminal_warning"))
                .style(Style::default().fg(CMD_WHITE).bg(CMD_BLACK))
                .wrap(Wrap { trim: false })
                .block(
                    Block::default()
                        .title(Span::styled(
                            format!(" {} ", i18n::t(lang, "window_title")),
                            Style::default().fg(CMD_WHITE),
                        ))
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(CMD_PINK)),
                ),
            area,
        );
        return;
    }
    let blocking = app.snapshot.kill_switch == KillSwitchView::Blocking;
    let constraints: Vec<Constraint> = if blocking {
        vec![
            Constraint::Length(4),
            Constraint::Length(3),
            Constraint::Length(9),
            Constraint::Min(4),
            Constraint::Length(3),
            Constraint::Length(1),
        ]
    } else {
        vec![
            Constraint::Length(4),
            Constraint::Length(9),
            Constraint::Min(6),
            Constraint::Length(3),
            Constraint::Length(1),
        ]
    };
    let zones = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    let (header_badge, badge_color) = match app.snapshot.kill_switch {
        KillSwitchView::Inactive => (i18n::t(lang, "badge_inactive"), Color::Red),
        KillSwitchView::Armed => (i18n::t(lang, "badge_armed"), CMD_PINK),
        KillSwitchView::Blocking => (i18n::t(lang, "badge_blocking"), Color::Red),
        KillSwitchView::Failed => (i18n::t(lang, "badge_failed"), Color::Red),
    };
    let app_title = i18n::t(lang, "app_title");
    let mut title_spans = if let Some(rest) = app_title.strip_prefix(">_ ") {
        vec![
            Span::styled(
                format!(" {} ", &app_title[..2]),
                Style::default().fg(CMD_PINK).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{rest} "),
                Style::default().fg(CMD_WHITE).add_modifier(Modifier::BOLD),
            ),
        ]
    } else {
        vec![Span::styled(
            format!(" {app_title} "),
            Style::default().fg(CMD_WHITE).add_modifier(Modifier::BOLD),
        )]
    };
    title_spans.extend([
        Span::styled(env!("CARGO_PKG_VERSION"), Style::default().fg(CMD_GRAY)),
        Span::styled("  |  ", Style::default().fg(CMD_GRAY)),
        Span::styled(
            i18n::t(lang, "header_mode_prefix"),
            Style::default().fg(CMD_GRAY),
        ),
        Span::styled(
            app.mode.label_in(lang),
            Style::default().fg(CMD_PINK).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  |  ", Style::default().fg(CMD_GRAY)),
        Span::styled(
            header_badge,
            Style::default()
                .fg(badge_color)
                .add_modifier(Modifier::BOLD),
        ),
    ]);

    let header = vec![
        Line::from(title_spans),
        Line::from(vec![Span::styled(
            format!(
                "{}{}{}{}",
                i18n::t(lang, "header_service_prefix"),
                plain(&app.transport),
                i18n::t(lang, "header_update_prefix"),
                if app.watching {
                    i18n::t(lang, "header_update_events")
                } else {
                    i18n::t(lang, "header_update_manual")
                }
            ),
            Style::default().fg(CMD_GRAY),
        )]),
    ];
    let header_block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(CMD_WHITE));
    let header_inner = header_block.inner(zones[0]);
    frame.render_widget(header_block, zones[0]);

    let header_text_area =
        if area.width >= 92 && header_inner.height >= 2 && app.header_icon.is_some() {
            let hsplit = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Length(5), Constraint::Min(40)])
                .split(header_inner);
            if let Some(ref icon_img) = app.header_icon {
                let icon_lines = creator::render_half_block_lines(icon_img, 4, 2);
                frame.render_widget(
                    Paragraph::new(icon_lines).style(Style::default().bg(CMD_BLACK)),
                    hsplit[0],
                );
            }
            hsplit[1]
        } else {
            header_inner
        };
    frame.render_widget(Paragraph::new(header), header_text_area);

    let (status_zone, main_zone, input_zone, footer_zone) = if blocking {
        let banner_msg = if app.snapshot.panic_hold {
            i18n::t(lang, "alert_panic")
        } else {
            i18n::t(lang, "alert_vpn_drop")
        };
        frame.render_widget(
            Paragraph::new(Line::styled(
                banner_msg,
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ))
            .block(
                Block::default()
                    .title(i18n::t(lang, "alert_title"))
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Red)),
            ),
            zones[1],
        );
        (zones[2], zones[3], zones[4], zones[5])
    } else {
        (zones[1], zones[2], zones[3], zones[4])
    };

    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(status_zone);

    let (vpn_val, vpn_col) = format_vpn_snapshot_line_in(lang, &app.snapshot);
    let (ks_val, ks_col) = format_kill_switch_line_in(lang, &app.snapshot);
    let (tor_val, tor_col) = format_feature_line_in(lang, app.snapshot.tor);
    let (ff_val, ff_col) = format_feature_line_in(lang, app.snapshot.firefox);
    let (fp_val, fp_col) = format_feature_line_in(lang, app.snapshot.fingerprint);
    let (tel_val, tel_col) = format_feature_line_in(lang, app.snapshot.telemetria);
    let (ras_val, ras_col) = format_feature_line_in(lang, app.snapshot.rastros);

    let status_lines = vec![
        Line::from(vec![
            Span::styled(i18n::t(lang, "label_vpn"), Style::default().fg(CMD_WHITE)),
            Span::styled(vpn_val, Style::default().fg(vpn_col)),
        ]),
        Line::from(vec![
            Span::styled(
                i18n::t(lang, "label_kill_switch"),
                Style::default().fg(CMD_WHITE),
            ),
            Span::styled(ks_val, Style::default().fg(ks_col)),
        ]),
        Line::from(vec![
            Span::styled(i18n::t(lang, "label_tor"), Style::default().fg(CMD_WHITE)),
            Span::styled(tor_val, Style::default().fg(tor_col)),
        ]),
        Line::from(vec![
            Span::styled(
                i18n::t(lang, "label_firefox"),
                Style::default().fg(CMD_WHITE),
            ),
            Span::styled(ff_val, Style::default().fg(ff_col)),
        ]),
        Line::from(vec![
            Span::styled(
                i18n::t(lang, "label_fingerprint"),
                Style::default().fg(CMD_WHITE),
            ),
            Span::styled(fp_val, Style::default().fg(fp_col)),
        ]),
        Line::from(vec![
            Span::styled(
                i18n::t(lang, "label_telemetry"),
                Style::default().fg(CMD_WHITE),
            ),
            Span::styled(tel_val, Style::default().fg(tel_col)),
        ]),
        Line::from(vec![
            Span::styled(
                i18n::t(lang, "label_traces"),
                Style::default().fg(CMD_WHITE),
            ),
            Span::styled(ras_val, Style::default().fg(ras_col)),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(status_lines).block(
            Block::default()
                .title(Span::styled(
                    i18n::t(lang, "status_panel_title"),
                    Style::default().fg(CMD_WHITE),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(CMD_WHITE)),
        ),
        top_cols[0],
    );

    let duration = app.session_started.map_or_else(
        || {
            app.session_elapsed_secs
                .map_or_else(|| "--".to_string(), format_duration)
        },
        |started| format_duration(started.elapsed().as_secs()),
    );
    let (session_ks_label, session_ks_color) = format_kill_switch_line_in(lang, &app.snapshot);
    let mut session = vec![
        Line::from(vec![Span::styled(
            format!(
                "{}{}{}{}",
                i18n::t(lang, "session_browser_prefix"),
                app.session_browser,
                i18n::t(lang, "session_version_prefix"),
                app.session_version
            ),
            Style::default().fg(CMD_WHITE),
        )]),
        Line::from(vec![Span::styled(
            format!(
                "{}{}{}{duration}",
                i18n::t(lang, "session_pid_prefix"),
                app.session_pid,
                i18n::t(lang, "session_duration_prefix")
            ),
            Style::default().fg(CMD_GRAY),
        )]),
        Line::from(vec![
            Span::styled(
                format!(
                    "{}{}{}",
                    i18n::t(lang, "session_route_prefix"),
                    route_summary_in(
                        lang,
                        app.status
                            .as_ref()
                            .map(|status| status.host.network.assessment)
                    ),
                    i18n::t(lang, "session_vpn_ip_label")
                ),
                Style::default().fg(CMD_GRAY),
            ),
            Span::styled(
                i18n::t(lang, "session_vpn_ip_unverified"),
                Style::default().fg(Color::Yellow),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                i18n::t(lang, "label_kill_switch"),
                Style::default().fg(CMD_GRAY),
            ),
            Span::styled(session_ks_label, Style::default().fg(session_ks_color)),
        ]),
    ];
    session.push(Line::from(vec![
        Span::styled(
            i18n::t(lang, "session_prefs_prefix"),
            Style::default().fg(CMD_GRAY),
        ),
        Span::styled(&app.session_prefs, Style::default().fg(Color::Yellow)),
    ]));
    session.push(Line::from(vec![
        Span::styled(
            i18n::t(lang, "session_firefox_tag"),
            Style::default().fg(CMD_PINK).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            i18n::t(lang, "session_firefox_desc"),
            Style::default().fg(CMD_GRAY),
        ),
    ]));
    session.push(Line::from(vec![
        Span::styled(
            i18n::t(lang, "session_tor_tag"),
            Style::default().fg(CMD_PINK).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            i18n::t(lang, "session_tor_desc"),
            Style::default().fg(CMD_GRAY),
        ),
    ]));
    frame.render_widget(
        Paragraph::new(session).block(
            Block::default()
                .title(Span::styled(
                    format!(
                        "{}{}{}",
                        i18n::t(lang, "session_title_prefix"),
                        app.session_state,
                        i18n::t(lang, "session_title_suffix")
                    ),
                    Style::default().fg(CMD_GRAY),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(CMD_GRAY)),
        ),
        top_cols[1],
    );

    let columns = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(38), Constraint::Percentage(62)])
        .split(main_zone);
    let menu: Vec<ListItem> = items_for_lang(lang)
        .iter()
        .map(|(cmd, label_key)| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    *cmd,
                    Style::default().fg(CMD_WHITE).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("  {}", i18n::t(lang, label_key)),
                    Style::default().fg(CMD_GRAY),
                ),
            ]))
        })
        .collect();
    let mut state = ListState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(
        List::new(menu)
            .block(
                Block::default()
                    .title(Span::styled(
                        i18n::t(lang, "menu_title"),
                        Style::default().fg(CMD_WHITE),
                    ))
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(CMD_WHITE)),
            )
            .highlight_style(Style::default().fg(CMD_PINK).add_modifier(Modifier::BOLD))
            .highlight_symbol(">_ "),
        columns[0],
        &mut state,
    );
    let visible = columns[1].height.saturating_sub(2) as usize;
    let rows = wrapped_log(&app.log, columns[1].width.saturating_sub(2) as usize);
    app.log_offset = app.log_offset.min(rows.len().saturating_sub(visible));
    let skip = rows.len().saturating_sub(visible + app.log_offset);
    let log: Vec<Line> = rows.into_iter().skip(skip).take(visible).collect();
    frame.render_widget(
        Paragraph::new(log)
            .style(Style::default().fg(CMD_WHITE))
            .block(
                Block::default()
                    .title(Span::styled(
                        i18n::t(lang, "log_title"),
                        Style::default().fg(CMD_GRAY),
                    ))
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(CMD_GRAY)),
            ),
        columns[1],
    );

    let input_line = match app.confirmation {
        Some(Pending::Firefox) => Line::from(Span::styled(
            i18n::t(lang, "confirm_firefox"),
            Style::default().fg(Color::Yellow),
        )),
        Some(Pending::Tor) => Line::from(Span::styled(
            i18n::t(lang, "confirm_tor"),
            Style::default().fg(Color::Yellow),
        )),
        Some(Pending::Cleaner) => Line::from(Span::styled(
            i18n::t(lang, "confirm_cleaner"),
            Style::default().fg(Color::Yellow),
        )),
        Some(Pending::SessionCleanup) => Line::from(Span::styled(
            i18n::t(lang, "confirm_session_cleanup"),
            Style::default().fg(Color::Yellow),
        )),
        None => Line::from(vec![
            Span::styled(
                ">_ ",
                Style::default().fg(CMD_PINK).add_modifier(Modifier::BOLD),
            ),
            Span::styled(&app.input, Style::default().fg(CMD_WHITE)),
        ]),
    };
    frame.render_widget(
        Paragraph::new(input_line).block(
            Block::default()
                .title(Span::styled(
                    if app.busy {
                        i18n::t(lang, "input_title_busy")
                    } else if app.watching {
                        i18n::t(lang, "input_title_events")
                    } else {
                        i18n::t(lang, "input_title_manual")
                    },
                    Style::default().fg(CMD_WHITE),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(CMD_PINK)),
        ),
        input_zone,
    );
    frame.render_widget(
        Paragraph::new(i18n::t(lang, "footer_help")).style(Style::default().fg(CMD_GRAY)),
        footer_zone,
    );
    background::apply_background_watermark(
        frame.buffer_mut(),
        area,
        if app.bg_enabled {
            app.bg_image.as_ref()
        } else {
            None
        },
        app.bg_brightness,
    );
    if app.creator_open {
        creator::render_creator_overlay(frame, lang, app.creator_image.as_ref());
    }
}
fn update(sender: mpsc::Sender<Message>) {
    std::thread::spawn(move || {
        #[cfg(windows)]
        if let Ok(reply) = ketamin_service::ipc::request(Command::Status {}, false) {
            if let Payload::Status(status) = reply.payload {
                let snapshot = match ketamin_service::ipc::request(Command::Snapshot {}, false) {
                    Ok(snap_reply) => match snap_reply.payload {
                        Payload::Snapshot(snap) => snap,
                        _ => local_fallback_snapshot(&status),
                    },
                    Err(_) => local_fallback_snapshot(&status),
                };
                let _ = sender.send(Message::Updated(
                    Box::new(status),
                    Box::new(snapshot),
                    "conectado / identidade verificada".into(),
                ));
                return;
            }
        }
        let status = ketamin_core::inspect(&ketamin_windows::WindowsAdapter);
        let snapshot = local_fallback_snapshot(&status);
        let _ = sender.send(Message::Updated(
            Box::new(status),
            Box::new(snapshot),
            "indisponivel / consulta local sem privilegios".into(),
        ));
    });
}

fn send_service_command(command: Command, sender: mpsc::Sender<Message>) {
    std::thread::spawn(move || {
        #[cfg(windows)]
        {
            match ketamin_service::ipc::request(command, false) {
                Ok(reply) => {
                    let _ = sender.send(Message::ServiceReply(reply.payload));
                }
                Err(error) => {
                    let _ = sender.send(Message::ServiceReply(Payload::Rejected(format!(
                        "servico local indisponivel ({error})"
                    ))));
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = command;
            let _ = sender.send(Message::ServiceReply(Payload::Rejected(
                "servico requer Windows".into(),
            )));
        }
    });
}

/// Pasta padrao e segura para exportacao de boletins HTML (`%LOCALAPPDATA%\KetaminProject\Reports`).
pub fn default_reports_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let trimmed = local.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join("KetaminProject")
                .join("Reports");
        }
    }
    std::env::temp_dir().join("KetaminProject").join("Reports")
}

/// Exporta o Boletim de Seguranca HTML autocontido e higienizado dentro de `dir`.
pub fn export_security_bulletin_to_dir(
    dir: &std::path::Path,
    input: &ketamin_core::report::ReportInput<'_>,
) -> io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = dir.join(format!("ketamin-boletim-{epoch}.html"));
    let html = ketamin_core::report::render_security_bulletin_html(input);
    std::fs::write(&path, html.as_bytes())?;
    Ok(path)
}

/// Abre a ferramenta forense real `tools\limparastros\src\Terminal.ps1` em console separado.
#[cfg(windows)]
pub fn open_cleaner() -> io::Result<ketamin_windows::hygiene::CleanerLaunchInfo> {
    ketamin_windows::hygiene::launch_limparastros()
}

#[cfg(not(windows))]
pub fn open_cleaner() -> io::Result<ketamin_windows::hygiene::CleanerLaunchInfo> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "LimpaRastros requer Windows",
    ))
}
#[cfg(windows)]
fn open_browser(
    kind: ketamin_windows::browser::BrowserKind,
    sender: mpsc::Sender<Message>,
) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    use std::{
        io::{BufRead, Read},
        process::Stdio,
    };
    let executable = std::env::current_exe()?;
    std::thread::spawn(move || {
        let result = Process::new(executable)
            .args(["--browser-session", kind.arg()])
            .creation_flags(0x08000000)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let detail = match result {
            Ok(mut child) => {
                let stdout = child.stdout.take();
                let stderr = child.stderr.take();
                let stderr_reader = std::thread::spawn(move || {
                    let mut text = String::new();
                    if let Some(mut stream) = stderr {
                        let _ = stream.read_to_string(&mut text);
                    }
                    text
                });
                if let Some(stdout) = stdout {
                    for line in std::io::BufReader::new(stdout)
                        .lines()
                        .map_while(Result::ok)
                    {
                        match parse_browser_event(&line) {
                            Some(BrowserStreamEvent::Started { browser, pid }) => {
                                let _ = sender.send(Message::BrowserStarted { browser, pid });
                            }
                            Some(BrowserStreamEvent::PreferenceSummary {
                                verified,
                                failed,
                                not_verified,
                            }) => {
                                let _ = sender.send(Message::BrowserPreferenceSummary {
                                    verified,
                                    failed,
                                    not_verified,
                                });
                            }
                            Some(BrowserStreamEvent::Ended) => {
                                let _ = sender.send(Message::BrowserEnded);
                            }
                            None if !line.trim().is_empty() => {
                                let _ = sender.send(Message::Activity(line));
                            }
                            None => {}
                        }
                    }
                }
                let status = child.wait();
                let stderr = stderr_reader.join().unwrap_or_default();
                match status {
                    Ok(status) if status.success() => {
                        format!("Sessao {} encerrada.", kind.arg())
                    }
                    Ok(status) => format!(
                        "Sessao {} bloqueada/falhou ({status}): {}",
                        kind.arg(),
                        stderr.trim()
                    ),
                    Err(error) => format!("Erro ao aguardar {}: {error}", kind.arg()),
                }
            }
            Err(error) => format!("Nao foi possivel verificar {}: {error}", kind.arg()),
        };
        let _ = sender.send(Message::BrowserFinished(detail));
    });
    Ok(())
}

#[cfg(windows)]
fn cleanup_browser_sessions(sender: mpsc::Sender<Message>) {
    use std::os::windows::process::CommandExt;
    let result = std::env::current_exe().and_then(|executable| {
        Process::new(executable)
            .args(["--browser-cleanup", "--apply"])
            .creation_flags(0x08000000)
            .output()
    });
    let detail = match result {
        Ok(output) if output.status.success() => format!(
            "Recuperacao de perfis: {}",
            String::from_utf8_lossy(&output.stdout).trim()
        ),
        Ok(output) => format!(
            "Perfis preservados: {} {}",
            String::from_utf8_lossy(&output.stderr).trim(),
            String::from_utf8_lossy(&output.stdout).trim()
        ),
        Err(error) => format!("Falha ao verificar perfis: {error}"),
    };
    let _ = sender.send(Message::BrowserFinished(detail));
}
fn save_bg_prefs(app: &App) {
    if let Some(root) = &app.bg_root_dir {
        let _ = background::save_ui_config(
            root,
            &background::LocalUiConfig {
                bg_enabled: app.bg_enabled,
                bg_file: app.bg_filename.clone(),
                bg_brightness: app.bg_brightness,
            },
        );
    }
}

fn restore_bg_image_or_fallback(app: &App) -> Option<creator::CreatorImage> {
    if let (Some(root), Some(name)) = (&app.bg_root_dir, &app.bg_filename) {
        let bg_dir = root.join("assets").join("backgrounds");
        if let Some((_, path)) = background::resolve_background_file(&bg_dir, name) {
            if let Ok(img) = background::load_background_image_from_path(&path) {
                return Some(img);
            }
        }
    }
    background::embedded_fallback_image()
}

fn handle_bg_command(app: &mut App, arg: &str) {
    let lang = app.lang;
    let bg_dir = app
        .bg_root_dir
        .as_ref()
        .map(|root| root.join("assets").join("backgrounds"));

    if arg.is_empty() {
        let available = bg_dir
            .as_ref()
            .map(|dir| background::list_available_backgrounds(dir))
            .unwrap_or_default();
        if available.is_empty() {
            app.bg_enabled = true;
            app.bg_filename = None;
            app.bg_image = background::embedded_fallback_image();
            save_bg_prefs(app);
            app.note(i18n::t(lang, "bg_note_empty_dir"));
            return;
        }
        app.note(i18n::t(lang, "bg_note_list_header"));
        app.note(available.join(", "));

        let next_idx = match &app.bg_filename {
            Some(curr) => available
                .iter()
                .position(|name| name.eq_ignore_ascii_case(curr))
                .map(|i| (i + 1) % available.len())
                .unwrap_or(0),
            None => 0,
        };
        let next_name = available[next_idx].clone();
        if let Some(dir) = &bg_dir {
            match background::load_background_image_from_path(&dir.join(&next_name)) {
                Ok(img) => {
                    app.bg_enabled = true;
                    app.bg_filename = Some(next_name.clone());
                    app.bg_image = Some(img);
                    save_bg_prefs(app);
                    app.note(format!(
                        "{} {next_name}",
                        i18n::t(lang, "bg_note_applied_prefix")
                    ));
                }
                Err(_) => {
                    app.note(format!(
                        "{} {next_name}",
                        i18n::t(lang, "bg_note_not_found_prefix")
                    ));
                }
            }
        }
        return;
    }

    if matches!(arg.to_ascii_lowercase().as_str(), "off" | "limpo" | "clean") {
        app.bg_enabled = false;
        save_bg_prefs(app);
        app.note(i18n::t(lang, "bg_note_disabled"));
        return;
    }

    let mut parts = arg.split_whitespace();
    let first = parts.next().unwrap_or("");
    if first.eq_ignore_ascii_case("brilho") || first.eq_ignore_ascii_case("brightness") {
        let level = parts
            .next()
            .filter(|_| parts.next().is_none())
            .and_then(|s| s.trim_end_matches('%').parse::<u8>().ok())
            .filter(|v| {
                (background::MIN_BG_BRIGHTNESS..=background::MAX_BG_BRIGHTNESS).contains(v)
            });
        if let Some(val) = level {
            app.bg_brightness = val;
            app.bg_enabled = true;
            if app.bg_image.is_none() {
                app.bg_image = restore_bg_image_or_fallback(app);
            }
            save_bg_prefs(app);
            app.note(format!(
                "{} {val}%",
                i18n::t(lang, "bg_note_brightness_prefix")
            ));
        } else {
            app.note(i18n::t(lang, "bg_note_brightness_invalid"));
        }
        return;
    }

    let loaded = bg_dir
        .as_ref()
        .and_then(|dir| background::resolve_background_file(dir, arg))
        .and_then(|(name, path)| {
            background::load_background_image_from_path(&path)
                .ok()
                .map(|img| (name, img))
        });
    match loaded {
        Some((name, img)) => {
            app.bg_enabled = true;
            app.bg_filename = Some(name.clone());
            app.bg_image = Some(img);
            save_bg_prefs(app);
            app.note(format!(
                "{} {name}",
                i18n::t(lang, "bg_note_applied_prefix")
            ));
        }
        None => {
            app.note(format!(
                "{} {}",
                i18n::t(lang, "bg_note_not_found_prefix"),
                plain(arg)
            ));
        }
    }
}

fn execute_command(app: &mut App, command: &str, sender: &mpsc::Sender<Message>) -> bool {
    let lang = app.lang;
    let trimmed = command.trim();
    let bg_arg = if trimmed == "/bg" || trimmed == "/fundo" {
        Some("")
    } else {
        trimmed
            .strip_prefix("/bg ")
            .or_else(|| trimmed.strip_prefix("/fundo "))
            .map(str::trim)
    };
    if let Some(arg) = bg_arg {
        handle_bg_command(app, arg);
        return true;
    }

    match trimmed {
        "/sair" | "/exit" => return false,
        "/idioma" | "/language" | "/lang" => {
            app.lang = app.lang.toggle();
            let new_lang = app.lang;
            if app.session_pid == "nenhum" || app.session_pid == "none" {
                app.session_pid = i18n::t(new_lang, "session_none").into();
            }
            if app.session_browser == "nenhum" || app.session_browser == "none" {
                app.session_browser = i18n::t(new_lang, "session_none").into();
            }
            if app.session_state == "INATIVA" || app.session_state == "INACTIVE" {
                app.session_state = i18n::t(new_lang, "session_state_inactive").into();
            }
            app.note(i18n::t(new_lang, "note_lang_switched"));
        }
        "/firefox" | "ketamin firefox" => {
            app.confirmation = Some(Pending::Firefox);
            app.note(i18n::t(lang, "note_firefox_prompt"));
        }
        "/tor" | "tor start" => {
            app.confirmation = Some(Pending::Tor);
            app.note(i18n::t(lang, "note_tor_prompt"));
        }
        "/limpar-sessao" => {
            app.confirmation = Some(Pending::SessionCleanup);
            app.note(i18n::t(lang, "note_cleanup_prompt"));
        }
        "/modo" => {
            app.mode = app.mode.next();
            app.note(format!(
                "{} {}. {}",
                i18n::t(lang, "note_mode_selected_prefix"),
                app.mode.label_in(lang),
                i18n::t(lang, "note_mode_not_activated_suffix")
            ));
        }
        "/status" | "/auditar" => {
            if !app.busy {
                app.busy = true;
                update(sender.clone());
            }
        }
        "ketamin start" | "/iniciar" | "/ativar" | "/activate" => {
            let plan = ketamin_core::plan(app.mode);
            app.note(format!(
                "DIFF: {} alteracoes aplicadas no dry-run, {} objetos pretendidos, catalogo v{}.",
                plan.mutations.len(),
                plan.intended.len(),
                plan.catalog_version
            ));
            for item in plan.intended {
                app.note(format!("pretendido: {item}"));
            }
            for step in plan.recovery.into_iter().take(2) {
                app.note(format!("recuperacao: {step}"));
            }
            app.note(format!(
                "{} (modo {})...",
                i18n::t(lang, "note_activate_request_prefix"),
                app.mode.label_in(lang)
            ));
            app.pending_service_command = Some(Command::Activate { mode: app.mode });
        }
        "/desfazer" | "/undo" => {
            app.note(i18n::t(lang, "note_undo_request"));
            app.pending_service_command = Some(Command::Undo {});
        }
        "/panico" | "/panic" => {
            app.note(i18n::t(lang, "note_panic_request"));
            app.pending_service_command = Some(Command::Panic {});
        }
        "/raio-x" => {
            app.note("Interfaces locais (nao e auditoria de conexoes por processo):");
            if let Some(status) = &app.status {
                let vpn = match status.host.network.ras_active_connections {
                    Some(count) => format!("{} conexao(oes) RAS ativa(s)", count),
                    None => format!(
                        "consulta RAS indisponivel (erro {:?})",
                        status.host.network.ras_query_error
                    ),
                };
                let mut details = vec![format!(
                    "RAS Windows: {vpn}; nao prova VPN ou criptografia."
                )];
                let entries: Vec<String> = status
                    .host
                    .adapters
                    .iter()
                    .map(|a| {
                        format!(
                            "#{} {} | {} | {}",
                            a.index,
                            if a.up { "ATIVA" } else { "INATIVA" },
                            a.name,
                            a.kind.label()
                        )
                    })
                    .collect();
                let mut candidates: Vec<_> = status
                    .host
                    .adapters
                    .iter()
                    .filter(|adapter| adapter.kind.candidate())
                    .collect();
                candidates.sort_by_key(|a| {
                    (
                        !status.host.network.candidate_luids.contains(&a.luid),
                        !a.up,
                        a.index,
                    )
                });
                for candidate in candidates {
                    details.push(format!(
                        "Candidata #{} {} ({:?}) | usada pelas rotas amostradas: {}",
                        candidate.luid,
                        candidate.name,
                        candidate.kind,
                        if status
                            .host
                            .network
                            .candidate_luids
                            .contains(&candidate.luid)
                        {
                            "sim"
                        } else {
                            "nao"
                        }
                    ));
                }
                let mut routes = vec![format!("Rotas: {}", status.host.network.assessment.label())];
                for route in &status.host.network.routes {
                    let via = route
                        .interface_luid
                        .and_then(|id| status.host.adapters.iter().find(|a| a.luid == id))
                        .map(|a| a.name.clone())
                        .unwrap_or_else(|| {
                            route
                                .error
                                .map(|code| format!("rota indisponivel, Windows {code}"))
                                .unwrap_or_else(|| "interface nao encontrada".into())
                        });
                    routes.push(format!("{} -> {}", route.destination, via));
                }
                if entries.is_empty() {
                    details.push("Nenhuma interface disponivel nesta consulta.".into());
                }
                details.extend(entries);
                details.extend(routes);
                for detail in details {
                    app.note(detail);
                }
            }
            app.note("Amostras locais, sem enviar pacotes. Nao comprovam VPN, DNS seguro ou ausencia de vazamentos.");
            app.note("Processos, destinos e contagem de bloqueios: previstos no M6.");
        }
        "/boletim" => {
            let user_env = std::env::var("USERNAME").ok();
            let host_env = std::env::var("COMPUTERNAME").ok();
            let epoch = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let ts = format!("epoch-{epoch}s");
            let input = ketamin_core::report::ReportInput {
                lang,
                mode: app.mode,
                snapshot: &app.snapshot,
                status: app.status.as_ref(),
                session_browser: &app.session_browser,
                session_state: &app.session_state,
                generated_utc: &ts,
                user_hint: user_env.as_deref(),
                host_hint: host_env.as_deref(),
            };
            match export_security_bulletin_to_dir(&default_reports_dir(), &input) {
                Ok(path) => app.note(
                    i18n::t(lang, "gui_note_report_exported")
                        .replace("{path}", &path.display().to_string()),
                ),
                Err(error) => app.note(
                    i18n::t(lang, "gui_note_report_failed").replace("{error}", &error.to_string()),
                ),
            }
        }
        "/navegar" => {
            if app.mode == Mode::Tor {
                app.confirmation = Some(Pending::Tor);
                app.note(i18n::t(lang, "note_tor_prompt"));
            } else {
                app.confirmation = Some(Pending::Firefox);
                app.note(i18n::t(lang, "note_firefox_prompt"));
            }
        }
        "/limpar" | "/clean" | "ketamin wipe" => app.confirmation = Some(Pending::Cleaner),
        "/creator" => {
            app.creator_image = creator::resolve_creator_image_path()
                .and_then(|path| creator::load_creator_image_from_path(&path).ok())
                .or_else(|| {
                    creator::decode_png_with_limits(
                        include_bytes!("../../../assets/creator/creator.png"),
                        creator::MAX_CREATOR_IMAGE_BYTES,
                        creator::MAX_CREATOR_IMAGE_DIM,
                    )
                    .ok()
                });
            app.creator_open = true;
        }
        "/explicar" | "/ajuda" | "/help" => {
            app.note(i18n::t(lang, "help_header"));
            app.note(i18n::t(lang, "help_quickstart_title"));
            app.note(i18n::t(lang, "help_quickstart_steps"));
            app.note(i18n::t(lang, "help_cat_network"));
            app.note(i18n::t(lang, "help_cat_browsers"));
            app.note(i18n::t(lang, "help_cat_system"));
            app.note(i18n::t(lang, "help_shortcuts"));
        }
        _ => app.note(i18n::t(lang, "note_unknown_command")),
    }
    true
}

/// Autocompleta comandos no idioma ativo, aceitando aliases em ambos os idiomas.
pub fn autocomplete_command_in(lang: Lang, prefix: &str) -> Option<&'static str> {
    let extras_en = [
        "/language",
        "/creator",
        "/intro",
        "/boot",
        "/bg",
        "/status",
        "/exit",
        "/ativar",
        "/desfazer",
        "/limpar",
        "/panico",
        "/idioma",
        "/navegar",
        "/boletim",
        "/auditar",
        "/limpar-sessao",
        "/modo",
        "/raio-x",
        "/fundo",
        "/ajuda",
        "/explicar",
        "/lang",
        "/sair",
    ];
    let extras_pt = [
        "/idioma",
        "/creator",
        "/intro",
        "/boot",
        "/bg",
        "/fundo",
        "/navegar",
        "/boletim",
        "/auditar",
        "/limpar-sessao",
        "/modo",
        "/status",
        "/raio-x",
        "/ajuda",
        "/explicar",
        "/sair",
        "/activate",
        "/undo",
        "/clean",
        "/panic",
        "/language",
        "/lang",
        "/exit",
    ];
    let extras = match lang {
        Lang::En => extras_en.as_slice(),
        Lang::PtBr => extras_pt.as_slice(),
    };
    items_for_lang(lang)
        .iter()
        .map(|(cmd, _)| *cmd)
        .chain(extras.iter().copied())
        .find(|cmd| cmd.starts_with(prefix))
}

/// Autocompleta comandos da barra principal e comandos extras (como `/bg` e `/creator`).
pub fn autocomplete_command(prefix: &str) -> Option<&'static str> {
    autocomplete_command_in(Lang::PtBr, prefix)
}
struct TerminalGuard;
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

/// Documentation frames use the actual renderer with illustrative interactions.
pub fn preview_frames() -> io::Result<Vec<Vec<String>>> {
    let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(104, 32))?;
    let mut app = App::default();
    let (sender, _) = mpsc::channel();
    let mut frames = Vec::new();
    for command in ["", "/modo", "/ativar", "/explicar"] {
        if !command.is_empty() {
            app.note(format!("> {command}"));
            execute_command(&mut app, command, &sender);
        }
        terminal.draw(|f| draw(f, &mut app))?;
        frames.push(
            terminal
                .backend()
                .buffer()
                .content
                .chunks(104)
                .map(|row| row.iter().map(|cell| cell.symbol()).collect())
                .collect(),
        );
    }
    Ok(frames)
}
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    enable_raw_mode()?;
    let _guard = TerminalGuard;
    let default_lang = Lang::detect_default();
    execute!(
        io::stdout(),
        EnterAlternateScreen,
        SetTitle(i18n::t(default_lang, "window_title"))
    )?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    let (sender, receiver) = mpsc::channel();
    let input_sender = sender.clone();
    std::thread::spawn(move || loop {
        match event::poll(std::time::Duration::from_secs(1)) {
            Ok(true) => match event::read() {
                Ok(event) => {
                    if input_sender.send(Message::Terminal(event)).is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = input_sender.send(Message::Note("Falha ao ler o terminal.".into()));
                    break;
                }
            },
            Ok(false) => {
                if input_sender.send(Message::SessionTick).is_err() {
                    break;
                }
            }
            Err(_) => {
                let _ = input_sender.send(Message::Note("Falha ao ler o terminal.".into()));
                break;
            }
        }
    });
    let mut app = App {
        busy: true,
        ..App::default()
    };
    if let Some(root_dir) = background::resolve_project_root() {
        app.load_runtime_background(root_dir);
    }
    #[cfg(windows)]
    let _network_watch = match ketamin_windows::watch::NetworkWatch::subscribe(false) {
        Ok((watch, events)) => {
            app.watching = true;
            let notifications = sender.clone();
            std::thread::spawn(move || {
                while events.recv().is_ok() {
                    // Event-triggered debounce; idle waits indefinitely and never polls.
                    std::thread::sleep(std::time::Duration::from_millis(250));
                    let _ = events.try_recv();
                    if notifications.send(Message::NetworkChanged).is_err() {
                        break;
                    }
                }
            });
            Some(watch)
        }
        Err(error) => {
            app.note(format!(
                "Aviso: notificacoes indisponiveis ({error}); atualize com /status."
            ));
            None
        }
    };
    update(sender.clone());
    loop {
        terminal.draw(|frame| draw(frame, &mut app))?;
        match receiver.recv()? {
            Message::Updated(status, snapshot, transport) => {
                app.note(format!("[ok] consulta concluida: {}", status.host.windows));
                app.status = Some(*status);
                app.snapshot = *snapshot;
                app.transport = transport;
                app.busy = false;
                if app.dirty {
                    app.dirty = false;
                    app.busy = true;
                    update(sender.clone());
                }
            }
            Message::ServiceReply(payload) => {
                apply_service_payload(&mut app, payload);
            }
            Message::NetworkChanged => {
                app.note("[rede] interfaces, enderecos ou rotas mudaram; consultando novamente.");
                if app.busy {
                    app.dirty = true;
                } else {
                    app.busy = true;
                    update(sender.clone());
                }
            }
            Message::BrowserFinished(detail) => app.note(detail),
            Message::Activity(text) => app.note(text),
            Message::BrowserStarted { browser, pid } => {
                apply_browser_started(&mut app, browser, pid);
            }
            Message::BrowserPreferenceSummary {
                verified,
                failed,
                not_verified,
            } => apply_browser_preference_summary(&mut app, verified, failed, not_verified),
            Message::BrowserEnded => apply_browser_ended(&mut app),
            Message::SessionTick => {}
            Message::Note(text) => {
                app.note(text);
                break;
            }
            Message::Terminal(Event::Key(key)) if key.kind == KeyEventKind::Press => {
                if !handle_key_press(&mut app, key.code, key.modifiers, &sender) {
                    break;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Processa uma tecla pressionada na Central (inclui o overlay `/creator` e atalhos).
fn handle_key_press(
    app: &mut App,
    code: KeyCode,
    modifiers: KeyModifiers,
    sender: &mpsc::Sender<Message>,
) -> bool {
    if code == KeyCode::F(10)
        || (code == KeyCode::Char('c') && modifiers.contains(KeyModifiers::CONTROL))
    {
        return false;
    }
    if app.creator_open {
        if matches!(code, KeyCode::Esc | KeyCode::Enter) {
            app.creator_open = false;
        }
        return true;
    }
    if let Some(pending) = app.confirmation {
        if code == KeyCode::Esc {
            app.confirmation = None;
        } else if code == KeyCode::Char('s') {
            app.confirmation = None;
            match pending {
                Pending::Cleaner => match open_cleaner() {
                    Ok(info) => app.note(
                        i18n::t(app.lang, "gui_note_cleaner_opened")
                            .replace("{pid}", &info.pid.to_string())
                            .replace("{path}", &info.script_path.display().to_string()),
                    ),
                    Err(e) => app.note(
                        i18n::t(app.lang, "gui_note_open_failed")
                            .replace("{error}", &e.to_string()),
                    ),
                },
                #[cfg(windows)]
                Pending::SessionCleanup => {
                    cleanup_browser_sessions(sender.clone());
                    app.note("Verificando sessoes. Firefox/Tor abertos impedem a remocao.");
                }
                #[cfg(windows)]
                Pending::Firefox | Pending::Tor => {
                    let kind = if pending == Pending::Tor {
                        ketamin_windows::browser::BrowserKind::Tor
                    } else {
                        ketamin_windows::browser::BrowserKind::Firefox
                    };
                    app.session_browser = if pending == Pending::Tor {
                        "Tor Browser".into()
                    } else {
                        "Firefox endurecido".into()
                    };
                    app.session_state = "BLOQUEADA".into();
                    app.session_pid = "nenhum".into();
                    app.session_version = "NAO VERIFICADO".into();
                    app.session_prefs = if pending == Pending::Firefox {
                        "AGUARDANDO ENCERRAMENTO".into()
                    } else {
                        "NAO APLICAVEL (Tor intacto)".into()
                    };
                    app.session_started = None;
                    app.session_elapsed_secs = None;
                    match open_browser(kind, sender.clone()) {
                        Ok(()) => app.note(format!(
                            "Verificacao de sessao {} iniciada; navegador nao sera aberto sem VPN/IP verificaveis.",
                            kind.arg()
                        )),
                        Err(error) => app.note(format!("Navegador indisponivel: {error}")),
                    }
                }
                #[cfg(not(windows))]
                _ => app.note("Navegadores exigem Windows."),
            }
        }
        return true;
    }
    match code {
        KeyCode::PageUp => app.log_offset = app.log_offset.saturating_add(5),
        KeyCode::PageDown => app.log_offset = app.log_offset.saturating_sub(5),
        KeyCode::Up => app.selected = app.selected.saturating_sub(1),
        KeyCode::Down => app.selected = (app.selected + 1).min(ITEMS.len() - 1),
        KeyCode::Esc => app.input.clear(),
        KeyCode::Backspace => {
            app.input.pop();
        }
        KeyCode::Tab => {
            if let Some(cmd) = autocomplete_command_in(app.lang, &app.input) {
                app.input = cmd.into();
            }
        }
        KeyCode::Char(c) if c.is_ascii_graphic() || c == ' ' => {
            if app.input.len() < 128 {
                app.input.push(c);
            }
        }
        KeyCode::Enter => {
            let command = if app.input.is_empty() {
                items_for_lang(app.lang)[app.selected].0.to_string()
            } else {
                std::mem::take(&mut app.input)
            };
            app.note(format!("> {command}"));
            if !execute_command(app, &command, sender) {
                return false;
            }
            if let Some(svc_cmd) = app.pending_service_command.take() {
                send_service_command(svc_cmd, sender.clone());
            }
        }
        _ => {}
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    #[test]
    fn browser_event_stream_accepts_only_known_event_shapes() {
        assert_eq!(format_duration(0), "00:00:00");
        assert_eq!(format_duration(3661), "01:01:01");
        use ketamin_core::network::RouteAssessment;
        assert_eq!(route_summary(None), "inconclusiva");
        assert_eq!(
            route_summary(Some(RouteAssessment::PhysicalEgress)),
            "física"
        );
        assert_eq!(
            route_summary(Some(RouteAssessment::VirtualEgress)),
            "virtual"
        );
        assert_eq!(route_summary(Some(RouteAssessment::MixedEgress)), "mista");
        assert_eq!(route_summary(Some(RouteAssessment::Partial)), "parcial");
        assert_eq!(
            parse_browser_event("KETAMIN_SESSION\tSTART\tfirefox\t1234"),
            Some(BrowserStreamEvent::Started {
                browser: "firefox".into(),
                pid: 1234,
            })
        );
        assert_eq!(
            parse_browser_event("KETAMIN_SESSION\tEND\ttor"),
            Some(BrowserStreamEvent::Ended)
        );
        assert_eq!(
            parse_browser_event("KETAMIN_SESSION\tPREFSUMMARY\t38\t1\t4"),
            Some(BrowserStreamEvent::PreferenceSummary {
                verified: 38,
                failed: 1,
                not_verified: 4,
            })
        );
        for invalid in [
            "KETAMIN_SESSION\tSTART\tcmd\t1234",
            "KETAMIN_SESSION\tSTART\ttor\tNaN",
            "KETAMIN_SESSION\tSTART\tfirefox\t0",
            "KETAMIN_SESSION\tEND\tcmd",
            "KETAMIN_SESSION\tPREFSUMMARY\t999\t0\t0",
            "KETAMIN_SESSION\tPREFSUMMARY\t1\t1\t1\textra",
            "ordinary output",
        ] {
            assert_eq!(parse_browser_event(invalid), None);
        }
    }
    #[test]
    fn session_card_tracks_process_lifecycle_without_verifying_protection() {
        let mut app = App::with_lang(Lang::PtBr);
        apply_browser_started(&mut app, "firefox".into(), 4321);
        assert_eq!(app.session_state, "EM EXECUÇÃO");
        assert_eq!(app.session_browser, "Firefox endurecido");
        assert_eq!(app.session_pid, "4321");
        assert_eq!(app.session_version, "NÃO VERIFICADO");
        assert_eq!(app.session_prefs, "AGUARDANDO ENCERRAMENTO");
        assert!(app.session_started.is_some());
        apply_browser_preference_summary(&mut app, 38, 1, 4);
        assert_eq!(app.session_prefs, "V:38 F:1 NV:4");
        let mut terminal = Terminal::new(TestBackend::new(100, 32)).unwrap();
        terminal.draw(|frame| draw(frame, &mut app)).unwrap();
        let rendered: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect();
        assert!(rendered.contains("EM EXECUÇÃO"));
        assert!(rendered.contains("4321"));
        assert!(rendered.contains("V:38 F:1 NV:4"));
        assert!(rendered.contains("NÃO VERIFICADO - NÃO ATIVO"));

        apply_browser_ended(&mut app);
        assert_eq!(app.session_state, "ENCERRADA");
        assert_eq!(app.session_pid, "nenhum");
        assert!(app.session_elapsed_secs.is_some());
        assert!(app.session_started.is_none());
    }
    #[test]
    fn normal_and_small_terminals_render_without_claiming_protection() {
        for (width, height) in [(100, 32), (68, 24), (30, 10)] {
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            terminal
                .draw(|f| draw(f, &mut App::with_lang(Lang::PtBr)))
                .unwrap();
            let rendered: String = terminal
                .backend()
                .buffer()
                .content
                .iter()
                .map(|cell| cell.symbol())
                .collect();
            assert!(rendered.contains("KETAMIN"));
            if width >= 68 && height >= 24 {
                assert!(rendered.contains("NÃO VERIFICADO"));
                assert!(rendered.contains("NÃO ATIVO"));
                assert!(rendered.contains("reduz rastreamento, não é"));
                if width >= 80 {
                    assert!(rendered.contains("reduz rastreamento, não é anônimo"));
                }
                assert!(rendered.contains("Tor: modo Fantasma"));
            }
        }
    }
    #[test]
    fn browser_actions_require_confirmation_and_keep_protection_inactive() {
        let mut app = App::with_lang(Lang::PtBr);
        let (sender, _) = mpsc::channel();
        execute_command(&mut app, "/firefox", &sender);
        assert_eq!(app.confirmation, Some(Pending::Firefox));
        assert!(app
            .log
            .iter()
            .any(|line| line == i18n::t(Lang::PtBr, "note_firefox_prompt")));
        assert!(!app
            .log
            .iter()
            .any(|line| line.contains("nenhuma janela será aberta")));
        execute_command(&mut app, "/tor", &sender);
        assert_eq!(app.confirmation, Some(Pending::Tor));
        execute_command(&mut app, "/limpar-sessao", &sender);
        assert_eq!(app.confirmation, Some(Pending::SessionCleanup));
        assert!(app.status.is_none());
    }
    #[test]
    fn wrapped_history_keeps_latest_warning_visible_and_scrolls_back() {
        let mut terminal = Terminal::new(TestBackend::new(80, 32)).unwrap();
        let mut app = App::default();
        app.note("FIRST ENTRY");
        for _ in 0..20 {
            app.note("long interface name and route details ".repeat(5));
        }
        app.note("LATEST WARNING");
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let rendered: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(rendered.contains("LATEST WARNING"));
        app.log_offset = usize::MAX;
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let rendered: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(rendered.contains("FIRST ENTRY"));
    }

    #[test]
    fn status_panel_renders_all_seven_lines_honestly_without_fake_numbers() {
        let mut app = App {
            snapshot: StatusSnapshot {
                generation: 2,
                vpn: VpnView::Connected {
                    name: "WireGuard Tunnel".into(),
                    luid: 0x0600_0001_0000_0000,
                },
                kill_switch: KillSwitchView::Armed,
                panic_hold: false,
                kill_switch_note: "modelo armado; BFE nao verificada".into(),
                filters_in_model: 6,
                ..StatusSnapshot::initial()
            },
            ..App::with_lang(Lang::PtBr)
        };
        let mut terminal = Terminal::new(TestBackend::new(110, 34)).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let rendered: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();

        assert!(rendered.contains(env!("CARGO_PKG_VERSION")));
        assert!(rendered.contains("Status (7 camadas)"));
        assert!(rendered.contains("VPN: conectada (WireGuard Tunnel"));
        assert!(rendered.contains("Kill switch: armado (6 filtros no modelo"));
        assert!(rendered.contains("Tor: NÃO IMPLEMENTADO"));
        assert!(rendered.contains("Firefox: NÃO IMPLEMENTADO"));
        assert!(rendered.contains("Fingerprint: NÃO IMPLEMENTADO"));
        assert!(rendered.contains("Telemetria: NÃO IMPLEMENTADO"));
        assert!(rendered.contains("Rastros: NÃO IMPLEMENTADO"));
        assert!(!rendered.contains("ALERTA DE CONTENÇÃO"));
        assert!(!rendered.contains("0,2 s"));
        assert!(!rendered.contains("0 pacotes"));
    }

    #[test]
    fn blocking_kill_switch_renders_red_alert_banner_for_vpn_drop_and_panic() {
        let mut app = App {
            snapshot: StatusSnapshot {
                generation: 3,
                vpn: VpnView::Disconnected,
                kill_switch: KillSwitchView::Blocking,
                panic_hold: false,
                kill_switch_note: "VPN caiu; permissao removida".into(),
                filters_in_model: 4,
                ..StatusSnapshot::initial()
            },
            ..App::with_lang(Lang::PtBr)
        };
        let mut terminal = Terminal::new(TestBackend::new(110, 34)).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let rendered_drop: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(rendered_drop.contains("ALERTA DE CONTENÇÃO"));
        assert!(rendered_drop.contains("ALERTA: VPN DESCONECTADA"));
        assert!(rendered_drop.contains("Kill switch: bloqueando (VPN caiu; 4 filtros)"));

        app.snapshot = StatusSnapshot {
            generation: 4,
            vpn: VpnView::Connected {
                name: "Mullvad".into(),
                luid: 42,
            },
            kill_switch: KillSwitchView::Blocking,
            panic_hold: true,
            kill_switch_note: "panico ativo".into(),
            filters_in_model: 4,
            ..StatusSnapshot::initial()
        };
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let rendered_panic: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(rendered_panic.contains("ALERTA DE CONTENÇÃO"));
        assert!(rendered_panic.contains("ALERTA: PÂNICO ATIVO"));
        assert!(rendered_panic.contains("Kill switch: bloqueando (PÂNICO; 4 filtros)"));
    }

    #[test]
    fn service_commands_queue_ipc_requests_and_apply_service_payload_honestly() {
        let mut app = App::with_lang(Lang::PtBr);
        let (sender, _) = mpsc::channel();

        execute_command(&mut app, "ketamin start", &sender);
        assert!(matches!(
            app.pending_service_command.take(),
            Some(Command::Activate {
                mode: Mode::Reduced,
            })
        ));

        app.mode = Mode::Strict;
        execute_command(&mut app, "/ativar", &sender);
        assert!(matches!(
            app.pending_service_command.take(),
            Some(Command::Activate { mode: Mode::Strict })
        ));

        execute_command(&mut app, "/panico", &sender);
        assert!(matches!(
            app.pending_service_command.take(),
            Some(Command::Panic {})
        ));

        execute_command(&mut app, "/desfazer", &sender);
        assert!(matches!(
            app.pending_service_command.take(),
            Some(Command::Undo {})
        ));

        let armed_snap = StatusSnapshot {
            generation: 5,
            vpn: VpnView::Connected {
                name: "ProtonVPN".into(),
                luid: 77,
            },
            kill_switch: KillSwitchView::Armed,
            panic_hold: false,
            kill_switch_note: "modelo armado; BFE nao verificada".into(),
            filters_in_model: 6,
            ..StatusSnapshot::initial()
        };
        apply_service_payload(&mut app, Payload::Snapshot(armed_snap.clone()));
        assert_eq!(app.snapshot, armed_snap);
        assert!(app
            .log
            .iter()
            .any(|line| line.contains("[serviço] Kill switch: armado (6 filtros no modelo")));

        apply_service_payload(
            &mut app,
            Payload::Rejected("trava KETAMIN_LAB=1 ausente".into()),
        );
        assert!(app
            .log
            .iter()
            .any(|line| line.contains("[recusado pelo serviço] trava KETAMIN_LAB=1 ausente")));

        apply_service_payload(&mut app, Payload::NothingToUndo);
        assert!(app
            .log
            .iter()
            .any(|line| line
                .contains("[serviço] Nenhuma alteração ativa no kill switch para desfazer.")));
    }

    #[test]
    fn tui_renders_and_switches_between_pt_br_and_en_honestly() {
        let mut app = App::with_lang(Lang::En);
        app.snapshot = StatusSnapshot {
            generation: 2,
            vpn: VpnView::Connected {
                name: "WireGuard Tunnel".into(),
                luid: 101,
            },
            kill_switch: KillSwitchView::Blocking,
            panic_hold: false,
            kill_switch_note: "VPN dropped".into(),
            filters_in_model: 4,
            ..StatusSnapshot::initial()
        };
        let mut terminal = Terminal::new(TestBackend::new(110, 34)).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let rendered_en: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();

        assert!(rendered_en.contains(ketamin_core::branding::TERMINAL_HEADER_TITLE));
        assert!(rendered_en.contains("Status (7 layers)"));
        assert!(rendered_en.contains("CONTAINMENT ALERT"));
        assert!(rendered_en.contains("ALERT: VPN DISCONNECTED"));
        assert!(rendered_en.contains("VPN: connected (WireGuard Tunnel"));
        assert!(rendered_en.contains("Kill switch: blocking (VPN dropped; 4 filters)"));
        assert!(rendered_en.contains("Tor: NOT IMPLEMENTED"));
        assert!(rendered_en.contains("Firefox: NOT IMPLEMENTED"));
        assert!(rendered_en.contains("Fingerprint: NOT IMPLEMENTED"));
        assert!(rendered_en.contains("Telemetry: NOT IMPLEMENTED"));
        assert!(rendered_en.contains("Traces: NOT IMPLEMENTED"));
        assert!(rendered_en.contains("less tracking, not anonymous"));
        assert!(rendered_en.contains("Tor: Ghost mode"));

        // Alternar para pt-BR via comando /lang
        let (sender, _) = mpsc::channel();
        execute_command(&mut app, "/lang", &sender);
        assert_eq!(app.lang, Lang::PtBr);
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let rendered_pt: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(rendered_pt.contains(ketamin_core::branding::TERMINAL_HEADER_TITLE));
        assert!(rendered_pt.contains("Status (7 camadas)"));
        assert!(rendered_pt.contains("ALERTA DE CONTENÇÃO"));
        assert!(rendered_pt.contains("Telemetria: NÃO IMPLEMENTADO"));
    }

    #[test]
    fn creator_command_is_recognized_autocompletes_with_tab_and_stays_out_of_main_actions_menu() {
        assert!(!ITEMS.iter().any(|(cmd, _)| *cmd == "/creator"));
        assert_eq!(autocomplete_command("/cr"), Some("/creator"));

        let mut app = App::default();
        let (sender, _) = mpsc::channel();
        app.input = "/cr".into();
        assert!(handle_key_press(
            &mut app,
            KeyCode::Tab,
            KeyModifiers::NONE,
            &sender
        ));
        assert_eq!(app.input, "/creator");

        execute_command(&mut app, "/ajuda", &sender);
        assert!(app.log.iter().any(|line| line.contains("/creator")));
    }

    #[test]
    fn creator_overlay_opens_and_closes_with_esc_and_enter_keeping_central_background() {
        let mut app = App::with_lang(Lang::PtBr);
        let (sender, _) = mpsc::channel();

        execute_command(&mut app, "/creator", &sender);
        assert!(app.creator_open);
        app.creator_image = None; // Forca quadro vazio caso exista algo em disco durante teste

        let mut terminal = Terminal::new(TestBackend::new(100, 32)).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let rendered_pt: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        // Fundo da Central continua visivel ao redor do overlay
        assert!(rendered_pt.contains("Status (7 camadas)"));
        assert!(rendered_pt.contains("creator"));
        assert!(rendered_pt.contains(i18n::t(Lang::PtBr, "creator_message")));
        assert!(rendered_pt.contains("coloque a imagem em assets\\creator\\creator.png"));

        // Fecha com Esc
        assert!(handle_key_press(
            &mut app,
            KeyCode::Esc,
            KeyModifiers::NONE,
            &sender
        ));
        assert!(!app.creator_open);

        // Em ingles, reabre e fecha com Enter
        app.lang = Lang::En;
        execute_command(&mut app, "/creator", &sender);
        app.creator_image = None;
        assert!(app.creator_open);
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let rendered_en: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(rendered_en.contains(i18n::t(Lang::En, "creator_message")));
        assert!(rendered_en.contains("place the image at assets\\creator\\creator.png"));

        assert!(handle_key_press(
            &mut app,
            KeyCode::Enter,
            KeyModifiers::NONE,
            &sender
        ));
        assert!(!app.creator_open);
    }

    #[test]
    fn creator_image_loader_handles_missing_oversized_invalid_and_valid_png_safely() {
        use creator::{
            decode_creator_png, load_creator_image_from_path, render_half_block_lines,
            CreatorImageError, MAX_CREATOR_IMAGE_BYTES,
        };
        use std::time::{SystemTime, UNIX_EPOCH};

        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ketamin-creator-test-{uniq}"));
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Ausente
        let missing = dir.join("missing.png");
        assert_eq!(
            load_creator_image_from_path(&missing),
            Err(CreatorImageError::Missing)
        );

        // 2. Maior que 2 MB
        let big_file = dir.join("too-big.png");
        std::fs::write(&big_file, vec![0u8; (MAX_CREATOR_IMAGE_BYTES as usize) + 1]).unwrap();
        assert!(matches!(
            load_creator_image_from_path(&big_file),
            Err(CreatorImageError::TooLargeBytes(_))
        ));

        // 3. Arquivo invalido
        let bad_file = dir.join("invalid.png");
        std::fs::write(&bad_file, b"not a png file").unwrap();
        assert!(matches!(
            load_creator_image_from_path(&bad_file),
            Err(CreatorImageError::Invalid(_))
        ));

        // 4. Dimensoes > 2000x2000 no IHDR
        let mut huge_ihdr = Vec::from(&b"\x89PNG\r\n\x1a\n"[..]);
        huge_ihdr.extend_from_slice(&13u32.to_be_bytes());
        huge_ihdr.extend_from_slice(b"IHDR");
        huge_ihdr.extend_from_slice(&2001u32.to_be_bytes());
        huge_ihdr.extend_from_slice(&100u32.to_be_bytes());
        huge_ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        huge_ihdr.extend_from_slice(&[0u8; 4]);
        assert_eq!(
            decode_creator_png(&huge_ihdr),
            Err(CreatorImageError::TooLargeDimensions(2001, 100))
        );

        // 5. PNGs oficiais reais decodificam e geram meio-blocos "▀" coloridos
        let valid_file = dir.join("valid.png");
        std::fs::write(&valid_file, ketamin_core::branding::LOGO_64_PNG).unwrap();
        let img = load_creator_image_from_path(&valid_file).expect("PNG valido deve decodificar");
        assert_eq!((img.width, img.height), (64, 64));
        let lines = render_half_block_lines(&img, 40, 12);
        assert!(!lines.is_empty());
        assert!(lines
            .iter()
            .all(|line| line.spans.iter().all(|span| span.content == "▀")));

        // 6. Se assets\creator\creator.png existir no projeto, deve decodificar e renderizar sem falhas
        if let Some(real_path) = creator::resolve_creator_image_path() {
            let real_img = load_creator_image_from_path(&real_path)
                .expect("assets\\creator\\creator.png real deve decodificar");
            let real_lines = render_half_block_lines(&real_img, 40, 12);
            assert!(!real_lines.is_empty());
            assert!(real_lines
                .iter()
                .all(|line| line.spans.iter().all(|span| span.content == "▀")));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bg_commands_list_apply_adjust_brightness_and_disable_persisting_only_safe_relative_names() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("ketamin-bg-test-{uniq}"));
        let bg_dir = root.join("assets").join("backgrounds");
        std::fs::create_dir_all(&bg_dir).unwrap();
        std::fs::write(
            bg_dir.join("default.png"),
            ketamin_core::branding::LOGO_64_PNG,
        )
        .unwrap();
        std::fs::write(
            bg_dir.join("custom.png"),
            ketamin_core::branding::LOGO_128_PNG,
        )
        .unwrap();

        assert_eq!(autocomplete_command("/bg"), Some("/bg"));
        assert_eq!(autocomplete_command("/fu"), Some("/fundo"));

        let mut app = App::with_lang(Lang::PtBr);
        app.load_runtime_background(root.clone());
        assert!(app.bg_enabled);
        assert_eq!(app.bg_filename.as_deref(), Some("default.png"));
        assert_eq!(app.bg_brightness, background::DEFAULT_BG_BRIGHTNESS);

        let (sender, _) = mpsc::channel();

        // /bg lista e alterna para a proxima imagem disponivel (custom.png, depois default.png)
        execute_command(&mut app, "/bg", &sender);
        assert!(app
            .log
            .iter()
            .any(|l| l.contains("custom.png") && l.contains("default.png")));
        assert_eq!(app.bg_filename.as_deref(), Some("custom.png"));

        // Outro /bg volta a alternar para default.png
        execute_command(&mut app, "/bg", &sender);
        assert_eq!(app.bg_filename.as_deref(), Some("default.png"));

        // Aplicar especificamente custom.png
        execute_command(&mut app, "/bg custom.png", &sender);
        assert!(app.bg_enabled);
        assert_eq!(app.bg_filename.as_deref(), Some("custom.png"));
        assert!(app
            .log
            .iter()
            .any(|l| l.contains(i18n::t(Lang::PtBr, "bg_note_applied_prefix"))));

        // Ajustar brilho valido (18%) e recusar fora da faixa (5 e 80)
        execute_command(&mut app, "/bg brilho 18", &sender);
        assert_eq!(app.bg_brightness, 18);
        assert!(app.log.iter().any(|l| l.contains("18%")));

        execute_command(&mut app, "/bg brilho 5", &sender);
        assert_eq!(app.bg_brightness, 18);
        assert!(app
            .log
            .iter()
            .any(|l| l.contains(i18n::t(Lang::PtBr, "bg_note_brightness_invalid"))));

        execute_command(&mut app, "/bg brilho 80", &sender);
        assert_eq!(app.bg_brightness, 18);

        // Recusar travessia de caminho
        execute_command(&mut app, "/bg ..\\creator\\creator.png", &sender);
        assert_eq!(app.bg_filename.as_deref(), Some("custom.png"));

        // Verificar persistencia local em .ketamin-ui.json sem caminhos absolutos
        let cfg_raw = std::fs::read_to_string(root.join(background::LOCAL_UI_CONFIG_FILE))
            .expect(".ketamin-ui.json deve existir");
        assert!(cfg_raw.contains("\"custom.png\""));
        assert!(!cfg_raw.contains('\\'));
        assert!(!cfg_raw.contains('/'));
        assert!(!cfg_raw.contains("Users"));

        // Desabilitar com /bg off e confirmar reativacao + /bg limpo em ingles
        execute_command(&mut app, "/bg off", &sender);
        assert!(!app.bg_enabled);
        assert!(app
            .log
            .iter()
            .any(|l| l.contains(i18n::t(Lang::PtBr, "bg_note_disabled"))));

        app.lang = Lang::En;
        execute_command(&mut app, "/fundo custom", &sender);
        assert!(app.bg_enabled);
        assert_eq!(app.bg_filename.as_deref(), Some("custom.png"));
        assert!(app
            .log
            .iter()
            .any(|l| l.contains(i18n::t(Lang::En, "bg_note_applied_prefix"))));

        execute_command(&mut app, "/bg limpo", &sender);
        assert!(!app.bg_enabled);
        assert!(app
            .log
            .iter()
            .any(|l| l.contains(i18n::t(Lang::En, "bg_note_disabled"))));

        // Reinstancia app a partir do .ketamin-ui.json salvo
        let mut reloaded = App::with_lang(Lang::En);
        reloaded.load_runtime_background(root.clone());
        assert!(!reloaded.bg_enabled);
        assert_eq!(reloaded.bg_filename.as_deref(), Some("custom.png"));
        assert_eq!(reloaded.bg_brightness, 18);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cmd_minimalist_palette_and_background_watermark_render_cleanly_in_both_languages() {
        for lang in [Lang::PtBr, Lang::En] {
            let mut app = App::with_lang(lang);
            let (sender, _) = mpsc::channel();
            // Imagem branca solida 8x8 para validar escurecimento deterministico de 15%
            app.bg_image = Some(creator::CreatorImage {
                width: 8,
                height: 8,
                rgba: vec![[200, 200, 200, 255]; 64],
            });
            app.bg_brightness = 15;
            app.bg_enabled = true;

            let mut terminal = Terminal::new(TestBackend::new(100, 32)).unwrap();
            terminal.draw(|f| draw(f, &mut app)).unwrap();
            let buf = terminal.backend().buffer();

            // Deve conter o acento rosa CMD_PINK no prompt e modo ativo
            assert!(buf.content.iter().any(|c| c.fg == CMD_PINK));
            // Deve conter textos principais em branco CMD_WHITE
            assert!(buf.content.iter().any(|c| c.fg == CMD_WHITE));
            // Deve conter informacoes secundarias em cinza claro CMD_GRAY
            assert!(buf.content.iter().any(|c| c.fg == CMD_GRAY));

            // Deve renderizar marca d'agua escurecida ("▀" com RGB 30,30,30 = 15% de 200) fora do cabecalho
            let body_watermarks: Vec<_> = buf
                .content
                .iter()
                .skip(4 * 100)
                .filter(|c| c.symbol() == "▀")
                .collect();
            assert!(!body_watermarks.is_empty());
            assert!(body_watermarks
                .iter()
                .all(|c| c.fg == Color::Rgb(30, 30, 30) && c.bg == Color::Rgb(30, 30, 30)));

            // /bg off remove toda a marca d'agua do corpo e aplica fundo preto puro CMD_BLACK
            execute_command(&mut app, "/bg off", &sender);
            terminal.draw(|f| draw(f, &mut app)).unwrap();
            let buf_clean = terminal.backend().buffer();
            let clean_body_watermarks = buf_clean
                .content
                .iter()
                .skip(4 * 100)
                .filter(|c| c.symbol() == "▀")
                .count();
            assert_eq!(clean_body_watermarks, 0);
            assert!(buf_clean
                .content
                .iter()
                .skip(4 * 100)
                .all(|c| c.bg == CMD_BLACK));
        }
    }
}
