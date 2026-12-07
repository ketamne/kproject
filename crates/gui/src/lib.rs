//! Interface grafica nativa do Ketamin Project (`eframe` / `egui`) em estetica CMD
//! minimalista (Preto `#000000`, Branco `#FFFFFF`, Cinza `#A0A0A0` e Rosa `#FF2D78`)
//! com renderizacao GPU em alta definicao para logo, background personalizavel e `/creator`.

use eframe::egui::text::{LayoutJob, TextFormat};
use eframe::egui::{
    self, Color32, ColorImage, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame,
    IconData, Key, Margin, Mesh, Pos2, Rect, RichText, ScrollArea, Stroke, TextEdit, TextureHandle,
    TextureOptions, Ui, Vec2,
};
use egui_extras::{Size, StripBuilder};
use ketamin_core::{
    branding::{self, SemaphoreState},
    hygiene::{format_bytes_human, CleanerCategoryId, CleanerItemStatus, CleanerRunReport},
    i18n::{self, Lang},
    plain,
    snapshot::{Feature, KillSwitchView, StatusSnapshot, VpnView},
    Mode, Status,
};
use ketamin_protocol::{Command, Payload};
use ketamin_tui::{
    autocomplete_command_in,
    background::{
        find_default_background_in_dir, list_available_backgrounds, load_ui_config,
        resolve_background_file, resolve_project_root, save_ui_config, LocalUiConfig,
        DEFAULT_BG_BRIGHTNESS, MAX_BG_BRIGHTNESS, MAX_BG_IMAGE_BYTES, MAX_BG_IMAGE_DIM,
        MIN_BG_BRIGHTNESS, SUPPORTED_EXTENSIONS,
    },
    creator::{
        read_regular_file_bounded, resolve_creator_image_path, CreatorImageError,
        MAX_CREATOR_IMAGE_BYTES, MAX_CREATOR_IMAGE_DIM,
    },
    default_reports_dir, export_security_bulletin_to_dir, format_duration, format_feature_line_in,
    format_kill_switch_line_in, format_vpn_line_in, format_vpn_snapshot_line_in,
    local_fallback_snapshot, parse_browser_event, route_summary_in, BrowserStreamEvent,
};
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    process::Command as Process,
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

/// Paleta oficial monocromatica glass (Hyprland / Waybar / Neofetch) de alto contraste.
pub const GUI_BLACK: Color32 = Color32::from_rgb(0x05, 0x05, 0x05);
pub const GUI_PANEL_FILL: Color32 = Color32::from_rgba_premultiplied(6, 6, 6, 189);
pub const GUI_WAYBAR_FILL: Color32 = Color32::from_rgba_premultiplied(9, 9, 9, 217);
pub const GUI_BORDER_DARK: Color32 = Color32::from_rgba_premultiplied(41, 41, 41, 41);
pub const GUI_WHITE: Color32 = Color32::from_rgb(0xFF, 0xFF, 0xFF);
pub const GUI_LIGHT_GRAY: Color32 = Color32::from_rgb(0xD4, 0xD4, 0xD4);
pub const GUI_GRAY: Color32 = Color32::from_rgb(0x73, 0x73, 0x73);
pub const GUI_DARK: Color32 = Color32::from_rgb(0x11, 0x11, 0x11);
pub const GUI_PINK: Color32 = GUI_WHITE;
pub const GUI_RED: Color32 = GUI_WHITE;
pub const GUI_YELLOW: Color32 = GUI_LIGHT_GRAY;
pub const GUI_GREEN: Color32 = GUI_WHITE;

const MAX_FONT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_COMMAND_HISTORY: usize = 100;
/// Tamanho de fonte do corpo dos paineis (mono nitida, sem reducao excessiva).
const BODY_SIZE: f32 = 12.5;
/// Tamanho de fonte dos titulos de painel.
const TITLE_SIZE: f32 = 13.5;
/// Margem vertical total (margens internas + bordas) de `cmd_panel_frame`.
const PANEL_V_OVERHEAD: f32 = 16.0;
/// Altura minima da linha inferior (Monitor + Terminal) antes de ativar rolagem vertical.
const MIN_ROW2_HEIGHT: f32 = 184.0;
/// Espacamento (gaps) estilo tiling window manager entre paineis.
const PANEL_GAP: f32 = 12.0;

/// Eventos assincronos recebidos pela GUI a partir do servico IPC, watch de rede e navegadores.
#[allow(clippy::large_enum_variant)]
pub enum GuiMessage {
    Updated(Box<Status>, Box<StatusSnapshot>, String),
    ServiceReply(Payload),
    Note(String),
    Activity(String),
    NetworkChanged,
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
    CleanerFinished(CleanerRunReport),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuiTab {
    Main,
    Cleaner,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingAction {
    Firefox,
    Tor,
    Cleaner,
    SessionCleanup,
}

/// Perfil alvo para a acao "Navegar" na Central Grafica.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavigateTarget {
    FirefoxCasual,
    FirefoxFortaleza,
    Tor,
}

impl NavigateTarget {
    pub const fn from_mode(mode: Mode) -> Self {
        match mode {
            Mode::Reduced => Self::FirefoxCasual,
            Mode::Strict => Self::FirefoxFortaleza,
            Mode::Tor => Self::Tor,
        }
    }

    pub const fn session_arg(self) -> &'static str {
        match self {
            Self::FirefoxCasual => "firefox-casual",
            Self::FirefoxFortaleza => "firefox-fortaleza",
            Self::Tor => "tor",
        }
    }

    pub const fn mode(self) -> Mode {
        match self {
            Self::FirefoxCasual => Mode::Reduced,
            Self::FirefoxFortaleza => Mode::Strict,
            Self::Tor => Mode::Tor,
        }
    }
}

/// Modo operacional selecionavel no painel inferior esquerdo de inicializacao.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchPreset {
    ReducedTracking,
    Fortress,
    Ghost,
    ShieldOnly,
}

impl LaunchPreset {
    pub const ALL: [Self; 4] = [
        Self::ReducedTracking,
        Self::Fortress,
        Self::Ghost,
        Self::ShieldOnly,
    ];

    pub const fn mode(self) -> Mode {
        match self {
            Self::ReducedTracking => Mode::Reduced,
            Self::Fortress | Self::ShieldOnly => Mode::Strict,
            Self::Ghost => Mode::Tor,
        }
    }

    pub const fn navigate_target(self) -> Option<NavigateTarget> {
        match self {
            Self::ReducedTracking => Some(NavigateTarget::FirefoxCasual),
            Self::Fortress => Some(NavigateTarget::FirefoxFortaleza),
            Self::Ghost => Some(NavigateTarget::Tor),
            Self::ShieldOnly => None,
        }
    }

    pub const fn title_key(self) -> &'static str {
        match self {
            Self::ReducedTracking => "launch_mode_reduced_title",
            Self::Fortress => "launch_mode_fortress_title",
            Self::Ghost => "launch_mode_ghost_title",
            Self::ShieldOnly => "launch_mode_shield_title",
        }
    }

    pub const fn desc_key(self) -> &'static str {
        match self {
            Self::ReducedTracking => "launch_mode_reduced_desc",
            Self::Fortress => "launch_mode_fortress_desc",
            Self::Ghost => "launch_mode_ghost_desc",
            Self::ShieldOnly => "launch_mode_shield_desc",
        }
    }
}

const GUI_QUICK_ACTIONS_EN: &[(&str, &str)] = &[
    ("/activate", "menu_killswitch"),
    ("/undo", "menu_undo"),
    ("/clean", "menu_cleaner"),
    ("/panic", "menu_panic"),
    ("/help", "menu_help"),
];

const GUI_QUICK_ACTIONS_PT: &[(&str, &str)] = &[
    ("/ativar", "menu_killswitch"),
    ("/desfazer", "menu_undo"),
    ("/limpar", "menu_cleaner"),
    ("/panico", "menu_panic"),
    ("/help", "menu_help"),
];

pub fn gui_quick_actions(lang: Lang) -> &'static [(&'static str, &'static str)] {
    match lang {
        Lang::En => GUI_QUICK_ACTIONS_EN,
        Lang::PtBr => GUI_QUICK_ACTIONS_PT,
    }
}

/// Filtra linhas tecnicas internas do protocolo de sessao (`KETAMIN_SESSION...`)
/// para que nao aparecam como texto bruto em Atividade local.
pub fn is_internal_session_stream_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with("KETAMIN_SESSION\t") || trimmed.starts_with("KETAMIN_SESSIONPREF")
}

/// Portaria local da GUI: verifica se VPN e Corta-rede atendem as travas antes de abrir navegador.
pub fn check_navigate_admission(snapshot: &StatusSnapshot) -> Result<(), &'static str> {
    if snapshot.panic_hold {
        return Err("gui_note_navigate_blocked_panic");
    }
    if !matches!(snapshot.vpn, VpnView::Connected { .. }) {
        return Err("gui_note_navigate_blocked_vpn");
    }
    if snapshot.kill_switch != KillSwitchView::Armed {
        return Err("gui_note_navigate_blocked_ks");
    }
    Ok(())
}

/// Decodifica bytes `.png`, `.jpg`/`.jpeg` ou `.webp` para `egui::ColorImage` em resolucao nativa.
pub fn decode_rgba_image_from_bytes(
    bytes: &[u8],
    max_bytes: u64,
    max_dim: u32,
) -> Result<ColorImage, CreatorImageError> {
    if bytes.is_empty() {
        return Err(CreatorImageError::Invalid("arquivo vazio"));
    }
    if bytes.len() as u64 > max_bytes {
        return Err(CreatorImageError::TooLargeBytes(bytes.len() as u64));
    }
    let dyn_img = image::load_from_memory(bytes)
        .map_err(|_| CreatorImageError::Invalid("formato de imagem invalido ou corrompido"))?;
    let w = dyn_img.width();
    let h = dyn_img.height();
    if w == 0 || h == 0 || w > max_dim || h > max_dim {
        return Err(CreatorImageError::TooLargeDimensions(w, h));
    }
    let rgba = dyn_img.into_rgba8();
    Ok(ColorImage::from_rgba_unmultiplied(
        [w as usize, h as usize],
        rgba.as_raw(),
    ))
}

/// Le somente-leitura e decodifica um arquivo de imagem regular respeitando extensoes, limites
/// de bytes/dimensoes e bloqueando symlinks/reparse points.
pub fn load_rgba_image_from_path(
    path: &Path,
    max_bytes: u64,
    max_dim: u32,
    allowed_exts: &[&str],
) -> Result<ColorImage, CreatorImageError> {
    let ext_ok = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|ext| {
            let lower = ext.to_ascii_lowercase();
            allowed_exts.iter().any(|allowed| *allowed == lower)
        })
        .unwrap_or(false);
    if !ext_ok {
        return Err(CreatorImageError::Invalid(
            "extensao de imagem nao suportada",
        ));
    }
    let bytes = read_regular_file_bounded(path, max_bytes)?;
    decode_rgba_image_from_bytes(&bytes, max_bytes, max_dim)
}

const EXPECTED_BROWSER_ARTIFACTS: &[&str] = &[
    r"browsers\firefox\firefox.exe",
    r"browsers\firefox\ketamin-firefox-manifest.json",
    r"browsers\tor\Browser\firefox.exe",
    r"browsers\tor\Browser\TorBrowser\Tor\tor.exe",
    r"browsers\tor\ketamin-tor-manifest.json",
];

/// Retorna quais artefatos portateis de `browsers\` ainda estao ausentes na raiz informada.
pub fn missing_browser_artifacts(project_root: &Path) -> Vec<&'static str> {
    EXPECTED_BROWSER_ARTIFACTS
        .iter()
        .copied()
        .filter(|rel| {
            let mut p = project_root.to_path_buf();
            for part in rel.split('\\') {
                p.push(part);
            }
            !p.is_file()
        })
        .collect()
}

/// Detecta mensagens de recusa/erro ligadas a ausencia de navegadores em `browsers\`.
pub fn reason_indicates_missing_browser(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("nenhum navegador")
        || lower.contains(r"\browsers")
        || lower.contains("browsers\\")
        || lower.contains("nao encontrado")
        || lower.contains("not found")
        || lower.contains("no embedded")
}

fn load_window_icon_from_branding() -> Option<IconData> {
    let img = decode_rgba_image_from_bytes(
        branding::LOGO_128_PNG,
        MAX_CREATOR_IMAGE_BYTES,
        MAX_CREATOR_IMAGE_DIM,
    )
    .ok()?;
    let width = u32::try_from(img.size[0]).ok()?;
    let height = u32::try_from(img.size[1]).ok()?;
    let rgba = img.as_raw().to_vec();
    Some(IconData {
        rgba,
        width,
        height,
    })
}

fn load_windows_mono_font_bytes() -> Option<Vec<u8>> {
    let windir = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)?;
    let fonts_dir = windir.join("Fonts");
    for candidate in ["CascadiaMono.ttf", "cascadiamono.ttf", "consola.ttf"] {
        let path = fonts_dir.join(candidate);
        if let Ok(bytes) = read_regular_file_bounded(&path, MAX_FONT_BYTES) {
            return Some(bytes);
        }
    }
    None
}

/// Configura tipografia monoespacada nitida e o tema escuro CMD (Preto, Branco e Rosa).
pub fn configure_cmd_fonts_and_visuals(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    if let Some(mono_bytes) = load_windows_mono_font_bytes() {
        fonts.font_data.insert(
            "cmd_mono".into(),
            Arc::new(FontData::from_owned(mono_bytes)),
        );
        if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
            family.insert(0, "cmd_mono".into());
        }
        if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
            family.insert(0, "cmd_mono".into());
        }
    }
    ctx.set_fonts(fonts);

    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = GUI_BLACK;
    visuals.panel_fill = GUI_BLACK;
    visuals.extreme_bg_color = GUI_BLACK;
    visuals.faint_bg_color = Color32::from_rgba_unmultiplied(16, 16, 20, 200);
    visuals.window_stroke = Stroke::new(1.0, GUI_BORDER_DARK);
    visuals.window_corner_radius = CornerRadius::same(2);
    visuals.widgets.noninteractive.bg_fill = GUI_PANEL_FILL;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, GUI_BORDER_DARK);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, GUI_WHITE);
    visuals.widgets.inactive.bg_fill = Color32::from_rgba_unmultiplied(12, 12, 16, 220);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, GUI_BORDER_DARK);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, GUI_WHITE);
    visuals.widgets.hovered.bg_fill = Color32::from_rgba_unmultiplied(32, 32, 36, 220);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, GUI_PINK);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, GUI_WHITE);
    visuals.widgets.active.bg_fill = Color32::from_rgba_unmultiplied(48, 48, 52, 235);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, GUI_PINK);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, GUI_WHITE);
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(229, 229, 229, 60);
    visuals.selection.stroke = Stroke::new(1.0, GUI_PINK);
    ctx.set_visuals(visuals);
}

const EMBEDDED_DEFAULT_BG_PNG: &[u8] = include_bytes!("../../../assets/backgrounds/default.png");
const EMBEDDED_CREATOR_PNG: &[u8] = include_bytes!("../../../assets/creator/creator.png");

fn embedded_bg_fallback() -> Option<ColorImage> {
    decode_rgba_image_from_bytes(
        EMBEDDED_DEFAULT_BG_PNG,
        MAX_BG_IMAGE_BYTES,
        MAX_BG_IMAGE_DIM,
    )
    .ok()
}

fn load_branding_ketamin_image() -> Option<ColorImage> {
    let mut roots = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            roots.push(exe_dir.to_path_buf());
            for ancestor in exe_dir.ancestors().skip(1).take(3) {
                roots.push(ancestor.to_path_buf());
            }
        }
    }
    if let Some(root) = resolve_project_root() {
        roots.push(root);
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd);
    }
    roots.push(PathBuf::from(r"D:\kproject"));

    let rel_candidates = [
        "ketamin.png",
        "ketamin-logo-256.png",
        "ketamin-logo-128.png",
        "ketamin.ico",
    ];
    for root in roots {
        let dir = root.join("assets").join("branding");
        for name in rel_candidates {
            let path = dir.join(name);
            if let Ok(bytes) = read_regular_file_bounded(&path, MAX_CREATOR_IMAGE_BYTES) {
                if let Ok(img) = decode_rgba_image_from_bytes(
                    &bytes,
                    MAX_CREATOR_IMAGE_BYTES,
                    MAX_CREATOR_IMAGE_DIM,
                ) {
                    return Some(img);
                }
            }
        }
    }

    decode_rgba_image_from_bytes(
        branding::LOGO_256_PNG,
        MAX_CREATOR_IMAGE_BYTES,
        MAX_CREATOR_IMAGE_DIM,
    )
    .ok()
}

/// Traduz `key` em `lang` substituindo marcadores `{nome}` pelos valores informados.
pub fn trf(lang: Lang, key: &'static str, pairs: &[(&str, String)]) -> String {
    let mut text = i18n::t(lang, key).to_string();
    for (name, value) in pairs {
        text = text.replace(&format!("{{{name}}}"), value);
    }
    text
}

/// Estado completo da interface grafica nativa do Ketamin Project.
pub struct GuiApp {
    pub lang: Lang,
    pub mode: Mode,
    pub selected: usize,
    pub input: String,
    pub status: Option<Status>,
    pub snapshot: StatusSnapshot,
    pub pending_service_command: Option<Command>,
    pub transport: String,
    pub log: VecDeque<String>,
    pub confirmation: Option<PendingAction>,
    pub launch_preset: LaunchPreset,
    pending_navigate_after_activate: Option<NavigateTarget>,
    pub busy: bool,
    pub dirty: bool,
    pub watching: bool,
    pub should_exit: bool,
    pub command_history: Vec<String>,
    pub history_cursor: Option<usize>,
    pub active_tab: GuiTab,
    pub cleaner_selected: Vec<bool>,
    pub cleaner_running: bool,
    pub cleaner_report: Option<CleanerRunReport>,
    history_draft: String,
    session_browser: String,
    session_state: String,
    session_pid: String,
    session_version: String,
    session_prefs: String,
    session_started: Option<Instant>,
    session_elapsed_secs: Option<u64>,
    pub bg_enabled: bool,
    pub bg_filename: Option<String>,
    pub bg_brightness: u8,
    pub bg_image: Option<ColorImage>,
    pub bg_root_dir: Option<PathBuf>,
    bg_texture: Option<TextureHandle>,
    bg_texture_dirty: bool,
    logo_image: Option<ColorImage>,
    logo_texture: Option<TextureHandle>,
    pub creator_open: bool,
    pub creator_image: Option<ColorImage>,
    creator_texture: Option<TextureHandle>,
    creator_texture_dirty: bool,
    focus_input: bool,
    pub intro_started: Option<Instant>,
    intro_art: Option<Vec<Vec<(char, u8)>>>,
    /// Altura comum da primeira linha (Neofetch + Sessao/Acoes), medida no quadro anterior.
    row1_h: f32,
    size_adjusted: bool,
    input_blocked: bool,
    /// Retangulo do painel Atividade local no ultimo quadro (usado por testes de layout).
    pub log_panel_rect: Rect,
    pub launch_modes_rect: Rect,
    sender: mpsc::Sender<GuiMessage>,
    receiver: mpsc::Receiver<GuiMessage>,
    egui_ctx: Option<egui::Context>,
    #[cfg(windows)]
    _network_watch: Option<ketamin_windows::watch::NetworkWatch>,
}

impl GuiApp {
    /// Cria a instancia pura em memoria para testes unitarios ou inicializacao grafica.
    pub fn with_lang(lang: Lang) -> Self {
        let (sender, receiver) = mpsc::channel();
        let logo_image = load_branding_ketamin_image();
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
            launch_preset: LaunchPreset::ReducedTracking,
            pending_navigate_after_activate: None,
            busy: false,
            dirty: false,
            watching: false,
            should_exit: false,
            command_history: Vec::new(),
            history_cursor: None,
            active_tab: GuiTab::Main,
            cleaner_selected: vec![true; CleanerCategoryId::ALL.len()],
            cleaner_running: false,
            cleaner_report: None,
            history_draft: String::new(),
            session_browser: i18n::t(lang, "session_none").into(),
            session_state: i18n::t(lang, "session_state_inactive").into(),
            session_pid: i18n::t(lang, "session_none").into(),
            session_version: i18n::t(lang, "state_not_verified").into(),
            session_prefs: i18n::t(lang, "state_not_verified").into(),
            session_started: None,
            session_elapsed_secs: None,
            bg_enabled: true,
            bg_filename: None,
            bg_brightness: DEFAULT_BG_BRIGHTNESS,
            bg_image: embedded_bg_fallback(),
            bg_root_dir: None,
            bg_texture: None,
            bg_texture_dirty: true,
            logo_image,
            logo_texture: None,
            creator_open: false,
            creator_image: None,
            creator_texture: None,
            creator_texture_dirty: false,
            focus_input: true,
            intro_started: None,
            intro_art: None,
            row1_h: 170.0,
            size_adjusted: false,
            input_blocked: false,
            log_panel_rect: Rect::NOTHING,
            launch_modes_rect: Rect::NOTHING,
            sender,
            receiver,
            egui_ctx: None,
            #[cfg(windows)]
            _network_watch: None,
        }
    }

    fn boot_graphical(cc: &eframe::CreationContext<'_>) -> Self {
        configure_cmd_fonts_and_visuals(&cc.egui_ctx);
        egui_extras::install_image_loaders(&cc.egui_ctx);

        let mut app = Self::with_lang(Lang::detect_default());
        app.start_intro();
        app.egui_ctx = Some(cc.egui_ctx.clone());
        if let Some(root_dir) = resolve_project_root() {
            let missing = missing_browser_artifacts(&root_dir);
            if !missing.is_empty() {
                app.note(trf(
                    app.lang,
                    "gui_note_missing_browsers_startup",
                    &[("missing", missing.join(", "))],
                ));
            }
            app.load_runtime_background(root_dir);
        }

        #[cfg(windows)]
        {
            match ketamin_windows::watch::NetworkWatch::subscribe(false) {
                Ok((watch, events)) => {
                    app.watching = true;
                    let tx = app.sender.clone();
                    let ctx = cc.egui_ctx.clone();
                    std::thread::spawn(move || {
                        while events.recv().is_ok() {
                            std::thread::sleep(Duration::from_millis(250));
                            let _ = events.try_recv();
                            if tx.send(GuiMessage::NetworkChanged).is_err() {
                                break;
                            }
                            ctx.request_repaint();
                        }
                    });
                    app._network_watch = Some(watch);
                }
                Err(error) => {
                    app.note(trf(
                        app.lang,
                        "gui_note_notify_unavailable",
                        &[("error", error.to_string())],
                    ));
                }
            }
        }

        app.request_status_refresh();
        app
    }

    pub fn note(&mut self, value: impl Into<String>) {
        let value = value.into();
        for line in value.lines() {
            if self.log.len() >= 120 {
                self.log.pop_front();
            }
            self.log.push_back(plain(line));
        }
    }

    /// Carrega configuracao local (`.ketamin-ui.json`) e textura HD em `assets\backgrounds\`.
    pub fn load_runtime_background(&mut self, root_dir: PathBuf) {
        let cfg = load_ui_config(&root_dir);
        let bg_dir = root_dir.join("assets").join("backgrounds");
        self.bg_root_dir = Some(root_dir);
        self.bg_enabled = cfg.bg_enabled;
        self.bg_brightness = cfg.bg_brightness;

        if !cfg.bg_enabled {
            self.bg_filename = cfg.bg_file;
            self.bg_image = None;
            self.bg_texture_dirty = true;
            return;
        }

        let loaded = cfg
            .bg_file
            .as_deref()
            .and_then(|name| resolve_background_file(&bg_dir, name))
            .and_then(|(name, path)| {
                load_rgba_image_from_path(
                    &path,
                    MAX_BG_IMAGE_BYTES,
                    MAX_BG_IMAGE_DIM,
                    SUPPORTED_EXTENSIONS,
                )
                .ok()
                .map(|img| (name, img))
            })
            .or_else(|| {
                find_default_background_in_dir(&bg_dir).and_then(|name| {
                    let path = bg_dir.join(&name);
                    load_rgba_image_from_path(
                        &path,
                        MAX_BG_IMAGE_BYTES,
                        MAX_BG_IMAGE_DIM,
                        SUPPORTED_EXTENSIONS,
                    )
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
                self.bg_image = embedded_bg_fallback();
            }
        }
        self.bg_texture_dirty = true;
    }

    fn save_bg_prefs(&self) {
        if let Some(root) = &self.bg_root_dir {
            let _ = save_ui_config(
                root,
                &LocalUiConfig {
                    bg_enabled: self.bg_enabled,
                    bg_file: self.bg_filename.clone(),
                    bg_brightness: self.bg_brightness,
                },
            );
        }
    }

    fn restore_bg_image_or_fallback(&self) -> Option<ColorImage> {
        if let (Some(root), Some(name)) = (&self.bg_root_dir, &self.bg_filename) {
            let bg_dir = root.join("assets").join("backgrounds");
            if let Some((_, path)) = resolve_background_file(&bg_dir, name) {
                if let Ok(img) = load_rgba_image_from_path(
                    &path,
                    MAX_BG_IMAGE_BYTES,
                    MAX_BG_IMAGE_DIM,
                    SUPPORTED_EXTENSIONS,
                ) {
                    return Some(img);
                }
            }
        }
        embedded_bg_fallback()
    }

    /// Navega para o comando anterior no historico (Seta para cima).
    pub fn history_up(&mut self) {
        if self.command_history.is_empty() {
            return;
        }
        match self.history_cursor {
            None => {
                self.history_draft = self.input.clone();
                let last = self.command_history.len() - 1;
                self.history_cursor = Some(last);
                self.input = self.command_history[last].clone();
            }
            Some(idx) if idx > 0 => {
                let next = idx - 1;
                self.history_cursor = Some(next);
                self.input = self.command_history[next].clone();
            }
            Some(_) => {}
        }
    }

    /// Navega para o proximo comando no historico (Seta para baixo).
    pub fn history_down(&mut self) {
        let Some(idx) = self.history_cursor else {
            return;
        };
        if idx + 1 < self.command_history.len() {
            let next = idx + 1;
            self.history_cursor = Some(next);
            self.input = self.command_history[next].clone();
        } else {
            self.history_cursor = None;
            self.input = std::mem::take(&mut self.history_draft);
        }
    }

    /// Completa o comando atual com `Tab`.
    pub fn autocomplete(&mut self) -> bool {
        if let Some(cmd) = autocomplete_command_in(self.lang, &self.input) {
            self.input = cmd.to_string();
            return true;
        }
        false
    }

    /// Submete o comando digitado (ou o item selecionado se vazio), registrando no historico.
    pub fn submit_input(&mut self) {
        let items = gui_quick_actions(self.lang);
        let command = if self.input.trim().is_empty() {
            items[self.selected.min(items.len() - 1)].0.to_string()
        } else {
            let typed = std::mem::take(&mut self.input);
            let trimmed = typed.trim().to_string();
            if !trimmed.is_empty()
                && self
                    .command_history
                    .last()
                    .map(|last| last != &trimmed)
                    .unwrap_or(true)
            {
                if self.command_history.len() >= MAX_COMMAND_HISTORY {
                    self.command_history.remove(0);
                }
                self.command_history.push(trimmed.clone());
            }
            trimmed
        };
        self.history_cursor = None;
        self.history_draft.clear();
        self.run_command_string(&command);
    }

    /// Executa um comando e envia eventual requisicao ao servico local em background.
    pub fn run_command_string(&mut self, command: &str) {
        self.note(format!("> {command}"));
        if !self.execute_command(command) {
            self.should_exit = true;
            return;
        }
        if let Some(svc_cmd) = self.pending_service_command.take() {
            self.send_service_command(svc_cmd);
        }
    }

    /// Interpreta e aplica o comando localmente na interface grafica.
    pub fn execute_command(&mut self, command: &str) -> bool {
        let lang = self.lang;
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
            self.handle_bg_command(arg);
            return true;
        }

        match trimmed {
            "/sair" | "/exit" => {
                self.should_exit = true;
                return false;
            }
            "/idioma" | "/language" | "/lang" => {
                self.lang = self.lang.toggle();
                let new_lang = self.lang;
                if self.session_pid == "nenhum" || self.session_pid == "none" {
                    self.session_pid = i18n::t(new_lang, "session_none").into();
                }
                if self.session_browser == "nenhum" || self.session_browser == "none" {
                    self.session_browser = i18n::t(new_lang, "session_none").into();
                }
                if self.session_state == "INATIVA" || self.session_state == "INACTIVE" {
                    self.session_state = i18n::t(new_lang, "session_state_inactive").into();
                }
                self.note(i18n::t(new_lang, "note_lang_switched"));
            }
            "/firefox" | "ketamin firefox" => {
                self.confirmation = Some(PendingAction::Firefox);
                self.note(i18n::t(lang, "note_firefox_prompt"));
            }
            "/tor" | "tor start" => {
                self.confirmation = Some(PendingAction::Tor);
                self.note(i18n::t(lang, "note_tor_prompt"));
            }
            "/limpar-sessao" => {
                self.confirmation = Some(PendingAction::SessionCleanup);
                self.note(i18n::t(lang, "note_cleanup_prompt"));
            }
            "/modo" => {
                self.mode = self.mode.next();
                self.note(format!(
                    "{} {}. {}",
                    i18n::t(lang, "note_mode_selected_prefix"),
                    self.mode.label_in(lang),
                    i18n::t(lang, "note_mode_not_activated_suffix")
                ));
            }
            "/status" | "/auditar" => {
                if !self.busy {
                    self.request_status_refresh();
                }
            }
            "ketamin start" | "/iniciar" | "/ativar" | "/activate" => {
                let plan = ketamin_core::plan_in(self.mode, lang);
                self.note(trf(
                    lang,
                    "gui_note_dry_run_diff",
                    &[
                        ("mutations", plan.mutations.len().to_string()),
                        ("intended", plan.intended.len().to_string()),
                        ("catalog", plan.catalog_version.to_string()),
                    ],
                ));
                for item in plan.intended {
                    self.note(format!(
                        "{} {item}",
                        i18n::t(lang, "gui_note_intended_prefix")
                    ));
                }
                for step in plan.recovery.into_iter().take(2) {
                    self.note(format!(
                        "{} {step}",
                        i18n::t(lang, "gui_note_recovery_prefix")
                    ));
                }
                self.note(format!(
                    "{} ({} {})...",
                    i18n::t(lang, "note_activate_request_prefix"),
                    i18n::t(lang, "gui_note_mode_word"),
                    self.mode.label_in(lang)
                ));
                self.pending_service_command = Some(Command::Activate { mode: self.mode });
            }
            "/desfazer" | "/undo" => {
                self.note(i18n::t(lang, "note_undo_request"));
                self.pending_service_command = Some(Command::Undo {});
            }
            "/panico" | "/panic" => {
                self.note(i18n::t(lang, "note_panic_request"));
                self.pending_service_command = Some(Command::Panic {});
            }
            "/raio-x" => self.note_network_xray(),
            "/navegar" => {
                let target = NavigateTarget::from_mode(self.mode);
                self.trigger_navigate(target);
            }
            "/boletim" => self.export_html_bulletin_to(&default_reports_dir()),
            "/limpar" | "/clean" | "ketamin wipe" => {
                self.active_tab = GuiTab::Cleaner;
            }
            "/creator" => {
                self.creator_image = resolve_creator_image_path()
                    .and_then(|path| {
                        load_rgba_image_from_path(
                            &path,
                            MAX_CREATOR_IMAGE_BYTES,
                            MAX_CREATOR_IMAGE_DIM,
                            &["png"],
                        )
                        .ok()
                    })
                    .or_else(|| {
                        decode_rgba_image_from_bytes(
                            EMBEDDED_CREATOR_PNG,
                            MAX_CREATOR_IMAGE_BYTES,
                            MAX_CREATOR_IMAGE_DIM,
                        )
                        .ok()
                    });
                self.creator_texture_dirty = true;
                self.creator_open = true;
            }
            "/intro" | "/boot" => {
                self.start_intro();
                self.note(i18n::t(lang, "intro_restarted"));
            }
            "/explicar" | "/ajuda" | "/help" => {
                self.note(i18n::t(lang, "help_header"));
                self.note(i18n::t(lang, "help_quickstart_title"));
                self.note(i18n::t(lang, "help_quickstart_steps"));
                self.note(i18n::t(lang, "help_cat_network"));
                self.note(i18n::t(lang, "help_cat_browsers"));
                self.note(i18n::t(lang, "help_cat_system"));
                self.note(i18n::t(lang, "help_shortcuts"));
            }
            _ => self.note(i18n::t(lang, "note_unknown_command")),
        }
        true
    }

    fn note_network_xray(&mut self) {
        let lang = self.lang;
        self.note(i18n::t(lang, "gui_xray_header"));
        if let Some(status) = &self.status {
            let state = match status.host.network.ras_active_connections {
                Some(count) => trf(lang, "gui_xray_ras_count", &[("count", count.to_string())]),
                None => trf(
                    lang,
                    "gui_xray_ras_unavailable",
                    &[(
                        "error",
                        format!("{:?}", status.host.network.ras_query_error),
                    )],
                ),
            };
            let mut details = vec![trf(lang, "gui_xray_ras_line", &[("state", state)])];
            let entries: Vec<String> = status
                .host
                .adapters
                .iter()
                .map(|a| {
                    format!(
                        "#{} {} | {} | {}",
                        a.index,
                        if a.up {
                            i18n::t(lang, "gui_xray_adapter_up")
                        } else {
                            i18n::t(lang, "gui_xray_adapter_down")
                        },
                        a.name,
                        a.kind.label()
                    )
                })
                .collect();
            for candidate in status
                .host
                .adapters
                .iter()
                .filter(|adapter| adapter.kind.candidate())
            {
                let used = if status
                    .host
                    .network
                    .candidate_luids
                    .contains(&candidate.luid)
                {
                    i18n::t(lang, "gui_word_yes")
                } else {
                    i18n::t(lang, "gui_word_no")
                };
                details.push(trf(
                    lang,
                    "gui_xray_candidate",
                    &[
                        ("luid", candidate.luid.to_string()),
                        ("name", candidate.name.clone()),
                        ("kind", format!("{:?}", candidate.kind)),
                        ("used", used.to_string()),
                    ],
                ));
            }
            let mut routes = vec![trf(
                lang,
                "gui_xray_routes",
                &[(
                    "assessment",
                    status.host.network.assessment.label().to_string(),
                )],
            )];
            for route in &status.host.network.routes {
                let via = route
                    .interface_luid
                    .and_then(|id| status.host.adapters.iter().find(|a| a.luid == id))
                    .map(|a| a.name.clone())
                    .unwrap_or_else(|| match route.error {
                        Some(code) => trf(
                            lang,
                            "gui_xray_route_unavailable",
                            &[("code", code.to_string())],
                        ),
                        None => i18n::t(lang, "gui_xray_iface_not_found").to_string(),
                    });
                routes.push(format!("{} -> {}", route.destination, via));
            }
            if entries.is_empty() {
                details.push(i18n::t(lang, "gui_xray_no_interfaces").to_string());
            }
            details.extend(entries);
            details.extend(routes);
            for detail in details {
                self.note(detail);
            }
        }
        self.note(i18n::t(lang, "gui_xray_footer_1"));
        self.note(i18n::t(lang, "gui_xray_footer_2"));
    }

    fn handle_bg_command(&mut self, arg: &str) {
        let lang = self.lang;
        let bg_dir = self
            .bg_root_dir
            .as_ref()
            .map(|root| root.join("assets").join("backgrounds"));

        if arg.is_empty() {
            let available = bg_dir
                .as_ref()
                .map(|dir| list_available_backgrounds(dir))
                .unwrap_or_default();
            if available.is_empty() {
                self.bg_enabled = true;
                self.bg_filename = None;
                self.bg_image = embedded_bg_fallback();
                self.bg_texture_dirty = true;
                self.save_bg_prefs();
                self.note(i18n::t(lang, "bg_note_empty_dir"));
                return;
            }
            self.note(i18n::t(lang, "bg_note_list_header"));
            self.note(available.join(", "));

            let next_idx = match &self.bg_filename {
                Some(curr) => available
                    .iter()
                    .position(|name| name.eq_ignore_ascii_case(curr))
                    .map(|i| (i + 1) % available.len())
                    .unwrap_or(0),
                None => 0,
            };
            let next_name = available[next_idx].clone();
            if let Some(dir) = &bg_dir {
                match load_rgba_image_from_path(
                    &dir.join(&next_name),
                    MAX_BG_IMAGE_BYTES,
                    MAX_BG_IMAGE_DIM,
                    SUPPORTED_EXTENSIONS,
                ) {
                    Ok(img) => {
                        self.bg_enabled = true;
                        self.bg_filename = Some(next_name.clone());
                        self.bg_image = Some(img);
                        self.bg_texture_dirty = true;
                        self.save_bg_prefs();
                        self.note(format!(
                            "{} {next_name}",
                            i18n::t(lang, "bg_note_applied_prefix")
                        ));
                    }
                    Err(_) => {
                        self.note(format!(
                            "{} {next_name}",
                            i18n::t(lang, "bg_note_not_found_prefix")
                        ));
                    }
                }
            }
            return;
        }

        if matches!(arg.to_ascii_lowercase().as_str(), "off" | "limpo" | "clean") {
            self.bg_enabled = false;
            self.save_bg_prefs();
            self.note(i18n::t(lang, "bg_note_disabled"));
            return;
        }

        let mut parts = arg.split_whitespace();
        let first = parts.next().unwrap_or("");
        if first.eq_ignore_ascii_case("brilho") || first.eq_ignore_ascii_case("brightness") {
            let level = parts
                .next()
                .filter(|_| parts.next().is_none())
                .and_then(|s| s.trim_end_matches('%').parse::<u8>().ok())
                .filter(|v| (MIN_BG_BRIGHTNESS..=MAX_BG_BRIGHTNESS).contains(v));
            if let Some(val) = level {
                self.bg_brightness = val;
                self.bg_enabled = true;
                if self.bg_image.is_none() {
                    self.bg_image = self.restore_bg_image_or_fallback();
                    self.bg_texture_dirty = true;
                }
                self.save_bg_prefs();
                self.note(format!(
                    "{} {val}%",
                    i18n::t(lang, "bg_note_brightness_prefix")
                ));
            } else {
                self.note(i18n::t(lang, "bg_note_brightness_invalid"));
            }
            return;
        }

        let loaded = bg_dir
            .as_ref()
            .and_then(|dir| resolve_background_file(dir, arg))
            .and_then(|(name, path)| {
                load_rgba_image_from_path(
                    &path,
                    MAX_BG_IMAGE_BYTES,
                    MAX_BG_IMAGE_DIM,
                    SUPPORTED_EXTENSIONS,
                )
                .ok()
                .map(|img| (name, img))
            });
        match loaded {
            Some((name, img)) => {
                self.bg_enabled = true;
                self.bg_filename = Some(name.clone());
                self.bg_image = Some(img);
                self.bg_texture_dirty = true;
                self.save_bg_prefs();
                self.note(format!(
                    "{} {name}",
                    i18n::t(lang, "bg_note_applied_prefix")
                ));
            }
            None => {
                self.note(format!(
                    "{} {}",
                    i18n::t(lang, "bg_note_not_found_prefix"),
                    plain(arg)
                ));
            }
        }
    }

    pub fn apply_service_payload(&mut self, payload: Payload) {
        let lang = self.lang;
        match payload {
            Payload::Snapshot(snapshot) => {
                let (ks_text, _) = format_kill_switch_line_in(lang, &snapshot);
                let (vpn_text, _) = format_vpn_line_in(lang, &snapshot.vpn);
                self.note(format!(
                    "{} {ks_text} | VPN: {vpn_text}",
                    i18n::t(lang, "note_service_prefix")
                ));
                if !snapshot.kill_switch_note.is_empty() {
                    self.note(format!(
                        "{} {}",
                        i18n::t(lang, "note_model_prefix"),
                        snapshot.kill_switch_note
                    ));
                }
                self.snapshot = snapshot;
            }
            Payload::Rejected(reason) => {
                self.pending_navigate_after_activate = None;
                let clean = plain(&reason);
                self.note(format!(
                    "{} {}",
                    i18n::t(lang, "note_rejected_prefix"),
                    clean
                ));
                if reason_indicates_missing_browser(&clean) {
                    self.note(i18n::t(lang, "gui_note_prepare_browsers_hint"));
                }
            }
            Payload::NothingToUndo => {
                self.note(i18n::t(lang, "note_nothing_to_undo"));
            }
            Payload::Status(status) => {
                self.status = Some(status);
            }
            Payload::Plan(plan) => {
                self.note(trf(
                    lang,
                    "gui_note_plan_received",
                    &[
                        ("catalog", plan.catalog_version.to_string()),
                        ("intended", plan.intended.len().to_string()),
                    ],
                ));
            }
        }
        if self.snapshot.kill_switch == KillSwitchView::Armed {
            if let Some(target) = self.pending_navigate_after_activate.take() {
                self.trigger_navigate(target);
            }
        } else if matches!(
            self.snapshot.kill_switch,
            KillSwitchView::Blocking | KillSwitchView::Failed
        ) {
            self.pending_navigate_after_activate = None;
        }
    }

    pub fn start_selected_preset(&mut self) -> bool {
        let preset = self.launch_preset;
        let previous_mode = self.mode;
        self.mode = preset.mode();
        let activate_cmd = match self.lang {
            Lang::PtBr => "/ativar",
            Lang::En => "/activate",
        };
        match preset.navigate_target() {
            None => {
                self.pending_navigate_after_activate = None;
                self.run_command_string(activate_cmd);
                true
            }
            Some(target) => {
                if self.snapshot.kill_switch == KillSwitchView::Armed && previous_mode == self.mode
                {
                    self.trigger_navigate(target)
                } else {
                    self.pending_navigate_after_activate = Some(target);
                    self.run_command_string(activate_cmd);
                    true
                }
            }
        }
    }

    fn apply_browser_started(&mut self, browser: String, pid: u32) {
        let lang = self.lang;
        self.session_browser = if browser == "tor" {
            i18n::t(lang, "session_browser_tor").into()
        } else {
            i18n::t(lang, "session_browser_firefox").into()
        };
        self.session_state = i18n::t(lang, "session_state_running").into();
        self.session_pid = pid.to_string();
        self.session_version = i18n::t(lang, "state_not_verified").into();
        self.session_prefs = if browser == "firefox" {
            i18n::t(lang, "session_prefs_waiting").into()
        } else {
            i18n::t(lang, "session_prefs_tor_na").into()
        };
        self.session_started = Some(Instant::now());
        self.session_elapsed_secs = None;
        self.note(i18n::t(lang, "note_process_started"));
    }

    fn apply_browser_ended(&mut self) {
        let lang = self.lang;
        self.session_elapsed_secs = self
            .session_started
            .take()
            .map(|started| started.elapsed().as_secs());
        self.session_state = i18n::t(lang, "session_state_ended").into();
        self.session_pid = i18n::t(lang, "session_none").into();
    }

    fn confirm_pending(&mut self, accepted: bool) {
        let lang = self.lang;
        let Some(pending) = self.confirmation.take() else {
            return;
        };
        if !accepted {
            return;
        }
        match pending {
            PendingAction::Cleaner => {
                self.active_tab = GuiTab::Cleaner;
            }
            #[cfg(windows)]
            PendingAction::SessionCleanup => {
                self.cleanup_browser_sessions();
                self.note(i18n::t(lang, "gui_note_sessions_checking"));
            }
            #[cfg(windows)]
            PendingAction::Firefox | PendingAction::Tor => {
                let target = if pending == PendingAction::Tor {
                    NavigateTarget::Tor
                } else if self.mode == Mode::Strict {
                    NavigateTarget::FirefoxFortaleza
                } else {
                    NavigateTarget::FirefoxCasual
                };
                self.launch_browser_target(target);
            }
            #[cfg(not(windows))]
            _ => self.note(i18n::t(lang, "gui_note_browsers_require_windows")),
        }
    }

    fn request_status_refresh(&mut self) {
        self.busy = true;
        let lang = self.lang;
        let tx = self.sender.clone();
        let ctx = self.egui_ctx.clone();
        std::thread::spawn(move || {
            #[cfg(windows)]
            if let Ok(reply) = ketamin_service::ipc::request(Command::Status {}, false) {
                if let Payload::Status(status) = reply.payload {
                    let snapshot = match ketamin_service::ipc::request(Command::Snapshot {}, false)
                    {
                        Ok(snap_reply) => match snap_reply.payload {
                            Payload::Snapshot(snap) => snap,
                            _ => local_fallback_snapshot(&status),
                        },
                        Err(_) => local_fallback_snapshot(&status),
                    };
                    let _ = tx.send(GuiMessage::Updated(
                        Box::new(status),
                        Box::new(snapshot),
                        i18n::t(lang, "gui_transport_connected").to_string(),
                    ));
                    if let Some(c) = ctx {
                        c.request_repaint();
                    }
                    return;
                }
            }
            let status = ketamin_core::inspect(&ketamin_windows::WindowsAdapter);
            let snapshot = local_fallback_snapshot(&status);
            let _ = tx.send(GuiMessage::Updated(
                Box::new(status),
                Box::new(snapshot),
                i18n::t(lang, "gui_transport_unavailable").to_string(),
            ));
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    fn send_service_command(&self, command: Command) {
        let lang = self.lang;
        let tx = self.sender.clone();
        let ctx = self.egui_ctx.clone();
        std::thread::spawn(move || {
            #[cfg(windows)]
            {
                match ketamin_service::ipc::request(command, false) {
                    Ok(reply) => {
                        let _ = tx.send(GuiMessage::ServiceReply(reply.payload));
                    }
                    Err(error) => {
                        let _ = tx.send(GuiMessage::ServiceReply(Payload::Rejected(trf(
                            lang,
                            "gui_note_service_unavailable",
                            &[("error", error.to_string())],
                        ))));
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let _ = command;
                let _ = tx.send(GuiMessage::ServiceReply(Payload::Rejected(
                    i18n::t(lang, "gui_note_service_requires_windows").to_string(),
                )));
            }
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    pub fn export_html_bulletin_to(&mut self, dir: &Path) {
        let lang = self.lang;
        let user_env = std::env::var("USERNAME").ok();
        let host_env = std::env::var("COMPUTERNAME").ok();
        let epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ts = format!("epoch-{epoch}s");
        let input = ketamin_core::report::ReportInput {
            lang,
            mode: self.mode,
            snapshot: &self.snapshot,
            status: self.status.as_ref(),
            session_browser: &self.session_browser,
            session_state: &self.session_state,
            generated_utc: &ts,
            user_hint: user_env.as_deref(),
            host_hint: host_env.as_deref(),
        };
        match export_security_bulletin_to_dir(dir, &input) {
            Ok(path) => self.note(trf(
                lang,
                "gui_note_report_exported",
                &[("path", path.display().to_string())],
            )),
            Err(error) => self.note(trf(
                lang,
                "gui_note_report_failed",
                &[("error", error.to_string())],
            )),
        }
    }

    /// Dispara a acao "Navegar" respeitando as travas da Portaria (`check_navigate_admission`).
    pub fn trigger_navigate(&mut self, target: NavigateTarget) -> bool {
        let lang = self.lang;
        self.mode = target.mode();
        if let Err(reason_key) = check_navigate_admission(&self.snapshot) {
            self.session_state = i18n::t(lang, "session_state_blocked").into();
            self.note(i18n::t(lang, reason_key));
            return false;
        }
        #[cfg(windows)]
        {
            self.launch_browser_target(target);
            true
        }
        #[cfg(not(windows))]
        {
            self.note(i18n::t(lang, "gui_note_browsers_require_windows"));
            false
        }
    }

    #[cfg(windows)]
    fn launch_browser_target(&mut self, target: NavigateTarget) {
        let lang = self.lang;
        let is_tor = target == NavigateTarget::Tor;
        self.session_browser = if is_tor {
            i18n::t(lang, "session_browser_tor").into()
        } else {
            i18n::t(lang, "session_browser_firefox").into()
        };
        self.session_state = i18n::t(lang, "session_state_blocked").into();
        self.session_pid = i18n::t(lang, "session_none").into();
        self.session_version = i18n::t(lang, "state_not_verified").into();
        self.session_prefs = if !is_tor {
            i18n::t(lang, "session_prefs_waiting").into()
        } else {
            i18n::t(lang, "session_prefs_tor_na").into()
        };
        self.session_started = None;
        self.session_elapsed_secs = None;
        match self.spawn_browser_worker(target) {
            Ok(()) => self.note(trf(
                lang,
                "gui_note_session_check_started",
                &[("browser", target.session_arg().to_string())],
            )),
            Err(error) => self.note(trf(
                lang,
                "gui_note_browser_unavailable",
                &[("error", error.to_string())],
            )),
        }
    }

    #[cfg(windows)]
    fn spawn_browser_worker(&self, target: NavigateTarget) -> std::io::Result<()> {
        use std::io::{BufRead, Read};
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        let lang = self.lang;
        let executable = std::env::current_exe()?;
        let tx = self.sender.clone();
        let ctx = self.egui_ctx.clone();
        let session_arg = target.session_arg().to_string();
        std::thread::spawn(move || {
            let result = Process::new(executable)
                .args(["--browser-session", &session_arg])
                .creation_flags(0x08000000)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn();
            let name = session_arg;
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
                                    let _ = tx.send(GuiMessage::BrowserStarted { browser, pid });
                                }
                                Some(BrowserStreamEvent::PreferenceSummary {
                                    verified,
                                    failed,
                                    not_verified,
                                }) => {
                                    let _ = tx.send(GuiMessage::BrowserPreferenceSummary {
                                        verified,
                                        failed,
                                        not_verified,
                                    });
                                }
                                Some(BrowserStreamEvent::Ended) => {
                                    let _ = tx.send(GuiMessage::BrowserEnded);
                                }
                                None if !line.trim().is_empty()
                                    && !is_internal_session_stream_line(&line) =>
                                {
                                    let _ = tx.send(GuiMessage::Activity(line));
                                }
                                None => {}
                            }
                            if let Some(c) = &ctx {
                                c.request_repaint();
                            }
                        }
                    }
                    let status = child.wait();
                    let stderr = stderr_reader.join().unwrap_or_default();
                    match status {
                        Ok(status) if status.success() => {
                            trf(lang, "gui_note_session_ended", &[("browser", name)])
                        }
                        Ok(status) => trf(
                            lang,
                            "gui_note_session_blocked",
                            &[
                                ("browser", name),
                                ("status", status.to_string()),
                                ("stderr", stderr.trim().to_string()),
                            ],
                        ),
                        Err(error) => trf(
                            lang,
                            "gui_note_session_wait_error",
                            &[("browser", name), ("error", error.to_string())],
                        ),
                    }
                }
                Err(error) => trf(
                    lang,
                    "gui_note_session_check_failed",
                    &[("browser", name), ("error", error.to_string())],
                ),
            };
            let _ = tx.send(GuiMessage::BrowserFinished(detail));
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
        Ok(())
    }

    #[cfg(windows)]
    fn cleanup_browser_sessions(&self) {
        use std::os::windows::process::CommandExt;
        let lang = self.lang;
        let tx = self.sender.clone();
        let ctx = self.egui_ctx.clone();
        std::thread::spawn(move || {
            let result = std::env::current_exe().and_then(|executable| {
                Process::new(executable)
                    .args(["--browser-cleanup", "--apply"])
                    .creation_flags(0x08000000)
                    .output()
            });
            let detail = match result {
                Ok(output) if output.status.success() => trf(
                    lang,
                    "gui_note_profiles_recovery",
                    &[(
                        "output",
                        String::from_utf8_lossy(&output.stdout).trim().to_string(),
                    )],
                ),
                Ok(output) => trf(
                    lang,
                    "gui_note_profiles_preserved",
                    &[
                        (
                            "stderr",
                            String::from_utf8_lossy(&output.stderr).trim().to_string(),
                        ),
                        (
                            "stdout",
                            String::from_utf8_lossy(&output.stdout).trim().to_string(),
                        ),
                    ],
                ),
                Err(error) => trf(
                    lang,
                    "gui_note_profiles_failed",
                    &[("error", error.to_string())],
                ),
            };
            let _ = tx.send(GuiMessage::BrowserFinished(detail));
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    fn drain_messages(&mut self) {
        while let Ok(msg) = self.receiver.try_recv() {
            let lang = self.lang;
            match msg {
                GuiMessage::Updated(status, snapshot, transport) => {
                    self.note(trf(
                        lang,
                        "gui_note_query_done",
                        &[("windows", status.host.windows.to_string())],
                    ));
                    self.status = Some(*status);
                    self.snapshot = *snapshot;
                    self.transport = transport;
                    self.busy = false;
                    if self.dirty {
                        self.dirty = false;
                        self.request_status_refresh();
                    }
                }
                GuiMessage::ServiceReply(payload) => self.apply_service_payload(payload),
                GuiMessage::NetworkChanged => {
                    self.note(i18n::t(lang, "gui_note_network_changed"));
                    if self.busy {
                        self.dirty = true;
                    } else {
                        self.request_status_refresh();
                    }
                }
                GuiMessage::BrowserFinished(detail) => {
                    let missing = reason_indicates_missing_browser(&detail);
                    self.note(detail);
                    if missing {
                        self.note(i18n::t(lang, "gui_note_prepare_browsers_hint"));
                    }
                }
                GuiMessage::Activity(text) => self.note(text),
                GuiMessage::BrowserStarted { browser, pid } => {
                    self.apply_browser_started(browser, pid);
                }
                GuiMessage::BrowserPreferenceSummary {
                    verified,
                    failed,
                    not_verified,
                } => {
                    self.session_prefs = format!("V:{verified} F:{failed} NV:{not_verified}");
                }
                GuiMessage::BrowserEnded => self.apply_browser_ended(),
                GuiMessage::CleanerFinished(report) => {
                    self.cleaner_running = false;
                    self.cleaner_report = Some(report);
                }
                GuiMessage::Note(text) => self.note(text),
            }
        }
    }

    fn sync_textures(&mut self, ctx: &egui::Context) {
        if self.logo_texture.is_none() {
            if let Some(img) = self.logo_image.as_ref() {
                self.logo_texture =
                    Some(ctx.load_texture("ketamin_logo_hd", img.clone(), TextureOptions::LINEAR));
            }
        }
        if self.bg_texture_dirty {
            self.bg_texture_dirty = false;
            self.bg_texture = self
                .bg_image
                .as_ref()
                .map(|img| ctx.load_texture("ketamin_bg_hd", img.clone(), TextureOptions::LINEAR));
        }
        if self.creator_texture_dirty {
            self.creator_texture_dirty = false;
            self.creator_texture = self.creator_image.as_ref().map(|img| {
                ctx.load_texture("ketamin_creator_hd", img.clone(), TextureOptions::LINEAR)
            });
        }
    }
}

fn feature_color(feature: Feature) -> Color32 {
    match feature {
        Feature::NotImplemented => GUI_GRAY,
        Feature::NotVerified => GUI_YELLOW,
        Feature::Verified => GUI_GREEN,
        Feature::Failed => GUI_RED,
    }
}

fn semaphore_color(state: SemaphoreState) -> Color32 {
    match state {
        SemaphoreState::Green => GUI_GREEN,
        SemaphoreState::Yellow => GUI_YELLOW,
        SemaphoreState::Red => GUI_RED,
        SemaphoreState::Gray => GUI_GRAY,
    }
}

fn cmd_panel_frame(border: Color32) -> Frame {
    Frame::new()
        .fill(GUI_PANEL_FILL)
        .stroke(Stroke::new(1.0, border))
        .inner_margin(Margin::symmetric(12, 8))
        .corner_radius(CornerRadius::same(8))
}

fn waybar_pill_frame() -> Frame {
    Frame::new()
        .fill(GUI_WAYBAR_FILL)
        .stroke(Stroke::new(1.0, GUI_BORDER_DARK))
        .inner_margin(Margin::symmetric(14, 7))
        .corner_radius(CornerRadius::same(10))
}

fn paint_hd_background(ctx: &egui::Context, texture: &TextureHandle, brightness_pct: u8) {
    let screen = ctx.content_rect();
    let painter = ctx.layer_painter(egui::LayerId::background());
    painter.rect_filled(screen, 0.0, GUI_BLACK);

    let tex_size = texture.size_vec2();
    if screen.width() <= 0.0 || screen.height() <= 0.0 || tex_size.x <= 0.0 || tex_size.y <= 0.0 {
        return;
    }

    let screen_ratio = screen.width() / screen.height();
    let tex_ratio = tex_size.x / tex_size.y;
    let (u_min, u_max, v_min, v_max) = if tex_ratio > screen_ratio {
        let visible_w = screen_ratio / tex_ratio;
        let pad = (1.0 - visible_w) * 0.5;
        (pad, 1.0 - pad, 0.0, 1.0)
    } else {
        let visible_h = tex_ratio / screen_ratio;
        let pad = (1.0 - visible_h) * 0.5;
        (0.0, 1.0, pad, 1.0 - pad)
    };

    let scale = ((255 * u16::from(brightness_pct)) / 100) as u8;
    let tint = Color32::from_rgba_unmultiplied(scale, scale, scale, 255);
    let mut mesh = Mesh::with_texture(texture.id());
    mesh.add_rect_with_uv(
        screen,
        Rect::from_min_max(Pos2::new(u_min, v_min), Pos2::new(u_max, v_max)),
        tint,
    );
    painter.add(mesh);
}

/// Linha de indicador `rotulo + valor` com duas cores e quebra automatica de linha:
/// nada e cortado nem empurrado para fora do painel, mesmo com valores longos.
fn indicator_line(
    ui: &mut Ui,
    label: &str,
    value: &str,
    label_color: Color32,
    value_color: Color32,
) {
    let font = FontId::monospace(BODY_SIZE);
    let mut job = LayoutJob::default();
    job.wrap.max_width = ui.available_width();
    job.append(
        label,
        0.0,
        TextFormat {
            font_id: font.clone(),
            color: label_color,
            ..Default::default()
        },
    );
    job.append(
        value,
        0.0,
        TextFormat {
            font_id: font,
            color: value_color,
            ..Default::default()
        },
    );
    ui.add(egui::Label::new(job).wrap());
}

/// Painel que ocupa toda a altura disponivel (usado em Acoes e Atividade local).
fn fill_panel<R>(ui: &mut Ui, border: Color32, add: impl FnOnce(&mut Ui) -> R) -> R {
    let inner_h = (ui.available_height() - PANEL_V_OVERHEAD).max(0.0);
    cmd_panel_frame(border)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.set_min_height(inner_h);
            add(ui)
        })
        .inner
}

/// Divide a largura disponivel em duas colunas proporcionais segundo `left_ratio` sem expandir altura fantasma.
fn two_columns_ratio<L, R>(
    ui: &mut Ui,
    gap: f32,
    left_ratio: f32,
    left: impl FnOnce(&mut Ui) -> L,
    right: impl FnOnce(&mut Ui) -> R,
) -> (L, R) {
    let avail = (ui.available_width() - gap).max(160.0);
    let left_w = (avail * left_ratio).floor().max(80.0);
    let right_w = (avail - left_w).max(80.0);
    let col_layout = egui::Layout::top_down(egui::Align::Min);
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        let a = ui
            .allocate_ui_with_layout(Vec2::new(left_w, 0.0), col_layout, left)
            .inner;
        ui.add_space(gap);
        let b = ui
            .allocate_ui_with_layout(Vec2::new(right_w, 0.0), col_layout, right)
            .inner;
        (a, b)
    })
    .inner
}

/// Divide a largura disponivel em duas colunas exatamente proporcionais sem expandir altura fantasma.
fn two_columns_top<R>(
    ui: &mut Ui,
    gap: f32,
    left: impl FnOnce(&mut Ui) -> R,
    right: impl FnOnce(&mut Ui) -> R,
) -> (R, R) {
    two_columns_ratio(ui, gap, 0.5, left, right)
}

impl GuiApp {
    fn start_native_cleaner(&mut self, dry_run: bool) {
        if self.cleaner_running {
            return;
        }
        let selected: Vec<CleanerCategoryId> = CleanerCategoryId::ALL
            .iter()
            .copied()
            .enumerate()
            .filter_map(|(i, cat)| {
                self.cleaner_selected
                    .get(i)
                    .copied()
                    .unwrap_or(false)
                    .then_some(cat)
            })
            .collect();
        if selected.is_empty() {
            self.note(i18n::t(self.lang, "cleaner_no_selection"));
            return;
        }
        self.cleaner_running = true;
        let tx = self.sender.clone();
        let ctx = self.egui_ctx.clone();
        std::thread::spawn(move || {
            let report = ketamin_windows::hygiene::run_native_cleaner(&selected, dry_run);
            let _ = tx.send(GuiMessage::CleanerFinished(report));
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    /// Barra superior estilo Waybar em pilula flutuante dividida em 3 zonas:
    /// Esquerda (emblema + nome + modo), Centro (SYSTEM + WFP), Direita (VPN/rota + atalhos).
    fn render_header(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        let ks_badge = match self.snapshot.kill_switch {
            KillSwitchView::Inactive => i18n::t(lang, "badge_inactive"),
            KillSwitchView::Armed => i18n::t(lang, "badge_armed"),
            KillSwitchView::Blocking => i18n::t(lang, "badge_blocking"),
            KillSwitchView::Failed => i18n::t(lang, "badge_failed"),
        };
        let ks_active = matches!(
            self.snapshot.kill_switch,
            KillSwitchView::Armed | KillSwitchView::Blocking
        );
        let service_label = if self.status.is_some() {
            i18n::t(lang, "waybar_system_connected")
        } else {
            i18n::t(lang, "waybar_system_offline")
        };
        let (vpn_short, _) = format_vpn_snapshot_line_in(lang, &self.snapshot);
        let sem_state = branding::semaphore_from_snapshot(Some(&self.snapshot));
        let sem_col = semaphore_color(sem_state);

        waybar_pill_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                // Zona Esquerda: >_ K + KETAMIN PROJECT 0.4.0-dev + pilula de modo
                ui.spacing_mut().item_spacing.x = 6.0;
                Frame::new()
                    .fill(GUI_WHITE)
                    .corner_radius(CornerRadius::same(4))
                    .inner_margin(Margin::symmetric(6, 2))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(">_ K")
                                .color(GUI_BLACK)
                                .monospace()
                                .strong()
                                .size(11.5),
                        );
                    });
                ui.label(
                    RichText::new(format!("KETAMIN PROJECT {}", env!("CARGO_PKG_VERSION")))
                        .color(GUI_WHITE)
                        .monospace()
                        .strong()
                        .size(12.0),
                );
                Frame::new()
                    .fill(GUI_DARK)
                    .stroke(Stroke::new(1.0, GUI_BORDER_DARK))
                    .corner_radius(CornerRadius::same(5))
                    .inner_margin(Margin::symmetric(6, 2))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(self.mode.label_in(lang))
                                .color(GUI_LIGHT_GRAY)
                                .monospace()
                                .size(11.0),
                        );
                    });

                ui.add_space(10.0);

                // Zona Central: Status do Servico + indicador WFP / Kill Switch
                ui.label(
                    RichText::new(service_label)
                        .color(if self.status.is_some() {
                            GUI_WHITE
                        } else {
                            GUI_GRAY
                        })
                        .monospace()
                        .strong()
                        .size(11.5),
                );
                ui.label(RichText::new("|").color(GUI_GRAY).monospace().size(11.5));
                let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(9.0), egui::Sense::hover());
                ui.painter().circle_filled(dot_rect.center(), 3.8, sem_col);
                ui.label(
                    RichText::new(format!(
                        "{}{}",
                        i18n::t(lang, "waybar_wfp_prefix"),
                        ks_badge
                    ))
                    .color(if ks_active { GUI_WHITE } else { GUI_GRAY })
                    .monospace()
                    .strong()
                    .size(11.5),
                );

                // Zona Direita: VPN ativa + atalhos [ Painel ] | [ LimpaRastros ] | [ /idioma ]
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    let lang_btn = egui::Button::new(
                        RichText::new(i18n::t(lang, "waybar_lang_btn"))
                            .color(GUI_LIGHT_GRAY)
                            .monospace()
                            .size(11.0),
                    )
                    .corner_radius(CornerRadius::same(5))
                    .min_size(Vec2::new(0.0, 20.0))
                    .fill(GUI_DARK)
                    .stroke(Stroke::new(1.0, GUI_BORDER_DARK));
                    if ui.add(lang_btn).clicked() {
                        self.run_command_string("/idioma");
                    }

                    for (tab, key) in [
                        (GuiTab::Cleaner, "tab_cleaner"),
                        (GuiTab::Main, "tab_main_panel"),
                    ] {
                        let active = self.active_tab == tab;
                        let btn = egui::Button::new(
                            RichText::new(i18n::t(lang, key))
                                .color(if active { GUI_BLACK } else { GUI_LIGHT_GRAY })
                                .monospace()
                                .strong()
                                .size(11.0),
                        )
                        .corner_radius(CornerRadius::same(5))
                        .min_size(Vec2::new(0.0, 20.0))
                        .fill(if active { GUI_WHITE } else { GUI_DARK })
                        .stroke(Stroke::new(
                            1.0,
                            if active { GUI_WHITE } else { GUI_BORDER_DARK },
                        ));
                        if ui.add(btn).clicked() {
                            self.active_tab = tab;
                        }
                    }

                    ui.label(
                        RichText::new(vpn_short)
                            .color(GUI_GRAY)
                            .monospace()
                            .size(11.0),
                    );
                });
            });
        });
    }

    fn render_blocking_banner(&self, ui: &mut Ui) {
        let lang = self.lang;
        let msg = if self.snapshot.panic_hold {
            i18n::t(lang, "alert_panic")
        } else {
            i18n::t(lang, "alert_vpn_drop")
        };
        cmd_panel_frame(GUI_WHITE).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                Frame::new()
                    .fill(GUI_WHITE)
                    .corner_radius(CornerRadius::same(4))
                    .inner_margin(Margin::symmetric(6, 1))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(i18n::t(lang, "alert_title").trim())
                                .color(GUI_BLACK)
                                .monospace()
                                .strong()
                                .size(12.0),
                        );
                    });
                ui.label(
                    RichText::new(msg.trim())
                        .color(GUI_WHITE)
                        .monospace()
                        .strong()
                        .size(12.5),
                );
            });
        });
    }

    /// Painel Superior Esquerdo — Bloco estilo Neofetch/Fastfetch com arte ASCII `K / >_`,
    /// dados reais do ambiente + 7 camadas e paleta de 8 quadrados em escala de cinza.
    fn render_neofetch_panel(&self, ui: &mut Ui, row_h: f32) -> f32 {
        let lang = self.lang;
        let (vpn_val, _) = format_vpn_snapshot_line_in(lang, &self.snapshot);
        let (ks_val, _) = format_kill_switch_line_in(lang, &self.snapshot);
        let os_val = format!("{} {}", std::env::consts::OS, std::env::consts::ARCH);
        let svc_val = plain(&self.transport);

        cmd_panel_frame(GUI_BORDER_DARK)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(i18n::t(lang, "status_panel_title").trim())
                        .color(GUI_WHITE)
                        .monospace()
                        .strong()
                        .size(TITLE_SIZE),
                );
                ui.add_space(2.0);

                ui.horizontal_top(|ui| {
                    // Icone real de assets\branding\ketamin.* a esquerda (proporcao 1:1 nitida)
                    let icon_box_w = if ui.available_width() >= 410.0 {
                        104.0
                    } else {
                        88.0
                    };
                    let icon_size = if ui.available_width() >= 410.0 {
                        88.0
                    } else {
                        76.0
                    };
                    ui.allocate_ui_with_layout(
                        Vec2::new(icon_box_w, 0.0),
                        egui::Layout::top_down(egui::Align::Center),
                        |left| {
                            left.add_space(6.0);
                            if let Some(ref tex) = self.logo_texture {
                                left.add(
                                    egui::Image::new((tex.id(), Vec2::splat(icon_size)))
                                        .corner_radius(CornerRadius::same(6)),
                                );
                            }
                            left.add_space(6.0);
                        },
                    );
                    ui.add_space(8.0);

                    // Lista fetch alinhada com OS, Servico e as 7 camadas + paleta de 8 cinzas
                    ui.vertical(|right| {
                        right.spacing_mut().item_spacing.y = 1.5;
                        indicator_line(
                            right,
                            i18n::t(lang, "fetch_os_label"),
                            &os_val,
                            GUI_WHITE,
                            GUI_LIGHT_GRAY,
                        );
                        indicator_line(
                            right,
                            i18n::t(lang, "fetch_service_label"),
                            &svc_val,
                            GUI_WHITE,
                            GUI_LIGHT_GRAY,
                        );
                        indicator_line(
                            right,
                            i18n::t(lang, "label_vpn").trim_start(),
                            &vpn_val,
                            GUI_WHITE,
                            GUI_LIGHT_GRAY,
                        );
                        indicator_line(
                            right,
                            i18n::t(lang, "label_kill_switch").trim_start(),
                            &ks_val,
                            GUI_WHITE,
                            GUI_LIGHT_GRAY,
                        );
                        for (label_key, feat) in [
                            ("label_tor", self.snapshot.tor),
                            ("label_firefox", self.snapshot.firefox),
                            ("label_fingerprint", self.snapshot.fingerprint),
                            ("label_telemetry", self.snapshot.telemetria),
                            ("label_traces", self.snapshot.rastros),
                        ] {
                            let (val, _) = format_feature_line_in(lang, feat);
                            indicator_line(
                                right,
                                i18n::t(lang, label_key).trim_start(),
                                val,
                                GUI_WHITE,
                                feature_color(feat),
                            );
                        }
                    });
                });

                let natural = ui.min_rect().height();
                if row_h > natural {
                    ui.add_space(row_h - natural);
                }
                natural
            })
            .inner
    }

    /// Painel Superior Direito — Sessao Ativa, Evidencias e Comandos Rapidos.
    fn render_session_actions_panel(
        &self,
        ui: &mut Ui,
        row_h: f32,
    ) -> (f32, Option<(usize, &'static str)>) {
        let lang = self.lang;
        let duration = self.session_started.map_or_else(
            || {
                self.session_elapsed_secs
                    .map_or_else(|| "--".to_string(), format_duration)
            },
            |started| format_duration(started.elapsed().as_secs()),
        );
        let route = route_summary_in(
            lang,
            self.status
                .as_ref()
                .map(|status| status.host.network.assessment),
        );
        let (vpn_ip_val, vpn_ip_col) = match self.snapshot.vpn_ip {
            Feature::Verified => (i18n::t(lang, "state_verified"), GUI_WHITE),
            Feature::Failed => (i18n::t(lang, "state_failed"), GUI_WHITE),
            Feature::NotVerified | Feature::NotImplemented => {
                (i18n::t(lang, "session_vpn_ip_unverified"), GUI_GRAY)
            }
        };

        let mut action_clicked = None;
        let natural = cmd_panel_frame(GUI_BORDER_DARK)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(
                        format!(
                            "{}{}{}",
                            i18n::t(lang, "session_title_prefix"),
                            self.session_state,
                            i18n::t(lang, "session_title_suffix")
                        )
                        .trim(),
                    )
                    .color(GUI_WHITE)
                    .monospace()
                    .strong()
                    .size(TITLE_SIZE),
                );

                ui.add_space(4.0);
                two_columns_top(
                    ui,
                    8.0,
                    |left| {
                        indicator_line(
                            left,
                            i18n::t(lang, "session_browser_prefix").trim_start(),
                            &format!(
                                "{}{}{}",
                                self.session_browser,
                                i18n::t(lang, "session_version_prefix"),
                                self.session_version
                            ),
                            GUI_WHITE,
                            GUI_LIGHT_GRAY,
                        );
                        indicator_line(
                            left,
                            i18n::t(lang, "session_pid_prefix").trim_start(),
                            &format!(
                                "{}{}{duration}",
                                self.session_pid,
                                i18n::t(lang, "session_duration_prefix")
                            ),
                            GUI_WHITE,
                            GUI_GRAY,
                        );
                    },
                    |right| {
                        indicator_line(
                            right,
                            &format!(
                                "{}{}{}",
                                i18n::t(lang, "session_route_prefix").trim_start(),
                                route,
                                i18n::t(lang, "session_vpn_ip_label")
                            ),
                            vpn_ip_val,
                            GUI_WHITE,
                            vpn_ip_col,
                        );
                        indicator_line(
                            right,
                            i18n::t(lang, "session_prefs_prefix").trim_start(),
                            &self.session_prefs,
                            GUI_WHITE,
                            GUI_LIGHT_GRAY,
                        );
                    },
                );

                ui.add_space(2.0);
                let items = gui_quick_actions(lang);
                let per_col = items.len().div_ceil(2);
                let gap_x = 8.0_f32;
                let gap_y = 4.0_f32;
                let col_w = ((ui.available_width() - gap_x) * 0.5).floor().max(150.0);
                let row_btn_h = 24.0_f32;
                let cmd_font = FontId::monospace(12.0);
                let desc_font = FontId::monospace(11.0);

                ui.spacing_mut().item_spacing = Vec2::new(gap_x, gap_y);
                for row in 0..per_col {
                    ui.horizontal(|ui| {
                        for col in 0..2 {
                            let idx = col * per_col + row;
                            let Some((cmd, label_key)) = items.get(idx) else {
                                ui.allocate_exact_size(
                                    Vec2::new(col_w, row_btn_h),
                                    egui::Sense::hover(),
                                );
                                continue;
                            };
                            let (rect, resp) = ui.allocate_exact_size(
                                Vec2::new(col_w, row_btn_h),
                                egui::Sense::click(),
                            );
                            let selected = idx == self.selected;
                            let hovered = resp.hovered();
                            if hovered {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                            if resp.clicked() {
                                action_clicked = Some((idx, *cmd));
                            }

                            let highlighted = selected || hovered;
                            let fill = if highlighted { GUI_WHITE } else { GUI_DARK };
                            let stroke = Stroke::new(
                                1.0,
                                if highlighted {
                                    GUI_WHITE
                                } else {
                                    GUI_BORDER_DARK
                                },
                            );
                            ui.painter().rect(
                                rect,
                                CornerRadius::same(6),
                                fill,
                                stroke,
                                egui::StrokeKind::Inside,
                            );

                            let cmd_text = format!("{}{cmd}", if selected { ">_ " } else { "" });
                            let cmd_color = if highlighted { GUI_BLACK } else { GUI_WHITE };
                            let desc_text = i18n::t(lang, label_key).to_string();
                            let desc_color = if highlighted { GUI_BLACK } else { GUI_GRAY };

                            let cmd_galley =
                                ui.painter()
                                    .layout_no_wrap(cmd_text, cmd_font.clone(), cmd_color);
                            let desc_galley = ui.painter().layout_no_wrap(
                                desc_text,
                                desc_font.clone(),
                                desc_color,
                            );
                            let pad_x = 8.0;
                            let cmd_pos = Pos2::new(
                                rect.min.x + pad_x,
                                rect.center().y - cmd_galley.size().y * 0.5,
                            );
                            let desc_pos = Pos2::new(
                                (rect.max.x - pad_x - desc_galley.size().x)
                                    .max(cmd_pos.x + cmd_galley.size().x + 6.0),
                                rect.center().y - desc_galley.size().y * 0.5,
                            );
                            ui.painter().galley(cmd_pos, cmd_galley, cmd_color);
                            ui.painter().galley(desc_pos, desc_galley, desc_color);
                        }
                    });
                }

                let natural = ui.min_rect().height();
                if row_h > natural {
                    ui.add_space(row_h - natural);
                }
                natural
            })
            .inner;
        (natural, action_clicked)
    }

    /// Painel Inferior Esquerdo — Controle de Inicializacao & Selecao de Modo.
    fn render_launch_panel(&mut self, ui: &mut Ui) -> bool {
        let lang = self.lang;
        let mut start_clicked = false;
        fill_panel(ui, GUI_BORDER_DARK, |ui| {
            let btn_w = ui.available_width();
            let (alloc_rect, resp) =
                ui.allocate_exact_size(Vec2::new(btn_w, 42.0), egui::Sense::click());
            let hovered = resp.hovered();
            let pressed = resp.is_pointer_button_down_on();
            if hovered {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if resp.clicked() {
                start_clicked = true;
            }

            let base_rect = Rect::from_min_size(alloc_rect.min, Vec2::new(btn_w, 40.0));
            if !pressed {
                // Borda inferior marcada / sombra sutil estilo tecla mecanica
                let ledge_rect = base_rect.translate(Vec2::new(0.0, 2.0));
                ui.painter().rect_filled(
                    ledge_rect,
                    CornerRadius::same(6),
                    Color32::from_rgb(0x44, 0x44, 0x44),
                );
            }
            let btn_rect = if pressed {
                base_rect.translate(Vec2::new(0.0, 1.0))
            } else {
                base_rect
            };
            let (fill, text_color) = if hovered {
                (Color32::from_rgb(0x14, 0x14, 0x14), GUI_WHITE)
            } else {
                (GUI_WHITE, GUI_BLACK)
            };
            ui.painter().rect(
                btn_rect,
                CornerRadius::same(6),
                fill,
                Stroke::new(1.5, GUI_WHITE),
                egui::StrokeKind::Inside,
            );
            ui.painter().text(
                btn_rect.center(),
                egui::Align2::CENTER_CENTER,
                i18n::t(lang, "launch_btn_start"),
                FontId::monospace(13.5),
                text_color,
            );

            ui.add_space(12.0);
            self.launch_modes_rect = ui.available_rect_before_wrap();
            ScrollArea::vertical()
                .id_salt("launch_modes_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    for preset in LaunchPreset::ALL {
                        let selected = self.launch_preset == preset;
                        let frame_resp = Frame::new()
                            .fill(if selected {
                                Color32::from_rgba_premultiplied(24, 24, 24, 225)
                            } else {
                                GUI_DARK
                            })
                            .stroke(Stroke::new(
                                if selected { 1.5 } else { 1.0 },
                                if selected { GUI_WHITE } else { GUI_BORDER_DARK },
                            ))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(8, 4))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.spacing_mut().item_spacing.y = 1.5;
                                ui.label(
                                    RichText::new(i18n::t(lang, preset.title_key()))
                                        .color(GUI_WHITE)
                                        .monospace()
                                        .strong()
                                        .size(11.0),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(i18n::t(lang, preset.desc_key()))
                                            .color(if selected { GUI_LIGHT_GRAY } else { GUI_GRAY })
                                            .monospace()
                                            .size(10.0),
                                    )
                                    .wrap(),
                                );
                            });
                        let resp = frame_resp.response.interact(egui::Sense::click());
                        if resp.hovered() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        if resp.clicked() {
                            self.launch_preset = preset;
                            self.mode = preset.mode();
                        }
                    }
                });
        });
        start_clicked
    }

    /// Painel Inferior Direito — Terminal / Atividade Local com prompt `ketamin@host ~ >_`,
    /// historico de eventos e campo de comando integrado na base.
    fn render_terminal_panel(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        self.log_panel_rect = ui.available_rect_before_wrap();
        fill_panel(ui, GUI_BORDER_DARK, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(i18n::t(lang, "terminal_prompt_header"))
                        .color(GUI_WHITE)
                        .monospace()
                        .strong()
                        .size(TITLE_SIZE),
                );
                ui.label(
                    RichText::new(format!("// {}", i18n::t(lang, "log_title").trim()))
                        .color(GUI_GRAY)
                        .monospace()
                        .size(11.5),
                );
            });

            let sep_rect = ui.available_rect_before_wrap();
            ui.painter().hline(
                sep_rect.min.x..=sep_rect.max.x,
                sep_rect.min.y + 3.0,
                Stroke::new(1.0, GUI_BORDER_DARK),
            );
            ui.add_space(6.0);

            let input_reserve = 58.0_f32;
            let scroll_h = (ui.available_height() - input_reserve).max(48.0);
            ScrollArea::vertical()
                .id_salt("activity_log_scroll")
                .max_height(scroll_h)
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 3.0;
                    for entry in &self.log {
                        let highlight = entry.starts_with("> ")
                            || entry.contains("FALHOU")
                            || entry.contains("FAILED");
                        let color = if highlight { GUI_WHITE } else { GUI_LIGHT_GRAY };
                        let mut text = RichText::new(entry)
                            .color(color)
                            .monospace()
                            .size(BODY_SIZE);
                        if highlight {
                            text = text.strong();
                        }
                        ui.add(egui::Label::new(text).wrap());
                    }
                });

            ui.add_space(6.0);
            self.render_input_bar(ui);
        });
    }

    fn render_cleaner_tab(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        cmd_panel_frame(GUI_BORDER_DARK).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new(i18n::t(lang, "cleaner_title"))
                    .color(GUI_WHITE)
                    .monospace()
                    .strong()
                    .size(TITLE_SIZE),
            );
            ui.label(
                RichText::new(i18n::t(lang, "cleaner_subtitle"))
                    .color(GUI_GRAY)
                    .monospace()
                    .size(12.0),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let bw_btn = |label: &str, emphasize: bool| {
                    egui::Button::new(
                        RichText::new(label)
                            .color(if emphasize { GUI_BLACK } else { GUI_LIGHT_GRAY })
                            .monospace()
                            .strong()
                            .size(12.5),
                    )
                    .corner_radius(CornerRadius::same(6))
                    .min_size(Vec2::new(0.0, 26.0))
                    .fill(if emphasize { GUI_WHITE } else { GUI_DARK })
                    .stroke(Stroke::new(
                        1.0,
                        if emphasize {
                            GUI_WHITE
                        } else {
                            GUI_BORDER_DARK
                        },
                    ))
                };
                let selected_count = self.cleaner_selected.iter().filter(|&&v| v).count();
                let all_on = selected_count == self.cleaner_selected.len()
                    && !self.cleaner_selected.is_empty();
                let select_lbl = if all_on {
                    i18n::t(lang, "cleaner_btn_deselect_all")
                } else {
                    i18n::t(lang, "cleaner_btn_select_all")
                };
                if ui.add(bw_btn(select_lbl, false)).clicked() {
                    self.cleaner_selected.fill(!all_on);
                }
                if ui
                    .add_enabled(
                        !self.cleaner_running && selected_count > 0,
                        bw_btn(i18n::t(lang, "cleaner_btn_dry_run"), true),
                    )
                    .clicked()
                {
                    self.start_native_cleaner(true);
                }
                let exec_lbl = trf(
                    lang,
                    "cleaner_btn_execute",
                    &[("count", selected_count.to_string())],
                );
                if ui
                    .add_enabled(
                        !self.cleaner_running && selected_count > 0,
                        bw_btn(&exec_lbl, true),
                    )
                    .clicked()
                {
                    self.start_native_cleaner(false);
                }
                if ui
                    .add(bw_btn(i18n::t(lang, "cleaner_btn_back"), false))
                    .clicked()
                {
                    self.active_tab = GuiTab::Main;
                }
                if selected_count == 0 {
                    ui.label(
                        RichText::new(i18n::t(lang, "cleaner_no_selection"))
                            .color(GUI_YELLOW)
                            .monospace()
                            .size(12.0),
                    );
                } else if self.cleaner_running {
                    ui.label(
                        RichText::new(i18n::t(lang, "cleaner_running"))
                            .color(GUI_YELLOW)
                            .monospace()
                            .size(12.0),
                    );
                }
            });
        });

        ui.add_space(PANEL_GAP);
        let avail_h = ui.available_height().max(240.0);
        let width = ui.available_width();
        let left_w = (width * 0.48).max(320.0);
        ui.allocate_ui(Vec2::new(width, avail_h), |ui| {
            StripBuilder::new(ui)
                .size(Size::exact(left_w))
                .size(Size::exact(PANEL_GAP))
                .size(Size::remainder())
                .horizontal(|mut strip| {
                    strip.cell(|ui| {
                        cmd_panel_frame(GUI_BORDER_DARK).show(ui, |ui| {
                            ui.set_min_size(ui.available_size());
                            ScrollArea::vertical()
                                .id_salt("cleaner_cats_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    for (idx, cat) in CleanerCategoryId::ALL.iter().enumerate() {
                                        if let Some(checked) = self.cleaner_selected.get_mut(idx) {
                                            ui.checkbox(
                                                checked,
                                                RichText::new(i18n::t(lang, cat.title_key()))
                                                    .color(GUI_WHITE)
                                                    .monospace()
                                                    .size(12.5),
                                            );
                                            ui.label(
                                                RichText::new(format!(
                                                    "   {}",
                                                    i18n::t(lang, cat.desc_key())
                                                ))
                                                .color(GUI_GRAY)
                                                .monospace()
                                                .size(11.0),
                                            );
                                            ui.add_space(3.0);
                                        }
                                    }
                                });
                        });
                    });
                    strip.empty();
                    strip.cell(|ui| {
                        cmd_panel_frame(GUI_BORDER_DARK).show(ui, |ui| {
                            ui.set_min_size(ui.available_size());
                            if let Some(report) = &self.cleaner_report {
                                let mode_lbl = if report.dry_run {
                                    i18n::t(lang, "cleaner_mode_dry_run")
                                } else {
                                    i18n::t(lang, "cleaner_mode_real")
                                };
                                let summary = trf(
                                    lang,
                                    "cleaner_summary_fmt",
                                    &[
                                        ("mode", mode_lbl.to_string()),
                                        ("files", report.total_files.to_string()),
                                        ("reg", report.total_registry.to_string()),
                                        ("bytes", format_bytes_human(report.total_bytes)),
                                        ("locked", report.total_locked.to_string()),
                                    ],
                                );
                                ui.label(
                                    RichText::new(summary)
                                        .color(GUI_WHITE)
                                        .monospace()
                                        .strong()
                                        .size(12.5),
                                );
                                ui.add_space(6.0);
                                ScrollArea::vertical()
                                    .id_salt("cleaner_report_scroll")
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        for item in &report.results {
                                            let st_color = match item.status {
                                                CleanerItemStatus::Ok => GUI_GREEN,
                                                CleanerItemStatus::Skipped => GUI_GRAY,
                                                CleanerItemStatus::Locked => GUI_YELLOW,
                                            };
                                            let line = format!(
                                                "[{}] {} — {} ({})",
                                                i18n::t(lang, item.status.key()),
                                                i18n::t(lang, item.category.title_key()),
                                                item.detail,
                                                format_bytes_human(item.bytes_freed)
                                            );
                                            ui.label(
                                                RichText::new(line)
                                                    .color(st_color)
                                                    .monospace()
                                                    .size(12.0),
                                            );
                                        }
                                    });
                            } else {
                                ui.label(
                                    RichText::new(i18n::t(lang, "cleaner_empty_report"))
                                        .color(GUI_GRAY)
                                        .monospace()
                                        .size(12.5),
                                );
                            }
                        });
                    });
                });
        });
    }

    /// Area principal: Barra Waybar flutuante + Grid Tiling Assimetrico 2x2 com gaps de 12px.
    fn render_main(&mut self, ui: &mut Ui) {
        let visible_h = ui.available_height();
        ScrollArea::vertical()
            .id_salt("main_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.render_header(ui);
                ui.add_space(PANEL_GAP);
                if self.active_tab == GuiTab::Cleaner {
                    self.render_cleaner_tab(ui);
                    return;
                }
                if self.snapshot.kill_switch == KillSwitchView::Blocking {
                    self.render_blocking_banner(ui);
                    ui.add_space(PANEL_GAP);
                }

                let row_h = self.row1_h;
                let (h1, (h2, action_clicked)) = two_columns_ratio(
                    ui,
                    PANEL_GAP,
                    0.46,
                    |left| self.render_neofetch_panel(left, row_h),
                    |right| self.render_session_actions_panel(right, row_h),
                );
                let needed = h1.max(h2);
                if (needed - self.row1_h).abs() > 0.5 {
                    self.row1_h = needed;
                    ui.ctx().request_repaint();
                }
                ui.add_space(PANEL_GAP);

                let used = ui.min_rect().height();
                let row2_h = (visible_h - used).max(MIN_ROW2_HEIGHT);
                let width = ui.available_width();
                let left_panel_w = ((width - PANEL_GAP) * 0.46).floor().max(260.0);
                let mut start_clicked = false;
                ui.allocate_ui(Vec2::new(width, row2_h), |ui| {
                    StripBuilder::new(ui)
                        .size(Size::exact(left_panel_w))
                        .size(Size::exact(PANEL_GAP))
                        .size(Size::remainder())
                        .horizontal(|mut strip| {
                            strip.cell(|ui| start_clicked = self.render_launch_panel(ui));
                            strip.empty();
                            strip.cell(|ui| self.render_terminal_panel(ui));
                        });
                });
                if start_clicked {
                    self.start_selected_preset();
                    self.focus_input = true;
                }
                if let Some((idx, cmd)) = action_clicked {
                    self.selected = idx;
                    self.run_command_string(cmd);
                    self.focus_input = true;
                }
            });
    }

    fn render_input_bar(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        let input_title = if self.busy {
            i18n::t(lang, "input_title_busy")
        } else if self.watching {
            i18n::t(lang, "input_title_events")
        } else {
            i18n::t(lang, "input_title_manual")
        };

        cmd_panel_frame(GUI_PINK).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(input_title.trim())
                        .color(GUI_GRAY)
                        .monospace()
                        .size(11.5),
                );
            });

            if let Some(pending) = self.confirmation {
                let prompt_key = match pending {
                    PendingAction::Firefox => "confirm_firefox",
                    PendingAction::Tor => "confirm_tor",
                    PendingAction::Cleaner => "confirm_cleaner",
                    PendingAction::SessionCleanup => "confirm_session_cleanup",
                };
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(i18n::t(lang, prompt_key))
                            .color(GUI_YELLOW)
                            .monospace(),
                    );
                    if ui
                        .button(RichText::new("[s]").color(GUI_PINK).monospace().strong())
                        .clicked()
                    {
                        self.confirm_pending(true);
                    }
                    if ui
                        .button(RichText::new("[Esc]").color(GUI_GRAY).monospace())
                        .clicked()
                    {
                        self.confirm_pending(false);
                    }
                });
                return;
            }

            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(">_")
                        .color(GUI_PINK)
                        .monospace()
                        .strong()
                        .size(14.0),
                );

                // Intercepta Tab antes que o foco mude de widget.
                if ui.input(|i| i.key_pressed(Key::Tab)) && self.autocomplete() {
                    self.focus_input = true;
                }

                let edit = TextEdit::singleline(&mut self.input)
                    .id_salt("cmd_input_box")
                    .font(FontId::monospace(14.0))
                    .text_color(GUI_WHITE)
                    .frame(false)
                    .desired_width(ui.available_width());
                let resp = ui.add(edit);

                if self.focus_input {
                    resp.request_focus();
                    self.focus_input = false;
                }

                if resp.has_focus() {
                    if ui.input(|i| i.key_pressed(Key::ArrowUp)) {
                        self.history_up();
                    } else if ui.input(|i| i.key_pressed(Key::ArrowDown)) {
                        self.history_down();
                    }
                }

                if ui.input(|i| i.key_pressed(Key::Enter))
                    && !self.input_blocked
                    && (resp.lost_focus() || resp.has_focus())
                {
                    self.submit_input();
                    self.focus_input = true;
                }
            });
        });

        ui.add_space(2.0);
        ui.label(
            RichText::new(i18n::t(lang, "footer_help_gui").trim())
                .color(GUI_GRAY)
                .monospace()
                .size(11.5),
        );
    }

    fn render_creator_modal(&mut self, ctx: &egui::Context, allow_close_keys: bool) {
        if !self.creator_open {
            return;
        }
        let lang = self.lang;
        let screen = ctx.content_rect();
        ctx.layer_painter(egui::LayerId::new(
            egui::Order::Middle,
            egui::Id::new("creator_dim"),
        ))
        .rect_filled(screen, 0.0, Color32::from_rgba_unmultiplied(0, 0, 0, 220));

        let mut close_requested = allow_close_keys
            && ctx.input(|i| i.key_pressed(Key::Escape) || i.key_pressed(Key::Enter));

        let win_resp = egui::Window::new("creator_modal")
            .order(egui::Order::Foreground)
            .fade_in(false)
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .fixed_size(Vec2::new(420.0, 410.0))
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(
                Frame::new()
                    .fill(Color32::from_rgb(24, 24, 28))
                    .stroke(Stroke::new(1.5, GUI_PINK))
                    .inner_margin(Margin::same(16))
                    .corner_radius(CornerRadius::same(2)),
            )
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(i18n::t(lang, "creator_title"))
                                .color(GUI_PINK)
                                .monospace()
                                .strong()
                                .size(13.0),
                        );
                    });
                    ui.add_space(10.0);

                    if let Some(ref tex) = self.creator_texture {
                        let raw = tex.size_vec2();
                        let max_box = Vec2::new(360.0, 270.0);
                        let scale = (max_box.x / raw.x).min(max_box.y / raw.y).min(1.0);
                        let fitted = raw * scale;
                        ui.add(egui::Image::new((tex.id(), fitted)));
                    } else {
                        Frame::new()
                            .fill(Color32::from_rgb(34, 34, 40))
                            .stroke(Stroke::new(1.0, GUI_BORDER_DARK))
                            .inner_margin(Margin::same(24))
                            .show(ui, |ui| {
                                ui.set_min_size(Vec2::new(340.0, 220.0));
                                ui.centered_and_justified(|ui| {
                                    ui.label(
                                        RichText::new(i18n::t(lang, "creator_missing_image"))
                                            .color(GUI_GRAY)
                                            .monospace(),
                                    );
                                });
                            });
                    }

                    ui.add_space(14.0);
                    ui.label(
                        RichText::new(i18n::t(lang, "creator_message"))
                            .color(GUI_WHITE)
                            .monospace()
                            .strong()
                            .size(14.0),
                    );
                    ui.add_space(10.0);
                    if ui
                        .button(
                            RichText::new(i18n::t(lang, "creator_hint_close"))
                                .color(GUI_GRAY)
                                .monospace()
                                .size(12.0),
                        )
                        .clicked()
                    {
                        close_requested = true;
                    }
                });
            });

        if allow_close_keys {
            if let Some(inner) = win_resp {
                let modal_rect = inner.response.rect;
                let clicked_outside = ctx.input(|i| {
                    i.pointer.primary_clicked()
                        && i.pointer
                            .interact_pos()
                            .is_some_and(|pos| !modal_rect.contains(pos))
                });
                if clicked_outside {
                    close_requested = true;
                }
            }
        }

        if close_requested {
            self.creator_open = false;
            self.focus_input = true;
        }
    }
}

impl GuiApp {
    /// Ajusta a janela caso exceda a area do monitor (incluindo escala de DPI) mantendo-a
    /// inteiramente dentro da tela sem impedir maximizacao ou redimensionamento manual.
    fn limit_window_to_monitor(&mut self, ctx: &egui::Context) {
        if self.size_adjusted {
            return;
        }
        let (monitor, inner, outer, maximized) = ctx.input(|i| {
            (
                i.viewport().monitor_size,
                i.viewport().inner_rect,
                i.viewport().outer_rect,
                i.viewport().maximized,
            )
        });
        if maximized == Some(true) {
            self.size_adjusted = true;
            return;
        }
        if let (Some(monitor), Some(inner)) = (monitor, inner) {
            self.size_adjusted = true;
            let max_w = (monitor.x * 0.94).floor();
            let max_h = (monitor.y * 0.88).floor();
            let current = inner.size();
            if current.x > max_w || current.y > max_h {
                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(
                    current.x.min(max_w),
                    current.y.min(max_h),
                )));
            }
            if let Some(outer_rect) = outer {
                let outer_w = outer_rect.width().min(monitor.x);
                let outer_h = outer_rect.height().min(monitor.y);
                let nx = outer_rect.min.x.clamp(0.0, (monitor.x - outer_w).max(0.0));
                let ny = outer_rect.min.y.clamp(0.0, (monitor.y - outer_h).max(0.0));
                if (nx - outer_rect.min.x).abs() > 1.0 || (ny - outer_rect.min.y).abs() > 1.0 {
                    ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(Pos2::new(nx, ny)));
                }
            }
        }
    }

    /// Desenha toda a interface. Separado de `update` para permitir testes de layout sem janela.
    pub fn ui_root(&mut self, ctx: &egui::Context) {
        self.drain_messages();
        self.sync_textures(ctx);
        self.limit_window_to_monitor(ctx);

        if self.should_exit {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }

        if self.session_started.is_some() {
            ctx.request_repaint_after(Duration::from_secs(1));
        }

        let intro_elapsed = self
            .intro_started
            .map(|started| started.elapsed().as_secs_f32());
        if let Some(elapsed) = intro_elapsed {
            if elapsed >= INTRO_TOTAL_SECS {
                self.intro_started = None;
                self.focus_input = true;
            } else {
                let skip_requested = ctx.input(|i| {
                    i.key_pressed(Key::Enter)
                        || i.key_pressed(Key::Escape)
                        || i.key_pressed(Key::Space)
                        || i.pointer.primary_clicked()
                });
                if skip_requested {
                    self.intro_started = None;
                    self.focus_input = true;
                } else {
                    ctx.request_repaint();
                }
            }
        }

        let intro_active = self.intro_started.is_some();
        let creator_was_open = self.creator_open;
        self.input_blocked = creator_was_open || intro_active;
        if !creator_was_open && !intro_active {
            if self.confirmation.is_some() {
                if ctx.input(|i| i.key_pressed(Key::Escape)) {
                    self.confirm_pending(false);
                } else if ctx.input(|i| i.key_pressed(Key::S)) {
                    self.confirm_pending(true);
                }
            } else {
                if ctx.input(|i| {
                    i.key_pressed(Key::F10) || (i.modifiers.ctrl && i.key_pressed(Key::C))
                }) {
                    self.should_exit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    return;
                }
                if ctx.input(|i| i.key_pressed(Key::Escape)) {
                    self.input.clear();
                    self.history_cursor = None;
                }
            }
        }

        if let Some(started) = self.intro_started {
            let elapsed = started.elapsed().as_secs_f32();
            if elapsed >= INTRO_FADE_START_SECS {
                if self.bg_enabled {
                    if let Some(ref tex) = self.bg_texture {
                        paint_hd_background(ctx, tex, self.bg_brightness);
                    }
                } else {
                    ctx.layer_painter(egui::LayerId::background()).rect_filled(
                        ctx.content_rect(),
                        0.0,
                        GUI_BLACK,
                    );
                }

                if self.active_tab == GuiTab::Cleaner {
                    egui::TopBottomPanel::bottom("cmd_bar")
                        .resizable(false)
                        .show_separator_line(false)
                        .frame(
                            Frame::new()
                                .fill(Color32::TRANSPARENT)
                                .inner_margin(Margin {
                                    left: 12,
                                    right: 12,
                                    top: 0,
                                    bottom: 12,
                                }),
                        )
                        .show(ctx, |ui| self.render_input_bar(ui));
                }

                egui::CentralPanel::default()
                    .frame(
                        Frame::new()
                            .fill(Color32::TRANSPARENT)
                            .inner_margin(Margin::same(12)),
                    )
                    .show(ctx, |ui| self.render_main(ui));
            }
            self.render_startup_sequence(ctx, elapsed);
            return;
        }

        if self.bg_enabled {
            if let Some(ref tex) = self.bg_texture {
                paint_hd_background(ctx, tex, self.bg_brightness);
            }
        } else {
            ctx.layer_painter(egui::LayerId::background()).rect_filled(
                ctx.content_rect(),
                0.0,
                GUI_BLACK,
            );
        }

        if self.active_tab == GuiTab::Cleaner {
            egui::TopBottomPanel::bottom("cmd_bar")
                .resizable(false)
                .show_separator_line(false)
                .frame(
                    Frame::new()
                        .fill(Color32::TRANSPARENT)
                        .inner_margin(Margin {
                            left: 12,
                            right: 12,
                            top: 0,
                            bottom: 12,
                        }),
                )
                .show(ctx, |ui| self.render_input_bar(ui));
        }

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(Color32::TRANSPARENT)
                    .inner_margin(Margin::same(12)),
            )
            .show(ctx, |ui| self.render_main(ui));

        if self.creator_open {
            self.sync_textures(ctx);
            self.render_creator_modal(ctx, creator_was_open);
        }
    }
}

const INTRO_BG: Color32 = Color32::from_rgb(0x05, 0x05, 0x05);
const INTRO_GRAY: Color32 = Color32::from_rgb(0x73, 0x73, 0x73);
const INTRO_WHITE: Color32 = Color32::from_rgb(0xFF, 0xFF, 0xFF);
const INTRO_FADE_START_SECS: f32 = 3.9;
const INTRO_TOTAL_SECS: f32 = 4.5;

const EMBEDDED_INTRO_ART_PNG: &[u8] = include_bytes!("../../../assets/intro_art.png");
const INTRO_ASCII_RAMP: &[char] = &[
    ' ', '.', ':', '-', '=', '+', '*', '#', '%', '@', '░', '▒', '▓', '█',
];
const INTRO_GLITCH_CHARS: &[char] = &['#', '/', '_', 'X', '0', '1', '=', '%'];

const INTRO_BANNER_LINES: &[&str] = &[
    "██╗  ██╗███████╗████████╗ █████╗ ███╗   ███╗██╗███╗   ██╗",
    "██║ ██╔╝██╔════╝╚══██╔══╝██╔══██╗████╗ ████║██║████╗  ██║",
    "█████╔╝ █████╗     ██║   ███████║██╔████╔██║██║██╔██╗ ██║",
    "██╔═██╗ ██╔══╝     ██║   ██╔══██║██║╚██╔╝██║██║██║╚██╗██║",
    "██║  ██╗███████╗   ██║   ██║  ██║██║ ╚═╝ ██║██║██║ ╚████║",
    "╚═╝  ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝     ╚═╝╚═╝╚═╝  ╚═══╝",
    "             P   R   O   J   E   C   T",
];

fn intro_hash(a: u32, b: u32, c: u32) -> u32 {
    let mut x =
        a.wrapping_mul(0x9E37_79B1) ^ b.wrapping_mul(0x85EB_CA6B) ^ c.wrapping_mul(0xC2B2_AE35);
    x ^= x >> 16;
    x = x.wrapping_mul(0x7FEB_352D);
    x ^= x >> 15;
    x
}

fn intro_alpha(color: Color32, alpha: f32) -> Color32 {
    let a = (alpha.clamp(0.0, 1.0) * 255.0).round() as u8;
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), a)
}

fn intro_glitch_line(line: &str, row: usize, tick: u32, intensity: f32) -> String {
    if intensity <= 0.01 {
        return line.to_string();
    }
    line.chars()
        .enumerate()
        .map(|(col, ch)| {
            if ch == ' ' {
                return ' ';
            }
            let h = intro_hash(row as u32, col as u32, tick);
            if (h % 100) as f32 / 100.0 < intensity {
                INTRO_GLITCH_CHARS[(h as usize) % INTRO_GLITCH_CHARS.len()]
            } else {
                ch
            }
        })
        .collect()
}

fn intro_progress_bar(progress: f32) -> String {
    let clamped = progress.clamp(0.0, 1.0);
    let filled = (clamped * 20.0).round() as usize;
    let empty = 20usize.saturating_sub(filled);
    let pct = (clamped * 100.0).round() as u32;
    format!("[{}{}] {:>3}%", "█".repeat(filled), "░".repeat(empty), pct)
}

/// Converte bytes PNG/imagem em grade ASCII/Pixel Art monocromatica preservando aspect ratio ~0.5.
fn image_bytes_to_ascii_grid(bytes: &[u8], target_cols: usize) -> Option<Vec<Vec<(char, u8)>>> {
    let img = image::load_from_memory(bytes).ok()?;
    let (w, h) = (img.width(), img.height());
    if w == 0 || h == 0 || target_cols == 0 {
        return None;
    }
    let cols = target_cols.clamp(24, 140) as u32;
    let rows = (((h as f32 / w as f32) * cols as f32 * 0.52).round() as u32).clamp(16, 48);
    let resized = img
        .resize_exact(cols, rows, image::imageops::FilterType::Triangle)
        .to_rgba8();

    let mut grid = Vec::with_capacity(rows as usize);
    for y in 0..rows {
        let mut row = Vec::with_capacity(cols as usize);
        for x in 0..cols {
            let px = resized.get_pixel(x, y);
            let alpha = px[3] as f32 / 255.0;
            let raw_luma =
                (0.299 * px[0] as f32 + 0.587 * px[1] as f32 + 0.114 * px[2] as f32) * alpha;
            let norm = ((raw_luma / 255.0).clamp(0.0, 1.0)).powf(0.85);
            let luma = (norm * 255.0).round() as u8;
            let ch = if luma < 22 {
                ' '
            } else {
                let idx = ((norm * (INTRO_ASCII_RAMP.len() - 1) as f32).round() as usize)
                    .min(INTRO_ASCII_RAMP.len() - 1);
                INTRO_ASCII_RAMP[idx]
            };
            row.push((ch, luma));
        }
        grid.push(row);
    }
    Some(grid)
}

fn load_intro_art_grid() -> Option<Vec<Vec<(char, u8)>>> {
    let disk_candidates = [
        resolve_project_root().map(|root| root.join("assets").join("intro_art.png")),
        std::env::current_dir()
            .ok()
            .map(|dir| dir.join("assets").join("intro_art.png")),
    ];
    for candidate in disk_candidates.into_iter().flatten() {
        if let Ok(bytes) = read_regular_file_bounded(&candidate, MAX_CREATOR_IMAGE_BYTES) {
            if let Some(grid) = image_bytes_to_ascii_grid(&bytes, 88) {
                return Some(grid);
            }
        }
    }
    image_bytes_to_ascii_grid(EMBEDDED_INTRO_ART_PNG, 88)
}

impl GuiApp {
    pub fn start_intro(&mut self) {
        if self.intro_art.is_none() {
            self.intro_art = load_intro_art_grid();
        }
        self.intro_started = Some(Instant::now());
    }

    fn render_startup_sequence(&self, ctx: &egui::Context, elapsed: f32) {
        let fade = if elapsed >= INTRO_FADE_START_SECS {
            (1.0 - (elapsed - INTRO_FADE_START_SECS) / (INTRO_TOTAL_SECS - INTRO_FADE_START_SECS))
                .clamp(0.0, 1.0)
        } else {
            1.0
        };
        let lang = self.lang;
        let rect = ctx.content_rect();
        let layer = egui::LayerId::new(egui::Order::Foreground, egui::Id::new("startup_intro"));
        let painter = ctx.layer_painter(layer);

        painter.rect_filled(rect, 0.0, intro_alpha(INTRO_BG, fade));

        // Arte ASCII / Pixel Art gerada a partir de assets\intro_art.png:
        // Fase 1 (0.0s - 1.8s): revelacao progressiva por varredura.
        // Fases 2 e 3 (1.8s - 4.5s): glitch horizontal e fundo sutil em baixa opacidade.
        if let Some(ref grid) = self.intro_art {
            let art_rows = grid.len();
            let art_cols = grid.first().map_or(0, Vec::len);
            if art_rows > 0 && art_cols > 0 {
                let art_opacity = if elapsed < 1.8 {
                    1.0
                } else if elapsed < 2.25 {
                    1.0 - ((elapsed - 1.8) / 0.45) * 0.78
                } else {
                    0.22
                };
                let reveal_rows = if elapsed < 1.8 {
                    ((elapsed / 1.55).clamp(0.0, 1.0) * art_rows as f32).ceil() as usize
                } else {
                    art_rows
                };
                let glitch_intensity = if (1.8..2.25).contains(&elapsed) {
                    (1.0 - (elapsed - 1.8) / 0.45).powf(1.2) * 0.70
                } else {
                    0.0
                };
                let tick = (elapsed * 30.0) as u32;

                let cell_w = ((rect.width() * 0.76) / art_cols as f32).clamp(4.5, 8.0);
                let cell_h = (cell_w * 1.92).min((rect.height() * 0.80) / art_rows as f32);
                let total_w = art_cols as f32 * cell_w;
                let total_h = art_rows as f32 * cell_h;
                let start_x = rect.center().x - total_w * 0.5;
                let start_y = rect.center().y - total_h * 0.5 - 8.0;
                let art_font = FontId::monospace((cell_h * 0.96).clamp(8.0, 14.0));

                for (r, row) in grid.iter().take(reveal_rows).enumerate() {
                    let row_jitter = if glitch_intensity > 0.02 {
                        let h = intro_hash(r as u32, tick, 47) % 19;
                        (h as f32 - 9.0) * glitch_intensity * 2.4
                    } else {
                        0.0
                    };
                    let y = start_y + r as f32 * cell_h;
                    let is_scan_edge =
                        elapsed < 1.8 && r + 1 == reveal_rows && reveal_rows < art_rows;
                    for (c, &(ch, luma)) in row.iter().enumerate() {
                        if ch == ' ' {
                            continue;
                        }
                        let drawn_ch = if glitch_intensity > 0.02 {
                            let h = intro_hash(r as u32, c as u32, tick);
                            if (h % 100) as f32 / 100.0 < glitch_intensity * 0.55 {
                                INTRO_GLITCH_CHARS[(h as usize) % INTRO_GLITCH_CHARS.len()]
                            } else {
                                ch
                            }
                        } else {
                            ch
                        };
                        let base_col = if is_scan_edge || luma >= 185 {
                            INTRO_WHITE
                        } else if luma >= 100 {
                            GUI_LIGHT_GRAY
                        } else {
                            INTRO_GRAY
                        };
                        painter.text(
                            Pos2::new(start_x + c as f32 * cell_w + row_jitter, y),
                            egui::Align2::LEFT_TOP,
                            drawn_ch,
                            art_font.clone(),
                            intro_alpha(base_col, fade * art_opacity),
                        );
                    }
                }
            }
        }

        // Fase 2 e 3 (1.8s - 4.5s): Card glass monocromatico + Glitch + Banner ASCII + Subtitulo.
        if elapsed >= 1.8 {
            let glitch_progress = ((elapsed - 1.8) / 0.45).clamp(0.0, 1.0);
            let glitch_intensity = (1.0 - glitch_progress).powf(1.4) * 0.65;
            let tick = (elapsed * 30.0) as u32;
            let banner_font = FontId::monospace(14.0);
            let banner_line_h = 16.5;
            let banner_top = rect.center().y - 130.0;
            let card_w = 620.0_f32.min(rect.width() - 32.0);
            let card_rect = Rect::from_center_size(
                Pos2::new(rect.center().x, rect.center().y + 10.0),
                Vec2::new(card_w, 330.0_f32.min(rect.height() - 80.0)),
            );
            painter.rect(
                card_rect,
                CornerRadius::same(8),
                intro_alpha(GUI_PANEL_FILL, fade),
                Stroke::new(1.0, intro_alpha(GUI_BORDER_DARK, fade)),
                egui::StrokeKind::Inside,
            );

            for (idx, line) in INTRO_BANNER_LINES.iter().enumerate() {
                let jitter_x = if glitch_intensity > 0.02 {
                    let h = intro_hash(idx as u32, tick, 91) % 15;
                    (h as f32 - 7.0) * glitch_intensity * 2.2
                } else {
                    0.0
                };
                let rendered = intro_glitch_line(line, idx, tick, glitch_intensity);
                let color = if idx == INTRO_BANNER_LINES.len() - 1 {
                    INTRO_GRAY
                } else {
                    INTRO_WHITE
                };
                painter.text(
                    Pos2::new(
                        rect.center().x + jitter_x,
                        banner_top + idx as f32 * banner_line_h,
                    ),
                    egui::Align2::CENTER_CENTER,
                    rendered,
                    banner_font.clone(),
                    intro_alpha(color, fade),
                );
            }

            let subtitle_y = banner_top + INTRO_BANNER_LINES.len() as f32 * banner_line_h + 14.0;
            painter.text(
                Pos2::new(rect.center().x, subtitle_y),
                egui::Align2::CENTER_CENTER,
                i18n::t(lang, "intro_subtitle"),
                FontId::monospace(12.5),
                intro_alpha(INTRO_GRAY, fade),
            );

            // Fase 3 (3.0s - 4.5s): Checklist de boot + barra de progresso segmentada.
            if elapsed >= 3.0 {
                let checks = [
                    (3.00_f32, i18n::t(lang, "intro_check_1")),
                    (3.18_f32, i18n::t(lang, "intro_check_2")),
                    (3.36_f32, i18n::t(lang, "intro_check_3")),
                    (3.54_f32, i18n::t(lang, "intro_check_4")),
                ];
                let box_w = 500.0_f32.min(rect.width() - 48.0);
                let left_x = rect.center().x - box_w * 0.5;
                let right_x = rect.center().x + box_w * 0.5;
                let list_top = subtitle_y + 30.0;
                let row_h = 22.0;
                let check_font = FontId::monospace(13.0);

                for (idx, (start_t, label)) in checks.iter().enumerate() {
                    if elapsed < *start_t {
                        continue;
                    }
                    let y = list_top + idx as f32 * row_h;
                    let done = elapsed >= *start_t + 0.14;
                    let status_text = if done {
                        i18n::t(lang, "intro_ok")
                    } else {
                        "[ .. ]"
                    };
                    let label_color = if done { INTRO_WHITE } else { INTRO_GRAY };
                    painter.text(
                        Pos2::new(left_x, y),
                        egui::Align2::LEFT_CENTER,
                        *label,
                        check_font.clone(),
                        intro_alpha(label_color, fade),
                    );
                    painter.text(
                        Pos2::new(right_x, y),
                        egui::Align2::RIGHT_CENTER,
                        status_text,
                        check_font.clone(),
                        intro_alpha(INTRO_WHITE, fade),
                    );
                }

                let progress = ((elapsed - 3.0) / 0.85).clamp(0.0, 1.0);
                let bar_y = list_top + checks.len() as f32 * row_h + 18.0;
                painter.text(
                    Pos2::new(rect.center().x, bar_y),
                    egui::Align2::CENTER_CENTER,
                    intro_progress_bar(progress),
                    FontId::monospace(14.0),
                    intro_alpha(INTRO_WHITE, fade),
                );
            }
        }

        // Dica discreta de pulo no rodape.
        painter.text(
            Pos2::new(rect.center().x, rect.bottom() - 22.0),
            egui::Align2::CENTER_CENTER,
            i18n::t(lang, "intro_skip_hint"),
            FontId::monospace(11.5),
            intro_alpha(INTRO_GRAY, fade * 0.85),
        );
    }
}

impl eframe::App for GuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.ui_root(ctx);
    }
}

/// Calcula posicao inicial, tamanho interno e tamanho minimo proporcionais a area util do monitor
/// (em pontos logicos), garantindo que a janela caiba inteira na tela sem sair pelas bordas.
pub fn compute_initial_window_rect(work_origin: Pos2, work_size: Vec2) -> (Pos2, Vec2, Vec2) {
    let max_w = (work_size.x - 16.0).max(640.0);
    let max_h = (work_size.y - 38.0).max(460.0);
    let w = (work_size.x * 0.90).clamp(820.0, 1480.0).min(max_w).floor();
    let h = (work_size.y * 0.88).clamp(520.0, 920.0).min(max_h).floor();
    let min_w = 820.0_f32.min(w);
    let min_h = 500.0_f32.min(h);
    let outer_w = (w + 16.0).min(work_size.x);
    let outer_h = (h + 38.0).min(work_size.y);
    let pos_x = (work_origin.x + ((work_size.x - outer_w) * 0.5).max(0.0)).floor();
    let pos_y = (work_origin.y + ((work_size.y - outer_h) * 0.5).max(0.0)).floor();
    (
        Pos2::new(pos_x, pos_y),
        Vec2::new(w, h),
        Vec2::new(min_w, min_h),
    )
}

#[cfg(windows)]
fn detect_primary_work_area_logical() -> Option<(Pos2, Vec2)> {
    #[repr(C)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    const SPI_GETWORKAREA: u32 = 0x0030;
    #[link(name = "user32")]
    extern "system" {
        fn SystemParametersInfoW(
            ui_action: u32,
            ui_param: u32,
            pv_param: *mut std::ffi::c_void,
            f_win_ini: u32,
        ) -> i32;
        fn GetDpiForSystem() -> u32;
    }
    let mut rect = WinRect {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    let ok =
        unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut rect as *mut WinRect).cast(), 0) };
    if ok == 0 {
        return None;
    }
    let phys_w = (rect.right - rect.left) as f32;
    let phys_h = (rect.bottom - rect.top) as f32;
    if phys_w <= 0.0 || phys_h <= 0.0 {
        return None;
    }
    let dpi = unsafe { GetDpiForSystem() };
    let scale = if dpi >= 96 {
        (dpi as f32 / 96.0).max(1.0)
    } else {
        1.0
    };
    Some((
        Pos2::new((rect.left as f32) / scale, (rect.top as f32) / scale),
        Vec2::new(phys_w / scale, phys_h / scale),
    ))
}

#[cfg(not(windows))]
fn detect_primary_work_area_logical() -> Option<(Pos2, Vec2)> {
    None
}

/// Abre a janela grafica nativa (`eframe` / `egui`) do Ketamin Project.
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let default_lang = Lang::detect_default();
    let mut viewport =
        egui::ViewportBuilder::default().with_title(i18n::t(default_lang, "window_title"));
    if let Some((origin, work_size)) = detect_primary_work_area_logical() {
        let (pos, inner, min_inner) = compute_initial_window_rect(origin, work_size);
        viewport = viewport
            .with_position(pos)
            .with_inner_size(inner)
            .with_min_inner_size(min_inner);
    } else {
        viewport = viewport
            .with_inner_size([1120.0, 680.0])
            .with_min_inner_size([820.0, 500.0]);
    }
    if let Some(icon) = load_window_icon_from_branding() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        i18n::t(default_lang, "window_title"),
        options,
        Box::new(|cc| Ok(Box::new(GuiApp::boot_graphical(cc)))),
    )
    .map_err(|err| format!("falha ao iniciar interface grafica: {err}").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn gui_decodes_png_jpg_and_handles_missing_or_oversized_images_safely() {
        use std::time::{SystemTime, UNIX_EPOCH};

        // 1. Logo oficial e PNG em memoria
        let logo = decode_rgba_image_from_bytes(
            branding::LOGO_128_PNG,
            MAX_CREATOR_IMAGE_BYTES,
            MAX_CREATOR_IMAGE_DIM,
        )
        .expect("LOGO_128_PNG deve decodificar");
        assert_eq!(logo.size, [128, 128]);

        // 2. JPEG codificado em memoria via crate `image`
        let rgb = image::RgbImage::from_pixel(32, 24, image::Rgb([12, 34, 56]));
        let mut jpeg_bytes = Vec::new();
        image::DynamicImage::ImageRgb8(rgb)
            .write_to(&mut Cursor::new(&mut jpeg_bytes), image::ImageFormat::Jpeg)
            .expect("codifica JPEG em memoria");
        let decoded_jpg =
            decode_rgba_image_from_bytes(&jpeg_bytes, MAX_BG_IMAGE_BYTES, MAX_BG_IMAGE_DIM)
                .expect("JPEG deve decodificar em ColorImage");
        assert_eq!(decoded_jpg.size, [32, 24]);

        // 3. Fallback embutido do background
        assert!(embedded_bg_fallback().is_some());

        // 4. Recusa ausente, invalido e acima do limite de bytes
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ketamin-gui-img-test-{uniq}"));
        std::fs::create_dir_all(&dir).unwrap();

        assert_eq!(
            load_rgba_image_from_path(
                &dir.join("missing.png"),
                MAX_CREATOR_IMAGE_BYTES,
                MAX_CREATOR_IMAGE_DIM,
                &["png"],
            ),
            Err(CreatorImageError::Missing)
        );
        assert!(matches!(
            decode_rgba_image_from_bytes(b"invalid", 1024, 100),
            Err(CreatorImageError::Invalid(_))
        ));
        let oversized = vec![0u8; 64];
        assert_eq!(
            decode_rgba_image_from_bytes(&oversized, 32, 100),
            Err(CreatorImageError::TooLargeBytes(64))
        );

        // 5. Se assets\creator\creator.png existir no projeto, deve decodificar em HD
        if let Some(real_creator) = resolve_creator_image_path() {
            let loaded = load_rgba_image_from_path(
                &real_creator,
                MAX_CREATOR_IMAGE_BYTES,
                MAX_CREATOR_IMAGE_DIM,
                &["png"],
            )
            .expect("assets\\creator\\creator.png real deve decodificar em ColorImage");
            assert!(loaded.size[0] > 0 && loaded.size[1] > 0);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gui_commands_history_autocomplete_and_bg_persistence_work_in_both_languages() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("ketamin-gui-cmd-test-{uniq}"));
        let bg_dir = root.join("assets").join("backgrounds");
        std::fs::create_dir_all(&bg_dir).unwrap();
        std::fs::write(bg_dir.join("default.png"), branding::LOGO_64_PNG).unwrap();
        std::fs::write(bg_dir.join("dark.png"), branding::LOGO_128_PNG).unwrap();

        let mut app = GuiApp::with_lang(Lang::PtBr);
        app.load_runtime_background(root.clone());
        assert_eq!(app.bg_filename.as_deref(), Some("default.png"));

        // Tab autocompleta
        app.input = "/cr".into();
        assert!(app.autocomplete());
        assert_eq!(app.input, "/creator");

        // Submeter comandos registra no historico e navega com setas cima/baixo
        app.input = "/modo".into();
        app.submit_input();
        assert_eq!(app.mode, Mode::Tor);

        app.input = "/bg dark.png".into();
        app.submit_input();
        assert_eq!(app.bg_filename.as_deref(), Some("dark.png"));

        app.input = "/bg brilho 20".into();
        app.submit_input();
        assert_eq!(app.bg_brightness, 20);

        app.input = "rascunho".into();
        app.history_up();
        assert_eq!(app.input, "/bg brilho 20");
        app.history_up();
        assert_eq!(app.input, "/bg dark.png");
        app.history_down();
        assert_eq!(app.input, "/bg brilho 20");
        app.history_down();
        assert_eq!(app.input, "rascunho");

        // Kill switch comandos geram Command esperado sem acionar servico real
        assert!(app.execute_command("/ativar"));
        assert!(matches!(
            app.pending_service_command.take(),
            Some(Command::Activate { mode: Mode::Tor })
        ));
        assert!(app.execute_command("/panico"));
        assert!(matches!(
            app.pending_service_command.take(),
            Some(Command::Panic {})
        ));
        assert!(app.execute_command("/desfazer"));
        assert!(matches!(
            app.pending_service_command.take(),
            Some(Command::Undo {})
        ));

        // Modal /creator abre por Enter na barra (sem piscar/fechar no mesmo frame),
        // fica acima do escurecimento de fundo e fecha no Esc em frame subsequente.
        {
            #[allow(clippy::too_many_arguments)]
            fn collect_paint_order(
                shape: &egui::epaint::Shape,
                dim_color: Color32,
                modal_color: Color32,
                modal_msg: &str,
                dim_idx: &mut Option<usize>,
                modal_frame_idx: &mut Option<usize>,
                modal_text_idx: &mut Option<usize>,
                cursor: &mut usize,
            ) {
                match shape {
                    egui::epaint::Shape::Vec(v) => {
                        for s in v {
                            collect_paint_order(
                                s,
                                dim_color,
                                modal_color,
                                modal_msg,
                                dim_idx,
                                modal_frame_idx,
                                modal_text_idx,
                                cursor,
                            );
                        }
                    }
                    egui::epaint::Shape::Rect(r) => {
                        if r.fill == dim_color && dim_idx.is_none() {
                            *dim_idx = Some(*cursor);
                        }
                        if r.fill == modal_color && modal_frame_idx.is_none() {
                            *modal_frame_idx = Some(*cursor);
                        }
                        *cursor += 1;
                    }
                    egui::epaint::Shape::Text(t) => {
                        if t.galley.job.text == modal_msg && modal_text_idx.is_none() {
                            *modal_text_idx = Some(*cursor);
                        }
                        *cursor += 1;
                    }
                    _ => {
                        *cursor += 1;
                    }
                }
            }
            let ctx = egui::Context::default();
            configure_cmd_fonts_and_visuals(&ctx);

            app.creator_open = false;
            app.input = "/creator".to_string();
            app.focus_input = true;

            // Frame de aquecimento para focar o campo de comando
            let warmup = egui::RawInput {
                time: Some(0.0),
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1229.0, 633.0))),
                ..Default::default()
            };
            let _ = ctx.run(warmup, |ctx| app.ui_root(ctx));

            // Frame com Enter enviando "/creator": modal deve abrir e permanecer aberto
            let submit_input = egui::RawInput {
                time: Some(0.1),
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1229.0, 633.0))),
                events: vec![egui::Event::Key {
                    key: Key::Enter,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }],
                ..Default::default()
            };
            let _ = ctx.run(submit_input, |ctx| app.ui_root(ctx));
            assert!(
                app.creator_open,
                "/creator nao pode fechar no mesmo frame do Enter"
            );

            // Frames subsequentes sem teclas mantem o modal aberto acima do escurecimento
            let mut last_shapes = Vec::new();
            for step in 0..3 {
                let input = egui::RawInput {
                    time: Some(0.2 + step as f64 * 0.5),
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1229.0, 633.0))),
                    ..Default::default()
                };
                last_shapes = ctx.run(input, |ctx| app.ui_root(ctx)).shapes;
                assert!(app.creator_open);
            }
            let dim_color = Color32::from_rgba_unmultiplied(0, 0, 0, 220);
            let modal_color = Color32::from_rgb(24, 24, 28);
            let modal_msg = i18n::t(app.lang, "creator_message");
            let mut dim_idx = None;
            let mut modal_frame_idx = None;
            let mut modal_text_idx = None;
            let mut cursor = 0;
            for clipped in &last_shapes {
                collect_paint_order(
                    &clipped.shape,
                    dim_color,
                    modal_color,
                    modal_msg,
                    &mut dim_idx,
                    &mut modal_frame_idx,
                    &mut modal_text_idx,
                    &mut cursor,
                );
            }
            let dim_pos = dim_idx.expect("overlay de escurecimento creator_dim deve existir");
            let frame_pos = modal_frame_idx.expect("painel creator_modal deve existir");
            let text_pos = modal_text_idx.expect("mensagem do /creator deve existir");
            assert!(
                dim_pos < frame_pos && frame_pos < text_pos,
                "creator_dim ({dim_pos}) deve ser pintado antes de creator_modal ({frame_pos}) e texto ({text_pos})"
            );

            // Esc em frame subsequente fecha o modal
            let esc_input = egui::RawInput {
                time: Some(2.0),
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1229.0, 633.0))),
                events: vec![egui::Event::Key {
                    key: Key::Escape,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }],
                ..Default::default()
            };
            let _ = ctx.run(esc_input, |ctx| app.ui_root(ctx));
            assert!(
                !app.creator_open,
                "Esc em frame subsequente deve fechar /creator"
            );
        }

        // /bg off desativa e alterna idioma pt-BR <-> en
        assert!(app.execute_command("/bg off"));
        assert!(!app.bg_enabled);
        assert!(app.execute_command("/lang"));
        assert_eq!(app.lang, Lang::En);

        // Persistencia salva somente nome relativo sem caminho absoluto
        let cfg_raw =
            std::fs::read_to_string(root.join(ketamin_tui::background::LOCAL_UI_CONFIG_FILE))
                .expect(".ketamin-ui.json deve existir");
        assert!(cfg_raw.contains("\"dark.png\""));
        assert!(!cfg_raw.contains('\\'));
        assert!(!cfg_raw.contains('/'));
        assert!(!cfg_raw.contains("Users"));

        // /sair encerra sinalizando should_exit = true
        assert!(!app.execute_command("/sair"));
        assert!(app.should_exit);

        let _ = std::fs::remove_dir_all(&root);
    }

    // ---------------------------------------------------------------- layout headless

    fn text_shapes(shapes: &[egui::epaint::ClippedShape]) -> Vec<(String, Rect, Rect)> {
        fn walk(shape: &egui::epaint::Shape, clip: Rect, out: &mut Vec<(String, Rect, Rect)>) {
            match shape {
                egui::epaint::Shape::Text(t) => {
                    if !t.galley.job.text.is_empty() {
                        out.push((t.galley.job.text.clone(), t.visual_bounding_rect(), clip));
                    }
                }
                egui::epaint::Shape::Vec(v) => {
                    for s in v {
                        walk(s, clip, out);
                    }
                }
                _ => {}
            }
        }
        let mut out = Vec::new();
        for clipped in shapes {
            walk(&clipped.shape, clipped.clip_rect, &mut out);
        }
        out
    }

    fn render_frames(app: &mut GuiApp, w: f32, h: f32) -> Vec<(String, Rect, Rect)> {
        let ctx = egui::Context::default();
        configure_cmd_fonts_and_visuals(&ctx);
        let mut texts = Vec::new();
        for _ in 0..5 {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(w, h))),
                ..Default::default()
            };
            let out = ctx.run(input, |ctx| app.ui_root(ctx));
            texts = text_shapes(&out.shapes);
        }
        texts
    }

    fn fully_visible(rect: Rect, clip: Rect, screen: Rect) -> bool {
        let tol = 0.75;
        rect.min.x >= clip.min.x - tol
            && rect.max.x <= clip.max.x + tol
            && rect.min.y >= clip.min.y - tol
            && rect.max.y <= clip.max.y + tol
            && screen.expand(tol).contains_rect(rect)
    }

    fn assert_layout(lang: Lang, w: f32, h: f32, long_vpn: bool, blocking: bool) {
        let mut app = GuiApp::with_lang(lang);
        if long_vpn {
            app.snapshot.vpn = VpnView::Connected {
                name: "WireGuard Tunnel com nome de adaptador bastante longo".into(),
                luid: u64::MAX / 3,
            };
        }
        if blocking {
            app.snapshot.kill_switch = KillSwitchView::Blocking;
            app.snapshot.panic_hold = false;
        }
        let texts = render_frames(&mut app, w, h);
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(w, h));
        let tag = format!("{lang:?} {w}x{h} long_vpn={long_vpn} blocking={blocking}");

        // 1. todos os indicadores aparecem inteiros, ao mesmo tempo
        let (vpn_val, _) = format_vpn_line_in(lang, &app.snapshot.vpn);
        let (ks_val, _) = format_kill_switch_line_in(lang, &app.snapshot);
        let mut expected = vec![
            format!("{}{}", i18n::t(lang, "label_vpn").trim_start(), vpn_val),
            format!(
                "{}{}",
                i18n::t(lang, "label_kill_switch").trim_start(),
                ks_val
            ),
        ];
        for (key, feat) in [
            ("label_tor", app.snapshot.tor),
            ("label_firefox", app.snapshot.firefox),
            ("label_fingerprint", app.snapshot.fingerprint),
            ("label_telemetry", app.snapshot.telemetria),
            ("label_traces", app.snapshot.rastros),
        ] {
            let (v, _) = format_feature_line_in(lang, feat);
            expected.push(format!("{}{}", i18n::t(lang, key).trim_start(), v));
        }
        for want in &expected {
            let found = texts
                .iter()
                .find(|(t, _, _)| t == want)
                .unwrap_or_else(|| panic!("[{tag}] indicador ausente: {want:?}"));
            assert!(
                fully_visible(found.1, found.2, screen),
                "[{tag}] indicador cortado: {want:?} rect={:?} clip={:?}",
                found.1,
                found.2
            );
        }

        // 2. todas as acoes rapidas aparecem inteiras (comando + descricao)
        for (cmd, key) in gui_quick_actions(lang) {
            let cmd_hit = texts
                .iter()
                .find(|(t, _, _)| t.trim_start_matches(">_ ").trim() == *cmd)
                .unwrap_or_else(|| panic!("[{tag}] acao ausente: {cmd}"));
            assert!(
                fully_visible(cmd_hit.1, cmd_hit.2, screen),
                "[{tag}] acao cortada: {cmd} rect={:?} clip={:?}",
                cmd_hit.1,
                cmd_hit.2
            );
            let desc = i18n::t(lang, key);
            let desc_hit = texts
                .iter()
                .find(|(t, r, _)| {
                    t == desc
                        && r.min.x >= cmd_hit.1.max.x - 1.0
                        && r.center().y >= cmd_hit.1.min.y - 4.0
                        && r.center().y <= cmd_hit.1.max.y + 4.0
                })
                .unwrap_or_else(|| panic!("[{tag}] descricao ausente: {desc}"));
            assert!(
                fully_visible(desc_hit.1, desc_hit.2, screen),
                "[{tag}] descricao cortada: {desc}"
            );
            assert!(
                desc_hit.1.min.x > cmd_hit.1.max.x,
                "[{tag}] sobreposicao comando/descricao: {cmd} vs {desc}"
            );
        }

        let start_label = i18n::t(lang, "launch_btn_start");
        let start_hit = texts
            .iter()
            .find(|(t, _, _)| t == start_label)
            .unwrap_or_else(|| panic!("[{tag}] botao iniciar ausente: {start_label}"));
        assert!(
            fully_visible(start_hit.1, start_hit.2, screen),
            "[{tag}] botao iniciar cortado: rect={:?} clip={:?}",
            start_hit.1,
            start_hit.2
        );

        // 3. nenhum texto fora das areas rolaveis pode estar cortado (sem rolagem horizontal)
        for (text, rect, clip) in &texts {
            let in_launch_scroll = rect.min.x >= app.launch_modes_rect.min.x - 4.0
                && rect.max.x <= app.launch_modes_rect.max.x + 4.0
                && rect.min.y >= app.launch_modes_rect.min.y - 4.0;
            if app.log_panel_rect.contains(rect.center()) || in_launch_scroll {
                continue;
            }
            assert!(
                fully_visible(*rect, *clip, screen),
                "[{tag}] texto cortado: {text:?} rect={rect:?} clip={clip:?}"
            );
        }

        // 4. painel Atividade local amplo, no centro e dentro da janela
        let log = app.log_panel_rect;
        assert!(
            screen.expand(0.75).contains_rect(log),
            "[{tag}] log fora da janela: {log:?}"
        );
        assert!(
            log.width() >= (w - 20.0) * 0.50,
            "[{tag}] log estreito: {} em {w}",
            log.width()
        );
        assert!(
            log.height() >= (h * 0.36).max(MIN_ROW2_HEIGHT),
            "[{tag}] log baixo: {}",
            log.height()
        );
    }

    #[test]
    fn gui_layout_shows_every_indicator_and_action_and_gives_log_room_at_all_sizes() {
        // 0. Dimensionamento inicial proporcional ao monitor / DPI (1366x768 e 1920x1080)
        for (work_w, work_h) in [
            (1366.0, 728.0),  // 1366x768 em 100% DPI
            (1092.8, 582.4),  // 1366x768 em 125% DPI
            (1920.0, 1040.0), // 1920x1080 em 100% DPI
            (1536.0, 832.0),  // 1920x1080 em 125% DPI
        ] {
            let (pos, inner, min_inner) =
                compute_initial_window_rect(Pos2::ZERO, Vec2::new(work_w, work_h));
            assert!(pos.x >= 0.0 && pos.y >= 0.0);
            assert!(pos.x + inner.x <= work_w);
            assert!(pos.y + inner.y + 38.0 <= work_h);
            assert!(min_inner.x <= inner.x && min_inner.y <= inner.y);
        }

        // 1. Verificacao visual sem cortes em 1366x768 (100%/125% DPI) e 1920x1080
        for lang in [Lang::PtBr, Lang::En] {
            for (w, h) in [
                (983.0, 520.0),  // 1366x768 @ 125% DPI (tamanho calculado para 1092x582)
                (983.0, 507.0),  // 1366x768 @ 125% DPI (area compacta)
                (1229.0, 633.0), // 1366x768 @ 100% DPI
                (1366.0, 768.0),
                (1480.0, 900.0), // 1920x1080 @ 100% DPI
                (1920.0, 1080.0),
            ] {
                assert_layout(lang, w, h, false, false);
                assert_layout(lang, w, h, true, false);
            }
            assert_layout(lang, 1229.0, 633.0, true, true);
            assert_layout(lang, 1480.0, 900.0, false, true);
        }

        // 2. Atividade local ocupa parcela ampla (> 52% da largura util e > 48% da altura)
        let mut app_hd = GuiApp::with_lang(Lang::PtBr);
        render_frames(&mut app_hd, 1229.0, 633.0);
        assert!(
            app_hd.log_panel_rect.width() >= (1229.0 - 20.0) * 0.52,
            "{:?}",
            app_hd.log_panel_rect
        );
        assert!(
            app_hd.log_panel_rect.height() >= 633.0 * 0.48,
            "{:?}",
            app_hd.log_panel_rect
        );

        // 3. Em 1920x1080 (janela maximizada ou padrao ampla) o log cresce junto com a janela
        let mut wide = GuiApp::with_lang(Lang::PtBr);
        render_frames(&mut wide, 1920.0, 1080.0);
        assert!(wide.log_panel_rect.width() > app_hd.log_panel_rect.width() + 350.0);
        assert!(wide.log_panel_rect.height() > app_hd.log_panel_rect.height() + 300.0);
    }

    #[test]
    fn gui_missing_browsers_emits_actionable_hint_in_both_languages() {
        let root =
            std::env::temp_dir().join(format!("ketamin-missing-browsers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let missing = missing_browser_artifacts(&root);
        assert_eq!(missing.len(), EXPECTED_BROWSER_ARTIFACTS.len());

        for lang in [Lang::PtBr, Lang::En] {
            let mut app = GuiApp::with_lang(lang);
            app.apply_service_payload(Payload::Rejected(
                "nenhum navegador encontrado em C:\\KetaminTest\\browsers (modo casual)".into(),
            ));
            let expected_hint = i18n::t(lang, "gui_note_prepare_browsers_hint");
            assert!(
                app.log.iter().any(|line| line == expected_hint),
                "esperado aviso de preparo em {lang:?}: {:?}",
                app.log
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn gui_navigate_action_and_profile_shortcuts_enforce_admission_in_both_languages() {
        for lang in [Lang::PtBr, Lang::En] {
            let mut app = GuiApp::with_lang(lang);

            // 1. Sem VPN: /navegar recusa de forma segura
            app.run_command_string("/navegar");
            assert_eq!(app.session_state, i18n::t(lang, "session_state_blocked"));
            assert!(app
                .log
                .iter()
                .any(|l| l == i18n::t(lang, "gui_note_navigate_blocked_vpn")));

            // 2. Com VPN conectada, mas Corta-rede desligado: recusa pelo Corta-rede
            app.snapshot.vpn = VpnView::Connected {
                name: "WireGuard Test".into(),
                luid: 99,
            };
            app.snapshot.kill_switch = KillSwitchView::Inactive;
            assert!(!app.trigger_navigate(NavigateTarget::FirefoxFortaleza));
            assert_eq!(app.mode, Mode::Strict);
            assert!(app
                .log
                .iter()
                .any(|l| l == i18n::t(lang, "gui_note_navigate_blocked_ks")));

            // 3. Em trava de panico: recusa imediata
            app.snapshot.kill_switch = KillSwitchView::Armed;
            app.snapshot.panic_hold = true;
            assert!(!app.trigger_navigate(NavigateTarget::Tor));
            assert_eq!(app.mode, Mode::Tor);
            assert!(app
                .log
                .iter()
                .any(|l| l == i18n::t(lang, "gui_note_navigate_blocked_panic")));

            // 4. Tudo armado: admissao local liberada
            app.snapshot.panic_hold = false;
            assert!(check_navigate_admission(&app.snapshot).is_ok());
        }

        // 5. Clique headless no seletor de modo Fortress + botao START SESSION
        let mut app = GuiApp::with_lang(Lang::PtBr);
        let ctx = egui::Context::default();
        configure_cmd_fonts_and_visuals(&ctx);
        let texts = render_frames(&mut app, 1229.0, 633.0);
        let mode_hit = texts
            .iter()
            .find(|(t, _, _)| t == i18n::t(Lang::PtBr, "launch_mode_fortress_title"))
            .expect("seletor Fortress Mode ausente");
        let click_pos = mode_hit.1.center();

        let move_input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1229.0, 633.0))),
            time: Some(1.0),
            events: vec![egui::Event::PointerMoved(click_pos)],
            ..Default::default()
        };
        let _ = ctx.run(move_input, |ctx| app.ui_root(ctx));

        let press_input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1229.0, 633.0))),
            time: Some(1.05),
            events: vec![egui::Event::PointerButton {
                pos: click_pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            }],
            ..Default::default()
        };
        let _ = ctx.run(press_input, |ctx| app.ui_root(ctx));

        let release_input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1229.0, 633.0))),
            time: Some(1.10),
            events: vec![egui::Event::PointerButton {
                pos: click_pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }],
            ..Default::default()
        };
        let _ = ctx.run(release_input, |ctx| app.ui_root(ctx));
        assert_eq!(app.launch_preset, LaunchPreset::Fortress);
        assert_eq!(app.mode, Mode::Strict);

        let start_hit = texts
            .iter()
            .find(|(t, _, _)| t == i18n::t(Lang::PtBr, "launch_btn_start"))
            .expect("botao START SESSION ausente");
        let start_pos = start_hit.1.center();
        for (t, pressed) in [(1.20, true), (1.25, false)] {
            let inp = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1229.0, 633.0))),
                time: Some(t),
                events: vec![egui::Event::PointerButton {
                    pos: start_pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                }],
                ..Default::default()
            };
            let _ = ctx.run(inp, |ctx| app.ui_root(ctx));
        }
        assert_eq!(app.mode, Mode::Strict);
        assert_eq!(
            app.pending_navigate_after_activate,
            Some(NavigateTarget::FirefoxFortaleza)
        );
        assert!(app
            .log
            .iter()
            .any(|l| l.contains(i18n::t(Lang::PtBr, "note_activate_request_prefix"))));
    }

    #[test]
    fn gui_exports_sanitized_html_bulletin_with_embedded_logo() {
        let dir = std::env::temp_dir().join(format!("ketamin-reports-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let mut app = GuiApp::with_lang(Lang::PtBr);
        app.snapshot.vpn = VpnView::Connected {
            name: r"Adapter C:\Users\tester\vpn".into(),
            luid: 7,
        };
        app.export_html_bulletin_to(&dir);

        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(entries.len(), 1);
        let html = std::fs::read_to_string(entries[0].path()).unwrap();
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("data:image/png;base64,iVBORw0KGgo"));
        assert!(!html.to_ascii_lowercase().contains(r"\users\tester"));
        assert!(app.log.iter().any(|l| l.contains("ketamin-boletim-")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn internal_session_pref_lines_are_filtered_from_activity_log() {
        assert!(is_internal_session_stream_line(
            "KETAMIN_SESSION\tPREF\tprivacy.resistFingerprinting\tVERIFIED"
        ));
        assert!(is_internal_session_stream_line(
            "KETAMIN_SESSIONPREF privacy.resistFingerprinting"
        ));
        assert!(!is_internal_session_stream_line(
            "Perfil Firefox removido por exclusao normal."
        ));
    }

    #[test]
    fn gui_limpar_switches_to_integrated_cleaner_tab_and_renders_controls_in_both_languages() {
        for lang in [Lang::PtBr, Lang::En] {
            let mut app = GuiApp::with_lang(lang);
            assert_eq!(app.active_tab, GuiTab::Main);

            app.run_command_string("/limpar");
            assert_eq!(app.active_tab, GuiTab::Cleaner);

            let texts = render_frames(&mut app, 1229.0, 633.0);
            for expected in [
                i18n::t(lang, "tab_main_panel").to_string(),
                i18n::t(lang, "tab_cleaner").to_string(),
                i18n::t(lang, "cleaner_title").to_string(),
                i18n::t(lang, "cleaner_btn_deselect_all").to_string(),
                i18n::t(lang, "cleaner_btn_dry_run").to_string(),
                trf(
                    lang,
                    "cleaner_btn_execute",
                    &[("count", CleanerCategoryId::ALL.len().to_string())],
                ),
                i18n::t(lang, "cleaner_btn_back").to_string(),
                i18n::t(lang, "cleaner_cat_recentes_title").to_string(),
                i18n::t(lang, "cleaner_cat_mru_title").to_string(),
                i18n::t(lang, "cleaner_empty_report").to_string(),
            ] {
                assert!(
                    texts.iter().any(|(t, _, _)| t == &expected),
                    "elemento {expected:?} ausente na aba LimpaRastros ({lang:?})"
                );
            }

            // Ao desmarcar tudo, alterna para Selecionar Tudo e avisa que 0 estao selecionadas
            app.cleaner_selected.fill(false);
            let zero_texts = render_frames(&mut app, 1229.0, 633.0);
            assert!(zero_texts
                .iter()
                .any(|(t, _, _)| t == i18n::t(lang, "cleaner_btn_select_all")));
            assert!(zero_texts
                .iter()
                .any(|(t, _, _)| t == i18n::t(lang, "cleaner_no_selection")));

            let tall_texts = render_frames(&mut app, 1229.0, 1200.0);
            for key in ["cleaner_cat_dns_title", "cleaner_cat_sessions_title"] {
                let expected = i18n::t(lang, key);
                assert!(
                    tall_texts.iter().any(|(t, _, _)| t == expected),
                    "elemento {key} ({expected:?}) ausente em viewport alto ({lang:?})"
                );
            }
        }
    }

    #[test]
    fn startup_sequence_renders_all_phases_and_skips_cleanly_in_both_languages() {
        assert_eq!(intro_progress_bar(0.0), "[░░░░░░░░░░░░░░░░░░░░]   0%");
        assert_eq!(intro_progress_bar(1.0), "[████████████████████] 100%");
        assert_eq!(intro_glitch_line("KETAMIN", 0, 1, 0.0), "KETAMIN");

        let grid = image_bytes_to_ascii_grid(EMBEDDED_INTRO_ART_PNG, 88)
            .expect("assets/intro_art.png deve converter para grade ASCII");
        assert!(!grid.is_empty());
        assert_eq!(grid[0].len(), 88);
        assert!(grid.iter().flatten().any(|&(ch, _)| ch != ' '));

        for lang in [Lang::PtBr, Lang::En] {
            let mut app = GuiApp::with_lang(lang);
            assert!(app.intro_started.is_none());

            // /intro e /boot reiniciam a animacao e registram no log
            app.run_command_string("/intro");
            assert!(app.intro_started.is_some());
            assert!(app.intro_art.is_some());
            assert!(app
                .log
                .iter()
                .any(|line| line.contains(i18n::t(lang, "intro_restarted"))));

            let ctx = egui::Context::default();
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1120.0, 680.0))),
                ..Default::default()
            };

            // Renderiza todas as 3 fases (revelacao pixel art, glitch/banner, checklist/fade) sem panics
            for secs in [0.5_f32, 1.85, 2.4, 3.3, 4.1] {
                app.intro_started = Some(Instant::now() - Duration::from_secs_f32(secs));
                let _ = ctx.run(raw.clone(), |ctx| app.ui_root(ctx));
                assert!(app.intro_started.is_some());
            }

            // Pular com Enter, Escape e Space
            for key in [Key::Enter, Key::Escape, Key::Space] {
                app.run_command_string("/boot");
                assert!(app.intro_started.is_some());
                let skip_input = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1120.0, 680.0))),
                    events: vec![egui::Event::Key {
                        key,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: egui::Modifiers::NONE,
                    }],
                    ..Default::default()
                };
                let _ = ctx.run(skip_input, |ctx| app.ui_root(ctx));
                assert!(
                    app.intro_started.is_none(),
                    "intro deveria pular ao pressionar {key:?} ({lang:?})"
                );
            }

            // Conclusao automatica apos INTRO_TOTAL_SECS
            app.intro_started =
                Some(Instant::now() - Duration::from_secs_f32(INTRO_TOTAL_SECS + 0.1));
            let _ = ctx.run(raw, |ctx| app.ui_root(ctx));
            assert!(app.intro_started.is_none());
        }
    }

    #[test]
    fn bilingual_commands_creator_fallback_and_english_default_work_cleanly() {
        assert_eq!(Lang::detect_default(), Lang::En);
        assert!(decode_rgba_image_from_bytes(
            EMBEDDED_CREATOR_PNG,
            MAX_CREATOR_IMAGE_BYTES,
            MAX_CREATOR_IMAGE_DIM
        )
        .is_ok());

        // Autocomplete respeita o idioma ativo
        assert_eq!(autocomplete_command_in(Lang::En, "/a"), Some("/activate"));
        assert_eq!(autocomplete_command_in(Lang::En, "/u"), Some("/undo"));
        assert_eq!(autocomplete_command_in(Lang::En, "/c"), Some("/clean"));
        assert_eq!(autocomplete_command_in(Lang::En, "/p"), Some("/panic"));
        assert_eq!(autocomplete_command_in(Lang::En, "/l"), Some("/language"));
        assert_eq!(autocomplete_command_in(Lang::PtBr, "/a"), Some("/ativar"));
        assert_eq!(autocomplete_command_in(Lang::PtBr, "/d"), Some("/desfazer"));
        assert_eq!(autocomplete_command_in(Lang::PtBr, "/l"), Some("/limpar"));
        assert_eq!(autocomplete_command_in(Lang::PtBr, "/p"), Some("/panico"));
        assert_eq!(autocomplete_command_in(Lang::PtBr, "/i"), Some("/idioma"));

        // Parser aceita ambos os idiomas e /help exibe Quick Start + categorias
        let mut app = GuiApp::with_lang(Lang::En);
        assert!(app.execute_command("/activate"));
        assert!(matches!(
            app.pending_service_command.take(),
            Some(Command::Activate { .. })
        ));
        assert!(app.execute_command("/ativar"));
        assert!(matches!(
            app.pending_service_command.take(),
            Some(Command::Activate { .. })
        ));
        assert!(app.execute_command("/undo"));
        assert!(matches!(
            app.pending_service_command.take(),
            Some(Command::Undo {})
        ));
        assert!(app.execute_command("/panic"));
        assert!(matches!(
            app.pending_service_command.take(),
            Some(Command::Panic {})
        ));
        assert!(app.execute_command("/clean"));
        assert_eq!(app.active_tab, GuiTab::Cleaner);
        assert!(app.execute_command("/language"));
        assert_eq!(app.lang, Lang::PtBr);
        assert!(app.execute_command("/creator"));
        assert!(app.creator_open);
        assert!(app.creator_image.is_some());

        app.log.clear();
        assert!(app.execute_command("/help"));
        assert!(app
            .log
            .iter()
            .any(|l| l.contains(i18n::t(Lang::PtBr, "help_quickstart_steps"))));
        assert!(app
            .log
            .iter()
            .any(|l| l.contains(i18n::t(Lang::PtBr, "help_cat_network"))));
    }
}
