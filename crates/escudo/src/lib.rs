//! Escudo na bandeja do Windows (system tray) para o Ketamin Project.
//!
//! Responsabilidades:
//! - Refletir o semaforo real do `StatusSnapshot` (via IPC) e do Raio-X (`LeakReport`) usando os
//!   PNGs oficiais de `ketamin_core::branding::tray_icon_png`.
//! - Responder a clique simples, duplo clique (abrir/focar Central) e clique direito (menu de
//!   contexto com 9 itens 100% bilingues `pt-BR`/`en`).
//! - Disparar a Caixa de avisos (notificacoes nativas) em eventos criticos sem repetir alertas.
//! - Executar toda a logica pura e testes unitarios em memoria usando `FakeShieldIpcClient` e
//!   `FakeTrayBackend`, sem tocar no registro, firewall ou bandeja real no host.

use ketamin_core::{
    branding::{self, SemaphoreState},
    i18n::{self, Lang},
    leak::LeakReport,
    snapshot::{Feature, KillSwitchView, StatusSnapshot, VpnView},
    KetaminMode, Mode,
};
use ketamin_protocol::{Command, Payload};

#[cfg(windows)]
pub mod win32;

#[cfg(windows)]
pub use win32::run;

#[cfg(not(windows))]
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    Err("o Escudo na bandeja requer Windows 10/11".into())
}

/// Intervalo padrao de atualizacao do Escudo via IPC (5 segundos).
pub const POLL_INTERVAL_MS: u32 = 5_000;

/// Identificadores de comando dos itens do menu de contexto do Escudo.
pub const ID_STATUS_HEADER: u16 = 1000;
pub const ID_OPEN_CENTRAL: u16 = 1001;
pub const ID_MODE_CASUAL: u16 = 1010;
pub const ID_MODE_FANTASMA: u16 = 1011;
pub const ID_MODE_FORTALEZA: u16 = 1012;
pub const ID_MODE_BUNKER: u16 = 1013;
pub const ID_PANIC: u16 = 1020;
pub const ID_UNDO_PANIC: u16 = 1021;
pub const ID_QUIT: u16 = 1030;

/// Mapeia o modo de interface (`KetaminMode`) para o `Mode` do nucleo/servico.
pub const fn core_mode_for_ketamin_mode(mode: KetaminMode) -> Mode {
    match mode {
        KetaminMode::Casual => Mode::Reduced,
        KetaminMode::Fantasma => Mode::Tor,
        KetaminMode::Fortaleza | KetaminMode::Bunker => Mode::Strict,
    }
}

/// Retorna o nome localizado do modo selecionado no menu do Escudo.
pub fn mode_label(lang: Lang, mode: KetaminMode) -> &'static str {
    let key = match mode {
        KetaminMode::Casual => "tray_mode_casual",
        KetaminMode::Fantasma => "tray_mode_fantasma",
        KetaminMode::Fortaleza => "tray_mode_fortaleza",
        KetaminMode::Bunker => "tray_mode_bunker",
    };
    i18n::t(lang, key)
}

/// Retorna o texto do cabecalho de status nao clicavel no topo do menu de contexto.
pub fn status_header_label(lang: Lang, state: SemaphoreState) -> &'static str {
    let key = match state {
        SemaphoreState::Green => "tray_status_green",
        SemaphoreState::Yellow => "tray_status_yellow",
        SemaphoreState::Red => "tray_status_red",
        SemaphoreState::Gray => "tray_status_gray",
    };
    i18n::t(lang, key)
}

/// Calcula de forma pura e honesta a cor do semaforo do Escudo combinando `StatusSnapshot`
/// (via IPC) e o relatorio do Raio-X (`LeakReport`).
///
/// Regras:
/// - Qualquer vazamento detectado pelo Raio-X (`Failed`), `panic_hold`, `Blocking`, `Failed`,
///   ou VPN `Disconnected` com Corta-rede ativo -> `Red`.
/// - Servico indisponivel (`None`) ou estado inicial sem sonda e Corta-rede inativo -> `Gray`.
/// - VPN `Connected`, sem bloqueio/panico/falha e com Raio-X confirmado (`dns` e `ipv6`
///   verificados sem falha de IP publico, ou todas as 5 camadas do snapshot verificadas) -> `Green`.
/// - Qualquer estado intermediario (ex.: VPN desconectada com Corta-rede inativo antes da
///   conexao, ou verificacoes pendentes) -> `Yellow`.
pub fn evaluate_shield_semaphore(
    snapshot: Option<&StatusSnapshot>,
    leak: Option<&LeakReport>,
) -> SemaphoreState {
    if let Some(report) = leak {
        if report.dns.is_failed()
            || report.ipv6.is_failed()
            || report.public_ip.is_failed()
            || report.overall.is_failed()
        {
            return SemaphoreState::Red;
        }
    }

    let Some(s) = snapshot else {
        return SemaphoreState::Gray;
    };

    let features = [s.tor, s.firefox, s.fingerprint, s.telemetria, s.rastros];

    if s.panic_hold
        || matches!(
            s.kill_switch,
            KillSwitchView::Blocking | KillSwitchView::Failed
        )
        || features.contains(&Feature::Failed)
        || (s.vpn == VpnView::Disconnected && s.kill_switch != KillSwitchView::Inactive)
    {
        return SemaphoreState::Red;
    }

    if s.vpn == VpnView::NoRealProbe && s.kill_switch == KillSwitchView::Inactive {
        return branding::semaphore_from_snapshot(Some(s));
    }

    if matches!(s.vpn, VpnView::Connected { .. })
        && !s.panic_hold
        && !matches!(
            s.kill_switch,
            KillSwitchView::Blocking | KillSwitchView::Failed
        )
    {
        if let Some(report) = leak {
            if report.overall.is_verified()
                || (report.dns.is_verified()
                    && report.ipv6.is_verified()
                    && !report.public_ip.is_failed())
            {
                return SemaphoreState::Green;
            }
            return SemaphoreState::Yellow;
        }
        if branding::semaphore_from_snapshot(Some(s)) == SemaphoreState::Green {
            return SemaphoreState::Green;
        }
        return SemaphoreState::Yellow;
    }

    SemaphoreState::Yellow
}

/// Seleciona os bytes PNG oficiais do semaforo embutidos em `ketamin_core::branding`.
pub fn select_tray_icon_png(state: SemaphoreState, size_px: u16) -> &'static [u8] {
    branding::tray_icon_png(state, size_px)
}

/// Opcao individual no submenu "Alternar modo" do menu de contexto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeMenuOption {
    pub id: u16,
    pub mode: KetaminMode,
    pub label: &'static str,
    pub checked: bool,
}

/// Acao executavel por um item clicavel do menu de contexto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    OpenCentral,
    SwitchMode(KetaminMode),
    Panic,
    UndoPanic,
    Quit,
}

/// Item do menu de contexto do Escudo (9 itens no nivel principal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayMenuEntry {
    StatusText {
        id: u16,
        label: &'static str,
        enabled: bool,
    },
    Separator,
    Item {
        id: u16,
        label: &'static str,
        action: TrayAction,
    },
    Submenu {
        label: &'static str,
        items: Vec<ModeMenuOption>,
    },
}

/// Constroi de forma pura a estrutura dos 9 itens do menu de contexto no idioma informado.
pub fn build_context_menu(
    state: SemaphoreState,
    current_mode: KetaminMode,
    lang: Lang,
) -> Vec<TrayMenuEntry> {
    let modes = [
        (ID_MODE_CASUAL, KetaminMode::Casual),
        (ID_MODE_FANTASMA, KetaminMode::Fantasma),
        (ID_MODE_FORTALEZA, KetaminMode::Fortaleza),
        (ID_MODE_BUNKER, KetaminMode::Bunker),
    ]
    .into_iter()
    .map(|(id, mode)| ModeMenuOption {
        id,
        mode,
        label: mode_label(lang, mode),
        checked: mode == current_mode,
    })
    .collect();

    vec![
        TrayMenuEntry::StatusText {
            id: ID_STATUS_HEADER,
            label: status_header_label(lang, state),
            enabled: false,
        },
        TrayMenuEntry::Separator,
        TrayMenuEntry::Item {
            id: ID_OPEN_CENTRAL,
            label: i18n::t(lang, "tray_menu_open_central"),
            action: TrayAction::OpenCentral,
        },
        TrayMenuEntry::Submenu {
            label: i18n::t(lang, "tray_menu_switch_mode"),
            items: modes,
        },
        TrayMenuEntry::Separator,
        TrayMenuEntry::Item {
            id: ID_PANIC,
            label: i18n::t(lang, "tray_menu_panic"),
            action: TrayAction::Panic,
        },
        TrayMenuEntry::Item {
            id: ID_UNDO_PANIC,
            label: i18n::t(lang, "tray_menu_undo_panic"),
            action: TrayAction::UndoPanic,
        },
        TrayMenuEntry::Separator,
        TrayMenuEntry::Item {
            id: ID_QUIT,
            label: i18n::t(lang, "tray_menu_quit"),
            action: TrayAction::Quit,
        },
    ]
}

/// Tom visual da Caixa de avisos (balloon tip / notificacao nativa do Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertTone {
    RedAlert,
    GreenConfirm,
    NeutralConfirm,
}

/// Evento que dispara uma notificacao na Caixa de avisos do Escudo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShieldEvent {
    VpnDroppedWhileKillSwitchActive,
    KillSwitchActivated,
    LeakDetected { dns_leaked: bool, ipv6_leaked: bool },
    ModeChanged { mode: KetaminMode },
}

/// Notificacao bilingue pronta para exibicao pela camada Win32 ou registro no fake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayNotification {
    pub event: ShieldEvent,
    pub tone: AlertTone,
    pub title: String,
    pub body: String,
}

fn is_vpn_drop_blocking(snapshot: &StatusSnapshot) -> bool {
    !snapshot.panic_hold
        && snapshot.kill_switch != KillSwitchView::Inactive
        && (snapshot.vpn == VpnView::Disconnected
            || snapshot.kill_switch == KillSwitchView::Blocking)
}

fn leak_failure_flags(report: Option<&LeakReport>) -> (bool, bool) {
    match report {
        Some(r) => (r.dns.is_failed(), r.ipv6.is_failed()),
        None => (false, false),
    }
}

/// Detecta de forma pura quais notificacoes da Caixa de avisos devem disparar na transicao
/// entre a leitura anterior e a leitura atual (sem repetir alertas em polls consecutivos).
pub fn detect_notifications(
    prev_snapshot: Option<&StatusSnapshot>,
    next_snapshot: Option<&StatusSnapshot>,
    prev_leak: Option<&LeakReport>,
    next_leak: Option<&LeakReport>,
    lang: Lang,
) -> Vec<TrayNotification> {
    let mut alerts = Vec::new();

    if let Some(next) = next_snapshot {
        let was_dropped = prev_snapshot.is_some_and(is_vpn_drop_blocking);
        if is_vpn_drop_blocking(next) && !was_dropped {
            alerts.push(TrayNotification {
                event: ShieldEvent::VpnDroppedWhileKillSwitchActive,
                tone: AlertTone::RedAlert,
                title: i18n::t(lang, "tray_notify_vpn_drop_title").into(),
                body: i18n::t(lang, "tray_notify_vpn_drop_body").into(),
            });
        }

        let was_armed = prev_snapshot.is_some_and(|p| p.kill_switch == KillSwitchView::Armed);
        if next.kill_switch == KillSwitchView::Armed && !next.panic_hold && !was_armed {
            alerts.push(TrayNotification {
                event: ShieldEvent::KillSwitchActivated,
                tone: AlertTone::GreenConfirm,
                title: i18n::t(lang, "tray_notify_ks_active_title").into(),
                body: i18n::t(lang, "tray_notify_ks_active_body").into(),
            });
        }
    }

    let (prev_dns, prev_v6) = leak_failure_flags(prev_leak);
    let (next_dns, next_v6) = leak_failure_flags(next_leak);
    if (next_dns && !prev_dns) || (next_v6 && !prev_v6) {
        let body_key = match (next_dns, next_v6) {
            (true, true) => "tray_notify_leak_both_body",
            (true, false) => "tray_notify_leak_dns_body",
            (false, true) => "tray_notify_leak_ipv6_body",
            (false, false) => unreachable!(),
        };
        alerts.push(TrayNotification {
            event: ShieldEvent::LeakDetected {
                dns_leaked: next_dns,
                ipv6_leaked: next_v6,
            },
            tone: AlertTone::RedAlert,
            title: i18n::t(lang, "tray_notify_leak_title").into(),
            body: i18n::t(lang, body_key).into(),
        });
    }

    alerts
}

/// Constroi a notificacao neutra para troca de modo no menu do Escudo.
pub fn mode_changed_notification(mode: KetaminMode, lang: Lang) -> TrayNotification {
    TrayNotification {
        event: ShieldEvent::ModeChanged { mode },
        tone: AlertTone::NeutralConfirm,
        title: i18n::t(lang, "tray_notify_mode_title").into(),
        body: format!(
            "{} {}",
            i18n::t(lang, "tray_notify_mode_body_prefix"),
            mode_label(lang, mode)
        ),
    }
}

/// Contrato de comunicacao IPC do Escudo com o servico e a sonda do Raio-X.
pub trait ShieldIpcClient {
    fn fetch_snapshot(&mut self) -> Result<StatusSnapshot, String>;
    fn fetch_leak_report(&mut self, expected_vpn_luid: Option<u64>) -> Option<LeakReport>;
    fn send_command(&mut self, command: Command) -> Result<Payload, String>;
}

/// Contrato da camada visual do Escudo (Win32 real ou fake em memoria nos testes).
pub trait TrayBackend {
    fn update_icon(&mut self, state: SemaphoreState, tooltip: &str) -> Result<(), String>;
    fn show_notification(&mut self, notification: &TrayNotification) -> Result<(), String>;
    fn open_or_focus_central(&mut self, lang: Lang) -> Result<(), String>;
    fn request_quit(&mut self);
}

/// Implementacao falsa em memoria do cliente IPC para testes unitarios no host.
#[derive(Debug, Default)]
pub struct FakeShieldIpcClient {
    pub snapshot: Option<Result<StatusSnapshot, String>>,
    pub leak_report: Option<LeakReport>,
    pub sent_commands: Vec<Command>,
    pub next_command_reply: Option<Result<Payload, String>>,
}

impl ShieldIpcClient for FakeShieldIpcClient {
    fn fetch_snapshot(&mut self) -> Result<StatusSnapshot, String> {
        match &self.snapshot {
            Some(res) => res.clone(),
            None => Err("servico local indisponivel".into()),
        }
    }

    fn fetch_leak_report(&mut self, _expected_vpn_luid: Option<u64>) -> Option<LeakReport> {
        self.leak_report.clone()
    }

    fn send_command(&mut self, command: Command) -> Result<Payload, String> {
        self.sent_commands.push(command);
        match self.next_command_reply.take() {
            Some(reply) => reply,
            None => Ok(Payload::NothingToUndo),
        }
    }
}

/// Implementacao falsa em memoria do backend da bandeja para testes unitarios no host.
#[derive(Debug, Default, Clone)]
pub struct FakeTrayBackend {
    pub icon_updates: Vec<(SemaphoreState, String)>,
    pub notifications: Vec<TrayNotification>,
    pub open_central_calls: usize,
    pub quit_requested: bool,
}

impl TrayBackend for FakeTrayBackend {
    fn update_icon(&mut self, state: SemaphoreState, tooltip: &str) -> Result<(), String> {
        self.icon_updates.push((state, tooltip.to_string()));
        Ok(())
    }

    fn show_notification(&mut self, notification: &TrayNotification) -> Result<(), String> {
        self.notifications.push(notification.clone());
        Ok(())
    }

    fn open_or_focus_central(&mut self, _lang: Lang) -> Result<(), String> {
        self.open_central_calls += 1;
        Ok(())
    }

    fn request_quit(&mut self) {
        self.quit_requested = true;
    }
}

/// Controlador principal do Escudo: orquestra polling IPC, semaforo, cliques, menu e avisos.
pub struct ShieldController<C: ShieldIpcClient, B: TrayBackend> {
    pub client: C,
    pub backend: B,
    pub lang: Lang,
    pub current_mode: KetaminMode,
    pub current_state: SemaphoreState,
    pub last_snapshot: Option<StatusSnapshot>,
    pub last_leak: Option<LeakReport>,
    has_initialized_icon: bool,
}

impl<C: ShieldIpcClient, B: TrayBackend> ShieldController<C, B> {
    pub fn new(client: C, backend: B, lang: Lang) -> Self {
        Self {
            client,
            backend,
            lang,
            current_mode: KetaminMode::default(),
            current_state: SemaphoreState::Gray,
            last_snapshot: None,
            last_leak: None,
            has_initialized_icon: false,
        }
    }

    /// Executa uma leitura periodica do `StatusSnapshot` via IPC e atualiza o icone e os avisos.
    pub fn poll_once(&mut self) -> SemaphoreState {
        let next_snapshot = self.client.fetch_snapshot().ok();
        let expected_luid = next_snapshot.as_ref().and_then(|s| match s.vpn {
            VpnView::Connected { luid, .. } => Some(luid),
            _ => None,
        });
        let next_leak = self.client.fetch_leak_report(expected_luid);
        self.apply_observation(next_snapshot, next_leak)
    }

    fn apply_observation(
        &mut self,
        next_snapshot: Option<StatusSnapshot>,
        next_leak: Option<LeakReport>,
    ) -> SemaphoreState {
        let notifications = detect_notifications(
            self.last_snapshot.as_ref(),
            next_snapshot.as_ref(),
            self.last_leak.as_ref(),
            next_leak.as_ref(),
            self.lang,
        );
        for alert in notifications {
            let _ = self.backend.show_notification(&alert);
        }

        let next_state = evaluate_shield_semaphore(next_snapshot.as_ref(), next_leak.as_ref());
        if !self.has_initialized_icon || next_state != self.current_state {
            let tooltip = branding::shield_tooltip(self.lang, next_state);
            let _ = self.backend.update_icon(next_state, tooltip);
            self.has_initialized_icon = true;
        }

        self.current_state = next_state;
        self.last_snapshot = next_snapshot;
        self.last_leak = next_leak;
        next_state
    }

    /// Clique simples com botao esquerdo: abre ou foca a Central.
    pub fn on_left_click(&mut self) {
        let _ = self.backend.open_or_focus_central(self.lang);
    }

    /// Duplo clique com botao esquerdo: mesma acao do clique simples.
    pub fn on_double_click(&mut self) {
        self.on_left_click();
    }

    /// Constroi os 9 itens atuais do menu de contexto no idioma configurado.
    pub fn context_menu(&self) -> Vec<TrayMenuEntry> {
        build_context_menu(self.current_state, self.current_mode, self.lang)
    }

    /// Executa o comando selecionado no menu de contexto do Escudo.
    pub fn on_menu_command(&mut self, command_id: u16) {
        match command_id {
            ID_OPEN_CENTRAL => {
                let _ = self.backend.open_or_focus_central(self.lang);
            }
            ID_MODE_CASUAL => self.switch_mode(KetaminMode::Casual),
            ID_MODE_FANTASMA => self.switch_mode(KetaminMode::Fantasma),
            ID_MODE_FORTALEZA => self.switch_mode(KetaminMode::Fortaleza),
            ID_MODE_BUNKER => self.switch_mode(KetaminMode::Bunker),
            ID_PANIC => self.dispatch_service_mutation(Command::Panic {}),
            ID_UNDO_PANIC => self.dispatch_service_mutation(Command::Undo {}),
            ID_QUIT => self.backend.request_quit(),
            _ => {}
        }
    }

    fn switch_mode(&mut self, mode: KetaminMode) {
        self.current_mode = mode;
        let note = mode_changed_notification(mode, self.lang);
        let _ = self.backend.show_notification(&note);
    }

    fn dispatch_service_mutation(&mut self, command: Command) {
        if let Ok(Payload::Snapshot(snapshot)) = self.client.send_command(command) {
            let expected_luid = match snapshot.vpn {
                VpnView::Connected { luid, .. } => Some(luid),
                _ => None,
            };
            let leak = self.client.fetch_leak_report(expected_luid);
            self.apply_observation(Some(snapshot), leak);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ketamin_core::leak::{LeakObservation, VerificationState};

    fn armed_snapshot() -> StatusSnapshot {
        StatusSnapshot {
            generation: 1,
            vpn: VpnView::Connected {
                name: "ProtonVPN".into(),
                luid: 77,
            },
            kill_switch: KillSwitchView::Armed,
            panic_hold: false,
            kill_switch_note: "modelo armado".into(),
            filters_in_model: 4,
            ..StatusSnapshot::initial()
        }
    }

    fn verified_leak_report() -> LeakReport {
        LeakReport {
            dns: VerificationState::Verified {
                detail: "DNS no tunel".into(),
            },
            ipv6: VerificationState::Verified {
                detail: "IPv6 no tunel".into(),
            },
            public_ip: VerificationState::Verified {
                detail: "IP diferente do baseline".into(),
            },
            overall: VerificationState::Verified {
                detail: "sem vazamento".into(),
            },
        }
    }

    #[test]
    fn semaphore_and_icon_selection_follow_strict_honesty_and_leak_rules() {
        // Sem servico e estado inicial -> Cinza
        assert_eq!(evaluate_shield_semaphore(None, None), SemaphoreState::Gray);
        assert_eq!(
            evaluate_shield_semaphore(Some(&StatusSnapshot::initial()), None),
            SemaphoreState::Gray
        );

        // Antes da VPN (VPN desconectada, Corta-rede inativo) -> Amarelo
        let pre_vpn = StatusSnapshot {
            vpn: VpnView::Disconnected,
            kill_switch: KillSwitchView::Inactive,
            ..StatusSnapshot::initial()
        };
        assert_eq!(
            evaluate_shield_semaphore(Some(&pre_vpn), None),
            SemaphoreState::Yellow
        );

        // VPN conectada + sem verificacao de vazamento -> Amarelo
        let armed = armed_snapshot();
        let unverified_leak = LeakReport::not_verified("nao verificado");
        assert_eq!(
            evaluate_shield_semaphore(Some(&armed), None),
            SemaphoreState::Yellow
        );
        assert_eq!(
            evaluate_shield_semaphore(Some(&armed), Some(&unverified_leak)),
            SemaphoreState::Yellow
        );

        // VPN conectada + Raio-X confirmado sem vazamento (mesmo antes de armar Corta-rede) -> Verde
        let clean_leak = verified_leak_report();
        let mut vpn_only = armed.clone();
        vpn_only.kill_switch = KillSwitchView::Inactive;
        assert_eq!(
            evaluate_shield_semaphore(Some(&vpn_only), Some(&clean_leak)),
            SemaphoreState::Green
        );

        // VPN + Corta-rede armado + Raio-X verificado sem vazamento -> Verde
        assert_eq!(
            evaluate_shield_semaphore(Some(&armed), Some(&clean_leak)),
            SemaphoreState::Green
        );

        // VPN caiu com Corta-rede ativo -> Vermelho
        let mut vpn_dropped = armed.clone();
        vpn_dropped.vpn = VpnView::Disconnected;
        vpn_dropped.kill_switch = KillSwitchView::Blocking;
        assert_eq!(
            evaluate_shield_semaphore(Some(&vpn_dropped), Some(&clean_leak)),
            SemaphoreState::Red
        );

        // Vazamento DNS/IPv6 detectado -> Vermelho
        let leaked = ketamin_core::leak::evaluate_leak(&LeakObservation {
            expected_vpn_luid: Some(77),
            dns_resolver_luids: vec![1],
            ipv6_egress_luid: Some(77),
            ipv6_blocked_by_wfp: true,
            public_ip_differs_from_baseline: Some(true),
        });
        assert_eq!(
            evaluate_shield_semaphore(Some(&armed), Some(&leaked)),
            SemaphoreState::Red
        );

        // Icones usam branding::tray_icon_png e devolvem variantes distintas para cada cor
        for size in [16u16, 20, 24, 32] {
            let green = select_tray_icon_png(SemaphoreState::Green, size);
            let yellow = select_tray_icon_png(SemaphoreState::Yellow, size);
            let red = select_tray_icon_png(SemaphoreState::Red, size);
            let gray = select_tray_icon_png(SemaphoreState::Gray, size);
            assert_eq!(green, branding::tray_icon_png(SemaphoreState::Green, size));
            assert_ne!(green, yellow);
            assert_ne!(green, red);
            assert_ne!(yellow, red);
            assert_ne!(red, gray);
        }
    }

    #[test]
    fn context_menu_has_nine_bilingual_items_with_non_clickable_status_and_mode_submenu() {
        for lang in [Lang::PtBr, Lang::En] {
            let menu = build_context_menu(SemaphoreState::Green, KetaminMode::Fortaleza, lang);
            assert_eq!(menu.len(), 9, "menu do Escudo deve ter exatamente 9 itens");

            // 1. Status atual (nao clicavel)
            match &menu[0] {
                TrayMenuEntry::StatusText { id, label, enabled } => {
                    assert_eq!(*id, ID_STATUS_HEADER);
                    assert!(!enabled);
                    assert_eq!(*label, status_header_label(lang, SemaphoreState::Green));
                }
                other => panic!("item 1 inesperado: {other:?}"),
            }

            // 2. Separador
            assert_eq!(menu[1], TrayMenuEntry::Separator);

            // 3. Abrir Central / Open Dashboard
            assert_eq!(
                menu[2],
                TrayMenuEntry::Item {
                    id: ID_OPEN_CENTRAL,
                    label: i18n::t(lang, "tray_menu_open_central"),
                    action: TrayAction::OpenCentral,
                }
            );

            // 4. Alternar modo / Switch mode (submenu com 4 modos)
            match &menu[3] {
                TrayMenuEntry::Submenu { label, items } => {
                    assert_eq!(*label, i18n::t(lang, "tray_menu_switch_mode"));
                    assert_eq!(items.len(), 4);
                    assert_eq!(
                        items.iter().map(|m| m.mode).collect::<Vec<_>>(),
                        vec![
                            KetaminMode::Casual,
                            KetaminMode::Fantasma,
                            KetaminMode::Fortaleza,
                            KetaminMode::Bunker,
                        ]
                    );
                    assert!(
                        items
                            .iter()
                            .find(|m| m.mode == KetaminMode::Fortaleza)
                            .unwrap()
                            .checked
                    );
                    assert!(
                        !items
                            .iter()
                            .find(|m| m.mode == KetaminMode::Casual)
                            .unwrap()
                            .checked
                    );
                }
                other => panic!("item 4 inesperado: {other:?}"),
            }

            // 5. Separador
            assert_eq!(menu[4], TrayMenuEntry::Separator);

            // 6. Panico / Panic
            assert_eq!(
                menu[5],
                TrayMenuEntry::Item {
                    id: ID_PANIC,
                    label: i18n::t(lang, "tray_menu_panic"),
                    action: TrayAction::Panic,
                }
            );

            // 7. Desfazer panico / Undo panic
            assert_eq!(
                menu[6],
                TrayMenuEntry::Item {
                    id: ID_UNDO_PANIC,
                    label: i18n::t(lang, "tray_menu_undo_panic"),
                    action: TrayAction::UndoPanic,
                }
            );

            // 8. Separador
            assert_eq!(menu[7], TrayMenuEntry::Separator);

            // 9. Fechar Ketamin / Quit Ketamin
            assert_eq!(
                menu[8],
                TrayMenuEntry::Item {
                    id: ID_QUIT,
                    label: i18n::t(lang, "tray_menu_quit"),
                    action: TrayAction::Quit,
                }
            );
        }

        // Mapeamento de KetaminMode para Mode do nucleo
        assert_eq!(
            core_mode_for_ketamin_mode(KetaminMode::Casual),
            Mode::Reduced
        );
        assert_eq!(core_mode_for_ketamin_mode(KetaminMode::Fantasma), Mode::Tor);
        assert_eq!(
            core_mode_for_ketamin_mode(KetaminMode::Fortaleza),
            Mode::Strict
        );
        assert_eq!(
            core_mode_for_ketamin_mode(KetaminMode::Bunker),
            Mode::Strict
        );
    }

    #[test]
    fn clicks_and_menu_commands_drive_central_modes_panic_undo_and_quit_with_fakes() {
        let mut client = FakeShieldIpcClient::default();
        let armed = armed_snapshot();
        client.snapshot = Some(Ok(armed.clone()));
        client.leak_report = Some(verified_leak_report());

        let mut controller = ShieldController::new(client, FakeTrayBackend::default(), Lang::PtBr);
        assert_eq!(controller.poll_once(), SemaphoreState::Green);
        assert_eq!(controller.backend.icon_updates.len(), 1);
        assert_eq!(controller.backend.icon_updates[0].0, SemaphoreState::Green);

        // Clique simples e duplo clique abrem/focam a Central
        controller.on_left_click();
        controller.on_double_click();
        controller.on_menu_command(ID_OPEN_CENTRAL);
        assert_eq!(controller.backend.open_central_calls, 3);

        // Trocar modo pelo submenu emite notificacao neutra e marca o novo modo no menu
        controller.on_menu_command(ID_MODE_FANTASMA);
        assert_eq!(controller.current_mode, KetaminMode::Fantasma);
        assert_eq!(
            controller.backend.notifications.last().unwrap().tone,
            AlertTone::NeutralConfirm
        );
        assert_eq!(
            controller.backend.notifications.last().unwrap().event,
            ShieldEvent::ModeChanged {
                mode: KetaminMode::Fantasma
            }
        );

        // Panico pelo menu envia Command::Panic e atualiza o semaforo para Vermelho
        let mut panic_snap = armed.clone();
        panic_snap.kill_switch = KillSwitchView::Blocking;
        panic_snap.panic_hold = true;
        controller.client.next_command_reply = Some(Ok(Payload::Snapshot(panic_snap)));
        controller.on_menu_command(ID_PANIC);
        assert!(matches!(
            controller.client.sent_commands.last(),
            Some(Command::Panic {})
        ));
        assert_eq!(controller.current_state, SemaphoreState::Red);

        // Desfazer panico envia Command::Undo e restaura o estado retornado pelo servico
        controller.client.next_command_reply = Some(Ok(Payload::Snapshot(armed)));
        controller.on_menu_command(ID_UNDO_PANIC);
        assert!(matches!(
            controller.client.sent_commands.last(),
            Some(Command::Undo {})
        ));
        assert_eq!(controller.current_state, SemaphoreState::Green);

        // Fechar Ketamin solicita encerramento do loop do Escudo
        assert!(!controller.backend.quit_requested);
        controller.on_menu_command(ID_QUIT);
        assert!(controller.backend.quit_requested);
    }

    #[test]
    fn notifications_fire_on_vpn_drop_ks_activation_leak_detection_and_mode_switch_without_duplicates(
    ) {
        for lang in [Lang::PtBr, Lang::En] {
            let mut client = FakeShieldIpcClient::default();
            let armed = armed_snapshot();
            client.snapshot = Some(Ok(armed.clone()));
            client.leak_report = Some(verified_leak_report());

            let mut controller = ShieldController::new(client, FakeTrayBackend::default(), lang);

            // 1. Kill switch ativado com sucesso -> confirmacao verde
            assert_eq!(controller.poll_once(), SemaphoreState::Green);
            assert_eq!(controller.backend.notifications.len(), 1);
            assert_eq!(
                controller.backend.notifications[0].event,
                ShieldEvent::KillSwitchActivated
            );
            assert_eq!(
                controller.backend.notifications[0].tone,
                AlertTone::GreenConfirm
            );

            // Novo poll identico nao deve repetir a notificacao
            assert_eq!(controller.poll_once(), SemaphoreState::Green);
            assert_eq!(controller.backend.notifications.len(), 1);

            // 2. VPN caiu enquanto kill switch estava ativo -> aviso vermelho
            let mut dropped = armed.clone();
            dropped.vpn = VpnView::Disconnected;
            dropped.kill_switch = KillSwitchView::Blocking;
            controller.client.snapshot = Some(Ok(dropped.clone()));
            assert_eq!(controller.poll_once(), SemaphoreState::Red);
            assert_eq!(controller.backend.notifications.len(), 2);
            assert_eq!(
                controller.backend.notifications[1].event,
                ShieldEvent::VpnDroppedWhileKillSwitchActive
            );
            assert_eq!(
                controller.backend.notifications[1].tone,
                AlertTone::RedAlert
            );

            // Poll repetido com VPN caida nao duplica o aviso
            assert_eq!(controller.poll_once(), SemaphoreState::Red);
            assert_eq!(controller.backend.notifications.len(), 2);

            // 3. Vazamento DNS ou IPv6 detectado pelo Raio-X -> aviso vermelho
            let ipv6_leak = ketamin_core::leak::evaluate_leak(&LeakObservation {
                expected_vpn_luid: Some(77),
                dns_resolver_luids: vec![77],
                ipv6_egress_luid: Some(1),
                ipv6_blocked_by_wfp: false,
                public_ip_differs_from_baseline: Some(true),
            });
            controller.client.snapshot = Some(Ok(armed));
            controller.client.leak_report = Some(ipv6_leak);
            assert_eq!(controller.poll_once(), SemaphoreState::Red);
            let last_alert = controller.backend.notifications.last().unwrap();
            assert_eq!(
                last_alert.event,
                ShieldEvent::LeakDetected {
                    dns_leaked: false,
                    ipv6_leaked: true
                }
            );
            assert_eq!(last_alert.tone, AlertTone::RedAlert);

            // 4. Modo alterado -> confirmacao neutra
            controller.on_menu_command(ID_MODE_BUNKER);
            let mode_alert = controller.backend.notifications.last().unwrap();
            assert_eq!(
                mode_alert.event,
                ShieldEvent::ModeChanged {
                    mode: KetaminMode::Bunker
                }
            );
            assert_eq!(mode_alert.tone, AlertTone::NeutralConfirm);
        }
    }
}
