//! Servico do kill switch (E3): une a maquina de estados pura (`ketamin_core::killswitch`),
//! o backend WFP (`WfpBackend`) e a sonda de VPN (`VpnProbe`).
//!
//! Separacao: o servico e generico no backend e na sonda. Em runtime o backend e o
//! `RealWfpBackend` (sessao dinamica na BFE) e a sonda e a `NoRealProbe`; nos testes sao o
//! `FakeWfpBackend` e a `FakeVpnProbe`. Nenhum teste deste crate toca na BFE.
//!
//! Principios:
//! - Falha fechada: sem prova de VPN nao existe permissao; falha ao aplicar vira `Failed` e os
//!   filtros sao mantidos; so `Undo` sai disso.
//! - A BFE e a fonte da verdade no desligamento: `Undo` remove tudo que o backend lista para o
//!   nosso provider, nao so o que o modelo acha que instalou.
//! - Toda recusa e toda mutacao vao para `firewall.jsonl`.
//! - Nada aqui afirma protecao: o estado descreve o MODELO. A BFE real nao foi verificada na VM.
use crate::probe::{VpnProbe, VpnReading};
use ketamin_core::{
    firefox::FirefoxProbe,
    hygiene::{TelemetryProbe, WipeProbe},
    i18n::{self, Lang},
    killswitch::{lab_gate_open, EnableRequest, Machine, Plan, Refusal, State},
    leak::{compare_public_ips, PublicIpProbe},
    plain,
    snapshot::{Feature, KillSwitchView, StateChange, StatusSnapshot},
    tor::TorProbe,
    Mode,
};
use ketamin_protocol::{Command, Payload, Request, Response, VERSION};
use ketamin_windows::wfp_backend::{
    apply_plan_transactional, canonicalize_checked, cleanup_orphan_filters,
    remove_all_provider_filters, AuditLogger, BackendError, VerifiedApp, WfpBackend,
};
use std::{
    env,
    path::{Path, PathBuf},
    sync::mpsc,
    time::{SystemTime, UNIX_EPOCH},
};

/// SID do grupo local Administradores (`BUILTIN\Administrators`).
pub const BUILTIN_ADMINS_SID: &str = "S-1-5-32-544";
/// SID do LocalSystem (`NT AUTHORITY\SYSTEM`).
pub const LOCAL_SYSTEM_SID: &str = "S-1-5-18";

/// Identidade do cliente autenticado no pipe da Portaria.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// SID do usuario conectado ao pipe (ex.: `S-1-5-21-...`).
    pub sid: String,
    /// Verdadeiro se o token do cliente pertence a `BUILTIN\Administrators` (`S-1-5-32-544`) ou `SYSTEM`.
    pub is_admin: bool,
}

impl ClientIdentity {
    pub fn owner(sid: impl Into<String>) -> Self {
        Self {
            sid: sid.into(),
            is_admin: false,
        }
    }

    pub fn admin(sid: impl Into<String>) -> Self {
        Self {
            sid: sid.into(),
            is_admin: true,
        }
    }
}

/// Classificacao do comando IPC para autorizacao e auditoria na Portaria.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandClass {
    /// Comandos somente-leitura (`Snapshot`, `Status`, `Plan`).
    ReadOnly,
    /// Comandos que alteram estado (`Activate`, `Panic`, `Undo`) — exigem auditoria obrigatoria em `firewall.jsonl`.
    Mutating(&'static str),
}

/// Classifica cada comando do protocolo entre somente-leitura e mutacao auditada.
pub fn classify_command(command: &Command) -> CommandClass {
    match command {
        Command::Status {} | Command::Snapshot {} | Command::Plan { .. } => CommandClass::ReadOnly,
        Command::Activate { .. } => CommandClass::Mutating("activate"),
        Command::Panic {} => CommandClass::Mutating("panic"),
        Command::Undo {} => CommandClass::Mutating("undo"),
    }
}

/// Funcao pura de autorizacao da Portaria por comando e por identidade do cliente.
///
/// Regras:
/// - Comandos somente-leitura (`Snapshot`, `Status`, `Plan`) e comandos de mutacao (`Activate`,
///   `Panic`, `Undo`) sao liberados apenas ao dono (`owner_sid`, usado pelo Escudo e pela Central
///   sem privilegios) e a Administradores (`is_admin` ou `S-1-5-32-544` / `S-1-5-18`).
/// - Qualquer outra identidade ou cliente sem autenticacao e recusado com mensagem traduzida
///   (`pt-BR` ou `en`).
pub fn authorize_command(
    owner_sid: &str,
    client: Option<&ClientIdentity>,
    _command: &Command,
    lang: Lang,
) -> Result<(), &'static str> {
    let Some(identity) = client else {
        return Err(i18n::t(lang, "auth_refused_unauthenticated"));
    };
    let is_owner = !owner_sid.trim().is_empty() && identity.sid == owner_sid;
    let is_admin =
        identity.is_admin || identity.sid == BUILTIN_ADMINS_SID || identity.sid == LOCAL_SYSTEM_SID;
    if is_owner || is_admin {
        Ok(())
    } else {
        Err(i18n::t(lang, "auth_refused_unauthorized_sid"))
    }
}

/// Maximo de executaveis de laboratorio lidos do ambiente do servico.
const MAX_LAB_APPS: usize = 4;

/// Executaveis do Firefox embutido, relativos a raiz do projeto.
const FIREFOX_APPS: &[&str] = &[r"browsers\firefox\firefox.exe"];
/// Executaveis do Tor Browser embutido. O layout `Browser\...` e o do Tor Browser oficial, mas
/// ainda NAO foi conferido contra um pacote real (E6): so entram os que existirem em disco.
const TOR_APPS: &[&str] = &[
    r"browsers\tor\Browser\firefox.exe",
    r"browsers\tor\Browser\TorBrowser\Tor\tor.exe",
    r"browsers\tor\Browser\TorBrowser\Tor\PluggableTransports\lyrebird.exe",
    r"browsers\tor\Browser\TorBrowser\Tor\PluggableTransports\snowflake-client.exe",
    r"browsers\tor\Browser\TorBrowser\Tor\PluggableTransports\conjure-client.exe",
];

/// Ambiente do servico, injetado (nos testes nao se le o ambiente real do processo).
#[derive(Debug, Clone)]
pub struct ServiceEnv {
    pub project_root: PathBuf,
    /// Valor de `KETAMIN_LAB`. So o valor exato `1` libera mutacoes.
    pub lab: Option<String>,
    /// Executaveis extras de laboratorio (`KETAMIN_LAB_APPS`, separados por `;`).
    pub lab_apps: Vec<PathBuf>,
}

impl ServiceEnv {
    /// Le o ambiente do processo do servico (nunca do usuario/TUI).
    pub fn from_process() -> Self {
        let project_root = env::var_os("KETAMIN_PROJECT_ROOT")
            .map(PathBuf::from)
            .or_else(|| {
                env::current_exe()
                    .ok()
                    .and_then(|exe| exe.parent().map(Path::to_path_buf))
            })
            .unwrap_or_default();
        let lab_apps = env::var("KETAMIN_LAB_APPS")
            .map(|value| {
                value
                    .split(';')
                    .filter(|part| !part.trim().is_empty())
                    .take(MAX_LAB_APPS)
                    .map(PathBuf::from)
                    .collect()
            })
            .unwrap_or_default();
        Self {
            project_root,
            lab: env::var("KETAMIN_LAB").ok(),
            lab_apps,
        }
    }
}

/// Candidatos de cada modo: Reduzido = Firefox; Tor = Tor Browser; Estrito = os dois.
fn candidate_apps(root: &Path, mode: Mode) -> Vec<PathBuf> {
    let relative: Vec<&str> = match mode {
        Mode::Reduced => FIREFOX_APPS.to_vec(),
        Mode::Tor => TOR_APPS.to_vec(),
        Mode::Strict => FIREFOX_APPS.iter().chain(TOR_APPS).copied().collect(),
    };
    relative.into_iter().map(|rel| root.join(rel)).collect()
}

/// Resultado da limpeza de orfaos na inicializacao.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupCleanup {
    /// Nao foi tentada (por exemplo, trava de laboratorio fechada). O motivo foi auditado.
    Skipped(String),
    Cleaned(usize),
    Failed(String),
}

pub type BackendOpener<B> = Box<dyn FnMut() -> Result<B, BackendError>>;

pub struct Service<B: WfpBackend, P: VpnProbe> {
    env: ServiceEnv,
    probe: P,
    tor_probe: Option<Box<dyn TorProbe + Send>>,
    firefox_probe: Option<Box<dyn FirefoxProbe + Send>>,
    telemetry_probe: Option<Box<dyn TelemetryProbe + Send>>,
    wipe_probe: Option<Box<dyn WipeProbe + Send>>,
    public_ip_probe: Option<Box<dyn PublicIpProbe + Send>>,
    baseline_public_ip: Option<String>,
    opener: BackendOpener<B>,
    backend: Option<B>,
    logger: AuditLogger,
    machine: Machine,
    verified: Vec<VerifiedApp>,
    last_vpn: VpnReading,
    last_vpn_ip: Feature,
    last_tor: Feature,
    last_firefox: Feature,
    last_fingerprint: Feature,
    last_telemetry: Feature,
    last_wipe: Feature,
    terminate_browsers: fn() -> usize,
    hold: bool,
    teardown_pending: bool,
    current: StatusSnapshot,
    subscribers: Vec<mpsc::Sender<StateChange>>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl<B: WfpBackend, P: VpnProbe> Service<B, P> {
    pub fn new(
        env: ServiceEnv,
        mut probe: P,
        opener: BackendOpener<B>,
        logger: AuditLogger,
    ) -> Self {
        let last_vpn = probe.read();
        let mut service = Self {
            env,
            probe,
            tor_probe: None,
            firefox_probe: None,
            telemetry_probe: None,
            wipe_probe: None,
            public_ip_probe: None,
            baseline_public_ip: None,
            opener,
            backend: None,
            logger,
            machine: Machine::default(),
            verified: Vec::new(),
            last_vpn,
            last_vpn_ip: Feature::NotImplemented,
            last_tor: Feature::NotImplemented,
            last_firefox: Feature::NotImplemented,
            last_fingerprint: Feature::NotImplemented,
            last_telemetry: Feature::NotImplemented,
            last_wipe: Feature::NotImplemented,
            terminate_browsers: || 0,
            hold: false,
            teardown_pending: false,
            current: StatusSnapshot::initial(),
            subscribers: Vec::new(),
        };
        service.refresh("servico iniciado");
        service
    }

    /// Pluga uma sonda de verificacao do Tor embutido (`TorProbe`) no servico.
    pub fn with_tor_probe(mut self, mut tor_probe: Box<dyn TorProbe + Send>) -> Self {
        tor_probe.set_baseline_ip(self.baseline_public_ip.clone());
        self.last_tor = tor_probe.check().feature;
        self.tor_probe = Some(tor_probe);
        self.refresh("sonda Tor conectada");
        self
    }

    /// Reexecuta a sonda de Tor (quando configurada) e atualiza o `StatusSnapshot`.
    pub fn check_tor(&mut self) {
        if let Some(probe) = self.tor_probe.as_mut() {
            self.last_tor = probe.check().feature;
            self.refresh("verificacao Tor atualizada");
        }
    }

    /// Pluga uma sonda de verificacao do Firefox e Anti-Fingerprint (`FirefoxProbe`) no servico.
    pub fn with_firefox_probe(mut self, mut firefox_probe: Box<dyn FirefoxProbe + Send>) -> Self {
        let report = firefox_probe.check();
        self.last_firefox = report.firefox_feature;
        self.last_fingerprint = report.fingerprint_feature;
        self.firefox_probe = Some(firefox_probe);
        self.refresh("sonda Firefox conectada");
        self
    }

    /// Reexecuta a sonda do Firefox/Anti-Fingerprint (quando configurada) e atualiza o `StatusSnapshot`.
    pub fn check_firefox(&mut self) {
        if let Some(probe) = self.firefox_probe.as_mut() {
            let report = probe.check();
            self.last_firefox = report.firefox_feature;
            self.last_fingerprint = report.fingerprint_feature;
            self.refresh("verificacao Firefox atualizada");
        }
    }

    /// Pluga uma sonda de verificacao de Telemetria e Acesso Remoto (`TelemetryProbe`) no servico.
    pub fn with_telemetry_probe(
        mut self,
        mut telemetry_probe: Box<dyn TelemetryProbe + Send>,
    ) -> Self {
        self.last_telemetry = telemetry_probe.check().feature;
        self.telemetry_probe = Some(telemetry_probe);
        self.refresh("sonda Telemetria conectada");
        self
    }

    /// Reexecuta a sonda de Telemetria (quando configurada) e atualiza o `StatusSnapshot`.
    pub fn check_telemetry(&mut self) {
        if let Some(probe) = self.telemetry_probe.as_mut() {
            self.last_telemetry = probe.check().feature;
            self.refresh("verificacao Telemetria atualizada");
        }
    }

    /// Pluga uma sonda de verificacao de Rastros/Apagamento de Sessao (`WipeProbe`) no servico.
    pub fn with_wipe_probe(mut self, mut wipe_probe: Box<dyn WipeProbe + Send>) -> Self {
        self.last_wipe = wipe_probe.check().feature;
        self.wipe_probe = Some(wipe_probe);
        self.refresh("sonda Rastros conectada");
        self
    }

    /// Reexecuta a sonda de Rastros (quando configurada) e atualiza o `StatusSnapshot`.
    pub fn check_wipe(&mut self) {
        if let Some(probe) = self.wipe_probe.as_mut() {
            self.last_wipe = probe.check().feature;
            self.refresh("verificacao Rastros atualizada");
        }
    }

    /// Pluga uma sonda ativa de IP publico (`PublicIpProbe`) no servico.
    pub fn with_public_ip_probe(mut self, probe: Box<dyn PublicIpProbe + Send>) -> Self {
        self.public_ip_probe = Some(probe);
        self.update_public_ip_state();
        self.refresh("sonda IP publico conectada");
        self
    }

    /// Define manualmente o IP publico de baseline (para testes deterministicos ou pre-VPN).
    pub fn set_baseline_public_ip(&mut self, ip: Option<String>) {
        self.baseline_public_ip = ip.clone();
        if let Some(tor) = self.tor_probe.as_mut() {
            tor.set_baseline_ip(ip);
        }
        self.update_public_ip_state();
        self.refresh("baseline IP publico atualizado");
    }

    /// Configura o encerramento imediato de processos de navegador do projeto no Panico.
    pub fn with_browser_terminator(mut self, terminate_browsers: fn() -> usize) -> Self {
        self.terminate_browsers = terminate_browsers;
        self
    }

    /// Reexecuta a verificacao ativa de IP publico contra o baseline.
    pub fn check_public_ip(&mut self) {
        self.update_public_ip_state();
        self.refresh("verificacao IP publico atualizada");
    }

    /// Aplica endurecimento transacional de Telemetria/Acesso Remoto (exige `KETAMIN_LAB=1`)
    /// e atualiza a camada `telemetria` no `StatusSnapshot`.
    pub fn harden_telemetry_with(
        &mut self,
        backend: &mut dyn ketamin_windows::hygiene::TelemetryRegistryBackend,
    ) -> Result<Feature, String> {
        let lab = self.env.lab.clone();
        ketamin_windows::hygiene::harden_telemetry_with_backend(
            backend,
            lab.as_deref(),
            Some(&mut self.logger),
        )
        .map_err(|e| e.to_string())?;
        let obs = ketamin_windows::hygiene::inspect_telemetry_with_backend(backend);
        let report = ketamin_core::hygiene::evaluate_telemetry(&obs);
        self.last_telemetry = report.feature;
        self.refresh("telemetria endurecida");
        Ok(report.feature)
    }

    fn update_public_ip_state(&mut self) {
        let Some(probe) = self.public_ip_probe.as_mut() else {
            self.last_vpn_ip = Feature::NotImplemented;
            return;
        };
        match &self.last_vpn {
            VpnReading::Disconnected => {
                if self.baseline_public_ip.is_none() {
                    if let Some(ip) = probe.fetch_public_ip() {
                        if ip.trim().parse::<std::net::IpAddr>().is_ok() {
                            self.baseline_public_ip = Some(ip.clone());
                            if let Some(tor) = self.tor_probe.as_mut() {
                                tor.set_baseline_ip(Some(ip));
                            }
                        }
                    }
                }
                self.last_vpn_ip = Feature::NotVerified;
            }
            VpnReading::Connected { .. } => {
                let current = probe.fetch_public_ip();
                self.last_vpn_ip = match compare_public_ips(
                    self.baseline_public_ip.as_deref(),
                    current.as_deref(),
                ) {
                    Some(true) => Feature::Verified,
                    Some(false) => Feature::Failed,
                    None => Feature::NotVerified,
                };
            }
            _ => {
                self.last_vpn_ip = Feature::NotVerified;
            }
        }
    }

    // ----------------------------------------------------------------------------------------
    // Estado observavel
    // ----------------------------------------------------------------------------------------

    pub fn snapshot(&self) -> StatusSnapshot {
        self.current.clone()
    }

    /// Eventos de mudanca do kill switch (processo local; nao e streaming por IPC, isso e E5).
    pub fn subscribe(&mut self) -> mpsc::Receiver<StateChange> {
        let (sender, receiver) = mpsc::channel();
        self.subscribers.push(sender);
        receiver
    }

    #[cfg(test)]
    pub fn backend(&self) -> Option<&B> {
        self.backend.as_ref()
    }

    #[cfg(test)]
    pub fn backend_mut(&mut self) -> Option<&mut B> {
        self.backend.as_mut()
    }

    fn view_state(&self) -> KillSwitchView {
        if self.teardown_pending {
            KillSwitchView::Failed
        } else {
            self.machine.state().into()
        }
    }

    fn note(&self) -> String {
        let mut text = self.machine.summary();
        if self.hold {
            text.push_str("; PANICO ativo: a VPN voltar nao rearma, so Undo desfaz");
        }
        if self.teardown_pending {
            text.push_str("; a remocao dos filtros FALHOU, tente Undo de novo");
        }
        text
    }

    /// Recalcula o snapshot; se algo mudou sobe `generation`, e se o kill switch mudou emite evento.
    fn refresh(&mut self, reason: &str) {
        if let Some(probe) = self.tor_probe.as_mut() {
            self.last_tor = probe.check().feature;
        }
        if let Some(probe) = self.firefox_probe.as_mut() {
            let report = probe.check();
            self.last_firefox = report.firefox_feature;
            self.last_fingerprint = report.fingerprint_feature;
        }
        if let Some(probe) = self.telemetry_probe.as_mut() {
            self.last_telemetry = probe.check().feature;
        }
        if let Some(probe) = self.wipe_probe.as_mut() {
            self.last_wipe = probe.check().feature;
        }
        let mut next = StatusSnapshot {
            generation: self.current.generation,
            vpn: self.last_vpn.view(),
            vpn_ip: self.last_vpn_ip,
            kill_switch: self.view_state(),
            panic_hold: self.hold,
            kill_switch_note: plain(&self.note()),
            filters_in_model: self.machine.installed().len(),
            tor: self.last_tor,
            firefox: self.last_firefox,
            fingerprint: self.last_fingerprint,
            telemetria: self.last_telemetry,
            rastros: self.last_wipe,
        };
        if next.same_content(&self.current) {
            return;
        }
        let switch_changed = next.kill_switch != self.current.kill_switch
            || next.panic_hold != self.current.panic_hold;
        let from = self.current.kill_switch;
        next.generation = self.current.generation + 1;
        self.current = next;
        if switch_changed {
            let event = StateChange {
                generation: self.current.generation,
                from,
                to: self.current.kill_switch,
                panic_hold: self.current.panic_hold,
                reason: plain(reason),
            };
            self.subscribers
                .retain(|subscriber| subscriber.send(event.clone()).is_ok());
        }
    }

    fn audit(&mut self, operation: &str, action: &str, reason: &str) {
        // Recusas nao podem falhar por causa do log; mutacoes tem o log conferido em `apply`.
        let _ = self
            .logger
            .record(operation, "n/a", "n/a", action, "n/a", reason);
    }

    // ----------------------------------------------------------------------------------------
    // Backend, aplicacao de planos
    // ----------------------------------------------------------------------------------------

    fn ensure_backend(&mut self) -> Result<(), BackendError> {
        if self.backend.is_none() {
            self.backend = Some((self.opener)()?);
        }
        Ok(())
    }

    fn apply(&mut self, plan: &Plan) -> Result<(), BackendError> {
        let backend = self
            .backend
            .as_mut()
            .ok_or(BackendError::InfrastructureMissing)?;
        apply_plan_transactional(backend, plan, &self.verified, &mut self.logger)
    }

    /// Aplica o plano; falha vira `Failed` (filtros mantidos) e e auditada.
    fn apply_tracked(&mut self, plan: &Plan, operation: &str) -> Result<(), String> {
        match self.apply(plan) {
            Ok(()) => {
                self.audit(operation, "apply", &plan.reason);
                Ok(())
            }
            Err(error) => {
                self.machine.mark_failed();
                let message = format!("falha ao aplicar '{}': {error}", plan.reason);
                self.audit("failed", "fail", &message);
                self.refresh("falha ao aplicar o plano");
                Err(message)
            }
        }
    }

    /// Resolve e confere os executaveis. Candidato inexistente e ignorado; candidato que existe e
    /// falha na verificacao (reparse point, fora do escopo) recusa a ativacao inteira.
    fn verify_apps(
        &self,
        mode: Mode,
    ) -> Result<(String, Vec<VerifiedApp>, Vec<VerifiedApp>), String> {
        let root = canonicalize_checked(&self.env.project_root)
            .map_err(|e| format!("raiz do projeto invalida: {e}"))?;
        let mut project = Vec::new();
        for candidate in candidate_apps(&self.env.project_root, mode) {
            if !candidate.is_file() {
                continue;
            }
            project.push(
                VerifiedApp::verify_project_app(&self.env.project_root, &candidate)
                    .map_err(|e| format!("executavel recusado: {e}"))?,
            );
        }
        let mut lab = Vec::new();
        for path in &self.env.lab_apps {
            lab.push(
                VerifiedApp::verify_lab_app(path)
                    .map_err(|e| format!("executavel de laboratorio recusado: {e}"))?,
            );
        }
        if project.is_empty() && lab.is_empty() {
            return Err(format!(
                "nenhum navegador encontrado em {root}\\browsers (modo {})",
                mode.label()
            ));
        }
        Ok((root, project, lab))
    }

    // ----------------------------------------------------------------------------------------
    // Comandos
    // ----------------------------------------------------------------------------------------

    /// Liga o kill switch. `force_block` (usado por `Panic` a partir de Off) ignora a sonda e
    /// instala so o bloqueio.
    fn begin(&mut self, mode: Mode, force_block: bool, operation: &str) -> Result<(), String> {
        if !self.env.lab_apps.is_empty() && !lab_gate_open(self.env.lab.as_deref()) {
            let reason = Refusal::LabGateMissing.to_string();
            self.audit("lab_refused", "refuse", &format!("{operation}: {reason}"));
            return Err(reason);
        }
        let (root, project, lab) = match self.verify_apps(mode) {
            Ok(found) => found,
            Err(reason) => {
                self.audit(
                    "activate_refused",
                    "refuse",
                    &format!("{operation}: {reason}"),
                );
                return Err(reason);
            }
        };
        if let Err(error) = self.ensure_backend() {
            let reason = format!("backend WFP indisponivel: {error}");
            self.audit(
                "activate_refused",
                "refuse",
                &format!("{operation}: {reason}"),
            );
            return Err(reason);
        }
        let reading = self.probe.read();
        self.last_vpn = reading.clone();
        self.update_public_ip_state();
        let luid = if force_block { None } else { reading.luid() };
        let request = EnableRequest {
            project_root: root,
            apps: project
                .iter()
                .map(|a| a.canonical_path().to_string())
                .collect(),
            lab_apps: lab.iter().map(|a| a.canonical_path().to_string()).collect(),
            lab_env: self.env.lab.clone(),
            vpn_luid: luid,
            test_timeout_secs: None,
            now_secs: now_secs(),
        };
        let plan = match self.machine.enable(request) {
            Ok(plan) => plan,
            Err(refusal) => {
                let reason = refusal.to_string();
                self.audit(
                    "activate_refused",
                    "refuse",
                    &format!("{operation}: {reason}"),
                );
                self.refresh("recusado");
                return Err(reason);
            }
        };
        self.verified = project.into_iter().chain(lab).collect();
        self.hold = force_block;
        let reason = format!("{operation} (modo {})", mode.label());
        self.audit(operation, "enable", &reason);
        let outcome = self.apply_tracked(&plan, operation);
        self.refresh(&reason);
        outcome
    }

    pub fn activate(&mut self, mode: Mode) -> Result<(), String> {
        if self.teardown_pending {
            let reason = "a remocao anterior falhou: use Undo antes de ativar".to_string();
            self.audit("activate_refused", "refuse", &reason);
            return Err(reason);
        }
        self.begin(mode, false, "activate")
    }

    fn collect_panic_app_paths(&self) -> Vec<String> {
        let mut roots = vec![self.env.project_root.clone()];
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                roots.push(parent.to_path_buf());
            }
        }
        let mut out: Vec<String> = Vec::new();
        for root in roots {
            for candidate in candidate_apps(&root, Mode::Strict) {
                if !candidate.is_file() {
                    continue;
                }
                if let Ok(verified) = VerifiedApp::verify_project_app(&root, &candidate) {
                    let path = verified.canonical_path().to_string();
                    if !out
                        .iter()
                        .any(|existing| existing.eq_ignore_ascii_case(&path))
                    {
                        out.push(path);
                    }
                }
            }
        }
        for app in &self.verified {
            let path = app.canonical_path().to_string();
            if !out
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&path))
            {
                out.push(path);
            }
        }
        out
    }

    fn apply_panic_blocks(&mut self, app_paths: &[String]) -> Result<usize, String> {
        if app_paths.is_empty() {
            return Ok(0);
        }
        if let Err(error) = self.ensure_backend() {
            return Err(format!("backend WFP indisponivel: {error}"));
        }
        let Some(backend) = self.backend.as_mut() else {
            return Err("backend ausente".into());
        };
        backend.begin_transaction().map_err(|e| e.to_string())?;
        let res = (|| -> Result<usize, ketamin_windows::wfp_backend::BackendError> {
            backend.ensure_infrastructure()?;
            let added = backend.install_panic_blocks(app_paths)?;
            backend.commit_transaction()?;
            Ok(added)
        })();
        match res {
            Ok(added) => Ok(added),
            Err(err) => {
                let _ = backend.abort_transaction();
                Err(err.to_string())
            }
        }
    }

    pub fn panic(&mut self) -> Result<(), String> {
        if self.teardown_pending {
            let reason = "a remocao anterior falhou: use Undo".to_string();
            self.audit("panic_refused", "refuse", &reason);
            return Err(reason);
        }
        let panic_apps = self.collect_panic_app_paths();
        match self.machine.state() {
            State::Off => {
                self.begin(Mode::Strict, true, "panic")?;
                let added = self.apply_panic_blocks(&panic_apps)?;
                let killed = (self.terminate_browsers)();
                self.audit(
                    "panic",
                    "hold",
                    &format!("panico a partir de Off: {added} filtros maximos instalados, {killed} processos encerrados"),
                );
                self.refresh("panico: bloqueio total");
                Ok(())
            }
            State::Armed { .. } => {
                let plan = self.machine.vpn_changed(None);
                self.hold = true;
                self.apply_tracked(&plan, "panic")?;
                let added = self.apply_panic_blocks(&panic_apps)?;
                let killed = (self.terminate_browsers)();
                self.audit(
                    "panic",
                    "hold",
                    &format!("panico: permissao da VPN removida, {added} filtros maximos instalados, {killed} processos encerrados"),
                );
                self.refresh("panico: bloqueio total");
                Ok(())
            }
            State::Blocking => {
                self.hold = true;
                let added = self.apply_panic_blocks(&panic_apps)?;
                let killed = (self.terminate_browsers)();
                self.audit(
                    "panic",
                    "hold",
                    &format!(
                        "panico: {added} filtros maximos instalados, {killed} processos encerrados"
                    ),
                );
                self.refresh("panico: travado");
                Ok(())
            }
            State::Failed => {
                let reason = "estado FALHA: use Undo antes".to_string();
                self.audit("panic_refused", "refuse", &reason);
                Err(reason)
            }
        }
    }

    pub fn has_anything_to_undo(&self) -> bool {
        self.machine.state() != State::Off || self.hold || self.teardown_pending
    }

    pub fn undo(&mut self) -> Result<(), String> {
        let _ = self.machine.disable();
        let result = match self.backend.as_mut() {
            Some(backend) => remove_all_provider_filters(
                backend,
                &mut self.logger,
                "remove",
                "kill switch desligado (undo)",
            )
            .map(|removed| removed.len()),
            None => Ok(0),
        };
        match result {
            Ok(removed) => {
                self.teardown_pending = false;
                self.hold = false;
                self.verified.clear();
                self.audit(
                    "undo",
                    "disable",
                    &format!("{removed} filtros removidos da BFE"),
                );
                self.refresh("kill switch desligado");
                Ok(())
            }
            Err(error) => {
                self.teardown_pending = true;
                let message = format!("falha ao remover filtros: {error}");
                self.audit("failed", "fail", &message);
                self.refresh("falha ao desligar");
                Err(message)
            }
        }
    }

    /// Chamado pelos eventos de rede (ja com debounce). Atualiza a leitura da VPN e reage.
    pub fn on_network_change(&mut self) {
        let reading = self.probe.read();
        self.last_vpn = reading.clone();
        self.update_public_ip_state();
        let mut reason = String::from("evento de rede");
        if !self.hold && matches!(self.machine.state(), State::Armed { .. } | State::Blocking) {
            let plan = self.machine.vpn_changed(reading.luid());
            if !plan.is_empty() {
                reason = plan.reason.clone();
                let _ = self.apply_tracked(&plan, "vpn_event");
            }
        }
        self.refresh(&reason);
    }

    /// Inicializacao: remove filtros orfaos da BFE. Exige a trava de laboratorio (o backend real
    /// nao abre sem ela); sem a trava, o motivo e auditado e nada e aberto.
    pub fn startup(&mut self) -> StartupCleanup {
        if !self.env.lab_apps.is_empty() && !lab_gate_open(self.env.lab.as_deref()) {
            let reason = Refusal::LabGateMissing.to_string();
            self.audit("startup_cleanup_skipped", "skip", &reason);
            return StartupCleanup::Skipped(reason);
        }
        if let Err(error) = self.ensure_backend() {
            let reason = format!("backend WFP indisponivel: {error}");
            self.audit("startup_cleanup_failed", "fail", &reason);
            return StartupCleanup::Failed(reason);
        }
        let Some(backend) = self.backend.as_mut() else {
            return StartupCleanup::Failed("backend ausente".into());
        };
        match cleanup_orphan_filters(backend, &mut self.logger) {
            Ok(orphans) => {
                self.audit(
                    "startup_cleanup",
                    "ok",
                    &format!("{} filtros orfaos removidos", orphans.len()),
                );
                StartupCleanup::Cleaned(orphans.len())
            }
            Err(error) => {
                let reason = format!("falha na limpeza de orfaos: {error}");
                self.audit("startup_cleanup_failed", "fail", &reason);
                StartupCleanup::Failed(reason)
            }
        }
    }

    // ----------------------------------------------------------------------------------------
    // IPC
    // ----------------------------------------------------------------------------------------

    pub fn dispatch(&mut self, request: Request) -> Response {
        let snapshot_or = |service: &Self, result: Result<(), String>| match result {
            Ok(()) => Payload::Snapshot(service.snapshot()),
            Err(reason) => Payload::Rejected(plain(&reason)),
        };
        let payload = match request.command {
            Command::Status {} => {
                let mut status = ketamin_core::inspect(&ketamin_windows::WindowsAdapter);
                // O texto estatico do nucleo ("INATIVO - WFP pendente") deixa de valer: o servico sabe.
                status.kill_switch = plain(&self.note());
                Payload::Status(status)
            }
            Command::Snapshot {} => Payload::Snapshot(self.snapshot()),
            Command::Plan { mode } => Payload::Plan(ketamin_core::plan(mode)),
            Command::Activate { mode } => {
                let result = self.activate(mode);
                snapshot_or(self, result)
            }
            Command::Panic {} => {
                let result = self.panic();
                snapshot_or(self, result)
            }
            Command::Undo {} => {
                if self.has_anything_to_undo() {
                    let result = self.undo();
                    snapshot_or(self, result)
                } else {
                    self.audit("undo_noop", "noop", "nenhuma alteracao ativa para desfazer");
                    Payload::NothingToUndo
                }
            }
        };
        Response {
            version: VERSION,
            id: request.id,
            payload,
        }
    }

    /// Despacha um comando validando na Portaria a identidade do cliente por comando e auditando
    /// todas as mutacoes e recusas em `firewall.jsonl`.
    pub fn dispatch_authorized(
        &mut self,
        owner_sid: &str,
        client: Option<&ClientIdentity>,
        request: Request,
        lang: Lang,
    ) -> Response {
        let class = classify_command(&request.command);
        if let Err(reason) = authorize_command(owner_sid, client, &request.command, lang) {
            let caller = client.map(|c| c.sid.as_str()).unwrap_or("unauthenticated");
            let op = match class {
                CommandClass::ReadOnly => "auth_refused_readonly",
                CommandClass::Mutating(name) => match name {
                    "activate" => "auth_refused_activate",
                    "panic" => "auth_refused_panic",
                    "undo" => "auth_refused_undo",
                    _ => "auth_refused_mutating",
                },
            };
            self.audit(op, "refuse", &format!("client={caller}: {reason}"));
            return Response {
                version: VERSION,
                id: request.id,
                payload: Payload::Rejected(plain(reason)),
            };
        }
        self.dispatch(request)
    }
}

#[cfg(test)]
mod tests;
