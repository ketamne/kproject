//! Kill switch (catalogo v2): decisao pura, sem tocar no Windows.
//!
//! Este modulo NAO abre a BFE, NAO instala filtros e NAO le o ambiente do processo. Ele recebe
//! fatos (caminhos, LUID da VPN, relogio, valor de `KETAMIN_LAB`) e devolve um `Plan`: a lista
//! de filtros a adicionar e remover numa unica transacao. Quem aplica o plano (E2/E3) e outro codigo.
//!
//! Desenho (por programa filtrado, por familia IPv4/IPv6):
//! - BLOQUEIO em qualquer interface, peso baixo. Nunca e removido enquanto o kill switch estiver ligado.
//! - PERMISSAO para loopback, peso alto.
//! - PERMISSAO somente para a interface da VPN (LUID), peso alto. Quando a VPN cai, esta regra
//!   deixa de casar e o bloqueio vale; a unica mutacao e remover a permissao, nao ha corrida de
//!   "detectar e reagir" para o bloqueio.
//! - Troca de LUID: a permissao nova usa outro GUID ("slot" alternado), entra e a antiga sai
//!   na MESMA transacao. O bloqueio nunca sai do plano.
//!
//! DNS e IPv6: nao ha regra propria. Como a unica permissao e a interface da VPN, qualquer
//! consulta DNS ou trafego IPv6 DO PROGRAMA FILTRADO fora da VPN cai no bloqueio. Consultas feitas
//! pelo servico DNS do Windows (svchost) nao pertencem ao programa filtrado; isso e tratado
//! no perfil do Firefox (DoH), nao aqui.
use crate::policy::{PROVIDER_ID, SUBLAYER_ID};
use serde::{Deserialize, Serialize};

pub const CATALOG_VERSION_V2: u32 = 2;
/// Peso do bloqueio (menor) e das permissoes (maior), dentro da subcamada propria.
pub const BLOCK_WEIGHT: u8 = 1;
pub const PERMIT_WEIGHT: u8 = 10;
pub const MAX_APPS: usize = 8;
pub const MAX_TEST_TIMEOUT_SECS: u64 = 3600;
/// Variavel de ambiente (do servico) que libera instalar filtros reais nesta fase.
pub const LAB_ENV_VAR: &str = "KETAMIN_LAB";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    V4,
    V6,
}
impl Family {
    pub fn layer(self) -> &'static str {
        match self {
            Self::V4 => "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
            Self::V6 => "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
        }
    }
    fn digit(self) -> u8 {
        match self {
            Self::V4 => 4,
            Self::V6 => 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Block,
    Permit,
}

/// Condicao de interface do filtro. O app ID (caminho do executavel) vale para todos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    AnyInterface,
    Loopback,
    Interface(u64),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterSpec {
    pub id: String,
    pub app: String,
    pub family: Family,
    pub action: Action,
    pub condition: Condition,
    pub weight: u8,
    pub name: String,
    pub why: String,
    pub limits: String,
}
impl FilterSpec {
    pub fn layer(&self) -> &'static str {
        self.family.layer()
    }
}

/// Papel do filtro; compoe o GUID. Os dois slots VPN existem para a troca atomica de LUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Block,
    Loopback,
    Vpn(u8),
}
impl Role {
    fn digit(self) -> u8 {
        match self {
            Self::Block => 0,
            Self::Loopback => 1,
            Self::Vpn(slot) => 2 + (slot & 1),
        }
    }
    fn rationale(self) -> (&'static str, &'static str) {
        match self {
            Self::Block => (
                "Bloqueia qualquer conexao deste executavel fora da VPN (peso baixo), impedindo vazamento direto se o tunel cair.",
                "Vale apenas para este executavel; nao intercepta DNS resolvido pelo svchost do Windows (exige DoH no navegador) nem conexoes de outros processos.",
            ),
            Self::Loopback => (
                "Permite comunicacao local (127.0.0.1/::1) deste executavel, necessaria para IPC interno e para o firefox.exe falar com o tor.exe local.",
                "Restrito ao proprio host (loopback); nao permite acesso a rede local (LAN) nem a internet.",
            ),
            Self::Vpn(_) => (
                "Permite saida deste executavel somente pela interface da VPN (LUID), com peso maior que o bloqueio; se a VPN cair, deixa de casar na hora.",
                "Nao comprova criptografia do tunel nem impede visibilidade pelo provedor da VPN; na sessao dinamica, se o servico morrer ha janela residual ate o Job Object encerrar o navegador.",
            ),
        }
    }
}

/// GUID fixo e deterministico: prefixo Ketamin + `6` + indice do programa + papel + familia.
/// O prefixo `6...` nao colide com os ids do catalogo v1 (`5e..`).
fn filter_id(app_index: usize, role: Role, family: Family) -> String {
    format!(
        "7e9b4c12-0a61-4d3e-9f8b-21c4a7d06{:x}{:x}{:x}",
        app_index & 0xf,
        role.digit(),
        family.digit()
    )
}

/// Reconhece se um GUID pertence ao espaco deterministico de filtros por-programa do catalogo v2.
pub fn is_v2_filter_id(id: &str) -> bool {
    const PREFIX: &str = "7e9b4c12-0a61-4d3e-9f8b-21c4a7d06";
    if id.len() != 36 || !id.starts_with(PREFIX) {
        return false;
    }
    let tail = id.as_bytes();
    let app_nibble = tail[33];
    let role_nibble = tail[34];
    let fam_nibble = tail[35];
    let valid_app = (b'0'..=b'7').contains(&app_nibble);
    let valid_role = (b'0'..=b'3').contains(&role_nibble);
    let valid_fam = fam_nibble == b'4' || fam_nibble == b'6';
    valid_app && valid_role && valid_fam
}

// ---------------------------------------------------------------------------------------------
// Validacao de programas filtrados (puramente lexica; E2 deve canonicalizar e rejeitar reparse
// points antes de instalar, porque texto nao enxerga junctions/symlinks).
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppKind {
    Firefox,
    Tor,
}

const FIREFOX_EXES: &[&str] = &["firefox.exe"];
/// No Tor Browser quem fala com a rede e o tor.exe e os transportes; o firefox.exe so usa loopback.
const TOR_EXES: &[&str] = &[
    "firefox.exe",
    "tor.exe",
    "lyrebird.exe",
    "conjure-client.exe",
    "snowflake-client.exe",
];
/// Nunca filtrar o sistema nem o Firefox habitual do usuario, nem em modo laboratorio.
const DENIED_PREFIXES: &[&[&str]] = &[
    &["c:", "windows"],
    &["c:", "program files", "mozilla firefox"],
    &["c:", "program files (x86)", "mozilla firefox"],
];

fn components(path: &str) -> Result<Vec<String>, &'static str> {
    if path.is_empty() || path.len() > 260 {
        return Err("tamanho de caminho invalido");
    }
    if path
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '<' | '>' | '|' | '*' | '?' | '~'))
    {
        return Err("caracteres invalidos ou nome curto 8.3");
    }
    let unified = path.replace('/', "\\");
    if unified.starts_with("\\\\") {
        return Err("caminho UNC ou de dispositivo recusado");
    }
    let parts: Vec<&str> = unified.split('\\').collect();
    let drive = parts[0].as_bytes();
    if !(drive.len() == 2 && drive[0].is_ascii_alphabetic() && drive[1] == b':') {
        return Err("caminho nao absoluto");
    }
    let mut out = Vec::with_capacity(parts.len());
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() || *part == "." || *part == ".." {
            return Err("componente de caminho invalido");
        }
        if part.ends_with(' ') || part.ends_with('.') || (index > 0 && part.contains(':')) {
            return Err("nome de componente invalido");
        }
        out.push(part.to_lowercase());
    }
    Ok(out)
}

fn starts_with_parts(path: &[String], prefix: &[&str]) -> bool {
    path.len() >= prefix.len() && path.iter().zip(prefix).all(|(a, b)| a == b)
}

/// Aceita so executavel permitido dentro de `<raiz>\browsers\firefox\` ou `<raiz>\browsers\tor\`.
pub fn validate_project_app(project_root: &str, path: &str) -> Result<AppKind, String> {
    let root = components(project_root).map_err(|e| format!("raiz do projeto: {e}"))?;
    let app = components(path).map_err(str::to_string)?;
    if app.len() < root.len() + 3 || app[..root.len()] != root[..] || app[root.len()] != "browsers"
    {
        return Err("fora da pasta browsers do projeto".into());
    }
    let (kind, allowed) = match app[root.len() + 1].as_str() {
        "firefox" => (AppKind::Firefox, FIREFOX_EXES),
        "tor" => (AppKind::Tor, TOR_EXES),
        _ => return Err("pasta de navegador desconhecida".into()),
    };
    let file = app.last().map(String::as_str).unwrap_or_default();
    if !allowed.contains(&file) {
        return Err(format!(
            "executavel {file} nao permitido para este navegador"
        ));
    }
    Ok(kind)
}

/// Programa de laboratorio informado pelo usuario: so vale com a trava ligada (checado antes).
pub fn validate_lab_app(path: &str) -> Result<(), String> {
    let app = components(path).map_err(str::to_string)?;
    if !app.last().is_some_and(|f| f.ends_with(".exe")) {
        return Err("programa de laboratorio precisa ser .exe".into());
    }
    if DENIED_PREFIXES.iter().any(|p| starts_with_parts(&app, p)) {
        return Err("pasta do sistema ou Firefox habitual do usuario recusada".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Autorizacao
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("instalacao recusada: {LAB_ENV_VAR}=1 ausente no ambiente do servico (trava de laboratorio)")]
    LabGateMissing,
    #[error("kill switch ja esta ligado; desligue antes de ligar de novo")]
    AlreadyEnabled,
    #[error("nenhum programa informado")]
    NoApps,
    #[error("programas demais (maximo {MAX_APPS})")]
    TooManyApps,
    #[error("timeout de teste invalido (use 1 a {MAX_TEST_TIMEOUT_SECS} segundos)")]
    BadTimeout,
    #[error("programa recusado ({path}): {reason}")]
    App { path: String, reason: String },
}

/// A trava so abre com o valor exato `1`. Ausente, vazio, `true` ou `0` recusam.
pub fn lab_gate_open(value: Option<&str>) -> bool {
    value == Some("1")
}

// ---------------------------------------------------------------------------------------------
// Plano e maquina de estados
// ---------------------------------------------------------------------------------------------

/// Mudancas a aplicar numa UNICA transacao WFP. Aplicar so parte dele e um erro de quem aplica.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Plan {
    /// Adicionar antes de remover, dentro da mesma transacao.
    pub add: Vec<FilterSpec>,
    pub remove: Vec<FilterSpec>,
    pub install_infrastructure: bool,
    pub remove_infrastructure: bool,
    /// Motivo legivel, destinado ao log de auditoria do firewall.
    pub reason: String,
}
impl Plan {
    pub fn is_empty(&self) -> bool {
        self.add.is_empty()
            && self.remove.is_empty()
            && !self.install_infrastructure
            && !self.remove_infrastructure
    }
    fn noop(reason: &str) -> Self {
        Self {
            reason: reason.into(),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Off,
    /// Bloqueio ativo e permissao da VPN presente.
    Armed {
        luid: u64,
    },
    /// Bloqueio ativo sem permissao da VPN: os programas filtrados estao sem rede.
    Blocking,
    /// A aplicacao do plano falhou. Os filtros ja instalados sao MANTIDOS (falha fechada).
    Failed,
}

pub struct EnableRequest {
    pub project_root: String,
    /// Programas que precisam estar dentro de `browsers\firefox` ou `browsers\tor`.
    pub apps: Vec<String>,
    /// Programas extras de laboratorio (ex.: copia do curl.exe). Exigem a trava aberta.
    pub lab_apps: Vec<String>,
    /// Valor lido de `KETAMIN_LAB` pelo chamador.
    pub lab_env: Option<String>,
    pub vpn_luid: Option<u64>,
    /// Modo de teste: remove tudo sozinho apos N segundos.
    pub test_timeout_secs: Option<u64>,
    pub now_secs: u64,
}

#[derive(Debug)]
pub struct Machine {
    state: State,
    apps: Vec<String>,
    installed: Vec<FilterSpec>,
    slot: u8,
    deadline: Option<u64>,
}
impl Default for Machine {
    fn default() -> Self {
        Self {
            state: State::Off,
            apps: Vec::new(),
            installed: Vec::new(),
            slot: 0,
            deadline: None,
        }
    }
}

impl Machine {
    pub fn state(&self) -> State {
        self.state
    }
    /// Modelo do que o plano ja pediu. NAO e leitura da BFE: quem aplica deve reconciliar.
    pub fn installed(&self) -> &[FilterSpec] {
        &self.installed
    }
    pub fn deadline(&self) -> Option<u64> {
        self.deadline
    }

    fn desired(&self, luid: Option<u64>) -> Vec<FilterSpec> {
        let mut out = Vec::new();
        for (index, app) in self.apps.iter().enumerate() {
            for family in [Family::V4, Family::V6] {
                let make = |role: Role, action, condition, weight, label: &str| {
                    let (why, limits) = role.rationale();
                    FilterSpec {
                        id: filter_id(index, role, family),
                        app: app.clone(),
                        family,
                        action,
                        condition,
                        weight,
                        name: format!("Ketamin kill switch: {label}"),
                        why: why.into(),
                        limits: limits.into(),
                    }
                };
                out.push(make(
                    Role::Block,
                    Action::Block,
                    Condition::AnyInterface,
                    BLOCK_WEIGHT,
                    "bloquear fora da VPN",
                ));
                out.push(make(
                    Role::Loopback,
                    Action::Permit,
                    Condition::Loopback,
                    PERMIT_WEIGHT,
                    "permitir loopback",
                ));
                if let Some(luid) = luid {
                    out.push(make(
                        Role::Vpn(self.slot),
                        Action::Permit,
                        Condition::Interface(luid),
                        PERMIT_WEIGHT,
                        "permitir interface da VPN",
                    ));
                }
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Diferenca entre o desejado e o modelo; atualiza o modelo. Ordem deterministica.
    fn diff(&mut self, desired: Vec<FilterSpec>, reason: &str) -> Plan {
        let add: Vec<_> = desired
            .iter()
            .filter(|d| !self.installed.contains(d))
            .cloned()
            .collect();
        let remove: Vec<_> = self
            .installed
            .iter()
            .filter(|i| !desired.contains(i))
            .cloned()
            .collect();
        self.installed = desired;
        Plan {
            add,
            remove,
            install_infrastructure: false,
            remove_infrastructure: false,
            reason: reason.into(),
        }
    }

    fn teardown(&mut self, reason: &str) -> Plan {
        let remove = std::mem::take(&mut self.installed);
        self.state = State::Off;
        self.apps.clear();
        self.deadline = None;
        Plan {
            add: vec![],
            remove,
            install_infrastructure: false,
            remove_infrastructure: true,
            reason: reason.into(),
        }
    }

    /// Liga o kill switch. Em modo producao (apenas `browsers\`) dispensa `KETAMIN_LAB=1`;
    /// executaveis externos em `lab_apps` continuam exigindo `KETAMIN_LAB=1`.
    pub fn enable(&mut self, request: EnableRequest) -> Result<Plan, Refusal> {
        if !request.lab_apps.is_empty() && !lab_gate_open(request.lab_env.as_deref()) {
            return Err(Refusal::LabGateMissing);
        }
        if self.state != State::Off {
            return Err(Refusal::AlreadyEnabled);
        }
        if request.apps.is_empty() && request.lab_apps.is_empty() {
            return Err(Refusal::NoApps);
        }
        if request.apps.len() + request.lab_apps.len() > MAX_APPS {
            return Err(Refusal::TooManyApps);
        }
        if request
            .test_timeout_secs
            .is_some_and(|n| n == 0 || n > MAX_TEST_TIMEOUT_SECS)
        {
            return Err(Refusal::BadTimeout);
        }
        let mut apps: Vec<String> = Vec::new();
        for path in &request.apps {
            validate_project_app(&request.project_root, path).map_err(|reason| Refusal::App {
                path: path.clone(),
                reason,
            })?;
            apps.push(path.clone());
        }
        for path in &request.lab_apps {
            validate_lab_app(path).map_err(|reason| Refusal::App {
                path: path.clone(),
                reason,
            })?;
            apps.push(path.clone());
        }
        // Mesmo programa duas vezes geraria GUIDs duplicados com condicoes iguais.
        let mut seen: Vec<String> = Vec::new();
        for app in &apps {
            let key = app.replace('/', "\\").to_lowercase();
            if seen.contains(&key) {
                return Err(Refusal::App {
                    path: app.clone(),
                    reason: "programa repetido".into(),
                });
            }
            seen.push(key);
        }
        self.apps = apps;
        self.slot = 0;
        self.deadline = request.test_timeout_secs.map(|n| request.now_secs + n);
        let desired = self.desired(request.vpn_luid);
        self.state = match request.vpn_luid {
            Some(luid) => State::Armed { luid },
            None => State::Blocking,
        };
        let mut plan = self.diff(desired, "kill switch ligado");
        plan.install_infrastructure = true;
        Ok(plan)
    }

    /// Desliga e remove tudo que o modelo conhece (tambem usado pelo /panico depois de fechar os navegadores).
    pub fn disable(&mut self) -> Plan {
        if self.state == State::Off {
            return Plan::noop("ja desligado");
        }
        self.teardown("kill switch desligado")
    }

    /// Chamado quando os eventos de rede (ja com debounce) mudam o LUID da VPN. `None` = VPN caiu.
    pub fn vpn_changed(&mut self, luid: Option<u64>) -> Plan {
        let current = match self.state {
            State::Armed { luid } => Some(luid),
            State::Blocking => None,
            State::Off | State::Failed => {
                return Plan::noop("ignorado: kill switch nao esta operando")
            }
        };
        if current == luid {
            return Plan::noop("LUID da VPN inalterado");
        }
        // Troca de uma VPN para outra: GUID novo (outro slot), entra e a antiga sai na mesma transacao.
        if current.is_some() && luid.is_some() {
            self.slot ^= 1;
        }
        let desired = self.desired(luid);
        self.state = match luid {
            Some(luid) => State::Armed { luid },
            None => State::Blocking,
        };
        let reason = match (current, luid) {
            (Some(_), None) => "VPN caiu: permissao removida, bloqueio mantido",
            (None, Some(_)) => "VPN conectada: permissao adicionada",
            _ => "VPN trocou de interface: permissao nova adicionada e antiga removida",
        };
        self.diff(desired, reason)
    }

    /// Relogio do modo de teste. Ao vencer, remove tudo e volta a `Off`.
    pub fn tick(&mut self, now_secs: u64) -> Plan {
        match (self.state, self.deadline) {
            (State::Off, _) | (_, None) => Plan::noop("sem prazo de teste"),
            (_, Some(deadline)) if now_secs >= deadline => {
                self.teardown("timeout do modo de teste: filtros removidos")
            }
            _ => Plan::noop("prazo de teste ainda nao venceu"),
        }
    }

    /// Falha ao aplicar um plano. Mantem o modelo (e, na pratica, os filtros): falha fechada.
    /// Sair de `Failed` exige `disable()`.
    pub fn mark_failed(&mut self) {
        if self.state != State::Off {
            self.state = State::Failed;
        }
    }

    /// Texto para `/killswitch status`. Descreve o MODELO; nao prova o que existe na BFE.
    pub fn summary_in(&self, lang: crate::i18n::Lang) -> String {
        match lang {
            crate::i18n::Lang::En => {
                let base = match self.state {
                    State::Off => "OFF".to_string(),
                    State::Armed { luid } => format!("ARMED (permit for interface LUID {luid})"),
                    State::Blocking => {
                        "BLOCKING (no VPN: filtered apps have no network)".to_string()
                    }
                    State::Failed => "FAILED to apply; filters kept".to_string(),
                };
                if self.state == State::Off {
                    format!(
                        "kill switch: {base}; {} filters in BFE (NOT VERIFIED)",
                        self.installed.len()
                    )
                } else {
                    format!(
                        "kill switch: {base}; {} dynamic filters sent to BFE (real containment NOT VERIFIED)",
                        self.installed.len()
                    )
                }
            }
            crate::i18n::Lang::PtBr => {
                let base = match self.state {
                    State::Off => "DESLIGADO".to_string(),
                    State::Armed { luid } => {
                        format!("ARMADO (permissao para a interface LUID {luid})")
                    }
                    State::Blocking => {
                        "BLOQUEANDO (sem VPN: programas filtrados sem rede)".to_string()
                    }
                    State::Failed => "FALHA ao aplicar; filtros mantidos".to_string(),
                };
                if self.state == State::Off {
                    format!(
                        "kill switch: {base}; {} filtros na BFE (NAO VERIFICADA)",
                        self.installed.len()
                    )
                } else {
                    format!(
                        "kill switch: {base}; {} filtros dinamicos enviados a BFE (contencao real NAO VERIFICADA)",
                        self.installed.len()
                    )
                }
            }
        }
    }

    /// Texto para `/killswitch status`. Descreve o MODELO; nao prova o que existe na BFE.
    pub fn summary(&self) -> String {
        self.summary_in(crate::i18n::Lang::detect_default())
    }
}

/// Identificadores de infraestrutura compartilhados com o catalogo v1.
pub fn infrastructure_ids() -> [&'static str; 2] {
    [PROVIDER_ID, SUBLAYER_ID]
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = r"C:\Ketamin";
    const FIREFOX: &str = r"C:\Ketamin\browsers\firefox\firefox.exe";
    const TOR: &str = r"C:\Ketamin\browsers\tor\Browser\TorBrowser\Tor\tor.exe";

    fn request(apps: &[&str], luid: Option<u64>) -> EnableRequest {
        EnableRequest {
            project_root: ROOT.into(),
            apps: apps.iter().map(|s| s.to_string()).collect(),
            lab_apps: vec![],
            lab_env: Some("1".into()),
            vpn_luid: luid,
            test_timeout_secs: None,
            now_secs: 1000,
        }
    }

    fn enabled(apps: &[&str], luid: Option<u64>) -> (Machine, Plan) {
        let mut machine = Machine::default();
        let plan = machine.enable(request(apps, luid)).unwrap();
        (machine, plan)
    }

    /// Invariante central: enquanto ligado, todo programa tem bloqueio IPv4 e IPv6 em qualquer
    /// interface, e nenhuma permissao cobre qualquer interface.
    fn assert_blocks_everything_outside_vpn(machine: &Machine) {
        for app in &machine.apps {
            for family in [Family::V4, Family::V6] {
                assert!(
                    machine.installed().iter().any(|f| &f.app == app
                        && f.family == family
                        && f.action == Action::Block
                        && f.condition == Condition::AnyInterface
                        && f.weight == BLOCK_WEIGHT),
                    "falta bloqueio {family:?} para {app}"
                );
            }
        }
        assert!(machine
            .installed()
            .iter()
            .all(|f| { f.action == Action::Block || f.condition != Condition::AnyInterface }));
        assert!(machine
            .installed()
            .iter()
            .filter(|f| f.action == Action::Permit)
            .all(|f| f.weight > BLOCK_WEIGHT));
    }

    #[test]
    fn vpn_up_installs_block_loopback_and_vpn_permit_for_both_families() {
        let (machine, plan) = enabled(&[FIREFOX], Some(77));
        assert_eq!(machine.state(), State::Armed { luid: 77 });
        assert!(plan.install_infrastructure);
        assert!(plan.remove.is_empty());
        // 1 programa x 2 familias x (bloqueio + loopback + VPN)
        assert_eq!(plan.add.len(), 6);
        for family in [Family::V4, Family::V6] {
            assert!(plan.add.iter().any(|f| f.family == family
                && f.action == Action::Permit
                && f.condition == Condition::Interface(77)));
            assert!(plan.add.iter().any(|f| f.family == family
                && f.action == Action::Permit
                && f.condition == Condition::Loopback));
        }
        assert!(plan.add.iter().all(|f| f.layer().contains("CONNECT")));
        assert_blocks_everything_outside_vpn(&machine);
    }

    #[test]
    fn enabling_without_vpn_blocks_immediately_with_no_vpn_permit() {
        let (machine, plan) = enabled(&[FIREFOX], None);
        assert_eq!(machine.state(), State::Blocking);
        assert_eq!(plan.add.len(), 4);
        assert!(!plan
            .add
            .iter()
            .any(|f| matches!(f.condition, Condition::Interface(_))));
        assert_blocks_everything_outside_vpn(&machine);
    }

    #[test]
    fn vpn_down_removes_only_the_permit_and_never_the_block() {
        let (mut machine, _) = enabled(&[FIREFOX, TOR], Some(77));
        let plan = machine.vpn_changed(None);
        assert_eq!(machine.state(), State::Blocking);
        assert!(plan.add.is_empty());
        assert_eq!(plan.remove.len(), 4); // 2 programas x 2 familias
        assert!(plan
            .remove
            .iter()
            .all(|f| f.condition == Condition::Interface(77)));
        assert!(!plan.remove_infrastructure);
        assert_blocks_everything_outside_vpn(&machine);
        // Cair de novo nao muda nada.
        assert!(machine.vpn_changed(None).is_empty());
    }

    #[test]
    fn vpn_reconnect_adds_the_permit_back() {
        let (mut machine, _) = enabled(&[FIREFOX], Some(77));
        machine.vpn_changed(None);
        let plan = machine.vpn_changed(Some(88));
        assert_eq!(machine.state(), State::Armed { luid: 88 });
        assert_eq!(plan.add.len(), 2);
        assert!(plan.remove.is_empty());
        assert_blocks_everything_outside_vpn(&machine);
    }

    #[test]
    fn interface_swap_adds_new_and_removes_old_in_one_plan_keeping_the_block() {
        let (mut machine, _) = enabled(&[FIREFOX], Some(77));
        let old_ids: Vec<String> = machine
            .installed()
            .iter()
            .filter(|f| f.condition == Condition::Interface(77))
            .map(|f| f.id.clone())
            .collect();
        let plan = machine.vpn_changed(Some(99));
        assert_eq!(machine.state(), State::Armed { luid: 99 });
        // Um unico plano (uma transacao) com entrada e saida, em GUIDs diferentes.
        assert_eq!(plan.add.len(), 2);
        assert_eq!(plan.remove.len(), 2);
        assert!(plan
            .add
            .iter()
            .all(|f| f.condition == Condition::Interface(99) && !old_ids.contains(&f.id)));
        assert!(plan
            .remove
            .iter()
            .all(|f| f.condition == Condition::Interface(77) && old_ids.contains(&f.id)));
        assert!(plan.remove.iter().all(|f| f.action == Action::Permit));
        assert!(!plan.reason.is_empty());
        assert_blocks_everything_outside_vpn(&machine);
        // Voltar ao LUID anterior alterna o slot de novo, sem reaproveitar o GUID que acabou de sair.
        let back = machine.vpn_changed(Some(77));
        assert_eq!(back.add.len(), 2);
        assert_eq!(back.remove.len(), 2);
        assert!(back.add.iter().all(|f| old_ids.contains(&f.id)));
    }

    #[test]
    fn unchanged_luid_produces_an_empty_plan() {
        let (mut machine, _) = enabled(&[FIREFOX], Some(77));
        assert!(machine.vpn_changed(Some(77)).is_empty());
    }

    #[test]
    fn test_mode_timeout_removes_everything_and_turns_off() {
        let mut machine = Machine::default();
        let mut req = request(&[FIREFOX], Some(77));
        req.test_timeout_secs = Some(30);
        machine.enable(req).unwrap();
        assert_eq!(machine.deadline(), Some(1030));
        assert!(machine.tick(1029).is_empty());
        assert_eq!(machine.state(), State::Armed { luid: 77 });
        let installed = machine.installed().len();
        let plan = machine.tick(1030);
        assert_eq!(machine.state(), State::Off);
        assert_eq!(plan.remove.len(), installed);
        assert!(plan.remove_infrastructure);
        assert!(plan.add.is_empty());
        assert!(machine.installed().is_empty());
        assert_eq!(machine.deadline(), None);
        // Depois do timeout nada mais acontece.
        assert!(machine.tick(5000).is_empty());
    }

    #[test]
    fn timeout_also_fires_while_blocking_without_vpn() {
        let mut machine = Machine::default();
        let mut req = request(&[FIREFOX], None);
        req.test_timeout_secs = Some(5);
        machine.enable(req).unwrap();
        assert_eq!(machine.state(), State::Blocking);
        assert!(!machine.tick(1005).remove.is_empty());
        assert_eq!(machine.state(), State::Off);
    }

    #[test]
    fn invalid_timeouts_are_refused() {
        for value in [0, MAX_TEST_TIMEOUT_SECS + 1] {
            let mut req = request(&[FIREFOX], Some(1));
            req.test_timeout_secs = Some(value);
            assert_eq!(
                Machine::default().enable(req).unwrap_err(),
                Refusal::BadTimeout
            );
        }
    }

    #[test]
    fn missing_or_wrong_lab_gate_refuses_and_leaves_machine_off() {
        for value in [
            None,
            Some(""),
            Some("0"),
            Some("true"),
            Some("11"),
            Some(" 1"),
        ] {
            let mut machine = Machine::default();
            let mut req = request(&[FIREFOX], Some(1));
            req.lab_apps = vec![r"D:\lab\curl-copy.exe".into()];
            req.lab_env = value.map(str::to_string);
            let error = machine.enable(req).unwrap_err();
            assert_eq!(error, Refusal::LabGateMissing);
            assert!(error.to_string().contains("KETAMIN_LAB"));
            assert_eq!(machine.state(), State::Off);
            assert!(machine.installed().is_empty());
        }
        assert!(lab_gate_open(Some("1")));

        // Modo producao (apenas browsers\, sem lab_apps) funciona sem KETAMIN_LAB=1.
        let mut prod_machine = Machine::default();
        let mut prod_req = request(&[FIREFOX], Some(1));
        prod_req.lab_env = None;
        assert!(prod_machine.enable(prod_req).is_ok());
    }

    #[test]
    fn lab_gate_is_checked_before_anything_else() {
        let mut req = request(&[], None);
        req.lab_apps = vec![r"D:\lab\curl-copy.exe".into()];
        req.lab_env = None;
        assert_eq!(
            Machine::default().enable(req).unwrap_err(),
            Refusal::LabGateMissing
        );
    }

    #[test]
    fn programs_outside_the_project_folder_are_refused() {
        let refused = [
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            r"C:\Windows\System32\curl.exe",
            r"C:\Ketamin\firefox.exe",
            r"C:\Ketamin\browsers\firefox\evil.exe",
            r"C:\Ketamin\browsers\tor\Browser\cmd.exe",
            r"C:\Ketamin\browsers\other\firefox.exe",
            r"C:\Ketamin\browsers\firefox",
            r"C:\Ketamin\browsers\firefox\..\..\..\Windows\System32\cmd.exe",
            r"C:\Ketamin2\browsers\firefox\firefox.exe",
            r"C:\Ketamin\browsers\firefox\firefox.exe::$DATA",
            r"C:\Ketamin\browsers\firefox\FIREFO~1.EXE",
            r"\\server\share\browsers\firefox\firefox.exe",
            r"browsers\firefox\firefox.exe",
        ];
        for path in refused {
            let mut machine = Machine::default();
            let error = machine.enable(request(&[path], Some(1))).unwrap_err();
            assert!(matches!(error, Refusal::App { .. }), "aceitou {path}");
            assert_eq!(machine.state(), State::Off);
            assert!(machine.installed().is_empty());
        }
        // Uma recusa no meio da lista nao instala nada dos outros.
        let mut machine = Machine::default();
        assert!(machine
            .enable(request(&[FIREFOX, r"C:\Windows\notepad.exe"], Some(1)))
            .is_err());
        assert!(machine.installed().is_empty());
    }

    #[test]
    fn project_programs_inside_browsers_folder_are_accepted_case_insensitively() {
        assert_eq!(validate_project_app(ROOT, FIREFOX), Ok(AppKind::Firefox));
        assert_eq!(validate_project_app(ROOT, TOR), Ok(AppKind::Tor));
        assert_eq!(
            validate_project_app(ROOT, r"c:/ketamin/BROWSERS/Tor/Browser/firefox.exe"),
            Ok(AppKind::Tor)
        );
        for transport in ["lyrebird.exe", "conjure-client.exe", "snowflake-client.exe"] {
            let path = format!(
                r"C:\Ketamin\browsers\tor\Browser\TorBrowser\Tor\PluggableTransports\{transport}"
            );
            assert_eq!(validate_project_app(ROOT, &path), Ok(AppKind::Tor));
        }
    }

    #[test]
    fn lab_programs_are_accepted_outside_the_project_but_never_system_or_normal_firefox() {
        let mut machine = Machine::default();
        let mut req = request(&[], Some(5));
        req.lab_apps = vec![r"D:\lab\curl-copy.exe".into()];
        let plan = machine.enable(req).unwrap();
        assert_eq!(plan.add.len(), 6);
        assert_blocks_everything_outside_vpn(&machine);

        for path in [
            r"C:\Windows\System32\curl.exe",
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe",
            r"D:\lab\notanexe.txt",
            r"D:\lab\..\curl.exe",
        ] {
            let mut req = request(&[], Some(5));
            req.lab_apps = vec![path.into()];
            assert!(
                Machine::default().enable(req).is_err(),
                "laboratorio aceitou {path}"
            );
        }
    }

    #[test]
    fn lab_programs_still_need_the_lab_gate() {
        let mut req = request(&[], Some(5));
        req.lab_apps = vec![r"D:\lab\curl-copy.exe".into()];
        req.lab_env = None;
        assert_eq!(
            Machine::default().enable(req).unwrap_err(),
            Refusal::LabGateMissing
        );
    }

    #[test]
    fn app_count_and_duplicates_are_validated() {
        assert_eq!(
            Machine::default()
                .enable(request(&[], Some(1)))
                .unwrap_err(),
            Refusal::NoApps
        );
        assert!(matches!(
            Machine::default()
                .enable(request(&[FIREFOX, &FIREFOX.to_lowercase()], Some(1)))
                .unwrap_err(),
            Refusal::App { .. }
        ));
        let mut req = request(&[], Some(1));
        req.lab_apps = (0..=MAX_APPS)
            .map(|n| format!(r"D:\lab\p{n}.exe"))
            .collect();
        assert_eq!(
            Machine::default().enable(req).unwrap_err(),
            Refusal::TooManyApps
        );
    }

    #[test]
    fn enabling_twice_is_refused_without_changing_the_installed_model() {
        let (mut machine, _) = enabled(&[FIREFOX], Some(77));
        let before = machine.installed().to_vec();
        assert_eq!(
            machine.enable(request(&[TOR], Some(1))).unwrap_err(),
            Refusal::AlreadyEnabled
        );
        assert_eq!(machine.installed(), before.as_slice());
    }

    #[test]
    fn disable_removes_everything_including_infrastructure_and_is_idempotent() {
        let (mut machine, enable_plan) = enabled(&[FIREFOX, TOR], Some(77));
        let plan = machine.disable();
        assert_eq!(machine.state(), State::Off);
        assert!(plan.remove_infrastructure);
        assert_eq!(plan.remove.len(), enable_plan.add.len());
        assert!(machine.installed().is_empty());
        assert!(machine.disable().is_empty());
        // Pode ligar de novo depois de desligar.
        assert!(machine.enable(request(&[FIREFOX], None)).is_ok());
    }

    #[test]
    fn failure_keeps_filters_and_only_disable_leaves_failed() {
        let (mut machine, _) = enabled(&[FIREFOX], Some(77));
        machine.mark_failed();
        assert_eq!(machine.state(), State::Failed);
        assert!(!machine.installed().is_empty());
        assert!(machine.vpn_changed(None).is_empty());
        assert_blocks_everything_outside_vpn(&machine);
        // O prazo do modo de teste ainda remove, e disable limpa.
        assert!(!machine.disable().remove.is_empty());
        assert_eq!(machine.state(), State::Off);
        // Estando desligado, mark_failed nao inventa estado.
        machine.mark_failed();
        assert_eq!(machine.state(), State::Off);
    }

    #[test]
    fn events_are_ignored_while_off() {
        let mut machine = Machine::default();
        assert!(machine.vpn_changed(Some(1)).is_empty());
        assert!(machine.tick(10_000).is_empty());
        assert_eq!(machine.state(), State::Off);
    }

    #[test]
    fn filter_ids_are_unique_stable_and_do_not_collide_with_catalog_v1() {
        let mut machine = Machine::default();
        let mut req = request(&[FIREFOX, TOR], Some(1));
        req.lab_apps = vec![r"D:\lab\a.exe".into()];
        machine.enable(req).unwrap();
        // Inclui os dois slots da VPN de cada programa e familia.
        let mut ids: Vec<String> = machine.installed().iter().map(|f| f.id.clone()).collect();
        machine.vpn_changed(Some(2));
        ids.extend(machine.installed().iter().map(|f| f.id.clone()));
        ids.sort();
        ids.dedup();
        // 3 programas x 2 familias x (bloqueio + loopback + 2 slots VPN)
        assert_eq!(ids.len(), 3 * 2 * 4);
        let v1 = crate::policy::catalog(crate::Mode::Strict);
        let v1_ids: Vec<&str> = v1
            .objects
            .iter()
            .chain(v1.reserved_exceptions.iter())
            .map(|o| o.id.as_str())
            .collect();
        for id in &ids {
            assert_eq!(id.len(), 36);
            assert!(id.starts_with("7e9b4c12-0a61-4d3e-9f8b-21c4a7d0"));
            assert!(!v1_ids.contains(&id.as_str()));
            assert!(!infrastructure_ids().contains(&id.as_str()));
        }
        // Deterministico: o mesmo pedido gera os mesmos ids.
        let (again, _) = enabled(&[FIREFOX], Some(1));
        let (other, _) = enabled(&[FIREFOX], Some(1));
        assert_eq!(again.installed(), other.installed());
    }

    #[test]
    fn plans_are_deterministic_and_serializable() {
        let (_, first) = enabled(&[FIREFOX, TOR], Some(3));
        let (_, second) = enabled(&[FIREFOX, TOR], Some(3));
        assert_eq!(first, second);
        let json = serde_json::to_string(&first).unwrap();
        let back: Plan = serde_json::from_str(&json).unwrap();
        assert_eq!(first, back);
    }

    #[test]
    fn summary_never_claims_real_protection() {
        for lang in [crate::i18n::Lang::En, crate::i18n::Lang::PtBr] {
            let (mut m, _) = enabled(&[FIREFOX], Some(77));
            for text in [Machine::default().summary_in(lang), m.summary_in(lang), {
                m.vpn_changed(None);
                m.summary_in(lang)
            }] {
                assert!(
                    text.contains("NOT VERIFIED") || text.contains("NAO VERIFICADA"),
                    "summary must state unverified: {text}"
                );
                let lower = text.to_lowercase();
                assert!(
                    !lower.contains("seguro")
                        && !lower.contains("safe")
                        && !lower.contains("100%")
                        && !lower.contains("anonimo")
                        && !lower.contains("anonymous")
                );
            }
        }
    }

    #[test]
    fn every_rule_carries_honest_why_and_limits_texts() {
        let (machine, plan) = enabled(&[FIREFOX, TOR], Some(77));
        assert_eq!(plan.add.len(), 12);
        for filter in machine.installed() {
            assert!(!filter.why.is_empty(), "why vazio em {}", filter.id);
            assert!(!filter.limits.is_empty(), "limits vazio em {}", filter.id);
            let combined = format!("{} {}", filter.why, filter.limits).to_lowercase();
            assert!(!combined.contains("100%"));
            assert!(!combined.contains("seguro"));
            assert!(is_v2_filter_id(&filter.id));
        }
        assert!(!is_v2_filter_id(PROVIDER_ID));
        assert!(!is_v2_filter_id("7e9b4c12-0a61-4d3e-9f8b-21c4a7d05eff"));
    }
}
