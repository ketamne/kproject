//! Verificacao pura do Firefox embutido, endurecimento de perfil (`user.js` / `prefs.js`),
//! anti-fingerprint por modo (`Casual` padrao vs `Fortaleza` explicito) e vinculo da identidade
//! visual "Ketamin Project" (E7 / 0.3.3-dev).
//!
//! Regras (`ketamin-regras`):
//! - Este modulo e 100% puro e livre de I/O: nao abre o Firefox, nao toca na rede e nao
//!   acessa o sistema de arquivos do Windows.
//! - Divide o endurecimento entre preferencias gerais do Firefox (`firefox: Feature`) e
//!   anti-fingerprint (`fingerprint: Feature`), e separa os conjuntos de preferencias entre
//!   o modo padrao `Casual` (protecoes padrao reforcadas, sem RFP e sem letterboxing, usado nos
//!   modos `Casual` e `Bunker`) e o modo `Fortaleza` (`Casual` + `privacy.resistFingerprinting`
//!   + `letterboxing`), enquanto o modo `Fantasma` nao usa Firefox (usa Tor Browser intocado).
use crate::{
    killswitch::validate_project_app, leak::VerificationState, plain, snapshot::Feature, Mode,
};
use serde::{Deserialize, Serialize};

/// Caminho relativo padrao do executavel do Firefox embutido.
pub const REQUIRED_FIREFOX_BINARY: &str = r"browsers\firefox\firefox.exe";

/// Perfil de endurecimento do Firefox conforme o modo selecionado:
/// - `Casual` (padrao para o dia a dia): protecoes padrao reforcadas para navegacao diaria
///   (sem `privacy.resistFingerprinting` e sem `letterboxing`). Reduz rastreio; nao promete anonimato.
/// - `Fortaleza` (somente por escolha explicita): `Casual` + `privacy.resistFingerprinting` +
///   `letterboxing`. Reduz rastreio e superficie de fingerprint; nao equivale ao modo Fantasma
///   (Tor Browser intocado).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirefoxProfileMode {
    #[default]
    Casual,
    Fortaleza,
}

/// Modos de operacao do Ketamin Project para mapeamento explicito do perfil do navegador:
/// - `Casual` (padrao): usa o perfil `Casual` do Firefox.
/// - `Bunker`: usa o perfil `Casual` do Firefox.
/// - `Fortaleza`: usa o perfil `Fortaleza` do Firefox (`Casual` + RFP + letterboxing).
/// - `Fantasma`: NAO usa Firefox (usa exclusivamente o Tor Browser intocado).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KetaminMode {
    #[default]
    Casual,
    Bunker,
    Fortaleza,
    Fantasma,
}

impl From<Mode> for KetaminMode {
    fn from(mode: Mode) -> Self {
        match mode {
            Mode::Reduced => Self::Casual,
            Mode::Strict => Self::Fortaleza,
            Mode::Tor => Self::Fantasma,
        }
    }
}

/// Funcao pura que recebe o modo do Ketamin (`KetaminMode`) e devolve o perfil do Firefox
/// correspondente (`Some(FirefoxProfileMode)`) ou `None` quando o modo nao usa Firefox (`Fantasma`).
pub const fn firefox_profile_for_ketamin_mode(mode: KetaminMode) -> Option<FirefoxProfileMode> {
    match mode {
        KetaminMode::Casual | KetaminMode::Bunker => Some(FirefoxProfileMode::Casual),
        KetaminMode::Fortaleza => Some(FirefoxProfileMode::Fortaleza),
        KetaminMode::Fantasma => None,
    }
}

/// Funcao pura que recebe o `Mode` do nucleo (`Reduced`, `Tor`, `Strict`) e devolve o perfil do
/// Firefox correspondente (`Some(FirefoxProfileMode)`) ou `None` para `Mode::Tor` (`Fantasma`).
pub const fn firefox_profile_for_mode(mode: Mode) -> Option<FirefoxProfileMode> {
    firefox_profile_for_ketamin_mode(match mode {
        Mode::Reduced => KetaminMode::Casual,
        Mode::Strict => KetaminMode::Fortaleza,
        Mode::Tor => KetaminMode::Fantasma,
    })
}

/// Preferencias de endurecimento geral do Firefox (comuns a `Casual` e `Fortaleza`).
///
/// Nota: `webgl.disabled`, `privacy.firstparty.isolate`, `geo.enabled` e a desativacao do
/// Safe Browsing foram removidos para nao aumentar a unicidade do navegador nem remover a
/// protecao nativa de downloads/phishing; `media.peerconnection.ice.default_address_only = true`
/// substitui `media.peerconnection.enabled = false`.
pub const FIREFOX_HARDENING_PREFS: &[(&str, &str)] = &[
    ("privacy.trackingprotection.enabled", "true"),
    ("privacy.trackingprotection.pbmode.enabled", "true"),
    ("privacy.trackingprotection.cryptomining.enabled", "true"),
    ("network.cookie.cookieBehavior", "5"),
    ("dom.security.https_only_mode", "true"),
    ("media.peerconnection.ice.default_address_only", "true"),
    ("permissions.default.geo", "2"),
    ("toolkit.telemetry.enabled", "false"),
    ("toolkit.telemetry.unified", "false"),
    ("toolkit.telemetry.archive.enabled", "false"),
    ("datareporting.healthreport.uploadEnabled", "false"),
    ("datareporting.policy.dataSubmissionEnabled", "false"),
    ("browser.crashReports.unsubmittedCheck.autoSubmit2", "false"),
    ("network.prefetch-next", "false"),
    ("network.dns.disablePrefetch", "true"),
    ("network.http.speculative-parallel-limit", "0"),
    ("browser.urlbar.speculativeConnect.enabled", "false"),
    ("browser.search.suggest.enabled", "false"),
    ("browser.urlbar.suggest.searches", "false"),
    ("keyword.enabled", "true"),
    ("browser.fixup.alternate.enabled", "false"),
    ("identity.fxaccounts.enabled", "false"),
    ("extensions.pocket.enabled", "false"),
    ("privacy.sanitize.sanitizeOnShutdown", "true"),
    ("privacy.sanitize.timeSpan", "0"),
    (
        "privacy.clearOnShutdown_v2.historyFormDataAndDownloads",
        "true",
    ),
    (
        "privacy.clearOnShutdown_v2.browsingHistoryAndDownloads",
        "true",
    ),
    ("privacy.clearOnShutdown_v2.cookiesAndStorage", "true"),
    ("privacy.clearOnShutdown_v2.cache", "true"),
    ("privacy.clearOnShutdown_v2.siteSettings", "true"),
    ("privacy.clearOnShutdown_v2.formdata", "true"),
    ("privacy.clearOnShutdown.history", "true"),
    ("privacy.clearOnShutdown.formdata", "true"),
    ("privacy.clearOnShutdown.downloads", "true"),
    ("privacy.clearOnShutdown.cookies", "true"),
    ("privacy.clearOnShutdown.cache", "true"),
    ("privacy.clearOnShutdown.sessions", "true"),
    ("privacy.clearOnShutdown.offlineApps", "true"),
    ("browser.sessionstore.resume_from_crash", "false"),
];

/// Preferencias anti-fingerprint do modo `Casual` (protecao contra scripts de fingerprinting ETP,
/// SEM `privacy.resistFingerprinting` e SEM `letterboxing`).
pub const CASUAL_ANTI_FINGERPRINT_PREFS: &[(&str, &str)] =
    &[("privacy.trackingprotection.fingerprinting.enabled", "true")];

/// Preferencias anti-fingerprint do modo `Fortaleza` (`Casual` + RFP + letterboxing).
pub const FORTALEZA_ANTI_FINGERPRINT_PREFS: &[(&str, &str)] = &[
    ("privacy.trackingprotection.fingerprinting.enabled", "true"),
    ("privacy.resistFingerprinting", "true"),
    ("privacy.resistFingerprinting.letterboxing", "true"),
];

/// Alias padrao para as preferencias de anti-fingerprint do modo padrao (`Casual`).
pub const ANTI_FINGERPRINT_PREFS: &[(&str, &str)] = CASUAL_ANTI_FINGERPRINT_PREFS;

/// Conjunto completo de preferencias do modo `Casual` (protecoes padrao reforcadas, sem RFP e sem letterboxing).
pub const CASUAL_FIREFOX_PREFS: &[(&str, &str)] = &[
    ("privacy.trackingprotection.enabled", "true"),
    ("privacy.trackingprotection.pbmode.enabled", "true"),
    ("privacy.trackingprotection.cryptomining.enabled", "true"),
    ("privacy.trackingprotection.fingerprinting.enabled", "true"),
    ("network.cookie.cookieBehavior", "5"),
    ("dom.security.https_only_mode", "true"),
    ("media.peerconnection.ice.default_address_only", "true"),
    ("permissions.default.geo", "2"),
    ("toolkit.telemetry.enabled", "false"),
    ("toolkit.telemetry.unified", "false"),
    ("toolkit.telemetry.archive.enabled", "false"),
    ("datareporting.healthreport.uploadEnabled", "false"),
    ("datareporting.policy.dataSubmissionEnabled", "false"),
    ("browser.crashReports.unsubmittedCheck.autoSubmit2", "false"),
    ("network.prefetch-next", "false"),
    ("network.dns.disablePrefetch", "true"),
    ("network.http.speculative-parallel-limit", "0"),
    ("browser.urlbar.speculativeConnect.enabled", "false"),
    ("browser.search.suggest.enabled", "false"),
    ("browser.urlbar.suggest.searches", "false"),
    ("keyword.enabled", "true"),
    ("browser.fixup.alternate.enabled", "false"),
    ("identity.fxaccounts.enabled", "false"),
    ("extensions.pocket.enabled", "false"),
    ("privacy.sanitize.sanitizeOnShutdown", "true"),
    ("privacy.sanitize.timeSpan", "0"),
    (
        "privacy.clearOnShutdown_v2.historyFormDataAndDownloads",
        "true",
    ),
    (
        "privacy.clearOnShutdown_v2.browsingHistoryAndDownloads",
        "true",
    ),
    ("privacy.clearOnShutdown_v2.cookiesAndStorage", "true"),
    ("privacy.clearOnShutdown_v2.cache", "true"),
    ("privacy.clearOnShutdown_v2.siteSettings", "true"),
    ("privacy.clearOnShutdown_v2.formdata", "true"),
    ("privacy.clearOnShutdown.history", "true"),
    ("privacy.clearOnShutdown.formdata", "true"),
    ("privacy.clearOnShutdown.downloads", "true"),
    ("privacy.clearOnShutdown.cookies", "true"),
    ("privacy.clearOnShutdown.cache", "true"),
    ("privacy.clearOnShutdown.sessions", "true"),
    ("privacy.clearOnShutdown.offlineApps", "true"),
    ("browser.sessionstore.resume_from_crash", "false"),
];

/// Conjunto completo de preferencias do modo `Fortaleza` (`Casual` + RFP + letterboxing).
pub const FORTALEZA_FIREFOX_PREFS: &[(&str, &str)] = &[
    ("privacy.trackingprotection.enabled", "true"),
    ("privacy.trackingprotection.pbmode.enabled", "true"),
    ("privacy.trackingprotection.cryptomining.enabled", "true"),
    ("privacy.trackingprotection.fingerprinting.enabled", "true"),
    ("privacy.resistFingerprinting", "true"),
    ("privacy.resistFingerprinting.letterboxing", "true"),
    ("network.cookie.cookieBehavior", "5"),
    ("dom.security.https_only_mode", "true"),
    ("media.peerconnection.ice.default_address_only", "true"),
    ("permissions.default.geo", "2"),
    ("toolkit.telemetry.enabled", "false"),
    ("toolkit.telemetry.unified", "false"),
    ("toolkit.telemetry.archive.enabled", "false"),
    ("datareporting.healthreport.uploadEnabled", "false"),
    ("datareporting.policy.dataSubmissionEnabled", "false"),
    ("browser.crashReports.unsubmittedCheck.autoSubmit2", "false"),
    ("network.prefetch-next", "false"),
    ("network.dns.disablePrefetch", "true"),
    ("network.http.speculative-parallel-limit", "0"),
    ("browser.urlbar.speculativeConnect.enabled", "false"),
    ("browser.search.suggest.enabled", "false"),
    ("browser.urlbar.suggest.searches", "false"),
    ("keyword.enabled", "true"),
    ("browser.fixup.alternate.enabled", "false"),
    ("identity.fxaccounts.enabled", "false"),
    ("extensions.pocket.enabled", "false"),
    ("privacy.sanitize.sanitizeOnShutdown", "true"),
    ("privacy.sanitize.timeSpan", "0"),
    (
        "privacy.clearOnShutdown_v2.historyFormDataAndDownloads",
        "true",
    ),
    (
        "privacy.clearOnShutdown_v2.browsingHistoryAndDownloads",
        "true",
    ),
    ("privacy.clearOnShutdown_v2.cookiesAndStorage", "true"),
    ("privacy.clearOnShutdown_v2.cache", "true"),
    ("privacy.clearOnShutdown_v2.siteSettings", "true"),
    ("privacy.clearOnShutdown_v2.formdata", "true"),
    ("privacy.clearOnShutdown.history", "true"),
    ("privacy.clearOnShutdown.formdata", "true"),
    ("privacy.clearOnShutdown.downloads", "true"),
    ("privacy.clearOnShutdown.cookies", "true"),
    ("privacy.clearOnShutdown.cache", "true"),
    ("privacy.clearOnShutdown.sessions", "true"),
    ("privacy.clearOnShutdown.offlineApps", "true"),
    ("browser.sessionstore.resume_from_crash", "false"),
];

/// Escolhe o conjunto completo de preferencias do Firefox conforme o modo (`Casual` ou `Fortaleza`).
pub fn prefs_for_profile_mode(mode: FirefoxProfileMode) -> &'static [(&'static str, &'static str)] {
    match mode {
        FirefoxProfileMode::Casual => CASUAL_FIREFOX_PREFS,
        FirefoxProfileMode::Fortaleza => FORTALEZA_FIREFOX_PREFS,
    }
}

/// Escolhe o conjunto de preferencias anti-fingerprint conforme o modo (`Casual` ou `Fortaleza`).
pub fn anti_fingerprint_prefs_for_mode(
    mode: FirefoxProfileMode,
) -> &'static [(&'static str, &'static str)] {
    match mode {
        FirefoxProfileMode::Casual => CASUAL_ANTI_FINGERPRINT_PREFS,
        FirefoxProfileMode::Fortaleza => FORTALEZA_ANTI_FINGERPRINT_PREFS,
    }
}

/// Escolhe o conjunto completo de preferencias do Firefox a partir do `KetaminMode`
/// (`None` para `KetaminMode::Fantasma`, pois nao usa Firefox).
pub fn prefs_for_ketamin_mode(
    mode: KetaminMode,
) -> Option<&'static [(&'static str, &'static str)]> {
    firefox_profile_for_ketamin_mode(mode).map(prefs_for_profile_mode)
}

/// Escolhe o conjunto completo de preferencias do Firefox a partir do `Mode` geral do nucleo
/// (`None` para `Mode::Tor` / Fantasma, pois usa Tor Browser intocado).
pub fn prefs_for_mode(mode: Mode) -> Option<&'static [(&'static str, &'static str)]> {
    firefox_profile_for_mode(mode).map(prefs_for_profile_mode)
}

/// Manifesto de integridade SHA-256 do Firefox embutido (`browsers\firefox\ketamin-firefox-manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FirefoxManifest {
    pub version: String,
    pub relative_path: String,
    pub expected_sha256: String,
}

/// Observacao do binario `browsers\firefox\firefox.exe` no disco.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FirefoxBinaryObservation {
    pub relative_path: String,
    pub full_path: String,
    pub exists: bool,
    pub has_reparse_point: bool,
    pub actual_sha256: Option<String>,
}

/// Observacao completa de integridade, perfil (`prefs.js`) e vinculo de identidade visual ("Ketamin Project").
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FirefoxObservation {
    pub project_root: String,
    pub manifest: Option<FirefoxManifest>,
    pub binary: FirefoxBinaryObservation,
    /// Conteudo bruto do arquivo `prefs.js` da sessao isolada (se uma sessao foi executada/inspecionada).
    pub prefs_js_contents: Option<String>,
    /// Confirma se a faixa/identidade visual "Ketamin Project" foi vinculada ao PID da sessao.
    pub brand_identity_bound: Option<bool>,
}

/// Relatorio detalhado da verificacao do Firefox e do Anti-Fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirefoxReport {
    pub integrity: VerificationState,
    pub hardening_prefs: VerificationState,
    pub brand_identity: VerificationState,
    pub fingerprint_prefs: VerificationState,
    pub firefox_overall: VerificationState,
    pub firefox_feature: Feature,
    pub fingerprint_feature: Feature,
}

impl FirefoxReport {
    pub fn not_verified(reason: &str) -> Self {
        let state = VerificationState::NotVerified {
            reason: plain(reason),
        };
        Self {
            integrity: state.clone(),
            hardening_prefs: state.clone(),
            brand_identity: state.clone(),
            fingerprint_prefs: state.clone(),
            firefox_overall: state,
            firefox_feature: Feature::NotVerified,
            fingerprint_feature: Feature::NotVerified,
        }
    }
}

fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn normalize_rel(path: &str) -> String {
    path.trim()
        .replace('/', "\\")
        .trim_start_matches('\\')
        .to_ascii_lowercase()
}

/// Avalia a integridade de `browsers\firefox\firefox.exe` contra o manifesto SHA-256.
pub fn evaluate_firefox_integrity(obs: &FirefoxObservation) -> VerificationState {
    if obs.project_root.trim().is_empty() {
        return VerificationState::NotVerified {
            reason: "raiz do projeto nao informada para verificar browsers\\firefox".into(),
        };
    }

    if obs.binary.has_reparse_point {
        return VerificationState::Failed {
            reason: format!(
                "reparse point ou symlink detectado em {}",
                plain(&obs.binary.relative_path)
            ),
        };
    }

    if !obs.binary.full_path.is_empty() {
        if let Err(refusal) = validate_project_app(&obs.project_root, &obs.binary.full_path) {
            return VerificationState::Failed {
                reason: format!("caminho Firefox fora do escopo seguro: {refusal}"),
            };
        }
    }

    let Some(manifest) = &obs.manifest else {
        return VerificationState::NotVerified {
            reason: "manifesto SHA-256 do Firefox ausente; integridade nao verificada".into(),
        };
    };

    if normalize_rel(&manifest.relative_path) != normalize_rel(REQUIRED_FIREFOX_BINARY) {
        return VerificationState::Failed {
            reason: format!(
                "manifesto Firefox aponta para caminho inesperado: {}",
                plain(&manifest.relative_path)
            ),
        };
    }

    if !is_valid_sha256_hex(&manifest.expected_sha256) {
        return VerificationState::Failed {
            reason: "hash SHA-256 invalido no manifesto do Firefox".into(),
        };
    }

    if !obs.binary.exists {
        return VerificationState::NotVerified {
            reason: format!(
                "binario Firefox nao encontrado em disco: {}",
                REQUIRED_FIREFOX_BINARY
            ),
        };
    }

    let Some(actual) = &obs.binary.actual_sha256 else {
        return VerificationState::NotVerified {
            reason: "SHA-256 nao calculado para firefox.exe".into(),
        };
    };

    if !actual.eq_ignore_ascii_case(&manifest.expected_sha256) {
        return VerificationState::Failed {
            reason: format!(
                "SHA-256 divergente em firefox.exe: esperado {}, obtido {}",
                &manifest.expected_sha256[..12],
                &actual[..actual.len().min(12)]
            ),
        };
    }

    VerificationState::Verified {
        detail: format!(
            "firefox.exe verificado por SHA-256 (versao {})",
            plain(&manifest.version)
        ),
    }
}

/// Avalia um subconjunto de preferencias no texto de `prefs.js`.
///
/// Regra:
/// - Se qualquer preferencia tiver valor diferente do esperado -> `FALHOU`.
/// - Se todas estiverem presentes e iguais ao esperado -> `VERIFICADO`.
/// - Se nenhuma falhou mas alguma estiver ausente -> `NAO VERIFICADO`.
pub fn evaluate_prefs_subset(
    prefs_js: Option<&str>,
    expected_list: &[(&str, &str)],
    category_label: &str,
) -> VerificationState {
    let Some(contents) = prefs_js else {
        return VerificationState::NotVerified {
            reason: format!("prefs.js nao inspecionado para {category_label}"),
        };
    };

    let mut verified_count = 0usize;
    let mut missing = Vec::new();
    let mut mismatched = Vec::new();

    for &(name, expected) in expected_list {
        let prefix = format!("user_pref(\"{name}\", ");
        let observed = contents
            .lines()
            .filter_map(|line| line.trim().strip_prefix(&prefix))
            .find_map(|rest| rest.strip_suffix(");"));

        match observed {
            Some(actual) if actual == expected => verified_count += 1,
            Some(actual) => mismatched.push(format!("{name}={actual} (esperado {expected})")),
            None => missing.push(name),
        }
    }

    if !mismatched.is_empty() {
        VerificationState::Failed {
            reason: format!(
                "preferencia(s) {category_label} adulterada(s) em prefs.js: {}",
                plain(&mismatched.join(", "))
            ),
        }
    } else if missing.is_empty() {
        VerificationState::Verified {
            detail: format!(
                "todas as {verified_count} preferencias de {category_label} confirmadas em prefs.js"
            ),
        }
    } else {
        VerificationState::NotVerified {
            reason: format!(
                "{} de {} preferencias de {category_label} ausentes em prefs.js",
                missing.len(),
                expected_list.len()
            ),
        }
    }
}

/// Avalia o vinculo da faixa/identidade visual "Ketamin Project" na sessao do navegador.
pub fn evaluate_brand_identity(bound: Option<bool>) -> VerificationState {
    match bound {
        Some(true) => VerificationState::Verified {
            detail: "identidade visual 'Ketamin Project' vinculada ao processo da sessao".into(),
        },
        Some(false) => VerificationState::Failed {
            reason: "identidade visual 'Ketamin Project' falhou ao vincular na sessao".into(),
        },
        None => VerificationState::NotVerified {
            reason: "nenhuma sessao ativa com identidade visual verificada".into(),
        },
    }
}

fn state_to_feature(state: &VerificationState) -> Feature {
    match state {
        VerificationState::Verified { .. } => Feature::Verified,
        VerificationState::NotVerified { .. } => Feature::NotVerified,
        VerificationState::Failed { .. } => Feature::Failed,
    }
}

/// Avalia de forma completa e fail-closed o Firefox embutido e o Anti-Fingerprint para o modo informado.
pub fn evaluate_firefox_for_mode(
    obs: &FirefoxObservation,
    mode: FirefoxProfileMode,
) -> FirefoxReport {
    let integrity = evaluate_firefox_integrity(obs);
    let hardening_prefs = evaluate_prefs_subset(
        obs.prefs_js_contents.as_deref(),
        FIREFOX_HARDENING_PREFS,
        "endurecimento Firefox",
    );
    let brand_identity = evaluate_brand_identity(obs.brand_identity_bound);
    let fingerprint_prefs = evaluate_prefs_subset(
        obs.prefs_js_contents.as_deref(),
        anti_fingerprint_prefs_for_mode(mode),
        "anti-fingerprint",
    );

    let firefox_overall = if integrity.is_failed()
        || hardening_prefs.is_failed()
        || brand_identity.is_failed()
    {
        let mut reasons = Vec::new();
        for check in [&integrity, &hardening_prefs, &brand_identity] {
            if let VerificationState::Failed { reason } = check {
                reasons.push(reason.as_str());
            }
        }
        VerificationState::Failed {
            reason: reasons.join("; "),
        }
    } else if integrity.is_verified()
        && hardening_prefs.is_verified()
        && brand_identity.is_verified()
    {
        VerificationState::Verified {
            detail: "firefox.exe integro (SHA-256), prefs endurecidas e identidade Ketamin Project ativa".into(),
        }
    } else {
        let mut pending = Vec::new();
        for (name, check) in [
            ("integridade", &integrity),
            ("prefs", &hardening_prefs),
            ("identidade", &brand_identity),
        ] {
            if let VerificationState::NotVerified { reason } = check {
                pending.push(format!("{name}: {reason}"));
            }
        }
        VerificationState::NotVerified {
            reason: pending.join("; "),
        }
    };

    let fingerprint_state = if integrity.is_failed() || fingerprint_prefs.is_failed() {
        let reason = if let VerificationState::Failed { reason } = &fingerprint_prefs {
            reason.clone()
        } else if let VerificationState::Failed { reason } = &integrity {
            reason.clone()
        } else {
            "falha na verificacao de anti-fingerprint".into()
        };
        VerificationState::Failed { reason }
    } else if integrity.is_verified() && fingerprint_prefs.is_verified() {
        fingerprint_prefs.clone()
    } else {
        VerificationState::NotVerified {
            reason: "anti-fingerprint aguarda sessao Firefox verificada".into(),
        }
    };

    FirefoxReport {
        firefox_feature: state_to_feature(&firefox_overall),
        fingerprint_feature: state_to_feature(&fingerprint_state),
        integrity,
        hardening_prefs,
        brand_identity,
        fingerprint_prefs,
        firefox_overall,
    }
}

/// Avalia de forma completa e fail-closed o Firefox embutido e o Anti-Fingerprint (modo padrao `Casual`).
pub fn evaluate_firefox(obs: &FirefoxObservation) -> FirefoxReport {
    evaluate_firefox_for_mode(obs, FirefoxProfileMode::default())
}

/// Contrato para sondar o estado do Firefox embutido e do Anti-Fingerprint.
pub trait FirefoxProbe {
    fn check(&mut self) -> FirefoxReport;
}

/// Sonda padrao quando nenhuma verificacao do Firefox foi executada.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoFirefoxProbe;

impl FirefoxProbe for NoFirefoxProbe {
    fn check(&mut self) -> FirefoxReport {
        FirefoxReport::not_verified("sonda Firefox sem sessao verificada")
    }
}

/// Sonda falsa em memoria para testes unitarios.
#[derive(Debug, Clone, Default)]
pub struct FakeFirefoxProbe {
    observation: Option<FirefoxObservation>,
}

impl FakeFirefoxProbe {
    pub fn new(observation: Option<FirefoxObservation>) -> Self {
        Self { observation }
    }

    pub fn set_observation(&mut self, observation: Option<FirefoxObservation>) {
        self.observation = observation;
    }
}

impl FirefoxProbe for FakeFirefoxProbe {
    fn check(&mut self) -> FirefoxReport {
        match &self.observation {
            Some(obs) => evaluate_firefox(obs),
            None => {
                FirefoxReport::not_verified("nenhuma observacao Firefox configurada na sonda falsa")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_FF_HASH: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    fn valid_manifest() -> FirefoxManifest {
        FirefoxManifest {
            version: "128.4.0esr".into(),
            relative_path: REQUIRED_FIREFOX_BINARY.into(),
            expected_sha256: SAMPLE_FF_HASH.into(),
        }
    }

    fn valid_binary() -> FirefoxBinaryObservation {
        FirefoxBinaryObservation {
            relative_path: REQUIRED_FIREFOX_BINARY.into(),
            full_path: r"C:\Ketamin\browsers\firefox\firefox.exe".into(),
            exists: true,
            has_reparse_point: false,
            actual_sha256: Some(SAMPLE_FF_HASH.into()),
        }
    }

    fn complete_prefs_js_for(mode: FirefoxProfileMode) -> String {
        prefs_for_profile_mode(mode)
            .iter()
            .map(|(k, v)| format!("user_pref(\"{k}\", {v});\n"))
            .collect()
    }

    fn complete_prefs_js() -> String {
        complete_prefs_js_for(FirefoxProfileMode::default())
    }

    #[test]
    fn default_firefox_profile_is_casual_and_ketamin_modes_map_explicitly() {
        assert_eq!(FirefoxProfileMode::default(), FirefoxProfileMode::Casual);
        assert_eq!(KetaminMode::default(), KetaminMode::Casual);

        // Casual e Bunker usam o perfil Casual do Firefox
        assert_eq!(
            firefox_profile_for_ketamin_mode(KetaminMode::Casual),
            Some(FirefoxProfileMode::Casual)
        );
        assert_eq!(
            firefox_profile_for_ketamin_mode(KetaminMode::Bunker),
            Some(FirefoxProfileMode::Casual)
        );
        assert_eq!(
            prefs_for_ketamin_mode(KetaminMode::Casual),
            Some(CASUAL_FIREFOX_PREFS)
        );
        assert_eq!(
            prefs_for_ketamin_mode(KetaminMode::Bunker),
            Some(CASUAL_FIREFOX_PREFS)
        );

        // Fortaleza usa o perfil Fortaleza
        assert_eq!(
            firefox_profile_for_ketamin_mode(KetaminMode::Fortaleza),
            Some(FirefoxProfileMode::Fortaleza)
        );
        assert_eq!(
            prefs_for_ketamin_mode(KetaminMode::Fortaleza),
            Some(FORTALEZA_FIREFOX_PREFS)
        );

        // Fantasma NAO usa Firefox (usa Tor Browser intocado)
        assert_eq!(
            firefox_profile_for_ketamin_mode(KetaminMode::Fantasma),
            None
        );
        assert_eq!(prefs_for_ketamin_mode(KetaminMode::Fantasma), None);
        assert_eq!(firefox_profile_for_mode(Mode::Tor), None);
        assert_eq!(prefs_for_mode(Mode::Tor), None);
    }

    #[test]
    fn casual_and_fortaleza_sets_respect_removed_keys_and_rfp_rules() {
        let removed_keys = [
            "webgl.disabled",
            "privacy.firstparty.isolate",
            "geo.enabled",
            "media.peerconnection.enabled",
            "browser.safebrowsing.downloads.enabled",
            "browser.safebrowsing.malware.enabled",
            "browser.safebrowsing.phishing.enabled",
        ];

        for set in [
            FIREFOX_HARDENING_PREFS,
            CASUAL_ANTI_FINGERPRINT_PREFS,
            FORTALEZA_ANTI_FINGERPRINT_PREFS,
            CASUAL_FIREFOX_PREFS,
            FORTALEZA_FIREFOX_PREFS,
        ] {
            for removed in removed_keys {
                assert!(
                    !set.iter().any(|(k, _)| *k == removed),
                    "chave removida '{removed}' ainda presente no catalogo"
                );
            }
        }

        // Ambos contem permissions.default.geo = 2, media.peerconnection.ice.default_address_only = true
        // e busca direta na barra de enderecos sem sugestoes antes do Enter
        for mode in [FirefoxProfileMode::Casual, FirefoxProfileMode::Fortaleza] {
            let prefs = prefs_for_profile_mode(mode);
            assert!(prefs.contains(&("permissions.default.geo", "2")));
            assert!(prefs.contains(&("media.peerconnection.ice.default_address_only", "true")));
            assert!(prefs.contains(&("keyword.enabled", "true")));
            assert!(prefs.contains(&("browser.fixup.alternate.enabled", "false")));
            assert!(prefs.contains(&("browser.search.suggest.enabled", "false")));
            assert!(prefs.contains(&("browser.urlbar.suggest.searches", "false")));
        }

        // Casual NAO contem RFP nem letterboxing
        let casual = prefs_for_mode(Mode::Reduced).expect("Mode::Reduced usa perfil Casual");
        assert_eq!(casual, CASUAL_FIREFOX_PREFS);
        assert!(!casual
            .iter()
            .any(|(k, _)| *k == "privacy.resistFingerprinting"));
        assert!(!casual
            .iter()
            .any(|(k, _)| *k == "privacy.resistFingerprinting.letterboxing"));

        // Fortaleza CONTEM RFP e letterboxing
        let fortaleza = prefs_for_mode(Mode::Strict).expect("Mode::Strict usa perfil Fortaleza");
        assert_eq!(fortaleza, FORTALEZA_FIREFOX_PREFS);
        assert!(fortaleza.contains(&("privacy.resistFingerprinting", "true")));
        assert!(fortaleza.contains(&("privacy.resistFingerprinting.letterboxing", "true")));

        // Readback de prefs.js funciona em ambos os modos
        let casual_obs = FirefoxObservation {
            project_root: r"C:\Ketamin".into(),
            manifest: Some(valid_manifest()),
            binary: valid_binary(),
            prefs_js_contents: Some(complete_prefs_js_for(FirefoxProfileMode::Casual)),
            brand_identity_bound: Some(true),
        };
        let casual_report = evaluate_firefox_for_mode(&casual_obs, FirefoxProfileMode::Casual);
        assert_eq!(casual_report.firefox_feature, Feature::Verified);
        assert_eq!(casual_report.fingerprint_feature, Feature::Verified);

        let fortaleza_obs = FirefoxObservation {
            prefs_js_contents: Some(complete_prefs_js_for(FirefoxProfileMode::Fortaleza)),
            ..casual_obs
        };
        let fortaleza_report =
            evaluate_firefox_for_mode(&fortaleza_obs, FirefoxProfileMode::Fortaleza);
        assert_eq!(fortaleza_report.firefox_feature, Feature::Verified);
        assert_eq!(fortaleza_report.fingerprint_feature, Feature::Verified);
    }

    #[test]
    fn intact_binary_without_active_session_reports_not_verified() {
        let obs = FirefoxObservation {
            project_root: r"C:\Ketamin".into(),
            manifest: Some(valid_manifest()),
            binary: valid_binary(),
            prefs_js_contents: None,
            brand_identity_bound: None,
        };
        let report = evaluate_firefox(&obs);
        assert_eq!(report.integrity.label(), "VERIFICADO");
        assert_eq!(report.hardening_prefs.label(), "NAO VERIFICADO");
        assert_eq!(report.firefox_feature, Feature::NotVerified);
        assert_eq!(report.fingerprint_feature, Feature::NotVerified);
    }

    #[test]
    fn tampered_binary_or_reparse_point_fails_both_firefox_and_fingerprint() {
        let mut bad_bin = valid_binary();
        bad_bin.actual_sha256 =
            Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into());
        let obs = FirefoxObservation {
            project_root: r"C:\Ketamin".into(),
            manifest: Some(valid_manifest()),
            binary: bad_bin,
            prefs_js_contents: Some(complete_prefs_js()),
            brand_identity_bound: Some(true),
        };
        let report = evaluate_firefox(&obs);
        assert_eq!(report.integrity.label(), "FALHOU");
        assert_eq!(report.firefox_feature, Feature::Failed);
        assert_eq!(report.fingerprint_feature, Feature::Failed);
    }

    #[test]
    fn all_hardening_and_anti_fingerprint_prefs_verified_with_brand_bound() {
        let obs = FirefoxObservation {
            project_root: r"C:\Ketamin".into(),
            manifest: Some(valid_manifest()),
            binary: valid_binary(),
            prefs_js_contents: Some(complete_prefs_js()),
            brand_identity_bound: Some(true),
        };
        let mut probe = FakeFirefoxProbe::new(Some(obs));
        let report = probe.check();
        assert_eq!(report.integrity.label(), "VERIFICADO");
        assert_eq!(report.hardening_prefs.label(), "VERIFICADO");
        assert_eq!(report.brand_identity.label(), "VERIFICADO");
        assert_eq!(report.fingerprint_prefs.label(), "VERIFICADO");
        assert_eq!(report.firefox_feature, Feature::Verified);
        assert_eq!(report.fingerprint_feature, Feature::Verified);
    }

    #[test]
    fn tampered_anti_fingerprint_pref_in_prefs_js_marks_fingerprint_failed() {
        // Modo padrao (Casual): adulterar privacy.trackingprotection.fingerprinting.enabled falha fingerprint
        let mut casual_prefs = complete_prefs_js_for(FirefoxProfileMode::Casual);
        casual_prefs = casual_prefs.replace(
            "user_pref(\"privacy.trackingprotection.fingerprinting.enabled\", true);",
            "user_pref(\"privacy.trackingprotection.fingerprinting.enabled\", false);",
        );
        let casual_obs = FirefoxObservation {
            project_root: r"C:\Ketamin".into(),
            manifest: Some(valid_manifest()),
            binary: valid_binary(),
            prefs_js_contents: Some(casual_prefs),
            brand_identity_bound: Some(true),
        };
        let casual_report = evaluate_firefox(&casual_obs);
        assert_eq!(casual_report.firefox_feature, Feature::Verified);
        assert_eq!(casual_report.fingerprint_prefs.label(), "FALHOU");
        assert_eq!(casual_report.fingerprint_feature, Feature::Failed);

        // Modo Fortaleza explicito: adulterar privacy.resistFingerprinting falha fingerprint
        let mut fortaleza_prefs = complete_prefs_js_for(FirefoxProfileMode::Fortaleza);
        fortaleza_prefs = fortaleza_prefs.replace(
            "user_pref(\"privacy.resistFingerprinting\", true);",
            "user_pref(\"privacy.resistFingerprinting\", false);",
        );
        let fortaleza_obs = FirefoxObservation {
            prefs_js_contents: Some(fortaleza_prefs),
            ..casual_obs
        };
        let fortaleza_report =
            evaluate_firefox_for_mode(&fortaleza_obs, FirefoxProfileMode::Fortaleza);
        assert_eq!(fortaleza_report.firefox_feature, Feature::Verified);
        assert_eq!(fortaleza_report.fingerprint_prefs.label(), "FALHOU");
        assert_eq!(fortaleza_report.fingerprint_feature, Feature::Failed);
    }
}
