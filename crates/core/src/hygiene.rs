//! Verificacao pura de Telemetria/Acesso Remoto do Windows e de Apagamento Forense de Sessao
//! (`telemetria` e `rastros` no `StatusSnapshot`) (E8).
//!
//! Regras (`ketamin-regras`):
//! - Este modulo e 100% puro e livre de I/O: nao altera chaves do Registro, nao para servicos
//!   e nao apaga arquivos.
//! - Usa apenas estados objetivos (`VERIFICADO`, `NAO VERIFICADO`, `FALHOU`, `NAO IMPLEMENTADO`).
//! - Documenta de forma transparente os limites fisicos de armazenamento (SSD/TRIM/wear-leveling,
//!   pagefile e caches do sistema operacional fora do escopo do perfil temporario).
use crate::{leak::VerificationState, plain, snapshot::Feature};
use serde::{Deserialize, Serialize};

/// Limite fisico honesto informado em todo relatorio de limpeza de sessao.
pub const STORAGE_FORENSIC_LIMITS: &str =
    "Limites fisicos: SSD wear-leveling/overprovisioning, pagefile.sys e caches do kernel Windows fora de Sessions\\ nao sao garantidos como irrecuperaveis por sobrescrita em nivel de arquivo.";

/// Leituras somente-leitura das politicas de Telemetria e Acesso Remoto do Windows.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TelemetryObservation {
    /// `HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry` (esperado: `0`).
    pub allow_telemetry_policy: Option<u32>,
    /// `HKLM\SYSTEM\CurrentControlSet\Services\DiagTrack\Start` (`4` = SERVICE_DISABLED).
    pub diagtrack_start_type: Option<u32>,
    /// `HKLM\SYSTEM\CurrentControlSet\Services\dmwappushservice\Start` (`4` = SERVICE_DISABLED).
    pub dmwappush_start_type: Option<u32>,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections` (`1` = RDP negado).
    pub rdp_deny_connections: Option<u32>,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance\fAllowToGetHelp` (`0` = desativado).
    pub remote_assistance_allow: Option<u32>,
}

/// Relatorio consolidado de Telemetria e Acesso Remoto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryReport {
    pub telemetry_policy: VerificationState,
    pub telemetry_services: VerificationState,
    pub remote_access: VerificationState,
    pub overall: VerificationState,
    pub feature: Feature,
}

impl TelemetryReport {
    pub fn not_verified(reason: &str) -> Self {
        let state = VerificationState::NotVerified {
            reason: plain(reason),
        };
        Self {
            telemetry_policy: state.clone(),
            telemetry_services: state.clone(),
            remote_access: state.clone(),
            overall: state,
            feature: Feature::NotVerified,
        }
    }
}

fn state_to_feature(state: &VerificationState) -> Feature {
    match state {
        VerificationState::Verified { .. } => Feature::Verified,
        VerificationState::NotVerified { .. } => Feature::NotVerified,
        VerificationState::Failed { .. } => Feature::Failed,
    }
}

/// Avalia de forma pura e fail-closed as leituras de Telemetria e Acesso Remoto do Windows.
pub fn evaluate_telemetry(obs: &TelemetryObservation) -> TelemetryReport {
    let telemetry_policy = match obs.allow_telemetry_policy {
        Some(0) => VerificationState::Verified {
            detail: "politica AllowTelemetry=0 (Security/Off) confirmada".into(),
        },
        Some(level) => VerificationState::Failed {
            reason: format!("AllowTelemetry={level} permite envio de diagnosticos (esperado 0)"),
        },
        None => VerificationState::NotVerified {
            reason: "politica AllowTelemetry ausente ou nao configurada".into(),
        },
    };

    let telemetry_services = match (obs.diagtrack_start_type, obs.dmwappush_start_type) {
        (Some(4), Some(4)) => VerificationState::Verified {
            detail: "servicos DiagTrack e dmwappushservice desativados (Start=4)".into(),
        },
        (Some(d), Some(w)) if d != 4 || w != 4 => VerificationState::Failed {
            reason: format!(
                "servicos de telemetria nao desativados (DiagTrack Start={d}, dmwappushservice Start={w}; esperado 4)"
            ),
        },
        (Some(d), None) if d != 4 => VerificationState::Failed {
            reason: format!("servico DiagTrack habilitado (Start={d}; esperado 4)"),
        },
        (None, Some(w)) if w != 4 => VerificationState::Failed {
            reason: format!("servico dmwappushservice habilitado (Start={w}; esperado 4)"),
        },
        _ => VerificationState::NotVerified {
            reason: "estado Start de DiagTrack/dmwappushservice nao verificado por completo".into(),
        },
    };

    let remote_access = match (obs.rdp_deny_connections, obs.remote_assistance_allow) {
        (Some(1), Some(0)) => VerificationState::Verified {
            detail: "Area de Trabalho Remota negada (fDenyTSConnections=1) e Assistencia Remota desativada (fAllowToGetHelp=0)".into(),
        },
        (Some(0), _) => VerificationState::Failed {
            reason: "Area de Trabalho Remota permitida (fDenyTSConnections=0)".into(),
        },
        (_, Some(ra)) if ra != 0 => VerificationState::Failed {
            reason: format!("Assistencia Remota habilitada (fAllowToGetHelp={ra}; esperado 0)"),
        },
        _ => VerificationState::NotVerified {
            reason: "chaves de Area de Trabalho Remota / Assistencia Remota nao verificadas por completo".into(),
        },
    };

    let overall = if telemetry_policy.is_failed()
        || telemetry_services.is_failed()
        || remote_access.is_failed()
    {
        let mut reasons = Vec::new();
        for check in [&telemetry_policy, &telemetry_services, &remote_access] {
            if let VerificationState::Failed { reason } = check {
                reasons.push(reason.as_str());
            }
        }
        VerificationState::Failed {
            reason: reasons.join("; "),
        }
    } else if telemetry_policy.is_verified()
        && telemetry_services.is_verified()
        && remote_access.is_verified()
    {
        VerificationState::Verified {
            detail: "telemetria Windows (AllowTelemetry=0, DiagTrack/dmwappush desativados) e acesso remoto bloqueados".into(),
        }
    } else {
        let mut pending = Vec::new();
        for (name, check) in [
            ("politica", &telemetry_policy),
            ("servicos", &telemetry_services),
            ("acesso_remoto", &remote_access),
        ] {
            if let VerificationState::NotVerified { reason } = check {
                pending.push(format!("{name}: {reason}"));
            }
        }
        VerificationState::NotVerified {
            reason: pending.join("; "),
        }
    };

    TelemetryReport {
        feature: state_to_feature(&overall),
        telemetry_policy,
        telemetry_services,
        remote_access,
        overall,
    }
}

/// Observacao da higiene de rastros e apagamento de sessoes temporarias em `Sessions\`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WipeObservation {
    /// Se a pasta de sessoes ou a ultima operacao de limpeza foi inspecionada.
    pub inspected: bool,
    /// Quantidade de arquivos sobrescritos com zeros + flush antes da remocao na ultima limpeza.
    pub files_overwritten: usize,
    /// Quantidade de arquivos que falharam ao sobrescrever ou remover.
    pub remaining_session_files: usize,
    /// Quantidade de perfis temporarios orfaos (`firefox-*`) ainda presentes em `Sessions\`.
    pub stale_profiles_found: usize,
    /// Se algum reparse point / junction suspeito foi detectado na arvore de sessao.
    pub reparse_point_detected: bool,
}

/// Relatorio consolidado da verificacao de Rastros / Apagamento de Sessao.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WipeReport {
    pub state: VerificationState,
    pub feature: Feature,
    pub limits: &'static str,
}

impl WipeReport {
    pub fn not_verified(reason: &str) -> Self {
        Self {
            state: VerificationState::NotVerified {
                reason: plain(reason),
            },
            feature: Feature::NotVerified,
            limits: STORAGE_FORENSIC_LIMITS,
        }
    }
}

/// Avalia de forma pura e fail-closed o estado de limpeza e residuo das sessoes do Ketamin Project.
pub fn evaluate_wipe(obs: &WipeObservation) -> WipeReport {
    if !obs.inspected {
        return WipeReport::not_verified("pasta de sessoes temporarias ainda nao inspecionada");
    }

    if obs.reparse_point_detected {
        return WipeReport {
            state: VerificationState::Failed {
                reason: "reparse point ou symlink detectado dentro da pasta de sessoes; limpeza recusada".into(),
            },
            feature: Feature::Failed,
            limits: STORAGE_FORENSIC_LIMITS,
        };
    }

    if obs.remaining_session_files > 0 {
        return WipeReport {
            state: VerificationState::Failed {
                reason: format!(
                    "apagamento incompleto: {} arquivo(s) da sessao permaneceram em disco",
                    obs.remaining_session_files
                ),
            },
            feature: Feature::Failed,
            limits: STORAGE_FORENSIC_LIMITS,
        };
    }

    if obs.stale_profiles_found > 0 {
        return WipeReport {
            state: VerificationState::Failed {
                reason: format!(
                    "{} perfil(is) temporario(s) orfao(s) (firefox-*) encontrado(s) em Sessions\\; use /limpar-sessao",
                    obs.stale_profiles_found
                ),
            },
            feature: Feature::Failed,
            limits: STORAGE_FORENSIC_LIMITS,
        };
    }

    if obs.files_overwritten > 0 {
        WipeReport {
            state: VerificationState::Verified {
                detail: format!(
                    "{} arquivo(s) de sessao sobrescritos com zeros, removidos e 0 residuos em Sessions\\",
                    obs.files_overwritten
                ),
            },
            feature: Feature::Verified,
            limits: STORAGE_FORENSIC_LIMITS,
        }
    } else {
        WipeReport {
            state: VerificationState::Verified {
                detail: "0 perfis temporarios residuais em Sessions\\ (nenhum rastro de sessao pendente)".into(),
            },
            feature: Feature::Verified,
            limits: STORAGE_FORENSIC_LIMITS,
        }
    }
}

/// Contrato para sondar Telemetria e Acesso Remoto do Windows.
pub trait TelemetryProbe {
    fn check(&mut self) -> TelemetryReport;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoTelemetryProbe;

impl TelemetryProbe for NoTelemetryProbe {
    fn check(&mut self) -> TelemetryReport {
        TelemetryReport::not_verified("sonda de telemetria nao configurada")
    }
}

#[derive(Debug, Clone, Default)]
pub struct FakeTelemetryProbe {
    observation: Option<TelemetryObservation>,
}

impl FakeTelemetryProbe {
    pub fn new(observation: Option<TelemetryObservation>) -> Self {
        Self { observation }
    }

    pub fn set_observation(&mut self, observation: Option<TelemetryObservation>) {
        self.observation = observation;
    }
}

impl TelemetryProbe for FakeTelemetryProbe {
    fn check(&mut self) -> TelemetryReport {
        match &self.observation {
            Some(obs) => evaluate_telemetry(obs),
            None => {
                TelemetryReport::not_verified("nenhuma observacao na sonda falsa de telemetria")
            }
        }
    }
}

/// Contrato para sondar Rastros / Apagamento Forense de Sessao.
pub trait WipeProbe {
    fn check(&mut self) -> WipeReport;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoWipeProbe;

impl WipeProbe for NoWipeProbe {
    fn check(&mut self) -> WipeReport {
        WipeReport::not_verified("sonda de rastros nao configurada")
    }
}

#[derive(Debug, Clone, Default)]
pub struct FakeWipeProbe {
    observation: Option<WipeObservation>,
}

impl FakeWipeProbe {
    pub fn new(observation: Option<WipeObservation>) -> Self {
        Self { observation }
    }

    pub fn set_observation(&mut self, observation: Option<WipeObservation>) {
        self.observation = observation;
    }
}

impl WipeProbe for FakeWipeProbe {
    fn check(&mut self) -> WipeReport {
        match &self.observation {
            Some(obs) => evaluate_wipe(obs),
            None => WipeReport::not_verified("nenhuma observacao na sonda falsa de rastros"),
        }
    }
}

/// Categorias forenses portadas do LimpaRastros (`tools\limparastros\`) para Rust nativo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanerCategoryId {
    Recentes,
    Mru,
    ShellBags,
    Temporarios,
    Miniaturas,
    Rdp,
    HistoricoPs,
    Wer,
    Dumps,
    WebCache,
    Clipboard,
    Lixeira,
    DnsCache,
    SessoesKetamin,
}

impl CleanerCategoryId {
    pub const ALL: &'static [Self] = &[
        Self::Recentes,
        Self::Mru,
        Self::ShellBags,
        Self::Temporarios,
        Self::Miniaturas,
        Self::Rdp,
        Self::HistoricoPs,
        Self::Wer,
        Self::Dumps,
        Self::WebCache,
        Self::Clipboard,
        Self::Lixeira,
        Self::DnsCache,
        Self::SessoesKetamin,
    ];

    pub const fn title_key(self) -> &'static str {
        match self {
            Self::Recentes => "cleaner_cat_recentes_title",
            Self::Mru => "cleaner_cat_mru_title",
            Self::ShellBags => "cleaner_cat_shellbags_title",
            Self::Temporarios => "cleaner_cat_temp_title",
            Self::Miniaturas => "cleaner_cat_thumbs_title",
            Self::Rdp => "cleaner_cat_rdp_title",
            Self::HistoricoPs => "cleaner_cat_ps_title",
            Self::Wer => "cleaner_cat_wer_title",
            Self::Dumps => "cleaner_cat_dumps_title",
            Self::WebCache => "cleaner_cat_webcache_title",
            Self::Clipboard => "cleaner_cat_clipboard_title",
            Self::Lixeira => "cleaner_cat_recycle_title",
            Self::DnsCache => "cleaner_cat_dns_title",
            Self::SessoesKetamin => "cleaner_cat_sessions_title",
        }
    }

    pub const fn desc_key(self) -> &'static str {
        match self {
            Self::Recentes => "cleaner_cat_recentes_desc",
            Self::Mru => "cleaner_cat_mru_desc",
            Self::ShellBags => "cleaner_cat_shellbags_desc",
            Self::Temporarios => "cleaner_cat_temp_desc",
            Self::Miniaturas => "cleaner_cat_thumbs_desc",
            Self::Rdp => "cleaner_cat_rdp_desc",
            Self::HistoricoPs => "cleaner_cat_ps_desc",
            Self::Wer => "cleaner_cat_wer_desc",
            Self::Dumps => "cleaner_cat_dumps_desc",
            Self::WebCache => "cleaner_cat_webcache_desc",
            Self::Clipboard => "cleaner_cat_clipboard_desc",
            Self::Lixeira => "cleaner_cat_recycle_desc",
            Self::DnsCache => "cleaner_cat_dns_desc",
            Self::SessoesKetamin => "cleaner_cat_sessions_desc",
        }
    }
}

/// Status por categoria no LimpaRastros nativo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanerItemStatus {
    Ok,
    Skipped,
    Locked,
}

impl CleanerItemStatus {
    pub const fn key(self) -> &'static str {
        match self {
            Self::Ok => "cleaner_status_ok",
            Self::Skipped => "cleaner_status_skipped",
            Self::Locked => "cleaner_status_locked",
        }
    }
}

/// Resultado detalhado de uma categoria limpa ou simulada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanerCategoryResult {
    pub category: CleanerCategoryId,
    pub status: CleanerItemStatus,
    pub files_removed: usize,
    pub registry_entries_removed: usize,
    pub bytes_freed: u64,
    pub skipped_locked: usize,
    pub detail: String,
}

/// Relatorio consolidado de uma execucao (Dry-Run ou Limpeza Real) do LimpaRastros nativo.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CleanerRunReport {
    pub dry_run: bool,
    pub results: Vec<CleanerCategoryResult>,
    pub total_files: usize,
    pub total_registry: usize,
    pub total_bytes: u64,
    pub total_locked: usize,
}

impl CleanerRunReport {
    pub fn from_results(dry_run: bool, results: Vec<CleanerCategoryResult>) -> Self {
        let total_files = results.iter().map(|r| r.files_removed).sum();
        let total_registry = results.iter().map(|r| r.registry_entries_removed).sum();
        let total_bytes = results.iter().map(|r| r.bytes_freed).sum();
        let total_locked = results.iter().map(|r| r.skipped_locked).sum();
        Self {
            dry_run,
            results,
            total_files,
            total_registry,
            total_bytes,
            total_locked,
        }
    }
}

/// Formata bytes em unidade legivel (`B`, `KB`, `MB`, `GB`).
pub fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_verified_only_when_policy_services_and_remote_access_are_locked() {
        let verified_obs = TelemetryObservation {
            allow_telemetry_policy: Some(0),
            diagtrack_start_type: Some(4),
            dmwappush_start_type: Some(4),
            rdp_deny_connections: Some(1),
            remote_assistance_allow: Some(0),
        };
        let mut probe = FakeTelemetryProbe::new(Some(verified_obs));
        let report = probe.check();
        assert_eq!(report.telemetry_policy.label(), "VERIFICADO");
        assert_eq!(report.telemetry_services.label(), "VERIFICADO");
        assert_eq!(report.remote_access.label(), "VERIFICADO");
        assert_eq!(report.overall.label(), "VERIFICADO");
        assert_eq!(report.feature, Feature::Verified);
    }

    #[test]
    fn telemetry_fails_when_diagtrack_enabled_or_rdp_allowed() {
        let diag_active = TelemetryObservation {
            allow_telemetry_policy: Some(0),
            diagtrack_start_type: Some(2), // AUTO_START
            dmwappush_start_type: Some(4),
            rdp_deny_connections: Some(1),
            remote_assistance_allow: Some(0),
        };
        let r1 = evaluate_telemetry(&diag_active);
        assert_eq!(r1.telemetry_services.label(), "FALHOU");
        assert_eq!(r1.overall.label(), "FALHOU");
        assert_eq!(r1.feature, Feature::Failed);

        let rdp_open = TelemetryObservation {
            allow_telemetry_policy: Some(0),
            diagtrack_start_type: Some(4),
            dmwappush_start_type: Some(4),
            rdp_deny_connections: Some(0), // RDP permitido
            remote_assistance_allow: Some(0),
        };
        let r2 = evaluate_telemetry(&rdp_open);
        assert_eq!(r2.remote_access.label(), "FALHOU");
        assert_eq!(r2.overall.label(), "FALHOU");
        assert_eq!(r2.feature, Feature::Failed);
    }

    #[test]
    fn wipe_evaluation_verifies_zero_residue_and_fails_on_stale_or_remaining_files() {
        let clean_obs = WipeObservation {
            inspected: true,
            files_overwritten: 12,
            remaining_session_files: 0,
            stale_profiles_found: 0,
            reparse_point_detected: false,
        };
        let r_clean = evaluate_wipe(&clean_obs);
        assert_eq!(r_clean.state.label(), "VERIFICADO");
        assert_eq!(r_clean.feature, Feature::Verified);
        assert!(r_clean.limits.contains("SSD"));

        let stale_obs = WipeObservation {
            stale_profiles_found: 1,
            ..clean_obs
        };
        let r_stale = evaluate_wipe(&stale_obs);
        assert_eq!(r_stale.state.label(), "FALHOU");
        assert_eq!(r_stale.feature, Feature::Failed);

        let leftover_obs = WipeObservation {
            remaining_session_files: 2,
            ..clean_obs
        };
        let r_leftover = evaluate_wipe(&leftover_obs);
        assert_eq!(r_leftover.state.label(), "FALHOU");
        assert_eq!(r_leftover.feature, Feature::Failed);
    }
}
