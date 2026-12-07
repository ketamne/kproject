//! Verificacao pura de sessao Tor embutida (E6): integridade por manifesto SHA-256,
//! avaliacao de bootstrap/circuito via protocolo de controle Tor e prova de IP de saida
//! contra o IP de referencia (baseline), com mapeamento honesto para `Feature`.
//!
//! Regras (`ketamin-regras`):
//! - Este modulo e 100% puro e livre de I/O: nao abre sockets, nao inicia `tor.exe` e nao
//!   acessa o sistema de arquivos.
//! - Nenhum numero de demonstracao e fixado; todos os estados derivam das evidencias reais
//!   ou simuladas nos testes (`VERIFICADO`, `NAO VERIFICADO`, `FALHOU`, `NAO IMPLEMENTADO`).
use crate::{killswitch::validate_project_app, leak::VerificationState, plain, snapshot::Feature};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Binarios minimos exigidos dentro de `browsers\tor\` para considerar o pacote Tor integro.
pub const REQUIRED_TOR_BINARIES: &[&str] = &[
    r"browsers\tor\Browser\firefox.exe",
    r"browsers\tor\Browser\TorBrowser\Tor\tor.exe",
];

/// Entrada esperada no manifesto de integridade do Tor embutido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorManifestEntry {
    /// Caminho relativo a raiz do projeto (ex.: `browsers\tor\Browser\TorBrowser\Tor\tor.exe`).
    pub relative_path: String,
    /// Hash SHA-256 esperado em hexadecimal minusculo (64 caracteres).
    pub expected_sha256: String,
}

/// Manifesto de integridade dos binarios do Tor embutido.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TorManifest {
    pub version: String,
    pub entries: Vec<TorManifestEntry>,
}

/// Observacao de um arquivo do pacote Tor coletada pelo adaptador local.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorBinaryObservation {
    /// Caminho relativo normalizado ou caminho completo.
    pub relative_path: String,
    /// Caminho absoluto resolvido no sistema.
    pub full_path: String,
    /// Se o arquivo existe como arquivo regular.
    pub exists: bool,
    /// Se algum ancestral ou o proprio arquivo possui `FILE_ATTRIBUTE_REPARSE_POINT` / symlink.
    pub has_reparse_point: bool,
    /// Hash SHA-256 calculado do arquivo (64 hex chars), se lido com sucesso.
    pub actual_sha256: Option<String>,
}

/// Estado parseado do ControlPort do Tor (`GETINFO status/bootstrap-phase`,
/// `status/circuit-established`, `status/enough-dir-info`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TorControlReading {
    /// Progresso de bootstrap reportado (`PROGRESS=0..100`).
    pub bootstrap_progress: Option<u8>,
    /// Resumo textual da fase (`SUMMARY="..."` ou `TAG=...`).
    pub bootstrap_summary: String,
    /// `status/circuit-established=1`.
    pub circuit_established: Option<bool>,
    /// `status/enough-dir-info=1`.
    pub enough_dir_info: Option<bool>,
    /// Erro de comunicacao ou autenticacao no ControlPort, se houve.
    pub control_error: Option<String>,
}

/// Observacao completa de uma sessao/instalacao Tor para avaliacao pura.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TorObservation {
    pub project_root: String,
    pub manifest: Option<TorManifest>,
    pub binaries: Vec<TorBinaryObservation>,
    pub control: Option<TorControlReading>,
    /// IP publico de referencia (sem Tor / antes do tunel Tor).
    pub baseline_ip: Option<String>,
    /// IP publico observado saindo pelo SOCKS5 do Tor.
    pub exit_ip: Option<String>,
    /// Confirmacao opcional de que o IP de saida consta como no de saida Tor (`IsTor: true`).
    pub exit_confirmed_tor_node: Option<bool>,
}

/// Relatorio detalhado da verificacao do Tor embutido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorReport {
    pub integrity: VerificationState,
    pub circuit: VerificationState,
    pub exit_ip: VerificationState,
    pub overall: VerificationState,
    pub feature: Feature,
}

impl TorReport {
    pub fn not_verified(reason: &str) -> Self {
        let state = VerificationState::NotVerified {
            reason: plain(reason),
        };
        Self {
            integrity: state.clone(),
            circuit: state.clone(),
            exit_ip: state.clone(),
            overall: state,
            feature: Feature::NotVerified,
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

/// Faz o parse das linhas de resposta do protocolo Tor ControlPort (`250-...` / `250 ...`).
///
/// Suporta respostas a:
/// - `GETINFO status/bootstrap-phase` (ex.: `250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"`)
/// - `GETINFO status/circuit-established` (ex.: `250-status/circuit-established=1`)
/// - `GETINFO status/enough-dir-info` (ex.: `250-status/enough-dir-info=1`)
/// - Respostas de erro (`514 Authentication required`, `515 Bad authentication`, `552 Unrecognized`).
pub fn parse_control_response(transcript: &str) -> TorControlReading {
    let mut reading = TorControlReading::default();

    for raw_line in transcript.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('4') || line.starts_with('5') {
            reading.control_error = Some(plain(line));
            return reading;
        }
        let body = line
            .strip_prefix("250-")
            .or_else(|| line.strip_prefix("250+"))
            .or_else(|| line.strip_prefix("250 "))
            .unwrap_or(line);

        if let Some(rest) = body.strip_prefix("status/circuit-established=") {
            reading.circuit_established = match rest.trim() {
                "1" => Some(true),
                "0" => Some(false),
                _ => {
                    reading.control_error = Some(format!(
                        "valor invalido em circuit-established: {}",
                        plain(rest)
                    ));
                    return reading;
                }
            };
        } else if let Some(rest) = body.strip_prefix("status/enough-dir-info=") {
            reading.enough_dir_info = match rest.trim() {
                "1" => Some(true),
                "0" => Some(false),
                _ => {
                    reading.control_error = Some(format!(
                        "valor invalido em enough-dir-info: {}",
                        plain(rest)
                    ));
                    return reading;
                }
            };
        } else if let Some(rest) = body.strip_prefix("status/bootstrap-phase=") {
            for token in rest.split_whitespace() {
                if let Some(prog) = token.strip_prefix("PROGRESS=") {
                    match prog.parse::<u8>() {
                        Ok(value) if value <= 100 => reading.bootstrap_progress = Some(value),
                        _ => {
                            reading.control_error =
                                Some(format!("PROGRESS invalido no bootstrap: {}", plain(prog)));
                            return reading;
                        }
                    }
                } else if let Some(tag) = token.strip_prefix("TAG=") {
                    if reading.bootstrap_summary.is_empty() {
                        reading.bootstrap_summary = plain(tag);
                    }
                }
            }
            if let Some(start) = rest.find("SUMMARY=\"") {
                let after = &rest[start + 9..];
                if let Some(end) = after.find('"') {
                    reading.bootstrap_summary = plain(&after[..end]);
                }
            }
        }
    }

    reading
}

/// Avalia a integridade dos binarios do Tor em `browsers\tor\` contra o manifesto SHA-256.
pub fn evaluate_integrity(obs: &TorObservation) -> VerificationState {
    if obs.project_root.trim().is_empty() {
        return VerificationState::NotVerified {
            reason: "raiz do projeto nao informada para verificar browsers\\tor".into(),
        };
    }

    for bin in &obs.binaries {
        if bin.has_reparse_point {
            return VerificationState::Failed {
                reason: format!(
                    "reparse point ou symlink detectado em {}",
                    plain(&bin.relative_path)
                ),
            };
        }
        if !bin.full_path.is_empty() {
            if let Err(refusal) = validate_project_app(&obs.project_root, &bin.full_path) {
                return VerificationState::Failed {
                    reason: format!("caminho Tor fora do escopo seguro: {refusal}"),
                };
            }
        }
    }

    let Some(manifest) = &obs.manifest else {
        return VerificationState::NotVerified {
            reason: "manifesto SHA-256 do Tor ausente; integridade nao verificada".into(),
        };
    };

    if manifest.entries.is_empty() {
        return VerificationState::NotVerified {
            reason: "manifesto SHA-256 do Tor vazio".into(),
        };
    }

    for required in REQUIRED_TOR_BINARIES {
        let req_norm = normalize_rel(required);
        if !manifest
            .entries
            .iter()
            .any(|e| normalize_rel(&e.relative_path) == req_norm)
        {
            return VerificationState::Failed {
                reason: format!("manifesto Tor incompleto: falta {required}"),
            };
        }
    }

    for entry in &manifest.entries {
        if !is_valid_sha256_hex(&entry.expected_sha256) {
            return VerificationState::Failed {
                reason: format!(
                    "hash SHA-256 invalido no manifesto para {}",
                    plain(&entry.relative_path)
                ),
            };
        }
        let target_norm = normalize_rel(&entry.relative_path);
        let Some(observed) = obs
            .binaries
            .iter()
            .find(|b| normalize_rel(&b.relative_path) == target_norm)
        else {
            return VerificationState::NotVerified {
                reason: format!(
                    "binario Tor ausente ou nao inspecionado: {}",
                    plain(&entry.relative_path)
                ),
            };
        };

        if !observed.exists {
            return VerificationState::NotVerified {
                reason: format!(
                    "binario Tor nao encontrado em disco: {}",
                    plain(&entry.relative_path)
                ),
            };
        }

        let Some(actual) = &observed.actual_sha256 else {
            return VerificationState::NotVerified {
                reason: format!("SHA-256 nao calculado para {}", plain(&entry.relative_path)),
            };
        };

        if !actual.eq_ignore_ascii_case(&entry.expected_sha256) {
            return VerificationState::Failed {
                reason: format!(
                    "SHA-256 divergente em {}: esperado {}, obtido {}",
                    plain(&entry.relative_path),
                    &entry.expected_sha256[..12],
                    &actual[..actual.len().min(12)]
                ),
            };
        }
    }

    VerificationState::Verified {
        detail: format!(
            "{} binarios Tor verificados por SHA-256 (versao {})",
            manifest.entries.len(),
            plain(&manifest.version)
        ),
    }
}

/// Avalia o estado de bootstrap e circuito do ControlPort do Tor.
pub fn evaluate_circuit(control: Option<&TorControlReading>) -> VerificationState {
    let Some(reading) = control else {
        return VerificationState::NotVerified {
            reason: "ControlPort do Tor nao consultado (processo Tor inativo)".into(),
        };
    };

    if let Some(err) = &reading.control_error {
        return VerificationState::Failed {
            reason: format!("erro no ControlPort do Tor: {}", plain(err)),
        };
    }

    match (
        reading.bootstrap_progress,
        reading.circuit_established,
        reading.enough_dir_info,
    ) {
        (Some(100), Some(true), Some(true)) => VerificationState::Verified {
            detail: format!(
                "bootstrap 100% ({}), consenso suficiente e circuito Tor estabelecido",
                if reading.bootstrap_summary.is_empty() {
                    "done".into()
                } else {
                    plain(&reading.bootstrap_summary)
                }
            ),
        },
        (_, _, Some(false)) => VerificationState::NotVerified {
            reason: "Tor ainda sem informacoes suficientes de diretorio (enough-dir-info=0)".into(),
        },
        (Some(progress), _, _) if progress < 100 => VerificationState::NotVerified {
            reason: format!(
                "bootstrap Tor incompleto ({progress}% - {})",
                if reading.bootstrap_summary.is_empty() {
                    "em andamento".into()
                } else {
                    plain(&reading.bootstrap_summary)
                }
            ),
        },
        (Some(100), Some(false), _) => VerificationState::Failed {
            reason:
                "bootstrap em 100%, mas nenhum circuito Tor estabelecido (circuit-established=0)"
                    .into(),
        },
        _ => VerificationState::NotVerified {
            reason: "leitura parcial do ControlPort do Tor".into(),
        },
    }
}

fn parse_public_ip(raw: &str) -> Result<IpAddr, String> {
    let addr: IpAddr = raw
        .trim()
        .parse()
        .map_err(|_| format!("IP invalido: {}", plain(raw)))?;
    let invalid = match addr {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    };
    if invalid {
        return Err(format!("IP nao e publico roteavel: {addr}"));
    }
    Ok(addr)
}

/// Avalia se o IP de saida observado via Tor e valido, diferente do IP real (baseline) e,
/// se informado, pertence a um no de saida Tor.
pub fn evaluate_exit_ip(
    baseline_ip: Option<&str>,
    exit_ip: Option<&str>,
    exit_confirmed_tor_node: Option<bool>,
) -> VerificationState {
    let (Some(base_raw), Some(exit_raw)) = (baseline_ip, exit_ip) else {
        return VerificationState::NotVerified {
            reason: "IP de saida Tor ou IP de referencia (baseline) nao coletado".into(),
        };
    };

    let base_addr = match parse_public_ip(base_raw) {
        Ok(ip) => ip,
        Err(reason) => return VerificationState::Failed { reason },
    };
    let exit_addr = match parse_public_ip(exit_raw) {
        Ok(ip) => ip,
        Err(reason) => return VerificationState::Failed { reason },
    };

    if base_addr == exit_addr {
        return VerificationState::Failed {
            reason: format!(
                "vazamento critico: IP de saida ({exit_addr}) e igual ao IP de referencia sem Tor"
            ),
        };
    }

    if exit_confirmed_tor_node == Some(false) {
        return VerificationState::Failed {
            reason: format!(
                "IP de saida ({exit_addr}) difere do baseline, mas NAO e reconhecido como no de saida Tor"
            ),
        };
    }

    VerificationState::Verified {
        detail: format!("IP de saida Tor ({exit_addr}) difere do baseline ({base_addr})"),
    }
}

/// Avalia de forma completa e fail-closed o estado do Tor embutido e mapeia para `Feature`.
pub fn evaluate_tor(obs: &TorObservation) -> TorReport {
    let integrity = evaluate_integrity(obs);
    let circuit = evaluate_circuit(obs.control.as_ref());
    let exit_ip = evaluate_exit_ip(
        obs.baseline_ip.as_deref(),
        obs.exit_ip.as_deref(),
        obs.exit_confirmed_tor_node,
    );

    let (overall, feature) = if integrity.is_failed() || circuit.is_failed() || exit_ip.is_failed()
    {
        let mut reasons = Vec::new();
        for check in [&integrity, &circuit, &exit_ip] {
            if let VerificationState::Failed { reason } = check {
                reasons.push(reason.as_str());
            }
        }
        (
            VerificationState::Failed {
                reason: reasons.join("; "),
            },
            Feature::Failed,
        )
    } else if integrity.is_verified() && circuit.is_verified() && exit_ip.is_verified() {
        (
            VerificationState::Verified {
                detail: "Tor integro (SHA-256), circuito estabelecido e IP de saida verificado"
                    .into(),
            },
            Feature::Verified,
        )
    } else {
        let mut pending = Vec::new();
        for (name, check) in [
            ("integridade", &integrity),
            ("circuito", &circuit),
            ("saida", &exit_ip),
        ] {
            if let VerificationState::NotVerified { reason } = check {
                pending.push(format!("{name}: {reason}"));
            }
        }
        (
            VerificationState::NotVerified {
                reason: pending.join("; "),
            },
            Feature::NotVerified,
        )
    };

    TorReport {
        integrity,
        circuit,
        exit_ip,
        overall,
        feature,
    }
}

/// Contrato para sondar o estado do Tor embutido sem acoplar o servico a sockets ou processos.
pub trait TorProbe {
    fn check(&mut self) -> TorReport;
    fn set_baseline_ip(&mut self, _baseline: Option<String>) {}
}

/// Sonda padrao quando nenhuma verificacao ativa do Tor foi executada.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoTorProbe;

impl TorProbe for NoTorProbe {
    fn check(&mut self) -> TorReport {
        TorReport::not_verified("sonda Tor sem sessao ativa verificada")
    }
}

/// Sonda falsa em memoria para testes unitarios.
#[derive(Debug, Clone, Default)]
pub struct FakeTorProbe {
    observation: Option<TorObservation>,
}

impl FakeTorProbe {
    pub fn new(observation: Option<TorObservation>) -> Self {
        Self { observation }
    }

    pub fn set_observation(&mut self, observation: Option<TorObservation>) {
        self.observation = observation;
    }
}

impl TorProbe for FakeTorProbe {
    fn check(&mut self) -> TorReport {
        match &self.observation {
            Some(obs) => evaluate_tor(obs),
            None => TorReport::not_verified("nenhuma observacao Tor configurada na sonda falsa"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_FIREFOX_HASH: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SAMPLE_TOR_HASH: &str =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn valid_manifest() -> TorManifest {
        TorManifest {
            version: "13.5.7".into(),
            entries: vec![
                TorManifestEntry {
                    relative_path: r"browsers\tor\Browser\firefox.exe".into(),
                    expected_sha256: SAMPLE_FIREFOX_HASH.into(),
                },
                TorManifestEntry {
                    relative_path: r"browsers\tor\Browser\TorBrowser\Tor\tor.exe".into(),
                    expected_sha256: SAMPLE_TOR_HASH.into(),
                },
            ],
        }
    }

    fn valid_binaries() -> Vec<TorBinaryObservation> {
        vec![
            TorBinaryObservation {
                relative_path: r"browsers\tor\Browser\firefox.exe".into(),
                full_path: r"C:\Ketamin\browsers\tor\Browser\firefox.exe".into(),
                exists: true,
                has_reparse_point: false,
                actual_sha256: Some(SAMPLE_FIREFOX_HASH.into()),
            },
            TorBinaryObservation {
                relative_path: r"browsers\tor\Browser\TorBrowser\Tor\tor.exe".into(),
                full_path: r"C:\Ketamin\browsers\tor\Browser\TorBrowser\Tor\tor.exe".into(),
                exists: true,
                has_reparse_point: false,
                actual_sha256: Some(SAMPLE_TOR_HASH.into()),
            },
        ]
    }

    fn established_control() -> TorControlReading {
        parse_control_response(
            "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n\
             250-status/enough-dir-info=1\r\n\
             250-status/circuit-established=1\r\n\
             250 OK\r\n",
        )
    }

    #[test]
    fn missing_tor_binary_reports_not_verified() {
        let mut bins = valid_binaries();
        bins[1].exists = false;
        bins[1].actual_sha256 = None;
        let obs = TorObservation {
            project_root: r"C:\Ketamin".into(),
            manifest: Some(valid_manifest()),
            binaries: bins,
            control: None,
            baseline_ip: None,
            exit_ip: None,
            exit_confirmed_tor_node: None,
        };
        let report = evaluate_tor(&obs);
        assert_eq!(report.integrity.label(), "NAO VERIFICADO");
        assert_eq!(report.overall.label(), "NAO VERIFICADO");
        assert_eq!(report.feature, Feature::NotVerified);
    }

    #[test]
    fn mismatched_sha256_or_reparse_point_fails_closed() {
        let mut bins = valid_binaries();
        bins[1].actual_sha256 =
            Some("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into());
        let obs = TorObservation {
            project_root: r"C:\Ketamin".into(),
            manifest: Some(valid_manifest()),
            binaries: bins,
            control: Some(established_control()),
            baseline_ip: Some("198.51.100.10".into()),
            exit_ip: Some("185.220.101.1".into()),
            exit_confirmed_tor_node: Some(true),
        };
        let report = evaluate_tor(&obs);
        assert_eq!(report.integrity.label(), "FALHOU");
        assert_eq!(report.overall.label(), "FALHOU");
        assert_eq!(report.feature, Feature::Failed);

        let mut reparse_bins = valid_binaries();
        reparse_bins[0].has_reparse_point = true;
        let reparse_obs = TorObservation {
            binaries: reparse_bins,
            ..obs
        };
        let reparse_report = evaluate_tor(&reparse_obs);
        assert_eq!(reparse_report.integrity.label(), "FALHOU");
        assert_eq!(reparse_report.feature, Feature::Failed);
    }

    #[test]
    fn incomplete_bootstrap_keeps_tor_not_verified() {
        let control = parse_control_response(
            "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=45 TAG=loading_descriptors SUMMARY=\"Loading relay descriptors\"\r\n\
             250-status/enough-dir-info=0\r\n\
             250-status/circuit-established=0\r\n\
             250 OK\r\n",
        );
        let obs = TorObservation {
            project_root: r"C:\Ketamin".into(),
            manifest: Some(valid_manifest()),
            binaries: valid_binaries(),
            control: Some(control),
            baseline_ip: Some("198.51.100.10".into()),
            exit_ip: None,
            exit_confirmed_tor_node: None,
        };
        let report = evaluate_tor(&obs);
        assert_eq!(report.integrity.label(), "VERIFICADO");
        assert_eq!(report.circuit.label(), "NAO VERIFICADO");
        assert_eq!(report.overall.label(), "NAO VERIFICADO");
        assert_eq!(report.feature, Feature::NotVerified);
    }

    #[test]
    fn verified_when_manifest_circuit_and_exit_ip_all_pass() {
        let obs = TorObservation {
            project_root: r"C:\Ketamin".into(),
            manifest: Some(valid_manifest()),
            binaries: valid_binaries(),
            control: Some(established_control()),
            baseline_ip: Some("198.51.100.10".into()),
            exit_ip: Some("185.220.101.45".into()),
            exit_confirmed_tor_node: Some(true),
        };
        let mut probe = FakeTorProbe::new(Some(obs));
        let report = probe.check();
        assert_eq!(report.integrity.label(), "VERIFICADO");
        assert_eq!(report.circuit.label(), "VERIFICADO");
        assert_eq!(report.exit_ip.label(), "VERIFICADO");
        assert_eq!(report.overall.label(), "VERIFICADO");
        assert_eq!(report.feature, Feature::Verified);
    }

    #[test]
    fn exit_ip_matching_baseline_or_control_error_fails() {
        let same_ip_obs = TorObservation {
            project_root: r"C:\Ketamin".into(),
            manifest: Some(valid_manifest()),
            binaries: valid_binaries(),
            control: Some(established_control()),
            baseline_ip: Some("198.51.100.10".into()),
            exit_ip: Some("198.51.100.10".into()),
            exit_confirmed_tor_node: Some(true),
        };
        let same_ip_report = evaluate_tor(&same_ip_obs);
        assert_eq!(same_ip_report.exit_ip.label(), "FALHOU");
        assert_eq!(same_ip_report.overall.label(), "FALHOU");
        assert_eq!(same_ip_report.feature, Feature::Failed);

        let auth_err_control =
            parse_control_response("515 Authentication failed: wrong cookie\r\n");
        let ctrl_err_obs = TorObservation {
            control: Some(auth_err_control),
            exit_ip: Some("185.220.101.45".into()),
            ..same_ip_obs
        };
        let ctrl_err_report = evaluate_tor(&ctrl_err_obs);
        assert_eq!(ctrl_err_report.circuit.label(), "FALHOU");
        assert_eq!(ctrl_err_report.overall.label(), "FALHOU");
        assert_eq!(ctrl_err_report.feature, Feature::Failed);
    }
}
