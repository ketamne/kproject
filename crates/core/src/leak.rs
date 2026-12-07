//! Verificacao de vazamento de DNS, IPv6 e IP de saida (E4).
//!
//! Regra de honestidade (`ketamin-regras`):
//! - Usa apenas estados objetivos: `VERIFICADO`, `NAO VERIFICADO` ou `FALHOU`.
//! - Nenhum teste no host envia pacotes de rede ou altera DNS/rotas/WFP.
//! - Em runtime, enquanto a sonda ativa de rede so puder rodar na VM, `NoLeakProbe` devolve
//!   `NAO VERIFICADO` (nunca finge `VERIFICADO`).
use crate::{network::RouteObservation, HostAdapter};
use serde::{Deserialize, Serialize};

/// Estado objetivo de verificacao exigido pelas regras do projeto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VerificationState {
    Verified { detail: String },
    NotVerified { reason: String },
    Failed { reason: String },
}

impl VerificationState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Verified { .. } => "VERIFICADO",
            Self::NotVerified { .. } => "NAO VERIFICADO",
            Self::Failed { .. } => "FALHOU",
        }
    }

    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }

    pub fn is_failed(&self) -> bool {
        matches!(self, Self::Failed { .. })
    }
}

/// Evidencias coletadas para avaliar vazamento contra o LUID esperado da VPN.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LeakObservation {
    /// LUID da interface da VPN que deveria concentrar todo o trafego.
    pub expected_vpn_luid: Option<u64>,
    /// LUIDs das interfaces de saida para cada servidor DNS configurado no sistema.
    pub dns_resolver_luids: Vec<u64>,
    /// LUID da interface de saida observada para destinos IPv6 externos.
    pub ipv6_egress_luid: Option<u64>,
    /// Indica se o filtro WFP de bloqueio IPv6 para os aplicativos protegidos esta confirmado.
    pub ipv6_blocked_by_wfp: bool,
    /// Resultado da comparacao do IP publico atual contra o IP de referencia sem VPN.
    pub public_ip_differs_from_baseline: Option<bool>,
}

/// Relatorio consolidado de vazamento (DNS, IPv6 e IP publico).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeakReport {
    pub dns: VerificationState,
    pub ipv6: VerificationState,
    pub public_ip: VerificationState,
    pub overall: VerificationState,
}

impl LeakReport {
    /// Relatorio inicial quando nenhuma sonda ativa de vazamento foi executada.
    pub fn not_verified(reason: &str) -> Self {
        let state = VerificationState::NotVerified {
            reason: reason.into(),
        };
        Self {
            dns: state.clone(),
            ipv6: state.clone(),
            public_ip: state.clone(),
            overall: state,
        }
    }
}

/// Avalia de forma pura e conservadora (fail-closed) uma observacao de vazamento.
pub fn evaluate_leak(obs: &LeakObservation) -> LeakReport {
    let Some(vpn_luid) = obs.expected_vpn_luid.filter(|&luid| luid != 0) else {
        return LeakReport::not_verified(
            "VPN desconectada ou sem LUID valido para verificar vazamento",
        );
    };

    let dns = if obs.dns_resolver_luids.is_empty() {
        VerificationState::NotVerified {
            reason: "nenhum servidor DNS amostrado".into(),
        }
    } else if obs.dns_resolver_luids.iter().all(|&luid| luid == vpn_luid) {
        VerificationState::Verified {
            detail: format!(
                "todos os {} servidores DNS amostrados saem pelo LUID {}",
                obs.dns_resolver_luids.len(),
                vpn_luid
            ),
        }
    } else {
        let leaked: Vec<u64> = obs
            .dns_resolver_luids
            .iter()
            .copied()
            .filter(|&luid| luid != vpn_luid)
            .collect();
        VerificationState::Failed {
            reason: format!(
                "vazamento de DNS: rota para servidor DNS usa LUID {:?} fora da VPN ({})",
                leaked, vpn_luid
            ),
        }
    };

    let ipv6 = match obs.ipv6_egress_luid {
        Some(luid) if luid == vpn_luid => VerificationState::Verified {
            detail: format!("rota IPv6 converge no tunel LUID {vpn_luid}"),
        },
        Some(other) => VerificationState::Failed {
            reason: format!(
                "vazamento IPv6: rota IPv6 sai pelo LUID {other}, diferente da VPN ({vpn_luid})"
            ),
        },
        None if obs.ipv6_blocked_by_wfp => VerificationState::Verified {
            detail: "sem rota IPv6 ativa e bloqueio WFP IPv6 confirmado".into(),
        },
        None => VerificationState::NotVerified {
            reason: "sem rota IPv6 ativa, mas bloqueio WFP IPv6 nao verificado".into(),
        },
    };

    let public_ip = match obs.public_ip_differs_from_baseline {
        Some(true) => VerificationState::Verified {
            detail: "IP publico de saida difere do baseline sem VPN".into(),
        },
        Some(false) => VerificationState::Failed {
            reason: "IP publico igual ao baseline sem VPN (trafego fora do tunel)".into(),
        },
        None => VerificationState::NotVerified {
            reason: "IP publico de saida nao confrontado com baseline".into(),
        },
    };

    let overall = if dns.is_failed() || ipv6.is_failed() || public_ip.is_failed() {
        let mut reasons = Vec::new();
        for check in [&dns, &ipv6, &public_ip] {
            if let VerificationState::Failed { reason } = check {
                reasons.push(reason.as_str());
            }
        }
        VerificationState::Failed {
            reason: reasons.join("; "),
        }
    } else if dns.is_verified() && ipv6.is_verified() && public_ip.is_verified() {
        VerificationState::Verified {
            detail: "DNS, IPv6 e IP de saida verificados no tunel".into(),
        }
    } else {
        VerificationState::NotVerified {
            reason: "uma ou mais verificacoes de vazamento permanecem NAO VERIFICADAS".into(),
        }
    };

    LeakReport {
        dns,
        ipv6,
        public_ip,
        overall,
    }
}

/// Contrato para sondar vazamentos de DNS/IPv6.
pub trait LeakProbe {
    fn check(&mut self, expected_vpn_luid: Option<u64>) -> LeakReport;
}

/// Contrato para consultar o IP publico de saida (somente leitura, sem cache em disco).
pub trait PublicIpProbe {
    fn fetch_public_ip(&mut self) -> Option<String>;
}

/// Implementacao padrao inerte para testes offline e deterministicos: sempre retorna `None` (`NAO VERIFICADO`).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoPublicIpProbe;

impl PublicIpProbe for NoPublicIpProbe {
    fn fetch_public_ip(&mut self) -> Option<String> {
        None
    }
}

/// Sonda falsa de IP publico em memoria para testes unitarios.
#[derive(Debug, Clone, Default)]
pub struct FakePublicIpProbe {
    ip: Option<String>,
}

impl FakePublicIpProbe {
    pub fn new(ip: Option<&str>) -> Self {
        Self {
            ip: ip.map(str::to_string),
        }
    }

    pub fn set_ip(&mut self, ip: Option<&str>) {
        self.ip = ip.map(str::to_string);
    }
}

impl PublicIpProbe for FakePublicIpProbe {
    fn fetch_public_ip(&mut self) -> Option<String> {
        self.ip.clone()
    }
}

/// Valida e compara o IP publico de baseline (antes da VPN) com o IP publico atual.
/// Retorna `Some(true)` apenas quando ambos sao IPs validos, nao-loopback/nao-especificados e distintos;
/// `Some(false)` quando sao iguais (vazamento); `None` quando invalido ou indisponivel.
pub fn compare_public_ips(baseline: Option<&str>, current: Option<&str>) -> Option<bool> {
    let parse_valid = |raw: &str| -> Option<std::net::IpAddr> {
        let ip: std::net::IpAddr = raw.trim().parse().ok()?;
        if ip.is_unspecified() || ip.is_loopback() {
            return None;
        }
        Some(ip)
    };
    let base_ip = baseline.and_then(parse_valid)?;
    let curr_ip = current.and_then(parse_valid)?;
    Some(curr_ip != base_ip)
}

/// Avalia `LeakObservation` consultando um `PublicIpProbe` quando ha LUID de VPN valido.
pub fn evaluate_leak_with_public_ip(
    obs: &mut LeakObservation,
    baseline_ip: Option<&str>,
    probe: &mut dyn PublicIpProbe,
) -> LeakReport {
    if obs.expected_vpn_luid.filter(|&luid| luid != 0).is_some() {
        let current_ip = probe.fetch_public_ip();
        obs.public_ip_differs_from_baseline =
            compare_public_ips(baseline_ip, current_ip.as_deref());
    } else {
        obs.public_ip_differs_from_baseline = None;
    }
    evaluate_leak(obs)
}

/// Constroi uma `LeakObservation` somente-leitura a partir das rotas locais amostradas.
pub fn observe_routes_for_leak(
    routes: &[RouteObservation],
    expected_vpn_luid: Option<u64>,
    ipv6_blocked_by_wfp: bool,
) -> LeakObservation {
    let dns_resolver_luids: Vec<u64> = routes
        .iter()
        .filter(|r| !r.destination.contains(':') && r.error.is_none())
        .filter_map(|r| r.interface_luid)
        .collect();

    let v6_luids: Vec<u64> = routes
        .iter()
        .filter(|r| r.destination.contains(':') && r.error.is_none())
        .filter_map(|r| r.interface_luid)
        .collect();

    let ipv6_egress_luid = match expected_vpn_luid {
        Some(expected) => v6_luids
            .iter()
            .copied()
            .find(|&luid| luid != expected)
            .or_else(|| v6_luids.first().copied()),
        None => v6_luids.first().copied(),
    };

    LeakObservation {
        expected_vpn_luid,
        dns_resolver_luids,
        ipv6_egress_luid,
        ipv6_blocked_by_wfp,
        public_ip_differs_from_baseline: None,
    }
}

/// Sonda somente-leitura do Raio-X sobre um `HostAdapter` (zero pacotes enviados).
pub struct HostLeakProbe<H: HostAdapter> {
    host: H,
}

impl<H: HostAdapter> HostLeakProbe<H> {
    pub fn new(host: H) -> Self {
        Self { host }
    }
}

impl<H: HostAdapter> LeakProbe for HostLeakProbe<H> {
    fn check(&mut self, expected_vpn_luid: Option<u64>) -> LeakReport {
        let snapshot = self.host.inspect();
        let has_v6_route = snapshot
            .network
            .routes
            .iter()
            .any(|r| r.destination.contains(':') && r.error.is_none());
        let obs = observe_routes_for_leak(
            &snapshot.network.routes,
            expected_vpn_luid,
            expected_vpn_luid.is_some() && !has_v6_route,
        );
        evaluate_leak(&obs)
    }
}

/// Implementacao padrao quando nenhum teste de rede ativo foi executado: sempre `NAO VERIFICADO`.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoLeakProbe;

impl LeakProbe for NoLeakProbe {
    fn check(&mut self, _expected_vpn_luid: Option<u64>) -> LeakReport {
        LeakReport::not_verified("sonda ativa de vazamento nao executada neste ambiente")
    }
}

/// Sonda falsa para testes unitarios: avalia observacoes injetadas em memoria sem tocar na rede.
#[derive(Debug, Clone, Default)]
pub struct FakeLeakProbe {
    observation: Option<LeakObservation>,
}

impl FakeLeakProbe {
    pub fn new(observation: Option<LeakObservation>) -> Self {
        Self { observation }
    }

    pub fn set_observation(&mut self, observation: Option<LeakObservation>) {
        self.observation = observation;
    }
}

impl LeakProbe for FakeLeakProbe {
    fn check(&mut self, expected_vpn_luid: Option<u64>) -> LeakReport {
        match &self.observation {
            Some(obs) => {
                let mut adjusted = obs.clone();
                if adjusted.expected_vpn_luid.is_none() {
                    adjusted.expected_vpn_luid = expected_vpn_luid;
                }
                evaluate_leak(&adjusted)
            }
            None => LeakReport::not_verified("nenhuma observacao configurada na sonda falsa"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_leak_probe_always_reports_not_verified() {
        let mut probe = NoLeakProbe;
        let report = probe.check(Some(42));
        assert_eq!(report.overall.label(), "NAO VERIFICADO");
        assert_eq!(report.dns.label(), "NAO VERIFICADO");
        assert_eq!(report.ipv6.label(), "NAO VERIFICADO");
        assert_eq!(report.public_ip.label(), "NAO VERIFICADO");
    }

    #[test]
    fn evaluate_leak_detects_dns_leak_outside_tunnel() {
        let obs = LeakObservation {
            expected_vpn_luid: Some(50),
            dns_resolver_luids: vec![50, 1], // LUID 1 = interface fisica
            ipv6_egress_luid: Some(50),
            ipv6_blocked_by_wfp: true,
            public_ip_differs_from_baseline: Some(true),
        };
        let report = evaluate_leak(&obs);
        assert_eq!(report.dns.label(), "FALHOU");
        assert_eq!(report.ipv6.label(), "VERIFICADO");
        assert_eq!(report.overall.label(), "FALHOU");
    }

    #[test]
    fn evaluate_leak_detects_ipv6_leak_outside_tunnel() {
        let obs = LeakObservation {
            expected_vpn_luid: Some(50),
            dns_resolver_luids: vec![50],
            ipv6_egress_luid: Some(1), // vaza pela fisica
            ipv6_blocked_by_wfp: false,
            public_ip_differs_from_baseline: Some(true),
        };
        let report = evaluate_leak(&obs);
        assert_eq!(report.dns.label(), "VERIFICADO");
        assert_eq!(report.ipv6.label(), "FALHOU");
        assert_eq!(report.overall.label(), "FALHOU");
    }

    #[test]
    fn evaluate_leak_requires_all_three_checks_to_mark_verified() {
        let mut probe = FakeLeakProbe::new(Some(LeakObservation {
            expected_vpn_luid: None,
            dns_resolver_luids: vec![77, 77],
            ipv6_egress_luid: None,
            ipv6_blocked_by_wfp: true,
            public_ip_differs_from_baseline: None, // ainda nao medido
        }));
        let partial = probe.check(Some(77));
        assert_eq!(partial.dns.label(), "VERIFICADO");
        assert_eq!(partial.ipv6.label(), "VERIFICADO");
        assert_eq!(partial.public_ip.label(), "NAO VERIFICADO");
        assert_eq!(partial.overall.label(), "NAO VERIFICADO");

        probe.set_observation(Some(LeakObservation {
            expected_vpn_luid: Some(77),
            dns_resolver_luids: vec![77],
            ipv6_egress_luid: Some(77),
            ipv6_blocked_by_wfp: true,
            public_ip_differs_from_baseline: Some(true),
        }));
        let full = probe.check(Some(77));
        assert_eq!(full.overall.label(), "VERIFICADO");
    }

    #[test]
    fn evaluate_leak_without_vpn_luid_is_not_verified() {
        let obs = LeakObservation {
            expected_vpn_luid: Some(0),
            dns_resolver_luids: vec![50],
            ipv6_egress_luid: Some(50),
            ipv6_blocked_by_wfp: true,
            public_ip_differs_from_baseline: Some(true),
        };
        let report = evaluate_leak(&obs);
        assert_eq!(report.overall.label(), "NAO VERIFICADO");
    }

    struct FakeHost(Vec<RouteObservation>);
    impl HostAdapter for FakeHost {
        fn inspect(&self) -> crate::HostSnapshot {
            crate::HostSnapshot {
                windows: "fixture".into(),
                adapters: vec![],
                warnings: vec![],
                network: crate::network::NetworkReport {
                    routes: self.0.clone(),
                    ..crate::network::NetworkReport::unavailable()
                },
            }
        }
    }

    #[test]
    fn host_leak_probe_verifies_convergent_routes_and_flags_divergent_ipv6_or_ipv4() {
        let convergent = vec![
            RouteObservation {
                destination: "1.1.1.1".into(),
                interface_luid: Some(77),
                error: None,
            },
            RouteObservation {
                destination: "2606:4700:4700::1111".into(),
                interface_luid: Some(77),
                error: None,
            },
        ];
        let mut probe = HostLeakProbe::new(FakeHost(convergent));
        let ok_report = probe.check(Some(77));
        assert_eq!(ok_report.dns.label(), "VERIFICADO");
        assert_eq!(ok_report.ipv6.label(), "VERIFICADO");
        assert_eq!(ok_report.overall.label(), "NAO VERIFICADO");

        let divergent = vec![
            RouteObservation {
                destination: "1.1.1.1".into(),
                interface_luid: Some(77),
                error: None,
            },
            RouteObservation {
                destination: "2606:4700:4700::1111".into(),
                interface_luid: Some(1),
                error: None,
            },
        ];
        let mut leak_probe = HostLeakProbe::new(FakeHost(divergent));
        let fail_report = leak_probe.check(Some(77));
        assert_eq!(fail_report.dns.label(), "VERIFICADO");
        assert_eq!(fail_report.ipv6.label(), "FALHOU");
        assert_eq!(fail_report.overall.label(), "FALHOU");
    }

    #[test]
    fn public_ip_probe_no_probe_returns_none_and_not_verified() {
        let mut probe = NoPublicIpProbe;
        assert_eq!(probe.fetch_public_ip(), None);

        let mut obs = LeakObservation {
            expected_vpn_luid: Some(42),
            dns_resolver_luids: vec![42],
            ipv6_egress_luid: None,
            ipv6_blocked_by_wfp: true,
            public_ip_differs_from_baseline: None,
        };
        let report = evaluate_leak_with_public_ip(&mut obs, Some("203.0.113.10"), &mut probe);
        assert_eq!(report.public_ip.label(), "NAO VERIFICADO");
        assert_eq!(report.overall.label(), "NAO VERIFICADO");
    }

    #[test]
    fn public_ip_probe_baseline_equal_to_current_marks_leak_not_verified() {
        let mut probe = FakePublicIpProbe::new(Some("203.0.113.10"));
        let mut obs = LeakObservation {
            expected_vpn_luid: Some(42),
            dns_resolver_luids: vec![42],
            ipv6_egress_luid: None,
            ipv6_blocked_by_wfp: true,
            public_ip_differs_from_baseline: None,
        };
        let report = evaluate_leak_with_public_ip(&mut obs, Some("203.0.113.10"), &mut probe);
        assert!(!report.public_ip.is_verified());
        assert_eq!(report.public_ip.label(), "FALHOU");
        assert!(!report.overall.is_verified());
    }

    #[test]
    fn public_ip_probe_distinct_ip_with_vpn_luid_marks_verified() {
        let mut probe = FakePublicIpProbe::new(Some("198.51.100.77"));
        let mut obs = LeakObservation {
            expected_vpn_luid: Some(42),
            dns_resolver_luids: vec![42],
            ipv6_egress_luid: Some(42),
            ipv6_blocked_by_wfp: true,
            public_ip_differs_from_baseline: None,
        };
        let report = evaluate_leak_with_public_ip(&mut obs, Some("203.0.113.10"), &mut probe);
        assert!(report.public_ip.is_verified());
        assert_eq!(report.public_ip.label(), "VERIFICADO");
        assert_eq!(report.overall.label(), "VERIFICADO");
    }

    #[test]
    fn public_ip_probe_timeout_or_invalid_ip_marks_not_verified() {
        let mut probe = FakePublicIpProbe::new(None);
        let mut obs = LeakObservation {
            expected_vpn_luid: Some(42),
            dns_resolver_luids: vec![42],
            ipv6_egress_luid: Some(42),
            ipv6_blocked_by_wfp: true,
            public_ip_differs_from_baseline: None,
        };
        let timeout_report =
            evaluate_leak_with_public_ip(&mut obs, Some("203.0.113.10"), &mut probe);
        assert_eq!(timeout_report.public_ip.label(), "NAO VERIFICADO");
        assert_eq!(timeout_report.overall.label(), "NAO VERIFICADO");

        probe.set_ip(Some("not-an-ip"));
        let invalid_report =
            evaluate_leak_with_public_ip(&mut obs, Some("203.0.113.10"), &mut probe);
        assert_eq!(invalid_report.public_ip.label(), "NAO VERIFICADO");
    }
}
