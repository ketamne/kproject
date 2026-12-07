//! Sonda de VPN (somente leitura) e classificacao pura de adaptadores e rotas.
//!
//! `Connected` significa EVIDENCIA DE ROTA: exatamente uma interface candidata (virtual, tunel
//! ou PPP) concentra as rotas de amostra IPv4/IPv6 (ou IPv4 quando IPv6 nao possui rota ativa).
//! Nao prova VPN, criptografia nem ausencia de vazamento; isso depende do `LeakProbe` (ver `leak.rs`).
use crate::{
    network::{assess, ipv4_only_tunnel_luid, RouteAssessment, RouteObservation},
    plain,
    snapshot::VpnView,
    AdapterInfo, HostAdapter,
};

/// Leitura da sonda. `NoProbe` significa "nao sei", nunca "conectada".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VpnReading {
    NoProbe,
    Disconnected,
    Connected { luid: u64, name: String },
}

impl VpnReading {
    /// LUID que o kill switch pode permitir. Qualquer coisa que nao seja `Connected` e `None`.
    pub fn luid(&self) -> Option<u64> {
        match self {
            Self::Connected { luid, .. } if *luid != 0 => Some(*luid),
            _ => None,
        }
    }

    pub fn view(&self) -> VpnView {
        match self {
            Self::NoProbe => VpnView::NoRealProbe,
            // LUID zero e invalido para o WFP: nao e VPN.
            Self::Connected { luid: 0, .. } | Self::Disconnected => VpnView::Disconnected,
            Self::Connected { luid, name } => VpnView::Connected {
                name: plain(name),
                luid: *luid,
            },
        }
    }
}

pub trait VpnProbe {
    fn read(&mut self) -> VpnReading;
}

/// Decide a leitura e devolve o motivo (texto honesto, sem numeros de demonstracao).
pub fn classify(
    adapters: &[AdapterInfo],
    routes: &[RouteObservation],
) -> (VpnReading, &'static str) {
    let no = |reason| (VpnReading::Disconnected, reason);
    let report = assess(adapters, routes.to_vec());
    if report.routes.len() != 4 {
        return no("amostras de rota incompletas");
    }
    match report.assessment {
        RouteAssessment::VirtualEgress => {}
        RouteAssessment::MixedEgress => return no("saidas diferentes entre IPv4 e IPv6"),
        RouteAssessment::Partial => return no("rotas parciais; IPv4/IPv6 nao confirmados"),
        RouteAssessment::PhysicalEgress => return no("saida por interface fisica"),
        RouteAssessment::Unknown => return no("rotas inconclusivas"),
    }
    let [luid] = report.candidate_luids[..] else {
        return no("tunel ambiguo ou ausente");
    };
    if luid == 0 {
        return no("LUID invalido");
    }
    let full_match = routes
        .iter()
        .all(|r| r.error.is_none() && r.interface_luid == Some(luid));
    let ipv4_only = ipv4_only_tunnel_luid(adapters, routes) == Some(luid);
    if !full_match && !ipv4_only {
        return no("rotas divergentes");
    }
    let Some(adapter) = adapters
        .iter()
        .find(|a| a.luid == luid && a.up && a.kind.candidate())
    else {
        return no("adaptador candidato ausente");
    };
    let name = plain(&adapter.name);
    let name = if name.trim().is_empty() {
        "(adaptador sem nome)".to_string()
    } else {
        name
    };
    let reason = if ipv4_only {
        "uma interface candidata concentra as rotas IPv4 (IPv6 sem rota); VPN NAO comprovada"
    } else {
        "uma interface candidata concentra as 4 rotas de amostra; VPN NAO comprovada"
    };
    (VpnReading::Connected { luid, name }, reason)
}

/// Sonda real: le adaptadores e rotas de um `HostAdapter` (no Windows, o IP Helper, so leitura).
pub struct HostVpnProbe<H: HostAdapter> {
    host: H,
}
impl<H: HostAdapter> HostVpnProbe<H> {
    pub fn new(host: H) -> Self {
        Self { host }
    }
}
impl<H: HostAdapter> VpnProbe for HostVpnProbe<H> {
    fn read(&mut self) -> VpnReading {
        let snapshot = self.host.inspect();
        classify(&snapshot.adapters, &snapshot.network.routes).0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        network::{InterfaceKind, NetworkReport},
        HostSnapshot,
    };

    fn adapter(luid: u64, kind: InterfaceKind, up: bool, name: &str) -> AdapterInfo {
        AdapterInfo {
            name: name.into(),
            up,
            index: luid as u32,
            luid,
            kind,
        }
    }
    fn routes(ids: &[Option<u64>]) -> Vec<RouteObservation> {
        ids.iter()
            .enumerate()
            .map(|(i, &id)| RouteObservation {
                destination: format!("amostra-{i}"),
                interface_luid: id,
                error: id.is_none().then_some(1168),
            })
            .collect()
    }
    fn is_connected(r: &(VpnReading, &str)) -> bool {
        matches!(r.0, VpnReading::Connected { .. })
    }

    #[test]
    fn table_of_adapter_and_route_situations() {
        use InterfaceKind::*;
        let tun = |l| adapter(l, Tunnel, true, "tun");
        let phys = adapter(1, Physical, true, "eth");
        let cases: Vec<(&str, Vec<AdapterInfo>, Vec<RouteObservation>, bool)> = vec![
            ("nenhum adaptador", vec![], routes(&[Some(5); 4]), false),
            (
                "so fisico",
                vec![phys.clone()],
                routes(&[Some(1); 4]),
                false,
            ),
            (
                "um tunel com as 4 rotas",
                vec![phys.clone(), tun(5)],
                routes(&[Some(5); 4]),
                true,
            ),
            (
                "varios tuneis, rotas divididas",
                vec![tun(5), tun(6)],
                routes(&[Some(5), Some(5), Some(6), Some(6)]),
                false,
            ),
            (
                "varios tuneis, so um usado",
                vec![tun(5), tun(6)],
                routes(&[Some(5); 4]),
                true,
            ),
            (
                "IPv6 diverge para a interface fisica",
                vec![phys.clone(), tun(5)],
                routes(&[Some(5), Some(5), Some(1), Some(1)]),
                false,
            ),
            (
                "tunel IPv4-only com IPv6 sem rota",
                vec![tun(5)],
                routes(&[Some(5), Some(5), None, None]),
                true,
            ),
            (
                "uma rota IPv4 falha",
                vec![tun(5)],
                routes(&[Some(5), None, None, None]),
                false,
            ),
            (
                "erro em todas as rotas",
                vec![tun(5)],
                routes(&[None; 4]),
                false,
            ),
            ("LUID zero", vec![tun(0)], routes(&[Some(0); 4]), false),
            (
                "tunel desativado",
                vec![adapter(5, Tunnel, false, "tun")],
                routes(&[Some(5); 4]),
                false,
            ),
            ("so 3 rotas", vec![tun(5)], routes(&[Some(5); 3]), false),
            ("5 rotas", vec![tun(5)], routes(&[Some(5); 5]), false),
            (
                "tipo desconhecido",
                vec![adapter(5, Unknown, true, "x")],
                routes(&[Some(5); 4]),
                false,
            ),
            (
                "PPP conta como candidato",
                vec![adapter(7, Ppp, true, "ppp")],
                routes(&[Some(7); 4]),
                true,
            ),
            (
                "virtual (nao hardware) conta como candidato",
                vec![adapter(8, Virtual, true, "v")],
                routes(&[Some(8); 4]),
                true,
            ),
        ];
        for (description, adapters, routes, expected) in cases {
            let result = classify(&adapters, &routes);
            assert_eq!(is_connected(&result), expected, "{description}: {result:?}");
            assert!(!result.1.is_empty());
        }
    }

    #[test]
    fn connected_carries_the_windows_adapter_name_not_a_brand_list() {
        let (reading, reason) = classify(
            &[adapter(
                5,
                InterfaceKind::Tunnel,
                true,
                "Qualquer Nome\u{1b}[31m",
            )],
            &routes(&[Some(5); 4]),
        );
        assert_eq!(
            reading,
            VpnReading::Connected {
                luid: 5,
                name: "Qualquer Nome[31m".into()
            }
        );
        assert!(reason.contains("NAO comprovada"));
        let (nameless, _) = classify(
            &[adapter(5, InterfaceKind::Tunnel, true, "")],
            &routes(&[Some(5); 4]),
        );
        assert_eq!(
            nameless,
            VpnReading::Connected {
                luid: 5,
                name: "(adaptador sem nome)".into()
            }
        );
    }

    #[test]
    fn only_a_connected_reading_yields_a_luid() {
        assert_eq!(VpnReading::NoProbe.luid(), None);
        assert_eq!(VpnReading::Disconnected.luid(), None);
        let zero = VpnReading::Connected {
            luid: 0,
            name: "x".into(),
        };
        assert_eq!(zero.luid(), None);
        assert_eq!(zero.view(), VpnView::Disconnected);
        assert_eq!(VpnReading::NoProbe.view(), VpnView::NoRealProbe);
        assert_eq!(
            VpnReading::Connected {
                luid: 9,
                name: "v".into()
            }
            .luid(),
            Some(9)
        );
    }

    struct FakeHost(Vec<AdapterInfo>, Vec<RouteObservation>);
    impl HostAdapter for FakeHost {
        fn inspect(&self) -> HostSnapshot {
            HostSnapshot {
                windows: "fixture".into(),
                adapters: self.0.clone(),
                warnings: vec![],
                network: NetworkReport {
                    routes: self.1.clone(),
                    ..NetworkReport::unavailable()
                },
            }
        }
    }

    #[test]
    fn host_probe_recomputes_from_adapters_and_routes() {
        let mut up = HostVpnProbe::new(FakeHost(
            vec![adapter(5, InterfaceKind::Tunnel, true, "tun")],
            routes(&[Some(5); 4]),
        ));
        assert_eq!(
            up.read(),
            VpnReading::Connected {
                luid: 5,
                name: "tun".into()
            }
        );
        let mut down = HostVpnProbe::new(FakeHost(vec![], vec![]));
        assert_eq!(down.read(), VpnReading::Disconnected);
    }
}
