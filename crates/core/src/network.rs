//! Evidence from local routing is diagnostic, never proof of encryption or a leak test.
use crate::AdapterInfo;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    Physical,
    Virtual,
    Tunnel,
    Ppp,
    Unknown,
}
impl InterfaceKind {
    pub fn candidate(self) -> bool {
        matches!(self, Self::Virtual | Self::Tunnel | Self::Ppp)
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Physical => "fisica",
            Self::Virtual => "virtual (VPN nao comprovada)",
            Self::Tunnel => "tunel (criptografia nao comprovada)",
            Self::Ppp => "PPP (VPN nao comprovada)",
            Self::Unknown => "tipo desconhecido",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteObservation {
    pub destination: String,
    pub interface_luid: Option<u64>,
    pub error: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteAssessment {
    Unknown,
    PhysicalEgress,
    VirtualEgress,
    MixedEgress,
    Partial,
}
impl RouteAssessment {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "rotas inconclusivas",
            Self::PhysicalEgress => "rotas fisicas; VPN nao comprovada",
            Self::VirtualEgress => "rotas virtuais; VPN nao comprovada",
            Self::MixedEgress => "ATENCAO: saidas diferentes nas amostras",
            Self::Partial => "rotas parciais; IPv4/IPv6 nao confirmados",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkReport {
    pub assessment: RouteAssessment,
    pub routes: Vec<RouteObservation>,
    pub candidate_luids: Vec<u64>,
    pub ras_active_connections: Option<u32>,
    pub ras_query_error: Option<u32>,
    pub leak_test_performed: bool,
}

impl NetworkReport {
    pub fn unavailable() -> Self {
        Self {
            assessment: RouteAssessment::Unknown,
            routes: vec![],
            candidate_luids: vec![],
            ras_active_connections: None,
            ras_query_error: None,
            leak_test_performed: false,
        }
    }

    pub fn with_ras_result(mut self, result: Result<u32, u32>) -> Self {
        match result {
            Ok(count) => self.ras_active_connections = Some(count),
            Err(code) => self.ras_query_error = Some(code),
        }
        self
    }
}

pub fn ipv4_only_tunnel_luid(adapters: &[AdapterInfo], routes: &[RouteObservation]) -> Option<u64> {
    if routes.len() != 4 {
        return None;
    }
    let ipv4_ok = routes[..2]
        .iter()
        .all(|r| r.error.is_none() && r.interface_luid.is_some());
    let ipv6_unrouted = routes[2..]
        .iter()
        .all(|r| r.interface_luid.is_none() && matches!(r.error, Some(1231 | 1168)));
    if !ipv4_ok || !ipv6_unrouted {
        return None;
    }
    let luid = routes[0].interface_luid?;
    if routes[1].interface_luid != Some(luid) || luid == 0 {
        return None;
    }
    adapters
        .iter()
        .find(|a| a.luid == luid && a.up && a.kind.candidate())
        .map(|a| a.luid)
}

pub fn assess(adapters: &[AdapterInfo], routes: Vec<RouteObservation>) -> NetworkReport {
    let mut known = Vec::new();
    let mut incomplete = routes.len() != 4;
    for route in &routes {
        let found = route
            .interface_luid
            .and_then(|luid| adapters.iter().find(|a| a.luid == luid && a.up));
        match found {
            Some(a) if route.error.is_none() && a.kind != InterfaceKind::Unknown => known.push(a),
            _ => incomplete = true,
        }
    }
    let mut candidates: Vec<_> = known
        .iter()
        .filter(|a| a.kind.candidate())
        .map(|a| a.luid)
        .collect();
    candidates.sort_unstable();
    candidates.dedup();
    let mut egress: Vec<_> = known.iter().map(|a| a.luid).collect();
    egress.sort_unstable();
    egress.dedup();
    let ipv4_tunnel = ipv4_only_tunnel_luid(adapters, &routes);
    let assessment = if egress.len() > 1 {
        RouteAssessment::MixedEgress
    } else if known.is_empty() {
        RouteAssessment::Unknown
    } else if ipv4_tunnel.is_some() {
        RouteAssessment::VirtualEgress
    } else if incomplete {
        RouteAssessment::Partial
    } else if candidates.is_empty() {
        RouteAssessment::PhysicalEgress
    } else {
        RouteAssessment::VirtualEgress
    };
    NetworkReport {
        assessment,
        routes,
        candidate_luids: candidates,
        ras_active_connections: None,
        ras_query_error: None,
        leak_test_performed: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn adapter(luid: u64, kind: InterfaceKind) -> AdapterInfo {
        AdapterInfo {
            name: "Proton VPN (nome arbitrario)".into(),
            up: true,
            index: luid as u32,
            luid,
            kind,
        }
    }
    fn routes(ids: &[Option<u64>]) -> Vec<RouteObservation> {
        ids.iter()
            .enumerate()
            .map(|(i, &id)| RouteObservation {
                destination: format!("fixture-{i}"),
                interface_luid: id,
                error: id.is_none().then_some(1168),
            })
            .collect()
    }
    #[test]
    fn names_do_not_prove_a_vpn() {
        let report = assess(
            &[adapter(1, InterfaceKind::Physical)],
            routes(&[Some(1); 4]),
        );
        assert_eq!(report.assessment, RouteAssessment::PhysicalEgress);
        assert!(report.candidate_luids.is_empty());
        assert!(!report.leak_test_performed);
    }
    #[test]
    fn detects_mixed_ipv4_ipv6_egress() {
        let report = assess(
            &[
                adapter(1, InterfaceKind::Virtual),
                adapter(2, InterfaceKind::Physical),
            ],
            routes(&[Some(1), Some(1), Some(2), Some(2)]),
        );
        assert_eq!(report.assessment, RouteAssessment::MixedEgress);
        assert_eq!(report.candidate_luids, [1]);
    }
    #[test]
    fn ipv4_only_tunnel_with_unrouted_ipv6_is_virtual_egress_candidate() {
        let report = assess(
            &[adapter(1, InterfaceKind::Tunnel)],
            routes(&[Some(1), Some(1), None, None]),
        );
        assert_eq!(report.assessment, RouteAssessment::VirtualEgress);
        assert_eq!(report.candidate_luids, [1]);
        assert!(!report.leak_test_performed);
    }
    #[test]
    fn disconnected_or_stale_luid_is_unknown() {
        let mut a = adapter(1, InterfaceKind::Virtual);
        a.up = false;
        assert_eq!(
            assess(&[a], routes(&[Some(1); 4])).assessment,
            RouteAssessment::Unknown
        );
        assert_eq!(
            assess(&[], routes(&[Some(99); 4])).assessment,
            RouteAssessment::Unknown
        );
    }
    #[test]
    fn virtual_routes_are_only_candidates() {
        let report = assess(
            &[adapter(42, InterfaceKind::Virtual)],
            routes(&[Some(42); 4]),
        );
        assert_eq!(report.assessment, RouteAssessment::VirtualEgress);
        assert_eq!(report.candidate_luids, [42]);
        assert!(!report.leak_test_performed);
    }

    #[test]
    fn ras_detection_is_reported_as_evidence_not_verification() {
        let report = assess(&[], routes(&[None; 4])).with_ras_result(Ok(1));
        assert_eq!(report.ras_active_connections, Some(1));
        assert!(!report.leak_test_performed);
        assert_eq!(report.assessment, RouteAssessment::Unknown);
    }
}
