//! A conservative session state model. It cannot install WFP filters or attest its own inputs.
//! The service must produce evidence from independent Windows checks before using this result.
use crate::network::{NetworkReport, RouteAssessment};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Inactive,
    Unverified,
    Blocked,
    Verified,
}
impl Phase {
    pub fn claims_protection(self) -> bool {
        self == Self::Verified
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Started,
    VpnLost,
    RouteChanged,
    ServiceFault,
    Stopped,
}

#[derive(Debug, Clone, Default)]
pub struct Evidence {
    /// Monotonic inspection generation issued by the service, not supplied by the TUI.
    pub generation: u64,
    pub service_running: bool,
    pub wfp_v4_verified: bool,
    pub wfp_v6_verified: bool,
    pub wfp_persistent: bool,
    pub rollback_ready: bool,
    pub vpn_identity_verified: bool,
    pub vpn_transport_narrowly_allowed: bool,
    pub dns_probe_passed: bool,
    pub ip_probe_passed: bool,
    pub browser_session_bound: bool,
}

#[derive(Debug, Clone)]
pub struct Assessment {
    pub phase: Phase,
    pub blockers: Vec<&'static str>,
}

fn blockers(evidence: &Evidence, route: &NetworkReport) -> Vec<&'static str> {
    let mut found = Vec::new();
    for (valid, explanation) in [
        (
            evidence.generation != 0,
            "evidencia sem geracao verificavel",
        ),
        (evidence.service_running, "servico nao verificado"),
        (evidence.wfp_v4_verified, "filtro WFP IPv4 nao verificado"),
        (evidence.wfp_v6_verified, "filtro WFP IPv6 nao verificado"),
        (
            evidence.wfp_persistent,
            "persistencia antes do login nao verificada",
        ),
        (evidence.rollback_ready, "recuperacao nao preparada"),
        (
            evidence.vpn_identity_verified,
            "identidade do tunel VPN nao verificada",
        ),
        (
            evidence.vpn_transport_narrowly_allowed,
            "excecao do transporte VPN nao verificada",
        ),
        (evidence.dns_probe_passed, "teste de DNS nao aprovado"),
        (evidence.ip_probe_passed, "teste de IP externo nao aprovado"),
        (
            route.leak_test_performed,
            "teste de vazamento de trafego nao executado",
        ),
        (
            evidence.browser_session_bound,
            "navegador nao vinculado a sessao",
        ),
        (
            route.assessment == RouteAssessment::VirtualEgress,
            "rotas IPv4/IPv6 nao convergem no tunel",
        ),
        (route.candidate_luids.len() == 1, "tunel ambiguo ou ausente"),
        (
            route.routes.len() == 4
                && route.routes.iter().all(|r| {
                    r.error.is_none() && r.interface_luid == route.candidate_luids.first().copied()
                }),
            "rotas de amostra incompletas ou divergentes",
        ),
    ] {
        if !valid {
            found.push(explanation);
        }
    }
    found
}

/// No caller may infer fail-closed from a route alone: verified WFP remains a separate gate.
pub fn assess(evidence: &Evidence, route: &NetworkReport) -> Assessment {
    let blockers = blockers(evidence, route);
    let phase = if blockers.is_empty() {
        Phase::Verified
    } else if blocking_filters_verified(evidence) {
        Phase::Blocked
    } else {
        Phase::Unverified
    };
    Assessment { phase, blockers }
}

fn blocking_filters_verified(evidence: &Evidence) -> bool {
    evidence.wfp_v4_verified && evidence.wfp_v6_verified && evidence.wfp_persistent
}

#[derive(Debug, Default)]
pub struct Machine {
    phase: Phase,
    last_generation: u64,
}
impl Default for Phase {
    fn default() -> Self {
        Self::Inactive
    }
}
impl Machine {
    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn transition(
        &mut self,
        change: Change,
        evidence: &Evidence,
        route: &NetworkReport,
    ) -> Assessment {
        let assessment = match change {
            Change::Stopped => Assessment {
                phase: Phase::Inactive,
                blockers: vec![],
            },
            Change::VpnLost | Change::ServiceFault => Assessment {
                phase: if blocking_filters_verified(evidence) {
                    Phase::Blocked
                } else {
                    Phase::Unverified
                },
                blockers: vec!["queda do tunel ou falha do servico exige nova verificacao"],
            },
            Change::Started | Change::RouteChanged
                if evidence.generation <= self.last_generation =>
            {
                Assessment {
                    phase: if blocking_filters_verified(evidence) {
                        Phase::Blocked
                    } else {
                        Phase::Unverified
                    },
                    blockers: vec!["evidencia anterior ao ultimo evento de rede"],
                }
            }
            Change::Started | Change::RouteChanged => assess(evidence, route),
        };
        self.last_generation = self.last_generation.max(evidence.generation);
        self.phase = assessment.phase;
        assessment
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        network::{self, InterfaceKind, RouteObservation},
        AdapterInfo,
    };

    fn coherent_route() -> NetworkReport {
        let adapter = AdapterInfo {
            name: "qualquer nome".into(),
            up: true,
            index: 7,
            luid: 77,
            kind: InterfaceKind::Virtual,
        };
        let routes = (0..4)
            .map(|n| RouteObservation {
                destination: format!("amostra-{n}"),
                interface_luid: Some(77),
                error: None,
            })
            .collect();
        let mut report = network::assess(&[adapter], routes);
        // Synthetic completed leak test; production never sets this from route lookup.
        report.leak_test_performed = true;
        report
    }
    fn full_evidence() -> Evidence {
        Evidence {
            generation: 1,
            service_running: true,
            wfp_v4_verified: true,
            wfp_v6_verified: true,
            wfp_persistent: true,
            rollback_ready: true,
            vpn_identity_verified: true,
            vpn_transport_narrowly_allowed: true,
            dns_probe_passed: true,
            ip_probe_passed: true,
            browser_session_bound: true,
        }
    }
    #[test]
    fn every_gate_is_required_even_with_a_tunnel() {
        let route = coherent_route();
        let checks: [fn(&mut Evidence); 10] = [
            |e| e.service_running = false,
            |e| e.wfp_v4_verified = false,
            |e| e.wfp_v6_verified = false,
            |e| e.wfp_persistent = false,
            |e| e.rollback_ready = false,
            |e| e.vpn_identity_verified = false,
            |e| e.vpn_transport_narrowly_allowed = false,
            |e| e.dns_probe_passed = false,
            |e| e.ip_probe_passed = false,
            |e| e.browser_session_bound = false,
        ];
        for clear in checks {
            let mut evidence = full_evidence();
            clear(&mut evidence);
            assert!(!assess(&evidence, &route).phase.claims_protection());
        }
        assert_eq!(assess(&full_evidence(), &route).phase, Phase::Verified);
        let mut no_leak_test = route;
        no_leak_test.leak_test_performed = false;
        assert!(!assess(&full_evidence(), &no_leak_test)
            .phase
            .claims_protection());
    }
    #[test]
    fn tunnel_loss_immediately_removes_verified_state() {
        let mut machine = Machine::default();
        let evidence = full_evidence();
        let route = coherent_route();
        assert_eq!(
            machine.transition(Change::Started, &evidence, &route).phase,
            Phase::Verified
        );
        assert_eq!(
            machine.transition(Change::VpnLost, &evidence, &route).phase,
            Phase::Blocked
        );
        assert_eq!(
            machine
                .transition(Change::RouteChanged, &Evidence::default(), &route)
                .phase,
            Phase::Unverified
        );
        assert_eq!(
            machine
                .transition(Change::RouteChanged, &evidence, &route)
                .phase,
            Phase::Blocked
        );
        let mut fresh = full_evidence();
        fresh.generation = 2;
        assert_eq!(
            machine
                .transition(Change::RouteChanged, &fresh, &route)
                .phase,
            Phase::Verified
        );
        assert_eq!(
            machine.transition(Change::Stopped, &evidence, &route).phase,
            Phase::Inactive
        );
    }
    #[test]
    fn filters_without_vpn_are_blocked_not_protected() {
        let mut evidence = full_evidence();
        evidence.vpn_identity_verified = false;
        assert_eq!(assess(&evidence, &coherent_route()).phase, Phase::Blocked);
        let mut route = coherent_route();
        route.routes[3].interface_luid = None;
        route.routes[3].error = Some(1231);
        assert!(!assess(&full_evidence(), &route).phase.claims_protection());
    }
}
