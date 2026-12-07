//! Estado unico e serializavel que a interface vai consumir (E5).
//!
//! Regra de honestidade: nenhum campo pode afirmar protecao que nao foi medida. Tudo que ainda
//! nao existe fica como `Feature::NotImplemented`; o servico NUNCA emite `Verified` nesta versao.
//! Este modulo e puro: nao toca no Windows e nao contem numeros ou textos de demonstracao.
use crate::killswitch::State;
use serde::{Deserialize, Serialize};

/// Estado de um recurso que ainda nao tem implementacao real.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Feature {
    /// Recurso inexistente nesta versao. E o unico valor que o servico emite hoje.
    NotImplemented,
    /// Existe, mas nenhuma verificacao foi feita.
    NotVerified,
    /// Verificado por teste real (reservado; ninguem produz este valor ainda).
    Verified,
    /// A verificacao foi feita e falhou.
    Failed,
}

/// O que a sonda de VPN enxerga.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum VpnView {
    /// Nao existe sonda real: nao se sabe se ha VPN. Nunca significa "conectada".
    NoRealProbe,
    Disconnected,
    Connected {
        name: String,
        luid: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchView {
    Inactive,
    /// Bloqueio ativo e permissao da VPN presente (no MODELO; a BFE real nao foi verificada).
    Armed,
    /// Bloqueio ativo sem permissao da VPN.
    Blocking,
    /// Falha ao aplicar ou desfazer; ver `kill_switch_note`.
    Failed,
}
impl From<State> for KillSwitchView {
    fn from(state: State) -> Self {
        match state {
            State::Off => Self::Inactive,
            State::Armed { .. } => Self::Armed,
            State::Blocking => Self::Blocking,
            State::Failed => Self::Failed,
        }
    }
}

fn default_not_implemented() -> Feature {
    Feature::NotImplemented
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    /// Sobe a cada mudanca de conteudo. Permite a UI descartar leituras antigas.
    pub generation: u64,
    pub vpn: VpnView,
    #[serde(default = "default_not_implemented")]
    pub vpn_ip: Feature,
    pub kill_switch: KillSwitchView,
    /// `/panico` ativo: a VPN voltar NAO rearma o kill switch; so `Undo` sai deste estado.
    pub panic_hold: bool,
    /// Texto honesto sobre o que o estado significa (descreve o modelo, nao a BFE).
    pub kill_switch_note: String,
    pub filters_in_model: usize,
    pub tor: Feature,
    pub firefox: Feature,
    pub fingerprint: Feature,
    pub telemetria: Feature,
    pub rastros: Feature,
}

impl StatusSnapshot {
    /// Estado inicial: tudo inativo, sem sonda real e nada implementado.
    pub fn initial() -> Self {
        Self {
            generation: 0,
            vpn: VpnView::NoRealProbe,
            vpn_ip: Feature::NotImplemented,
            kill_switch: KillSwitchView::Inactive,
            panic_hold: false,
            kill_switch_note: String::new(),
            filters_in_model: 0,
            tor: Feature::NotImplemented,
            firefox: Feature::NotImplemented,
            fingerprint: Feature::NotImplemented,
            telemetria: Feature::NotImplemented,
            rastros: Feature::NotImplemented,
        }
    }

    /// Igualdade ignorando `generation` (usada para decidir se algo mudou).
    pub fn same_content(&self, other: &Self) -> bool {
        let mut a = self.clone();
        a.generation = other.generation;
        a == *other
    }
}

/// Evento emitido quando o estado do kill switch (ou o travamento de panico) muda.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateChange {
    pub generation: u64,
    pub from: KillSwitchView,
    pub to: KillSwitchView,
    pub panic_hold: bool,
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_snapshot_claims_nothing() {
        let s = StatusSnapshot::initial();
        assert_eq!(s.vpn, VpnView::NoRealProbe);
        assert_eq!(s.kill_switch, KillSwitchView::Inactive);
        for f in [s.tor, s.firefox, s.fingerprint, s.telemetria, s.rastros] {
            assert_eq!(f, Feature::NotImplemented);
        }
    }

    #[test]
    fn snapshot_round_trips_and_fits_an_ipc_frame() {
        let mut s = StatusSnapshot::initial();
        s.vpn = VpnView::Connected {
            name: "x".repeat(256),
            luid: u64::MAX,
        };
        s.kill_switch_note = "n".repeat(512);
        let text = serde_json::to_string(&s).unwrap();
        assert!(text.len() < 4096);
        assert_eq!(serde_json::from_str::<StatusSnapshot>(&text).unwrap(), s);
    }

    #[test]
    fn view_maps_every_machine_state() {
        assert_eq!(KillSwitchView::from(State::Off), KillSwitchView::Inactive);
        assert_eq!(
            KillSwitchView::from(State::Armed { luid: 1 }),
            KillSwitchView::Armed
        );
        assert_eq!(
            KillSwitchView::from(State::Blocking),
            KillSwitchView::Blocking
        );
        assert_eq!(KillSwitchView::from(State::Failed), KillSwitchView::Failed);
    }
}
