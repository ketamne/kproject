//! Sonda de VPN do servico (E3/E4). Reexporta os tipos puros de `ketamin_core::vpn` e fornece
//! `NoRealProbe` (fallback sem sonda) e `FakeVpnProbe` (para testes unitarios).
pub use ketamin_core::vpn::{ classify, HostVpnProbe, VpnProbe, VpnReading };

/// Sonda que nunca consulta o sistema e sempre devolve `NoProbe` (usada em autotestes isolados).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoRealProbe;
impl VpnProbe for NoRealProbe {
    fn read(&mut self) -> VpnReading {
        VpnReading::NoProbe
    }
}

#[cfg(test)]
pub use fake::FakeVpnProbe;

#[cfg(test)]
mod fake {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Sonda falsa so para testes: o teste muda a leitura por um `FakeVpnProbe` clonado.
    #[derive(Debug, Clone)]
    pub struct FakeVpnProbe(Arc<Mutex<VpnReading>>);
    impl FakeVpnProbe {
        pub fn new(reading: VpnReading) -> Self {
            Self(Arc::new(Mutex::new(reading)))
        }
        pub fn set(&self, reading: VpnReading) {
            *self.0.lock().unwrap() = reading;
        }
    }
    impl VpnProbe for FakeVpnProbe {
        fn read(&mut self) -> VpnReading {
            self.0.lock().unwrap().clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ketamin_core::snapshot::VpnView;

    #[test]
    fn no_real_probe_never_claims_a_vpn() {
        assert_eq!(NoRealProbe.read(), VpnReading::NoProbe);
        assert_eq!(NoRealProbe.read().view(), VpnView::NoRealProbe);
    }
}
