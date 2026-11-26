//! Read-only discovery for Windows RAS connections and IP Helper route-based VPN probe (E4).
//! Third-party VPNs are reported only through their route-selected tunnel interfaces.
use crate::WindowsAdapter;
use ketamin_core::{
    vpn::{classify, VpnProbe, VpnReading},
    HostAdapter,
};
use std::mem::size_of;
use windows_sys::Win32::NetworkManagement::Rras::{RasEnumConnectionsW, RASCONNW};

/// Sonda real de VPN (somente leitura) usando Windows IP Helper (`GetIfTable2`, `GetBestRoute2`)
/// e `RasEnumConnectionsW` via `WindowsAdapter`, delegando a classificacao pura para
/// `ketamin_core::vpn::classify`.
#[derive(Debug, Default, Clone, Copy)]
pub struct IpHelperVpnProbe;

impl IpHelperVpnProbe {
    pub fn new() -> Self {
        Self
    }

    /// Consulta somente-leitura completa: devolve a leitura (`Connected` ou `Disconnected`),
    /// o motivo da classificacao e a contagem de conexoes RAS ativas do Windows.
    pub fn inspect_with_reason(&self) -> (VpnReading, &'static str, Option<u32>) {
        let host = WindowsAdapter.inspect();
        let (reading, reason) = classify(&host.adapters, &host.network.routes);
        (reading, reason, host.network.ras_active_connections)
    }
}

impl VpnProbe for IpHelperVpnProbe {
    fn read(&mut self) -> VpnReading {
        self.inspect_with_reason().0
    }
}

/// Sonda somente-leitura do Raio-X (rotas IPv4/IPv6) usando IP Helper via `WindowsAdapter`.
#[derive(Debug, Default, Clone, Copy)]
pub struct IpHelperLeakProbe;

impl IpHelperLeakProbe {
    pub fn new() -> Self {
        Self
    }
}

impl ketamin_core::leak::LeakProbe for IpHelperLeakProbe {
    fn check(&mut self, expected_vpn_luid: Option<u64>) -> ketamin_core::leak::LeakReport {
        ketamin_core::leak::HostLeakProbe::new(WindowsAdapter).check(expected_vpn_luid)
    }
}

/// Returns the active Windows RAS connection count, or the native error code.
/// A bounded, fixed buffer avoids unbounded allocation from an OS response.
pub(crate) fn ras_active_connections() -> Result<u32, u32> {
    const MAX_CONNECTIONS: usize = 64;
    let mut entries = vec![unsafe { std::mem::zeroed::<RASCONNW>() }; MAX_CONNECTIONS];
    for entry in &mut entries {
        entry.dwSize = size_of::<RASCONNW>() as u32;
    }
    let mut bytes = (size_of::<RASCONNW>() * MAX_CONNECTIONS) as u32;
    let mut count = 0u32;
    let result = unsafe { RasEnumConnectionsW(entries.as_mut_ptr(), &mut bytes, &mut count) };
    if result == 0 {
        Ok(count.min(MAX_CONNECTIONS as u32))
    } else {
        Err(result)
    }
}
