use ketamin_core::{HostAdapter, HostSnapshot};
#[cfg(windows)]
pub mod brand;
#[cfg(windows)]
pub mod browser;
pub mod hygiene;
#[cfg(windows)]
pub mod leak;
#[cfg(windows)]
pub mod network;
pub mod tor;
#[cfg(windows)]
pub mod vpn;
#[cfg(windows)]
pub mod watch;
#[cfg(windows)]
pub mod wfp;
pub mod wfp_backend;
#[cfg(windows)]
pub mod wfp_write;
pub struct WindowsAdapter;
impl HostAdapter for WindowsAdapter {
    fn inspect(&self) -> HostSnapshot {
        #[cfg(windows)]
        {
            native::inspect()
        }
        #[cfg(not(windows))]
        {
            HostSnapshot {
                windows: "Windows requerido".into(),
                adapters: vec![],
                warnings: vec!["Plataforma nao suportada".into()],
                network: ketamin_core::network::NetworkReport::unavailable(),
            }
        }
    }
}

#[cfg(windows)]
mod native {
    use ketamin_core::{plain, AdapterInfo, HostSnapshot};
    use std::ptr::null_mut;
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2},
        System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ},
    };
    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }
    fn registry(name: &str) -> Option<String> {
        let key = wide("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
        let name = wide(name);
        let mut buffer = [0u16; 256];
        let mut size = std::mem::size_of_val(&buffer) as u32;
        // Fixed-size output and a read-only registry query; no caller-controlled paths.
        let result = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if result != 0 {
            return None;
        }
        let end = buffer.iter().position(|&v| v == 0).unwrap_or(buffer.len());
        Some(plain(&String::from_utf16_lossy(&buffer[..end])))
    }
    pub fn inspect() -> HostSnapshot {
        let mut warnings = vec!["Adaptador ativo nao comprova VPN ou trafego protegido.".into()];
        let edition = registry("EditionID").unwrap_or_else(|| "edicao indisponivel".into());
        let build = registry("CurrentBuildNumber").unwrap_or_else(|| "?".into());
        let display = registry("DisplayVersion").unwrap_or_else(|| "?".into());
        let family = match build.parse::<u32>() {
            Ok(n) if n >= 22000 => "Windows 11",
            Ok(_) => "Windows 10",
            Err(_) => "Windows (versao indisponivel)",
        };
        let mut adapters = Vec::new();
        let mut table: *mut MIB_IF_TABLE2 = null_mut();
        // GetIfTable2 owns the returned allocation until FreeMibTable.
        let result = unsafe { GetIfTable2(&mut table) };
        if result == 0 && !table.is_null() {
            unsafe {
                let count = (*table).NumEntries as usize;
                let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
                for row in rows
                    .iter()
                    .filter(|r| r.Type != 24 && r.InterfaceAndOperStatusFlags._bitfield & 2 == 0)
                {
                    let end = row
                        .Alias
                        .iter()
                        .position(|&v| v == 0)
                        .unwrap_or(row.Alias.len());
                    adapters.push(AdapterInfo {
                        name: plain(&String::from_utf16_lossy(&row.Alias[..end]))
                            .chars()
                            .take(32)
                            .collect(),
                        up: row.OperStatus == 1,
                        index: row.InterfaceIndex,
                        luid: row.InterfaceLuid.Value,
                        kind: super::network::interface_kind(
                            row.Type,
                            row.InterfaceAndOperStatusFlags._bitfield & 1 != 0,
                        ),
                    });
                }
                FreeMibTable(table.cast());
            }
        } else {
            warnings.push("Interfaces de rede indisponiveis nesta consulta.".into());
        }
        let network = ketamin_core::network::assess(&adapters, super::network::routes())
            .with_ras_result(super::vpn::ras_active_connections());
        adapters.sort_by_key(|a| {
            (
                !network
                    .routes
                    .iter()
                    .any(|r| r.interface_luid == Some(a.luid)),
                !a.up,
                a.index,
            )
        });
        if adapters.len() > 16 {
            warnings
                .push("Lista limitada a 16 interfaces; rotas analisadas antes do limite.".into());
            adapters.truncate(16);
        }
        HostSnapshot {
            windows: plain(&format!("{family} {edition} {display} (build {build})")),
            adapters,
            warnings,
            network,
        }
    }
}
