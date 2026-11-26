use ketamin_core::network::{InterfaceKind, RouteObservation};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr::null,
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2},
    Networking::WinSock::*,
};

pub(crate) fn interface_kind(interface_type: u32, hardware: bool) -> InterfaceKind {
    match interface_type {
        23 => InterfaceKind::Ppp,
        131 => InterfaceKind::Tunnel,
        _ if hardware => InterfaceKind::Physical,
        6 | 53 => InterfaceKind::Virtual,
        _ => InterfaceKind::Unknown,
    }
}

fn socket_address(ip: IpAddr) -> SOCKADDR_INET {
    // Zero is valid for port, flow info and scope of these global unicast destinations.
    let mut address: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match ip {
        IpAddr::V4(ip) => {
            address.Ipv4.sin_family = AF_INET;
            address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        }
        IpAddr::V6(ip) => {
            address.Ipv6.sin6_family = AF_INET6;
            address.Ipv6.sin6_addr.u.Byte = ip.octets();
        }
    }
    address
}

pub(crate) fn routes() -> Vec<RouteObservation> {
    // These literals are routing samples, not servers contacted by this application.
    // IPv4 samples cover both /1 halves used by some VPN clients.
    let destinations = [
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(208, 67, 222, 222)),
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
    ];
    destinations
        .into_iter()
        .map(|ip| {
            let destination = socket_address(ip);
            let mut route: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
            let mut source: SOCKADDR_INET = unsafe { std::mem::zeroed() };
            // No socket, DNS resolution or packet transmission. Windows chooses a route locally.
            let result = unsafe {
                GetBestRoute2(null(), 0, null(), &destination, 0, &mut route, &mut source)
            };
            RouteObservation {
                destination: ip.to_string(),
                interface_luid: if result == 0 {
                    Some(unsafe { route.InterfaceLuid.Value })
                } else {
                    None
                },
                error: (result != 0).then_some(result),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_bytes_are_in_network_order() {
        let v4 = socket_address("208.67.222.222".parse().unwrap());
        assert_eq!(
            unsafe { v4.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes(),
            [208, 67, 222, 222]
        );
        let ip: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let v6 = socket_address(IpAddr::V6(ip));
        assert_eq!(unsafe { v6.Ipv6.sin6_addr.u.Byte }, ip.octets());
    }
    #[test]
    fn virtual_ethernet_is_not_assumed_physical() {
        assert_eq!(interface_kind(6, false), InterfaceKind::Virtual);
        assert_eq!(interface_kind(6, true), InterfaceKind::Physical);
        assert_eq!(interface_kind(999, false), InterfaceKind::Unknown);
    }
}
