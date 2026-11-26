//! Sonda HTTPS somente-leitura de IP publico de saida (`PublicIpProbe`) via WinHTTP.
//!
//! Regras (`ketamin-regras`):
//! - Consulta HTTPS apenas (sem HTTP plano), com timeout curto e `WINHTTP_FLAG_REFRESH` (sem cache).
//! - Nao altera configuracoes de rede, DNS, rotas ou Registro.
//! - Nunca executada automaticamente nos testes unitarios do host.

use ketamin_core::leak::PublicIpProbe;
use std::ffi::c_void;
use std::net::IpAddr;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_FLAG_REFRESH, WINHTTP_FLAG_SECURE,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};

const DEFAULT_TIMEOUT_MS: i32 = 2_500;
const MAX_BODY_BYTES: usize = 64;
const HTTPS_PORT: u16 = 443;

/// Endpoints HTTPS somente-leitura que retornam o IP publico em texto plano.
const DEFAULT_ENDPOINTS: &[(&str, &str)] = &[
    ("api.ipify.org", "/"),
    ("ifconfig.me", "/ip"),
];

struct WinHttpHandle(*mut c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// Valida e normaliza a resposta de texto plano como `IpAddr` publico valido.
pub fn parse_public_ip_response(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() || trimmed.len() > 45 {
        return None;
    }
    let ip: IpAddr = trimmed.parse().ok()?;
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    Some(ip.to_string())
}

/// Sonda Windows de IP publico via WinHTTP (somente leitura, sem proxy, sem cache em disco).
#[derive(Debug, Clone)]
pub struct WinHttpPublicIpProbe {
    timeout_ms: i32,
}

impl Default for WinHttpPublicIpProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl WinHttpPublicIpProbe {
    pub fn new() -> Self {
        Self {
            timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }

    pub fn with_timeout_ms(timeout_ms: i32) -> Self {
        Self {
            timeout_ms: timeout_ms.clamp(500, 10_000),
        }
    }

    fn query_endpoint(&self, host: &str, path: &str) -> Option<String> {
        let agent = wide("KetaminProject/0.4");
        let session = WinHttpHandle(unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                null(),
                null(),
                0,
            )
        });
        if session.0.is_null() {
            return None;
        }
        unsafe {
            WinHttpSetTimeouts(
                session.0,
                self.timeout_ms,
                self.timeout_ms,
                self.timeout_ms,
                self.timeout_ms,
            );
        }

        let host_w = wide(host);
        let connect = WinHttpHandle(unsafe {
            WinHttpConnect(session.0, host_w.as_ptr(), HTTPS_PORT, 0)
        });
        if connect.0.is_null() {
            return None;
        }

        let verb = wide("GET");
        let path_w = wide(path);
        let request = WinHttpHandle(unsafe {
            WinHttpOpenRequest(
                connect.0,
                verb.as_ptr(),
                path_w.as_ptr(),
                null(),
                null(),
                null(),
                WINHTTP_FLAG_SECURE | WINHTTP_FLAG_REFRESH,
            )
        });
        if request.0.is_null() {
            return None;
        }

        let sent = unsafe { WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0) };
        if sent == 0 {
            return None;
        }
        let received = unsafe { WinHttpReceiveResponse(request.0, null_mut()) };
        if received == 0 {
            return None;
        }

        let mut status_code: u32 = 0;
        let mut status_size = std::mem::size_of::<u32>() as u32;
        let got_status = unsafe {
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&mut status_code as *mut u32).cast(),
                &mut status_size,
                null_mut(),
            )
        };
        if got_status == 0 || status_code != 200 {
            return None;
        }

        let mut buf = [0u8; MAX_BODY_BYTES];
        let mut bytes_read: u32 = 0;
        let ok = unsafe {
            WinHttpReadData(
                request.0,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut bytes_read,
            )
        };
        if ok == 0 || bytes_read == 0 {
            return None;
        }
        let text = std::str::from_utf8(&buf[..bytes_read as usize]).ok()?;
        parse_public_ip_response(text)
    }
}

impl PublicIpProbe for WinHttpPublicIpProbe {
    fn fetch_public_ip(&mut self) -> Option<String> {
        for &(host, path) in DEFAULT_ENDPOINTS {
            if let Some(ip) = self.query_endpoint(host, path) {
                return Some(ip);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_public_ip_response_accepts_valid_ips_and_rejects_noise() {
        assert_eq!(
            parse_public_ip_response("203.0.113.42\n"),
            Some("203.0.113.42".into())
        );
        assert_eq!(
            parse_public_ip_response("2001:db8::1 "),
            Some("2001:db8::1".into())
        );
        assert_eq!(parse_public_ip_response("127.0.0.1"), None);
        assert_eq!(parse_public_ip_response("0.0.0.0"), None);
        assert_eq!(parse_public_ip_response("<html>error</html>"), None);
        assert_eq!(parse_public_ip_response(""), None);
    }
}
