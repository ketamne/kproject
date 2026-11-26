use ketamin_core::{snapshot::StatusSnapshot, Mode, Plan, Status};
use serde::{Deserialize, Serialize};
pub const VERSION: u32 = 3;
pub const MAX_FRAME: usize = 8192;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status {},
    Snapshot {},
    Plan { mode: Mode },
    Activate { mode: Mode },
    Undo {},
    Panic {},
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u32,
    pub id: u64,
    pub command: Command,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum Payload {
    Status(Status),
    Snapshot(StatusSnapshot),
    Plan(Plan),
    Rejected(String),
    NothingToUndo,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub version: u32,
    pub id: u64,
    pub payload: Payload,
}

#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error("mensagem vazia ou maior que o limite")]
    Size,
    #[error("versao de protocolo incompatível")]
    Version,
    #[error("resposta nao corresponde ao pedido")]
    Correlation,
    #[error("mensagem invalida: {0}")]
    Json(#[from] serde_json::Error),
}
pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(ProtocolError::Size);
    }
    Ok(bytes)
}
pub fn decode_request(bytes: &[u8]) -> Result<Request, ProtocolError> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(ProtocolError::Size);
    }
    let request: Request = serde_json::from_slice(bytes)?;
    if request.version != VERSION {
        return Err(ProtocolError::Version);
    }
    Ok(request)
}
pub fn decode_response(bytes: &[u8], id: u64) -> Result<Response, ProtocolError> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(ProtocolError::Size);
    }
    let response: Response = serde_json::from_slice(bytes)?;
    if response.version != VERSION {
        return Err(ProtocolError::Version);
    }
    if response.id != id {
        return Err(ProtocolError::Correlation);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unknown_ops_fields_and_versions() {
        for text in [
            r#"{"version":3,"id":1,"command":{"op":"shell"}}"#,
            r#"{"version":2,"id":1,"command":{"op":"status"}}"#,
            r#"{"version":3,"id":1,"command":{"op":"status","path":"C:"}}"#,
        ] {
            assert!(decode_request(text.as_bytes()).is_err());
        }
    }
    #[test]
    fn bounded_and_correlated() {
        assert!(decode_request(&vec![b' '; MAX_FRAME + 1]).is_err());
        let reply = Response {
            version: VERSION,
            id: 7,
            payload: Payload::NothingToUndo,
        };
        assert!(decode_response(&encode(&reply).unwrap(), 8).is_err());
        let request = Request {
            version: VERSION,
            id: 1,
            command: Command::Status {},
        };
        assert!(decode_request(&encode(&request).unwrap()).is_ok());
    }
    #[test]
    fn bounded_status_fits_frame_with_unicode_names() {
        use ketamin_core::{
            network::{self, InterfaceKind, RouteObservation},
            AdapterInfo, HostAdapter, HostSnapshot,
        };
        struct LargeHost;
        impl HostAdapter for LargeHost {
            fn inspect(&self) -> HostSnapshot {
                let adapters: Vec<_> = (1..=16)
                    .map(|id| AdapterInfo {
                        name: "😀".repeat(32),
                        up: true,
                        luid: id,
                        index: u32::MAX,
                        kind: InterfaceKind::Virtual,
                    })
                    .collect();
                let routes = (1..=4)
                    .map(|id| RouteObservation {
                        destination: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".into(),
                        interface_luid: Some(id),
                        error: None,
                    })
                    .collect();
                let network = network::assess(&adapters, routes);
                HostSnapshot {
                    windows: "😀".repeat(256),
                    adapters,
                    network,
                    warnings: vec!["w".repeat(256); 3],
                }
            }
        }
        let response = Response {
            version: VERSION,
            id: u64::MAX,
            payload: Payload::Status(ketamin_core::inspect(&LargeHost)),
        };
        let bytes = encode(&response).expect("bounded snapshot must fit IPC");
        assert!(decode_response(&bytes, u64::MAX).is_ok());
    }
    #[test]
    fn dry_run_plan_fits_frame() {
        let response = Response {
            version: VERSION,
            id: 1,
            payload: Payload::Plan(ketamin_core::plan(ketamin_core::Mode::Strict)),
        };
        let bytes = encode(&response).expect("WFP catalog plan must fit IPC");
        assert!(decode_response(&bytes, 1).is_ok());
    }
}
