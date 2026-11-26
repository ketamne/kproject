//! Backend WFP real (`RealWfpBackend`) para o kill switch por aplicativo do Ketamin Project (E2b).
//!
//! Principios de seguranca desta implementacao:
//! 1. **Sessao dinamica (`FWPM_SESSION_FLAG_DYNAMIC`)**: se o servico do Ketamin Project encerrar
//!    ou sofrer crash, a BFE remove automaticamente provider, sublayer e filtros desta sessao
//!    (falha aberta documentada em `LIMITATIONS.md`; nenhum bloqueio orfao sobrevive a crash).
//! 2. **Escopo estrito por executavel (`FWPM_CONDITION_ALE_APP_ID`)**: nenhum filtro pode ser
//!    montado ou enviado a `FwpmFilterAdd0` sem condicao `ALE_APP_ID` na posicao 0 e sem passar
//!    pela validacao de escopo (`validate_project_app` / `validate_lab_app`).
//! 3. **Trava de laboratorio (`KETAMIN_LAB=1`)**: verificada tanto na abertura da sessao quanto
//!    dentro de `add_filter`, antes de qualquer chamada de escrita na BFE. Qualquer recusa e
//!    registrada no `AuditLogger` (`firewall.jsonl`).
//! 4. **Isolamento de `unsafe`**: toda chamada FFI ao Windows esta isolada em funcoes pequenas
//!    documentadas com justificativa de seguranca e listadas em `docs/WFP.md`.

use crate::wfp::{guid_from_text, guid_to_text};
use crate::wfp_backend::{AuditLogger, BackendError, InstalledFilter, WfpBackend};
use core::ffi::c_void;
use ketamin_core::killswitch::{
    validate_lab_app, validate_project_app, Action, Condition, Family, FilterSpec,
};
use ketamin_core::plain;
use ketamin_core::policy;
use std::env;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::core::{GUID, PWSTR};
use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
        FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
        FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmProviderDeleteByKey0,
        FwpmProviderGetByKey0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FwpmSubLayerGetByKey0,
        FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
        FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE,
        FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_PROVIDER0, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC,
        FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
        FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
        FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32, FWP_UINT64, FWP_UINT8, FWP_VALUE0,
        FWP_VALUE0_0,
    },
    System::Rpc::RPC_C_AUTHN_DEFAULT,
};

/// Codigos de retorno especificos da BFE (`winerror.h`).
const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const FWP_E_IN_USE: u32 = 0x8032_0008;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
const FWP_E_NO_TXN_IN_PROGRESS: u32 = 0x8032_000d;
const FWP_E_TXN_IN_PROGRESS: u32 = 0x8032_000e;

/// Limites de enumeracao identicos aos de `wfp.rs` para evitar laco infinito se a BFE falhar.
const ENUM_BATCH: u32 = 64;
const ENUM_MAX_BATCHES: usize = 1024;
const NAME_LIMIT: usize = 256;

/// Nomes de exibicao e peso da sublayer do Ketamin Project dentro da camada ALE.
const KETAMIN_PROVIDER_NAME: &str = "Ketamin Project";
const KETAMIN_SUBLAYER_NAME: &str = "Ketamin Project Kill Switch";
const KETAMIN_SUBLAYER_WEIGHT: u16 = 0x8000;

/// Converte `&str` em buffer UTF-16 terminado em NUL (`Vec<u16>`).
fn to_wide_null(text: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    wide
}

/// Compara dois `GUID` campo a campo (`windows_sys::core::GUID` nao implementa `PartialEq`).
fn same_guid(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// Leitura limitada de `PWSTR` retornado pela BFE.
fn wide_to_lossy(ptr: PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: `ptr` vem de estrutura retornada pela BFE; limitamos a leitura a `NAME_LIMIT`
    // code units `u16` antes do NUL para nunca ler fora de um buffer malformado.
    let text = unsafe {
        while len < NAME_LIMIT && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    };
    plain(&text)
}

/// Retorna `true` quando a operacao WFP exige trava `KETAMIN_LAB=1`
/// (ha executaveis externos em `lab_apps` ou ausencia de `project_root`).
pub fn requires_lab_gate(project_root: Option<&Path>, lab_apps: &[String]) -> bool {
    !lab_apps.is_empty() || project_root.is_none()
}

/// Verifica a trava `KETAMIN_LAB=1` e registra no `AuditLogger` caso ausente.
pub fn enforce_lab_gate(
    lab_override: Option<&str>,
    logger: &mut AuditLogger,
    operation: &str,
    guid: &str,
    layer: &str,
    app: &str,
) -> Result<(), BackendError> {
    let env_val = match lab_override {
        Some(v) => Some(v.to_string()),
        None => env::var("KETAMIN_LAB").ok(),
    };
    if env_val.as_deref() == Some("1") {
        return Ok(());
    }
    let reason = format!(
        "operacao WFP '{operation}' recusada: variavel de ambiente KETAMIN_LAB=1 ausente (valor={:?})",
        env_val.as_deref().unwrap_or("")
    );
    let _ = logger.record("lab_refused", guid, layer, "refuse", app, &reason);
    Err(BackendError::LabGateRequired(reason))
}

// ---------------------------------------------------------------------------------------------
// Descritores puros de condicoes WFP (testaveis em memoria sem chamar a BFE)
// ---------------------------------------------------------------------------------------------

/// Representacao auditavel e sem ponteiros das condicoes que `filter_add` instalara na BFE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WfpConditionDescriptor {
    /// `FWPM_CONDITION_ALE_APP_ID` + `FWP_MATCH_EQUAL` + `FWP_BYTE_BLOB_TYPE`
    AleAppId { canonical_path: String },
    /// `FWPM_CONDITION_IP_LOCAL_INTERFACE` + `FWP_MATCH_EQUAL` + `FWP_UINT64`
    IpLocalInterface { luid: u64 },
    /// `FWPM_CONDITION_FLAGS` + `FWP_MATCH_FLAGS_ALL_SET` + `FWP_UINT32(FWP_CONDITION_FLAG_IS_LOOPBACK)`
    FlagsLoopback { flag_mask: u32 },
}

/// Valida um `FilterSpec` e produz os descritores de condicoes WFP correspondentes.
///
/// Recusa qualquer `FilterSpec` que:
/// - nao tenha GUID valido;
/// - nao tenha caminho de executavel (`app` vazio);
/// - esteja fora da pasta do projeto (`browsers\firefox\firefox.exe`, `browsers\tor\...`)
///   e fora da lista de caminhos autorizados no modo laboratorio (`lab_apps`);
/// - use `Condition::Interface(0)` ou peso fora da faixa `0..=15` da sublayer.
pub fn build_wfp_condition_descriptors(
    spec: &FilterSpec,
    project_root: Option<&Path>,
    lab_apps: &[String],
) -> Result<Vec<WfpConditionDescriptor>, BackendError> {
    if guid_from_text(&spec.id).is_none() {
        return Err(BackendError::InvalidFilterSpec {
            id: spec.id.clone(),
            reason: "id do filtro nao e um GUID 8-4-4-4-12 valido".into(),
        });
    }
    if spec.app.trim().is_empty() {
        return Err(BackendError::InvalidFilterSpec {
            id: spec.id.clone(),
            reason: "caminho do executavel (app) vazio; proibido criar filtro global na maquina inteira"
                .into(),
        });
    }
    if spec.weight == 0 || spec.weight > 15 {
        return Err(BackendError::InvalidFilterSpec {
            id: spec.id.clone(),
            reason: format!("peso {} fora da faixa permitida 1..=15", spec.weight),
        });
    }

    // Valida escopo do executavel: ou pertence a `browsers\firefox` / `browsers\tor` da raiz do
    // projeto, ou consta explicitamente em `lab_apps`.
    if let Some(root) = project_root {
        let root_str = root.to_string_lossy();
        let in_project = validate_project_app(&root_str, &spec.app).is_ok();
        let in_lab = lab_apps
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&spec.app))
            && validate_lab_app(&spec.app).is_ok();
        if !in_project && !in_lab {
            return Err(BackendError::InvalidFilterSpec {
                id: spec.id.clone(),
                reason: format!(
                    "executavel '{}' fora da pasta do projeto e nao autorizado em lab_apps",
                    spec.app
                ),
            });
        }
    } else if validate_lab_app(&spec.app).is_err() {
        return Err(BackendError::InvalidFilterSpec {
            id: spec.id.clone(),
            reason: format!(
                "executavel '{}' recusado pela validacao lexica de seguranca",
                spec.app
            ),
        });
    }

    // Posicao 0 e SEMPRE FWPM_CONDITION_ALE_APP_ID para que nenhum filtro jamais afete outro processo.
    let mut descriptors = vec![WfpConditionDescriptor::AleAppId {
        canonical_path: spec.app.clone(),
    }];

    match spec.condition {
        Condition::AnyInterface => {}
        Condition::Loopback => {
            descriptors.push(WfpConditionDescriptor::FlagsLoopback {
                flag_mask: FWP_CONDITION_FLAG_IS_LOOPBACK,
            });
        }
        Condition::Interface(luid) => {
            if luid == 0 {
                return Err(BackendError::InvalidFilterSpec {
                    id: spec.id.clone(),
                    reason: "Condition::Interface(0) invalido: LUID da VPN nao pode ser zero".into(),
                });
            }
            descriptors.push(WfpConditionDescriptor::IpLocalInterface { luid });
        }
    }

    Ok(descriptors)
}

// ---------------------------------------------------------------------------------------------
// Wrapper RAII para `FWP_BYTE_BLOB` alocado por `FwpmGetAppIdFromFileName0`
// ---------------------------------------------------------------------------------------------

struct OwnedAppIdBlob {
    ptr: *mut FWP_BYTE_BLOB,
}

impl OwnedAppIdBlob {
    fn as_mut_ptr(&self) -> *mut FWP_BYTE_BLOB {
        self.ptr
    }
}

impl Drop for OwnedAppIdBlob {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` foi alocado pela BFE via `FwpmGetAppIdFromFileName0`.
            // `FwpmFreeMemory0` exige o endereco da variavel ponteiro (`void**`), exatamente
            // como documentado na API oficial e em `docs/WFP.md`. Apos a chamada, a propria
            // API zera `self.ptr` (e garantimos `null_mut()` por defesa em profundidade).
            unsafe {
                FwpmFreeMemory0((&mut self.ptr as *mut *mut FWP_BYTE_BLOB).cast::<*mut c_void>());
            }
            self.ptr = null_mut();
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Funcoes `unsafe` isoladas e documentadas (auditadas em `docs/WFP.md`)
// ---------------------------------------------------------------------------------------------

/// 1. Abre sessao local na BFE (`FWPM_SESSION_FLAG_DYNAMIC` quando `dynamic == true`).
fn open_bfe_engine(dynamic: bool) -> Result<HANDLE, BackendError> {
    let mut name_wide = to_wide_null("Ketamin Project Kill Switch Dynamic Session");
    let mut desc_wide =
        to_wide_null("Sessao WFP dinamica por aplicativo (Firefox/Tor) do Ketamin Project");
    let session = FWPM_SESSION0 {
        sessionKey: GUID::from_u128(0),
        displayData: FWPM_DISPLAY_DATA0 {
            name: name_wide.as_mut_ptr(),
            description: desc_wide.as_mut_ptr(),
        },
        flags: if dynamic {
            FWPM_SESSION_FLAG_DYNAMIC
        } else {
            0
        },
        txnWaitTimeoutInMSec: 0,
        processId: 0,
        sid: null_mut(),
        username: null_mut(),
        kernelMode: 0,
    };
    let mut handle: HANDLE = null_mut();
    // SAFETY: `session` e `name_wide`/`desc_wide` vivem na pilha durante toda a chamada sincrona
    // `FwpmEngineOpen0`. `handle` e um ponteiro valido de saida para `HANDLE`.
    let code = unsafe {
        FwpmEngineOpen0(
            null(),
            RPC_C_AUTHN_DEFAULT as u32,
            null(),
            &session,
            &mut handle,
        )
    };
    if code != 0 {
        return Err(BackendError::Engine {
            step: "FwpmEngineOpen0".into(),
            code,
        });
    }
    Ok(handle)
}

/// 2. Fecha um handle de sessao BFE se nao for nulo.
fn close_bfe_engine(engine: HANDLE) {
    if !engine.is_null() {
        // SAFETY: `engine` foi obtido de `FwpmEngineOpen0` e o chamador substitui o campo por
        // `null_mut()` antes de invocar esta funcao, impedindo double-close.
        let _ = unsafe { FwpmEngineClose0(engine) };
    }
}

/// 3. Inicia uma transacao explicita na sessao BFE.
fn tx_begin(engine: HANDLE, flags: u32) -> Result<(), BackendError> {
    // SAFETY: `engine` e um handle de sessao BFE aberto e valido.
    let code = unsafe { FwpmTransactionBegin0(engine, flags) };
    if code == FWP_E_TXN_IN_PROGRESS {
        return Err(BackendError::TransactionAlreadyOpen);
    }
    if code != 0 {
        return Err(BackendError::Engine {
            step: "FwpmTransactionBegin0".into(),
            code,
        });
    }
    Ok(())
}

/// 4. Confirma a transacao em andamento na sessao BFE.
fn tx_commit(engine: HANDLE) -> Result<(), BackendError> {
    // SAFETY: `engine` e um handle de sessao BFE aberto com transacao ativa.
    let code = unsafe { FwpmTransactionCommit0(engine) };
    if code == FWP_E_NO_TXN_IN_PROGRESS {
        return Err(BackendError::NoTransactionOpen);
    }
    if code != 0 {
        return Err(BackendError::Engine {
            step: "FwpmTransactionCommit0".into(),
            code,
        });
    }
    Ok(())
}

/// 5. Aborta a transacao em andamento na sessao BFE, revertendo alteracoes nao confirmadas.
fn tx_abort(engine: HANDLE) -> Result<(), BackendError> {
    // SAFETY: `engine` e um handle de sessao BFE aberto.
    let code = unsafe { FwpmTransactionAbort0(engine) };
    if code == FWP_E_NO_TXN_IN_PROGRESS {
        return Err(BackendError::NoTransactionOpen);
    }
    if code != 0 {
        return Err(BackendError::Engine {
            step: "FwpmTransactionAbort0".into(),
            code,
        });
    }
    Ok(())
}

/// 6. Converte um caminho Win32 canonico no `FWP_BYTE_BLOB` oficial de `ALE_APP_ID`.
// TODO-VERIFICAR(#4): testar na VM o comportamento de FwpmGetAppIdFromFileName0 quando o volume
// usa HarddiskVolumeN e validar se corresponde ao caminho em filter.condition[ALE_APP_ID].
fn app_id_from_verified_path(canonical_path: &str) -> Result<OwnedAppIdBlob, BackendError> {
    let wide_path = to_wide_null(canonical_path);
    let mut blob: *mut FWP_BYTE_BLOB = null_mut();
    // SAFETY: `wide_path` e uma string UTF-16 terminada em NUL valida durante a chamada;
    // `blob` recebe o ponteiro alocado pela BFE, encapsulado imediatamente em `OwnedAppIdBlob`
    // para liberacao automatica via `FwpmFreeMemory0` no `Drop`.
    let code = unsafe { FwpmGetAppIdFromFileName0(wide_path.as_ptr(), &mut blob) };
    if code != 0 {
        return Err(BackendError::Engine {
            step: format!("FwpmGetAppIdFromFileName0({canonical_path})"),
            code,
        });
    }
    if blob.is_null() {
        return Err(BackendError::Engine {
            step: format!("FwpmGetAppIdFromFileName0({canonical_path}): blob nulo"),
            code: 0x8032_001c,
        });
    }
    Ok(OwnedAppIdBlob { ptr: blob })
}

/// 8. Registra o provider do Ketamin Project na sessao dinamica (idempotente se ja existir).
fn provider_add(engine: HANDLE, guid: GUID) -> Result<(), BackendError> {
    let mut existing: *mut FWPM_PROVIDER0 = null_mut();
    // SAFETY: consulta somente-leitura com `engine` e `guid` validos; libera `existing` se retornado.
    let get_code = unsafe { FwpmProviderGetByKey0(engine, &guid, &mut existing) };
    if get_code == 0 && !existing.is_null() {
        // SAFETY: `existing` foi alocado por `FwpmProviderGetByKey0`; passamos `&mut existing` (`void**`).
        unsafe {
            FwpmFreeMemory0((&mut existing as *mut *mut FWPM_PROVIDER0).cast::<*mut c_void>());
        }
        return Ok(());
    }
    if get_code != 0 && get_code != FWP_E_PROVIDER_NOT_FOUND {
        return Err(BackendError::Engine {
            step: "FwpmProviderGetByKey0".into(),
            code: get_code,
        });
    }

    let mut name_wide = to_wide_null(KETAMIN_PROVIDER_NAME);
    let mut desc_wide = to_wide_null("Provider WFP dinamico do Ketamin Project (kill switch v2)");
    let provider = FWPM_PROVIDER0 {
        providerKey: guid,
        displayData: FWPM_DISPLAY_DATA0 {
            name: name_wide.as_mut_ptr(),
            description: desc_wide.as_mut_ptr(),
        },
        flags: 0, // 0 = objeto dinamico (nunca FWPM_PROVIDER_FLAG_PERSISTENT nesta fase)
        providerData: FWP_BYTE_BLOB {
            size: 0,
            data: null_mut(),
        },
        serviceName: null_mut(),
    };
    // SAFETY: `provider`, `name_wide` e `desc_wide` permanecem validos na pilha ate o retorno
    // de `FwpmProviderAdd0`. Descritor de seguranca nulo (`null_mut()`) aplica a ACL padrao da BFE.
    let add_code = unsafe { FwpmProviderAdd0(engine, &provider, null_mut()) };
    if add_code != 0 && add_code != FWP_E_ALREADY_EXISTS {
        return Err(BackendError::Engine {
            step: "FwpmProviderAdd0".into(),
            code: add_code,
        });
    }
    Ok(())
}

/// 9. Remove o provider do Ketamin Project pelo seu GUID (ignora ausencia).
fn provider_delete(engine: HANDLE, guid: GUID) -> Result<(), BackendError> {
    // SAFETY: `engine` e um handle de sessao BFE valido e `guid` vive na pilha.
    let code = unsafe { FwpmProviderDeleteByKey0(engine, &guid) };
    if code == 0 || code == FWP_E_PROVIDER_NOT_FOUND {
        return Ok(());
    }
    if code == FWP_E_IN_USE {
        return Err(BackendError::FiltersStillPresent);
    }
    Err(BackendError::Engine {
        step: "FwpmProviderDeleteByKey0".into(),
        code,
    })
}

/// 10. Registra a sublayer do Ketamin Project associada ao nosso provider (idempotente).
fn sublayer_add(
    engine: HANDLE,
    sublayer_guid: GUID,
    provider_guid: GUID,
) -> Result<(), BackendError> {
    let mut existing: *mut FWPM_SUBLAYER0 = null_mut();
    // SAFETY: consulta somente-leitura com `engine` e `sublayer_guid` validos; libera `existing`.
    let get_code = unsafe { FwpmSubLayerGetByKey0(engine, &sublayer_guid, &mut existing) };
    if get_code == 0 && !existing.is_null() {
        // SAFETY: `existing` foi alocado por `FwpmSubLayerGetByKey0`; liberado via `void**`.
        unsafe {
            FwpmFreeMemory0((&mut existing as *mut *mut FWPM_SUBLAYER0).cast::<*mut c_void>());
        }
        return Ok(());
    }
    if get_code != 0 && get_code != FWP_E_SUBLAYER_NOT_FOUND {
        return Err(BackendError::Engine {
            step: "FwpmSubLayerGetByKey0".into(),
            code: get_code,
        });
    }

    let mut name_wide = to_wide_null(KETAMIN_SUBLAYER_NAME);
    let mut desc_wide = to_wide_null("Sublayer WFP dinamica do Ketamin Project (kill switch v2)");
    let mut provider_key_copy = provider_guid;
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: sublayer_guid,
        displayData: FWPM_DISPLAY_DATA0 {
            name: name_wide.as_mut_ptr(),
            description: desc_wide.as_mut_ptr(),
        },
        flags: 0, // 0 = objeto dinamico (nunca FWPM_SUBLAYER_FLAG_PERSISTENT nesta fase)
        providerKey: &mut provider_key_copy,
        providerData: FWP_BYTE_BLOB {
            size: 0,
            data: null_mut(),
        },
        weight: KETAMIN_SUBLAYER_WEIGHT,
    };
    // SAFETY: `sublayer`, `provider_key_copy`, `name_wide` e `desc_wide` permanecem validos na
    // pilha durante toda a execucao sincrona de `FwpmSubLayerAdd0`.
    let add_code = unsafe { FwpmSubLayerAdd0(engine, &sublayer, null_mut()) };
    if add_code != 0 && add_code != FWP_E_ALREADY_EXISTS {
        return Err(BackendError::Engine {
            step: "FwpmSubLayerAdd0".into(),
            code: add_code,
        });
    }
    Ok(())
}

/// 11. Remove a sublayer do Ketamin Project pelo seu GUID (ignora ausencia).
fn sublayer_delete(engine: HANDLE, guid: GUID) -> Result<(), BackendError> {
    // SAFETY: `engine` e um handle de sessao BFE valido e `guid` vive na pilha.
    let code = unsafe { FwpmSubLayerDeleteByKey0(engine, &guid) };
    if code == 0 || code == FWP_E_SUBLAYER_NOT_FOUND {
        return Ok(());
    }
    if code == FWP_E_IN_USE {
        return Err(BackendError::FiltersStillPresent);
    }
    Err(BackendError::Engine {
        step: "FwpmSubLayerDeleteByKey0".into(),
        code,
    })
}

/// 12. Monta `FWPM_FILTER0` + `FWPM_FILTER_CONDITION0[]` e chama `FwpmFilterAdd0`.
fn filter_add(
    engine: HANDLE,
    spec: &FilterSpec,
    descriptors: &[WfpConditionDescriptor],
    filter_guid: GUID,
    provider_guid: GUID,
    sublayer_guid: GUID,
) -> Result<(), BackendError> {
    // Garantia defensiva: nunca enviar filtro sem condicao ALE_APP_ID na posicao 0.
    let app_path = match descriptors.first() {
        Some(WfpConditionDescriptor::AleAppId { canonical_path }) => canonical_path.as_str(),
        _ => {
            return Err(BackendError::InvalidFilterSpec {
                id: spec.id.clone(),
                reason: "condicao 0 nao e AleAppId".into(),
            });
        }
    };

    // Obtem o `FWP_BYTE_BLOB` oficial do Windows para o executavel verificado.
    // `app_id_blob` permanece vivo ate o fim desta funcao e e liberado via `Drop` (`FwpmFreeMemory0`).
    let app_id_blob = app_id_from_verified_path(app_path)?;

    // Mantem todos os valores `u64` de LUID vivos e com endereco fixo na pilha durante `FwpmFilterAdd0`,
    // pois `FWP_CONDITION_VALUE0.Anonymous.uint64` e um ponteiro `*mut u64` (`UINT64 *uint64`).
    // TODO-VERIFICAR(#2): confirmar na VM se FwpmFilterAdd0 aceita ponteiro de pilha para
    // FWP_CONDITION_VALUE0.Anonymous.uint64 (copia sincrona para a BFE).
    let mut luid_storage: Vec<u64> = descriptors
        .iter()
        .filter_map(|d| match d {
            WfpConditionDescriptor::IpLocalInterface { luid } => Some(*luid),
            _ => None,
        })
        .collect();

    let mut raw_conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(descriptors.len());
    let mut luid_index = 0usize;

    for desc in descriptors {
        match desc {
            WfpConditionDescriptor::AleAppId { .. } => {
                raw_conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            byteBlob: app_id_blob.as_mut_ptr(),
                        },
                    },
                });
            }
            WfpConditionDescriptor::IpLocalInterface { .. } => {
                let luid_ptr: *mut u64 = &mut luid_storage[luid_index];
                luid_index += 1;
                raw_conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint64: luid_ptr },
                    },
                });
            }
            WfpConditionDescriptor::FlagsLoopback { flag_mask } => {
                raw_conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_FLAGS,
                    matchType: FWP_MATCH_FLAGS_ALL_SET,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint32: *flag_mask },
                    },
                });
            }
        }
    }

    let mut name_wide = to_wide_null(&spec.name);
    let mut desc_wide = to_wide_null(&format!("{} | Limites: {}", spec.why, spec.limits));
    let mut provider_key_copy = provider_guid;
    let layer_key = match spec.family {
        Family::V4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Family::V6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    };
    let action_type = match spec.action {
        Action::Block => FWP_ACTION_BLOCK,
        Action::Permit => FWP_ACTION_PERMIT,
    };

    // TODO-VERIFICAR(#1): confirmar na VM com 'netsh wfp show filters' se FWP_UINT8 (1 vs 10)
    // preserva a precedencia exata na sublayer ou se devemos usar FWP_UINT64.
    let mut runtime_filter_id: u64 = 0;
    let mut raw_filter = FWPM_FILTER0 {
        filterKey: filter_guid,
        displayData: FWPM_DISPLAY_DATA0 {
            name: name_wide.as_mut_ptr(),
            description: desc_wide.as_mut_ptr(),
        },
        flags: 0, // 0 = filtro dinamico (nunca FWPM_FILTER_FLAG_PERSISTENT nesta fase)
        providerKey: &mut provider_key_copy,
        providerData: FWP_BYTE_BLOB {
            size: 0,
            data: null_mut(),
        },
        layerKey: layer_key,
        subLayerKey: sublayer_guid,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 {
                uint8: spec.weight,
            },
        },
        numFilterConditions: raw_conditions.len() as u32,
        filterCondition: raw_conditions.as_mut_ptr(),
        action: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_ACTION0 {
            r#type: action_type,
            Anonymous:
                windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_ACTION0_0 {
                    filterType: GUID::from_u128(0),
                },
        },
        Anonymous:
            windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_FILTER0_0 {
                rawContext: 0,
            },
        reserved: null_mut(),
        filterId: 0,
        effectiveWeight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: 0 },
        },
    };

    // SAFETY: `raw_filter`, `raw_conditions`, `luid_storage`, `app_id_blob`, `name_wide`,
    // `desc_wide` e `provider_key_copy` permanecem alocados e imoveis ate o retorno de
    // `FwpmFilterAdd0`. `numFilterConditions >= 1` e `raw_conditions[0]` e `ALE_APP_ID`.
    let code = unsafe { FwpmFilterAdd0(engine, &raw_filter, null_mut(), &mut runtime_filter_id) };
    // Mantem `raw_filter` vivo ate depois da chamada FFI.
    let _ = &mut raw_filter;
    if code == FWP_E_ALREADY_EXISTS {
        return Err(BackendError::DuplicateFilter(spec.id.clone()));
    }
    if code != 0 {
        return Err(BackendError::Engine {
            step: format!("FwpmFilterAdd0({})", spec.id),
            code,
        });
    }
    Ok(())
}

/// 13. Remove um filtro da BFE pelo seu GUID (`filterKey`).
fn filter_delete(engine: HANDLE, id_text: &str, guid: GUID) -> Result<(), BackendError> {
    // SAFETY: `engine` e um handle de sessao BFE aberto e `guid` vive na pilha.
    let code = unsafe { FwpmFilterDeleteByKey0(engine, &guid) };
    if code == 0 {
        return Ok(());
    }
    if code == FWP_E_FILTER_NOT_FOUND {
        return Err(BackendError::FilterNotFound(id_text.into()));
    }
    Err(BackendError::Engine {
        step: format!("FwpmFilterDeleteByKey0({id_text})"),
        code,
    })
}

/// 14. Enumera todos os filtros pertencentes ao provider ou a sublayer do Ketamin Project.
fn enumerate_ketamin_filters(
    engine: HANDLE,
    provider_guid: GUID,
    sublayer_guid: GUID,
) -> Result<Vec<InstalledFilter>, BackendError> {
    let mut enum_handle: HANDLE = null_mut();
    // SAFETY: `engine` e um handle BFE valido; template nulo enumera todos os filtros para
    // filtrarmos com seguranca em Rust pelos GUIDs de provider/sublayer do Ketamin Project.
    let create_code = unsafe { FwpmFilterCreateEnumHandle0(engine, null(), &mut enum_handle) };
    if create_code != 0 {
        return Err(BackendError::Engine {
            step: "FwpmFilterCreateEnumHandle0".into(),
            code: create_code,
        });
    }

    struct EnumHandleGuard {
        engine: HANDLE,
        handle: HANDLE,
    }
    impl Drop for EnumHandleGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` foi criado por `FwpmFilterCreateEnumHandle0` em `self.engine`.
                let _ = unsafe { FwpmFilterDestroyEnumHandle0(self.engine, self.handle) };
            }
        }
    }
    let guard = EnumHandleGuard {
        engine,
        handle: enum_handle,
    };

    let mut found = Vec::new();
    for _ in 0..ENUM_MAX_BATCHES {
        let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
        let mut count: u32 = 0;
        // SAFETY: `guard.handle` e um handle de enumeracao valido; `entries` e `count` sao
        // ponteiros de saida preenchidos pela BFE.
        let code =
            unsafe { FwpmFilterEnum0(engine, guard.handle, ENUM_BATCH, &mut entries, &mut count) };
        if code != 0 {
            return Err(BackendError::Engine {
                step: "FwpmFilterEnum0".into(),
                code,
            });
        }
        if entries.is_null() || count == 0 {
            if !entries.is_null() {
                // SAFETY: libera array vazio eventualmente retornado pela BFE via `void**`.
                unsafe {
                    FwpmFreeMemory0(
                        (&mut entries as *mut *mut *mut FWPM_FILTER0).cast::<*mut c_void>(),
                    );
                }
            }
            break;
        }

        // SAFETY: `entries` aponta para `count` ponteiros `*mut FWPM_FILTER0` alocados pela BFE.
        let slice = unsafe { std::slice::from_raw_parts(entries, count as usize) };
        for &item_ptr in slice {
            if item_ptr.is_null() {
                continue;
            }
            // SAFETY: `item_ptr` nao e nulo e permanece valido ate `FwpmFreeMemory0(&mut entries)`.
            let filter = unsafe { &*item_ptr };
            let matches_provider = !filter.providerKey.is_null()
                && unsafe { same_guid(&*filter.providerKey, &provider_guid) };
            let matches_sublayer = same_guid(&filter.subLayerKey, &sublayer_guid);
            if !matches_provider && !matches_sublayer {
                continue;
            }

            let layer = if same_guid(&filter.layerKey, &FWPM_LAYER_ALE_AUTH_CONNECT_V4) {
                "FWPM_LAYER_ALE_AUTH_CONNECT_V4".to_string()
            } else if same_guid(&filter.layerKey, &FWPM_LAYER_ALE_AUTH_CONNECT_V6) {
                "FWPM_LAYER_ALE_AUTH_CONNECT_V6".to_string()
            } else if same_guid(&filter.layerKey, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4) {
                "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4".to_string()
            } else if same_guid(&filter.layerKey, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6) {
                "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6".to_string()
            } else {
                guid_to_text(&filter.layerKey)
            };
            let action = if filter.action.r#type == FWP_ACTION_BLOCK {
                "block".to_string()
            } else if filter.action.r#type == FWP_ACTION_PERMIT {
                "permit".to_string()
            } else {
                "other".to_string()
            };
            let weight = if filter.weight.r#type == FWP_UINT8 {
                unsafe { filter.weight.Anonymous.uint8 }
            } else {
                0
            };

            found.push(InstalledFilter {
                id: guid_to_text(&filter.filterKey),
                name: wide_to_lossy(filter.displayData.name),
                layer,
                action,
                app: String::new(),
                weight,
            });
        }

        // SAFETY: `FwpmFreeMemory0` recebe o endereco de `entries` (`void**`) para liberar
        // o bloco inteiro retornado por `FwpmFilterEnum0`.
        unsafe {
            FwpmFreeMemory0((&mut entries as *mut *mut *mut FWPM_FILTER0).cast::<*mut c_void>());
        }
        if count < ENUM_BATCH {
            break;
        }
    }

    Ok(found)
}

// ---------------------------------------------------------------------------------------------
// Implementacao do `RealWfpBackend`
// ---------------------------------------------------------------------------------------------

/// Backend WFP real que opera sobre uma sessao dinamica (`FWPM_SESSION_FLAG_DYNAMIC`) na BFE.
pub struct RealWfpBackend {
    engine: HANDLE,
    in_tx: bool,
    provider_guid: GUID,
    sublayer_guid: GUID,
    project_root: Option<PathBuf>,
    lab_apps: Vec<String>,
    audit_logger: AuditLogger,
}

impl RealWfpBackend {
    /// Abre uma sessao WFP dinamica (`FWPM_SESSION_FLAG_DYNAMIC`) apos exigir `KETAMIN_LAB=1`.
    ///
    /// Se `KETAMIN_LAB=1` nao estiver definido no ambiente, recusa imediatamente, grava o
    /// motivo no `AuditLogger` e **nao** chama `FwpmEngineOpen0`.
    pub fn open_dynamic(
        project_root: Option<PathBuf>,
        lab_apps: Vec<String>,
        audit_logger: AuditLogger,
    ) -> Result<Self, BackendError> {
        Self::open_dynamic_with_lab(None, project_root, lab_apps, audit_logger)
    }

    /// Variante que permite informar o valor de `KETAMIN_LAB` explicitamente (usada em testes
    /// unitarios para provar a recusa e o log sem tocar na BFE).
    pub fn open_dynamic_with_lab(
        lab_override: Option<&str>,
        project_root: Option<PathBuf>,
        lab_apps: Vec<String>,
        mut audit_logger: AuditLogger,
    ) -> Result<Self, BackendError> {
        if requires_lab_gate(project_root.as_deref(), &lab_apps) {
            enforce_lab_gate(
                lab_override,
                &mut audit_logger,
                "open_dynamic",
                policy::PROVIDER_ID,
                "n/a",
                "n/a",
            )?;
        }

        let provider_guid =
            guid_from_text(policy::PROVIDER_ID).ok_or_else(|| BackendError::InvalidFilterSpec {
                id: policy::PROVIDER_ID.into(),
                reason: "PROVIDER_ID invalido".into(),
            })?;
        let sublayer_guid =
            guid_from_text(policy::SUBLAYER_ID).ok_or_else(|| BackendError::InvalidFilterSpec {
                id: policy::SUBLAYER_ID.into(),
                reason: "SUBLAYER_ID invalido".into(),
            })?;

        let engine = open_bfe_engine(true)?;
        Ok(Self {
            engine,
            in_tx: false,
            provider_guid,
            sublayer_guid,
            project_root,
            lab_apps,
            audit_logger,
        })
    }

    pub fn audit_logger(&self) -> &AuditLogger {
        &self.audit_logger
    }

    pub fn audit_logger_mut(&mut self) -> &mut AuditLogger {
        &mut self.audit_logger
    }
}

impl Drop for RealWfpBackend {
    fn drop(&mut self) {
        if self.in_tx && !self.engine.is_null() {
            let _ = tx_abort(self.engine);
            self.in_tx = false;
        }
        let handle = std::mem::replace(&mut self.engine, null_mut());
        close_bfe_engine(handle);
    }
}

impl WfpBackend for RealWfpBackend {
    fn begin_transaction(&mut self) -> Result<(), BackendError> {
        if self.in_tx {
            return Err(BackendError::TransactionAlreadyOpen);
        }
        tx_begin(self.engine, 0)?;
        self.in_tx = true;
        Ok(())
    }

    fn commit_transaction(&mut self) -> Result<(), BackendError> {
        if !self.in_tx {
            return Err(BackendError::NoTransactionOpen);
        }
        tx_commit(self.engine)?;
        self.in_tx = false;
        Ok(())
    }

    fn abort_transaction(&mut self) -> Result<(), BackendError> {
        if !self.in_tx {
            return Err(BackendError::NoTransactionOpen);
        }
        let res = tx_abort(self.engine);
        self.in_tx = false;
        let _ = self.audit_logger.record(
            "bfe_abort",
            policy::SUBLAYER_ID,
            "n/a",
            "abort",
            "n/a",
            "transacao WFP abortada no RealWfpBackend",
        );
        res
    }

    fn ensure_infrastructure(&mut self) -> Result<(), BackendError> {
        if !self.in_tx {
            return Err(BackendError::NoTransactionOpen);
        }
        if requires_lab_gate(self.project_root.as_deref(), &self.lab_apps) {
            enforce_lab_gate(
                None,
                &mut self.audit_logger,
                "ensure_infrastructure",
                policy::PROVIDER_ID,
                "n/a",
                "n/a",
            )?;
        }
        provider_add(self.engine, self.provider_guid)?;
        sublayer_add(self.engine, self.sublayer_guid, self.provider_guid)?;
        Ok(())
    }

    fn remove_infrastructure(&mut self) -> Result<(), BackendError> {
        if !self.in_tx {
            return Err(BackendError::NoTransactionOpen);
        }
        sublayer_delete(self.engine, self.sublayer_guid)?;
        provider_delete(self.engine, self.provider_guid)?;
        Ok(())
    }

    fn add_filter(&mut self, filter: &FilterSpec) -> Result<(), BackendError> {
        if !self.in_tx {
            return Err(BackendError::NoTransactionOpen);
        }
        // 1. Em modo producao (apenas browsers\ do projeto), dispensa KETAMIN_LAB=1;
        //    para executaveis externos (KETAMIN_LAB_APPS) ou sem project_root, exige KETAMIN_LAB=1.
        let is_project_browser = self
            .project_root
            .as_deref()
            .and_then(|r| r.to_str())
            .is_some_and(|root| ketamin_core::killswitch::validate_project_app(root, &filter.app).is_ok());
        if !is_project_browser {
            enforce_lab_gate(
                None,
                &mut self.audit_logger,
                "add_filter",
                &filter.id,
                filter.layer(),
                &filter.app,
            )?;
        }

        // 2. Valida escopo do aplicativo e constroi descritores de condicoes (garantindo ALE_APP_ID).
        let descriptors = build_wfp_condition_descriptors(
            filter,
            self.project_root.as_deref(),
            &self.lab_apps,
        )?;
        let filter_guid =
            guid_from_text(&filter.id).ok_or_else(|| BackendError::InvalidFilterSpec {
                id: filter.id.clone(),
                reason: "GUID do filtro invalido".into(),
            })?;

        // 3. Registra na BFE dentro da transacao aberta.
        filter_add(
            self.engine,
            filter,
            &descriptors,
            filter_guid,
            self.provider_guid,
            self.sublayer_guid,
        )?;

        // 4. Registra no AuditLogger interno de `wfp_write.rs`.
        let action = match filter.action {
            Action::Block => "block",
            Action::Permit => "permit",
        };
        self.audit_logger
            .record(
                "bfe_add",
                &filter.id,
                filter.layer(),
                action,
                &filter.app,
                &filter.why,
            )
            .map_err(|e| BackendError::AuditLog(e.to_string()))?;
        Ok(())
    }

    fn remove_filter(&mut self, id: &str) -> Result<(), BackendError> {
        if !self.in_tx {
            return Err(BackendError::NoTransactionOpen);
        }
        let filter_guid = guid_from_text(id).ok_or_else(|| BackendError::InvalidFilterSpec {
            id: id.into(),
            reason: "GUID do filtro invalido para remocao".into(),
        })?;

        // Nota de revisao (E2b): NAO abrir uma segunda sessao BFE (`open_bfe_engine(false)`) com
        // `FwpmTransactionBegin0` aqui dentro, pois `self.engine` ja detem o mutex global de
        // transacao de escrita da BFE (`self.in_tx == true`), o que causaria auto-deadlock ate
        // `FWP_E_TIMEOUT` (0x80320018).
        // TODO-VERIFICAR(#3): confirmar na VM se a sessao dinamica remove normalmente objetos
        // nao-persistentes orfaos ou se retorna `FWP_E_WRONG_SESSION` (0x8032000C) quando outra
        // sessao dinamica ainda estiver aberta.
        filter_delete(self.engine, id, filter_guid)?;

        self.audit_logger
            .record(
                "bfe_remove",
                id,
                "FWPM_LAYER_ALE_AUTH_CONNECT",
                "remove",
                "n/a",
                "remocao de filtro na BFE via RealWfpBackend",
            )
            .map_err(|e| BackendError::AuditLog(e.to_string()))?;
        Ok(())
    }

    fn list_provider_filters(&self) -> Result<Vec<InstalledFilter>, BackendError> {
        enumerate_ketamin_filters(self.engine, self.provider_guid, self.sublayer_guid)
    }

    fn install_panic_blocks(&mut self, app_paths: &[String]) -> Result<usize, BackendError> {
        if !self.in_tx {
            return Err(BackendError::NoTransactionOpen);
        }
        let layers = [
            (
                "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            ),
            (
                "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ),
            (
                "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4",
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            ),
            (
                "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6",
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ),
        ];
        let mut added = 0usize;
        for app in app_paths {
            let app_id = app_id_from_verified_path(app)?;
            let name_wide = to_wide_null("Ketamin Project Panico");
            let desc_wide = to_wide_null("Bloqueio total de panico sem excecao de interface");
            for &(layer_name, layer_key) in &layers {
                let id_str = crate::wfp_backend::panic_filter_guid_for(app, layer_name);
                let filter_guid =
                    guid_from_text(&id_str).ok_or_else(|| BackendError::InvalidFilterSpec {
                        id: id_str.clone(),
                        reason: "GUID de filtro de panico invalido".into(),
                    })?;
                let mut max_weight: u64 = u64::MAX;
                let mut provider_key_copy = self.provider_guid;
                let mut cond = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            byteBlob: app_id.ptr,
                        },
                    },
                };
                let mut runtime_filter_id: u64 = 0;
                let raw_filter = FWPM_FILTER0 {
                    filterKey: filter_guid,
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: name_wide.as_ptr().cast_mut(),
                        description: desc_wide.as_ptr().cast_mut(),
                    },
                    flags: 0,
                    providerKey: &mut provider_key_copy,
                    providerData: FWP_BYTE_BLOB {
                        size: 0,
                        data: null_mut(),
                    },
                    layerKey: layer_key,
                    subLayerKey: self.sublayer_guid,
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_VALUE0_0 {
                            uint64: &mut max_weight,
                        },
                    },
                    numFilterConditions: 1,
                    filterCondition: &mut cond,
                    action: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_ACTION0 {
                        r#type: FWP_ACTION_BLOCK,
                        Anonymous:
                            windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_ACTION0_0 {
                                filterType: GUID::from_u128(0),
                            },
                    },
                    Anonymous:
                        windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_FILTER0_0 {
                            rawContext: 0,
                        },
                    reserved: null_mut(),
                    filterId: 0,
                    effectiveWeight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_VALUE0_0 { uint8: 0 },
                    },
                };
                let code = unsafe {
                    FwpmFilterAdd0(self.engine, &raw_filter, null_mut(), &mut runtime_filter_id)
                };
                if code == FWP_E_ALREADY_EXISTS {
                    continue;
                }
                if code != 0 {
                    return Err(BackendError::Engine {
                        step: format!("install_panic_block({layer_name})"),
                        code,
                    });
                }
                added += 1;
                self.audit_logger
                    .record(
                        "bfe_panic_block",
                        &id_str,
                        layer_name,
                        "block",
                        app,
                        "bloqueio total de panico (peso u64::MAX, sem excecao de interface)",
                    )
                    .map_err(|e| BackendError::AuditLog(e.to_string()))?;
            }
        }
        Ok(added)
    }
}

#[cfg(test)]
mod tests {
    //! Testes unitarios de `wfp_write.rs`.
    //!
    //! **REGRA DE SEGURANCA DESTA MAQUINA**: nenhum teste aqui chama `FwpmEngineOpen0` nem toca
    //! na BFE do Windows. Testamos a trava `KETAMIN_LAB=1` + gravacao no `AuditLogger`, a montagem
    //! e validacao de condicoes WFP (`ALE_APP_ID`, `IP_LOCAL_INTERFACE`, `FLAGS` loopback) e a
    //! recusa de filtros fora do escopo dos nossos executaveis.

    use super::*;
    use ketamin_core::killswitch::{EnableRequest, Machine};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_log_path(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        env::temp_dir()
            .join(format!("ketamin-e2b-{tag}-{}-{id}", std::process::id()))
            .join("firewall.jsonl")
    }

    fn sample_filters(app: &str, luid: Option<u64>) -> Vec<FilterSpec> {
        let mut machine = Machine::default();
        let plan = machine
            .enable(EnableRequest {
                project_root: r"C:\Ketamin".into(),
                apps: vec![app.into()],
                lab_apps: vec![],
                lab_env: Some("1".into()),
                vpn_luid: luid,
                test_timeout_secs: None,
                now_secs: 100,
            })
            .unwrap();
        plan.add
    }

    #[test]
    fn real_backend_refuses_to_open_without_ketamin_lab_and_logs_reason() {
        let log_path = temp_log_path("refuse-open");
        let logger = AuditLogger::new(&log_path);

        // Passa `Some("0")` com lab_apps externo para nunca abrir a BFE e provar que a trava recusa antes.
        let res = RealWfpBackend::open_dynamic_with_lab(
            Some("0"),
            None,
            vec![r"D:\lab\probe.exe".into()],
            logger,
        );
        let err = match res {
            Ok(_) => panic!("RealWfpBackend deveria recusar sem KETAMIN_LAB=1"),
            Err(e) => e,
        };
        assert!(matches!(err, BackendError::LabGateRequired(_)));
        assert!(err.to_string().contains("KETAMIN_LAB=1"));

        // Modo producao (project_root presente e lab_apps vazio) dispensa KETAMIN_LAB=1
        // para open_dynamic, ensure_infrastructure e limpeza de filtros oficiais.
        assert!(!requires_lab_gate(Some(Path::new(r"C:\Ketamin")), &[]));
        assert!(requires_lab_gate(
            Some(Path::new(r"C:\Ketamin")),
            &[r"D:\lab\probe.exe".into()]
        ));
        assert!(requires_lab_gate(None, &[]));

        let reader = AuditLogger::new(&log_path);
        let records = reader.read_all().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].operation, "lab_refused");
        assert_eq!(records[0].guid, policy::PROVIDER_ID);
        assert!(records[0].reason.contains("KETAMIN_LAB=1 ausente"));

        if let Some(parent) = log_path.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn enforce_lab_gate_on_add_filter_logs_every_refused_filter_attempt() {
        let log_path = temp_log_path("refuse-add");
        let mut logger = AuditLogger::new(&log_path);

        let err = enforce_lab_gate(
            Some(""),
            &mut logger,
            "add_filter",
            "7e9b4c12-0a61-4d3e-9f8b-21c4a7d06004",
            "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
            r"C:\Ketamin\browsers\firefox\firefox.exe",
        )
        .unwrap_err();
        assert!(matches!(err, BackendError::LabGateRequired(_)));

        let records = logger.read_all().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].operation, "lab_refused");
        assert_eq!(records[0].guid, "7e9b4c12-0a61-4d3e-9f8b-21c4a7d06004");
        assert_eq!(records[0].layer, "FWPM_LAYER_ALE_AUTH_CONNECT_V4");

        if let Some(parent) = log_path.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn condition_descriptors_translate_catalog_v2_filters_accurately() {
        let root = Path::new(r"C:\Ketamin");
        let app = r"C:\Ketamin\browsers\firefox\firefox.exe";
        let specs = sample_filters(app, Some(0x0006_0000_0000_0001));
        assert_eq!(specs.len(), 6);

        // 1) Bloqueio base v4 (`...6004`): apenas ALE_APP_ID
        let block_v4 = build_wfp_condition_descriptors(&specs[0], Some(root), &[]).unwrap();
        assert_eq!(
            block_v4,
            vec![WfpConditionDescriptor::AleAppId {
                canonical_path: app.into()
            }]
        );

        // 2) Loopback v4 (`...6014`): ALE_APP_ID + FLAGS(FWP_CONDITION_FLAG_IS_LOOPBACK)
        let lo_v4 = build_wfp_condition_descriptors(&specs[2], Some(root), &[]).unwrap();
        assert_eq!(
            lo_v4,
            vec![
                WfpConditionDescriptor::AleAppId {
                    canonical_path: app.into()
                },
                WfpConditionDescriptor::FlagsLoopback {
                    flag_mask: FWP_CONDITION_FLAG_IS_LOOPBACK
                },
            ]
        );

        // 3) VPN LUID v4 (`...6024`): ALE_APP_ID + IP_LOCAL_INTERFACE(luid)
        let vpn_v4 = build_wfp_condition_descriptors(&specs[4], Some(root), &[]).unwrap();
        assert_eq!(
            vpn_v4,
            vec![
                WfpConditionDescriptor::AleAppId {
                    canonical_path: app.into()
                },
                WfpConditionDescriptor::IpLocalInterface {
                    luid: 0x0006_0000_0000_0001
                },
            ]
        );
    }

    #[test]
    fn condition_builder_rejects_filter_without_app_id_or_outside_project_scope() {
        let root = Path::new(r"C:\Ketamin");
        let app = r"C:\Ketamin\browsers\firefox\firefox.exe";
        let mut spec = sample_filters(app, Some(42)).remove(0);

        // 1) Sem caminho de executavel (tentativa de filtro global na maquina inteira): recusado!
        spec.app.clear();
        let err = build_wfp_condition_descriptors(&spec, Some(root), &[]).unwrap_err();
        assert!(matches!(err, BackendError::InvalidFilterSpec { .. }));
        assert!(err.to_string().contains("proibido criar filtro global"));

        // 2) Executavel do sistema fora da pasta do projeto: recusado!
        let mut outside_spec = sample_filters(app, Some(42)).remove(0);
        outside_spec.app = r"C:\Program Files\Mozilla Firefox\firefox.exe".into();
        let err_out = build_wfp_condition_descriptors(&outside_spec, Some(root), &[]).unwrap_err();
        assert!(matches!(err_out, BackendError::InvalidFilterSpec { .. }));
        assert!(err_out.to_string().contains("fora da pasta do projeto"));

        // 3) Mesmo em `lab_apps`, o Firefox habitual em `C:\Program Files\Mozilla Firefox` continua recusado!
        let denied_lab = vec![r"C:\Program Files\Mozilla Firefox\firefox.exe".to_string()];
        assert!(
            build_wfp_condition_descriptors(&outside_spec, Some(root), &denied_lab).is_err()
        );

        // 4) Um executavel de laboratorio valido (`C:\LabTools\curl.exe`) em `lab_apps` e aceito!
        outside_spec.app = r"C:\LabTools\curl.exe".into();
        let valid_lab = vec![r"C:\LabTools\curl.exe".to_string()];
        assert!(build_wfp_condition_descriptors(&outside_spec, Some(root), &valid_lab).is_ok());

        // 5) Peso acima de 15 ou zero: recusado!
        outside_spec.weight = 16;
        assert!(build_wfp_condition_descriptors(&outside_spec, Some(root), &valid_lab).is_err());
        outside_spec.weight = 0;
        assert!(build_wfp_condition_descriptors(&outside_spec, Some(root), &valid_lab).is_err());
    }
}
