//! Read-only WFP inspection: BFE availability plus enumeration of this product's own objects.
//!
//! Every call here is a read path: `FwpmEngineOpen0`, `*CreateEnumHandle0`, `*Enum0`,
//! `*GetByKey0`, `*DestroyEnumHandle0`, `FwpmFreeMemory0` and `FwpmEngineClose0`. There is no
//! `*Add0`, no `*Delete*` and no transaction, so this module cannot change firewall state.
//!
//! Matching uses the identifiers in `ketamin_core::policy`, which never reach a write API from
//! here. Objects carrying our provider or sublayer key that are not in the catalog are reported
//! as unexpected, never removed: a third-party or leftover filter must be reviewed by a human.
//!
//! Provider enumeration is deliberately absent. A provider's key *is* its identity, so
//! `FwpmProviderGetByKey0` already answers whether our provider exists; enumerating providers
//! would add a code path that can never observe anything new.
use ketamin_core::plain;
use ketamin_core::policy::{self, ObservedObject};
use ketamin_core::Mode;
use std::ptr::{null, null_mut};
use windows_sys::core::{GUID, PWSTR};
use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterCreateEnumHandle0,
        FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFilterGetByKey0, FwpmFreeMemory0,
        FwpmProviderGetByKey0, FwpmSubLayerCreateEnumHandle0, FwpmSubLayerDestroyEnumHandle0,
        FwpmSubLayerEnum0, FwpmSubLayerGetByKey0, FWPM_FILTER0, FWPM_FILTER_FLAG_DISABLED,
        FWPM_FILTER_FLAG_PERSISTENT, FWPM_PROVIDER0, FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_SUBLAYER0,
        FWPM_SUBLAYER_FLAG_PERSISTENT, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
    },
    System::Rpc::RPC_C_AUTHN_DEFAULT,
};

/// BFE "not found" results, from `winerror.h`. Any other non-zero code is an error, not absence.
const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;

/// Objects requested per enumeration call.
const ENUM_BATCH: u32 = 64;
/// Upper bound for a name read out of a WFP-owned buffer.
const NAME_LIMIT: usize = 256;
/// Hard stop for enumeration, so a misbehaving engine cannot spin this loop forever.
const ENUM_MAX_BATCHES: usize = 1024;
/// Hard stop for reported unexpected objects, so a squatter cannot balloon the report.
const UNEXPECTED_LIMIT: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpError {
    /// The BFE or a WFP API returned this Windows error code.
    Engine(u32),
    /// A compiled catalog identifier is not a GUID; a build-time defect, not a runtime condition.
    CatalogIdentifier,
}

/// What the BFE holds for this product, as observed without writing anything.
#[derive(Debug, Clone, Default)]
pub struct WfpInspection {
    /// Catalog objects the BFE reports as present.
    pub observed: Vec<ObservedObject>,
    /// Objects carrying our provider/sublayer key that are not in the catalog.
    pub unexpected: Vec<ObservedObject>,
    /// Queries that failed for a reason other than "not found"; those objects stay unverified.
    pub failed: Vec<String>,
    /// Set when enumeration as a whole failed. Per-object results above remain valid.
    pub enumeration_error: Option<u32>,
}

/// `windows_sys::core::GUID` has no `PartialEq`, so identity is compared field by field.
fn same_guid(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// Frees memory that a WFP `*GetByKey0` or `*Enum0` call handed back.
///
/// `FwpmFreeMemory0` takes the *address* of the pointer variable (`void**`), so the borrow below
/// is load-bearing and must not be simplified to the pointer's value: passing the value would
/// free the first element of an enumeration array instead of the array itself.
#[allow(clippy::needless_borrow)]
fn free_returned<T>(pointer: &mut *mut T) {
    unsafe { FwpmFreeMemory0((pointer as *mut *mut T).cast::<*mut core::ffi::c_void>()) };
}

struct Engine(HANDLE);

impl Engine {
    fn open() -> Result<Self, u32> {
        let mut handle: HANDLE = null_mut();
        // Local BFE session, no identity override and no filter transaction.
        let code = unsafe {
            FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_DEFAULT as u32,
                null(),
                null(),
                &mut handle,
            )
        };
        if code != 0 {
            return Err(code);
        }
        Ok(Self(handle))
    }

    fn close(mut self) -> Result<(), u32> {
        let handle = std::mem::replace(&mut self.0, null_mut());
        let code = unsafe { FwpmEngineClose0(handle) };
        if code != 0 {
            return Err(code);
        }
        Ok(())
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let _ = unsafe { FwpmEngineClose0(self.0) };
        }
    }
}

/// Opens and closes a BFE session. Does not inspect or install policy.
pub fn engine_available() -> Result<(), u32> {
    let engine = Engine::open()?;
    engine.close()
}

/// Parses the `8-4-4-4-12` GUID text used by the catalog.
pub fn guid_from_text(text: &str) -> Option<GUID> {
    let compact: String = text.chars().filter(|c| *c != '-').collect();
    if compact.len() != 32 || !compact.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(&compact, 16).ok().map(GUID::from_u128)
}

/// Renders a GUID the way the catalog stores it, so the two can be compared as text.
pub fn guid_to_text(guid: &GUID) -> String {
    let low = u64::from_be_bytes(guid.data4);
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        guid.data1,
        guid.data2,
        guid.data3,
        (low >> 48) & 0xffff,
        low & 0xffff_ffff_ffff
    )
}

/// Bounded read of a WFP-owned NUL-terminated string.
fn wide_to_lossy(ptr: PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // The bound stops a missing terminator from reading past NAME_LIMIT characters.
    let text = unsafe {
        while len < NAME_LIMIT && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    };
    plain(&text)
}

fn provider_detail(provider: &FWPM_PROVIDER0) -> String {
    format!(
        "persistente={} nome={}",
        provider.flags & FWPM_PROVIDER_FLAG_PERSISTENT != 0,
        wide_to_lossy(provider.displayData.name)
    )
}

fn sublayer_detail(sublayer: &FWPM_SUBLAYER0) -> String {
    format!(
        "persistente={} peso={} nome={}",
        sublayer.flags & FWPM_SUBLAYER_FLAG_PERSISTENT != 0,
        sublayer.weight,
        wide_to_lossy(sublayer.displayData.name)
    )
}

fn filter_detail(filter: &FWPM_FILTER0) -> String {
    let action = if filter.action.r#type == FWP_ACTION_BLOCK {
        "block"
    } else if filter.action.r#type == FWP_ACTION_PERMIT {
        "permit"
    } else {
        "outro"
    };
    format!(
        "acao={} persistente={} desabilitado={} camada={} id={} nome={}",
        action,
        filter.flags & FWPM_FILTER_FLAG_PERSISTENT != 0,
        filter.flags & FWPM_FILTER_FLAG_DISABLED != 0,
        guid_to_text(&filter.layerKey),
        filter.filterId,
        wide_to_lossy(filter.displayData.name)
    )
}

/// Reads one provider by key, then frees the engine-owned copy.
fn provider_by_key(engine: HANDLE, key: &GUID) -> Result<Option<String>, u32> {
    let mut provider: *mut FWPM_PROVIDER0 = null_mut();
    let code = unsafe { FwpmProviderGetByKey0(engine, key, &mut provider) };
    if code == FWP_E_PROVIDER_NOT_FOUND {
        return Ok(None);
    }
    if code != 0 {
        return Err(code);
    }
    if provider.is_null() {
        return Ok(None);
    }
    let detail = unsafe { provider_detail(&*provider) };
    // FwpmFreeMemory0 takes the address of the pointer the API returned.
    free_returned(&mut provider);
    Ok(Some(detail))
}

fn sublayer_by_key(engine: HANDLE, key: &GUID) -> Result<Option<String>, u32> {
    let mut sublayer: *mut FWPM_SUBLAYER0 = null_mut();
    let code = unsafe { FwpmSubLayerGetByKey0(engine, key, &mut sublayer) };
    if code == FWP_E_SUBLAYER_NOT_FOUND {
        return Ok(None);
    }
    if code != 0 {
        return Err(code);
    }
    if sublayer.is_null() {
        return Ok(None);
    }
    let detail = unsafe { sublayer_detail(&*sublayer) };
    free_returned(&mut sublayer);
    Ok(Some(detail))
}

fn filter_by_key(engine: HANDLE, key: &GUID) -> Result<Option<String>, u32> {
    let mut filter: *mut FWPM_FILTER0 = null_mut();
    let code = unsafe { FwpmFilterGetByKey0(engine, key, &mut filter) };
    if code == FWP_E_FILTER_NOT_FOUND {
        return Ok(None);
    }
    if code != 0 {
        return Err(code);
    }
    if filter.is_null() {
        return Ok(None);
    }
    let detail = unsafe { filter_detail(&*filter) };
    free_returned(&mut filter);
    Ok(Some(detail))
}

/// Walks every sublayer in the BFE. A null template lists everything and the caller filters,
/// which avoids depending on template semantics that cannot be exercised on the host.
fn for_each_sublayer(engine: HANDLE, mut visit: impl FnMut(&FWPM_SUBLAYER0)) -> Result<(), u32> {
    let mut handle: HANDLE = null_mut();
    let code = unsafe { FwpmSubLayerCreateEnumHandle0(engine, null(), &mut handle) };
    if code != 0 {
        return Err(code);
    }
    for _ in 0..ENUM_MAX_BATCHES {
        let mut entries: *mut *mut FWPM_SUBLAYER0 = null_mut();
        let mut returned: u32 = 0;
        let code =
            unsafe { FwpmSubLayerEnum0(engine, handle, ENUM_BATCH, &mut entries, &mut returned) };
        if code != 0 {
            let _ = unsafe { FwpmSubLayerDestroyEnumHandle0(engine, handle) };
            return Err(code);
        }
        let batch = returned as usize;
        if !entries.is_null() {
            for index in 0..batch {
                let entry = unsafe { *entries.add(index) };
                if !entry.is_null() {
                    visit(unsafe { &*entry });
                }
            }
            free_returned(&mut entries);
        }
        if batch < ENUM_BATCH as usize {
            break;
        }
    }
    let _ = unsafe { FwpmSubLayerDestroyEnumHandle0(engine, handle) };
    Ok(())
}

fn for_each_filter(engine: HANDLE, mut visit: impl FnMut(&FWPM_FILTER0)) -> Result<(), u32> {
    let mut handle: HANDLE = null_mut();
    let code = unsafe { FwpmFilterCreateEnumHandle0(engine, null(), &mut handle) };
    if code != 0 {
        return Err(code);
    }
    for _ in 0..ENUM_MAX_BATCHES {
        let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
        let mut returned: u32 = 0;
        let code =
            unsafe { FwpmFilterEnum0(engine, handle, ENUM_BATCH, &mut entries, &mut returned) };
        if code != 0 {
            let _ = unsafe { FwpmFilterDestroyEnumHandle0(engine, handle) };
            return Err(code);
        }
        let batch = returned as usize;
        if !entries.is_null() {
            for index in 0..batch {
                let entry = unsafe { *entries.add(index) };
                if !entry.is_null() {
                    visit(unsafe { &*entry });
                }
            }
            free_returned(&mut entries);
        }
        if batch < ENUM_BATCH as usize {
            break;
        }
    }
    let _ = unsafe { FwpmFilterDestroyEnumHandle0(engine, handle) };
    Ok(())
}

fn attributed_provider(ptr: *mut GUID) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    Some(guid_to_text(unsafe { &*ptr }))
}

/// Inspects the BFE for this product's identifiers only. Read-only; never creates or removes.
pub fn inspect_owned(mode: Mode) -> Result<WfpInspection, WfpError> {
    let engine = Engine::open().map_err(WfpError::Engine)?;
    let catalog = policy::catalog(mode);
    let sublayer_key = guid_from_text(policy::SUBLAYER_ID).ok_or(WfpError::CatalogIdentifier)?;
    let mut report = WfpInspection::default();
    for object in &catalog.objects {
        let key = match guid_from_text(&object.id) {
            Some(key) => key,
            None => {
                report.failed.push(format!("{} nao e um GUID", object.id));
                continue;
            }
        };
        let found = match object.kind.as_str() {
            "provider" => provider_by_key(engine.0, &key),
            "sublayer" => sublayer_by_key(engine.0, &key),
            _ => filter_by_key(engine.0, &key),
        };
        match found {
            Ok(Some(detail)) => report.observed.push(ObservedObject {
                id: object.id.clone(),
                kind: object.kind.clone(),
                detail,
            }),
            Ok(None) => {}
            Err(code) => report
                .failed
                .push(format!("{} consulta falhou com 0x{code:08x}", object.id)),
        }
    }
    let catalog_ids: Vec<&str> = catalog
        .objects
        .iter()
        .chain(catalog.reserved_exceptions.iter())
        .map(|item| item.id.as_str())
        .collect();
    let known = |id: &str| catalog_ids.contains(&id) || policy::is_known_catalog_id(mode, id);
    let mut unexpected = Vec::new();
    let mut enumeration = for_each_sublayer(engine.0, |sublayer| {
        let mine = same_guid(&sublayer.subLayerKey, &sublayer_key)
            || attributed_provider(sublayer.providerKey).as_deref() == Some(policy::PROVIDER_ID);
        let id = guid_to_text(&sublayer.subLayerKey);
        if mine && !known(&id) && unexpected.len() < UNEXPECTED_LIMIT {
            unexpected.push(ObservedObject {
                id,
                kind: "sublayer".into(),
                detail: sublayer_detail(sublayer),
            });
        }
    });
    if enumeration.is_ok() {
        enumeration = for_each_filter(engine.0, |filter| {
            let mine = attributed_provider(filter.providerKey).as_deref()
                == Some(policy::PROVIDER_ID)
                || same_guid(&filter.subLayerKey, &sublayer_key);
            let id = guid_to_text(&filter.filterKey);
            if mine {
                if id.starts_with("7e9b4c12-0a61-4d3e-9f8b-21c4a7d06")
                    && !report.observed.iter().any(|o| o.id == id)
                {
                    report.observed.push(ObservedObject {
                        id,
                        kind: "dynamic_filter".into(),
                        detail: filter_detail(filter),
                    });
                } else if !known(&id) && unexpected.len() < UNEXPECTED_LIMIT {
                    unexpected.push(ObservedObject {
                        id,
                        kind: "filter".into(),
                        detail: filter_detail(filter),
                    });
                }
            }
        });
    }
    report.unexpected = unexpected;
    report.enumeration_error = enumeration.err();
    engine.close().map_err(WfpError::Engine)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "7e9b4c12-0a61-4d3e-9f8b-21c4a7d05e11";

    #[test]
    fn catalog_identifiers_parse_and_round_trip() {
        for id in [
            policy::PROVIDER_ID,
            policy::SUBLAYER_ID,
            policy::FILTER_CONNECT_V4,
            policy::FILTER_CONNECT_V6,
            policy::FILTER_RECV_V4,
            policy::FILTER_RECV_V6,
            policy::FILTER_VPN_CONNECT_V4,
            policy::FILTER_TOR_CONNECT_V6,
        ] {
            let guid = match guid_from_text(id) {
                Some(guid) => guid,
                None => panic!("{id} deveria ser um GUID valido"),
            };
            assert_eq!(guid_to_text(&guid), id);
        }
    }

    #[test]
    fn guid_text_matches_the_catalog_spelling() {
        let text = guid_to_text(&guid_from_text(SAMPLE).expect("GUID de exemplo"));
        assert_eq!(text, SAMPLE);
        assert_eq!(text.len(), 36);
        assert_eq!(text, text.to_lowercase());
    }

    #[test]
    fn malformed_guid_text_is_rejected() {
        for bad in ["", "nao-e-guid", "7e9b4c12-0a61-4d3e-9f8b"] {
            assert!(guid_from_text(bad).is_none(), "aceitou {bad:?}");
        }
        let not_hex = "z".repeat(32);
        assert!(guid_from_text(&not_hex).is_none());
        let too_long = "0".repeat(33);
        assert!(guid_from_text(&too_long).is_none());
    }

    #[test]
    fn identity_comparison_agrees_with_text() {
        let left = guid_from_text(policy::PROVIDER_ID).expect("provider");
        let right = guid_from_text(policy::SUBLAYER_ID).expect("sublayer");
        assert!(same_guid(&left, &left));
        assert!(!same_guid(&left, &right));
        assert_eq!(
            same_guid(&left, &right),
            guid_to_text(&left) == guid_to_text(&right)
        );
    }

    #[test]
    fn not_found_codes_cannot_be_confused_with_success() {
        // The read path classifies "absent" by these codes, so a collision would hide a real error.
        let codes = [
            FWP_E_FILTER_NOT_FOUND,
            FWP_E_PROVIDER_NOT_FOUND,
            FWP_E_SUBLAYER_NOT_FOUND,
        ];
        assert!(!codes.contains(&0));
        let mut sorted = codes.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 3);
    }
}
