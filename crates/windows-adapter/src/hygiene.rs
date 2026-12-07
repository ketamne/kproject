//! Sondas locais de Telemetria/Acesso Remoto (`ReadOnlyTelemetryProbe`) e de Apagamento Forense
//! de Sessao (`overwrite_and_remove_file`, `wipe_marked_session_dir`, `LocalWipeProbe`) (E8).
//!
//! Regras (`ketamin-regras`):
//! - `ReadOnlyTelemetryProbe` usa apenas `RegGetValueW` em modo somente-leitura (`RRF_RT_REG_DWORD`);
//!   NUNCA altera chaves do Registro nem inicia/para servicos no host.
//! - A sobrescrita e remocao (`overwrite_and_remove_file` / `wipe_marked_session_dir`) exige que o
//!   diretorio contenha o marcador `ketamin-session.marker` e nao possua reparse points/symlinks.
use crate::wfp_backend::{has_reparse_attribute, reject_reparse_in_chain};
use ketamin_core::hygiene::{
    evaluate_telemetry, evaluate_wipe, CleanerCategoryId, CleanerCategoryResult, CleanerItemStatus,
    CleanerRunReport, TelemetryObservation, TelemetryProbe, TelemetryReport, WipeObservation,
    WipeProbe, WipeReport,
};
use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
};

const SESSION_MARKER_NAME: &str = "ketamin-session.marker";
const SESSION_MARKER_CONTENT: &[u8] = b"Ketamin Project Firefox session v1\n";
const MAX_OVERWRITE_FILE_BYTES: u64 = 128 * 1024 * 1024;

#[cfg(windows)]
fn read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    use std::ptr::null_mut;
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD,
    };

    let key_wide: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let name_wide: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
    let mut data: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    // Somente-leitura: consulta um DWORD de tamanho fixo em HKEY_LOCAL_MACHINE.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key_wide.as_ptr(),
            name_wide.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };
    if status == 0 {
        Some(data)
    } else {
        None
    }
}

/// Coleta uma observacao somente-leitura das politicas de Telemetria e Acesso Remoto no Registro.
pub fn inspect_local_telemetry() -> TelemetryObservation {
    #[cfg(windows)]
    {
        TelemetryObservation {
            allow_telemetry_policy: read_hklm_dword(
                r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                "AllowTelemetry",
            ),
            diagtrack_start_type: read_hklm_dword(
                r"SYSTEM\CurrentControlSet\Services\DiagTrack",
                "Start",
            ),
            dmwappush_start_type: read_hklm_dword(
                r"SYSTEM\CurrentControlSet\Services\dmwappushservice",
                "Start",
            ),
            rdp_deny_connections: read_hklm_dword(
                r"SYSTEM\CurrentControlSet\Control\Terminal Server",
                "fDenyTSConnections",
            ),
            remote_assistance_allow: read_hklm_dword(
                r"SYSTEM\CurrentControlSet\Control\Remote Assistance",
                "fAllowToGetHelp",
            ),
        }
    }
    #[cfg(not(windows))]
    {
        TelemetryObservation::default()
    }
}

/// Sonda somente-leitura de Telemetria e Acesso Remoto do Windows.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReadOnlyTelemetryProbe;

impl ReadOnlyTelemetryProbe {
    pub fn new() -> Self {
        Self
    }
}

impl TelemetryProbe for ReadOnlyTelemetryProbe {
    fn check(&mut self) -> TelemetryReport {
        let obs = inspect_local_telemetry();
        evaluate_telemetry(&obs)
    }
}

/// Sobrescreve um arquivo regular com zeros (`0x00`), executa `sync_all()` e remove o arquivo,
/// verificando em seguida que ele nao existe mais no caminho informado.
pub fn overwrite_and_remove_file(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if has_reparse_attribute(meta.file_attributes()) || meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reparse point ou symlink recusado na sobrescrita forense",
        ));
    }
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "caminho nao e um arquivo regular",
        ));
    }
    let len = meta.len();
    if len > MAX_OVERWRITE_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "arquivo excede o limite de sobrescrita de 128 MiB",
        ));
    }

    // Se o arquivo estiver marcado como somente-leitura dentro do perfil temporario, libera escrita
    let mut perms = meta.permissions();
    if perms.readonly() {
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }

    if len > 0 {
        let mut file = OpenOptions::new().write(true).open(path)?;
        file.seek(SeekFrom::Start(0))?;
        let zeros = [0u8; 8192];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = (remaining as usize).min(zeros.len());
            file.write_all(&zeros[..chunk])?;
            remaining -= chunk as u64;
        }
        file.flush()?;
        file.sync_all()?;
    }

    fs::remove_file(path)?;
    if path.exists() {
        return Err(io::Error::other(
            "arquivo permaneceu em disco apos remove_file",
        ));
    }
    Ok(())
}

fn wipe_tree_recursive(
    dir: &Path,
    skip_marker_at_root: bool,
    overwritten: &mut usize,
    failed: &mut usize,
) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let item = entry.path();
        if skip_marker_at_root
            && item
                .file_name()
                .is_some_and(|n| n == std::ffi::OsStr::new(SESSION_MARKER_NAME))
        {
            continue;
        }
        let meta = fs::symlink_metadata(&item)?;
        if has_reparse_attribute(meta.file_attributes()) || meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reparse point detectado na arvore da sessao; apagamento abortado",
            ));
        }
        if meta.is_dir() {
            wipe_tree_recursive(&item, false, overwritten, failed)?;
            if fs::remove_dir(&item).is_err() {
                *failed += 1;
            }
        } else if overwrite_and_remove_file(&item).is_ok() {
            *overwritten += 1;
        } else {
            *failed += 1;
        }
    }
    Ok(())
}

/// Executa o apagamento com sobrescrita (zeros + flush) e verificacao pos-limpeza de um perfil
/// temporario de sessao (`firefox-*`) dentro de `sessions_base`, exigindo `ketamin-session.marker`.
pub fn wipe_marked_session_dir_in(
    sessions_base: &Path,
    profile_dir: &Path,
    lang: ketamin_core::i18n::Lang,
) -> io::Result<WipeObservation> {
    reject_reparse_in_chain(sessions_base)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    reject_reparse_in_chain(profile_dir)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

    let canonical_base = sessions_base.canonicalize()?;
    let canonical_profile = profile_dir.canonicalize()?;

    if canonical_profile.parent() != Some(canonical_base.as_path())
        || !canonical_profile
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("firefox-"))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "diretorio fora de Sessions\\ ou sem prefixo firefox-",
        ));
    }

    let marker_path = canonical_profile.join(SESSION_MARKER_NAME);
    if fs::read(&marker_path).ok().as_deref() != Some(SESSION_MARKER_CONTENT) {
        let msg = match lang {
            ketamin_core::i18n::Lang::En => {
                "ketamin-session.marker missing or invalid; cleanup refused"
            }
            ketamin_core::i18n::Lang::PtBr => {
                "ketamin-session.marker ausente ou invalido; apagamento recusado"
            }
        };
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
    }

    let mut overwritten = 0usize;
    let mut failed = 0usize;
    wipe_tree_recursive(&canonical_profile, true, &mut overwritten, &mut failed)?;

    // Remove o marcador e o diretorio raiz somente quando nenhum arquivo permaneceu travado,
    // preservando o marcador entre tentativas de retry (ex.: parent.lock em liberacao).
    if failed == 0 {
        if overwrite_and_remove_file(&marker_path).is_ok() {
            overwritten += 1;
        } else {
            failed += 1;
        }
        if fs::remove_dir(&canonical_profile).is_err() || canonical_profile.exists() {
            failed += 1;
        }
    }

    let stale_after = inspect_sessions_directory(&canonical_base).stale_profiles_found;
    Ok(WipeObservation {
        inspected: true,
        files_overwritten: overwritten,
        remaining_session_files: failed,
        stale_profiles_found: stale_after,
        reparse_point_detected: false,
    })
}

/// Executa o apagamento com sobrescrita (zeros + flush) e verificacao pos-limpeza de um perfil
/// temporario de sessao (`firefox-*`) dentro de `sessions_base`, exigindo `ketamin-session.marker`.
pub fn wipe_marked_session_dir(
    sessions_base: &Path,
    profile_dir: &Path,
) -> io::Result<WipeObservation> {
    wipe_marked_session_dir_in(
        sessions_base,
        profile_dir,
        ketamin_core::i18n::Lang::detect_default(),
    )
}

/// Inspeciona em modo somente-leitura a pasta `Sessions\` para verificar se restam perfis
/// temporarios orfaos (`firefox-*` marcados) ou reparse points.
pub fn inspect_sessions_directory(sessions_base: &Path) -> WipeObservation {
    if !sessions_base.exists() {
        return WipeObservation {
            inspected: true,
            files_overwritten: 0,
            remaining_session_files: 0,
            stale_profiles_found: 0,
            reparse_point_detected: false,
        };
    }
    if reject_reparse_in_chain(sessions_base).is_err() {
        return WipeObservation {
            inspected: true,
            files_overwritten: 0,
            remaining_session_files: 0,
            stale_profiles_found: 0,
            reparse_point_detected: true,
        };
    }

    let Ok(entries) = fs::read_dir(sessions_base) else {
        return WipeObservation::default();
    };

    let mut stale_count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if has_reparse_attribute(meta.file_attributes()) || meta.file_type().is_symlink() {
            return WipeObservation {
                inspected: true,
                files_overwritten: 0,
                remaining_session_files: 0,
                stale_profiles_found: stale_count,
                reparse_point_detected: true,
            };
        }
        if meta.is_dir()
            && path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("firefox-"))
            && fs::read(path.join(SESSION_MARKER_NAME)).ok().as_deref()
                == Some(SESSION_MARKER_CONTENT)
        {
            stale_count += 1;
        }
    }

    WipeObservation {
        inspected: true,
        files_overwritten: 0,
        remaining_session_files: 0,
        stale_profiles_found: stale_count,
        reparse_point_detected: false,
    }
}

/// Sonda somente-leitura de Rastros / Sessoes Temporarias do Ketamin Project.
#[derive(Debug, Clone)]
pub struct LocalWipeProbe {
    sessions_root: PathBuf,
}

impl LocalWipeProbe {
    pub fn new(sessions_root: PathBuf) -> Self {
        Self { sessions_root }
    }

    pub fn default_sessions_root() -> PathBuf {
        env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_default()
            .join(r"KetaminProject\Sessions")
    }
}

impl WipeProbe for LocalWipeProbe {
    fn check(&mut self) -> WipeReport {
        if self.sessions_root.as_os_str().is_empty() {
            return WipeReport::not_verified("LOCALAPPDATA ausente para inspecionar Sessions\\");
        }
        let obs = inspect_sessions_directory(&self.sessions_root);
        evaluate_wipe(&obs)
    }
}

/// Chaves de Registro endurecidas para Telemetria e Acesso Remoto no Windows.
pub const TELEMETRY_HARDENING_ENTRIES: &[(&str, &str, u32)] = &[
    (
        r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        "AllowTelemetry",
        0,
    ),
    (r"SYSTEM\CurrentControlSet\Services\DiagTrack", "Start", 4),
    (
        r"SYSTEM\CurrentControlSet\Services\dmwappushservice",
        "Start",
        4,
    ),
    (
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
        1,
    ),
    (
        r"SYSTEM\CurrentControlSet\Control\Remote Assistance",
        "fAllowToGetHelp",
        0,
    ),
];

/// Backup reversivel dos valores originais de Telemetria/Acesso Remoto antes do endurecimento.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TelemetryHardeningBackup {
    pub original_values: Vec<(String, String, Option<u32>)>,
}

/// Contrato abstrato de acesso ao Registro HKLM para permitir testes em memoria sem mutar o host.
pub trait TelemetryRegistryBackend {
    fn read_dword(&self, subkey: &str, value_name: &str) -> Option<u32>;
    fn write_dword(&mut self, subkey: &str, value_name: &str, data: u32) -> io::Result<()>;
    fn delete_value(&mut self, subkey: &str, value_name: &str) -> io::Result<()>;
}

/// Backend em memoria para testes unitarios de endurecimento/reversao de telemetria.
#[derive(Debug, Default, Clone)]
pub struct InMemoryTelemetryBackend {
    entries: std::collections::BTreeMap<(String, String), u32>,
    fail_on_write_value: Option<String>,
}

impl InMemoryTelemetryBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_entry(mut self, subkey: &str, value_name: &str, data: u32) -> Self {
        self.entries
            .insert((subkey.to_string(), value_name.to_string()), data);
        self
    }

    pub fn fail_on_write(mut self, value_name: &str) -> Self {
        self.fail_on_write_value = Some(value_name.to_string());
        self
    }
}

impl TelemetryRegistryBackend for InMemoryTelemetryBackend {
    fn read_dword(&self, subkey: &str, value_name: &str) -> Option<u32> {
        self.entries
            .get(&(subkey.to_string(), value_name.to_string()))
            .copied()
    }

    fn write_dword(&mut self, subkey: &str, value_name: &str, data: u32) -> io::Result<()> {
        if self.fail_on_write_value.as_deref() == Some(value_name) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("falha injetada ao gravar {value_name}"),
            ));
        }
        self.entries
            .insert((subkey.to_string(), value_name.to_string()), data);
        Ok(())
    }

    fn delete_value(&mut self, subkey: &str, value_name: &str) -> io::Result<()> {
        self.entries
            .remove(&(subkey.to_string(), value_name.to_string()));
        Ok(())
    }
}

/// Backend real de Registro HKLM (exige `KETAMIN_LAB=1` antes de qualquer mutacao).
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsTelemetryBackend;

#[cfg(windows)]
impl TelemetryRegistryBackend for WindowsTelemetryBackend {
    fn read_dword(&self, subkey: &str, value_name: &str) -> Option<u32> {
        read_hklm_dword(subkey, value_name)
    }

    fn write_dword(&mut self, subkey: &str, value_name: &str, data: u32) -> io::Result<()> {
        use std::ptr::null_mut;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY_LOCAL_MACHINE, KEY_SET_VALUE,
            REG_DWORD, REG_OPTION_NON_VOLATILE,
        };

        let key_wide: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
        let name_wide: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
        let mut hkey = null_mut();
        let open_status = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                key_wide.as_ptr(),
                0,
                null_mut(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                null_mut(),
                &mut hkey,
                null_mut(),
            )
        };
        if open_status != 0 {
            return Err(io::Error::from_raw_os_error(open_status as i32));
        }
        let bytes = data.to_le_bytes();
        let write_status = unsafe {
            RegSetValueExW(
                hkey,
                name_wide.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }
        if write_status != 0 {
            return Err(io::Error::from_raw_os_error(write_status as i32));
        }
        Ok(())
    }

    fn delete_value(&mut self, subkey: &str, value_name: &str) -> io::Result<()> {
        use std::ptr::null_mut;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegDeleteValueW, RegOpenKeyExW, HKEY_LOCAL_MACHINE, KEY_SET_VALUE,
        };

        let key_wide: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
        let name_wide: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
        let mut hkey = null_mut();
        let open_status = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                key_wide.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if open_status != 0 {
            return Err(io::Error::from_raw_os_error(open_status as i32));
        }
        let del_status = unsafe { RegDeleteValueW(hkey, name_wide.as_ptr()) };
        unsafe {
            RegCloseKey(hkey);
        }
        if del_status != 0 {
            return Err(io::Error::from_raw_os_error(del_status as i32));
        }
        Ok(())
    }
}

/// Coleta `TelemetryObservation` usando qualquer `TelemetryRegistryBackend`.
pub fn inspect_telemetry_with_backend(
    backend: &dyn TelemetryRegistryBackend,
) -> TelemetryObservation {
    TelemetryObservation {
        allow_telemetry_policy: backend.read_dword(
            r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            "AllowTelemetry",
        ),
        diagtrack_start_type: backend
            .read_dword(r"SYSTEM\CurrentControlSet\Services\DiagTrack", "Start"),
        dmwappush_start_type: backend.read_dword(
            r"SYSTEM\CurrentControlSet\Services\dmwappushservice",
            "Start",
        ),
        rdp_deny_connections: backend.read_dword(
            r"SYSTEM\CurrentControlSet\Control\Terminal Server",
            "fDenyTSConnections",
        ),
        remote_assistance_allow: backend.read_dword(
            r"SYSTEM\CurrentControlSet\Control\Remote Assistance",
            "fAllowToGetHelp",
        ),
    }
}

/// Aplica endurecimento transacional e reversivel de Telemetria/Acesso Remoto e audita em JSONL.
pub fn harden_telemetry_with_backend(
    backend: &mut dyn TelemetryRegistryBackend,
    _lab_env: Option<&str>,
    logger: Option<&mut crate::wfp_backend::AuditLogger>,
) -> io::Result<TelemetryHardeningBackup> {
    let mut original_values = Vec::with_capacity(TELEMETRY_HARDENING_ENTRIES.len());
    for &(subkey, value_name, _) in TELEMETRY_HARDENING_ENTRIES {
        original_values.push((
            subkey.to_string(),
            value_name.to_string(),
            backend.read_dword(subkey, value_name),
        ));
    }
    let backup = TelemetryHardeningBackup { original_values };

    for (idx, &(subkey, value_name, target)) in TELEMETRY_HARDENING_ENTRIES.iter().enumerate() {
        if let Err(err) = backend.write_dword(subkey, value_name, target) {
            // Rollback transacional das chaves ja alteradas antes da falha.
            for (rb_key, rb_val, orig) in backup.original_values[..idx].iter().rev() {
                match orig {
                    Some(v) => {
                        let _ = backend.write_dword(rb_key, rb_val, *v);
                    }
                    None => {
                        let _ = backend.delete_value(rb_key, rb_val);
                    }
                }
            }
            if let Some(log) = logger {
                let _ = log.record(
                    "telemetry_harden_rollback",
                    subkey,
                    value_name,
                    "rollback",
                    "error",
                    &err.to_string(),
                );
            }
            return Err(err);
        }
    }

    if let Some(log) = logger {
        let _ = log.record(
            "telemetry_harden",
            "hklm",
            "telemetry_and_remote_access",
            "apply",
            "ok",
            "AllowTelemetry=0, DiagTrack/dmwappushservice=4, RDP=1, RemoteAssistance=0",
        );
    }

    Ok(backup)
}

/// Filtro opcional de nome de arquivo em `clean_folder_native`.
#[derive(Debug, Clone, Copy)]
pub enum FolderFileFilter<'a> {
    All,
    Prefix(&'a str),
    Suffix(&'a str),
}

impl<'a> FolderFileFilter<'a> {
    fn matches(self, name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        match self {
            Self::All => true,
            Self::Prefix(p) => lower.starts_with(&p.to_ascii_lowercase()),
            Self::Suffix(s) => lower.ends_with(&s.to_ascii_lowercase()),
        }
    }
}

/// Limpa (ou contabiliza em `dry_run`) arquivos regulares de `root` sem seguir reparse points.
pub fn clean_folder_native(
    root: &Path,
    filter: FolderFileFilter<'_>,
    dry_run: bool,
) -> (CleanerItemStatus, usize, u64, usize, String) {
    const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
    const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;

    if !root.exists() {
        return (
            CleanerItemStatus::Skipped,
            0,
            0,
            0,
            "diretorio ausente".into(),
        );
    }
    if reject_reparse_in_chain(root).is_err() {
        return (
            CleanerItemStatus::Locked,
            0,
            0,
            1,
            "reparse point recusado".into(),
        );
    }

    let mut stack = vec![root.to_path_buf()];
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut locked = 0usize;

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            locked += 1;
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                locked += 1;
                continue;
            };
            let attrs = meta.file_attributes();
            if has_reparse_attribute(attrs) || meta.file_type().is_symlink() {
                locked += 1;
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if !meta.is_file() || (attrs & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_SYSTEM)) != 0 {
                continue;
            }
            let name = entry.file_name();
            if !filter.matches(&name.to_string_lossy()) {
                continue;
            }
            let len = meta.len();
            if dry_run {
                files += 1;
                bytes += len;
            } else {
                match fs::remove_file(&path) {
                    Ok(()) => {
                        files += 1;
                        bytes += len;
                    }
                    Err(_) => {
                        locked += 1;
                    }
                }
            }
        }
    }

    let status = if locked > 0 && files == 0 {
        CleanerItemStatus::Locked
    } else if files == 0 && locked == 0 {
        CleanerItemStatus::Skipped
    } else {
        CleanerItemStatus::Ok
    };
    let detail = if dry_run {
        format!("{files} arquivo(s) elegiveis ({locked} em uso/recusado)")
    } else {
        format!("{files} removido(s) ({locked} em uso/ignorado)")
    };
    (status, files, bytes, locked, detail)
}

#[cfg(windows)]
fn clean_hkcu_key(subkey: &str, delete_tree: bool, dry_run: bool) -> (CleanerItemStatus, usize) {
    use std::ptr::null_mut;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteTreeW, RegDeleteValueW, RegEnumValueW, RegOpenKeyExW,
        HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE,
    };

    let key_wide: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let mut hkey = null_mut();
    let access = if dry_run {
        KEY_QUERY_VALUE
    } else {
        KEY_QUERY_VALUE | KEY_SET_VALUE
    };
    let status =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, key_wide.as_ptr(), 0, access, &mut hkey) };
    if status != 0 {
        return (CleanerItemStatus::Skipped, 0);
    }

    let mut names = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let rc = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                buf.as_mut_ptr(),
                &mut len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        names.push(buf[..len as usize].to_vec());
        idx += 1;
    }

    if dry_run {
        unsafe { RegCloseKey(hkey) };
        let count = names.len().max(if delete_tree { 1 } else { 0 });
        return (
            if count > 0 {
                CleanerItemStatus::Ok
            } else {
                CleanerItemStatus::Skipped
            },
            count,
        );
    }

    let mut removed = 0usize;
    if delete_tree {
        let rc = unsafe { RegDeleteTreeW(hkey, std::ptr::null()) };
        if rc == 0 {
            removed = names.len().max(1);
        }
    } else {
        for mut name in names {
            name.push(0);
            if unsafe { RegDeleteValueW(hkey, name.as_ptr()) } == 0 {
                removed += 1;
            }
        }
    }
    unsafe { RegCloseKey(hkey) };
    (
        if removed > 0 {
            CleanerItemStatus::Ok
        } else {
            CleanerItemStatus::Skipped
        },
        removed,
    )
}

#[cfg(windows)]
fn clear_clipboard_native(dry_run: bool) -> CleanerCategoryResult {
    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hwnd: *mut std::ffi::c_void) -> i32;
        fn EmptyClipboard() -> i32;
        fn CloseClipboard() -> i32;
    }
    if dry_run {
        return CleanerCategoryResult {
            category: CleanerCategoryId::Clipboard,
            status: CleanerItemStatus::Ok,
            files_removed: 0,
            registry_entries_removed: 0,
            bytes_freed: 0,
            skipped_locked: 0,
            detail: "clipboard pronto para limpeza".into(),
        };
    }
    let ok = unsafe {
        if OpenClipboard(std::ptr::null_mut()) != 0 {
            let emptied = EmptyClipboard() != 0;
            CloseClipboard();
            emptied
        } else {
            false
        }
    };
    CleanerCategoryResult {
        category: CleanerCategoryId::Clipboard,
        status: if ok {
            CleanerItemStatus::Ok
        } else {
            CleanerItemStatus::Locked
        },
        files_removed: 0,
        registry_entries_removed: 0,
        bytes_freed: 0,
        skipped_locked: usize::from(!ok),
        detail: if ok {
            "clipboard esvaziado".into()
        } else {
            "clipboard ocupado por outro processo".into()
        },
    }
}

#[cfg(windows)]
fn empty_recycle_bin_native(dry_run: bool) -> CleanerCategoryResult {
    #[link(name = "shell32")]
    extern "system" {
        fn SHEmptyRecycleBinW(
            hwnd: *mut std::ffi::c_void,
            psz_root_path: *const u16,
            dw_flags: u32,
        ) -> i32;
    }
    const SHERB_NOCONFIRMATION: u32 = 0x0000_0001;
    const SHERB_NOPROGRESSUI: u32 = 0x0000_0002;
    const SHERB_NOSOUND: u32 = 0x0000_0004;

    if dry_run {
        return CleanerCategoryResult {
            category: CleanerCategoryId::Lixeira,
            status: CleanerItemStatus::Ok,
            files_removed: 0,
            registry_entries_removed: 0,
            bytes_freed: 0,
            skipped_locked: 0,
            detail: "lixeira pronta para esvaziamento".into(),
        };
    }
    let hr = unsafe {
        SHEmptyRecycleBinW(
            std::ptr::null_mut(),
            std::ptr::null(),
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
        )
    };
    let ok = hr == 0;
    CleanerCategoryResult {
        category: CleanerCategoryId::Lixeira,
        status: if ok {
            CleanerItemStatus::Ok
        } else {
            CleanerItemStatus::Skipped
        },
        files_removed: 0,
        registry_entries_removed: 0,
        bytes_freed: 0,
        skipped_locked: 0,
        detail: if ok {
            "lixeira esvaziada".into()
        } else {
            "lixeira ja vazia ou indisponivel".into()
        },
    }
}

#[cfg(windows)]
fn flush_dns_cache_native(dry_run: bool) -> CleanerCategoryResult {
    #[link(name = "dnsapi")]
    extern "system" {
        fn DnsFlushResolverCache() -> i32;
    }
    if dry_run {
        return CleanerCategoryResult {
            category: CleanerCategoryId::DnsCache,
            status: CleanerItemStatus::Ok,
            files_removed: 0,
            registry_entries_removed: 0,
            bytes_freed: 0,
            skipped_locked: 0,
            detail: "cache DNS pronto para limpeza".into(),
        };
    }
    let ok = unsafe { DnsFlushResolverCache() } != 0;
    CleanerCategoryResult {
        category: CleanerCategoryId::DnsCache,
        status: if ok {
            CleanerItemStatus::Ok
        } else {
            CleanerItemStatus::Locked
        },
        files_removed: 0,
        registry_entries_removed: 0,
        bytes_freed: 0,
        skipped_locked: usize::from(!ok),
        detail: if ok {
            "cache DNS do Windows limpo".into()
        } else {
            "falha ao limpar cache DNS".into()
        },
    }
}

/// Executa nativamente em Rust as rotinas forenses do LimpaRastros para as categorias selecionadas.
pub fn run_native_cleaner(selected: &[CleanerCategoryId], dry_run: bool) -> CleanerRunReport {
    let appdata = env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_default();
    let local = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_default();

    let mut results = Vec::with_capacity(selected.len());
    for &cat in selected {
        let res = match cat {
            CleanerCategoryId::Recentes => {
                let (st, f, b, l, d) = clean_folder_native(
                    &appdata.join(r"Microsoft\Windows\Recent"),
                    FolderFileFilter::All,
                    dry_run,
                );
                CleanerCategoryResult {
                    category: cat,
                    status: st,
                    files_removed: f,
                    registry_entries_removed: 0,
                    bytes_freed: b,
                    skipped_locked: l,
                    detail: d,
                }
            }
            CleanerCategoryId::Temporarios => {
                let (st, f, b, l, d) =
                    clean_folder_native(&local.join("Temp"), FolderFileFilter::All, dry_run);
                CleanerCategoryResult {
                    category: cat,
                    status: st,
                    files_removed: f,
                    registry_entries_removed: 0,
                    bytes_freed: b,
                    skipped_locked: l,
                    detail: d,
                }
            }
            CleanerCategoryId::Miniaturas => {
                let dir = local.join(r"Microsoft\Windows\Explorer");
                let (s1, f1, b1, l1, _) =
                    clean_folder_native(&dir, FolderFileFilter::Prefix("thumbcache_"), dry_run);
                let (s2, f2, b2, l2, _) =
                    clean_folder_native(&dir, FolderFileFilter::Prefix("iconcache_"), dry_run);
                let files = f1 + f2;
                let locked = l1 + l2;
                let st = if locked > 0 && files == 0 {
                    CleanerItemStatus::Locked
                } else if files == 0 {
                    if s1 == CleanerItemStatus::Locked || s2 == CleanerItemStatus::Locked {
                        CleanerItemStatus::Locked
                    } else {
                        CleanerItemStatus::Skipped
                    }
                } else {
                    CleanerItemStatus::Ok
                };
                CleanerCategoryResult {
                    category: cat,
                    status: st,
                    files_removed: files,
                    registry_entries_removed: 0,
                    bytes_freed: b1 + b2,
                    skipped_locked: locked,
                    detail: format!("{files} cache(s) de miniatura/icone ({locked} em uso)"),
                }
            }
            CleanerCategoryId::HistoricoPs => {
                let (st, f, b, l, d) = clean_folder_native(
                    &appdata.join(r"Microsoft\Windows\PowerShell\PSReadLine"),
                    FolderFileFilter::Suffix("_history.txt"),
                    dry_run,
                );
                CleanerCategoryResult {
                    category: cat,
                    status: st,
                    files_removed: f,
                    registry_entries_removed: 0,
                    bytes_freed: b,
                    skipped_locked: l,
                    detail: d,
                }
            }
            CleanerCategoryId::Wer => {
                let (st, f, b, l, d) = clean_folder_native(
                    &local.join(r"Microsoft\Windows\WER"),
                    FolderFileFilter::All,
                    dry_run,
                );
                CleanerCategoryResult {
                    category: cat,
                    status: st,
                    files_removed: f,
                    registry_entries_removed: 0,
                    bytes_freed: b,
                    skipped_locked: l,
                    detail: d,
                }
            }
            CleanerCategoryId::Dumps => {
                let (st, f, b, l, d) =
                    clean_folder_native(&local.join("CrashDumps"), FolderFileFilter::All, dry_run);
                CleanerCategoryResult {
                    category: cat,
                    status: st,
                    files_removed: f,
                    registry_entries_removed: 0,
                    bytes_freed: b,
                    skipped_locked: l,
                    detail: d,
                }
            }
            CleanerCategoryId::WebCache => {
                let (s1, f1, b1, l1, _) = clean_folder_native(
                    &local.join(r"Microsoft\Windows\INetCache"),
                    FolderFileFilter::All,
                    dry_run,
                );
                let (s2, f2, b2, l2, _) = clean_folder_native(
                    &local.join(r"Microsoft\Windows\WebCache"),
                    FolderFileFilter::All,
                    dry_run,
                );
                let files = f1 + f2;
                let locked = l1 + l2;
                let st = if files > 0 {
                    CleanerItemStatus::Ok
                } else if s1 == CleanerItemStatus::Locked
                    || s2 == CleanerItemStatus::Locked
                    || locked > 0
                {
                    CleanerItemStatus::Locked
                } else {
                    CleanerItemStatus::Skipped
                };
                CleanerCategoryResult {
                    category: cat,
                    status: st,
                    files_removed: files,
                    registry_entries_removed: 0,
                    bytes_freed: b1 + b2,
                    skipped_locked: locked,
                    detail: format!("{files} arquivo(s) web cache ({locked} em uso)"),
                }
            }
            CleanerCategoryId::SessoesKetamin => {
                let (st, f, b, l, d) = clean_folder_native(
                    &LocalWipeProbe::default_sessions_root(),
                    FolderFileFilter::All,
                    dry_run,
                );
                CleanerCategoryResult {
                    category: cat,
                    status: st,
                    files_removed: f,
                    registry_entries_removed: 0,
                    bytes_freed: b,
                    skipped_locked: l,
                    detail: d,
                }
            }
            #[cfg(windows)]
            CleanerCategoryId::Mru => {
                let mut count = 0usize;
                for sub in [
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
                ] {
                    count += clean_hkcu_key(sub, false, dry_run).1;
                }
                for sub in [
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU",
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU",
                ] {
                    count += clean_hkcu_key(sub, true, dry_run).1;
                }
                CleanerCategoryResult {
                    category: cat,
                    status: if count > 0 {
                        CleanerItemStatus::Ok
                    } else {
                        CleanerItemStatus::Skipped
                    },
                    files_removed: 0,
                    registry_entries_removed: count,
                    bytes_freed: 0,
                    skipped_locked: 0,
                    detail: format!("{count} entrada(s) MRU"),
                }
            }
            #[cfg(windows)]
            CleanerCategoryId::ShellBags => {
                let mut count = 0usize;
                for sub in [
                    r"Software\Microsoft\Windows\Shell\Bags",
                    r"Software\Microsoft\Windows\Shell\BagMRU",
                    r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags",
                    r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
                ] {
                    count += clean_hkcu_key(sub, true, dry_run).1;
                }
                CleanerCategoryResult {
                    category: cat,
                    status: if count > 0 {
                        CleanerItemStatus::Ok
                    } else {
                        CleanerItemStatus::Skipped
                    },
                    files_removed: 0,
                    registry_entries_removed: count,
                    bytes_freed: 0,
                    skipped_locked: 0,
                    detail: format!("{count} entrada(s) ShellBags"),
                }
            }
            #[cfg(windows)]
            CleanerCategoryId::Rdp => {
                let (st, f, b, l, _) = clean_folder_native(
                    &local.join(r"Microsoft\Terminal Server Client\Cache"),
                    FolderFileFilter::All,
                    dry_run,
                );
                let mut reg = 0usize;
                reg += clean_hkcu_key(
                    r"Software\Microsoft\Terminal Server Client\Servers",
                    true,
                    dry_run,
                )
                .1;
                reg += clean_hkcu_key(
                    r"Software\Microsoft\Terminal Server Client\Default",
                    false,
                    dry_run,
                )
                .1;
                let final_st = if f > 0 || reg > 0 {
                    CleanerItemStatus::Ok
                } else {
                    st
                };
                CleanerCategoryResult {
                    category: cat,
                    status: final_st,
                    files_removed: f,
                    registry_entries_removed: reg,
                    bytes_freed: b,
                    skipped_locked: l,
                    detail: format!("{f} cache(s) RDP, {reg} registro(s)"),
                }
            }
            #[cfg(windows)]
            CleanerCategoryId::Clipboard => clear_clipboard_native(dry_run),
            #[cfg(windows)]
            CleanerCategoryId::Lixeira => empty_recycle_bin_native(dry_run),
            #[cfg(windows)]
            CleanerCategoryId::DnsCache => flush_dns_cache_native(dry_run),
            #[cfg(not(windows))]
            _ => CleanerCategoryResult {
                category: cat,
                status: CleanerItemStatus::Skipped,
                files_removed: 0,
                registry_entries_removed: 0,
                bytes_freed: 0,
                skipped_locked: 0,
                detail: "requer Windows".into(),
            },
        };
        results.push(res);
    }

    CleanerRunReport::from_results(dry_run, results)
}

/// Informacoes do processo real do LimpaRastros iniciado em console separado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanerLaunchInfo {
    pub pid: u32,
    pub script_path: PathBuf,
}

const LIMPARASTROS_REL_SCRIPT: &str = r"tools\limparastros\src\Terminal.ps1";

/// Localiza `tools\limparastros\src\Terminal.ps1` a partir das raizes candidatas,
/// rejeitando reparse points/symlinks e retornando o caminho esperado se ausente.
pub fn resolve_limparastros_script_in(roots: &[PathBuf]) -> io::Result<PathBuf> {
    for root in roots {
        let candidate = root.join(LIMPARASTROS_REL_SCRIPT);
        if candidate.is_file() {
            reject_reparse_in_chain(&candidate).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("reparse point ou symlink inseguro em {LIMPARASTROS_REL_SCRIPT}: {e}"),
                )
            })?;
            return candidate.canonicalize();
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "LimpaRastros nao encontrado; caminho esperado relativo ao projeto: {LIMPARASTROS_REL_SCRIPT}"
        ),
    ))
}

/// Resolve `tools\limparastros\src\Terminal.ps1` via `KETAMIN_PROJECT_ROOT`,
/// ancestrais do executavel e diretorio de trabalho atual.
pub fn resolve_limparastros_script() -> io::Result<PathBuf> {
    let mut roots = Vec::new();
    if let Some(root) = env::var_os("KETAMIN_PROJECT_ROOT") {
        roots.push(PathBuf::from(root));
    }
    if let Ok(exe) = env::current_exe() {
        for parent in exe.ancestors().skip(1).take(5) {
            roots.push(parent.to_path_buf());
        }
    }
    if let Ok(cwd) = env::current_dir() {
        roots.push(cwd);
    }
    resolve_limparastros_script_in(&roots)
}

/// Inicia o LimpaRastros real em console PowerShell interativo separado.
pub fn launch_limparastros() -> io::Result<CleanerLaunchInfo> {
    let script_path = resolve_limparastros_script()?;
    let mut command = std::process::Command::new("powershell.exe");
    command
        .args(["-NoProfile", "-STA", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script_path);
    if let Some(work_dir) = script_path.parent().and_then(|p| p.parent()) {
        command.current_dir(work_dir);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NEW_CONSOLE abre o console interativo do LimpaRastros sem bloquear a GUI/TUI.
        command.creation_flags(0x00000010);
    }
    let child = command.spawn()?;
    Ok(CleanerLaunchInfo {
        pid: child.id(),
        script_path,
    })
}

/// Restaura os valores originais de Telemetria/Acesso Remoto a partir de `TelemetryHardeningBackup`.
pub fn restore_telemetry_with_backend(
    backend: &mut dyn TelemetryRegistryBackend,
    backup: &TelemetryHardeningBackup,
    _lab_env: Option<&str>,
    logger: Option<&mut crate::wfp_backend::AuditLogger>,
) -> io::Result<()> {
    for (subkey, value_name, orig) in &backup.original_values {
        match orig {
            Some(v) => backend.write_dword(subkey, value_name, *v)?,
            None => backend.delete_value(subkey, value_name)?,
        }
    }
    if let Some(log) = logger {
        let _ = log.record(
            "telemetry_restore",
            "hklm",
            "telemetry_and_remote_access",
            "restore",
            "ok",
            "valores originais restaurados",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ketamin_core::snapshot::Feature;

    #[test]
    fn overwrite_and_wipe_marked_session_dir_removes_all_files_and_verifies_zero_residue() {
        let base = env::temp_dir().join(format!("ketamin-wipe-e8-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let profile = base.join("firefox-12345678");
        let cache = profile.join("cache2");
        fs::create_dir_all(&cache).unwrap();

        fs::write(profile.join(SESSION_MARKER_NAME), SESSION_MARKER_CONTENT).unwrap();
        fs::write(profile.join("prefs.js"), b"user_pref(\"test\", true);\n").unwrap();
        fs::write(cache.join("entry.bin"), vec![0xAAu8; 4096]).unwrap();

        // Enquanto o perfil temporario existir em Sessions\, LocalWipeProbe aponta residuo (Failed)
        let mut probe = LocalWipeProbe::new(base.clone());
        let before = probe.check();
        assert_eq!(before.feature, Feature::Failed);

        // Executa sobrescrita com zeros + remocao verificada
        let obs = wipe_marked_session_dir(&base, &profile).unwrap();
        assert_eq!(obs.files_overwritten, 3);
        assert_eq!(obs.remaining_session_files, 0);
        assert_eq!(obs.stale_profiles_found, 0);
        assert!(!profile.exists());

        let report = evaluate_wipe(&obs);
        assert_eq!(report.state.label(), "VERIFICADO");
        assert_eq!(report.feature, Feature::Verified);

        // Probe agora confirma 0 residuos em Sessions\
        let after = probe.check();
        assert_eq!(after.feature, Feature::Verified);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn wipe_refuses_unmarked_directory_preserving_user_files() {
        let base = env::temp_dir().join(format!("ketamin-wipe-unmarked-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let unmarked = base.join("firefox-unmarked");
        fs::create_dir_all(&unmarked).unwrap();
        fs::write(unmarked.join("important.txt"), b"do not delete").unwrap();

        let err = wipe_marked_session_dir(&base, &unmarked).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(unmarked.join("important.txt").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn telemetry_hardening_requires_lab_gate_rolls_back_and_verifies() {
        let mut backend = InMemoryTelemetryBackend::new()
            .with_entry(
                r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                "AllowTelemetry",
                3,
            )
            .with_entry(r"SYSTEM\CurrentControlSet\Services\DiagTrack", "Start", 2)
            .with_entry(
                r"SYSTEM\CurrentControlSet\Services\dmwappushservice",
                "Start",
                2,
            )
            .with_entry(
                r"SYSTEM\CurrentControlSet\Control\Terminal Server",
                "fDenyTSConnections",
                0,
            )
            .with_entry(
                r"SYSTEM\CurrentControlSet\Control\Remote Assistance",
                "fAllowToGetHelp",
                1,
            );

        // Antes: Failed
        let before = evaluate_telemetry(&inspect_telemetry_with_backend(&backend));
        assert_eq!(before.feature, Feature::Failed);

        // Falha no meio -> rollback transacional preserva valores originais
        let mut failing = backend.clone().fail_on_write("fDenyTSConnections");
        assert!(harden_telemetry_with_backend(&mut failing, None, None).is_err());
        assert_eq!(
            failing.read_dword(
                r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                "AllowTelemetry"
            ),
            Some(3)
        );

        // Modo producao (sem KETAMIN_LAB=1) -> Verified
        let backup = harden_telemetry_with_backend(&mut backend, None, None).unwrap();
        let after = evaluate_telemetry(&inspect_telemetry_with_backend(&backend));
        assert_eq!(after.feature, Feature::Verified);

        // Reversivel
        restore_telemetry_with_backend(&mut backend, &backup, None, None).unwrap();
        let restored = evaluate_telemetry(&inspect_telemetry_with_backend(&backend));
        assert_eq!(restored.feature, Feature::Failed);
    }

    #[test]
    fn resolve_limparastros_script_finds_valid_script_and_reports_expected_path_when_missing() {
        let missing_root =
            env::temp_dir().join(format!("ketamin-cleaner-missing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&missing_root);
        fs::create_dir_all(&missing_root).unwrap();

        let err = resolve_limparastros_script_in(std::slice::from_ref(&missing_root)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err
            .to_string()
            .contains(r"tools\limparastros\src\Terminal.ps1"));

        let script = missing_root.join(r"tools\limparastros\src\Terminal.ps1");
        fs::create_dir_all(script.parent().unwrap()).unwrap();
        fs::write(&script, b"Write-Host 'LimpaRastros'\n").unwrap();

        let resolved = resolve_limparastros_script_in(std::slice::from_ref(&missing_root)).unwrap();
        assert_eq!(resolved, script.canonicalize().unwrap());

        let _ = fs::remove_dir_all(&missing_root);
    }

    #[test]
    fn clean_folder_native_supports_dry_run_and_real_removal() {
        let dir = env::temp_dir().join(format!("ketamin-native-clean-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.tmp"), vec![1u8; 1024]).unwrap();
        fs::write(dir.join("b.log"), vec![2u8; 2048]).unwrap();

        let (st_dry, f_dry, b_dry, l_dry, _) =
            clean_folder_native(&dir, FolderFileFilter::All, true);
        assert_eq!(st_dry, CleanerItemStatus::Ok);
        assert_eq!(f_dry, 2);
        assert_eq!(b_dry, 3072);
        assert_eq!(l_dry, 0);
        assert!(dir.join("a.tmp").exists());

        let (st_real, f_real, b_real, l_real, _) =
            clean_folder_native(&dir, FolderFileFilter::All, false);
        assert_eq!(st_real, CleanerItemStatus::Ok);
        assert_eq!(f_real, 2);
        assert_eq!(b_real, 3072);
        assert_eq!(l_real, 0);
        assert!(!dir.join("a.tmp").exists());
        assert!(!dir.join("b.log").exists());

        let (st_empty, _, _, _, _) = clean_folder_native(&dir, FolderFileFilter::All, false);
        assert_eq!(st_empty, CleanerItemStatus::Skipped);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wipe_preserves_marker_until_locked_files_clear_and_localizes_error() {
        let base = env::temp_dir().join(format!("ketamin-marker-retry-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let profile = base.join("firefox-retrytest");
        fs::create_dir_all(&profile).unwrap();

        let err_en =
            wipe_marked_session_dir_in(&base, &profile, ketamin_core::i18n::Lang::En).unwrap_err();
        assert_eq!(
            err_en.to_string(),
            "ketamin-session.marker missing or invalid; cleanup refused"
        );
        let err_pt = wipe_marked_session_dir_in(&base, &profile, ketamin_core::i18n::Lang::PtBr)
            .unwrap_err();
        assert_eq!(
            err_pt.to_string(),
            "ketamin-session.marker ausente ou invalido; apagamento recusado"
        );

        fs::write(profile.join(SESSION_MARKER_NAME), SESSION_MARKER_CONTENT).unwrap();
        let lock_path = profile.join("parent.lock");
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0);
        }
        let lock_file = opts.open(&lock_path).unwrap();

        // Tentativa 1 com parent.lock em uso: marcador deve permanecer intacto para o retry
        let first = wipe_marked_session_dir(&base, &profile).unwrap();
        assert!(first.remaining_session_files > 0);
        assert!(profile.join(SESSION_MARKER_NAME).is_file());

        // Libera o lock e tenta novamente: limpeza conclui sem erro de marcador ausente
        drop(lock_file);
        let second = wipe_marked_session_dir(&base, &profile).unwrap();
        assert_eq!(second.remaining_session_files, 0);
        assert!(!profile.exists());

        let _ = fs::remove_dir_all(&base);
    }
}
