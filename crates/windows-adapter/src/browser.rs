//! Browser sessions created by the unprivileged user process.
//! This module does not attest VPN/WFP protection or erase Windows forensic artifacts.
use std::{
    env, fs,
    io::{self, Read, Write},
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
                TH32CS_SNAPPROCESS,
            },
            Rpc::{UuidCreate, RPC_S_OK, RPC_S_UUID_LOCAL_ONLY},
        },
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserKind {
    Firefox,
    Tor,
}
impl BrowserKind {
    pub fn parse(value: &str) -> io::Result<Self> {
        match value {
            "firefox" => Ok(Self::Firefox),
            "tor" => Ok(Self::Tor),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "use firefox ou tor",
            )),
        }
    }
    pub fn arg(self) -> &'static str {
        match self {
            Self::Firefox => "firefox",
            Self::Tor => "tor",
        }
    }
}

fn firefox_candidate() -> PathBuf {
    if let Some(value) = env::var_os("KETAMIN_FIREFOX_EXE") {
        return PathBuf::from(value);
    }
    if let Some(root) = env::var_os("KETAMIN_PROJECT_ROOT") {
        let embedded = PathBuf::from(root).join(r"browsers\firefox\firefox.exe");
        if embedded.is_file() {
            return embedded;
        }
    }
    if let Ok(exe) = env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(4) {
            let embedded = ancestor.join(r"browsers\firefox\firefox.exe");
            if embedded.is_file() {
                return embedded;
            }
        }
    }
    let local_rel = PathBuf::from(r"browsers\firefox\firefox.exe");
    if local_rel.is_file() {
        return local_rel;
    }
    env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
        .join(r"Mozilla Firefox\firefox.exe")
}

fn tor_candidate() -> PathBuf {
    if let Some(value) = env::var_os("KETAMIN_TOR_ROOT") {
        return PathBuf::from(value).join(r"Browser\firefox.exe");
    }
    if let Some(root) = env::var_os("KETAMIN_PROJECT_ROOT") {
        let embedded = PathBuf::from(root).join(r"browsers\tor\Browser\firefox.exe");
        if embedded.is_file() {
            return embedded;
        }
    }
    if let Ok(exe) = env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(4) {
            let embedded = ancestor.join(r"browsers\tor\Browser\firefox.exe");
            if embedded.is_file() {
                return embedded;
            }
        }
    }
    let defaults = [
        PathBuf::from(r"browsers\tor\Browser\firefox.exe"),
        PathBuf::from(r"D:\Tor Browser\Browser\firefox.exe"),
        env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_default()
            .join(r"Desktop\Tor Browser\Browser\firefox.exe"),
    ];
    defaults
        .into_iter()
        .find(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from(r"browsers\tor\Browser\firefox.exe"))
}

/// Locates a browser without executing it. A Tor directory shape is not an authenticity check.
pub fn locate(kind: BrowserKind) -> io::Result<PathBuf> {
    let candidate = match kind {
        BrowserKind::Firefox => firefox_candidate(),
        BrowserKind::Tor => tor_candidate(),
    };
    let path = candidate.canonicalize()?;
    if !path.is_file()
        || !path
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("firefox.exe"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "executavel firefox.exe invalido",
        ));
    }
    if kind == BrowserKind::Tor {
        let folder = path
            .parent()
            .ok_or_else(|| io::Error::other("pasta Tor ausente"))?;
        if !folder.join("tbb_version.json").is_file() || !folder.join("TorBrowser").is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "estrutura Tor Browser nao reconhecida; autenticidade nao verificada",
            ));
        }
    }
    Ok(path)
}

fn session_root() -> io::Result<PathBuf> {
    let local = env::var_os("LOCALAPPDATA")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "LOCALAPPDATA ausente"))?;
    Ok(PathBuf::from(local).join(r"KetaminProject\Sessions"))
}

/// Session output is best-effort: a closed UI pipe must never interrupt cleanup.
fn session_line(line: &str) {
    let mut output = io::stdout().lock();
    let _ = output.write_all(line.as_bytes());
    let _ = output.write_all(b"\n");
    let _ = output.flush();
}

pub fn new_firefox_profile() -> io::Result<PathBuf> {
    new_firefox_profile_for(ketamin_core::firefox::FirefoxProfileMode::default())
}

pub fn new_firefox_profile_for(
    mode: ketamin_core::firefox::FirefoxProfileMode,
) -> io::Result<PathBuf> {
    let base = session_root()?;
    fs::create_dir_all(&base)?;
    let mut id = GUID {
        data1: 0,
        data2: 0,
        data3: 0,
        data4: [0; 8],
    };
    let result = unsafe { UuidCreate(&mut id) };
    if result != RPC_S_OK && result != RPC_S_UUID_LOCAL_ONLY {
        return Err(io::Error::from_raw_os_error(result));
    }
    let path = base.join(format!(
        "firefox-{:08x}{:04x}{:04x}{}",
        id.data1,
        id.data2,
        id.data3,
        id.data4
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ));
    if path.exists() {
        let _ = fs::remove_dir_all(&path);
    }
    fs::create_dir_all(&path)?;
    let marker_path = path.join("ketamin-session.marker");
    if let Err(error) = fs::write(&marker_path, b"Ketamin Project Firefox session v1\n") {
        let _ = fs::remove_dir_all(&path);
        return Err(error);
    }
    if fs::read(&marker_path).ok().as_deref() != Some(b"Ketamin Project Firefox session v1\n") {
        let _ = fs::remove_dir_all(&path);
        return Err(io::Error::other("ketamin-session.marker validation failed"));
    }
    if let Err(error) = fs::write(path.join("user.js"), firefox_user_js_for(mode)) {
        let _ = cleanup_firefox_profile(&path);
        return Err(error);
    }
    Ok(path)
}

/// Cria um perfil isolado do Firefox somente para modos que usam Firefox (`Casual`, `Bunker`,
/// `Fortaleza`). No modo `Fantasma`, retorna `Ok(None)` sem criar diretorio nem `user.js`.
pub fn new_firefox_profile_for_ketamin_mode(
    mode: ketamin_core::firefox::KetaminMode,
) -> io::Result<Option<PathBuf>> {
    ketamin_core::firefox::firefox_profile_for_ketamin_mode(mode)
        .map(new_firefox_profile_for)
        .transpose()
}

// Firefox only reads user.js; effective values must be checked separately in prefs.js.
// No random fingerprint values are generated. Safe Browsing remains at the Firefox default.
// Default profile mode for daily use is Casual (no RFP / no letterboxing).
pub const FIREFOX_PREFS: &[(&str, &str)] = ketamin_core::firefox::CASUAL_FIREFOX_PREFS;

pub const FIREFOX_DISTRIBUTION_POLICIES_JSON: &str = r#"{
  "policies": {
    "SearchEngines": {
      "Default": "DuckDuckGo",
      "PreventInstalls": false,
      "Add": [
        {
          "Name": "DuckDuckGo",
          "URLTemplate": "https://duckduckgo.com/?q={searchTerms}",
          "Method": "GET",
          "Alias": "@ddg"
        },
        {
          "Name": "Startpage",
          "URLTemplate": "https://www.startpage.com/sp/search?query={searchTerms}",
          "Method": "GET",
          "Alias": "@sp"
        }
      ]
    }
  }
}
"#;

/// Garante `distribution\policies.json` ao lado do `firefox.exe` para que perfis efemeros
/// iniciem imediatamente com motor de busca padrao focado em privacidade (DuckDuckGo).
pub fn ensure_firefox_distribution_policies(firefox_dir: &Path) -> io::Result<PathBuf> {
    let dist_dir = firefox_dir.join("distribution");
    fs::create_dir_all(&dist_dir)?;
    let policies_path = dist_dir.join("policies.json");
    let needs_write = match fs::read_to_string(&policies_path) {
        Ok(existing) => existing != FIREFOX_DISTRIBUTION_POLICIES_JSON,
        Err(_) => true,
    };
    if needs_write {
        fs::write(&policies_path, FIREFOX_DISTRIBUTION_POLICIES_JSON)?;
    }
    Ok(policies_path)
}

pub fn firefox_user_js_for(mode: ketamin_core::firefox::FirefoxProfileMode) -> String {
    ketamin_core::firefox::prefs_for_profile_mode(mode)
        .iter()
        .map(|(name, value)| format!("user_pref(\"{name}\", {value});\n"))
        .collect()
}

/// Gera o `user.js` padrao do Firefox (usa `FirefoxProfileMode::default()`, que e `Casual`).
pub fn firefox_user_js() -> String {
    firefox_user_js_for(ketamin_core::firefox::FirefoxProfileMode::default())
}

/// Gera o `user.js` do Firefox conforme o modo do Ketamin (`Some(user.js)` para `Casual`, `Bunker`
/// e `Fortaleza`; `None` para `Fantasma`, que usa Tor Browser intocado).
pub fn firefox_user_js_for_ketamin_mode(
    mode: ketamin_core::firefox::KetaminMode,
) -> Option<String> {
    ketamin_core::firefox::firefox_profile_for_ketamin_mode(mode).map(firefox_user_js_for)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreferenceState {
    Verified(String),
    NotVerified,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreferenceCheck {
    pub name: &'static str,
    pub expected: &'static str,
    pub state: PreferenceState,
}

/// Reads only the new Ketamin session's prefs.js for the default (`Casual`) profile.
/// Missing prefs.js is not treated as success.
pub fn verify_firefox_preferences(profile: &Path) -> io::Result<Vec<PreferenceCheck>> {
    verify_firefox_preferences_for(
        profile,
        ketamin_core::firefox::FirefoxProfileMode::default(),
    )
}

/// Reads only the new Ketamin session's prefs.js for the given `FirefoxProfileMode`.
/// Missing prefs.js is not treated as success.
pub fn verify_firefox_preferences_for(
    profile: &Path,
    mode: ketamin_core::firefox::FirefoxProfileMode,
) -> io::Result<Vec<PreferenceCheck>> {
    let expected_prefs = ketamin_core::firefox::prefs_for_profile_mode(mode);
    let prefs_path = profile.join("prefs.js");
    const MAX_PREFS_BYTES: u64 = 8 * 1024 * 1024;
    let file = match fs::File::open(&prefs_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(expected_prefs
                .iter()
                .map(|(name, expected)| PreferenceCheck {
                    name,
                    expected,
                    state: PreferenceState::NotVerified,
                })
                .collect())
        }
        Err(error) => return Err(error),
    };
    if file.metadata()?.len() > MAX_PREFS_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "prefs.js excede o limite de leitura de 8 MiB",
        ));
    }
    let mut contents = String::new();
    file.take(MAX_PREFS_BYTES + 1)
        .read_to_string(&mut contents)?;
    if contents.len() as u64 > MAX_PREFS_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "prefs.js excede o limite de leitura de 8 MiB",
        ));
    }
    Ok(expected_prefs
        .iter()
        .map(|(name, expected)| {
            let prefix = format!("user_pref(\"{name}\", ");
            let observed = contents
                .lines()
                .filter_map(|line| line.trim().strip_prefix(&prefix))
                .find_map(|rest| rest.strip_suffix(");"));
            let state = match observed {
                Some(actual) if actual == *expected => PreferenceState::Verified(actual.into()),
                Some(actual) => PreferenceState::Failed(actual.into()),
                None => PreferenceState::NotVerified,
            };
            PreferenceCheck {
                name,
                expected,
                state,
            }
        })
        .collect())
}

fn report_firefox_preferences_for(profile: &Path, mode: ketamin_core::firefox::FirefoxProfileMode) {
    let expected_prefs = ketamin_core::firefox::prefs_for_profile_mode(mode);
    match verify_firefox_preferences_for(profile, mode) {
        Ok(checks) => {
            let mut verified = 0;
            let mut failed = 0;
            let mut not_verified = 0;
            for check in checks {
                let (state, observed) = match check.state {
                    PreferenceState::Verified(value) => {
                        verified += 1;
                        ("VERIFICADO", value)
                    }
                    PreferenceState::Failed(value) => {
                        failed += 1;
                        ("FALHOU", value)
                    }
                    PreferenceState::NotVerified => {
                        not_verified += 1;
                        ("NAO_VERIFICADO", "ausente".into())
                    }
                };
                session_line(&format!(
                    "KETAMIN_SESSION\tPREF\t{}\t{}\t{}\t{}",
                    check.name, state, check.expected, observed
                ));
            }
            session_line(&format!(
                "KETAMIN_SESSION\tPREFSUMMARY\t{verified}\t{failed}\t{not_verified}"
            ));
        }
        Err(error) => {
            let total = expected_prefs.len();
            session_line(&format!(
                "Leitura de prefs.js falhou; {total} preferencias NAO VERIFICADAS: {error}"
            ));
            session_line(&format!("KETAMIN_SESSION\tPREFSUMMARY\t0\t0\t{total}"));
        }
    }
}

/// Evidencias coletadas via servico IPC + sonda ativa de IP antes de lancar o navegador.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionAdmissionEvidence {
    pub kill_switch_armed: bool,
    pub vpn_connected: bool,
    pub public_ip_verified: bool,
    pub tor_manifest_verified: bool,
    pub firefox_manifest_verified: bool,
}

/// Resolve a raiz do projeto que contem `browsers\firefox\` ou `browsers\tor\`,
/// verificando `KETAMIN_PROJECT_ROOT`, diretorio atual, ancestrais do executavel e `locate(kind)`.
pub fn resolve_project_root_for(kind: BrowserKind) -> Option<PathBuf> {
    let manifest_rel = match kind {
        BrowserKind::Firefox => DEFAULT_FIREFOX_MANIFEST_REL,
        BrowserKind::Tor => crate::tor::DEFAULT_TOR_MANIFEST_REL,
    };
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(root) = env::var_os("KETAMIN_PROJECT_ROOT") {
        candidates.push(PathBuf::from(root));
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd);
    }
    if let Ok(exe) = env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(5) {
            candidates.push(ancestor.to_path_buf());
        }
    }
    if let Ok(exe_path) = locate(kind) {
        let up = match kind {
            BrowserKind::Firefox => exe_path.parent().and_then(|p| p.parent()),
            BrowserKind::Tor => exe_path
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent()),
        };
        if let Some(root) = up {
            candidates.push(root.to_path_buf());
        }
    }
    candidates
        .into_iter()
        .find(|candidate| candidate.join(manifest_rel).is_file())
}

/// Verifica o manifesto SHA-256 do Tor Browser em `root`.
pub fn verify_tor_manifest_for_root(root: &Path) -> bool {
    let obs = crate::tor::inspect_local_tor_installation(root);
    ketamin_core::tor::evaluate_tor(&obs)
        .integrity
        .is_verified()
}

/// Verifica o manifesto SHA-256 do Firefox embutido em `root`.
pub fn verify_firefox_manifest_for_root(root: &Path) -> bool {
    let obs = inspect_local_firefox_installation(root);
    ketamin_core::firefox::evaluate_firefox(&obs)
        .integrity
        .is_verified()
}

/// Valida a admissao da sessao com base nas evidencias reais do servico IPC e da sonda ativa.
pub fn verify_session_admission(
    kind: BrowserKind,
    evidence: &SessionAdmissionEvidence,
) -> io::Result<()> {
    if !evidence.kill_switch_armed {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "A sessao foi bloqueada: kill switch: NAO ATIVO no servico.",
        ));
    }
    if !evidence.vpn_connected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Conecte sua VPN para usar o Ketamin Project: VPN interface/rota nao verificada.",
        ));
    }
    if !evidence.public_ip_verified {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "A sessao foi bloqueada: IP publico de saida pela VPN nao verificado.",
        ));
    }
    if kind == BrowserKind::Tor && !evidence.tor_manifest_verified {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "A sessao Tor foi bloqueada: assinatura/manifesto SHA-256 do Tor Browser nao verificado.",
        ));
    }
    Ok(())
}

/// The current app has neither a trusted VPN/IP-baseline verifier nor a kill switch.
/// Consequently launch remains denied even if route inspection sees a tunnel candidate.
fn protected_session_admission(kind: BrowserKind) -> io::Result<()> {
    let report = ketamin_core::inspect(&crate::WindowsAdapter).host.network;
    let route_candidate = report.assessment
        == ketamin_core::network::RouteAssessment::VirtualEgress
        && report.candidate_luids.len() == 1
        && report.routes.len() == 4
        && report.routes.iter().all(|route| {
            route.error.is_none() && route.interface_luid == report.candidate_luids.first().copied()
        });
    let route_state = if route_candidate {
        "ha candidato de rota virtual, sem provar VPN"
    } else {
        "nao confirma interface/rota VPN"
    };
    let blocker = admission_blocker(kind, route_candidate, None, None, None)
        .unwrap_or("evidencia incompleta");
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "Conecte sua VPN para usar o Ketamin Project. A sessao foi bloqueada: a inspecao local {route_state}; {blocker}; kill switch: NAO ATIVO. {}",
            if kind == BrowserKind::Tor {
                "Assinatura/origem do Tor Browser e saida pela rede Tor tambem NAO VERIFICADAS."
            } else {
                "O perfil Firefox nao foi criado nem iniciado."
            }
        ),
    ))
}

fn admission_blocker(
    kind: BrowserKind,
    route_candidate: bool,
    public_ip_diff_verified: Option<bool>,
    tor_signature_verified: Option<bool>,
    tor_egress_verified: Option<bool>,
) -> Option<&'static str> {
    if !route_candidate {
        return Some("VPN interface/rota nao verificada");
    }
    match public_ip_diff_verified {
        Some(true) if kind == BrowserKind::Tor && tor_signature_verified != Some(true) => {
            Some("assinatura/origem do Tor Browser nao verificada")
        }
        Some(true) if kind == BrowserKind::Tor && tor_egress_verified != Some(true) => {
            Some("saida pela rede Tor nao verificada")
        }
        Some(true) => None,
        Some(false) => Some("IP publico nao difere da referencia"),
        None => Some("IP publico versus referencia real nao verificado"),
    }
}

fn reject_reparse_tree(path: &Path) -> io::Result<()> {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "perfil contem redirecionamento; limpeza automatica recusada",
            ));
        }
        if metadata.is_dir() {
            reject_reparse_tree(&entry.path())?;
        }
    }
    Ok(())
}

fn collect_profile_items(base: &Path, path: &Path, items: &mut Vec<String>) -> io::Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let item = entry.path();
        let metadata = fs::symlink_metadata(&item)?;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "perfil contem redirecionamento; limpeza automatica recusada",
            ));
        }
        if items.len() < 200 {
            items.push(
                item.strip_prefix(base)
                    .unwrap_or(&item)
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        if metadata.is_dir() {
            collect_profile_items(base, &item, items)?;
        }
    }
    Ok(())
}

fn cleanup_firefox_profile(path: &Path) -> io::Result<Vec<String>> {
    let base = session_root()?.canonicalize()?;
    let actual = path.canonicalize()?;
    if actual.parent() != Some(base.as_path())
        || !actual
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with("firefox-"))
        || fs::read(actual.join("ketamin-session.marker"))?
            != b"Ketamin Project Firefox session v1\n"
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "perfil fora da sessao criada; limpeza recusada",
        ));
    }
    reject_reparse_tree(&actual)?;
    let mut removed = Vec::new();
    collect_profile_items(&actual, &actual, &mut removed)?;
    let truncated = removed.len() == 200;
    let obs = wipe_profile_with_retry(&base, &actual, 5, std::time::Duration::from_millis(150))?;
    if obs.remaining_session_files > 0 {
        return Err(io::Error::other(format!(
            "apagamento de sessao incompleto: {} arquivo(s) permaneceram",
            obs.remaining_session_files
        )));
    }
    if truncated {
        removed.push("[lista limitada aos primeiros 200 itens]".into());
    }
    Ok(removed)
}

fn wipe_profile_with_retry(
    base: &Path,
    actual: &Path,
    max_attempts: usize,
    delay: std::time::Duration,
) -> io::Result<ketamin_core::hygiene::WipeObservation> {
    let attempts = max_attempts.max(1);
    let mut last_err: Option<io::Error> = None;
    for attempt in 0..attempts {
        match crate::hygiene::wipe_marked_session_dir(base, actual) {
            Ok(obs) if obs.remaining_session_files == 0 || !actual.exists() => return Ok(obs),
            Ok(obs) if attempt + 1 == attempts => return Ok(obs),
            Ok(_) => {}
            Err(err) if attempt + 1 == attempts => return Err(err),
            Err(err) => {
                last_err = Some(err);
            }
        }
        std::thread::sleep(delay);
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("falha ao apagar sessao")))
}

/// Returns marked Firefox profiles that can be recovered after a crash. This never
/// examines or removes the user's normal Firefox profile or the Tor installation.
fn stale_firefox_profiles(base: &Path) -> io::Result<Vec<PathBuf>> {
    if !base.exists() {
        return Ok(Vec::new());
    }
    let canonical_base = base.canonicalize()?;
    let mut profiles = Vec::new();
    for entry in fs::read_dir(&canonical_base)? {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_attributes() & 0x400 != 0 || !metadata.is_dir() {
            continue;
        }
        if !path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with("firefox-"))
        {
            continue;
        }
        if fs::read(path.join("ketamin-session.marker"))
            .ok()
            .as_deref()
            != Some(b"Ketamin Project Firefox session v1\n")
        {
            continue;
        }
        reject_reparse_tree(&path)?;
        let actual = path.canonicalize()?;
        if actual.parent() != Some(canonical_base.as_path()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "perfil fora da pasta de sessoes; limpeza recusada",
            ));
        }
        profiles.push(actual);
    }
    profiles.sort();
    Ok(profiles)
}

fn firefox_process_running() -> io::Result<bool> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    struct Snapshot(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for Snapshot {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    let _snapshot = Snapshot(snapshot);
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut found = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while found {
        let end = entry
            .szExeFile
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(entry.szExeFile.len());
        if String::from_utf16_lossy(&entry.szExeFile[..end]).eq_ignore_ascii_case("firefox.exe") {
            return Ok(true);
        }
        found = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    Ok(false)
}

/// Retorna `true` se o caminho do processo pertence a `browsers\firefox\` ou `browsers\tor\`.
pub fn is_project_browser_process_path(path: &str) -> bool {
    let norm = path.replace('/', "\\").to_ascii_lowercase();
    norm.contains(r"\browsers\firefox\") || norm.contains(r"\browsers\tor\")
}

/// Retorna `true` se o caminho do processo pertence a `browsers\tor\`.
pub fn is_tor_browser_process_path(path: &str) -> bool {
    path.replace('/', "\\")
        .to_ascii_lowercase()
        .contains(r"\browsers\tor\")
}

/// Verifica se existe algum processo ativo pertencente a `browsers\tor\`.
pub fn tor_browser_process_running() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return false;
    }
    let self_pid = std::process::id();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut found = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    let mut active = false;
    while found {
        if entry.th32ProcessID != 0 && entry.th32ProcessID != self_pid {
            let proc_handle =
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID) };
            if !proc_handle.is_null() {
                let mut buf = [0u16; 4096];
                let mut len = buf.len() as u32;
                if unsafe { QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len) }
                    != 0
                {
                    let exe_path = String::from_utf16_lossy(&buf[..len as usize]);
                    if is_tor_browser_process_path(&exe_path) {
                        active = true;
                    }
                }
                unsafe {
                    CloseHandle(proc_handle);
                }
                if active {
                    break;
                }
            }
        }
        found = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    unsafe {
        CloseHandle(snapshot);
    }
    active
}

/// Encerra imediatamente processos em execucao cujos caminhos pertencam a
/// `browsers\firefox\` ou `browsers\tor\` (para derrubar conexoes QUIC/HTTP3 no Panico).
pub fn terminate_project_browser_processes() -> usize {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return 0;
    }
    let self_pid = std::process::id();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut found = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    let mut terminated = 0usize;
    while found {
        if entry.th32ProcessID != 0 && entry.th32ProcessID != self_pid {
            let proc_handle = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                    0,
                    entry.th32ProcessID,
                )
            };
            if !proc_handle.is_null() {
                let mut buf = [0u16; 4096];
                let mut len = buf.len() as u32;
                if unsafe { QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len) }
                    != 0
                {
                    let exe_path = String::from_utf16_lossy(&buf[..len as usize]);
                    if is_project_browser_process_path(&exe_path)
                        && unsafe { TerminateProcess(proc_handle, 1) } != 0
                    {
                        terminated += 1;
                    }
                }
                unsafe {
                    CloseHandle(proc_handle);
                }
            }
        }
        found = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    unsafe {
        CloseHandle(snapshot);
    }
    terminated
}

/// Reports or removes crash-leftover profiles. Apply is explicit and refuses to
/// run while any Firefox/Tor Browser process exists, avoiding deletion of live data.
pub fn cleanup_stale_firefox_profiles(apply: bool) -> io::Result<Vec<PathBuf>> {
    let profiles = stale_firefox_profiles(&session_root()?)?;
    if profiles.is_empty() || !apply {
        return Ok(profiles);
    }
    if firefox_process_running()? {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "feche todas as janelas Firefox e Tor Browser antes de recuperar perfis",
        ));
    }
    for profile in &profiles {
        cleanup_firefox_profile(profile)?;
    }
    Ok(profiles)
}

/// Opens a browser only after VPN route and public IP evidence pass admission.
/// When launching Firefox without an explicit profile mode, uses `FirefoxProfileMode::default()` (`Casual`).
pub fn launch(kind: BrowserKind) -> io::Result<()> {
    launch_with_firefox_mode(kind, ketamin_core::firefox::FirefoxProfileMode::default())
}

/// Opens a browser according to `KetaminMode` (`Casual` and `Bunker` -> Firefox `Casual`;
/// `Fortaleza` -> Firefox `Fortaleza`; `Fantasma` -> untouched Tor Browser, never Firefox).
pub fn launch_for_ketamin_mode(mode: ketamin_core::firefox::KetaminMode) -> io::Result<()> {
    match ketamin_core::firefox::firefox_profile_for_ketamin_mode(mode) {
        Some(firefox_mode) => launch_with_firefox_mode(BrowserKind::Firefox, firefox_mode),
        None => launch_with_firefox_mode(
            BrowserKind::Tor,
            ketamin_core::firefox::FirefoxProfileMode::default(),
        ),
    }
}

/// Opens a browser using the specified `FirefoxProfileMode` when `kind == BrowserKind::Firefox`.
pub fn launch_with_firefox_mode(
    kind: BrowserKind,
    firefox_mode: ketamin_core::firefox::FirefoxProfileMode,
) -> io::Result<()> {
    protected_session_admission(kind)?;
    spawn_browser_session(kind, firefox_mode)
}

/// Opens a browser after validating live IPC service + active VPN/IP evidence.
pub fn launch_with_admission(
    kind: BrowserKind,
    firefox_mode: ketamin_core::firefox::FirefoxProfileMode,
    evidence: &SessionAdmissionEvidence,
) -> io::Result<()> {
    verify_session_admission(kind, evidence)?;
    spawn_browser_session(kind, firefox_mode)
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if let Some(unc) = rest.strip_prefix(r"UNC\") {
            return PathBuf::from(format!(r"\\{unc}"));
        }
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

fn spawn_browser_session(
    kind: BrowserKind,
    firefox_mode: ketamin_core::firefox::FirefoxProfileMode,
) -> io::Result<()> {
    let executable = strip_verbatim_prefix(&locate(kind)?);
    let profile = if kind == BrowserKind::Firefox {
        Some(strip_verbatim_prefix(&new_firefox_profile_for(
            firefox_mode,
        )?))
    } else {
        None
    };
    let mut command = Command::new(&executable);
    let directory = executable
        .parent()
        .ok_or_else(|| io::Error::other("pasta do navegador ausente"))?;
    if kind == BrowserKind::Firefox {
        let _ = ensure_firefox_distribution_policies(directory);
    }
    command.current_dir(if kind == BrowserKind::Tor {
        directory.parent().unwrap_or(directory)
    } else {
        directory
    });
    if let Some(path) = &profile {
        command.args(["--no-remote", "--profile"]);
        command.arg(path);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // Nao herdar CREATE_NO_WINDOW do worker; garantir grupo de processo proprio
        // para que os processos filhos do Gecko (-contentproc / socket) rodem sem travar IPC.
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_DEFAULT_ERROR_MODE: u32 = 0x0400_0000;
        command.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_DEFAULT_ERROR_MODE);
    }
    // Keep browser output out of the helper's structured session-event channel.
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            if let Some(path) = profile {
                let _ = cleanup_firefox_profile(&path);
            }
            return Err(error);
        }
    };
    session_line(&format!(
        "KETAMIN_SESSION\tSTART\t{}\t{}",
        kind.arg(),
        child.id()
    ));
    let status = child.wait();
    if kind == BrowserKind::Tor && matches!(&status, Ok(s) if s.success()) {
        // O lancador do Tor Browser delega para o processo principal em browsers\tor\ e encerra.
        // Aguarda um breve intervalo inicial e permanece vivo enquanto houver processo em browsers\tor\.
        std::thread::sleep(std::time::Duration::from_millis(750));
        while tor_browser_process_running() {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
    if let Some(path) = &profile {
        report_firefox_preferences_for(path, firefox_mode);
    }
    session_line(&format!("KETAMIN_SESSION\tEND\t{}", kind.arg()));
    if let Some(path) = profile {
        let removed = cleanup_firefox_profile(&path)?;
        session_line(&format!(
            "Perfil Firefox removido por exclusao normal. Itens encontrados: {}.",
            removed.len()
        ));
        for item in removed {
            session_line(&format!("Removido: {item}"));
        }
        session_line("SSD/overprovisioning, pagefile, caches do Windows e dados fora do perfil nao sao garantidos como apagados.");
    } else {
        session_line("Tor Browser fechado. Seus dados originais nao foram removidos.");
    }
    let status = status?;
    if !status.success() {
        return Err(io::Error::other(format!("navegador encerrou com {status}")));
    }
    Ok(())
}

/// Caminho relativo padrao do manifesto SHA-256 do Firefox embutido.
pub const DEFAULT_FIREFOX_MANIFEST_REL: &str = r"browsers\firefox\ketamin-firefox-manifest.json";
const MAX_FIREFOX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_FIREFOX_BINARY_BYTES: u64 = 256 * 1024 * 1024;

/// Le e valida o arquivo de manifesto JSON em `browsers\firefox\ketamin-firefox-manifest.json`.
pub fn load_firefox_manifest(
    project_root: &Path,
) -> Result<Option<ketamin_core::firefox::FirefoxManifest>, String> {
    use crate::wfp_backend::reject_reparse_in_chain;
    let manifest_path = project_root.join(DEFAULT_FIREFOX_MANIFEST_REL);
    if !manifest_path.exists() {
        return Ok(None);
    }
    reject_reparse_in_chain(&manifest_path).map_err(|e| e.to_string())?;
    let meta = fs::symlink_metadata(&manifest_path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_FIREFOX_MANIFEST_BYTES {
        return Err("manifesto Firefox invalido ou excede 256 KiB".into());
    }
    let text = fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
    let manifest: ketamin_core::firefox::FirefoxManifest = serde_json::from_str(&text)
        .map_err(|e| format!("JSON do manifesto Firefox invalido: {e}"))?;
    Ok(Some(manifest))
}

fn compute_firefox_sha256(path: &Path) -> Result<String, String> {
    use crate::wfp_backend::{sha256_hex, Sha256};
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_FIREFOX_BINARY_BYTES {
        return Err("tamanho de binario Firefox invalido".into());
    }
    let mut file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(sha256_hex(&hasher.finalize()))
}

/// Inspeciona `browsers\firefox\` em modo somente-leitura, sem executar binarios.
pub fn inspect_local_firefox_installation(
    project_root: &Path,
) -> ketamin_core::firefox::FirefoxObservation {
    use crate::wfp_backend::{canonicalize_checked, reject_reparse_in_chain};
    use ketamin_core::firefox::{
        FirefoxBinaryObservation, FirefoxManifest, FirefoxObservation, REQUIRED_FIREFOX_BINARY,
    };

    let clean_root = match canonicalize_checked(project_root) {
        Ok(root) => root,
        Err(_) => {
            return FirefoxObservation::default();
        }
    };

    let manifest = match load_firefox_manifest(Path::new(&clean_root)) {
        Ok(Some(m)) => Some(m),
        Ok(None) => None,
        Err(_) => Some(FirefoxManifest {
            version: "invalido".into(),
            relative_path: REQUIRED_FIREFOX_BINARY.into(),
            expected_sha256: "INVALID_MANIFEST".into(),
        }),
    };

    let candidate = Path::new(&clean_root).join(REQUIRED_FIREFOX_BINARY);
    let binary = if reject_reparse_in_chain(&candidate).is_err() {
        FirefoxBinaryObservation {
            relative_path: REQUIRED_FIREFOX_BINARY.into(),
            full_path: candidate.to_string_lossy().into_owned(),
            exists: candidate.exists(),
            has_reparse_point: true,
            actual_sha256: None,
        }
    } else if !candidate.exists() {
        FirefoxBinaryObservation {
            relative_path: REQUIRED_FIREFOX_BINARY.into(),
            full_path: String::new(),
            exists: false,
            has_reparse_point: false,
            actual_sha256: None,
        }
    } else {
        match canonicalize_checked(&candidate) {
            Ok(full_path) => {
                let actual_sha256 = compute_firefox_sha256(Path::new(&full_path)).ok();
                FirefoxBinaryObservation {
                    relative_path: REQUIRED_FIREFOX_BINARY.into(),
                    full_path,
                    exists: true,
                    has_reparse_point: false,
                    actual_sha256,
                }
            }
            Err(_) => FirefoxBinaryObservation {
                relative_path: REQUIRED_FIREFOX_BINARY.into(),
                full_path: candidate.to_string_lossy().into_owned(),
                exists: true,
                has_reparse_point: true,
                actual_sha256: None,
            },
        }
    };

    FirefoxObservation {
        project_root: clean_root,
        manifest,
        binary,
        prefs_js_contents: None,
        brand_identity_bound: None,
    }
}

/// Resultado do provisionamento local do pacote Firefox em `browsers\firefox\`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProvisionFirefoxResult {
    pub manifest_path: PathBuf,
    pub user_js_path: PathBuf,
    pub binary_sha256: String,
    pub profile_mode: ketamin_core::firefox::FirefoxProfileMode,
}

/// Provisiona o manifesto SHA-256 real de `browsers\firefox\firefox.exe` (rejeitando reparse points)
/// e grava `browsers\firefox\ketamin-profile\user.js` endurecido conforme `profile_mode`.
pub fn provision_firefox_bundle(
    project_root: &Path,
    profile_mode: ketamin_core::firefox::FirefoxProfileMode,
) -> io::Result<ProvisionFirefoxResult> {
    use crate::wfp_backend::{canonicalize_checked, reject_reparse_in_chain};
    use ketamin_core::firefox::{FirefoxManifest, REQUIRED_FIREFOX_BINARY};

    let clean_root = canonicalize_checked(project_root).map_err(io::Error::other)?;
    let root = Path::new(&clean_root);
    let ff_dir = root.join(r"browsers\firefox");
    fs::create_dir_all(&ff_dir)?;
    reject_reparse_in_chain(&ff_dir).map_err(io::Error::other)?;

    let exe_path = root.join(REQUIRED_FIREFOX_BINARY);
    reject_reparse_in_chain(&exe_path).map_err(io::Error::other)?;
    if !exe_path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "browsers\\firefox\\firefox.exe nao encontrado para gerar manifesto",
        ));
    }
    let clean_exe = canonicalize_checked(&exe_path).map_err(io::Error::other)?;
    let binary_sha256 = compute_firefox_sha256(Path::new(&clean_exe)).map_err(io::Error::other)?;

    let manifest = FirefoxManifest {
        version: "local".into(),
        relative_path: REQUIRED_FIREFOX_BINARY.into(),
        expected_sha256: binary_sha256.clone(),
    };
    let manifest_path = root.join(DEFAULT_FIREFOX_MANIFEST_REL);
    reject_reparse_in_chain(manifest_path.parent().unwrap_or(root)).map_err(io::Error::other)?;
    let manifest_json = serde_json::to_string_pretty(&manifest).map_err(io::Error::other)?;
    fs::write(&manifest_path, manifest_json)?;

    let profile_dir = ff_dir.join("ketamin-profile");
    fs::create_dir_all(&profile_dir)?;
    reject_reparse_in_chain(&profile_dir).map_err(io::Error::other)?;
    let user_js_path = profile_dir.join("user.js");
    fs::write(&user_js_path, firefox_user_js_for(profile_mode))?;
    ensure_firefox_distribution_policies(&ff_dir)?;

    Ok(ProvisionFirefoxResult {
        manifest_path,
        user_js_path,
        binary_sha256,
        profile_mode,
    })
}

/// Sonda local somente-leitura do Firefox embutido para o servico/TUI.
#[derive(Debug, Clone)]
pub struct LocalFirefoxProbe {
    project_root: PathBuf,
}

impl LocalFirefoxProbe {
    pub fn new(project_root: PathBuf) -> Self {
        Self { project_root }
    }
}

impl ketamin_core::firefox::FirefoxProbe for LocalFirefoxProbe {
    fn check(&mut self) -> ketamin_core::firefox::FirefoxReport {
        let obs = inspect_local_firefox_installation(&self.project_root);
        ketamin_core::firefox::evaluate_firefox(&obs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_profile_scan_only_returns_marked_directories() {
        let base = env::temp_dir().join(format!("ketamin-session-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let marked = base.join("firefox-marked");
        fs::create_dir(&marked).unwrap();
        fs::write(
            marked.join("ketamin-session.marker"),
            b"Ketamin Project Firefox session v1\n",
        )
        .unwrap();
        let unmarked = base.join("firefox-unmarked");
        fs::create_dir(&unmarked).unwrap();
        fs::write(unmarked.join("user-data"), b"preserve").unwrap();

        let result = stale_firefox_profiles(&base).unwrap();
        assert_eq!(result, vec![marked.canonicalize().unwrap()]);
        assert!(unmarked.join("user-data").exists());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn rejects_invalid_kind() {
        assert!(BrowserKind::parse("firefox").is_ok());
        assert!(BrowserKind::parse("tor").is_ok());
        assert!(BrowserKind::parse("cmd").is_err());
    }

    #[test]
    fn hardened_user_js_is_scoped_and_does_not_change_tor() {
        use ketamin_core::firefox::{
            FirefoxProfileMode, KetaminMode, CASUAL_FIREFOX_PREFS, FORTALEZA_FIREFOX_PREFS,
        };

        // O padrao (sem modo explicito) e Casual: NAO contem RFP nem letterboxing
        assert_eq!(FirefoxProfileMode::default(), FirefoxProfileMode::Casual);
        let default_js = firefox_user_js();
        for (name, expected) in CASUAL_FIREFOX_PREFS {
            assert!(default_js.contains(&format!("user_pref(\"{name}\", {expected});")));
        }
        assert!(!default_js.contains("privacy.resistFingerprinting\""));
        assert!(!default_js.contains("privacy.resistFingerprinting.letterboxing\""));
        assert!(default_js.contains("media.peerconnection.ice.default_address_only\", true"));
        assert!(!default_js.contains("webgl.disabled"));
        assert!(!default_js.contains("privacy.firstparty.isolate"));
        assert!(!default_js.contains("geo.enabled"));
        assert!(!default_js.contains("browser.safebrowsing"));

        // Modos Casual e Bunker geram o mesmo user.js Casual
        assert_eq!(
            firefox_user_js_for_ketamin_mode(KetaminMode::Casual),
            Some(default_js.clone())
        );
        assert_eq!(
            firefox_user_js_for_ketamin_mode(KetaminMode::Bunker),
            Some(default_js)
        );

        // Fortaleza explicito CONTEM RFP e letterboxing
        let fortaleza_js = firefox_user_js_for(FirefoxProfileMode::Fortaleza);
        for (name, expected) in FORTALEZA_FIREFOX_PREFS {
            assert!(fortaleza_js.contains(&format!("user_pref(\"{name}\", {expected});")));
        }
        assert!(fortaleza_js.contains("privacy.resistFingerprinting\", true"));
        assert!(fortaleza_js.contains("privacy.resistFingerprinting.letterboxing\", true"));
        assert_eq!(
            firefox_user_js_for_ketamin_mode(KetaminMode::Fortaleza),
            Some(fortaleza_js)
        );

        // Fantasma NAO gera user.js nem perfil de Firefox
        assert_eq!(
            firefox_user_js_for_ketamin_mode(KetaminMode::Fantasma),
            None
        );
        assert_eq!(
            new_firefox_profile_for_ketamin_mode(KetaminMode::Fantasma).unwrap(),
            None
        );
    }

    #[test]
    fn browser_admission_fails_closed_without_vpn_and_public_ip_evidence() {
        assert_eq!(
            admission_blocker(BrowserKind::Firefox, false, None, None, None),
            Some("VPN interface/rota nao verificada")
        );
        assert_eq!(
            admission_blocker(BrowserKind::Firefox, true, None, None, None),
            Some("IP publico versus referencia real nao verificado")
        );
        assert_eq!(
            admission_blocker(BrowserKind::Firefox, true, Some(false), None, None),
            Some("IP publico nao difere da referencia")
        );
        assert_eq!(
            admission_blocker(BrowserKind::Firefox, true, Some(true), None, None),
            None
        );
        assert_eq!(
            admission_blocker(BrowserKind::Tor, true, Some(true), None, None),
            Some("assinatura/origem do Tor Browser nao verificada")
        );
        assert_eq!(
            admission_blocker(BrowserKind::Tor, true, Some(true), Some(true), None),
            Some("saida pela rede Tor nao verificada")
        );
        assert_eq!(
            admission_blocker(BrowserKind::Tor, true, Some(true), Some(true), Some(true)),
            None
        );

        let blocked_ks = SessionAdmissionEvidence {
            kill_switch_armed: false,
            vpn_connected: true,
            public_ip_verified: true,
            tor_manifest_verified: true,
            firefox_manifest_verified: true,
        };
        assert!(verify_session_admission(BrowserKind::Firefox, &blocked_ks).is_err());

        let blocked_vpn = SessionAdmissionEvidence {
            kill_switch_armed: true,
            vpn_connected: false,
            public_ip_verified: true,
            tor_manifest_verified: true,
            firefox_manifest_verified: true,
        };
        assert!(verify_session_admission(BrowserKind::Firefox, &blocked_vpn).is_err());

        let blocked_ip = SessionAdmissionEvidence {
            kill_switch_armed: true,
            vpn_connected: true,
            public_ip_verified: false,
            tor_manifest_verified: true,
            firefox_manifest_verified: true,
        };
        assert!(verify_session_admission(BrowserKind::Firefox, &blocked_ip).is_err());

        let ok_firefox = SessionAdmissionEvidence {
            kill_switch_armed: true,
            vpn_connected: true,
            public_ip_verified: true,
            tor_manifest_verified: false,
            firefox_manifest_verified: true,
        };
        assert!(verify_session_admission(BrowserKind::Firefox, &ok_firefox).is_ok());
        assert!(verify_session_admission(BrowserKind::Tor, &ok_firefox).is_err());

        let ok_tor = SessionAdmissionEvidence {
            tor_manifest_verified: true,
            ..ok_firefox
        };
        assert!(verify_session_admission(BrowserKind::Tor, &ok_tor).is_ok());
    }

    #[test]
    fn tor_session_admission_accepts_provisioned_manifest_and_rejects_tampered() {
        let root = env::temp_dir().join(format!("ketamin-tor-admit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ff_dir = root.join(r"browsers\tor\Browser");
        let tor_dir = root.join(r"browsers\tor\Browser\TorBrowser\Tor");
        fs::create_dir_all(&tor_dir).unwrap();
        fs::write(ff_dir.join("firefox.exe"), b"tor-ff-bin").unwrap();
        fs::write(tor_dir.join("tor.exe"), b"tor-daemon-bin").unwrap();

        crate::tor::provision_tor_bundle(&root).unwrap();
        assert!(verify_tor_manifest_for_root(&root));

        let evidence = SessionAdmissionEvidence {
            kill_switch_armed: true,
            vpn_connected: true,
            public_ip_verified: true,
            tor_manifest_verified: verify_tor_manifest_for_root(&root),
            firefox_manifest_verified: false,
        };
        assert!(verify_session_admission(BrowserKind::Tor, &evidence).is_ok());

        // Adulterar tor.exe invalida o manifesto e bloqueia a sessao Tor
        fs::write(tor_dir.join("tor.exe"), b"tampered").unwrap();
        assert!(!verify_tor_manifest_for_root(&root));
        let tampered_evidence = SessionAdmissionEvidence {
            tor_manifest_verified: verify_tor_manifest_for_root(&root),
            ..evidence
        };
        assert!(verify_session_admission(BrowserKind::Tor, &tampered_evidence).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn firefox_pref_readback_never_marks_missing_or_mismatched_values_verified() {
        let profile = env::temp_dir().join(format!("ketamin-pref-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&profile);
        fs::create_dir_all(&profile).unwrap();
        let missing = verify_firefox_preferences(&profile).unwrap();
        assert!(missing
            .iter()
            .all(|check| check.state == PreferenceState::NotVerified));
        fs::write(
            profile.join("prefs.js"),
            "user_pref(\"dom.security.https_only_mode\", false);\n",
        )
        .unwrap();
        let mismatched = verify_firefox_preferences(&profile).unwrap();
        assert_eq!(
            mismatched
                .iter()
                .find(|check| check.name == "dom.security.https_only_mode")
                .unwrap()
                .state,
            PreferenceState::Failed("false".into())
        );
        fs::remove_dir_all(profile).unwrap();
    }

    #[test]
    fn firefox_pref_readback_rejects_oversized_files() {
        let profile =
            env::temp_dir().join(format!("ketamin-pref-size-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&profile);
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join("prefs.js"), vec![b'x'; 8 * 1024 * 1024 + 1]).unwrap();
        assert_eq!(
            verify_firefox_preferences(&profile).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        fs::remove_dir_all(profile).unwrap();
    }

    #[test]
    fn locates_existing_browsers_without_launching() {
        // The test is portable across Windows runners with neither browser installed.
        for kind in [BrowserKind::Firefox, BrowserKind::Tor] {
            if let Ok(path) = locate(kind) {
                assert!(path.is_file());
                assert!(path
                    .file_name()
                    .unwrap()
                    .eq_ignore_ascii_case("firefox.exe"));
            }
        }
    }

    #[test]
    fn local_firefox_probe_verifies_manifest_and_detects_tampering() {
        use crate::wfp_backend::{sha256_bytes, sha256_hex};
        use ketamin_core::{
            firefox::{FirefoxManifest, FirefoxProbe, REQUIRED_FIREFOX_BINARY},
            snapshot::Feature,
        };

        let root =
            env::temp_dir().join(format!("ketamin-firefox-probe-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ff_dir = root.join(r"browsers\firefox");
        fs::create_dir_all(&ff_dir).unwrap();

        let ff_bytes = b"fake-embedded-firefox-exe";
        fs::write(ff_dir.join("firefox.exe"), ff_bytes).unwrap();

        let manifest = FirefoxManifest {
            version: "128.4.0esr".into(),
            relative_path: REQUIRED_FIREFOX_BINARY.into(),
            expected_sha256: sha256_hex(&sha256_bytes(ff_bytes)),
        };
        fs::write(
            root.join(DEFAULT_FIREFOX_MANIFEST_REL),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let mut probe = LocalFirefoxProbe::new(root.clone());
        let report = probe.check();
        assert_eq!(report.integrity.label(), "VERIFICADO");
        assert_eq!(report.firefox_feature, Feature::NotVerified);
        assert_eq!(report.fingerprint_feature, Feature::NotVerified);

        // Adulterar o executavel em disco -> falha fechada imediata
        fs::write(ff_dir.join("firefox.exe"), b"tampered-firefox").unwrap();
        let bad_report = probe.check();
        assert_eq!(bad_report.integrity.label(), "FALHOU");
        assert_eq!(bad_report.firefox_feature, Feature::Failed);
        assert_eq!(bad_report.fingerprint_feature, Feature::Failed);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn provision_firefox_bundle_writes_sha256_manifest_and_mode_user_js() {
        use ketamin_core::firefox::{FirefoxProbe, FirefoxProfileMode};

        let root = env::temp_dir().join(format!("ketamin-ff-prov-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ff_dir = root.join(r"browsers\firefox");
        fs::create_dir_all(&ff_dir).unwrap();
        fs::write(ff_dir.join("firefox.exe"), b"fake-firefox-binary").unwrap();

        let casual = provision_firefox_bundle(&root, FirefoxProfileMode::Casual).unwrap();
        assert!(casual.manifest_path.is_file());
        let casual_js = fs::read_to_string(&casual.user_js_path).unwrap();
        assert!(!casual_js.contains(r#"user_pref("privacy.resistFingerprinting", true)"#));
        assert!(casual_js.contains(r#"user_pref("keyword.enabled", true);"#));
        assert!(casual_js.contains(r#"user_pref("browser.fixup.alternate.enabled", false);"#));
        assert!(casual_js.contains(r#"user_pref("browser.search.suggest.enabled", false);"#));
        assert!(casual_js.contains(r#"user_pref("browser.urlbar.suggest.searches", false);"#));

        let policies_path = ff_dir.join(r"distribution\policies.json");
        assert!(policies_path.is_file());
        let policies_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&policies_path).unwrap()).unwrap();
        assert_eq!(
            policies_json["policies"]["SearchEngines"]["Default"],
            "DuckDuckGo"
        );
        assert_eq!(
            policies_json["policies"]["SearchEngines"]["PreventInstalls"],
            false
        );

        let fortaleza = provision_firefox_bundle(&root, FirefoxProfileMode::Fortaleza).unwrap();
        let fort_js = fs::read_to_string(&fortaleza.user_js_path).unwrap();
        assert!(fort_js.contains(r#"user_pref("privacy.resistFingerprinting", true)"#));
        assert!(fort_js.contains(r#"user_pref("keyword.enabled", true);"#));
        assert!(fort_js.contains(r#"user_pref("browser.fixup.alternate.enabled", false);"#));

        let mut probe = LocalFirefoxProbe::new(root.clone());
        let report = probe.check();
        assert_eq!(report.integrity.label(), "VERIFICADO");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn strip_verbatim_prefix_removes_extended_length_prefix_for_gecko() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\D:\kproject\browsers\firefox\firefox.exe")),
            PathBuf::from(r"D:\kproject\browsers\firefox\firefox.exe")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\server\share\firefox.exe")),
            PathBuf::from(r"\\server\share\firefox.exe")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"C:\Ketamin\firefox.exe")),
            PathBuf::from(r"C:\Ketamin\firefox.exe")
        );
    }
}
