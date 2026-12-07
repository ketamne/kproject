//! Base do backend WFP (E2a): trait `WfpBackend`, implementacao falsa em memoria (`FakeWfpBackend`),
//! resolucao e revalidacao de caminhos reais contra junctions/symlinks/TOCTOU (`VerifiedApp`),
//! transacoes atomicas, limpeza de filtros orfaos e log de auditoria em `firewall.jsonl`.
//!
//! Nenhuma funcao deste modulo chama APIs de escrita do WFP real (`FwpmFilterAdd0`, etc.).
use ketamin_core::{
    killswitch::{validate_lab_app, validate_project_app, Action, FilterSpec, Plan},
    plain,
};
use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    os::windows::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const MAX_EXECUTABLE_BYTES: u64 = 256 * 1024 * 1024;

// ---------------------------------------------------------------------------------------------
// 0. Implementacao pura de SHA-256 (FIPS 180-4 / RFC 6234) para conferencia do executavel
// ---------------------------------------------------------------------------------------------

const SHA256_INIT: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: SHA256_INIT,
            block: [0u8; 64],
            block_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let space = 64 - self.block_len;
            let take = data.len().min(space);
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.block_len = 0;
            }
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            self.block[self.block_len..64].fill(0);
            let block = self.block;
            self.compress(&block);
            self.block_len = 0;
        }
        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.block;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

pub fn sha256_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

// ---------------------------------------------------------------------------------------------
// 1. Resolucao de caminho real, rejeicao de junctions/symlinks/reparse points e anti-TOCTOU
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathVerifyError {
    #[error("caminho inexistente ou inacessivel ({path}): {detail}")]
    Io { path: String, detail: String },
    #[error("reparse point, symlink ou junction recusado em: {0}")]
    ReparsePoint(String),
    #[error("caminho UNC ou dispositivo estendido recusado: {0}")]
    UncOrDevice(String),
    #[error("nao e um arquivo executavel regular: {0}")]
    NotRegularFile(String),
    #[error("executavel vazio ou acima do limite permitido: {0}")]
    InvalidSize(String),
    #[error("validacao de escopo recusou ({path}): {reason}")]
    Scope { path: String, reason: String },
    #[error("executavel foi alterado, trocado ou removido apos a checagem inicial (TOCTOU): {0}")]
    ChangedSinceCheck(String),
}

pub fn has_reparse_attribute(attributes: u32) -> bool {
    attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Percorre cada ancestral do caminho (sem seguir symlinks/junctions) e recusa qualquer
/// `FILE_ATTRIBUTE_REPARSE_POINT` (junctions NTFS, symlinks, mount points).
pub fn reject_reparse_in_chain(path: &Path) -> Result<(), PathVerifyError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        if matches!(
            component,
            Component::Prefix(_) | Component::RootDir | Component::CurDir
        ) {
            continue;
        }
        let meta = fs::symlink_metadata(&current).map_err(|e| PathVerifyError::Io {
            path: current.to_string_lossy().into_owned(),
            detail: e.to_string(),
        })?;
        if has_reparse_attribute(meta.file_attributes()) || meta.file_type().is_symlink() {
            return Err(PathVerifyError::ReparsePoint(
                current.to_string_lossy().into_owned(),
            ));
        }
    }
    Ok(())
}

/// Remove o prefixo verbatim `\\?\C:\...` produzido por `canonicalize()` no Windows,
/// mas recusa `\\?\UNC\...` ou dispositivos.
fn normalize_canonical_path(path: &Path) -> Result<String, PathVerifyError> {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if rest.starts_with("UNC\\") || rest.starts_with("unc\\") || rest.starts_with('\\') {
            return Err(PathVerifyError::UncOrDevice(raw.into_owned()));
        }
        Ok(rest.to_string())
    } else if raw.starts_with(r"\\") {
        Err(PathVerifyError::UncOrDevice(raw.into_owned()))
    } else {
        Ok(raw.into_owned())
    }
}

pub fn canonicalize_checked(path: &Path) -> Result<String, PathVerifyError> {
    reject_reparse_in_chain(path)?;
    let canonical = fs::canonicalize(path).map_err(|e| PathVerifyError::Io {
        path: path.to_string_lossy().into_owned(),
        detail: e.to_string(),
    })?;
    let clean = normalize_canonical_path(&canonical)?;
    reject_reparse_in_chain(Path::new(&clean))?;
    Ok(clean)
}

fn hash_file_contents(path: &Path) -> Result<(u64, u64, u64, [u8; 32]), PathVerifyError> {
    let meta = fs::symlink_metadata(path).map_err(|e| PathVerifyError::Io {
        path: path.to_string_lossy().into_owned(),
        detail: e.to_string(),
    })?;
    if has_reparse_attribute(meta.file_attributes()) || meta.file_type().is_symlink() {
        return Err(PathVerifyError::ReparsePoint(
            path.to_string_lossy().into_owned(),
        ));
    }
    if !meta.is_file() {
        return Err(PathVerifyError::NotRegularFile(
            path.to_string_lossy().into_owned(),
        ));
    }
    let size = meta.len();
    if size == 0 || size > MAX_EXECUTABLE_BYTES {
        return Err(PathVerifyError::InvalidSize(
            path.to_string_lossy().into_owned(),
        ));
    }
    let mut file = fs::File::open(path).map_err(|e| PathVerifyError::Io {
        path: path.to_string_lossy().into_owned(),
        detail: e.to_string(),
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    let mut total_read = 0u64;
    loop {
        let count = file.read(&mut buffer).map_err(|e| PathVerifyError::Io {
            path: path.to_string_lossy().into_owned(),
            detail: e.to_string(),
        })?;
        if count == 0 {
            break;
        }
        total_read += count as u64;
        if total_read > MAX_EXECUTABLE_BYTES {
            return Err(PathVerifyError::InvalidSize(
                path.to_string_lossy().into_owned(),
            ));
        }
        hasher.update(&buffer[..count]);
    }
    if total_read != size {
        return Err(PathVerifyError::ChangedSinceCheck(
            path.to_string_lossy().into_owned(),
        ));
    }
    Ok((
        size,
        meta.creation_time(),
        meta.last_write_time(),
        hasher.finalize(),
    ))
}

/// Representa um executavel cujo caminho final foi resolvido, sem reparse points, e cuja
/// identidade de arquivo (tamanho, timestamps e SHA-256) foi gravada para conferencia no
/// momento exato da instalacao.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApp {
    original_path: PathBuf,
    canonical_path: String,
    size: u64,
    creation_time: u64,
    last_write_time: u64,
    content_sha256: [u8; 32],
}

impl VerifiedApp {
    pub fn canonical_path(&self) -> &str {
        &self.canonical_path
    }

    pub fn content_sha256(&self) -> &[u8; 32] {
        &self.content_sha256
    }

    pub fn content_sha256_hex(&self) -> String {
        sha256_hex(&self.content_sha256)
    }

    /// Resolve e valida um executavel dentro de `<project_root>\browsers\firefox\` ou `...\tor\`.
    pub fn verify_project_app(
        project_root: &Path,
        app_path: &Path,
    ) -> Result<Self, PathVerifyError> {
        let canonical_root = canonicalize_checked(project_root)?;
        let canonical_app = canonicalize_checked(app_path)?;
        validate_project_app(&canonical_root, &canonical_app).map_err(|reason| {
            PathVerifyError::Scope {
                path: canonical_app.clone(),
                reason,
            }
        })?;
        let (size, creation_time, last_write_time, content_sha256) =
            hash_file_contents(Path::new(&canonical_app))?;
        Ok(Self {
            original_path: app_path.to_path_buf(),
            canonical_path: canonical_app,
            size,
            creation_time,
            last_write_time,
            content_sha256,
        })
    }

    /// Resolve e valida um executavel de laboratorio fora de pastas de sistema e do Firefox habitual.
    pub fn verify_lab_app(app_path: &Path) -> Result<Self, PathVerifyError> {
        let canonical_app = canonicalize_checked(app_path)?;
        validate_lab_app(&canonical_app).map_err(|reason| PathVerifyError::Scope {
            path: canonical_app.clone(),
            reason,
        })?;
        let (size, creation_time, last_write_time, content_sha256) =
            hash_file_contents(Path::new(&canonical_app))?;
        Ok(Self {
            original_path: app_path.to_path_buf(),
            canonical_path: canonical_app,
            size,
            creation_time,
            last_write_time,
            content_sha256,
        })
    }

    /// Conferencia no momento de instalar o filtro: garante que nenhum ancestral virou junction/symlink
    /// e que o arquivo nao foi modificado, substituido ou removido desde a checagem inicial (SHA-256).
    pub fn verify_at_install(&self) -> Result<(), PathVerifyError> {
        let current_canonical = canonicalize_checked(&self.original_path)?;
        if !current_canonical.eq_ignore_ascii_case(&self.canonical_path) {
            return Err(PathVerifyError::ChangedSinceCheck(
                self.canonical_path.clone(),
            ));
        }
        let (size, creation_time, last_write_time, content_sha256) =
            hash_file_contents(Path::new(&current_canonical))?;
        if size != self.size
            || creation_time != self.creation_time
            || last_write_time != self.last_write_time
            || content_sha256 != self.content_sha256
        {
            return Err(PathVerifyError::ChangedSinceCheck(
                self.canonical_path.clone(),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// 2. Log de auditoria (%ProgramData%\KetaminProject\logs\firewall.jsonl)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub seq: u64,
    pub operation: String,
    pub guid: String,
    pub layer: String,
    pub action: String,
    pub app: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct AuditLogger {
    path: PathBuf,
    next_seq: u64,
}

/// Ultimo `seq` gravado no arquivo (le so o final). Dois escritores no mesmo `firewall.jsonl`
/// (servico e backend real) nao reutilizam numeros de sequencia.
fn last_seq_on_disk(path: &Path) -> Option<u64> {
    use std::io::{Seek, SeekFrom};
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(8192))).ok()?;
    let mut tail = String::new();
    file.take(8192).read_to_string(&mut tail).ok()?;
    tail.lines()
        .rev()
        .filter(|line| !line.trim().is_empty())
        .find_map(|line| serde_json::from_str::<AuditRecord>(line).ok())
        .map(|record| record.seq)
}

impl AuditLogger {
    /// Caminho padrao de producao: `%ProgramData%\KetaminProject\logs\firewall.jsonl`.
    pub fn default_log_path() -> PathBuf {
        env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join(r"KetaminProject\logs\firewall.jsonl")
    }

    /// Cria um logger apontando para um caminho especifico (configuravel nos testes).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            next_seq: 1,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(
        &mut self,
        operation: &str,
        guid: &str,
        layer: &str,
        action: &str,
        app: &str,
        reason: &str,
    ) -> io::Result<AuditRecord> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                reject_reparse_in_chain(parent)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            }
        }
        if self.path.exists() {
            reject_reparse_in_chain(&self.path)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        }
        let seq = self
            .next_seq
            .max(last_seq_on_disk(&self.path).map_or(1, |n| n + 1));
        let entry = AuditRecord {
            seq,
            operation: plain(operation),
            guid: plain(guid),
            layer: plain(layer),
            action: plain(action),
            app: plain(app),
            reason: plain(reason),
        };
        let line = serde_json::to_string(&entry)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        file.flush()?;
        self.next_seq = seq + 1;
        Ok(entry)
    }

    pub fn read_all(&self) -> io::Result<Vec<AuditRecord>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let file = fs::File::open(&self.path)?;
        let mut records = Vec::new();
        for line in BufReader::new(file).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let record: AuditRecord = serde_json::from_str(&line)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            records.push(record);
        }
        Ok(records)
    }
}

// ---------------------------------------------------------------------------------------------
// 3. Trait WfpBackend e implementacao falsa em memoria (FakeWfpBackend)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledFilter {
    pub id: String,
    pub name: String,
    pub layer: String,
    pub action: String,
    pub app: String,
    pub weight: u8,
}

impl From<&FilterSpec> for InstalledFilter {
    fn from(spec: &FilterSpec) -> Self {
        Self {
            id: spec.id.clone(),
            name: spec.name.clone(),
            layer: spec.layer().to_string(),
            action: match spec.action {
                Action::Block => "block".into(),
                Action::Permit => "permit".into(),
            },
            app: spec.app.clone(),
            weight: spec.weight,
        }
    }
}

/// Traduz codigos de erro Win32 / WFP (`FWP_E_*` e `ERROR_*`) em descricao legivel.
pub fn describe_wfp_error(code: u32) -> &'static str {
    match code {
        0x0000_0005 | 0x8007_0005 => "acesso negado (requer privilegio de Administrador / servico)",
        0x0000_0057 | 0x8007_0057 => "parametro invalido (E_INVALIDARG / ERROR_INVALID_PARAMETER)",
        0x8032_0001 => "FWP_E_CALLOUT_NOT_FOUND (callout nao encontrado)",
        0x8032_0002 => "FWP_E_CONDITION_NOT_FOUND (condicao WFP nao encontrada para a camada)",
        0x8032_0003 => "FWP_E_FILTER_NOT_FOUND (filtro nao encontrado na BFE)",
        0x8032_0004 => "FWP_E_LAYER_NOT_FOUND (camada WFP nao encontrada)",
        0x8032_0005 => "FWP_E_PROVIDER_NOT_FOUND (provider WFP nao encontrado)",
        0x8032_0007 => "FWP_E_SUBLAYER_NOT_FOUND (sublayer WFP nao encontrada)",
        0x8032_0008 => "FWP_E_IN_USE (objeto ainda em uso por filtros ativos)",
        0x8032_0009 => "FWP_E_ALREADY_EXISTS (GUID ja registrado na BFE)",
        0x8032_000b => {
            "FWP_E_DYNAMIC_SESSION_IN_PROGRESS (objeto nao pertence a esta sessao dinamica)"
        }
        0x8032_000c => "FWP_E_WRONG_SESSION (operacao fora da sessao proprietaria)",
        0x8032_000d => "FWP_E_NO_TXN_IN_PROGRESS (nenhuma transacao BFE em andamento)",
        0x8032_000e => "FWP_E_TXN_IN_PROGRESS (transacao BFE ja aberta nesta sessao)",
        0x8032_000f => "FWP_E_TXN_ABORTED (transacao BFE abortada pelo motor)",
        0x8032_0017 => "FWP_E_INCOMPATIBLE_TXN (transacao somente-leitura nao aceita escrita)",
        0x8032_0018 => "FWP_E_TIMEOUT (tempo esgotado aguardando lock de transacao da BFE)",
        0x8032_001c => "FWP_E_FWP_NULL_POINTER (ponteiro nulo em estrutura WFP)",
        0x8032_0022 => "FWP_E_INVALID_WEIGHT (peso do filtro invalido para a sublayer)",
        0x8032_0023 => "FWP_E_TOO_MANY_SUBLAYERS (limite de sublayers atingido na BFE)",
        0x8032_0027 => "FWP_E_INVALID_ACTION_TYPE (acao incompativel com a camada)",
        0x8032_002c => "FWP_E_INVALID_PARAMETER (estrutura ou condicao WFP invalida)",
        _ => "erro Win32/WFP nao catalogado",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BackendError {
    #[error("trava de seguranca KETAMIN_LAB=1 ausente: {0}")]
    LabGateRequired(String),
    #[error("transacao WFP ja aberta")]
    TransactionAlreadyOpen,
    #[error("nenhuma transacao WFP aberta")]
    NoTransactionOpen,
    #[error("infraestrutura WFP (provider/sublayer) ausente")]
    InfrastructureMissing,
    #[error("especificacao de filtro invalida ({id}): {reason}")]
    InvalidFilterSpec { id: String, reason: String },
    #[error("filtro {0} ja existe na BFE")]
    DuplicateFilter(String),
    #[error("filtro {0} nao encontrado na BFE")]
    FilterNotFound(String),
    #[error("ainda existem filtros ativos; remova-os antes de remover provider/sublayer")]
    FiltersStillPresent,
    #[error("executavel sem verificacao previa para instalacao: {0}")]
    UnverifiedApp(String),
    #[error("verificacao do executavel falhou no momento de instalar: {0}")]
    ExecutableCheck(#[from] PathVerifyError),
    #[error("erro na BFE durante '{step}': codigo 0x{code:08x} ({desc})", desc = describe_wfp_error(*.code))]
    Engine { step: String, code: u32 },
    #[error("falha ao gravar log de auditoria: {0}")]
    AuditLog(String),
}

pub trait WfpBackend {
    /// Abre uma transacao WFP. Nenhuma alteracao vale ate `commit_transaction`.
    fn begin_transaction(&mut self) -> Result<(), BackendError>;
    /// Confirma todas as operacoes feitas na transacao atual.
    fn commit_transaction(&mut self) -> Result<(), BackendError>;
    /// Cancela a transacao atual, revertendo qualquer adicao ou remocao parcial.
    fn abort_transaction(&mut self) -> Result<(), BackendError>;

    /// Garante que o provider e a sublayer do Ketamin Project estao presentes. Exige transacao aberta.
    fn ensure_infrastructure(&mut self) -> Result<(), BackendError>;
    /// Remove a sublayer e o provider do Ketamin Project. Exige transacao aberta e zero filtros.
    fn remove_infrastructure(&mut self) -> Result<(), BackendError>;

    /// Adiciona um filtro do catalogo v2. Exige transacao aberta e infraestrutura presente.
    fn add_filter(&mut self, filter: &FilterSpec) -> Result<(), BackendError>;
    /// Remove um filtro pelo seu GUID. Exige transacao aberta.
    fn remove_filter(&mut self, id: &str) -> Result<(), BackendError>;

    /// Lista todos os filtros presentes na BFE que pertencem ao provider/sublayer do Ketamin Project.
    fn list_provider_filters(&self) -> Result<Vec<InstalledFilter>, BackendError>;

    /// Instala bloqueio total de Panico (peso maximo nas 4 camadas ALE CONNECT/RECV V4/V6,
    /// sem excecao de interface) para os executaveis informados. Exige transacao aberta.
    fn install_panic_blocks(&mut self, _app_paths: &[String]) -> Result<usize, BackendError> {
        Ok(0)
    }
}

/// Gera GUID deterministico 8-4-4-4-12 para filtros de Panico por `(app_path, layer_tag)`.
pub fn panic_filter_guid_for(app_path: &str, layer_tag: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"ketamin-panic-v1:");
    h.update(app_path.to_ascii_lowercase().as_bytes());
    h.update(b":");
    h.update(layer_tag.as_bytes());
    let d = h.finalize();
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]
    )
}

/// Ponto de falha simulada para testar reversao transacional (nenhum estado fica pela metade).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailInjection {
    OnAddCall(usize),
    OnRemoveCall(usize),
    OnCommit,
    OnRemoveInfrastructure,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct FakeState {
    provider_installed: bool,
    sublayer_installed: bool,
    filters: Vec<InstalledFilter>,
}

/// Implementacao falsa em memoria do `WfpBackend` para testes unitarios.
/// Nunca chama APIs do Windows.
#[derive(Debug, Clone, Default)]
pub struct FakeWfpBackend {
    committed: FakeState,
    working: Option<FakeState>,
    commit_count: usize,
    abort_count: usize,
    add_calls_in_tx: usize,
    remove_calls_in_tx: usize,
    fail_injection: Option<FailInjection>,
}

impl FakeWfpBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Semeia filtros orfaos (por exemplo de uma sessao anterior) para testar limpeza na inicializacao.
    pub fn seed_orphan_filters(&mut self, orphans: Vec<InstalledFilter>) {
        self.committed.provider_installed = true;
        self.committed.sublayer_installed = true;
        self.committed.filters.extend(orphans);
    }

    pub fn inject_failure(&mut self, injection: Option<FailInjection>) {
        self.fail_injection = injection;
    }

    pub fn is_infrastructure_installed(&self) -> bool {
        self.committed.provider_installed && self.committed.sublayer_installed
    }

    pub fn commit_count(&self) -> usize {
        self.commit_count
    }

    pub fn abort_count(&self) -> usize {
        self.abort_count
    }

    pub fn in_transaction(&self) -> bool {
        self.working.is_some()
    }
}

impl WfpBackend for FakeWfpBackend {
    fn begin_transaction(&mut self) -> Result<(), BackendError> {
        if self.working.is_some() {
            return Err(BackendError::TransactionAlreadyOpen);
        }
        self.working = Some(self.committed.clone());
        self.add_calls_in_tx = 0;
        self.remove_calls_in_tx = 0;
        Ok(())
    }

    fn commit_transaction(&mut self) -> Result<(), BackendError> {
        let state = self
            .working
            .as_ref()
            .ok_or(BackendError::NoTransactionOpen)?;
        if self.fail_injection == Some(FailInjection::OnCommit) {
            return Err(BackendError::Engine {
                step: "commit_transaction".into(),
                code: 0x8032_000d,
            });
        }
        self.committed = state.clone();
        self.working = None;
        self.commit_count += 1;
        Ok(())
    }

    fn abort_transaction(&mut self) -> Result<(), BackendError> {
        if self.working.take().is_none() {
            return Err(BackendError::NoTransactionOpen);
        }
        self.abort_count += 1;
        self.add_calls_in_tx = 0;
        self.remove_calls_in_tx = 0;
        Ok(())
    }

    fn ensure_infrastructure(&mut self) -> Result<(), BackendError> {
        let state = self
            .working
            .as_mut()
            .ok_or(BackendError::NoTransactionOpen)?;
        state.provider_installed = true;
        state.sublayer_installed = true;
        Ok(())
    }

    fn remove_infrastructure(&mut self) -> Result<(), BackendError> {
        let state = self
            .working
            .as_mut()
            .ok_or(BackendError::NoTransactionOpen)?;
        if self.fail_injection == Some(FailInjection::OnRemoveInfrastructure) {
            return Err(BackendError::Engine {
                step: "remove_infrastructure".into(),
                code: 0x8032_0008,
            });
        }
        if !state.filters.is_empty() {
            return Err(BackendError::FiltersStillPresent);
        }
        state.sublayer_installed = false;
        state.provider_installed = false;
        Ok(())
    }

    fn add_filter(&mut self, filter: &FilterSpec) -> Result<(), BackendError> {
        let state = self
            .working
            .as_mut()
            .ok_or(BackendError::NoTransactionOpen)?;
        if !state.provider_installed || !state.sublayer_installed {
            return Err(BackendError::InfrastructureMissing);
        }
        self.add_calls_in_tx += 1;
        if self.fail_injection == Some(FailInjection::OnAddCall(self.add_calls_in_tx)) {
            return Err(BackendError::Engine {
                step: format!("add_filter #{}", self.add_calls_in_tx),
                code: 0x8032_0009,
            });
        }
        if state.filters.iter().any(|f| f.id == filter.id) {
            return Err(BackendError::DuplicateFilter(filter.id.clone()));
        }
        state.filters.push(InstalledFilter::from(filter));
        Ok(())
    }

    fn remove_filter(&mut self, id: &str) -> Result<(), BackendError> {
        let state = self
            .working
            .as_mut()
            .ok_or(BackendError::NoTransactionOpen)?;
        self.remove_calls_in_tx += 1;
        if self.fail_injection == Some(FailInjection::OnRemoveCall(self.remove_calls_in_tx)) {
            return Err(BackendError::Engine {
                step: format!("remove_filter #{}", self.remove_calls_in_tx),
                code: 0x8032_0003,
            });
        }
        let before = state.filters.len();
        state.filters.retain(|f| f.id != id);
        if state.filters.len() == before {
            return Err(BackendError::FilterNotFound(id.into()));
        }
        Ok(())
    }

    fn list_provider_filters(&self) -> Result<Vec<InstalledFilter>, BackendError> {
        let source = self.working.as_ref().unwrap_or(&self.committed);
        Ok(source.filters.clone())
    }

    fn install_panic_blocks(&mut self, app_paths: &[String]) -> Result<usize, BackendError> {
        let state = self
            .working
            .as_mut()
            .ok_or(BackendError::NoTransactionOpen)?;
        if !state.provider_installed || !state.sublayer_installed {
            return Err(BackendError::InvalidFilterSpec {
                id: "panic".into(),
                reason: "infraestrutura WFP ausente".into(),
            });
        }
        let mut added = 0usize;
        for app in app_paths {
            for layer in [
                "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
                "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
                "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4",
                "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6",
            ] {
                let id = panic_filter_guid_for(app, layer);
                if state.filters.iter().any(|f| f.id == id) {
                    continue;
                }
                state.filters.push(InstalledFilter {
                    id,
                    name: "Ketamin Project Panico".into(),
                    layer: layer.into(),
                    action: "block".into(),
                    app: app.clone(),
                    weight: u8::MAX,
                });
                added += 1;
            }
        }
        Ok(added)
    }
}

// ---------------------------------------------------------------------------------------------
// 4. Coordenador transacional + limpeza de orfaos + escrita no log de auditoria
// ---------------------------------------------------------------------------------------------

fn find_verified<'a>(verified_apps: &'a [VerifiedApp], app_path: &str) -> Option<&'a VerifiedApp> {
    verified_apps
        .iter()
        .find(|v| v.canonical_path.eq_ignore_ascii_case(app_path))
}

/// Aplica um `Plan` do kill switch em uma UNICA transacao WFP.
///
/// - Antes de instalar cada filtro, revalida o executavel em disco (`verify_at_install`) para
///   impedir troca do arquivo ou criacao de junction/symlink apos a checagem inicial (TOCTOU).
/// - Se qualquer passo falhar, chama `abort_transaction()` para que nada fique pela metade,
///   e registra o rollback no log de auditoria.
/// - Ao confirmar a transacao, registra cada adicao e remocao em `firewall.jsonl`.
pub fn apply_plan_transactional(
    backend: &mut impl WfpBackend,
    plan: &Plan,
    verified_apps: &[VerifiedApp],
    logger: &mut AuditLogger,
) -> Result<(), BackendError> {
    if plan.is_empty() {
        return Ok(());
    }
    backend.begin_transaction()?;
    let outcome = (|| -> Result<(), BackendError> {
        if plan.install_infrastructure {
            backend.ensure_infrastructure()?;
        }
        // Adicionar os novos antes de remover os antigos na mesma transacao: sem janela descoberta.
        for filter in &plan.add {
            let verified = find_verified(verified_apps, &filter.app)
                .ok_or_else(|| BackendError::UnverifiedApp(filter.app.clone()))?;
            verified.verify_at_install()?;
            backend.add_filter(filter)?;
        }
        for filter in &plan.remove {
            backend.remove_filter(&filter.id)?;
        }
        if plan.remove_infrastructure {
            backend.remove_infrastructure()?;
        }
        backend.commit_transaction()?;
        Ok(())
    })();

    if let Err(error) = outcome {
        let _ = backend.abort_transaction();
        let _ = logger.record(
            "rollback",
            ketamin_core::policy::SUBLAYER_ID,
            "n/a",
            "abort",
            "n/a",
            &format!("transacao revertida ({}): {}", plan.reason, error),
        );
        return Err(error);
    }

    for filter in &plan.add {
        let action = match filter.action {
            Action::Block => "block",
            Action::Permit => "permit",
        };
        logger
            .record(
                "add",
                &filter.id,
                filter.layer(),
                action,
                &filter.app,
                &plan.reason,
            )
            .map_err(|e| BackendError::AuditLog(e.to_string()))?;
    }
    for filter in &plan.remove {
        let action = match filter.action {
            Action::Block => "block",
            Action::Permit => "permit",
        };
        logger
            .record(
                "remove",
                &filter.id,
                filter.layer(),
                action,
                &filter.app,
                &plan.reason,
            )
            .map_err(|e| BackendError::AuditLog(e.to_string()))?;
    }
    Ok(())
}

/// Na inicializacao, remove em uma unica transacao quaisquer filtros orfaos pertencentes
/// ao provider/sublayer do Ketamin Project e registra cada remocao no log de auditoria.
pub fn cleanup_orphan_filters(
    backend: &mut impl WfpBackend,
    logger: &mut AuditLogger,
) -> Result<Vec<InstalledFilter>, BackendError> {
    remove_all_provider_filters(
        backend,
        logger,
        "orphan_cleanup",
        "limpeza de filtro orfao na inicializacao",
    )
}

/// Remove, numa unica transacao, TODOS os filtros que a BFE lista para o nosso provider/sublayer
/// (a BFE e a fonte da verdade, nao o modelo) mais a infraestrutura, e audita cada remocao com
/// `operation`/`reason`. Usado na limpeza de orfaos e no `Undo` do servico.
pub fn remove_all_provider_filters(
    backend: &mut impl WfpBackend,
    logger: &mut AuditLogger,
    operation: &str,
    reason: &str,
) -> Result<Vec<InstalledFilter>, BackendError> {
    let orphans = backend.list_provider_filters()?;
    if orphans.is_empty() {
        return Ok(Vec::new());
    }
    backend.begin_transaction()?;
    let outcome = (|| -> Result<(), BackendError> {
        for orphan in &orphans {
            backend.remove_filter(&orphan.id)?;
        }
        backend.remove_infrastructure()?;
        backend.commit_transaction()?;
        Ok(())
    })();

    if let Err(error) = outcome {
        let _ = backend.abort_transaction();
        let _ = logger.record(
            "rollback",
            ketamin_core::policy::SUBLAYER_ID,
            "n/a",
            "abort",
            "n/a",
            &format!("falha em '{operation}' ({reason}): {error}"),
        );
        return Err(error);
    }

    for orphan in &orphans {
        logger
            .record(
                operation,
                &orphan.id,
                &orphan.layer,
                &orphan.action,
                &orphan.app,
                reason,
            )
            .map_err(|e| BackendError::AuditLog(e.to_string()))?;
    }
    Ok(orphans)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ketamin_core::killswitch::{EnableRequest, Machine, State};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(1);

    struct TempSandbox {
        root: PathBuf,
    }
    impl TempSandbox {
        fn new(tag: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let root =
                env::temp_dir().join(format!("ketamin-e2a-{tag}-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self { root }
        }
        fn create_project_firefox(&self) -> PathBuf {
            let dir = self.root.join(r"browsers\firefox");
            fs::create_dir_all(&dir).unwrap();
            let exe = dir.join("firefox.exe");
            fs::write(&exe, b"MZ-fake-ketamin-firefox-binary").unwrap();
            exe
        }
        fn create_project_tor(&self) -> PathBuf {
            let dir = self.root.join(r"browsers\tor\Browser\TorBrowser\Tor");
            fs::create_dir_all(&dir).unwrap();
            let exe = dir.join("tor.exe");
            fs::write(&exe, b"MZ-fake-ketamin-tor-binary").unwrap();
            exe
        }
        fn log_path(&self) -> PathBuf {
            self.root.join(r"logs\firewall.jsonl")
        }
    }
    impl Drop for TempSandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn enable_with_verified(
        sandbox: &TempSandbox,
        apps: &[VerifiedApp],
        luid: Option<u64>,
    ) -> (Machine, Plan) {
        let canonical_root = canonicalize_checked(&sandbox.root).unwrap();
        let mut machine = Machine::default();
        let plan = machine
            .enable(EnableRequest {
                project_root: canonical_root,
                apps: apps
                    .iter()
                    .map(|a| a.canonical_path().to_string())
                    .collect(),
                lab_apps: vec![],
                lab_env: Some("1".into()),
                vpn_luid: luid,
                test_timeout_secs: None,
                now_secs: 1000,
            })
            .unwrap();
        (machine, plan)
    }

    #[test]
    fn default_audit_log_path_points_to_program_data_firewall_jsonl() {
        let path = AuditLogger::default_log_path();
        let text = path.to_string_lossy();
        assert!(text.ends_with(r"KetaminProject\logs\firewall.jsonl"));
    }

    #[test]
    fn fake_backend_installs_and_removes_filters_and_logs_every_entry() {
        let sandbox = TempSandbox::new("install-remove");
        let ff_path = sandbox.create_project_firefox();
        let verified = VerifiedApp::verify_project_app(&sandbox.root, &ff_path).unwrap();
        let (mut machine, enable_plan) =
            enable_with_verified(&sandbox, std::slice::from_ref(&verified), Some(77));

        let mut backend = FakeWfpBackend::new();
        let mut logger = AuditLogger::new(sandbox.log_path());

        apply_plan_transactional(
            &mut backend,
            &enable_plan,
            std::slice::from_ref(&verified),
            &mut logger,
        )
        .unwrap();

        assert!(backend.is_infrastructure_installed());
        assert_eq!(backend.commit_count(), 1);
        assert_eq!(backend.abort_count(), 0);
        let installed = backend.list_provider_filters().unwrap();
        assert_eq!(installed.len(), 6);

        let disable_plan = machine.disable();
        apply_plan_transactional(
            &mut backend,
            &disable_plan,
            std::slice::from_ref(&verified),
            &mut logger,
        )
        .unwrap();

        assert!(!backend.is_infrastructure_installed());
        assert_eq!(backend.commit_count(), 2);
        assert!(backend.list_provider_filters().unwrap().is_empty());

        let records = logger.read_all().unwrap();
        assert_eq!(records.len(), 12); // 6 adicionados + 6 removidos
        assert_eq!(records.iter().filter(|r| r.operation == "add").count(), 6);
        assert_eq!(
            records.iter().filter(|r| r.operation == "remove").count(),
            6
        );
        for rec in &records {
            assert!(rec.guid.starts_with("7e9b4c12-0a61-4d3e-9f8b-21c4a7d06"));
            assert!(rec.layer.starts_with("FWPM_LAYER_ALE_AUTH_CONNECT_V"));
            assert!(rec.action == "block" || rec.action == "permit");
            assert!(!rec.reason.is_empty());
        }
    }

    #[test]
    fn interface_swap_executes_in_a_single_transaction_and_updates_audit_log() {
        let sandbox = TempSandbox::new("swap-tx");
        let ff_path = sandbox.create_project_firefox();
        let verified = VerifiedApp::verify_project_app(&sandbox.root, &ff_path).unwrap();
        let (mut machine, enable_plan) =
            enable_with_verified(&sandbox, std::slice::from_ref(&verified), Some(77));

        let mut backend = FakeWfpBackend::new();
        let mut logger = AuditLogger::new(sandbox.log_path());

        apply_plan_transactional(
            &mut backend,
            &enable_plan,
            std::slice::from_ref(&verified),
            &mut logger,
        )
        .unwrap();
        let commits_before = backend.commit_count();

        let swap_plan = machine.vpn_changed(Some(99));
        assert_eq!(swap_plan.add.len(), 2);
        assert_eq!(swap_plan.remove.len(), 2);

        apply_plan_transactional(
            &mut backend,
            &swap_plan,
            std::slice::from_ref(&verified),
            &mut logger,
        )
        .unwrap();

        // Exatamente UMA transacao confirmada para adicionar a nova e remover a antiga.
        assert_eq!(backend.commit_count() - commits_before, 1);
        assert_eq!(backend.abort_count(), 0);
        let current = backend.list_provider_filters().unwrap();
        assert_eq!(current.len(), 6);
        for added in &swap_plan.add {
            assert!(current.iter().any(|f| f.id == added.id));
        }
        for removed in &swap_plan.remove {
            assert!(!current.iter().any(|f| f.id == removed.id));
        }

        let records = logger.read_all().unwrap();
        assert_eq!(records.len(), 6 + 4); // 6 iniciais + 2 add + 2 remove da troca
        assert!(records
            .iter()
            .skip(6)
            .all(|r| r.reason.contains("trocou de interface")));
    }

    #[test]
    fn failure_in_the_middle_of_transaction_rolls_back_completely() {
        let sandbox = TempSandbox::new("tx-rollback");
        let ff_path = sandbox.create_project_firefox();
        let verified = VerifiedApp::verify_project_app(&sandbox.root, &ff_path).unwrap();
        let (mut machine, enable_plan) =
            enable_with_verified(&sandbox, std::slice::from_ref(&verified), Some(77));

        let mut backend = FakeWfpBackend::new();
        let mut logger = AuditLogger::new(sandbox.log_path());

        // 1) Falha no meio da instalacao inicial (no 3o filtro de 6): nada pode sobrar instalado.
        backend.inject_failure(Some(FailInjection::OnAddCall(3)));
        let err = apply_plan_transactional(
            &mut backend,
            &enable_plan,
            std::slice::from_ref(&verified),
            &mut logger,
        )
        .unwrap_err();
        assert!(matches!(err, BackendError::Engine { .. }));
        assert!(!backend.in_transaction());
        assert!(!backend.is_infrastructure_installed());
        assert!(backend.list_provider_filters().unwrap().is_empty());
        assert_eq!(backend.commit_count(), 0);
        assert_eq!(backend.abort_count(), 1);

        // 2) Agora instala com sucesso e injeta falha no meio da troca de interface (na remocao):
        // os 6 filtros originais do LUID 77 devem permanecer intactos!
        backend.inject_failure(None);
        apply_plan_transactional(
            &mut backend,
            &enable_plan,
            std::slice::from_ref(&verified),
            &mut logger,
        )
        .unwrap();
        let snapshot_before_swap = backend.list_provider_filters().unwrap();

        let swap_plan = machine.vpn_changed(Some(99));
        backend.inject_failure(Some(FailInjection::OnRemoveCall(2)));
        let swap_err = apply_plan_transactional(
            &mut backend,
            &swap_plan,
            std::slice::from_ref(&verified),
            &mut logger,
        );
        assert!(swap_err.is_err());
        machine.mark_failed();
        assert_eq!(machine.state(), State::Failed);
        assert_eq!(
            backend.list_provider_filters().unwrap(),
            snapshot_before_swap
        );
        assert_eq!(backend.commit_count(), 1);
        assert_eq!(backend.abort_count(), 2);

        let records = logger.read_all().unwrap();
        assert_eq!(
            records.iter().filter(|r| r.operation == "rollback").count(),
            2
        );
    }

    #[test]
    fn startup_cleans_up_orphan_filters_atomically_and_logs_them() {
        let sandbox = TempSandbox::new("orphans");
        let mut backend = FakeWfpBackend::new();
        let mut logger = AuditLogger::new(sandbox.log_path());

        backend.seed_orphan_filters(vec![
            InstalledFilter {
                id: "7e9b4c12-0a61-4d3e-9f8b-21c4a7d06004".into(),
                name: "Ketamin kill switch: bloquear fora da VPN".into(),
                layer: "FWPM_LAYER_ALE_AUTH_CONNECT_V4".into(),
                action: "block".into(),
                app: r"C:\Ketamin\browsers\firefox\firefox.exe".into(),
                weight: 1,
            },
            InstalledFilter {
                id: "7e9b4c12-0a61-4d3e-9f8b-21c4a7d06006".into(),
                name: "Ketamin kill switch: bloquear fora da VPN".into(),
                layer: "FWPM_LAYER_ALE_AUTH_CONNECT_V6".into(),
                action: "block".into(),
                app: r"C:\Ketamin\browsers\firefox\firefox.exe".into(),
                weight: 1,
            },
        ]);
        assert_eq!(backend.list_provider_filters().unwrap().len(), 2);

        // Se falhar no meio da limpeza de orfaos, nada fica pela metade.
        backend.inject_failure(Some(FailInjection::OnRemoveInfrastructure));
        assert!(cleanup_orphan_filters(&mut backend, &mut logger).is_err());
        assert_eq!(backend.list_provider_filters().unwrap().len(), 2);
        assert!(backend.is_infrastructure_installed());

        // Limpeza bem-sucedida remove todos os orfaos e a infraestrutura numa unica transacao.
        backend.inject_failure(None);
        let removed = cleanup_orphan_filters(&mut backend, &mut logger).unwrap();
        assert_eq!(removed.len(), 2);
        assert!(backend.list_provider_filters().unwrap().is_empty());
        assert!(!backend.is_infrastructure_installed());
        assert_eq!(backend.commit_count(), 1);

        let records = logger.read_all().unwrap();
        assert_eq!(
            records
                .iter()
                .filter(|r| r.operation == "orphan_cleanup")
                .count(),
            2
        );
    }

    #[test]
    fn real_path_resolution_canonicalizes_and_rejects_junctions_and_reparse_points() {
        assert!(has_reparse_attribute(FILE_ATTRIBUTE_REPARSE_POINT));
        assert!(!has_reparse_attribute(0x20));

        let sandbox = TempSandbox::new("reparse");
        let ff_path = sandbox.create_project_firefox();
        let _tor_path = sandbox.create_project_tor();

        // Caminho com componentes redundantes `./` e caixa mista resolve para o caminho canonico.
        let messy = sandbox.root.join(r"browsers\.\FIREFOX\firefox.exe");
        let verified = VerifiedApp::verify_project_app(&sandbox.root, &messy).unwrap();
        assert!(verified
            .canonical_path()
            .to_lowercase()
            .ends_with(r"\browsers\firefox\firefox.exe"));
        assert!(!verified.canonical_path().starts_with(r"\\?\"));

        // Cria uma junction NTFS (`mklink /J`) apontando para outra pasta e verifica que e recusada.
        let outside_target = sandbox.root.join("outside_real_dir");
        fs::create_dir_all(&outside_target).unwrap();
        fs::write(outside_target.join("firefox.exe"), b"MZ-outside-binary").unwrap();

        let browsers_dir = sandbox.root.join("browsers");
        fs::remove_dir_all(&browsers_dir).unwrap();
        fs::create_dir_all(&browsers_dir).unwrap();
        let junction_dir = browsers_dir.join("firefox");

        let status = Command::new("cmd.exe")
            .args([
                "/c",
                "mklink",
                "/J",
                &junction_dir.to_string_lossy(),
                &outside_target.to_string_lossy(),
            ])
            .output();

        if let Ok(out) = status {
            if out.status.success() {
                let via_junction = junction_dir.join("firefox.exe");
                let err =
                    VerifiedApp::verify_project_app(&sandbox.root, &via_junction).unwrap_err();
                assert!(
                    matches!(err, PathVerifyError::ReparsePoint(_)),
                    "esperava ReparsePoint na junction, obteve: {err:?}"
                );
                // Remove a junction antes de limpar o diretorio.
                let _ = fs::remove_dir(&junction_dir);
            }
        }
        let _ = ff_path;
    }

    #[test]
    fn install_time_recheck_blocks_toctou_file_swap_or_modification() {
        let sandbox = TempSandbox::new("toctou");
        let ff_path = sandbox.create_project_firefox();
        let tor_path = sandbox.create_project_tor();

        let verified_ff = VerifiedApp::verify_project_app(&sandbox.root, &ff_path).unwrap();
        let verified_tor = VerifiedApp::verify_project_app(&sandbox.root, &tor_path).unwrap();
        let apps = vec![verified_ff, verified_tor];

        let (_machine, enable_plan) = enable_with_verified(&sandbox, &apps, Some(77));

        // Troca o conteudo do segundo executavel (tor.exe) DEPOIS da checagem inicial,
        // mas ANTES da aplicacao do plano na BFE.
        fs::write(&tor_path, b"MZ-swapped-after-check-different-payload").unwrap();

        let mut backend = FakeWfpBackend::new();
        let mut logger = AuditLogger::new(sandbox.log_path());

        let err =
            apply_plan_transactional(&mut backend, &enable_plan, &apps, &mut logger).unwrap_err();
        assert!(
            matches!(
                err,
                BackendError::ExecutableCheck(PathVerifyError::ChangedSinceCheck(_))
            ),
            "esperava erro TOCTOU ChangedSinceCheck, obteve: {err:?}"
        );
        // Mesmo tendo passado pelo primeiro app (firefox.exe), a transacao inteira foi abortada!
        assert!(backend.list_provider_filters().unwrap().is_empty());
        assert!(!backend.is_infrastructure_installed());
        assert_eq!(backend.commit_count(), 0);
        assert_eq!(backend.abort_count(), 1);
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(&sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(&sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(&sha256_bytes(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn wfp_error_messages_include_hex_code_and_human_description() {
        let err = BackendError::Engine {
            step: "FwpmFilterAdd0".into(),
            code: 0x8032_0003,
        };
        let msg = err.to_string();
        assert!(msg.contains("0x80320003"));
        assert!(msg.contains("FWP_E_FILTER_NOT_FOUND"));
    }
}
