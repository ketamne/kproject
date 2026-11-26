//! Sonda somente-leitura de integridade do pacote Tor embutido (`browsers\tor\`) (E6).
//!
//! Regras (`ketamin-regras`):
//! - Nunca executa `tor.exe` ou `firefox.exe` no host.
//! - Nunca abre conexoes de rede externas nem altera configuracoes do Windows.
//! - Verifica `FILE_ATTRIBUTE_REPARSE_POINT`, caminhos canonicos dentro de `browsers\tor\` e
//!   calcula o SHA-256 dos binarios listados em `browsers\tor\ketamin-tor-manifest.json`.
use crate::wfp_backend::{canonicalize_checked, reject_reparse_in_chain, sha256_hex, Sha256};
use ketamin_core::tor::{
     evaluate_tor, TorBinaryObservation, TorManifest, TorObservation, TorProbe, TorReport,
};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

/// Caminho relativo padrao do manifesto SHA-256 do Tor embutido.
pub const DEFAULT_TOR_MANIFEST_REL: &str = r"browsers\tor\ketamin-tor-manifest.json";
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_TOR_BINARY_BYTES: u64 = 256 * 1024 * 1024;

/// Le e valida o arquivo de manifesto JSON em `browsers\tor\ketamin-tor-manifest.json`.
pub fn load_tor_manifest(project_root: &Path) -> Result<Option<TorManifest>, String> {
    let manifest_path = project_root.join(DEFAULT_TOR_MANIFEST_REL);
    if !manifest_path.exists() {
        return Ok(None);
    }
    reject_reparse_in_chain(&manifest_path).map_err(|e| e.to_string())?;
    let meta = fs::symlink_metadata(&manifest_path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_MANIFEST_BYTES {
        return Err("manifesto Tor invalido ou excede 256 KiB".into());
    }
    let text = fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
    let manifest: TorManifest =
        serde_json::from_str(&text).map_err(|e| format!("JSON do manifesto Tor invalido: {e}"))?;
    Ok(Some(manifest))
}

fn inspect_tor_binary(project_root: &Path, relative_path: &str) -> TorBinaryObservation {
    let candidate = project_root.join(relative_path);
    if reject_reparse_in_chain(&candidate).is_err() {
        return TorBinaryObservation {
            relative_path: relative_path.to_string(),
            full_path: candidate.to_string_lossy().into_owned(),
            exists: candidate.exists(),
            has_reparse_point: true,
            actual_sha256: None,
        };
    }
    if !candidate.exists() {
        return TorBinaryObservation {
            relative_path: relative_path.to_string(),
            full_path: String::new(),
            exists: false,
            has_reparse_point: false,
            actual_sha256: None,
        };
    }
    let full_path = match canonicalize_checked(&candidate) {
        Ok(clean) => clean,
        Err(_) => {
            return TorBinaryObservation {
                relative_path: relative_path.to_string(),
                full_path: candidate.to_string_lossy().into_owned(),
                exists: true,
                has_reparse_point: true,
                actual_sha256: None,
            };
        }
    };
    let actual_sha256 = compute_file_sha256(Path::new(&full_path)).ok();
    TorBinaryObservation {
        relative_path: relative_path.to_string(),
        full_path,
        exists: true,
        has_reparse_point: false,
        actual_sha256,
    }
}

fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_TOR_BINARY_BYTES {
        return Err("tamanho de binario Tor invalido".into());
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

/// Inspeciona o diretorio `browsers\tor\` em modo somente-leitura, sem executar binarios.
pub fn inspect_local_tor_installation(project_root: &Path) -> TorObservation {
    let clean_root = match canonicalize_checked(project_root) {
        Ok(root) => root,
        Err(_) => {
            return TorObservation {
                project_root: String::new(),
                ..TorObservation::default()
            };
        }
    };

    let manifest = match load_tor_manifest(Path::new(&clean_root)) {
        Ok(Some(m)) => Some(m),
        Ok(None) => None,
        Err(_) => {
            // Manifesto corrompido ou com reparse point deve falhar de forma fechada
            Some(TorManifest {
                version: "invalido".into(),
                entries: vec![ketamin_core::tor::TorManifestEntry {
                    relative_path: r"browsers\tor\Browser\TorBrowser\Tor\tor.exe".into(),
                    expected_sha256: "INVALID_MANIFEST".into(),
                }],
            })
        }
    };

    let mut paths_to_check: Vec<String> = ketamin_core::tor::REQUIRED_TOR_BINARIES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if let Some(m) = &manifest {
        for entry in &m.entries {
            if !paths_to_check
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&entry.relative_path))
            {
                paths_to_check.push(entry.relative_path.clone());
            }
        }
    }

    let binaries = paths_to_check
        .into_iter()
        .map(|rel| inspect_tor_binary(Path::new(&clean_root), &rel))
        .collect();

    TorObservation {
        project_root: clean_root,
        manifest,
        binaries,
        control: None,
        baseline_ip: None,
        exit_ip: None,
        exit_confirmed_tor_node: None,
    }
}

/// Resultado do provisionamento local do manifesto SHA-256 do Tor em `browsers\tor\`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProvisionTorResult {
    pub manifest_path: PathBuf,
    pub entries: Vec<ketamin_core::tor::TorManifestEntry>,
}

/// Provisiona `browsers\tor\ketamin-tor-manifest.json` com hashes SHA-256 reais dos binarios
/// obrigatorios encontrados em `browsers\tor\`, rejeitando reparse points e symlinks.
pub fn provision_tor_bundle(project_root: &Path) -> std::io::Result<ProvisionTorResult> {
    use std::io;
    let clean_root = canonicalize_checked(project_root).map_err(io::Error::other)?;
    let root = Path::new(&clean_root);
    let tor_root = root.join(r"browsers\tor");
    fs::create_dir_all(&tor_root)?;
    reject_reparse_in_chain(&tor_root).map_err(io::Error::other)?;

    let mut entries = Vec::new();
    for rel in ketamin_core::tor::REQUIRED_TOR_BINARIES {
        let bin_path = root.join(rel);
        reject_reparse_in_chain(&bin_path).map_err(io::Error::other)?;
        if !bin_path.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("binario Tor obrigatorio nao encontrado: {rel}"),
            ));
        }
        let clean_bin = canonicalize_checked(&bin_path).map_err(io::Error::other)?;
        let sha = compute_file_sha256(Path::new(&clean_bin)).map_err(io::Error::other)?;
        entries.push(ketamin_core::tor::TorManifestEntry {
            relative_path: (*rel).to_string(),
            expected_sha256: sha,
        });
    }

    let manifest = TorManifest {
        version: "local".into(),
        entries: entries.clone(),
    };
    let manifest_path = root.join(DEFAULT_TOR_MANIFEST_REL);
    reject_reparse_in_chain(manifest_path.parent().unwrap_or(root)).map_err(io::Error::other)?;
    let json = serde_json::to_string_pretty(&manifest).map_err(io::Error::other)?;
    fs::write(&manifest_path, json)?;

    Ok(ProvisionTorResult {
        manifest_path,
        entries,
    })
}

/// Consulta somente-leitura ao ControlPort local do Tor (`127.0.0.1:<port>`) com timeout curto.
pub fn query_tor_control_port(port: u16) -> Option<ketamin_core::tor::TorControlReading> {
    use std::io::Write;
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    use std::time::Duration;

    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let timeout = Duration::from_millis(800);
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(
            b"AUTHENTICATE \"\"\r\nGETINFO status/bootstrap-phase status/circuit-established status/enough-dir-info\r\nQUIT\r\n",
        )
        .ok()?;
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    let transcript = std::str::from_utf8(&buf[..n]).ok()?;
    Some(ketamin_core::tor::parse_control_response(transcript))
}

/// Sonda local somente-leitura do Tor embutido para o servico/TUI.
#[derive(Debug, Clone)]
pub struct LocalTorProbe {
    project_root: PathBuf,
    active_control_probe: bool,
    baseline_ip: Option<String>,
    control_override: Option<ketamin_core::tor::TorControlReading>,
    exit_ip_override: Option<(String, Option<bool>)>,
}

impl LocalTorProbe {
    pub fn new(project_root: PathBuf) -> Self {
        Self {
            project_root,
            active_control_probe: false,
            baseline_ip: None,
            control_override: None,
            exit_ip_override: None,
        }
    }

    /// Cria sonda com consulta ativa ao ControlPort local (`9151` / `9051`) em runtime.
    pub fn with_active_control(project_root: PathBuf) -> Self {
        Self {
            project_root,
            active_control_probe: true,
            baseline_ip: None,
            control_override: None,
            exit_ip_override: None,
        }
    }

    pub fn set_control_and_exit_for_test(
        &mut self,
        control: Option<ketamin_core::tor::TorControlReading>,
        exit_ip: Option<(String, Option<bool>)>,
    ) {
        self.control_override = control;
        self.exit_ip_override = exit_ip;
    }
}

impl TorProbe for LocalTorProbe {
    fn set_baseline_ip(&mut self, baseline: Option<String>) {
        self.baseline_ip = baseline;
    }

    fn check(&mut self) -> TorReport {
        let mut obs = inspect_local_tor_installation(&self.project_root);
        obs.baseline_ip = self.baseline_ip.clone();
        obs.control = self.control_override.clone().or_else(|| {
            if self.active_control_probe {
                query_tor_control_port(9151).or_else(|| query_tor_control_port(9051))
            } else {
                None
            }
        });
        if let Some((exit_ip, is_tor)) = &self.exit_ip_override {
            obs.exit_ip = Some(exit_ip.clone());
            obs.exit_confirmed_tor_node = *is_tor;
        }
        evaluate_tor(&obs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wfp_backend::sha256_bytes;
    use ketamin_core::snapshot::Feature;
    use std::env;

    #[test]
    fn local_tor_probe_verifies_on_disk_manifest_and_detects_tampering() {
        let root = env::temp_dir().join(format!("ketamin-tor-probe-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ff_dir = root.join(r"browsers\tor\Browser");
        let tor_dir = root.join(r"browsers\tor\Browser\TorBrowser\Tor");
        fs::create_dir_all(&tor_dir).unwrap();

        let ff_bytes = b"fake-tor-firefox-binary";
        let tor_bytes = b"fake-tor-daemon-binary";
        fs::write(ff_dir.join("firefox.exe"), ff_bytes).unwrap();
        fs::write(tor_dir.join("tor.exe"), tor_bytes).unwrap();

        let manifest = TorManifest {
            version: "13.5.7".into(),
            entries: vec![
                ketamin_core::tor::TorManifestEntry {
                    relative_path: r"browsers\tor\Browser\firefox.exe".into(),
                    expected_sha256: sha256_hex(&sha256_bytes(ff_bytes)),
                },
                ketamin_core::tor::TorManifestEntry {
                    relative_path: r"browsers\tor\Browser\TorBrowser\Tor\tor.exe".into(),
                    expected_sha256: sha256_hex(&sha256_bytes(tor_bytes)),
                },
            ],
        };
        fs::write(
            root.join(DEFAULT_TOR_MANIFEST_REL),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let mut probe = LocalTorProbe::new(root.clone());
        let report = probe.check();
        assert_eq!(report.integrity.label(), "VERIFICADO");
        // Sem processo Tor ativo / circuito / IP de saida, o geral fica NAO VERIFICADO (honesto)
        assert_eq!(report.circuit.label(), "NAO VERIFICADO");
        assert_eq!(report.feature, Feature::NotVerified);

        // Adulterar tor.exe em disco -> integridade e feature passam imediatamente para FALHOU
        fs::write(tor_dir.join("tor.exe"), b"tampered-binary").unwrap();
        let tampered_report = probe.check();
        assert_eq!(tampered_report.integrity.label(), "FALHOU");
        assert_eq!(tampered_report.overall.label(), "FALHOU");
        assert_eq!(tampered_report.feature, Feature::Failed);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn provision_tor_bundle_and_active_circuit_verify_tor_feature() {
        let root = env::temp_dir().join(format!("ketamin-tor-prov-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ff_dir = root.join(r"browsers\tor\Browser");
        let tor_dir = root.join(r"browsers\tor\Browser\TorBrowser\Tor");
        fs::create_dir_all(&tor_dir).unwrap();
        fs::write(ff_dir.join("firefox.exe"), b"tor-ff-bin").unwrap();
        fs::write(tor_dir.join("tor.exe"), b"tor-daemon-bin").unwrap();

        let prov = provision_tor_bundle(&root).unwrap();
        assert!(prov.manifest_path.is_file());
        assert_eq!(prov.entries.len(), 2);

        let mut probe = LocalTorProbe::new(root.clone());
        probe.set_baseline_ip(Some("203.0.113.10".into()));
        probe.set_control_and_exit_for_test(
            Some(ketamin_core::tor::TorControlReading {
                bootstrap_progress: Some(100),
                bootstrap_summary: "Done".into(),
                circuit_established: Some(true),
                enough_dir_info: Some(true),
                control_error: None,
            }),
            Some(("185.220.101.1".into(), Some(true))),
        );
        let report = probe.check();
        assert_eq!(report.feature, Feature::Verified);
        assert_eq!(report.overall.label(), "VERIFICADO");

        let _ = fs::remove_dir_all(&root);
    }
}
