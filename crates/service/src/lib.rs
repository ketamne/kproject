//! Servico Ketamin Project: kill switch (E3) sobre a maquina de estados do nucleo.
//! `service` = logica generica e testavel; `worker` = thread dona do servico; `ipc`/`scm` = Windows.
pub mod probe;
pub mod service;
pub mod worker;

pub use probe::{NoRealProbe, VpnProbe, VpnReading};
pub use service::{
    authorize_command, classify_command, ClientIdentity, CommandClass, Service, ServiceEnv,
    StartupCleanup, BUILTIN_ADMINS_SID, LOCAL_SYSTEM_SID,
};

pub const SERVICE_NAME: &str = "KetaminProject";

/// Servico de runtime: backend WFP real (sessao dinamica, exige `KETAMIN_LAB=1` no ambiente do
/// servico) e a sonda real de VPN (`IpHelperVpnProbe`, somente leitura via Windows IP Helper).
/// O backend WFP so e aberto quando a trava de laboratorio esta aberta; sem ela o servico recusa e audita.
#[cfg(windows)]
pub fn runtime_service(
) -> Service<ketamin_windows::wfp_write::RealWfpBackend, ketamin_windows::vpn::IpHelperVpnProbe> {
    use ketamin_windows::{
        vpn::IpHelperVpnProbe,
        wfp_backend::{canonicalize_checked, AuditLogger},
        wfp_write::RealWfpBackend,
    };
    use std::path::PathBuf;
    let env = ServiceEnv::from_process();
    let log = AuditLogger::default_log_path();
    let root = env.project_root.clone();
    let tor_root = env.project_root.clone();
    let ff_root = env.project_root.clone();
    let lab_apps = env.lab_apps.clone();
    let opener_log = log.clone();
    Service::new(
        env,
        IpHelperVpnProbe::new(),
        Box::new(move || {
            // O backend compara caminhos canonicos; a raiz e os programas de laboratorio tambem.
            let canonical_root = canonicalize_checked(&root)
                .map(PathBuf::from)
                .unwrap_or_else(|_| root.clone());
            let canonical_lab = lab_apps
                .iter()
                .filter_map(|path| canonicalize_checked(path).ok())
                .collect();
            RealWfpBackend::open_dynamic(
                Some(canonical_root),
                canonical_lab,
                AuditLogger::new(opener_log.clone()),
            )
        }),
        AuditLogger::new(log),
    )
    .with_tor_probe(Box::new(
        ketamin_windows::tor::LocalTorProbe::with_active_control(tor_root),
    ))
    .with_firefox_probe(Box::new(ketamin_windows::browser::LocalFirefoxProbe::new(
        ff_root,
    )))
    .with_telemetry_probe(Box::new(
        ketamin_windows::hygiene::ReadOnlyTelemetryProbe::new(),
    ))
    .with_wipe_probe(Box::new(ketamin_windows::hygiene::LocalWipeProbe::new(
        ketamin_windows::hygiene::LocalWipeProbe::default_sessions_root(),
    )))
    .with_public_ip_probe(Box::new(ketamin_windows::leak::WinHttpPublicIpProbe::new()))
    .with_browser_terminator(ketamin_windows::browser::terminate_project_browser_processes)
}

#[cfg(windows)]
pub mod ipc;
#[cfg(windows)]
pub mod scm;
