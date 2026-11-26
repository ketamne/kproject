#![cfg_attr(not(test), windows_subsystem = "windows")]

use std::io::{self, IsTerminal};

#[cfg(windows)]
fn attach_parent_console() {
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}
fn main() {
    if let Err(error) = run() {
        eprintln!(
            "Ketamin Project: {}",
            ketamin_core::plain(&error.to_string())
        );
        std::process::exit(1);
    }
}
#[cfg(windows)]
fn collect_browser_session_evidence(
    kind: ketamin_windows::browser::BrowserKind,
) -> ketamin_windows::browser::SessionAdmissionEvidence {
    use ketamin_core::{
        leak::PublicIpProbe,
        snapshot::{Feature, KillSwitchView, VpnView},
    };
    use ketamin_protocol::{Command, Payload};

    let mut evidence = ketamin_windows::browser::SessionAdmissionEvidence::default();
    if let Ok(reply) = ketamin_service::ipc::request(Command::Snapshot {}, false) {
        if let Payload::Snapshot(snapshot) = reply.payload {
            evidence.kill_switch_armed =
                snapshot.kill_switch == KillSwitchView::Armed && !snapshot.panic_hold;
            evidence.vpn_connected = matches!(snapshot.vpn, VpnView::Connected { .. });
            if snapshot.vpn_ip == Feature::Verified {
                evidence.public_ip_verified = true;
            }
        }
    }
    if evidence.kill_switch_armed && evidence.vpn_connected && !evidence.public_ip_verified {
        evidence.public_ip_verified =
            ketamin_windows::leak::WinHttpPublicIpProbe::new()
                .fetch_public_ip()
                .is_some();
    }
    if let Some(root) = ketamin_windows::browser::resolve_project_root_for(kind) {
        match kind {
            ketamin_windows::browser::BrowserKind::Tor => {
                evidence.tor_manifest_verified =
                    ketamin_windows::browser::verify_tor_manifest_for_root(&root);
            }
            ketamin_windows::browser::BrowserKind::Firefox => {
                evidence.firefox_manifest_verified =
                    ketamin_windows::browser::verify_firefox_manifest_for_root(&root);
            }
        }
    }
    evidence
}

fn network_xray_details(
    status: &ketamin_core::Status,
) -> (serde_json::Value, ketamin_core::leak::LeakReport) {
    let (reading, reason) =
        ketamin_core::vpn::classify(&status.host.adapters, &status.host.network.routes);
    let expected_luid = reading.luid();
    let has_v6_route = status
        .host
        .network
        .routes
        .iter()
        .any(|r| r.destination.contains(':') && r.error.is_none());
    let leak_obs = ketamin_core::leak::observe_routes_for_leak(
        &status.host.network.routes,
        expected_luid,
        expected_luid.is_some() && !has_v6_route,
    );
    let leak_report = ketamin_core::leak::evaluate_leak(&leak_obs);
    let vpn_probe = serde_json::json!({
        "reading": reading.view(),
        "luid": expected_luid,
        "reason": reason,
    });
    (vpn_probe, leak_report)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let _profiles = ketamin_core::bundled_profiles()?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(windows)]
    if !args.is_empty()
        && args != ["--escudo"]
        && args != ["--tray"]
        && args.first().map(String::as_str) != Some("--service")
        && args.first().map(String::as_str) != Some("--browser-session")
    {
        attach_parent_console();
    }
    if args == ["--version"] {
        println!("Ketamin Project {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args == ["--preview-json"] {
        println!(
            "{}",
            serde_json::to_string(&ketamin_tui::preview_frames()?)?
        );
        return Ok(());
    }
    #[cfg(windows)]
    {
        if args == ["--browser-check"] {
            use ketamin_windows::browser::{locate, BrowserKind};
            let entry = |kind| match locate(kind) {
                Ok(path) => serde_json::json!({"available": true, "path": path}),
                Err(error) => serde_json::json!({"available": false, "reason": error.to_string()}),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "firefox": entry(BrowserKind::Firefox),
                    "tor": entry(BrowserKind::Tor),
                    "session_admission": "blocked_until_vpn_and_public_ip_are_verified",
                    "vpn_interface_route": "not_verified",
                    "public_ip_diff_from_baseline": "not_verified",
                    "kill_switch": "not_verified_inactive",
                    "firefox_effective_preferences": "not_verified",
                    "tor_signature_and_origin": "not_verified",
                    "tor_egress": "not_verified",
                    "vm_qualification": "not_tested_in_vm"
                }))?
            );
            return Ok(());
        }
        if args == ["--browser-cleanup"] || args == ["--browser-cleanup", "--apply"] {
            let apply = args.len() == 2;
            let profiles = ketamin_windows::browser::cleanup_stale_firefox_profiles(apply)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "profiles": profiles,
                    "apply": apply,
                    "secure_erasure": false,
                    "tor_data_touched": false
                }))?
            );
            return Ok(());
        }
        if args.len() == 2 && args[0] == "--browser-session" {
            let (kind, firefox_mode) = match args[1].as_str() {
                "firefox-fortaleza" => (
                    ketamin_windows::browser::BrowserKind::Firefox,
                    ketamin_core::FirefoxProfileMode::Fortaleza,
                ),
                "firefox-casual" => (
                    ketamin_windows::browser::BrowserKind::Firefox,
                    ketamin_core::FirefoxProfileMode::Casual,
                ),
                other => (
                    ketamin_windows::browser::BrowserKind::parse(other)?,
                    ketamin_core::FirefoxProfileMode::Casual,
                ),
            };
            let evidence = collect_browser_session_evidence(kind);
            return Ok(ketamin_windows::browser::launch_with_admission(
                kind,
                firefox_mode,
                &evidence,
            )?);
        }
        if args == ["--network-self-test"] {
            ketamin_windows::watch::self_test()?;
            println!("PASS: notificacoes nativas registradas e canceladas; rede nao alterada.");
            return Ok(());
        }
        if args == ["--wfp-check"] {
            let result = ketamin_windows::wfp::engine_available();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "bfe_session_opened_and_closed": result.is_ok(),
                    "error_code": result.err(),
                    "filters_installed": false,
                    "kill_switch_active": false,
                    "protection_verified": false
                }))?
            );
            return Ok(());
        }
        if args == ["--wfp-enum"] {
            // Read-only: enumerates the BFE to check our own identifiers. Never installs policy.
            let mode = ketamin_core::Mode::Strict;
            match ketamin_windows::wfp::inspect_owned(mode) {
                Ok(inspection) => println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "mode": mode,
                        "objects_observed": inspection.observed,
                        "unexpected_objects": inspection.unexpected,
                        "unavailable_queries": inspection.failed,
                        "enumeration_error_code": inspection.enumeration_error,
                        "reconciliation": ketamin_core::policy::reconcile(
                            mode,
                            &inspection.observed,
                            &inspection.unexpected
                        ),
                        "filters_installed": false,
                        "kill_switch_active": false,
                        "protection_verified": false
                    }))?
                ),
                Err(error) => println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "mode": mode,
                        "bfe_session_opened_and_closed": false,
                        "error": format!("{error:?}"),
                        "objects_observed": [],
                        "unexpected_objects": [],
                        "filters_installed": false,
                        "kill_switch_active": false,
                        "protection_verified": false
                    }))?
                ),
            }
            return Ok(());
        }
        if args == ["--wfp-plan"] {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "catalog": ketamin_core::policy::catalog(ketamin_core::Mode::Strict),
                    "plan": ketamin_core::plan(ketamin_core::Mode::Strict),
                    "filters_installed": false,
                    "kill_switch_active": false,
                    "protection_verified": false
                }))?
            );
            return Ok(());
        }
        if args.first().map(String::as_str) == Some("--service") {
            if args.len() != 3 || args[1] != "--owner-sid" {
                return Err("uso: --service --owner-sid SID".into());
            }
            return ketamin_service::scm::run(args[2].clone());
        }
        if args == ["--ipc-self-test"] {
            ketamin_service::ipc::self_test()?;
            println!(
                "PASS: IPC local autenticado, pedido limitado e status sem protecao ficticia."
            );
            return Ok(());
        }
        if args == ["--sid"] {
            println!("{}", ketamin_service::ipc::current_sid()?);
            return Ok(());
        }
        if args == ["--service-status"] {
            let reply = ketamin_service::ipc::request(ketamin_protocol::Command::Status {}, false)?;
            println!("{}", serde_json::to_string_pretty(&reply)?);
            return Ok(());
        }
        if args == ["--service-snapshot"] {
            let reply =
                ketamin_service::ipc::request(ketamin_protocol::Command::Snapshot {}, false)?;
            println!("{}", serde_json::to_string_pretty(&reply)?);
            return Ok(());
        }
        if args == ["--service-activate"] {
            let reply = ketamin_service::ipc::request(
                ketamin_protocol::Command::Activate {
                    mode: ketamin_core::Mode::default(),
                },
                false,
            )?;
            println!("{}", serde_json::to_string_pretty(&reply)?);
            return Ok(());
        }
        if args == ["--service-panic"] {
            let reply = ketamin_service::ipc::request(ketamin_protocol::Command::Panic {}, false)?;
            println!("{}", serde_json::to_string_pretty(&reply)?);
            return Ok(());
        }
        if args == ["--service-undo"] {
            let reply = ketamin_service::ipc::request(ketamin_protocol::Command::Undo {}, false)?;
            println!("{}", serde_json::to_string_pretty(&reply)?);
            return Ok(());
        }
        if args == ["--escudo"] || args == ["--tray"] {
            if ketamin_service::ipc::elevated()? {
                return Err(
                    "abra o Escudo sem Executar como administrador; somente o servico usa elevacao"
                        .into(),
                );
            }
            return ketamin_escudo::run();
        }
    }
    if args == ["--network-check"] {
        let status = ketamin_core::inspect(&ketamin_windows::WindowsAdapter);
        let (vpn_probe, leak_report) = network_xray_details(&status);
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "diagnostic": status.host.network,
                "adapters": status.host.adapters,
                "warnings": status.host.warnings,
                "vpn_probe": vpn_probe,
                "leak_report": leak_report,
                "packets_sent": 0
            }))?
        );
        return Ok(());
    }
    #[cfg(windows)]
    if args.first().map(String::as_str) == Some("--provision-browsers") {
        let profile_mode = if args.get(1).map(String::as_str) == Some("--profile")
            && args.get(2).map(String::as_str) == Some("fortaleza")
        {
            ketamin_core::FirefoxProfileMode::Fortaleza
        } else {
            ketamin_core::FirefoxProfileMode::Casual
        };
        let root = std::env::current_dir()?;
        let ff = ketamin_windows::browser::provision_firefox_bundle(&root, profile_mode)
            .map_err(|e| e.to_string());
        let tor =
            ketamin_windows::tor::provision_tor_bundle(&root).map_err(|e| e.to_string());
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "project_root": root,
                "firefox": ff,
                "tor": tor,
            }))?
        );
        return Ok(());
    }
    #[cfg(windows)]
    if args == ["--cleaner"] || args == ["/limpar"] {
        let info = ketamin_windows::hygiene::launch_limparastros()?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "cleaner_launched": true,
                "pid": info.pid,
                "script_path": info.script_path,
            }))?
        );
        return Ok(());
    }
    #[cfg(windows)]
    if args == ["--harden-telemetry"] {
        let lab = std::env::var("KETAMIN_LAB").ok();
        let mut backend = ketamin_windows::hygiene::WindowsTelemetryBackend;
        let mut logger = ketamin_windows::wfp_backend::AuditLogger::new(
            ketamin_windows::wfp_backend::AuditLogger::default_log_path(),
        );
        let backup = ketamin_windows::hygiene::harden_telemetry_with_backend(
            &mut backend,
            lab.as_deref(),
            Some(&mut logger),
        )?;
        let obs = ketamin_windows::hygiene::inspect_local_telemetry();
        let report = ketamin_core::hygiene::evaluate_telemetry(&obs);
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "hardened": true,
                "backup_entries": backup.original_values.len(),
                "report": report,
            }))?
        );
        return Ok(());
    }
    #[cfg(windows)]
    if args == ["--vpn-check"] || args == ["--vpn-check", "--active"] {
        let active = args.len() == 2;
        let report = ketamin_core::inspect(&ketamin_windows::WindowsAdapter);
        let (vpn_probe, leak_report) = network_xray_details(&report);
        let public_ip = if active {
            use ketamin_core::leak::PublicIpProbe;
            ketamin_windows::leak::WinHttpPublicIpProbe::new().fetch_public_ip()
        } else {
            None
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "discovery": report.host.network,
                "vpn_probe": vpn_probe,
                "leak_report": leak_report,
                "public_ip": public_ip,
                "active_probe": active,
                "mutations_applied": false,
                "vpn_verified": false,
                "traffic_blocked": false
            }))?
        );
        return Ok(());
    }
    if args == ["--status"] {
        println!(
            "{}",
            serde_json::to_string_pretty(&ketamin_core::inspect(&ketamin_windows::WindowsAdapter))?
        );
        return Ok(());
    }
    if args == ["--help"] {
        println!(
            "Ketamin Project {} / M2.2\nSem argumentos: Janela grafica nativa (eframe/egui)\n--tui: abre o painel em modo texto (TUI) no terminal\n--escudo | --tray: abre o Escudo na bandeja do Windows sem privilegios administrativos\n--browser-check: localizar Firefox e Tor sem abri-los\n--browser-cleanup: listar perfis Firefox temporarios recuperaveis\n--browser-cleanup --apply: remover perfis marcados; exige todos Firefox/Tor fechados\n--browser-session firefox|tor: tentar abrir; bloqueia sem verificacao de VPN/IP\n--network-check: rotas locais sem enviar pacotes\n--vpn-check [--active]: detectar sessoes RAS e interfaces candidatas (com --active consulta IP publico HTTPS)\n--provision-browsers [--profile casual|fortaleza]: gera manifestos SHA-256 e user.js em browsers\\\n--harden-telemetry: aplica endurecimento reversivel de telemetria/RDP\n--network-self-test: ciclo de notificacoes nativas\n--wfp-check: consulta somente leitura a BFE\n--wfp-enum: enumera os nossos objetos na BFE, sem instalar nem remover\n--wfp-plan: catalogo WFP e diff dry-run, sem mutacao\n--status: consulta local\n--service-status: consulta IPC (Status)\n--service-snapshot: consulta IPC (StatusSnapshot de 7 linhas)\n--service-activate: solicita ativacao ao servico por IPC\n--service-panic: solicita modo panico ao servico por IPC\n--service-undo: solicita desarmar/desfazer ao servico por IPC\n--ipc-self-test: teste local sem instalar servico\n--sid: SID para instalacao autorizada\nketamin start | /ativar | /panico | /desfazer | /firefox | /tor | /navegar | /limpar-sessao | /modo | /status | /raio-x | /boletim | /auditar | /limpar | /bg | /creator | /help | /explicar | /sair",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    if args == ["--tui"] {
        if !cfg!(windows) {
            return Err("a interface requer Windows 10/11".into());
        }
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err("abra em um terminal interativo ou execute sem --tui".into());
        }
        #[cfg(windows)]
        if ketamin_service::ipc::elevated()? {
            return Err(
                "abra a interface sem Executar como administrador; somente o servico usa elevacao"
                    .into(),
            );
        }
        println!("> ketamin-project --iniciar\n[ok] carregando nucleo\n[ok] interface sem privilegios\n[--] abrindo painel local");
        return ketamin_tui::run();
    }
    if !args.is_empty() {
        return Err("argumento desconhecido; use --help".into());
    }
    if !cfg!(windows) {
        return Err("a interface requer Windows 10/11".into());
    }
    #[cfg(windows)]
    if ketamin_service::ipc::elevated()? {
        return Err(
            "abra a interface sem Executar como administrador; somente o servico usa elevacao"
                .into(),
        );
    }
    ketamin_gui::run()
}

#[cfg(test)]
mod tests {
    #[test]
    fn executable_links_official_icon_into_pe_rsrc_directory() {
        let entries =
            ketamin_core::branding::parse_ico_entries(ketamin_core::branding::KETAMIN_ICO)
                .expect("ketamin.ico embutido no core deve ser valido");
        assert_eq!(entries.len(), 7);

        #[cfg(windows)]
        {
            let exe_path = std::env::current_exe().expect("caminho do executavel de teste");
            let pe = std::fs::read(&exe_path).expect("leitura do proprio executavel PE");
            assert!(pe.starts_with(b"MZ"), "executavel deve ter cabecalho MZ");
            let e_lfanew = u32::from_le_bytes([pe[0x3c], pe[0x3d], pe[0x3e], pe[0x3f]]) as usize;
            assert_eq!(&pe[e_lfanew..e_lfanew + 4], b"PE\0\0");
            // OptionalHeader comeca em e_lfanew + 24; em PE32+ (0x020b), DataDirectory comeca no offset +112 do OptionalHeader.
            // IMAGE_DIRECTORY_ENTRY_RESOURCE (indice 2) fica em +112 + 2 * 8 = +128 do OptionalHeader.
            let opt_magic = u16::from_le_bytes([pe[e_lfanew + 24], pe[e_lfanew + 25]]);
            assert_eq!(opt_magic, 0x020b, "esperado PE32+ (x86_64)");
            let rsrc_dir_offset = e_lfanew + 24 + 128;
            let rsrc_rva = u32::from_le_bytes([
                pe[rsrc_dir_offset],
                pe[rsrc_dir_offset + 1],
                pe[rsrc_dir_offset + 2],
                pe[rsrc_dir_offset + 3],
            ]);
            let rsrc_size = u32::from_le_bytes([
                pe[rsrc_dir_offset + 4],
                pe[rsrc_dir_offset + 5],
                pe[rsrc_dir_offset + 6],
                pe[rsrc_dir_offset + 7],
            ]);
            assert!(
                rsrc_rva > 0 && rsrc_size > 1000,
                "diretorio de recursos .rsrc do .exe deve conter ketamin.ico (rva={rsrc_rva}, size={rsrc_size})"
            );
        }
    }
}
