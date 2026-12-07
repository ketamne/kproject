//! Todos os testes usam `FakeWfpBackend` e `FakeVpnProbe`: nenhuma chamada a BFE, ao Registro, ao
//! DNS ou a rotas. Os unicos efeitos sao arquivos temporarios (executaveis falsos e o log JSONL).
use super::*;
use crate::probe::{FakeVpnProbe, NoRealProbe, VpnReading};
use crate::worker;
use ketamin_core::snapshot::{Feature, VpnView};
use ketamin_windows::wfp_backend::{FailInjection, FakeWfpBackend, InstalledFilter};
use std::{
    cell::{Cell, RefCell},
    fs,
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering},
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct Sandbox {
    root: PathBuf,
}
impl Sandbox {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = env::temp_dir().join(format!("ketamin-e3-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }
    fn write(&self, relative: &str) -> PathBuf {
        let path = self.root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, format!("MZ-fake-{relative}")).unwrap();
        path
    }
    fn firefox(&self) {
        self.write(r"browsers\firefox\firefox.exe");
    }
    fn tor(&self) {
        self.write(r"browsers\tor\Browser\TorBrowser\Tor\tor.exe");
    }
    fn log_path(&self) -> PathBuf {
        self.root.join(r"logs\firewall.jsonl")
    }
    fn env(&self, lab: Option<&str>) -> ServiceEnv {
        ServiceEnv {
            project_root: self.root.clone(),
            lab: lab.map(str::to_string),
            lab_apps: vec![],
        }
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn vpn(luid: u64) -> VpnReading {
    VpnReading::Connected {
        luid,
        name: "FakeVPN".into(),
    }
}

struct Harness {
    service: Service<FakeWfpBackend, FakeVpnProbe>,
    probe: FakeVpnProbe,
    opened: Rc<Cell<usize>>,
    log: PathBuf,
    _sandbox: Sandbox,
}

fn fake_opener(backend: FakeWfpBackend, opened: Rc<Cell<usize>>) -> BackendOpener<FakeWfpBackend> {
    let slot = Rc::new(RefCell::new(Some(backend)));
    Box::new(move || {
        opened.set(opened.get() + 1);
        slot.borrow_mut()
            .take()
            .ok_or(BackendError::InfrastructureMissing)
    })
}

fn harness_with(
    sandbox: Sandbox,
    env: ServiceEnv,
    reading: VpnReading,
    backend: FakeWfpBackend,
) -> Harness {
    let probe = FakeVpnProbe::new(reading);
    let opened = Rc::new(Cell::new(0));
    let log = sandbox.log_path();
    let service = Service::new(
        env,
        probe.clone(),
        fake_opener(backend, opened.clone()),
        AuditLogger::new(log.clone()),
    );
    Harness {
        service,
        probe,
        opened,
        log,
        _sandbox: sandbox,
    }
}

/// Firefox e Tor presentes, trava aberta, VPN conectada com LUID 77.
fn standard(tag: &str) -> Harness {
    let sandbox = Sandbox::new(tag);
    sandbox.firefox();
    sandbox.tor();
    let env = sandbox.env(Some("1"));
    harness_with(sandbox, env, vpn(77), FakeWfpBackend::new())
}

fn request(command: Command) -> Request {
    Request {
        version: VERSION,
        id: 7,
        command,
    }
}

fn payload(h: &mut Harness, command: Command) -> Payload {
    let response = h.service.dispatch(request(command));
    assert_eq!(response.id, 7);
    assert_eq!(response.version, VERSION);
    response.payload
}

fn snapshot_of(payload: Payload) -> StatusSnapshot {
    match payload {
        Payload::Snapshot(snapshot) => snapshot,
        other => panic!("esperava Snapshot, veio {other:?}"),
    }
}

fn rejected(payload: Payload) -> String {
    match payload {
        Payload::Rejected(reason) => reason,
        other => panic!("esperava Rejected, veio {other:?}"),
    }
}

fn filters(h: &Harness) -> Vec<InstalledFilter> {
    h.service
        .backend()
        .unwrap()
        .list_provider_filters()
        .unwrap()
}

fn ops(h: &Harness) -> Vec<String> {
    AuditLogger::new(h.log.clone())
        .read_all()
        .unwrap()
        .into_iter()
        .map(|record| record.operation)
        .collect()
}

fn count(operations: &[String], name: &str) -> usize {
    operations.iter().filter(|op| op.as_str() == name).count()
}

fn assert_nothing_implemented_is_claimed(s: &StatusSnapshot) {
    for feature in [s.tor, s.firefox, s.fingerprint, s.telemetria, s.rastros] {
        assert_eq!(feature, Feature::NotImplemented);
    }
}

fn blocks(h: &Harness) -> usize {
    filters(h).iter().filter(|f| f.action == "block").count()
}

// -------------------------------------------------------------------------------------------

#[test]
fn activation_cycle_arms_then_undo_removes_everything() {
    let mut h = standard("cycle");
    let initial = h.service.snapshot();
    assert_eq!(initial.kill_switch, KillSwitchView::Inactive);
    assert_eq!(
        initial.vpn,
        VpnView::Connected {
            name: "FakeVPN".into(),
            luid: 77
        }
    );
    assert_nothing_implemented_is_claimed(&initial);

    let armed = snapshot_of(payload(&mut h, Command::Activate { mode: Mode::Strict }));
    assert_eq!(armed.kill_switch, KillSwitchView::Armed);
    assert!(!armed.panic_hold);
    assert_nothing_implemented_is_claimed(&armed);
    // 2 programas x 2 familias x (bloqueio + loopback + VPN)
    assert_eq!(armed.filters_in_model, 12);
    assert_eq!(filters(&h).len(), 12);
    assert_eq!(blocks(&h), 4);
    assert!(h.service.backend().unwrap().is_infrastructure_installed());
    assert!(
        armed.kill_switch_note.contains("NOT VERIFIED")
            || armed.kill_switch_note.contains("NAO VERIFICADA")
    );

    let log = ops(&h);
    assert_eq!(count(&log, "add"), 12);
    // Uma entrada na decisao ("enable") e outra ao aplicar o plano ("apply").
    assert_eq!(count(&log, "activate"), 2);

    let off = snapshot_of(payload(&mut h, Command::Undo {}));
    assert_eq!(off.kill_switch, KillSwitchView::Inactive);
    assert!(filters(&h).is_empty());
    assert!(!h.service.backend().unwrap().is_infrastructure_installed());
    let log = ops(&h);
    assert_eq!(count(&log, "remove"), 12);
    assert_eq!(count(&log, "undo"), 1);
}

#[test]
fn undo_with_nothing_active_is_reported_as_nothing_to_undo() {
    let mut h = standard("nothing");
    assert!(matches!(
        payload(&mut h, Command::Undo {}),
        Payload::NothingToUndo
    ));
    assert_eq!(h.opened.get(), 0);
}

#[test]
fn failed_transaction_rolls_back_in_memory_and_enters_failed_state() {
    let sandbox = Sandbox::new("rollback");
    sandbox.firefox();
    sandbox.tor();
    let env = sandbox.env(Some("1"));
    let mut backend = FakeWfpBackend::new();
    backend.inject_failure(Some(FailInjection::OnAddCall(3)));
    let mut h = harness_with(sandbox, env, vpn(77), backend);

    let reason = rejected(payload(&mut h, Command::Activate { mode: Mode::Strict }));
    assert!(reason.contains("falha ao aplicar"), "{reason}");
    // Nada ficou pela metade na "BFE" falsa.
    assert!(filters(&h).is_empty());
    assert_eq!(h.service.backend().unwrap().abort_count(), 1);
    assert_eq!(h.service.backend().unwrap().commit_count(), 0);
    assert!(!h.service.backend().unwrap().in_transaction());
    assert_eq!(h.service.snapshot().kill_switch, KillSwitchView::Failed);
    let log = ops(&h);
    assert_eq!(count(&log, "rollback"), 1);
    assert_eq!(count(&log, "failed"), 1);
    assert_eq!(
        count(&log, "add"),
        0,
        "adicao so e auditada depois do commit"
    );

    // Failed so sai por Undo.
    h.service.backend_mut().unwrap().inject_failure(None);
    let again = rejected(payload(&mut h, Command::Activate { mode: Mode::Strict }));
    assert!(again.contains("ja esta ligado"), "{again}");
    let off = snapshot_of(payload(&mut h, Command::Undo {}));
    assert_eq!(off.kill_switch, KillSwitchView::Inactive);
}

#[test]
fn missing_or_wrong_lab_gate_refuses_with_audit_and_never_opens_the_backend() {
    for lab in [None, Some(""), Some("0"), Some("true"), Some("2")] {
        let sandbox = Sandbox::new("gate");
        sandbox.firefox();
        let mut env = sandbox.env(lab);
        env.lab_apps = vec![r"D:\lab\curl-copy.exe".into()];
        let mut h = harness_with(sandbox, env, vpn(77), FakeWfpBackend::new());

        let activate = rejected(payload(
            &mut h,
            Command::Activate {
                mode: Mode::Reduced,
            },
        ));
        assert!(activate.contains("KETAMIN_LAB"), "{activate}");
        let panic = rejected(payload(&mut h, Command::Panic {}));
        assert!(panic.contains("KETAMIN_LAB"), "{panic}");

        assert_eq!(h.opened.get(), 0, "lab={lab:?}");
        assert_eq!(h.service.snapshot().kill_switch, KillSwitchView::Inactive);
        assert!(matches!(
            payload(&mut h, Command::Undo {}),
            Payload::NothingToUndo
        ));
        assert_eq!(count(&ops(&h), "lab_refused"), 2, "lab={lab:?}");
    }

    // Modo producao (apenas browsers\, sem lab_apps) ativa normalmente sem KETAMIN_LAB=1.
    let sandbox = Sandbox::new("prod-no-lab");
    sandbox.firefox();
    let env = sandbox.env(None);
    let mut h = harness_with(sandbox, env, vpn(77), FakeWfpBackend::new());
    let snap = snapshot_of(payload(
        &mut h,
        Command::Activate {
            mode: Mode::Reduced,
        },
    ));
    assert_eq!(snap.kill_switch, KillSwitchView::Armed);
    assert_eq!(h.opened.get(), 1);
}

#[test]
fn panic_from_armed_blocks_and_holds_until_undo() {
    let mut h = standard("panic-armed");
    let events = h.service.subscribe();
    snapshot_of(payload(
        &mut h,
        Command::Activate {
            mode: Mode::Reduced,
        },
    ));
    assert_eq!(filters(&h).len(), 6);

    let blocked = snapshot_of(payload(&mut h, Command::Panic {}));
    assert_eq!(blocked.kill_switch, KillSwitchView::Blocking);
    assert!(blocked.panic_hold);
    assert_eq!(
        filters(&h).len(),
        12,
        "bloqueio base + loopback + 8 filtros maximos de panico"
    );
    assert_eq!(blocks(&h), 10);

    // A VPN voltar com outro LUID nao rearma enquanto o panico esta ativo.
    h.probe.set(vpn(88));
    h.service.on_network_change();
    assert_eq!(h.service.snapshot().kill_switch, KillSwitchView::Blocking);
    assert_eq!(filters(&h).len(), 12);
    assert_eq!(
        h.service.snapshot().vpn,
        VpnView::Connected {
            name: "FakeVPN".into(),
            luid: 88
        }
    );

    let off = snapshot_of(payload(&mut h, Command::Undo {}));
    assert_eq!(off.kill_switch, KillSwitchView::Inactive);
    assert!(!off.panic_hold);
    assert!(filters(&h).is_empty());

    let seen: Vec<_> = events
        .try_iter()
        .map(|e| (e.from, e.to, e.panic_hold))
        .collect();
    assert_eq!(
        seen,
        vec![
            (KillSwitchView::Inactive, KillSwitchView::Armed, false),
            (KillSwitchView::Armed, KillSwitchView::Blocking, true),
            (KillSwitchView::Blocking, KillSwitchView::Inactive, false),
        ]
    );
}

#[test]
fn panic_from_off_installs_block_only_even_with_a_vpn_up() {
    let mut h = standard("panic-off");
    let blocked = snapshot_of(payload(&mut h, Command::Panic {}));
    assert_eq!(blocked.kill_switch, KillSwitchView::Blocking);
    assert!(blocked.panic_hold);
    // Estrito: 2 programas x (4 base + 4 filtros maximos de panico) = 16
    assert_eq!(filters(&h).len(), 16);
    assert_eq!(blocks(&h), 12);
    // Panico repetido nao muda nada.
    snapshot_of(payload(&mut h, Command::Panic {}));
    assert_eq!(filters(&h).len(), 16);
    snapshot_of(payload(&mut h, Command::Undo {}));
    assert!(filters(&h).is_empty());
}

#[test]
fn vpn_drop_blocks_and_return_rearms_with_events_and_audit() {
    let mut h = standard("vpn-cycle");
    let events = h.service.subscribe();
    snapshot_of(payload(
        &mut h,
        Command::Activate {
            mode: Mode::Reduced,
        },
    ));
    assert_eq!(filters(&h).len(), 6);

    h.probe.set(VpnReading::Disconnected);
    h.service.on_network_change();
    let s = h.service.snapshot();
    assert_eq!(s.kill_switch, KillSwitchView::Blocking);
    assert_eq!(s.vpn, VpnView::Disconnected);
    assert_eq!(filters(&h).len(), 4);
    assert_eq!(blocks(&h), 2, "o bloqueio nunca sai");

    h.probe.set(vpn(88));
    h.service.on_network_change();
    assert_eq!(h.service.snapshot().kill_switch, KillSwitchView::Armed);
    assert_eq!(filters(&h).len(), 6);

    // Troca de VPN: continua armado, permissao nova entra e a antiga sai.
    h.probe.set(vpn(99));
    h.service.on_network_change();
    assert_eq!(h.service.snapshot().kill_switch, KillSwitchView::Armed);
    assert_eq!(filters(&h).len(), 6);

    // Perder a sonda tambem e falha fechada.
    h.probe.set(VpnReading::NoProbe);
    h.service.on_network_change();
    let s = h.service.snapshot();
    assert_eq!(s.kill_switch, KillSwitchView::Blocking);
    assert_eq!(s.vpn, VpnView::NoRealProbe);

    let seen: Vec<_> = events.try_iter().map(|e| (e.from, e.to)).collect();
    assert_eq!(
        seen,
        vec![
            (KillSwitchView::Inactive, KillSwitchView::Armed),
            (KillSwitchView::Armed, KillSwitchView::Blocking),
            (KillSwitchView::Blocking, KillSwitchView::Armed),
            (KillSwitchView::Armed, KillSwitchView::Blocking),
        ]
    );
    assert_eq!(count(&ops(&h), "vpn_event"), 4);
}

#[test]
fn runtime_probe_without_real_implementation_never_reports_connected() {
    let sandbox = Sandbox::new("noprobe");
    sandbox.firefox();
    let env = sandbox.env(Some("1"));
    let log = sandbox.log_path();
    let opened = Rc::new(Cell::new(0));
    let mut service = Service::new(
        env,
        NoRealProbe,
        fake_opener(FakeWfpBackend::new(), opened),
        AuditLogger::new(log),
    );
    assert_eq!(service.snapshot().vpn, VpnView::NoRealProbe);
    let response = service.dispatch(request(Command::Activate {
        mode: Mode::Reduced,
    }));
    let s = snapshot_of(response.payload);
    // Sem prova de VPN: bloqueia, nunca arma.
    assert_eq!(s.kill_switch, KillSwitchView::Blocking);
    assert_eq!(s.vpn, VpnView::NoRealProbe);
    assert_eq!(
        service
            .backend()
            .unwrap()
            .list_provider_filters()
            .unwrap()
            .len(),
        4
    );
}

#[test]
fn startup_removes_orphans_atomically_and_audits_each() {
    let sandbox = Sandbox::new("orphans");
    let env = sandbox.env(Some("1"));
    let mut backend = FakeWfpBackend::new();
    backend.seed_orphan_filters(
        (0..2)
            .map(|i| InstalledFilter {
                id: format!("7e9b4c12-0a61-4d3e-9f8b-21c4a7d06{i:x}02"),
                name: "orfao".into(),
                layer: "FWPM_LAYER_ALE_AUTH_CONNECT_V4".into(),
                action: "block".into(),
                app: r"C:\Ketamin\browsers\firefox\firefox.exe".into(),
                weight: 1,
            })
            .collect(),
    );
    let mut h = harness_with(sandbox, env, vpn(77), backend);
    assert_eq!(h.service.startup(), StartupCleanup::Cleaned(2));
    assert!(filters(&h).is_empty());
    assert!(!h.service.backend().unwrap().is_infrastructure_installed());
    assert_eq!(h.service.backend().unwrap().commit_count(), 1);
    let log = ops(&h);
    assert_eq!(count(&log, "orphan_cleanup"), 2);
    assert_eq!(count(&log, "startup_cleanup"), 1);
    assert_eq!(h.service.startup(), StartupCleanup::Cleaned(0));
}

#[test]
fn startup_without_the_lab_gate_is_skipped_with_audit() {
    let sandbox = Sandbox::new("startup-gate");
    let mut env = sandbox.env(None);
    env.lab_apps = vec![r"D:\lab\curl-copy.exe".into()];
    let mut h = harness_with(sandbox, env, vpn(77), FakeWfpBackend::new());
    assert!(matches!(h.service.startup(), StartupCleanup::Skipped(_)));
    assert_eq!(h.opened.get(), 0);
    assert_eq!(count(&ops(&h), "startup_cleanup_skipped"), 1);
}

#[test]
fn activation_without_embedded_browsers_is_refused_before_opening_the_backend() {
    let sandbox = Sandbox::new("nobrowsers");
    let env = sandbox.env(Some("1"));
    let mut h = harness_with(sandbox, env, vpn(77), FakeWfpBackend::new());
    let reason = rejected(payload(&mut h, Command::Activate { mode: Mode::Strict }));
    assert!(reason.contains("nenhum navegador"), "{reason}");
    assert_eq!(h.opened.get(), 0);
    assert_eq!(count(&ops(&h), "activate_refused"), 1);
    assert_eq!(h.service.snapshot().kill_switch, KillSwitchView::Inactive);
}

#[test]
fn mode_selects_which_embedded_browser_is_filtered() {
    let mut h = standard("modes");
    // Reduzido = so Firefox: 1 programa.
    let s = snapshot_of(payload(
        &mut h,
        Command::Activate {
            mode: Mode::Reduced,
        },
    ));
    assert_eq!(s.filters_in_model, 6);
    snapshot_of(payload(&mut h, Command::Undo {}));
    // Tor = so o Tor presente (tor.exe).
    let s = snapshot_of(payload(&mut h, Command::Activate { mode: Mode::Tor }));
    assert_eq!(s.filters_in_model, 6);
    assert!(filters(&h)
        .iter()
        .all(|f| f.app.to_lowercase().contains(r"browsers\tor")));
}

#[test]
fn lab_programs_need_the_gate_and_are_filtered_like_browsers() {
    let sandbox = Sandbox::new("labapp");
    let exe = sandbox.write(r"lab\curl.exe");
    let mut env = sandbox.env(Some("1"));
    env.lab_apps = vec![exe];
    let mut h = harness_with(sandbox, env, vpn(77), FakeWfpBackend::new());
    let s = snapshot_of(payload(
        &mut h,
        Command::Activate {
            mode: Mode::Reduced,
        },
    ));
    assert_eq!(s.kill_switch, KillSwitchView::Armed);
    assert_eq!(s.filters_in_model, 6);
    assert!(filters(&h)
        .iter()
        .all(|f| f.app.to_lowercase().ends_with("curl.exe")));
}

#[test]
fn failed_undo_keeps_filters_reports_failed_and_can_be_retried() {
    let mut h = standard("undo-fail");
    snapshot_of(payload(
        &mut h,
        Command::Activate {
            mode: Mode::Reduced,
        },
    ));
    h.service
        .backend_mut()
        .unwrap()
        .inject_failure(Some(FailInjection::OnRemoveInfrastructure));
    let reason = rejected(payload(&mut h, Command::Undo {}));
    assert!(reason.contains("falha ao remover"), "{reason}");
    assert_eq!(filters(&h).len(), 6, "falha fechada: os filtros ficam");
    let s = h.service.snapshot();
    assert_eq!(s.kill_switch, KillSwitchView::Failed);
    assert!(s.kill_switch_note.contains("FALHOU"));
    assert!(rejected(payload(
        &mut h,
        Command::Activate {
            mode: Mode::Reduced
        }
    ))
    .contains("Undo"));
    assert!(rejected(payload(&mut h, Command::Panic {})).contains("Undo"));

    h.service.backend_mut().unwrap().inject_failure(None);
    let off = snapshot_of(payload(&mut h, Command::Undo {}));
    assert_eq!(off.kill_switch, KillSwitchView::Inactive);
    assert!(filters(&h).is_empty());
}

#[test]
fn snapshot_generation_only_moves_when_the_content_changes() {
    let mut h = standard("generation");
    let g0 = h.service.snapshot().generation;
    assert_eq!(h.service.snapshot().generation, g0);
    h.service.on_network_change(); // nada mudou
    assert_eq!(h.service.snapshot().generation, g0);
    snapshot_of(payload(
        &mut h,
        Command::Activate {
            mode: Mode::Reduced,
        },
    ));
    let g1 = h.service.snapshot().generation;
    assert!(g1 > g0);
    h.probe.set(VpnReading::Disconnected);
    h.service.on_network_change();
    assert!(h.service.snapshot().generation > g1);
}

#[test]
fn snapshot_command_matches_the_service_state_and_never_claims_features() {
    let mut h = standard("snapshot-cmd");
    let s = snapshot_of(payload(&mut h, Command::Snapshot {}));
    assert_eq!(s, h.service.snapshot());
    assert_nothing_implemented_is_claimed(&s);
    snapshot_of(payload(
        &mut h,
        Command::Activate {
            mode: Mode::Reduced,
        },
    ));
    let s = snapshot_of(payload(&mut h, Command::Snapshot {}));
    assert_eq!(s.kill_switch, KillSwitchView::Armed);
    assert_nothing_implemented_is_claimed(&s);
}

#[test]
fn audit_sequence_numbers_never_repeat_across_writers() {
    let sandbox = Sandbox::new("seq");
    let path = sandbox.log_path();
    let mut a = AuditLogger::new(path.clone());
    let mut b = AuditLogger::new(path.clone());
    a.record("x", "g", "l", "a", "p", "r").unwrap();
    b.record("y", "g", "l", "a", "p", "r").unwrap();
    a.record("z", "g", "l", "a", "p", "r").unwrap();
    let seqs: Vec<u64> = a.read_all().unwrap().iter().map(|r| r.seq).collect();
    assert_eq!(seqs, vec![1, 2, 3]);
}

#[test]
fn worker_serves_requests_and_network_events_on_its_own_thread() {
    let sandbox = Sandbox::new("worker");
    sandbox.firefox();
    let root = sandbox.root.clone();
    let log = sandbox.log_path();
    let (handle, join) = worker::spawn(move || {
        Service::new(
            ServiceEnv {
                project_root: root,
                lab: Some("1".into()),
                lab_apps: vec![],
            },
            FakeVpnProbe::new(vpn(5)),
            Box::new(|| Ok(FakeWfpBackend::new())),
            AuditLogger::new(log),
        )
    });
    let armed = handle.request(request(Command::Activate {
        mode: Mode::Reduced,
    }));
    assert_eq!(
        snapshot_of(armed.payload).kill_switch,
        KillSwitchView::Armed
    );
    handle.network_changed();
    let snapshot = handle.request(request(Command::Snapshot {}));
    assert_eq!(
        snapshot_of(snapshot.payload).kill_switch,
        KillSwitchView::Armed
    );
    handle.shutdown();
    join.join().unwrap();
    // Com a thread encerrada o handle recusa, nunca finge sucesso.
    assert!(matches!(
        handle.request(request(Command::Snapshot {})).payload,
        Payload::Rejected(_)
    ));
}

#[test]
fn host_vpn_probe_drives_service_through_route_convergence_and_divergence() {
    use crate::probe::HostVpnProbe;
    use ketamin_core::{
        network::{InterfaceKind, NetworkReport, RouteObservation},
        AdapterInfo, HostAdapter, HostSnapshot,
    };
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct SharedHost(Arc<Mutex<(Vec<AdapterInfo>, Vec<RouteObservation>)>>);
    impl HostAdapter for SharedHost {
        fn inspect(&self) -> HostSnapshot {
            let (adapters, routes) = self.0.lock().unwrap().clone();
            HostSnapshot {
                windows: "fixture".into(),
                adapters,
                warnings: vec![],
                network: NetworkReport {
                    routes,
                    ..NetworkReport::unavailable()
                },
            }
        }
    }

    let adapters = vec![
        AdapterInfo {
            name: "Ethernet".into(),
            up: true,
            index: 1,
            luid: 10,
            kind: InterfaceKind::Physical,
        },
        AdapterInfo {
            name: "WireGuard Tunnel".into(),
            up: true,
            index: 2,
            luid: 55,
            kind: InterfaceKind::Tunnel,
        },
    ];
    let make_routes = |luids: [u64; 4]| -> Vec<RouteObservation> {
        luids
            .into_iter()
            .enumerate()
            .map(|(i, luid)| RouteObservation {
                destination: format!("sample-{i}"),
                interface_luid: Some(luid),
                error: None,
            })
            .collect()
    };

    let shared = SharedHost(Arc::new(Mutex::new((
        adapters.clone(),
        make_routes([55, 55, 55, 55]),
    ))));
    let sandbox = Sandbox::new("host-vpn-probe");
    sandbox.firefox();
    let env = sandbox.env(Some("1"));
    let log = sandbox.log_path();
    let opened = Rc::new(Cell::new(0));
    let mut service = Service::new(
        env,
        HostVpnProbe::new(shared.clone()),
        fake_opener(FakeWfpBackend::new(), opened),
        AuditLogger::new(log),
    );

    let armed = snapshot_of(
        service
            .dispatch(request(Command::Activate {
                mode: Mode::Reduced,
            }))
            .payload,
    );
    assert_eq!(armed.kill_switch, KillSwitchView::Armed);
    assert_eq!(
        armed.vpn,
        VpnView::Connected {
            name: "WireGuard Tunnel".into(),
            luid: 55
        }
    );

    // Se o IPv6 vazar pela interface fisica (LUID 10), a sonda devolve Disconnected e o servico bloqueia.
    *shared.0.lock().unwrap() = (adapters.clone(), make_routes([55, 55, 10, 10]));
    service.on_network_change();
    let blocked = service.snapshot();
    assert_eq!(blocked.kill_switch, KillSwitchView::Blocking);
    assert_eq!(blocked.vpn, VpnView::Disconnected);

    // Quando as 4 rotas convergem novamente no tunel, o servico rearma.
    *shared.0.lock().unwrap() = (adapters, make_routes([55, 55, 55, 55]));
    service.on_network_change();
    assert_eq!(service.snapshot().kill_switch, KillSwitchView::Armed);
}

#[test]
fn service_updates_tor_feature_in_snapshot_from_tor_probe() {
    use ketamin_core::tor::{
        parse_control_response, FakeTorProbe, TorBinaryObservation, TorManifest, TorManifestEntry,
        TorObservation,
    };

    let sandbox = Sandbox::new("tor-probe-snapshot");
    let env = sandbox.env(Some("1"));
    let log = sandbox.log_path();
    let opened = Rc::new(Cell::new(0));
    let mut service = Service::new(
        env,
        FakeVpnProbe::new(vpn(42)),
        fake_opener(FakeWfpBackend::new(), opened),
        AuditLogger::new(log),
    );

    assert_eq!(service.snapshot().tor, Feature::NotImplemented);

    let ff_hash = "1111111111111111111111111111111111111111111111111111111111111111";
    let tor_hash = "2222222222222222222222222222222222222222222222222222222222222222";
    let obs = TorObservation {
        project_root: r"C:\Ketamin".into(),
        manifest: Some(TorManifest {
            version: "13.5.7".into(),
            entries: vec![
                TorManifestEntry {
                    relative_path: r"browsers\tor\Browser\firefox.exe".into(),
                    expected_sha256: ff_hash.into(),
                },
                TorManifestEntry {
                    relative_path: r"browsers\tor\Browser\TorBrowser\Tor\tor.exe".into(),
                    expected_sha256: tor_hash.into(),
                },
            ],
        }),
        binaries: vec![
            TorBinaryObservation {
                relative_path: r"browsers\tor\Browser\firefox.exe".into(),
                full_path: r"C:\Ketamin\browsers\tor\Browser\firefox.exe".into(),
                exists: true,
                has_reparse_point: false,
                actual_sha256: Some(ff_hash.into()),
            },
            TorBinaryObservation {
                relative_path: r"browsers\tor\Browser\TorBrowser\Tor\tor.exe".into(),
                full_path: r"C:\Ketamin\browsers\tor\Browser\TorBrowser\Tor\tor.exe".into(),
                exists: true,
                has_reparse_point: false,
                actual_sha256: Some(tor_hash.into()),
            },
        ],
        control: Some(parse_control_response(
            "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n\
             250-status/enough-dir-info=1\r\n\
             250-status/circuit-established=1\r\n\
             250 OK\r\n",
        )),
        baseline_ip: Some("198.51.100.20".into()),
        exit_ip: Some("185.220.101.99".into()),
        exit_confirmed_tor_node: Some(true),
    };

    service = service.with_tor_probe(Box::new(FakeTorProbe::new(Some(obs))));
    assert_eq!(service.snapshot().tor, Feature::Verified);
}

#[test]
fn service_updates_firefox_and_fingerprint_features_from_firefox_probe() {
    use ketamin_core::firefox::{
        FakeFirefoxProbe, FirefoxBinaryObservation, FirefoxManifest, FirefoxObservation,
        ANTI_FINGERPRINT_PREFS, FIREFOX_HARDENING_PREFS, REQUIRED_FIREFOX_BINARY,
    };

    let sandbox = Sandbox::new("firefox-probe-snapshot");
    let env = sandbox.env(Some("1"));
    let log = sandbox.log_path();
    let opened = Rc::new(Cell::new(0));
    let mut service = Service::new(
        env,
        FakeVpnProbe::new(vpn(42)),
        fake_opener(FakeWfpBackend::new(), opened),
        AuditLogger::new(log),
    );

    assert_eq!(service.snapshot().firefox, Feature::NotImplemented);
    assert_eq!(service.snapshot().fingerprint, Feature::NotImplemented);

    let ff_hash = "3333333333333333333333333333333333333333333333333333333333333333";
    let all_prefs: String = FIREFOX_HARDENING_PREFS
        .iter()
        .chain(ANTI_FINGERPRINT_PREFS.iter())
        .map(|(k, v)| format!("user_pref(\"{k}\", {v});\n"))
        .collect();

    let obs = FirefoxObservation {
        project_root: r"C:\Ketamin".into(),
        manifest: Some(FirefoxManifest {
            version: "128.4.0esr".into(),
            relative_path: REQUIRED_FIREFOX_BINARY.into(),
            expected_sha256: ff_hash.into(),
        }),
        binary: FirefoxBinaryObservation {
            relative_path: REQUIRED_FIREFOX_BINARY.into(),
            full_path: r"C:\Ketamin\browsers\firefox\firefox.exe".into(),
            exists: true,
            has_reparse_point: false,
            actual_sha256: Some(ff_hash.into()),
        },
        prefs_js_contents: Some(all_prefs),
        brand_identity_bound: Some(true),
    };

    service = service.with_firefox_probe(Box::new(FakeFirefoxProbe::new(Some(obs))));
    assert_eq!(service.snapshot().firefox, Feature::Verified);
    assert_eq!(service.snapshot().fingerprint, Feature::Verified);
}

#[test]
fn service_updates_telemetry_and_rastros_features_from_hygiene_probes() {
    use ketamin_core::hygiene::{
        FakeTelemetryProbe, FakeWipeProbe, TelemetryObservation, WipeObservation,
    };

    let sandbox = Sandbox::new("hygiene-probe-snapshot");
    let env = sandbox.env(Some("1"));
    let log = sandbox.log_path();
    let opened = Rc::new(Cell::new(0));
    let mut service = Service::new(
        env,
        FakeVpnProbe::new(vpn(42)),
        fake_opener(FakeWfpBackend::new(), opened),
        AuditLogger::new(log),
    );

    assert_eq!(service.snapshot().telemetria, Feature::NotImplemented);
    assert_eq!(service.snapshot().rastros, Feature::NotImplemented);

    let tel_obs = TelemetryObservation {
        allow_telemetry_policy: Some(0),
        diagtrack_start_type: Some(4),
        dmwappush_start_type: Some(4),
        rdp_deny_connections: Some(1),
        remote_assistance_allow: Some(0),
    };
    let wipe_obs = WipeObservation {
        inspected: true,
        files_overwritten: 8,
        remaining_session_files: 0,
        stale_profiles_found: 0,
        reparse_point_detected: false,
    };

    service = service
        .with_telemetry_probe(Box::new(FakeTelemetryProbe::new(Some(tel_obs))))
        .with_wipe_probe(Box::new(FakeWipeProbe::new(Some(wipe_obs))));

    assert_eq!(service.snapshot().telemetria, Feature::Verified);
    assert_eq!(service.snapshot().rastros, Feature::Verified);
}

#[test]
fn portaria_authorization_allows_owner_and_admins_and_audits_all_mutations_and_refusals() {
    use ketamin_core::i18n::Lang;

    let mut h = standard("portaria-auth");
    let owner_sid = "S-1-5-21-1111-2222-3333-1001";
    let owner = ClientIdentity::owner(owner_sid);
    let admin = ClientIdentity::admin("S-1-5-21-1111-2222-3333-500");
    let intruder = ClientIdentity::owner("S-1-5-21-1111-2222-3333-9999");

    // 1. Cliente nao autenticado ou intruso e recusado em leitura e em mutacao (pt-BR e en),
    //    e todas as recusas sao gravadas em firewall.jsonl.
    let unauth_snap =
        h.service
            .dispatch_authorized(owner_sid, None, request(Command::Snapshot {}), Lang::PtBr);
    let msg_pt = rejected(unauth_snap.payload);
    assert!(msg_pt.contains("cliente nao autenticado"), "{msg_pt}");

    let intruder_act_pt = h.service.dispatch_authorized(
        owner_sid,
        Some(&intruder),
        request(Command::Activate {
            mode: Mode::Reduced,
        }),
        Lang::PtBr,
    );
    let msg_intruder_pt = rejected(intruder_act_pt.payload);
    assert!(
        msg_intruder_pt.contains("nao autorizada para este comando"),
        "{msg_intruder_pt}"
    );

    let intruder_panic_en = h.service.dispatch_authorized(
        owner_sid,
        Some(&intruder),
        request(Command::Panic {}),
        Lang::En,
    );
    let msg_intruder_en = rejected(intruder_panic_en.payload);
    assert!(
        msg_intruder_en.contains("not authorized for this command"),
        "{msg_intruder_en}"
    );

    let intruder_undo_en = h.service.dispatch_authorized(
        owner_sid,
        Some(&intruder),
        request(Command::Undo {}),
        Lang::En,
    );
    assert!(rejected(intruder_undo_en.payload).contains("not authorized"));

    let log_after_refusals = ops(&h);
    assert_eq!(count(&log_after_refusals, "auth_refused_readonly"), 1);
    assert_eq!(count(&log_after_refusals, "auth_refused_activate"), 1);
    assert_eq!(count(&log_after_refusals, "auth_refused_panic"), 1);
    assert_eq!(count(&log_after_refusals, "auth_refused_undo"), 1);

    // 2. Dono (Escudo / Central) tem acesso a Snapshot (somente-leitura) e Activate (mutacao).
    let owner_snap = h.service.dispatch_authorized(
        owner_sid,
        Some(&owner),
        request(Command::Snapshot {}),
        Lang::PtBr,
    );
    assert_eq!(
        snapshot_of(owner_snap.payload).kill_switch,
        KillSwitchView::Inactive
    );

    let owner_act = h.service.dispatch_authorized(
        owner_sid,
        Some(&owner),
        request(Command::Activate {
            mode: Mode::Reduced,
        }),
        Lang::PtBr,
    );
    assert_eq!(
        snapshot_of(owner_act.payload).kill_switch,
        KillSwitchView::Armed
    );

    // 3. Administrador (mesmo com SID diferente do owner) tem acesso a Panic e Undo, tudo auditado.
    let admin_panic = h.service.dispatch_authorized(
        owner_sid,
        Some(&admin),
        request(Command::Panic {}),
        Lang::En,
    );
    assert_eq!(
        snapshot_of(admin_panic.payload).kill_switch,
        KillSwitchView::Blocking
    );

    let admin_undo =
        h.service
            .dispatch_authorized(owner_sid, Some(&admin), request(Command::Undo {}), Lang::En);
    assert_eq!(
        snapshot_of(admin_undo.payload).kill_switch,
        KillSwitchView::Inactive
    );

    // Undo quando ja desligado tambem e auditado como undo_noop.
    let noop_undo = h.service.dispatch_authorized(
        owner_sid,
        Some(&owner),
        request(Command::Undo {}),
        Lang::PtBr,
    );
    assert!(matches!(noop_undo.payload, Payload::NothingToUndo));

    let final_log = ops(&h);
    assert!(count(&final_log, "activate") >= 1);
    assert!(count(&final_log, "panic") >= 1);
    assert_eq!(count(&final_log, "undo"), 1);
    assert_eq!(count(&final_log, "undo_noop"), 1);
}

#[test]
fn public_ip_probe_updates_snapshot_from_baseline_leak_and_timeout() {
    use ketamin_core::leak::FakePublicIpProbe;

    let box_sandbox = Sandbox::new("public-ip");
    box_sandbox.firefox();
    box_sandbox.tor();
    let log_path = box_sandbox.log_path();

    let vpn = FakeVpnProbe::new(VpnReading::Connected {
        luid: 55,
        name: "WireGuard Test".into(),
    });
    let mut service = Service::new(
        box_sandbox.env(Some("1")),
        vpn,
        Box::new(|| Ok(FakeWfpBackend::new())),
        AuditLogger::new(log_path),
    );

    // Sem sonda -> NotImplemented
    assert_eq!(service.snapshot().vpn_ip, Feature::NotImplemented);

    // Com sonda retornando o mesmo IP do baseline -> Failed (vazamento)
    service = service.with_public_ip_probe(Box::new(FakePublicIpProbe::new(Some("203.0.113.10"))));
    service.set_baseline_public_ip(Some("203.0.113.10".into()));
    assert_eq!(service.snapshot().vpn_ip, Feature::Failed);

    // Com sonda retornando IP distinto do baseline -> Verified
    service = service.with_public_ip_probe(Box::new(FakePublicIpProbe::new(Some("198.51.100.88"))));
    assert_eq!(service.snapshot().vpn_ip, Feature::Verified);

    // Timeout / falha de rede -> NotVerified
    service = service.with_public_ip_probe(Box::new(FakePublicIpProbe::new(None)));
    assert_eq!(service.snapshot().vpn_ip, Feature::NotVerified);
}

#[test]
fn service_integrates_tor_verification_and_telemetry_hardening_into_snapshot() {
    use ketamin_core::tor::TorControlReading;
    use ketamin_windows::hygiene::InMemoryTelemetryBackend;
    use ketamin_windows::tor::{provision_tor_bundle, LocalTorProbe};

    let box_sandbox = Sandbox::new("tor-telemetry");
    box_sandbox.firefox();
    box_sandbox.tor();
    box_sandbox.write(r"browsers\tor\Browser\firefox.exe");
    let log_path = box_sandbox.log_path();
    let root = box_sandbox.root.clone();

    provision_tor_bundle(&root).unwrap();
    let mut tor_probe = LocalTorProbe::new(root);
    tor_probe.set_control_and_exit_for_test(
        Some(TorControlReading {
            bootstrap_progress: Some(100),
            bootstrap_summary: "Done".into(),
            circuit_established: Some(true),
            enough_dir_info: Some(true),
            control_error: None,
        }),
        Some(("185.220.101.9".into(), Some(true))),
    );

    let vpn = FakeVpnProbe::new(VpnReading::Connected {
        luid: 55,
        name: "WireGuard Test".into(),
    });
    let mut service = Service::new(
        box_sandbox.env(Some("1")),
        vpn,
        Box::new(|| Ok(FakeWfpBackend::new())),
        AuditLogger::new(log_path),
    )
    .with_tor_probe(Box::new(tor_probe));

    // Sem baseline, Tor ainda fica NotVerified
    assert_eq!(service.snapshot().tor, Feature::NotVerified);

    // Ao receber baseline, Service repassa ao TorProbe e Tor passa a Verified
    service.set_baseline_public_ip(Some("203.0.113.10".into()));
    assert_eq!(service.snapshot().tor, Feature::Verified);

    // Endurecimento de telemetria em memoria atualiza StatusSnapshot.telemetria para Verified
    let mut reg = InMemoryTelemetryBackend::new().with_entry(
        r"SYSTEM\CurrentControlSet\Services\DiagTrack",
        "Start",
        2,
    );
    let feat = service.harden_telemetry_with(&mut reg).unwrap();
    assert_eq!(feat, Feature::Verified);
    assert_eq!(service.snapshot().telemetria, Feature::Verified);
}

#[test]
fn panic_installs_max_weight_connect_and_recv_blocks_and_undo_cleans_all() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static KILLED: AtomicUsize = AtomicUsize::new(0);
    fn fake_terminator() -> usize {
        KILLED.fetch_add(1, Ordering::SeqCst);
        2
    }

    let mut h = standard("panic-max-weight");
    h.service = h.service.with_browser_terminator(fake_terminator);
    let before_kills = KILLED.load(Ordering::SeqCst);

    snapshot_of(payload(&mut h, Command::Activate { mode: Mode::Strict }));
    let blocked = snapshot_of(payload(&mut h, Command::Panic {}));
    assert_eq!(blocked.kill_switch, KillSwitchView::Blocking);
    assert!(blocked.panic_hold);
    assert_eq!(KILLED.load(Ordering::SeqCst), before_kills + 1);

    let installed = filters(&h);
    // Deve conter filtros de bloqueio de peso maximo (u8::MAX) nas 4 camadas ALE CONNECT/RECV V4/V6
    for layer in [
        "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
        "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
        "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4",
        "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6",
    ] {
        assert!(
            installed
                .iter()
                .any(|f| f.layer == layer && f.action == "block" && f.weight == u8::MAX),
            "filtro de panico ausente na camada {layer}: {installed:?}"
        );
    }

    // Undo deve remover todos os filtros (incluindo os de Panico) e voltar a Inactive
    let undone = snapshot_of(payload(&mut h, Command::Undo {}));
    assert_eq!(undone.kill_switch, KillSwitchView::Inactive);
    assert!(!undone.panic_hold);
    assert!(
        filters(&h).is_empty(),
        "filtros residuais apos Undo: {:?}",
        filters(&h)
    );
}
