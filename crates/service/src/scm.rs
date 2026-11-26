use crate::{
    ipc::{self, StopEvent},
    SERVICE_NAME,
};
use std::{ffi::OsString, sync::OnceLock, time::Duration};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};
static OWNER: OnceLock<String> = OnceLock::new();
define_windows_service!(ffi_main, service_main);

pub fn run(owner: String) -> Result<(), Box<dyn std::error::Error>> {
    if !ipc::valid_sid(&owner) {
        return Err("SID invalido".into());
    }
    OWNER.set(owner).map_err(|_| "servico ja iniciado")?;
    service_dispatcher::start(SERVICE_NAME, ffi_main)?;
    Ok(())
}
fn service_main(_: Vec<OsString>) {
    let _ = execute();
}
fn execute() -> Result<(), Box<dyn std::error::Error>> {
    let stop = StopEvent::new()?;
    let callback_stop = stop.clone();
    let handle = service_control_handler::register(SERVICE_NAME, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            callback_stop.signal();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let status = |state, code| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    handle.set_service_status(status(ServiceState::Running, 0))?;
    // O servico (kill switch, backend WFP, sonda) vive numa thread propria; a IPC e os eventos de
    // rede falam com ela por mensagens. Na subida ela roda a limpeza de filtros orfaos.
    let (worker_handle, worker_thread) = crate::worker::spawn(crate::runtime_service);
    let watch = match ketamin_windows::watch::NetworkWatch::subscribe(false) {
        Ok((watch, events)) => {
            let notifier = worker_handle.clone();
            std::thread::spawn(move || {
                while events.recv().is_ok() {
                    // Mesmo debounce de 250 ms da TUI; em repouso so espera eventos, sem polling.
                    std::thread::sleep(Duration::from_millis(250));
                    let _ = events.try_recv();
                    notifier.network_changed();
                }
            });
            Some(watch)
        }
        // Sem notificacoes o servico continua, mas nao reage a queda da VPN: o bloqueio ja
        // instalado permanece (a permissao e presa a interface, entao deixa de casar sozinha).
        Err(_) => None,
    };
    let owner_sid = OWNER.get().ok_or("usuario autorizado ausente")?;
    let result = ipc::serve(
        owner_sid,
        false,
        &stop,
        None,
        &mut |client, request| {
            worker_handle.request_authorized(
                owner_sid,
                client,
                request,
                ketamin_core::i18n::Lang::detect_default(),
            )
        },
    );
    handle.set_service_status(status(
        ServiceState::Stopped,
        if result.is_ok() { 0 } else { 1 },
    ))?;
    if let Some(mut watch) = watch {
        let _ = watch.stop();
    }
    worker_handle.shutdown();
    let _ = worker_thread.join();
    result?;
    Ok(())
}
