use crate::service::{ClientIdentity, BUILTIN_ADMINS_SID, LOCAL_SYSTEM_SID};
use ketamin_core::i18n::{self, Lang};
use ketamin_protocol::{
    decode_request, decode_response, encode, Command, Request, Response, MAX_FRAME, VERSION,
};
use std::{
    io,
    mem::{size_of, zeroed},
    path::PathBuf,
    ptr::{null, null_mut},
    sync::{mpsc, Arc},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{Pipes::*, Threading::*, IO::*},
};

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}
fn error() -> io::Error {
    io::Error::last_os_error()
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
struct Owned(HANDLE);
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
// Windows kernel handles may be waited/signalled across threads; ownership closes once.
unsafe impl Send for Owned {}
unsafe impl Sync for Owned {}
impl Owned {
    fn new(handle: HANDLE) -> io::Result<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            Err(error())
        } else {
            Ok(Self(handle))
        }
    }
}
#[derive(Clone)]
pub struct StopEvent(Arc<Owned>);
impl StopEvent {
    pub fn new() -> io::Result<Self> {
        Ok(Self(Arc::new(Owned::new(unsafe {
            CreateEventW(null(), 1, 0, null())
        })?)))
    }
    pub fn signal(&self) {
        unsafe {
            SetEvent(self.0 .0);
        }
    }
}

/// Validacao sintatica pura de um SID no formato textual `S-1-...` (sem chamadas ao sistema).
pub fn valid_sid_syntax(sid: &str) -> bool {
    let trimmed = sid.trim();
    if trimmed.len() < 6 || trimmed.len() > 184 || !trimmed.starts_with("S-1-") {
        return false;
    }
    let rest = &trimmed[4..];
    if rest.is_empty() || rest.starts_with('-') || rest.ends_with('-') || rest.contains("--") {
        return false;
    }
    rest.split('-')
        .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

/// Constroi de forma 100% pura (sem tocar no sistema) o descritor de seguranca SDDL da Portaria.
///
/// Regras:
/// - DACL protegida (`D:P`), sem heranca e sem `Everyone`/`WD` ou `Authenticated Users`/`AU`:
///   - `SY` (`SYSTEM`): controle total (`GA`)
///   - `BA` (`BUILTIN\Administrators`): controle total (`GA`)
///   - `owner`: no servico instalado recebe `GRGW` (`GENERIC_READ | GENERIC_WRITE`, sem
///     `FILE_CREATE_PIPE_INSTANCE` nem `GA`); no modo de desenvolvimento in-process recebe `GA`.
pub fn build_pipe_sddl(owner: &str, development: bool, lang: Lang) -> Result<String, &'static str> {
    if !valid_sid_syntax(owner) {
        return Err(i18n::t(lang, "auth_refused_invalid_owner_sid"));
    }
    let access = if development { "GA" } else { "GRGW" };
    Ok(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;{access};;;{owner})S:(ML;;NW;;;ME)"
    ))
}

pub fn valid_sid(sid: &str) -> bool {
    if !valid_sid_syntax(sid) {
        return false;
    }
    let mut pointer = null_mut();
    let ok = unsafe { ConvertStringSidToSidW(wide(sid).as_ptr(), &mut pointer) } != 0;
    if ok {
        unsafe {
            LocalFree(pointer);
        }
    }
    ok
}

fn token_sid(token: HANDLE) -> io::Result<String> {
    let mut needed = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > 65536 {
        return Err(invalid("token indisponivel"));
    }
    // usize storage supplies alignment for TOKEN_USER, unlike a Vec<u8> cast.
    let mut data = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            data.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(error());
    }
    let user = unsafe { &*data.as_ptr().cast::<TOKEN_USER>() };
    let mut text = null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) } == 0 {
        return Err(error());
    }
    let mut length = 0;
    unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
    }
    let value = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(text, length)) };
    unsafe {
        LocalFree(text.cast());
    }
    Ok(value)
}

fn token_has_admin_group(token: HANDLE) -> io::Result<bool> {
    let mut needed = 0;
    unsafe {
        GetTokenInformation(token, TokenGroups, null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > 65536 {
        return Ok(false);
    }
    let mut data = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token,
            TokenGroups,
            data.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Ok(false);
    }
    let groups = unsafe { &*data.as_ptr().cast::<TOKEN_GROUPS>() };
    let count = groups.GroupCount as usize;
    let slice = unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), count) };
    // SE_GROUP_ENABLED = 0x00000004
    const SE_GROUP_ENABLED: u32 = 0x0000_0004;
    for entry in slice {
        if (entry.Attributes & SE_GROUP_ENABLED) == 0 || entry.Sid.is_null() {
            continue;
        }
        let mut text = null_mut();
        if unsafe { ConvertSidToStringSidW(entry.Sid, &mut text) } != 0 {
            let mut length = 0;
            unsafe {
                while *text.add(length) != 0 {
                    length += 1;
                }
            }
            let sid_str =
                unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(text, length)) };
            unsafe {
                LocalFree(text.cast());
            }
            if sid_str == BUILTIN_ADMINS_SID || sid_str == LOCAL_SYSTEM_SID {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub fn current_sid() -> io::Result<String> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(error());
    }
    let token = Owned::new(token)?;
    token_sid(token.0)
}
pub fn elevated() -> io::Result<bool> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(error());
    }
    let token = Owned::new(token)?;
    let mut elevation: TOKEN_ELEVATION = unsafe { zeroed() };
    let mut length = 0;
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut length,
        )
    } == 0
    {
        return Err(error());
    }
    Ok(elevation.TokenIsElevated != 0)
}
pub fn pipe_name(sid: &str, development: bool) -> io::Result<String> {
    if !valid_sid(sid) {
        return Err(invalid("SID invalido"));
    }
    Ok(format!(
        r"\\.\pipe\KetaminProject.v2.{}.{}",
        if development { "dev" } else { "service" },
        sid
    ))
}

struct Descriptor(*mut core::ffi::c_void);
impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn create_pipe(owner: &str, development: bool) -> io::Result<Owned> {
    let pipe = pipe_name(owner, development)?;
    create_pipe_with_name(&pipe, owner, development)
}

fn create_pipe_with_name(pipe: &str, owner: &str, development: bool) -> io::Result<Owned> {
    let name = wide(pipe);
    let sddl_str = build_pipe_sddl(owner, development, Lang::detect_default()).map_err(invalid)?;
    let sddl = wide(&sddl_str);
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(error());
    }
    let descriptor = Descriptor(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    Owned::new(unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            MAX_FRAME as u32,
            MAX_FRAME as u32,
            0,
            &attributes,
        )
    })
}

struct Operation {
    event: Owned,
    value: OVERLAPPED,
}
impl Operation {
    fn new() -> io::Result<Self> {
        let event = Owned::new(unsafe { CreateEventW(null(), 1, 0, null()) })?;
        let mut value: OVERLAPPED = unsafe { zeroed() };
        value.hEvent = event.0;
        Ok(Self { event, value })
    }
    fn complete(&mut self, pipe: HANDLE, stop: &StopEvent, timeout: u32) -> io::Result<u32> {
        let handles = [self.event.0, stop.0 .0];
        let result = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout) };
        if result != WAIT_OBJECT_0 {
            // Cancellation must finish before stack buffers and OVERLAPPED are freed.
            unsafe {
                CancelIoEx(pipe, &self.value);
            }
            let mut ignored = 0;
            unsafe {
                GetOverlappedResult(pipe, &self.value, &mut ignored, 1);
            }
            return Err(io::Error::new(
                if result == WAIT_TIMEOUT {
                    io::ErrorKind::TimedOut
                } else {
                    io::ErrorKind::Interrupted
                },
                "IPC interrompido ou expirado",
            ));
        }
        let mut count = 0;
        if unsafe { GetOverlappedResult(pipe, &self.value, &mut count, 0) } == 0 {
            return Err(error());
        }
        Ok(count)
    }
}
fn connect(pipe: HANDLE, stop: &StopEvent) -> io::Result<()> {
    let mut operation = Operation::new()?;
    if unsafe { ConnectNamedPipe(pipe, &mut operation.value) } != 0 {
        return Ok(());
    }
    match unsafe { GetLastError() } {
        ERROR_PIPE_CONNECTED => Ok(()),
        ERROR_IO_PENDING => operation.complete(pipe, stop, INFINITE).map(|_| ()),
        _ => Err(error()),
    }
}
fn read(pipe: HANDLE, stop: &StopEvent) -> io::Result<Vec<u8>> {
    let mut data = vec![0u8; MAX_FRAME];
    let mut operation = Operation::new()?;
    let mut count = 0;
    if unsafe {
        ReadFile(
            pipe,
            data.as_mut_ptr(),
            data.len() as u32,
            &mut count,
            &mut operation.value,
        )
    } == 0
    {
        if unsafe { GetLastError() } != ERROR_IO_PENDING {
            return Err(error());
        }
        count = operation.complete(pipe, stop, 10_000)?;
    }
    data.truncate(count as usize);
    Ok(data)
}
fn write(pipe: HANDLE, bytes: &[u8], stop: &StopEvent) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(invalid("limite IPC"));
    }
    let mut operation = Operation::new()?;
    let mut count = 0;
    if unsafe {
        WriteFile(
            pipe,
            bytes.as_ptr(),
            bytes.len() as u32,
            &mut count,
            &mut operation.value,
        )
    } == 0
    {
        if unsafe { GetLastError() } != ERROR_IO_PENDING {
            return Err(error());
        }
        count = operation.complete(pipe, stop, 10_000)?;
    }
    if count as usize != bytes.len() {
        return Err(invalid("escrita IPC incompleta"));
    }
    Ok(())
}

fn inspect_client_identity(pipe: HANDLE) -> io::Result<ClientIdentity> {
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        return Err(error());
    }
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            unsafe {
                // Never continue processing in an unexpected security context.
                if RevertToSelf() == 0 {
                    std::process::abort();
                }
            }
        }
    }
    let _revert = Revert;
    let mut token = null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
        return Err(error());
    }
    let token = Owned::new(token)?;
    let sid = token_sid(token.0)?;
    let is_admin = sid == BUILTIN_ADMINS_SID
        || sid == LOCAL_SYSTEM_SID
        || token_has_admin_group(token.0).unwrap_or(false);
    Ok(ClientIdentity { sid, is_admin })
}

fn should_accept_access_denied_server(development: bool, raw_os_error: Option<i32>) -> bool {
    const ERROR_ACCESS_DENIED_I32: i32 = 5;
    !development && raw_os_error == Some(ERROR_ACCESS_DENIED_I32)
}

fn authenticate_server(pipe: HANDLE, owner: &str, development: bool) -> io::Result<()> {
    let mut pid = 0;
    if unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) } == 0 {
        return Err(error());
    }
    let process =
        match Owned::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) }) {
            Ok(process) => process,
            Err(err) if should_accept_access_denied_server(development, err.raw_os_error()) => {
                return Ok(());
            }
            Err(err) => return Err(err),
        };
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
        return Err(error());
    }
    let token = Owned::new(token)?;
    let expected = if development { owner } else { "S-1-5-18" };
    if token_sid(token.0)? != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "identidade do servidor rejeitada",
        ));
    }
    let mut path = vec![0u16; 32768];
    let mut length = path.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process.0, 0, path.as_mut_ptr(), &mut length) } == 0 {
        return Err(error());
    }
    let actual =
        PathBuf::from(String::from_utf16_lossy(&path[..length as usize])).canonicalize()?;
    if actual != std::env::current_exe()?.canonicalize()? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "executavel do servidor rejeitado",
        ));
    }
    Ok(())
}

pub fn request(command: Command, development: bool) -> io::Result<Response> {
    let owner = current_sid()?;
    let name = wide(&pipe_name(&owner, development)?);
    let open = || {
        Owned::new(unsafe {
            CreateFileW(
                name.as_ptr(),
                FILE_READ_DATA | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        })
    };
    let pipe = match open() {
        Ok(pipe) => pipe,
        Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
            if unsafe { WaitNamedPipeW(name.as_ptr(), 1000) } == 0 {
                return Err(error());
            }
            open()?
        }
        Err(e) => return Err(e),
    };
    authenticate_server(pipe.0, &owner, development)?;
    let mode = PIPE_READMODE_MESSAGE;
    if unsafe { SetNamedPipeHandleState(pipe.0, &mode, null(), null()) } == 0 {
        return Err(error());
    }
    let stop = StopEvent::new()?;
    let request = Request {
        version: VERSION,
        id: 1,
        command,
    };
    write(
        pipe.0,
        &encode(&request).map_err(|e| invalid(&e.to_string()))?,
        &stop,
    )?;
    let reply = read(pipe.0, &stop)?;
    let response = decode_response(&reply, request.id).map_err(|e| invalid(&e.to_string()))?;
    write(pipe.0, b"ok", &stop)?;
    Ok(response)
}

pub fn serve(
    owner: &str,
    development: bool,
    stop: &StopEvent,
    ready: Option<mpsc::Sender<()>>,
    handler: &mut dyn FnMut(Option<ClientIdentity>, Request) -> Response,
) -> io::Result<()> {
    let pipe = create_pipe(owner, development)?;
    if let Some(sender) = ready {
        let _ = sender.send(());
    }
    loop {
        if unsafe { WaitForSingleObject(stop.0 .0, 0) } == WAIT_OBJECT_0 {
            return Ok(());
        }
        if let Err(e) = connect(pipe.0, stop) {
            if e.kind() == io::ErrorKind::Interrupted {
                return Ok(());
            }
            return Err(e);
        }
        // Each connection has one bounded request.
        let _ = (|| -> io::Result<()> {
            let bytes = read(pipe.0, stop)?;
            let identity = inspect_client_identity(pipe.0).ok();
            let request = decode_request(&bytes).map_err(|e| invalid(&e.to_string()))?;
            let response =
                encode(&handler(identity, request)).map_err(|e| invalid(&e.to_string()))?;
            write(pipe.0, &response, stop)?;
            // Client acknowledges receipt; unlike FlushFileBuffers this has a timeout.
            let acknowledgement = read(pipe.0, stop)?;
            if acknowledgement != b"ok" {
                return Err(invalid("acknowledgement invalido"));
            }
            Ok(())
        })();
        unsafe {
            DisconnectNamedPipe(pipe.0);
        }
    }
}

pub fn self_test() -> io::Result<()> {
    let owner = current_sid()?;
    let stop = StopEvent::new()?;
    let thread_stop = stop.clone();
    let (sender, receiver) = mpsc::channel();
    // Servico de verdade, mas com backend falso em memoria e trava de laboratorio FECHADA: o
    // autoteste nunca toca na BFE e prova que as mutacoes sao recusadas.
    let work_dir =
        std::env::temp_dir().join(format!("ketamin-ipc-self-test-{}", std::process::id()));
    let (service_handle, service_thread) = {
        let work_dir = work_dir.clone();
        crate::worker::spawn(move || {
            use ketamin_windows::wfp_backend::{AuditLogger, FakeWfpBackend};
            crate::Service::new(
                crate::ServiceEnv {
                    project_root: work_dir.clone(),
                    lab: None,
                    lab_apps: vec![],
                },
                crate::NoRealProbe,
                Box::new(|| Ok(FakeWfpBackend::new())),
                AuditLogger::new(work_dir.join("firewall.jsonl")),
            )
        })
    };
    let shutdown_handle = service_handle.clone();
    let owner_for_server = owner.clone();
    let thread = std::thread::spawn(move || {
        serve(
            &owner_for_server,
            true,
            &thread_stop,
            Some(sender),
            &mut |client, request| {
                service_handle.request_authorized(
                    &owner_for_server,
                    client,
                    request,
                    Lang::detect_default(),
                )
            },
        )
    });
    let result = (|| {
        receiver
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| invalid("servidor nao iniciou"))?;
        let reply = request(Command::Status {}, true)?;
        if !matches!(reply.payload, ketamin_protocol::Payload::Status(status) if !status.protected)
        {
            return Err(invalid("status inesperado"));
        }
        match request(Command::Snapshot {}, true)?.payload {
            ketamin_protocol::Payload::Snapshot(snapshot)
                if snapshot.kill_switch == ketamin_core::snapshot::KillSwitchView::Inactive
                    && snapshot.vpn == ketamin_core::snapshot::VpnView::NoRealProbe => {}
            _ => return Err(invalid("snapshot inesperado")),
        }
        for command in [
            Command::Activate {
                mode: ketamin_core::Mode::Strict,
            },
            Command::Panic {},
        ] {
            if !matches!(
                request(command, true)?.payload,
                ketamin_protocol::Payload::Rejected(_)
            ) {
                return Err(invalid("mutacao nao recusada"));
            }
        }
        Ok(())
    })();
    stop.signal();
    thread.join().map_err(|_| invalid("thread IPC falhou"))??;
    shutdown_handle.shutdown();
    service_thread
        .join()
        .map_err(|_| invalid("thread do servico falhou"))?;
    let _ = std::fs::remove_dir_all(&work_dir);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_injected_sid() {
        assert!(!valid_sid("S-1-5-21)(A;;GA;;;WD)"));
        assert!(!valid_sid("..\\other"));
        assert!(!valid_sid_syntax("S-1-"));
        assert!(!valid_sid_syntax("S-1--5"));
        assert!(valid_sid(&current_sid().unwrap()));
    }

    #[test]
    fn pure_security_descriptor_builder_grants_only_system_admins_and_owner() {
        let owner = "S-1-5-21-1000-2000-3000-1001";
        let prod_sddl = build_pipe_sddl(owner, false, Lang::PtBr).unwrap();
        assert_eq!(
            prod_sddl,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-21-1000-2000-3000-1001)S:(ML;;NW;;;ME)"
        );
        assert!(!prod_sddl.contains("WD"), "nunca deve permitir Everyone");
        assert!(
            !prod_sddl.contains("AU"),
            "nunca deve permitir Authenticated Users"
        );

        let dev_sddl = build_pipe_sddl(owner, true, Lang::En).unwrap();
        assert_eq!(
            dev_sddl,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-21-1000-2000-3000-1001)S:(ML;;NW;;;ME)"
        );

        let err_pt = build_pipe_pipe_err("S-1-5-21)(A;;GA;;;WD)", Lang::PtBr);
        assert!(err_pt.contains("SID do dono invalido"), "{err_pt}");
        let err_en = build_pipe_pipe_err("S-1-5-21)(A;;GA;;;WD)", Lang::En);
        assert!(err_en.contains("invalid owner SID"), "{err_en}");
    }

    fn build_pipe_pipe_err(bad_sid: &str, lang: Lang) -> &'static str {
        build_pipe_sddl(bad_sid, false, lang).unwrap_err()
    }

    #[test]
    fn real_authenticated_development_channel() {
        self_test().unwrap();
    }

    #[test]
    fn test_prod_pipe_creation() {
        let sid = current_sid().unwrap();
        let test_pipe = format!(
            r"\\.\pipe\KetaminProject.v3.prod-sddl-test.{}",
            std::process::id()
        );
        let pipe = create_pipe_with_name(&test_pipe, &sid, false);
        assert!(pipe.is_ok(), "{:?}", pipe.err());
        let _server = pipe.unwrap();
        let client = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&test_pipe);
        assert!(
            client.is_ok(),
            "cliente nao elevado deve abrir pipe com GRGW: {:?}",
            client.err()
        );
    }

    #[test]
    fn access_denied_on_server_open_process_is_accepted_only_in_production() {
        assert!(should_accept_access_denied_server(false, Some(5)));
        assert!(!should_accept_access_denied_server(true, Some(5)));
        assert!(!should_accept_access_denied_server(false, Some(2)));
        assert!(!should_accept_access_denied_server(false, None));
    }
}
