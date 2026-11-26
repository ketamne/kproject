//! Adaptador Win32 do Escudo na bandeja do sistema (`Shell_NotifyIconW`, `TrackPopupMenu`,
//! `CreateIconFromResourceEx` e comunicacao IPC real com o servico local).

use crate::{
    build_context_menu, select_tray_icon_png, AlertTone, ShieldController, ShieldIpcClient,
    TrayBackend, TrayMenuEntry, TrayNotification, POLL_INTERVAL_MS,
};
use ketamin_core::{
    branding::{self, SemaphoreState},
    i18n::{self, Lang},
    leak::{LeakProbe, LeakReport},
    snapshot::{KillSwitchView, StatusSnapshot},
};
use ketamin_protocol::{Command, Payload};
use ketamin_windows::{vpn::IpHelperLeakProbe, WindowsAdapter};
use std::{
    io,
    mem::{size_of, zeroed},
    process::{Child, Command as Process},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::{Shell::*, WindowsAndMessaging::*},
};

const TRAY_ICON_ID: u32 = 1;
const TRAY_TIMER_ID: usize = 1;
const WM_TRAY_CALLBACK: u32 = WM_USER + 1;

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

/// Copia `text` em UTF-16 para um buffer Win32 de tamanho fixo garantindo terminacao nula
/// e evitando cortar pares substitutos (surrogate pairs) no limite do buffer.
pub fn copy_utf16_fixed<const N: usize>(text: &str, dest: &mut [u16; N]) {
    dest.fill(0);
    if N <= 1 {
        return;
    }
    let mut written = 0usize;
    for unit in text.encode_utf16().take(N - 1) {
        dest[written] = unit;
        written += 1;
    }
    if written > 0 && (0xD800..=0xDBFF).contains(&dest[written - 1]) {
        dest[written - 1] = 0;
    }
}

/// Cria um `HICON` nativo a partir dos bytes PNG embutidos em `ketamin_core::branding`.
pub fn create_hicon_from_png(png_bytes: &[u8], size_px: u16) -> io::Result<HICON> {
    if !png_bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bytes do icone nao formam um PNG valido",
        ));
    }
    let len = u32::try_from(png_bytes.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "PNG excede o limite Win32")
    })?;
    // CreateIconFromResourceEx copia os dados do PNG sincronamente antes de retornar o HICON.
    let hicon = unsafe {
        CreateIconFromResourceEx(
            png_bytes.as_ptr(),
            len,
            1,
            0x0003_0000,
            i32::from(size_px),
            i32::from(size_px),
            LR_DEFAULTCOLOR,
        )
    };
    if hicon.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(hicon)
    }
}

/// Constroi o `HMENU` Win32 correspondente aos 9 itens da estrutura pura `TrayMenuEntry`.
pub fn build_win32_popup_menu(entries: &[TrayMenuEntry]) -> io::Result<HMENU> {
    let hmenu = unsafe { CreatePopupMenu() };
    if hmenu.is_null() {
        return Err(io::Error::last_os_error());
    }

    for entry in entries {
        let ok = match entry {
            TrayMenuEntry::StatusText { id, label, enabled } => {
                let flags = MF_STRING | if *enabled { 0 } else { MF_GRAYED };
                let text = wide(label);
                let res = unsafe { AppendMenuW(hmenu, flags, usize::from(*id), text.as_ptr()) };
                res != 0
            }
            TrayMenuEntry::Separator => {
                let res = unsafe { AppendMenuW(hmenu, MF_SEPARATOR, 0, null()) };
                res != 0
            }
            TrayMenuEntry::Item { id, label, .. } => {
                let text = wide(label);
                let res = unsafe { AppendMenuW(hmenu, MF_STRING, usize::from(*id), text.as_ptr()) };
                res != 0
            }
            TrayMenuEntry::Submenu { label, items } => {
                let sub = unsafe { CreatePopupMenu() };
                if sub.is_null() {
                    let err = io::Error::last_os_error();
                    unsafe { DestroyMenu(hmenu) };
                    return Err(err);
                }
                for opt in items {
                    let flags = MF_STRING | if opt.checked { MF_CHECKED } else { 0 };
                    let text = wide(opt.label);
                    if unsafe { AppendMenuW(sub, flags, usize::from(opt.id), text.as_ptr()) } == 0 {
                        let err = io::Error::last_os_error();
                        unsafe {
                            DestroyMenu(sub);
                            DestroyMenu(hmenu);
                        }
                        return Err(err);
                    }
                }
                let label_w = wide(label);
                let attached =
                    unsafe { AppendMenuW(hmenu, MF_POPUP, sub as usize, label_w.as_ptr()) };
                if attached == 0 {
                    let err = io::Error::last_os_error();
                    unsafe {
                        DestroyMenu(sub);
                        DestroyMenu(hmenu);
                    }
                    return Err(err);
                }
                true
            }
        };

        if !ok {
            let err = io::Error::last_os_error();
            unsafe { DestroyMenu(hmenu) };
            return Err(err);
        }
    }

    Ok(hmenu)
}

/// Cliente IPC real que consulta o servico local via named pipe autenticado (`Portaria`).
pub struct RealShieldIpcClient {
    leak_probe: Box<dyn LeakProbe>,
}

impl Default for RealShieldIpcClient {
    fn default() -> Self {
        Self {
            leak_probe: Box::new(IpHelperLeakProbe::new()),
        }
    }
}

impl ShieldIpcClient for RealShieldIpcClient {
    fn fetch_snapshot(&mut self) -> Result<StatusSnapshot, String> {
        if let Ok(reply) = ketamin_service::ipc::request(Command::Snapshot {}, false) {
            match reply.payload {
                Payload::Snapshot(snapshot) => return Ok(snapshot),
                Payload::Rejected(reason) => return Err(reason),
                _ => {}
            }
        }
        // Fallback local somente-leitura quando o servico ainda nao esta ativo.
        let status = ketamin_core::inspect(&WindowsAdapter);
        let (reading, _) =
            ketamin_core::vpn::classify(&status.host.adapters, &status.host.network.routes);
        Ok(StatusSnapshot {
            generation: 1,
            vpn: reading.view(),
            kill_switch: KillSwitchView::Inactive,
            panic_hold: false,
            kill_switch_note: i18n::t(Lang::detect_default(), "note_fallback_service_down").into(),
            filters_in_model: 0,
            ..StatusSnapshot::initial()
        })
    }

    fn fetch_leak_report(&mut self, expected_vpn_luid: Option<u64>) -> Option<LeakReport> {
        Some(self.leak_probe.check(expected_vpn_luid))
    }

    fn send_command(&mut self, command: Command) -> Result<Payload, String> {
        ketamin_service::ipc::request(command, false)
            .map(|r| r.payload)
            .map_err(|e| e.to_string())
    }
}

/// Backend Win32 do icone na bandeja, notificacoes (`NIF_INFO`) e abertura da Central.
pub struct Win32TrayBackend {
    hwnd: HWND,
    current_icon: HICON,
    icon_added: bool,
    tray_size_px: u16,
    central_child: Option<Child>,
    pub should_quit: bool,
}

impl Win32TrayBackend {
    fn new(hwnd: HWND) -> Self {
        let raw_sm = unsafe { GetSystemMetrics(SM_CXSMICON) };
        let tray_size_px = u16::try_from(raw_sm.max(16)).unwrap_or(16);
        Self {
            hwnd,
            current_icon: null_mut(),
            icon_added: false,
            tray_size_px,
            central_child: None,
            should_quit: false,
        }
    }

    fn base_nid(&self) -> NOTIFYICONDATAW {
        let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_ICON_ID;
        nid
    }

    fn readd_icon(&mut self, state: SemaphoreState, tooltip: &str) {
        self.icon_added = false;
        let _ = self.update_icon(state, tooltip);
    }

    fn remove_icon(&mut self) {
        if self.icon_added {
            let nid = self.base_nid();
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &nid);
            }
            self.icon_added = false;
        }
        if !self.current_icon.is_null() {
            unsafe {
                DestroyIcon(self.current_icon);
            }
            self.current_icon = null_mut();
        }
    }
}

impl Drop for Win32TrayBackend {
    fn drop(&mut self) {
        self.remove_icon();
    }
}

impl TrayBackend for Win32TrayBackend {
    fn update_icon(&mut self, state: SemaphoreState, tooltip: &str) -> Result<(), String> {
        let png = select_tray_icon_png(state, self.tray_size_px);
        let new_icon = create_hicon_from_png(png, self.tray_size_px).map_err(|e| e.to_string())?;

        let mut nid = self.base_nid();
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_CALLBACK;
        nid.hIcon = new_icon;
        copy_utf16_fixed(tooltip, &mut nid.szTip);

        let message = if self.icon_added { NIM_MODIFY } else { NIM_ADD };
        let ok = unsafe { Shell_NotifyIconW(message, &nid) } != 0;
        if !ok {
            unsafe { DestroyIcon(new_icon) };
            return Err(io::Error::last_os_error().to_string());
        }

        if !self.current_icon.is_null() {
            unsafe { DestroyIcon(self.current_icon) };
        }
        self.current_icon = new_icon;
        self.icon_added = true;
        Ok(())
    }

    fn show_notification(&mut self, notification: &TrayNotification) -> Result<(), String> {
        if !self.icon_added {
            return Ok(());
        }
        let mut nid = self.base_nid();
        nid.uFlags = NIF_INFO;
        copy_utf16_fixed(&notification.title, &mut nid.szInfoTitle);
        copy_utf16_fixed(&notification.body, &mut nid.szInfo);
        nid.dwInfoFlags = match notification.tone {
            AlertTone::RedAlert => NIIF_ERROR,
            AlertTone::GreenConfirm | AlertTone::NeutralConfirm => NIIF_INFO,
        };
        if unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) } == 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        Ok(())
    }

    fn open_or_focus_central(&mut self, lang: Lang) -> Result<(), String> {
        let title_w = wide(i18n::t(lang, "window_title"));
        let existing = unsafe { FindWindowW(null(), title_w.as_ptr()) };
        if !existing.is_null() {
            unsafe {
                ShowWindow(existing, SW_RESTORE);
                SetForegroundWindow(existing);
            }
            return Ok(());
        }

        if let Some(ref mut child) = self.central_child {
            if matches!(child.try_wait(), Ok(None)) {
                return Ok(());
            }
        }

        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let child = Process::new(exe)
            .spawn()
            .map_err(|e| e.to_string())?;
        self.central_child = Some(child);
        Ok(())
    }

    fn request_quit(&mut self) {
        self.should_quit = true;
    }
}

struct TrayWindowState {
    controller: ShieldController<RealShieldIpcClient, Win32TrayBackend>,
    taskbar_created_msg: u32,
}

/// Inicia o processo do Escudo na bandeja do Windows sem privilegios administrativos.
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    if ketamin_service::ipc::elevated()? {
        return Err(
            "abra o Escudo sem Executar como administrador; somente o servico usa elevacao"
                .into(),
        );
    }

    let lang = Lang::detect_default();
    let class_name = wide("KetaminProjectEscudoTray");
    let window_title = wide("Ketamin Project Escudo");

    unsafe {
        let instance = GetModuleHandleW(null());
        if instance.is_null() {
            return Err(io::Error::last_os_error().into());
        }

        let app_icon = create_hicon_from_png(branding::SQUARE_32_PNG, 32).unwrap_or(null_mut());

        let mut class: WNDCLASSW = zeroed();
        class.lpfnWndProc = Some(tray_window_proc);
        class.hInstance = instance;
        class.hIcon = app_icon;
        class.lpszClassName = class_name.as_ptr();
        if RegisterClassW(&class) == 0 {
            if !app_icon.is_null() {
                DestroyIcon(app_icon);
            }
            return Err(io::Error::last_os_error().into());
        }

        // Janela oculta (nao chama ShowWindow) para receber TaskbarCreated sem piscar na tela.
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            window_title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if hwnd.is_null() {
            let err = io::Error::last_os_error();
            UnregisterClassW(class_name.as_ptr(), instance);
            if !app_icon.is_null() {
                DestroyIcon(app_icon);
            }
            return Err(err.into());
        }

        let taskbar_created_msg = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
        let backend = Win32TrayBackend::new(hwnd);
        let mut controller = ShieldController::new(RealShieldIpcClient::default(), backend, lang);
        controller.poll_once();

        let state_ptr = Box::into_raw(Box::new(TrayWindowState {
            controller,
            taskbar_created_msg,
        }));
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

        if SetTimer(hwnd, TRAY_TIMER_ID, POLL_INTERVAL_MS, None) == 0 {
            let err = io::Error::last_os_error();
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            drop(Box::from_raw(state_ptr));
            DestroyWindow(hwnd);
            UnregisterClassW(class_name.as_ptr(), instance);
            if !app_icon.is_null() {
                DestroyIcon(app_icon);
            }
            return Err(err.into());
        }

        let mut message: MSG = zeroed();
        let loop_result = loop {
            match GetMessageW(&mut message, null_mut(), 0, 0) {
                -1 => break Err(io::Error::last_os_error()),
                0 => break Ok(()),
                _ => {
                    TranslateMessage(&message);
                    DispatchMessageW(&message);
                }
            }
        };

        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        drop(Box::from_raw(state_ptr));
        if IsWindow(hwnd) != 0 {
            DestroyWindow(hwnd);
        }
        UnregisterClassW(class_name.as_ptr(), instance);
        if !app_icon.is_null() {
            DestroyIcon(app_icon);
        }
        loop_result?;
        Ok(())
    }
}

unsafe extern "system" fn tray_window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayWindowState;
        if !state_ptr.is_null() {
            let state = &mut *state_ptr;
            if state.taskbar_created_msg != 0 && message == state.taskbar_created_msg {
                let tooltip = branding::shield_tooltip(
                    state.controller.lang,
                    state.controller.current_state,
                );
                state
                    .controller
                    .backend
                    .readd_icon(state.controller.current_state, tooltip);
                return 0;
            }

            match message {
                WM_TIMER if wparam == TRAY_TIMER_ID => {
                    state.controller.poll_once();
                    return 0;
                }
                WM_TRAY_CALLBACK => {
                    let mouse_msg = (lparam as usize & 0xFFFF) as u32;
                    match mouse_msg {
                        WM_LBUTTONUP => state.controller.on_left_click(),
                        WM_LBUTTONDBLCLK => state.controller.on_double_click(),
                        WM_RBUTTONUP => {
                            SetForegroundWindow(hwnd);
                            let mut pt = POINT { x: 0, y: 0 };
                            if GetCursorPos(&mut pt) != 0 {
                                let entries = build_context_menu(
                                    state.controller.current_state,
                                    state.controller.current_mode,
                                    state.controller.lang,
                                );
                                if let Ok(hmenu) = build_win32_popup_menu(&entries) {
                                    TrackPopupMenu(
                                        hmenu,
                                        TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_LEFTALIGN,
                                        pt.x,
                                        pt.y,
                                        0,
                                        hwnd,
                                        null(),
                                    );
                                    DestroyMenu(hmenu);
                                    // Evita que o menu fique preso aberto ao clicar fora (KB135788).
                                    PostMessageW(hwnd, WM_NULL, 0, 0);
                                }
                            }
                        }
                        _ => {}
                    }
                    return 0;
                }
                WM_COMMAND => {
                    let command_id = (wparam & 0xFFFF) as u16;
                    state.controller.on_menu_command(command_id);
                    if state.controller.backend.should_quit {
                        DestroyWindow(hwnd);
                    }
                    return 0;
                }
                WM_CLOSE => {
                    DestroyWindow(hwnd);
                    return 0;
                }
                WM_DESTROY => {
                    KillTimer(hwnd, TRAY_TIMER_ID);
                    state.controller.backend.remove_icon();
                    PostQuitMessage(0);
                    return 0;
                }
                _ => {}
            }
        } else if message == WM_CLOSE {
            DestroyWindow(hwnd);
            return 0;
        } else if message == WM_DESTROY {
            PostQuitMessage(0);
            return 0;
        }
        DefWindowProcW(hwnd, message, wparam, lparam)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ID_MODE_FORTALEZA, ID_OPEN_CENTRAL};
    use ketamin_core::KetaminMode;

    #[test]
    fn copy_utf16_fixed_truncates_safely_without_splitting_surrogate_pairs() {
        let mut buf = [0u16; 4];
        copy_utf16_fixed("🟢AB", &mut buf);
        // "🟢" ocupa 2 unidades UTF-16, portanto restam 1 unidade + terminador nulo;
        // 'A' entra sem quebrar nenhum par substituto.
        assert_eq!(buf[3], 0);
        let decoded = String::from_utf16(&buf[..3]).expect("UTF-16 valido");
        assert_eq!(decoded, "🟢A");

        // Caso em que o par substituto cairia exatamente na fronteira do terminador nulo.
        let mut tight = [0u16; 3];
        copy_utf16_fixed("A🟢", &mut tight);
        assert_eq!(tight[2], 0);
        let len = tight.iter().position(|&c| c == 0).unwrap();
        let decoded_tight = String::from_utf16(&tight[..len]).expect("UTF-16 sem surrogate orfao");
        assert_eq!(decoded_tight, "A");
    }

    #[test]
    fn create_hicon_from_png_loads_all_four_semaphore_variants_and_frees_cleanly() {
        for state in SemaphoreState::ALL {
            for size in [16u16, 20, 24, 32] {
                let png = select_tray_icon_png(state, size);
                let hicon = create_hicon_from_png(png, size)
                    .expect("CreateIconFromResourceEx deve aceitar os PNGs do Escudo");
                assert!(!hicon.is_null());
                let destroyed = unsafe { DestroyIcon(hicon) };
                assert_ne!(destroyed, 0);
            }
        }
    }

    #[test]
    fn build_win32_popup_menu_constructs_and_destroys_bilingual_menus() {
        for lang in [Lang::PtBr, Lang::En] {
            let entries = build_context_menu(SemaphoreState::Yellow, KetaminMode::Fortaleza, lang);
            let hmenu = build_win32_popup_menu(&entries).expect("HMENU deve ser criado");
            unsafe {
                assert_eq!(GetMenuItemCount(hmenu), 9);

                // Item 0 (Status atual) deve estar desabilitado (MF_GRAYED)
                let status_state = GetMenuState(hmenu, 0, MF_BYPOSITION);
                assert_ne!(status_state & MF_GRAYED, 0);

                // Item 2 (Abrir Central) deve estar ativo com ID_OPEN_CENTRAL
                let open_state = GetMenuState(hmenu, u32::from(ID_OPEN_CENTRAL), 0);
                assert_eq!(open_state & MF_GRAYED, 0);

                // Item 3 (Alternar modo) deve ter submenu com 4 modos e Fortaleza marcado
                let sub = GetSubMenu(hmenu, 3);
                assert!(!sub.is_null());
                assert_eq!(GetMenuItemCount(sub), 4);
                let fortaleza_state = GetMenuState(sub, u32::from(ID_MODE_FORTALEZA), 0);
                assert_ne!(fortaleza_state & MF_CHECKED, 0);

                assert_ne!(DestroyMenu(hmenu), 0);
            }
        }
    }
}
