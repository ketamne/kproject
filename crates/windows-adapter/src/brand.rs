//! Separate native preview window. Never injects code, pages or preferences into a browser.
use std::{io, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    System::{LibraryLoader::GetModuleHandleW, Threading::*},
    UI::WindowsAndMessaging::*,
};

struct BannerState {
    label: Vec<u16>,
    warning: Vec<u16>,
    watched_process: HANDLE,
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

pub fn preview(browser: &str) -> io::Result<()> {
    show(browser, null_mut())
}

pub fn follow(browser: &str, pid: u32) -> io::Result<()> {
    let process = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let result = show(browser, process);
    unsafe { CloseHandle(process) };
    result
}

fn show(browser: &str, watched_process: HANDLE) -> io::Result<()> {
    use ketamin_core::i18n::{self, Lang};
    let lang = Lang::detect_default();
    let label = match browser {
        "firefox" if watched_process.is_null() => i18n::t(lang, "brand_firefox_preview"),
        "tor" if watched_process.is_null() => i18n::t(lang, "brand_tor_preview"),
        "firefox" => i18n::t(lang, "brand_firefox_session"),
        "tor" => i18n::t(lang, "brand_tor_session"),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "use firefox ou tor",
            ))
        }
    };
    // The Box address stays valid until WM_DESTROY and the end of the message loop.
    let state = Box::new(BannerState {
        label: wide(label),
        warning: wide(if watched_process.is_null() {
            i18n::t(lang, "brand_warning_preview")
        } else {
            i18n::t(lang, "brand_warning_session")
        }),
        watched_process,
    });
    unsafe {
        let instance = GetModuleHandleW(std::ptr::null());
        if instance.is_null() {
            return Err(io::Error::last_os_error());
        }
        let class_name = wide("KetaminProjectSessionPreview");
        let mut class: WNDCLASSW = std::mem::zeroed();
        class.lpfnWndProc = Some(window_proc);
        class.hInstance = instance;
        class.lpszClassName = class_name.as_ptr();
        class.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        if RegisterClassW(&class) == 0 {
            return Err(io::Error::last_os_error());
        }
        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            class_name.as_ptr(),
            wide("Ketamin Project").as_ptr(),
            WS_CAPTION | WS_SYSMENU | WS_POPUP,
            (GetSystemMetrics(SM_CXSCREEN) - 440).max(0),
            24,
            416,
            142,
            null_mut(),
            null_mut(),
            instance,
            (&*state as *const BannerState).cast(),
        );
        if hwnd.is_null() {
            let error = io::Error::last_os_error();
            UnregisterClassW(class_name.as_ptr(), instance);
            return Err(error);
        }
        if SetTimer(
            hwnd,
            1,
            if watched_process.is_null() {
                15_000
            } else {
                500
            },
            None,
        ) == 0
        {
            let error = io::Error::last_os_error();
            DestroyWindow(hwnd);
            UnregisterClassW(class_name.as_ptr(), instance);
            return Err(error);
        }
        ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        let mut message: MSG = std::mem::zeroed();
        let result = loop {
            match GetMessageW(&mut message, null_mut(), 0, 0) {
                -1 => break Err(io::Error::last_os_error()),
                0 => break Ok(()),
                _ => {
                    TranslateMessage(&message);
                    DispatchMessageW(&message);
                }
            }
        };
        if IsWindow(hwnd) != 0 {
            DestroyWindow(hwnd);
        }
        UnregisterClassW(class_name.as_ptr(), instance);
        result
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match message {
            WM_NCCREATE => {
                let creation = &*(lparam as *const CREATESTRUCTW);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, creation.lpCreateParams as isize);
                1
            }
            WM_PAINT => {
                let mut paint: PAINTSTRUCT = std::mem::zeroed();
                let dc = BeginPaint(hwnd, &mut paint);
                if !dc.is_null() {
                    let background = CreateSolidBrush(0x001E1914);
                    if !background.is_null() {
                        FillRect(dc, &paint.rcPaint, background);
                        DeleteObject(background);
                    }
                    let previous = SelectObject(dc, GetStockObject(SYSTEM_FIXED_FONT));
                    SetBkMode(dc, TRANSPARENT as i32);
                    SetTextColor(dc, 0x00F0CE91);
                    let title = wide(ketamin_core::branding::TERMINAL_HEADER_TITLE);
                    TextOutW(dc, 14, 12, title.as_ptr(), (title.len() - 1) as i32);
                    let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const BannerState;
                    if !state.is_null() {
                        TextOutW(
                            dc,
                            14,
                            36,
                            (*state).label.as_ptr(),
                            ((*state).label.len() - 1) as i32,
                        );
                    }
                    SetTextColor(dc, 0x0085DDF5);
                    if !state.is_null() {
                        TextOutW(
                            dc,
                            14,
                            64,
                            (*state).warning.as_ptr(),
                            ((*state).warning.len() - 1) as i32,
                        );
                    }
                    SelectObject(dc, previous);
                }
                EndPaint(hwnd, &paint);
                0
            }
            WM_TIMER => {
                let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const BannerState;
                if state.is_null()
                    || (*state).watched_process.is_null()
                    || WaitForSingleObject((*state).watched_process, 0) == WAIT_OBJECT_0
                {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_CLOSE => {
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, message, wparam, lparam),
        }
    }
}
