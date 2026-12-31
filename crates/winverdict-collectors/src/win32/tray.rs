//! Minimal notification-area icon.
//!
//! The icon lives on its own thread with a hidden window that sleeps in `GetMessageW`, so it costs
//! no CPU while idle.

use super::to_wide;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc;
use std::thread::JoinHandle;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, HICON, MF_STRING, MSG,
    PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SetForegroundWindow,
    TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, WINDOW_EX_STYLE, WM_APP,
    WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSW,
    WS_OVERLAPPED,
};
use windows::core::{PCWSTR, w};

const ICON_ID: u32 = 1;
const WM_TRAY: u32 = WM_APP + 1;
const CMD_OPEN: usize = 1;
const CMD_QUIT: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    Open,
    Quit,
}

/// Localized texts and icon pixels. `rgba` holds `size * size` pixels.
pub struct TrayConfig {
    pub tooltip: String,
    pub open_label: String,
    pub quit_label: String,
    pub rgba: Vec<u8>,
    pub size: u32,
}

struct TrayState {
    config: TrayConfig,
    icon: HICON,
    taskbar_created: u32,
    on_event: Box<dyn Fn(TrayEvent)>,
}

thread_local! {
    static STATE: RefCell<Option<Rc<TrayState>>> = const { RefCell::new(None) };
}

/// Notification-area icon that is removed when dropped.
pub struct TrayIcon {
    hwnd: isize,
    thread: Option<JoinHandle<()>>,
}

impl TrayIcon {
    /// Shows the icon. `on_event` runs on the tray thread and must return quickly.
    pub fn new(config: TrayConfig, on_event: impl Fn(TrayEvent) + Send + 'static) -> Option<Self> {
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("tray".to_string())
            .stack_size(256 * 1024)
            .spawn(move || run(config, Box::new(on_event), &tx))
            .ok()?;
        match rx.recv() {
            Ok(Some(hwnd)) => Some(Self {
                hwnd,
                thread: Some(thread),
            }),
            _ => {
                let _ = thread.join();
                None
            }
        }
    }

    /// Shows a Windows notification attributed to the icon.
    pub fn notify(&self, title: &str, body: &str) {
        let mut data = icon_data(HWND(self.hwnd as *mut _));
        data.uFlags = NIF_INFO;
        data.dwInfoFlags = NIIF_WARNING;
        copy_wide(title, &mut data.szInfoTitle);
        copy_wide(body, &mut data.szInfo);
        let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) };
    }
}

impl Drop for TrayIcon {
    fn drop(&mut self) {
        let posted = unsafe {
            PostMessageW(
                Some(HWND(self.hwnd as *mut _)),
                WM_CLOSE,
                WPARAM(0),
                LPARAM(0),
            )
        };
        if posted.is_ok()
            && let Some(thread) = self.thread.take()
        {
            let _ = thread.join();
        }
    }
}

/// Copies `text` into a fixed buffer, truncated at a character boundary and NUL-terminated.
fn copy_wide(text: &str, out: &mut [u16]) {
    let mut used = 0;
    for ch in text.chars() {
        let len = ch.len_utf16();
        if used + len >= out.len() {
            break;
        }
        ch.encode_utf16(&mut out[used..used + len]);
        used += len;
    }
    out[used..].fill(0);
}

fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: ICON_ID,
        ..Default::default()
    }
}

fn create_icon(config: &TrayConfig) -> Option<HICON> {
    let size = config.size as usize;
    if size == 0 || config.rgba.len() != size * size * 4 {
        return None;
    }
    let bgra: Vec<u8> = config
        .rgba
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|&[r, g, b, a]| [b, g, r, a])
        .collect();
    // 1 bpp mask with 16-bit aligned rows; ignored in favor of the alpha channel.
    let mask = vec![0u8; size.div_ceil(16) * 2 * size];
    unsafe {
        CreateIcon(
            None,
            size as i32,
            size as i32,
            1,
            32,
            mask.as_ptr(),
            bgra.as_ptr(),
        )
    }
    .ok()
}

fn add_icon(hwnd: HWND, state: &TrayState) -> bool {
    let mut data = icon_data(hwnd);
    data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    data.uCallbackMessage = WM_TRAY;
    data.hIcon = state.icon;
    copy_wide(&state.config.tooltip, &mut data.szTip);
    unsafe { Shell_NotifyIconW(NIM_ADD, &data) }.as_bool()
}

fn run(config: TrayConfig, on_event: Box<dyn Fn(TrayEvent)>, ready: &mpsc::Sender<Option<isize>>) {
    let Some(icon) = create_icon(&config) else {
        let _ = ready.send(None);
        return;
    };
    let state = Rc::new(TrayState {
        config,
        icon,
        taskbar_created: unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) },
        on_event,
    });
    STATE.set(Some(state.clone()));

    let hwnd = create_window().filter(|&hwnd| {
        let added = add_icon(hwnd, &state);
        if !added {
            let _ = unsafe { DestroyWindow(hwnd) };
        }
        added
    });
    let _ = ready.send(hwnd.map(|h| h.0 as isize));

    if hwnd.is_some() {
        let mut msg = MSG::default();
        while unsafe { GetMessageW(&mut msg, None, 0, 0) }.0 > 0 {
            unsafe { DispatchMessageW(&msg) };
        }
    }
    STATE.set(None);
    let _ = unsafe { DestroyIcon(icon) };
}

fn create_window() -> Option<HWND> {
    let class_name = w!("WinVerdictTrayWindow");
    unsafe {
        let instance = GetModuleHandleW(PCWSTR::null()).ok()?;
        let class = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: instance.into(),
            lpszClassName: class_name,
            ..Default::default()
        };
        // Fails harmlessly if a previous tray icon already registered the class.
        RegisterClassW(&class);
        CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            class_name,
            class_name,
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(instance.into()),
            None,
        )
        .ok()
    }
}

/// Runs the context menu. `TrackPopupMenu` pumps messages, so no `STATE` borrow may be held.
fn show_menu(hwnd: HWND, config: &TrayConfig) -> Option<TrayEvent> {
    let open = to_wide(&config.open_label);
    let quit = to_wide(&config.quit_label);
    unsafe {
        let menu = CreatePopupMenu().ok()?;
        let _ = AppendMenuW(menu, MF_STRING, CMD_OPEN, PCWSTR(open.as_ptr()));
        let _ = AppendMenuW(menu, MF_STRING, CMD_QUIT, PCWSTR(quit.as_ptr()));
        let mut at = POINT::default();
        let _ = GetCursorPos(&mut at);
        // Without a foreground window the menu would stay open when the user clicks elsewhere.
        let _ = SetForegroundWindow(hwnd);
        let command = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
            at.x,
            at.y,
            None,
            hwnd,
            None,
        );
        let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(menu);
        match command.0 as usize {
            CMD_OPEN => Some(TrayEvent::Open),
            CMD_QUIT => Some(TrayEvent::Quit),
            _ => None,
        }
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let state = STATE.with_borrow(Clone::clone);
    match (msg, state) {
        (WM_TRAY, Some(state)) => {
            let event = match lparam.0 as u32 {
                WM_LBUTTONUP => Some(TrayEvent::Open),
                WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(hwnd, &state.config),
                _ => None,
            };
            if let Some(event) = event {
                (state.on_event)(event);
            }
            LRESULT(0)
        }
        (WM_CLOSE, _) => {
            let _ = unsafe { DestroyWindow(hwnd) };
            LRESULT(0)
        }
        (WM_DESTROY, _) => {
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE, &icon_data(hwnd));
                PostQuitMessage(0);
            }
            LRESULT(0)
        }
        // Explorer restarted and forgot every notification icon.
        (_, Some(state)) if state.taskbar_created != 0 && msg == state.taskbar_created => {
            add_icon(hwnd, &state);
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_wide_truncates_on_character_boundaries() {
        let mut buf = [0xFFFFu16; 4];
        copy_wide("ab😀", &mut buf);
        assert_eq!(buf, ['a' as u16, 'b' as u16, 0, 0]);
        copy_wide("สวัสดี", &mut buf);
        assert_eq!(buf[3], 0);
    }
}
