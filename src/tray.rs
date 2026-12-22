use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Mutex, OnceLock};
use std::thread;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{CreateBitmap, DeleteObject};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW,
    PostMessageW, PostQuitMessage, RegisterClassExW, RegisterWindowMessageW, SetForegroundWindow,
    ShowWindow, TrackPopupMenuEx, TranslateMessage, HICON, HMENU, ICONINFO, MF_CHECKED, MF_POPUP,
    MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, SW_RESTORE, SW_SHOW, TPM_BOTTOMALIGN,
    TPM_LEFTALIGN, TPM_RIGHTBUTTON, WM_APP, WM_COMMAND, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP,
    WM_RBUTTONUP, WNDCLASSEXW,
};

const WM_APP_TRAY: u32 = WM_APP + 1;
const WM_APP_UPDATE_TRAY: u32 = WM_APP + 0x43;
const WM_APP_QUIT_TRAY: u32 = WM_APP + 0x44;
const WM_NULL_MSG: u32 = 0;

const ID_OPEN: usize = 1001;
const ID_TOGGLE_SYS: usize = 1002;
const ID_TOGGLE_TUN: usize = 1003;
const ID_MODE_RULE: usize = 1010;
const ID_MODE_GLOBAL: usize = 1011;
const ID_MODE_DIRECT: usize = 1012;
const ID_RESTART_CORE: usize = 1020;
const ID_QUIT: usize = 1099;
const ID_SUB_BASE: usize = 2000;
const MAX_SUB_MENU_ITEMS: usize = 100;

#[derive(Debug, Clone)]
pub enum TrayAction {
    ShowWindow,
    ToggleSystemProxy,
    ToggleTun,
    SetMode(String),
    SwitchSubscription(String),
    RestartCore,
    Quit,
}

#[derive(Debug, Clone)]
pub struct TrayState {
    pub sys_proxy: bool,
    pub tun: bool,
    pub mode: String, // "rule" | "global" | "direct"
    pub core_running: bool,
    pub current_sub_uid: String,
    pub subs: Vec<(String, String)>, // (uid, name)
    pub tooltip: String,
}

impl Default for TrayState {
    fn default() -> Self {
        Self {
            sys_proxy: false,
            tun: false,
            mode: "rule".to_string(),
            core_running: false,
            current_sub_uid: String::new(),
            subs: Vec::new(),
            tooltip: "NetRouteGuard v4.0".to_string(),
        }
    }
}

struct TrayShared {
    tx: Sender<TrayAction>,
    state: Mutex<TrayState>,
    hwnd: Mutex<usize>,
    taskbar_created_msg: Mutex<u32>,
    icon_idle: Mutex<usize>,
    icon_proxy: Mutex<usize>,
    icon_tun: Mutex<usize>,
}

static TRAY_SHARED: OnceLock<TrayShared> = OnceLock::new();

#[derive(Clone, Copy)]
pub struct TrayHandle;

impl TrayHandle {
    pub fn update_state(&self, new_state: TrayState) {
        if let Some(sh) = TRAY_SHARED.get() {
            {
                let mut st = sh.state.lock().unwrap_or_else(|e| e.into_inner());
                *st = new_state;
            }
            let hwnd_raw = *sh.hwnd.lock().unwrap_or_else(|e| e.into_inner());
            if hwnd_raw != 0 {
                unsafe {
                    let _ = PostMessageW(hwnd_raw as HWND, WM_APP_UPDATE_TRAY, 0, 0);
                }
            }
        }
    }

    pub fn shutdown(&self) {
        if let Some(sh) = TRAY_SHARED.get() {
            let hwnd_raw = *sh.hwnd.lock().unwrap_or_else(|e| e.into_inner());
            if hwnd_raw != 0 {
                unsafe {
                    let _ = PostMessageW(hwnd_raw as HWND, WM_APP_QUIT_TRAY, 0, 0);
                }
            }
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn copy_tip(dst: &mut [u16; 128], text: &str) {
    dst.fill(0);
    for (i, ch) in text.encode_utf16().take(127).enumerate() {
        dst[i] = ch;
    }
}

fn build_state_hicon(base: &eframe::egui::IconData, dot_rgb: Option<(u8, u8, u8)>) -> HICON {
    const SZ: usize = 32;
    let mut bgra = vec![0u8; SZ * SZ * 4];
    let sw = base.width.max(1) as usize;
    let sh = base.height.max(1) as usize;

    for y in 0..SZ {
        for x in 0..SZ {
            let sx = x * sw / SZ;
            let sy = y * sh / SZ;
            let sidx = (sy * sw + sx) * 4;
            if sidx + 3 < base.rgba.len() {
                let r = base.rgba[sidx];
                let g = base.rgba[sidx + 1];
                let b = base.rgba[sidx + 2];
                let a = base.rgba[sidx + 3];
                let didx = (y * SZ + x) * 4;
                bgra[didx] = b;
                bgra[didx + 1] = g;
                bgra[didx + 2] = r;
                bgra[didx + 3] = a;
            }
        }
    }

    if let Some((dr, dg, db)) = dot_rgb {
        let cx = 24.5_f32;
        let cy = 24.5_f32;
        for y in 0..SZ {
            for x in 0..SZ {
                let dx = x as f32 - cx;
                let dy = y as f32 - cy;
                let dist = (dx * dx + dy * dy).sqrt();
                let didx = (y * SZ + x) * 4;
                if dist <= 5.5 {
                    bgra[didx] = db;
                    bgra[didx + 1] = dg;
                    bgra[didx + 2] = dr;
                    bgra[didx + 3] = 255;
                } else if dist <= 7.0 {
                    // White ring border for contrast against light/dark taskbars
                    bgra[didx] = 255;
                    bgra[didx + 1] = 255;
                    bgra[didx + 2] = 255;
                    bgra[didx + 3] = 255;
                }
            }
        }
    }

    let mask = vec![0u8; (SZ * SZ) / 8];
    unsafe {
        let hbm_color = CreateBitmap(SZ as i32, SZ as i32, 1, 32, bgra.as_ptr() as *const _);
        let hbm_mask = CreateBitmap(SZ as i32, SZ as i32, 1, 1, mask.as_ptr() as *const _);
        let info = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: hbm_mask,
            hbmColor: hbm_color,
        };
        let icon = CreateIconIndirect(&info);
        if !hbm_color.is_null() {
            DeleteObject(hbm_color as _);
        }
        if !hbm_mask.is_null() {
            DeleteObject(hbm_mask as _);
        }
        icon
    }
}

fn current_icon_and_tip(sh: &TrayShared) -> (HICON, String) {
    let st = sh.state.lock().unwrap_or_else(|e| e.into_inner());
    let icon_raw = if st.tun {
        *sh.icon_tun.lock().unwrap_or_else(|e| e.into_inner())
    } else if st.sys_proxy {
        *sh.icon_proxy.lock().unwrap_or_else(|e| e.into_inner())
    } else {
        *sh.icon_idle.lock().unwrap_or_else(|e| e.into_inner())
    };
    (icon_raw as HICON, st.tooltip.clone())
}

fn add_or_modify_icon(hwnd: HWND, modify: bool) {
    let Some(sh) = TRAY_SHARED.get() else {
        return;
    };
    let (hicon, tip) = current_icon_and_tip(sh);
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_APP_TRAY;
    nid.hIcon = hicon;
    copy_tip(&mut nid.szTip, &tip);
    unsafe {
        let _ = Shell_NotifyIconW(if modify { NIM_MODIFY } else { NIM_ADD }, &nid);
    }
}

fn remove_icon(hwnd: HWND) {
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    unsafe {
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }
}

fn show_context_menu(hwnd: HWND) {
    let Some(sh) = TRAY_SHARED.get() else {
        return;
    };
    let st = sh.state.lock().unwrap_or_else(|e| e.into_inner()).clone();
    unsafe {
        let menu: HMENU = CreatePopupMenu();
        if menu.is_null() {
            return;
        }

        let open_w = to_wide_null("打开主界面");
        let _ = AppendMenuW(menu, MF_STRING, ID_OPEN, open_w.as_ptr());
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());

        let sys_w = to_wide_null("系统代理");
        let sys_flags = MF_STRING | if st.sys_proxy { MF_CHECKED } else { MF_UNCHECKED };
        let _ = AppendMenuW(menu, sys_flags, ID_TOGGLE_SYS, sys_w.as_ptr());

        let tun_w = to_wide_null("TUN 模式");
        let tun_flags = MF_STRING | if st.tun { MF_CHECKED } else { MF_UNCHECKED };
        let _ = AppendMenuW(menu, tun_flags, ID_TOGGLE_TUN, tun_w.as_ptr());

        // Proxy mode submenu
        let mode_menu = CreatePopupMenu();
        if !mode_menu.is_null() {
            for (id, key, label) in [
                (ID_MODE_RULE, "rule", "规则 (Rule)"),
                (ID_MODE_GLOBAL, "global", "全局 (Global)"),
                (ID_MODE_DIRECT, "direct", "直连 (Direct)"),
            ] {
                let lw = to_wide_null(label);
                let flags = MF_STRING | if st.mode == key { MF_CHECKED } else { MF_UNCHECKED };
                let _ = AppendMenuW(mode_menu, flags, id, lw.as_ptr());
            }
            let title_w = to_wide_null("代理模式");
            let _ = AppendMenuW(menu, MF_POPUP, mode_menu as usize, title_w.as_ptr());
        }

        // Subscriptions submenu
        if !st.subs.is_empty() {
            let sub_menu = CreatePopupMenu();
            if !sub_menu.is_null() {
                for (i, (uid, name)) in st.subs.iter().take(MAX_SUB_MENU_ITEMS).enumerate() {
                    let lw = to_wide_null(name);
                    let flags = MF_STRING
                        | if uid == &st.current_sub_uid {
                            MF_CHECKED
                        } else {
                            MF_UNCHECKED
                        };
                    let _ = AppendMenuW(sub_menu, flags, ID_SUB_BASE + i, lw.as_ptr());
                }
                let title_w = to_wide_null("切换订阅");
                let _ = AppendMenuW(menu, MF_POPUP, sub_menu as usize, title_w.as_ptr());
            }
        }

        let restart_w = to_wide_null("重启内核");
        let _ = AppendMenuW(menu, MF_STRING, ID_RESTART_CORE, restart_w.as_ptr());

        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        let quit_w = to_wide_null("完全退出");
        let _ = AppendMenuW(menu, MF_STRING, ID_QUIT, quit_w.as_ptr());

        let mut pt: POINT = std::mem::zeroed();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let _ = TrackPopupMenuEx(
            menu,
            TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_LEFTALIGN,
            pt.x,
            pt.y,
            hwnd,
            std::ptr::null(),
        );
        let _ = PostMessageW(hwnd, WM_NULL_MSG, 0, 0);
        let _ = DestroyMenu(menu);
    }
}

fn wake_main_window() {
    let main_hwnd = crate::single_instance::find_main_window();
    if !main_hwnd.is_null() {
        unsafe {
            ShowWindow(main_hwnd, SW_SHOW);
            ShowWindow(main_hwnd, SW_RESTORE);
            SetForegroundWindow(main_hwnd);
        }
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(sh) = TRAY_SHARED.get() {
        let tb_msg = *sh.taskbar_created_msg.lock().unwrap_or_else(|e| e.into_inner());
        if tb_msg != 0 && msg == tb_msg {
            add_or_modify_icon(hwnd, false);
            return 0;
        }
        match msg {
            WM_APP_TRAY => {
                let evt = (lparam & 0xFFFF) as u32;
                if evt == WM_LBUTTONUP || evt == WM_LBUTTONDBLCLK {
                    wake_main_window();
                    let _ = sh.tx.send(TrayAction::ShowWindow);
                } else if evt == WM_RBUTTONUP {
                    show_context_menu(hwnd);
                }
                return 0;
            }
            WM_COMMAND => {
                let id = wparam & 0xFFFF;
                match id {
                    ID_OPEN => {
                        wake_main_window();
                        let _ = sh.tx.send(TrayAction::ShowWindow);
                    }
                    ID_TOGGLE_SYS => {
                        let _ = sh.tx.send(TrayAction::ToggleSystemProxy);
                    }
                    ID_TOGGLE_TUN => {
                        let _ = sh.tx.send(TrayAction::ToggleTun);
                    }
                    ID_MODE_RULE => {
                        let _ = sh.tx.send(TrayAction::SetMode("rule".to_string()));
                    }
                    ID_MODE_GLOBAL => {
                        let _ = sh.tx.send(TrayAction::SetMode("global".to_string()));
                    }
                    ID_MODE_DIRECT => {
                        let _ = sh.tx.send(TrayAction::SetMode("direct".to_string()));
                    }
                    ID_RESTART_CORE => {
                        let _ = sh.tx.send(TrayAction::RestartCore);
                    }
                    ID_QUIT => {
                        let _ = sh.tx.send(TrayAction::Quit);
                    }
                    n if (ID_SUB_BASE..ID_SUB_BASE + MAX_SUB_MENU_ITEMS).contains(&n) => {
                        let idx = n - ID_SUB_BASE;
                        let uid = sh
                            .state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .subs
                            .get(idx)
                            .map(|(u, _)| u.clone());
                        if let Some(u) = uid {
                            let _ = sh.tx.send(TrayAction::SwitchSubscription(u));
                        }
                    }
                    _ => {}
                }
                return 0;
            }
            crate::single_instance::WM_APP_NRG_SHOW => {
                wake_main_window();
                let _ = sh.tx.send(TrayAction::ShowWindow);
                return 0;
            }
            crate::single_instance::WM_APP_NRG_FULL_QUIT => {
                let _ = sh.tx.send(TrayAction::Quit);
                return 0;
            }
            WM_APP_UPDATE_TRAY => {
                add_or_modify_icon(hwnd, true);
                return 0;
            }
            WM_APP_QUIT_TRAY => {
                remove_icon(hwnd);
                let _ = DestroyWindow(hwnd);
                return 0;
            }
            WM_DESTROY => {
                remove_icon(hwnd);
                PostQuitMessage(0);
                return 0;
            }
            _ => {}
        }
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

pub fn spawn_tray(
    initial: TrayState,
    icon_data: Option<&eframe::egui::IconData>,
) -> (TrayHandle, Receiver<TrayAction>) {
    let (tx, rx) = mpsc::channel();
    let (idle, proxy, tun) = if let Some(ic) = icon_data {
        (
            build_state_hicon(ic, None) as usize,
            build_state_hicon(ic, Some((0, 122, 255))) as usize,
            build_state_hicon(ic, Some((48, 209, 88))) as usize,
        )
    } else {
        (0, 0, 0)
    };

    let _ = TRAY_SHARED.set(TrayShared {
        tx,
        state: Mutex::new(initial),
        hwnd: Mutex::new(0),
        taskbar_created_msg: Mutex::new(0),
        icon_idle: Mutex::new(idle),
        icon_proxy: Mutex::new(proxy),
        icon_tun: Mutex::new(tun),
    });

    thread::spawn(move || unsafe {
        let hinst = GetModuleHandleW(std::ptr::null()) as _;
        let class_w = to_wide_null("NetRouteGuardTrayWnd");
        let title_w = to_wide_null("NetRouteGuardTrayMsgWnd");
        let tb_name = to_wide_null("TaskbarCreated");
        let tb_msg = RegisterWindowMessageW(tb_name.as_ptr());

        if let Some(sh) = TRAY_SHARED.get() {
            *sh.taskbar_created_msg.lock().unwrap_or_else(|e| e.into_inner()) = tb_msg;
        }

        let mut wc: WNDCLASSEXW = std::mem::zeroed();
        wc.cbSize = std::mem::size_of::<WNDCLASSEXW>() as u32;
        wc.lpfnWndProc = Some(tray_wnd_proc);
        wc.hInstance = hinst;
        wc.lpszClassName = class_w.as_ptr();
        let _ = RegisterClassExW(&wc);

        // Top-level hidden window (NOT HWND_MESSAGE) so it receives HWND_BROADCAST `TaskbarCreated`.
        let hwnd = CreateWindowExW(
            0,
            class_w.as_ptr(),
            title_w.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            return;
        }
        if let Some(sh) = TRAY_SHARED.get() {
            *sh.hwnd.lock().unwrap_or_else(|e| e.into_inner()) = hwnd as usize;
        }

        add_or_modify_icon(hwnd, false);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }

        if let Some(sh) = TRAY_SHARED.get() {
            *sh.hwnd.lock().unwrap_or_else(|e| e.into_inner()) = 0;
            for lock in [&sh.icon_idle, &sh.icon_proxy, &sh.icon_tun] {
                let raw = *lock.lock().unwrap_or_else(|e| e.into_inner());
                if raw != 0 {
                    let _ = DestroyIcon(raw as HICON);
                }
            }
        }
    });

    (TrayHandle, rx)
}
