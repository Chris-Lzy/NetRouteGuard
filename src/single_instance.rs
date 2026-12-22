use std::os::windows::ffi::OsStrExt;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HWND};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowTextW, PostMessageW, SetForegroundWindow, ShowWindow, SW_RESTORE,
    SW_SHOW, WM_APP,
};

pub const WM_APP_NRG_SHOW: u32 = WM_APP + 0x42;
pub const WM_APP_NRG_FULL_QUIT: u32 = WM_APP + 0x45;

pub struct SingleInstanceGuard {
    handle: HANDLE,
}

impl SingleInstanceGuard {
    /// Try acquiring a per-user named mutex. Returns None if another instance is already running.
    pub fn acquire(name: &str) -> Option<Self> {
        let wide: Vec<u16> = std::ffi::OsStr::new(name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe { CreateMutexW(std::ptr::null(), 1, wide.as_ptr()) };
        if handle.is_null() {
            return Some(Self { handle });
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(handle) };
            None
        } else {
            Some(Self { handle })
        }
    }

    /// Wait up to `timeout` for a previous instance to exit (used during UAC elevated handoff).
    pub fn acquire_with_wait(name: &str, timeout: Duration) -> Option<Self> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(g) = Self::acquire(name) {
                return Some(g);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { CloseHandle(self.handle) };
        }
    }
}

unsafe extern "system" fn enum_find_nrg_main(
    hwnd: HWND,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::BOOL {
    // Do NOT filter out hidden windows so tray-hidden NetRouteGuard windows can be woken up!
    let mut buf = [0u16; 256];
    let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if len <= 0 {
        return 1;
    }
    let title = String::from_utf16_lossy(&buf[..len as usize]);
    if title.starts_with("NetRouteGuard") && !title.contains("Tray") {
        let out_ptr = lparam as *mut HWND;
        *out_ptr = hwnd;
        return 0;
    }
    1
}

unsafe extern "system" fn enum_find_nrg_tray(
    hwnd: HWND,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::BOOL {
    let mut buf = [0u16; 256];
    let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if len <= 0 {
        return 1;
    }
    let title = String::from_utf16_lossy(&buf[..len as usize]);
    if title == "NetRouteGuardTrayMsgWnd" {
        let out_ptr = lparam as *mut HWND;
        *out_ptr = hwnd;
        return 0;
    }
    1
}

/// Find the main NetRouteGuard window handle (even when hidden to tray).
pub fn find_main_window() -> HWND {
    let mut target: HWND = std::ptr::null_mut();
    unsafe {
        EnumWindows(Some(enum_find_nrg_main), &mut target as *mut _ as isize);
    }
    target
}

/// Bring the already-running NetRouteGuard window to the foreground (including from tray).
pub fn focus_existing_window() {
    let mut tray_wnd: HWND = std::ptr::null_mut();
    unsafe {
        EnumWindows(Some(enum_find_nrg_tray), &mut tray_wnd as *mut _ as isize);
        if !tray_wnd.is_null() {
            let _ = PostMessageW(tray_wnd, WM_APP_NRG_SHOW, 0, 0);
        }
    }
    let target = find_main_window();
    if !target.is_null() {
        unsafe {
            ShowWindow(target, SW_SHOW);
            ShowWindow(target, SW_RESTORE);
            SetForegroundWindow(target);
        }
    }
}

pub const MUTEX_NAME: &str = r"Local\NetRouteGuard_SingleInstance_Mutex_v4";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutex_blocks_second_instance_and_releases_on_drop() {
        let name = r"Local\NetRouteGuard_UnitTest_Mutex_987654";
        let g1 = SingleInstanceGuard::acquire(name);
        assert!(g1.is_some());
        let g2 = SingleInstanceGuard::acquire(name);
        assert!(g2.is_none());
        drop(g1);
        let g3 = SingleInstanceGuard::acquire(name);
        assert!(g3.is_some());
    }
}
