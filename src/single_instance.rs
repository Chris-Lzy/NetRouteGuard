use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowTextW, IsIconic, IsWindowVisible, SetForegroundWindow, ShowWindow,
    SW_RESTORE,
};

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
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { CloseHandle(self.handle) };
        }
    }
}

unsafe extern "system" fn enum_find_nrg(
    hwnd: windows_sys::Win32::Foundation::HWND,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::BOOL {
    if IsWindowVisible(hwnd) == 0 && IsIconic(hwnd) == 0 {
        return 1;
    }
    let mut buf = [0u16; 256];
    let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if len <= 0 {
        return 1;
    }
    let title = String::from_utf16_lossy(&buf[..len as usize]);
    if title.starts_with("NetRouteGuard") {
        let out_ptr = lparam as *mut windows_sys::Win32::Foundation::HWND;
        *out_ptr = hwnd;
        return 0;
    }
    1
}

/// Bring the already-running NetRouteGuard window to the foreground.
pub fn focus_existing_window() {
    let mut target: windows_sys::Win32::Foundation::HWND = std::ptr::null_mut();
    unsafe {
        EnumWindows(Some(enum_find_nrg), &mut target as *mut _ as isize);
        if !target.is_null() {
            ShowWindow(target, SW_RESTORE);
            SetForegroundWindow(target);
        }
    }
}

pub const MUTEX_NAME: &str = r"Local\NetRouteGuard_SingleInstance_Mutex_v3";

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
