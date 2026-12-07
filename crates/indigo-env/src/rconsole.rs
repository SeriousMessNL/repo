//! Win32 console allocation & title helper.

use std::sync::atomic::{AtomicBool, Ordering};

static CONSOLE_ALLOCATED: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
pub fn ensure_console() {
    if !CONSOLE_ALLOCATED.swap(true, Ordering::AcqRel) {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn AllocConsole() -> i32;
        }
        unsafe {
            AllocConsole();
        }
    }
}

#[cfg(not(windows))]
pub fn ensure_console() {
    CONSOLE_ALLOCATED.store(true, Ordering::Release);
}
