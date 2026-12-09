//! Windows DLL injector and process/module discovery.

use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub enum InjectorError {
    DllNotFound(PathBuf),
    UnsupportedPlatform,
    Win32(&'static str, u32),
    NotLoaded { wait_result: u32, exit_code: u32 },
}

impl fmt::Display for InjectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DllNotFound(p) => write!(f, "Module.dll not found at {}", p.display()),
            Self::UnsupportedPlatform => write!(f, "DLL injection is only supported on Windows"),
            Self::Win32(op, code) => write!(f, "{op} failed (Win32 error {code})"),
            Self::NotLoaded {
                wait_result,
                exit_code,
            } => write!(
                f,
                "Module.dll did not load into RobloxPlayerBeta.exe (wait={wait_result}, exit=0x{exit_code:X})"
            ),
        }
    }
}

impl Error for InjectorError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactSource {
    Packaged,
    DevelopmentDebug,
    DevelopmentRelease
}
#[derive(Debug)]
pub struct BuildArtifact {
    pub path: PathBuf,
    pub source: ArtifactSource,
}

#[derive(Debug)]
pub enum DiscoveryError {
    NotFound {
        searched: Vec<PathBuf>,
    },
    ResolutionFailed {
        path: PathBuf,
        source: std::io::Error,
    },
    MissingConfiguration {
        field: &'static str,
    },
    Io(std::io::Error),
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            DiscoveryError::MissingConfiguration { field } => {
                write!(f, "Missing config field: {}", field)
            }
            DiscoveryError::ResolutionFailed { path, source } => {
                write!(f, "Resolution failed {}, {}", path.display(), source)
            }
            DiscoveryError::Io(error) => {
                write!(f, "Ran into an error: {}", error)
            }
            DiscoveryError::NotFound { searched } => {
                writeln!(f, "Artifact not found. Searched locations:")?;
                for s in searched {
                    writeln!(f, " - {}", s.display())?;
                }
                Ok(())
            }
        }
    }
}

impl Error for DiscoveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            DiscoveryError::Io(error) => Some(error),
            DiscoveryError::ResolutionFailed { source, .. } => {
                Some(source)
            }
            _ => None,
        }
    }
}

pub fn find_module_dll() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("indigo_module.dll"));
        candidates.push(dir.join("Module.dll"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("target").join("release").join("indigo_module.dll"));
        candidates.push(cwd.join("target").join("debug").join("indigo_module.dll"));
        candidates.push(
            cwd.join("apps")
                .join("module")
                .join("Module")
                .join("x64")
                .join("Release")
                .join("Module.dll"),
        );
        candidates.push(cwd.join("Module.dll"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

#[cfg(windows)]
pub fn find_roblox_pid() -> Option<u32> {
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const INVALID_HANDLE: isize = -1;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
        fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE {
            return None;
        }
        let mut entry: ProcessEntry32W = core::mem::zeroed();
        entry.dw_size = core::mem::size_of::<ProcessEntry32W>() as u32;

        let mut found = None;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .sz_exe_file
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.sz_exe_file.len());
                let name = String::from_utf16_lossy(&entry.sz_exe_file[..len]);
                if name.eq_ignore_ascii_case("RobloxPlayerBeta.exe") {
                    found = Some(entry.th32_process_id);
                    break;
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        found
    }
}

#[cfg(not(windows))]
pub fn find_roblox_pid() -> Option<u32> {
    None
}

#[cfg(windows)]
pub fn inject_dll(pid: u32, dll_path: &Path) -> Result<(), InjectorError> {
    if !dll_path.is_file() {
        return Err(InjectorError::DllNotFound(dll_path.to_path_buf()));
    }

    const PROCESS_ALL_INJECT: u32 = 0x0002 | 0x0400 | 0x0008 | 0x0020 | 0x0010;
    const MEM_COMMIT_RESERVE: u32 = 0x1000 | 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLastError() -> u32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn CloseHandle(handle: isize) -> i32;
        fn VirtualAllocEx(
            proc_handle: isize,
            addr: *const core::ffi::c_void,
            size: usize,
            alloc_type: u32,
            protect: u32,
        ) -> *mut core::ffi::c_void;
        fn VirtualFreeEx(
            proc_handle: isize,
            addr: *mut core::ffi::c_void,
            size: usize,
            free_type: u32,
        ) -> i32;
        fn WriteProcessMemory(
            proc_handle: isize,
            base: *mut core::ffi::c_void,
            buf: *const core::ffi::c_void,
            size: usize,
            written: *mut usize,
        ) -> i32;
        fn GetModuleHandleW(name: *const u16) -> isize;
        fn GetProcAddress(module: isize, name: *const u8) -> *const core::ffi::c_void;
        fn CreateRemoteThread(
            proc_handle: isize,
            attrs: *const core::ffi::c_void,
            stack_size: usize,
            start: *const core::ffi::c_void,
            param: *const core::ffi::c_void,
            flags: u32,
            tid: *mut u32,
        ) -> isize;
        fn WaitForSingleObject(handle: isize, ms: u32) -> u32;
        fn GetExitCodeThread(handle: isize, code: *mut u32) -> i32;
    }

    unsafe {
        let h_proc = OpenProcess(PROCESS_ALL_INJECT, 0, pid);
        if h_proc == 0 {
            return Err(InjectorError::Win32("OpenProcess", GetLastError()));
        }

        let wide: Vec<u16> = dll_path
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(core::iter::once(0))
            .collect();
        let byte_len = wide.len() * 2;

        let remote_mem = VirtualAllocEx(
            h_proc,
            core::ptr::null(),
            byte_len,
            MEM_COMMIT_RESERVE,
            PAGE_READWRITE,
        );
        if remote_mem.is_null() {
            let err = GetLastError();
            CloseHandle(h_proc);
            return Err(InjectorError::Win32("VirtualAllocEx", err));
        }

        let mut written = 0usize;
        if WriteProcessMemory(
            h_proc,
            remote_mem,
            wide.as_ptr().cast(),
            byte_len,
            &mut written,
        ) == 0
        {
            let err = GetLastError();
            VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
            CloseHandle(h_proc);
            return Err(InjectorError::Win32("WriteProcessMemory", err));
        }

        let k32_name: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        let h_k32 = GetModuleHandleW(k32_name.as_ptr());
        let load_lib = GetProcAddress(h_k32, b"LoadLibraryW\0".as_ptr());
        if load_lib.is_null() {
            VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
            CloseHandle(h_proc);
            return Err(InjectorError::Win32("GetProcAddress(LoadLibraryW)", 0));
        }

        let mut tid = 0u32;
        let h_thread = CreateRemoteThread(
            h_proc,
            core::ptr::null(),
            0,
            load_lib,
            remote_mem,
            0,
            &mut tid,
        );
        if h_thread == 0 {
            let err = GetLastError();
            VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
            CloseHandle(h_proc);
            return Err(InjectorError::Win32("CreateRemoteThread", err));
        }

        let wait_result = WaitForSingleObject(h_thread, 5000);
        let mut exit_code = 0u32;
        GetExitCodeThread(h_thread, &mut exit_code);

        CloseHandle(h_thread);
        VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
        CloseHandle(h_proc);

        if exit_code == 0 {
            return Err(InjectorError::NotLoaded {
                wait_result,
                exit_code,
            });
        }
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn inject_dll(_pid: u32, _dll_path: &Path) -> Result<(), InjectorError> {
    Err(InjectorError::UnsupportedPlatform)
}
