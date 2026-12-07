//! x86_64 14-byte absolute inline detour (`FF 25 00 00 00 00 [8-byte VA]`).

pub const JMP_SIZE: usize = 14;

/// # Safety
/// `from` must point to at least 14 bytes of valid code in the current process.
#[cfg(windows)]
pub unsafe fn write_abs_jmp(from: usize, to: usize) {
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualProtect(
            lp_address: *mut core::ffi::c_void,
            dw_size: usize,
            fl_new_protect: u32,
            lpfl_old_protect: *mut u32,
        ) -> i32;
    }

    let mut jmp = [0u8; JMP_SIZE];
    jmp[0] = 0xFF;
    jmp[1] = 0x25;
    jmp[6..14].copy_from_slice(&to.to_le_bytes());

    let mut old_protect = 0u32;
    unsafe {
        VirtualProtect(
            from as *mut core::ffi::c_void,
            JMP_SIZE,
            PAGE_EXECUTE_READWRITE,
            &mut old_protect,
        );
        core::ptr::copy_nonoverlapping(jmp.as_ptr(), from as *mut u8, JMP_SIZE);
        VirtualProtect(
            from as *mut core::ffi::c_void,
            JMP_SIZE,
            old_protect,
            &mut old_protect,
        );
    }
}

#[cfg(not(windows))]
pub unsafe fn write_abs_jmp(_from: usize, _to: usize) {}

/// # Safety
/// `target` and `hook` must be valid code addresses.
#[cfg(windows)]
pub unsafe fn install_detour(target: usize, hook: usize) -> usize {
    if target == 0 || hook == 0 {
        return 0;
    }

    const MEM_COMMIT_RESERVE: u32 = 0x1000 | 0x2000;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(
            lp_address: *const core::ffi::c_void,
            dw_size: usize,
            fl_allocation_type: u32,
            fl_protect: u32,
        ) -> *mut core::ffi::c_void;
    }

    unsafe {
        let tramp = VirtualAlloc(
            core::ptr::null(),
            64,
            MEM_COMMIT_RESERVE,
            PAGE_EXECUTE_READWRITE,
        ) as *mut u8;
        if tramp.is_null() {
            return 0;
        }
        core::ptr::copy_nonoverlapping(target as *const u8, tramp, JMP_SIZE);
        write_abs_jmp((tramp as usize) + JMP_SIZE, target + JMP_SIZE);
        write_abs_jmp(target, hook);
        tramp as usize
    }
}

#[cfg(not(windows))]
pub unsafe fn install_detour(_target: usize, _hook: usize) -> usize {
    0
}
