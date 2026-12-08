//! Client offset tables (`a6be0dc9d0dd480e` and `4ea8e85481e34f46`) and rebase helpers.

use std::sync::OnceLock;

pub const MAX_CAPABILITIES: usize = 0xEFFFFFFFFFFFFFFF_u64 as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientBuild {
    pub version: &'static str,
    pub luau_offsets_from_image: bool,
    pub engine_offsets_resolved: bool,
}

impl ClientBuild {
    pub const A6BE: Self = Self {
        version: "version-a6be0dc9d0dd480e",
        luau_offsets_from_image: false,
        engine_offsets_resolved: true,
    };

    pub const EA48: Self = Self {
        version: "version-4ea8e85481e34f46",
        luau_offsets_from_image: true,
        engine_offsets_resolved: false,
    };
}

#[cfg(windows)]
pub fn main_module_base() -> usize {
    static BASE: OnceLock<usize> = OnceLock::new();
    *BASE.get_or_init(|| unsafe { GetModuleHandleA(core::ptr::null()) })
}


#[cfg(not(windows))]
pub fn main_module_base() -> usize {
    0
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleA(lp_module_name: *const u8) -> usize;
}

#[inline]
pub fn rebase(rva: usize) -> usize {
    if rva == 0 {
        0
    } else {
        main_module_base().wrapping_add(rva)
    }
}

pub struct ClientOffsets;

impl ClientOffsets {
    pub const PRINT: usize = 0x1C98240;
    pub const RAW_SCHEDULER: usize = 0x8F17A58;
    pub const OPCODE_LOOKUP_TABLE: usize = 0x740D660;
    pub const APPDATA_INFO_STATE: usize = 0x380;
    pub const APPDATA_INFO: usize = 0x14496B0;
    pub const SINGLE_SURFACE_APP: usize = 0x831C798;
    pub const LUA_VM_LOAD: usize = 0x1EDC3F0;
    pub const TASK_DEFER: usize = 0x2074380;
    pub const SCRIPT_CONTEXT_RESUME: usize = 0x1FB64A0;
    pub const GET_SCRIPT_VM_STATE: usize = 0x1EE7C00;
    pub const CONNECTION_DISCONNECT: usize = 0x1EAF6E0;
    pub const OPCODE_WIRE_MULTIPLIER: u8 = 227;
}

pub mod roblox_thread {
    pub const IDENTITY_PTR: usize = 0x861C4E8;
    pub const GET_TLS_POINTER: usize = 0x8840;
    pub const GET_CAPABILITIES: usize = 0x1CD6E90;
    pub const IDENTITY_STRUCT_IDENTITY: usize = 0x0;
    pub const IDENTITY_STRUCT_CAPABILITIES: usize = 0x28;
}

pub mod jobs {
    pub const START: usize = 0xC8;
    pub const END: usize = 0xD0;
    pub const SCRIPT_CONTEXT: usize = 0x1C0;
    pub const JOB_NAME: usize = 0x18;
}

pub mod data_model {
    pub const CHILDREN: usize = 0x70;
    pub const PLACE_ID: usize = 0x1A0;
    pub const FAKE_DATA_MODEL_TO_DATA_MODEL: usize = 0x1F8;
    pub const FAKE_DATA_MODEL_POINTER: usize = 0x8F87688;
}

pub mod raknet {
    pub const PEER_VTABLE: usize = 0x71BC600;
    pub const VTABLE_SLOT_COUNT: usize = 123;
    pub const SEND_SLOT: usize = 20;
    pub const JOB_TO_PEER_OFF: usize = 0x1E0;
    pub const JOB_NAME_SEND: &str = "Net Peer Send";
    pub const JOB_NAME_RECV: &str = "Net PacketReceive";
}
