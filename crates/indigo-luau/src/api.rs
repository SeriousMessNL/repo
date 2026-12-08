//! Luau C-API function pointer table and Roblox extra-space layout.

use core::ffi::{c_char, c_double, c_int, c_longlong, c_void};
use std::sync::RwLock;

#[repr(C)]
pub struct LuaState {
    _opaque: [u8; 0],
}

pub type LuaCFunction = unsafe extern "C" fn(l: *mut LuaState) -> c_int;

#[repr(C)]
pub struct LuaLReg {
    pub name: *const c_char,
    pub func: Option<LuaCFunction>,
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LuaType {
    None = -1,
    Nil = 0,
    Boolean = 1,
    LightUserdata = 2,
    Number = 3,
    Vector = 4,
    String = 5,
    Table = 6,
    Function = 7,
    Userdata = 8,
    Thread = 9,
}

pub const LUA_REGISTRYINDEX: c_int = -1_001_000;
pub const LUA_GLOBALSINDEX: c_int = -1_001_001;
pub const LUA_MULTRET: c_int = -1;
pub const LUA_OK: c_int = 0;
pub const LUA_YIELD: c_int = 1;

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct RobloxExtraSpace {
    pub _pad0: [u8; 0x30],
    pub identity: i32,
    pub _pad1: [u8; 0x14],
    pub capabilities: usize,
}

#[derive(Default, Clone, Copy)]
pub struct LuauApi {
    pub lua_gettop: Option<unsafe extern "C" fn(*mut LuaState) -> c_int>,
    pub lua_settop: Option<unsafe extern "C" fn(*mut LuaState, c_int)>,
    pub lua_type: Option<unsafe extern "C" fn(*mut LuaState, c_int) -> c_int>,
    pub lua_tolstring:
        Option<unsafe extern "C" fn(*mut LuaState, c_int, *mut usize) -> *const c_char>,
    pub lua_pushnumber: Option<unsafe extern "C" fn(*mut LuaState, c_double)>,
    pub lua_pushinteger: Option<unsafe extern "C" fn(*mut LuaState, c_longlong)>,
    pub lua_pushboolean: Option<unsafe extern "C" fn(*mut LuaState, c_int)>,
    pub lua_pushnil: Option<unsafe extern "C" fn(*mut LuaState)>,
    pub lua_pushlstring:
        Option<unsafe extern "C" fn(*mut LuaState, *const c_char, usize) -> *const c_char>,
    pub lua_pushcclosure:
        Option<unsafe extern "C" fn(*mut LuaState, LuaCFunction, *const c_char, c_int)>,
    pub lua_touserdata: Option<unsafe extern "C" fn(*mut LuaState, c_int) -> *mut c_void>,
    pub lua_pcall: Option<unsafe extern "C" fn(*mut LuaState, c_int, c_int, c_int) -> c_int>,
}

static GLOBAL_API: RwLock<Option<LuauApi>> = RwLock::new(None);

pub fn set_global_api(api: LuauApi) {
    if let Ok(mut guard) = GLOBAL_API.write() {
        *guard = Some(api);
    }
}

pub fn get_global_api() -> Option<LuauApi> {
    GLOBAL_API.read().ok().and_then(|g| *g)
}
