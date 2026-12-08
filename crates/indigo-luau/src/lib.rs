//! Luau VM FFI table, x64 inline detouring, bytecode wire encoding,
//! closure/metatable hooking, and Roblox script/signal/reflection bridges.

pub mod api;
pub mod bytecode;
pub mod detour;
pub mod hooks;
pub mod reflection;

pub use api::{
    LUA_GLOBALSINDEX, LUA_MULTRET, LUA_OK, LUA_REGISTRYINDEX, LuaState, LuaType, LuauApi,
};
pub use bytecode::encode_wire_opcodes;
pub use detour::{JMP_SIZE, install_detour, write_abs_jmp};
pub use hooks::{ClosureTracker, is_blocked_roblox_method};
