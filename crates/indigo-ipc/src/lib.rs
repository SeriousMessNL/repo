//! Indigo IPC server/client, session token management, settings persistence,
//! and Windows DLL injector.

pub mod injector;
pub mod protocol;
pub mod settings;

pub use injector::{InjectorError, find_module_dll, find_roblox_pid, inject_dll};
pub use protocol::{
    CFG_PREFIX, EXEC_PORT, MAX_PAYLOAD_BYTES, OUTPUT_PORT, OutputBroadcaster, OutputLine,
    TOKEN_LEN, Token, constant_time_eq, escape_output_line, generate_and_write_token,
    read_token_file, send_config, send_payload, spawn_exec_server, spawn_output_server,
    stream_output, unescape_output_line,
};
pub use settings::{IndigoSettings, indigo_dir, settings_path, token_path, workspace_dir};
