use indigo_core::ipc::{
    IndigoSettings, find_module_dll, find_roblox_pid, inject_dll, read_token_file, send_config,
    send_payload,
};
use std::net::TcpStream;
use std::time::Duration;

#[tauri::command]
fn greet(name: &str) -> String {
    indigo_core::greet(name)
}

#[tauri::command]
fn check_connection() -> bool {
    if read_token_file().is_err() {
        return false;
    }
    TcpStream::connect_timeout(
        &"127.0.0.1:6969".parse().unwrap(),
        Duration::from_millis(250),
    )
    .is_ok()
}

#[tauri::command]
fn attach_roblox() -> Result<String, String> {
    if check_connection() {
        return Ok("Already attached to Roblox".to_string());
    }
    let pid = find_roblox_pid().ok_or_else(|| "RobloxPlayerBeta.exe is not running".to_string())?;
    let dll =
        find_module_dll().ok_or_else(|| "Module.dll / indigo_module.dll not found".to_string())?;
    inject_dll(pid, &dll).map_err(|e| e.to_string())?;
    Ok(format!("Attached to Roblox (PID {pid})"))
}

#[tauri::command]
fn execute_script(script: String) -> Result<(), String> {
    send_payload(&script).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_settings() -> IndigoSettings {
    IndigoSettings::load()
}

#[tauri::command]
fn save_settings(settings: IndigoSettings) -> Result<(), String> {
    settings.save().map_err(|e| e.to_string())?;
    let _ = send_config("raknet", settings.rak_net_enabled);
    let _ = send_config("redirect_output", settings.redirect_output);
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            greet,
            check_connection,
            attach_roblox,
            execute_script,
            get_settings,
            save_settings
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
