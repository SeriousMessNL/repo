//! Injectable x64 module (`indigo_module.dll`) and runtime entrypoint.

use indigo_env::raknet;
use indigo_ipc::protocol::{
    CFG_PREFIX, OutputBroadcaster, generate_and_write_token, spawn_exec_server, spawn_output_server,
};
use indigo_ipc::settings::{IndigoSettings, indigo_dir, workspace_dir};
use indigo_offsets::ClientBuild;
use indigo_renderer::LogFile;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

static LOG: LogFile = LogFile::new();
static INITIALIZED: AtomicBool = AtomicBool::new(false);
static EXEC_QUEUE: OnceLock<Mutex<VecDeque<String>>> = OnceLock::new();
static OUTPUT_BROADCASTER: OnceLock<OutputBroadcaster> = OnceLock::new();

fn exec_queue() -> &'static Mutex<VecDeque<String>> {
    EXEC_QUEUE.get_or_init(|| Mutex::new(VecDeque::new()))
}

pub fn broadcaster() -> &'static OutputBroadcaster {
    OUTPUT_BROADCASTER.get_or_init(OutputBroadcaster::default)
}

pub fn enqueue_script(script: String) {
    if let Ok(mut q) = exec_queue().lock() {
        q.push_back(script);
    }
}

pub fn pop_script() -> Option<String> {
    exec_queue().lock().ok().and_then(|mut q| q.pop_front())
}

pub fn initialize_module() {
    if INITIALIZED.swap(true, Ordering::AcqRel) {
        return;
    }

    let dir = indigo_dir();
    LOG.init(dir.join("Logs.log"));
    LOG.log(
        "Module",
        &format!(
            "indigo-module started; pid={} target={}",
            std::process::id(),
            ClientBuild::A6BE.version
        ),
    );

    let _ = std::fs::create_dir_all(workspace_dir());

    let settings = IndigoSettings::load();
    raknet::set_enabled(settings.rak_net_enabled);

    let Ok(token) = generate_and_write_token() else {
        LOG.log("Communication", "Failed to generate port.token");
        return;
    };

    if let Err(e) = spawn_output_server(token, broadcaster().clone()) {
        LOG.log(
            "Communication",
            &format!("Failed to start ouput server: {e}"),
        );
        return;
    }
    if let Err(e) = spawn_exec_server(token, |payload| {
        if let Some(cmd) = payload.strip_prefix(CFG_PREFIX) {
            match cmd {
                "raknet=1" => raknet::set_enabled(true),
                "raknet=0" => raknet::set_enabled(false),
                _ => {}
            }
        } else {
            enqueue_script(payload);
        }
    })  {
        LOG.log(
            "Communication",
            &format!(
                "Failed to start execution server: {e}; \
                output server is running, but initialization is incomplete"
            ),
        );
        return;
    }
    LOG.log(
        "Communication",
        "Listening on 127.0.0.1:6969 and 127.0.0.1:6970"
    );


    // let _ = spawn_output_server(token, broadcaster().clone());
    // let _ = spawn_exec_server(token, |payload| {
    //     if let Some(cmd) = payload.strip_prefix(CFG_PREFIX) {
    //         match cmd {
    //             "raknet=1" => raknet::set_enabled(true),
    //             "raknet=0" => raknet::set_enabled(false),
    //             _ => {}
    //         }
    //     } else {
    //         enqueue_script(payload);
    //     }
    // });

    LOG.log(
        "Communication",
        "Listening on 127.0.0.1:6969 and 127.0.0.1:6970",
    );
}

#[cfg(windows)]
const DLL_PROCESS_ATTACH: u32 = 1;

#[cfg(windows)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
    _hinst_dll: *mut core::ffi::c_void,
    fdw_reason: u32,
    _lpv_reserved: *mut core::ffi::c_void,
) -> i32 {
    if fdw_reason == DLL_PROCESS_ATTACH {
        std::thread::spawn(initialize_module);
    }
    1
}
