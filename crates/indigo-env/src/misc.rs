//! Miscellaneous executor functions (`identifyexecutor`, `queue_on_teleport`).

use std::sync::Mutex;

pub const EXECUTOR_NAME: &str = "Indigo";
pub const EXECUTOR_VERSION: &str = "0.1.0";

static TELEPORT_QUEUE: Mutex<Vec<String>> = Mutex::new(Vec::new());

pub fn identify_executor() -> (&'static str, &'static str) {
    (EXECUTOR_NAME, EXECUTOR_VERSION)
}

pub fn queue_on_teleport(script: String) {
    if !script.is_empty()
        && let Ok(mut q) = TELEPORT_QUEUE.lock()
    {
        q.push(script);
    }
}

pub fn drain_teleport_queue() -> Vec<String> {
    if let Ok(mut q) = TELEPORT_QUEUE.lock() {
        core::mem::take(&mut *q)
    } else {
        Vec::new()
    }
}
