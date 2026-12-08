//! Diagnostic file logger (`Logs.log`).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

pub struct LogFile {
    file: Mutex<Option<File>>,
}

impl LogFile {
    pub const fn new() -> Self {
        Self {
            file: Mutex::new(None),
        }
    }

    pub fn init(&self, path: PathBuf) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(f) = OpenOptions::new().create(true).append(true).open(path)
            && let Ok(mut guard) = self.file.lock()
        {
            *guard = Some(f);
        }
    }

    pub fn log(&self, tag: &str, msg: &str) {
        if let Ok(mut guard) = self.file.lock()
            && let Some(f) = guard.as_mut()
        {
            let _ = writeln!(f, "[{tag}] {msg}");
        }
    }
}
