pub mod error;
pub mod session;

pub use error::{AppError, DiagnosticContext, ErrorCode, ErrorStage};
pub use session::{RuntimeIdentity, SessionState};

pub use indigo_ipc as ipc;
pub use indigo_offsets as offsets;

/// Build the greeting shared by application interfaces.
pub fn greet(name: &str) -> String {
    format!("Hello, {}! You've been greeted from Rust!", name)
}
