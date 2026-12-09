use crate::error::AppError;
use serde::{Deserialize, Serialize};

// identity reported
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeIdentity {
    // runtime lifetime
    pub instance_id: String,
    pub process_id: u32,
    pub version: String,
}

// snapshot of one session
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SessionState {
    #[default]
    Disconnected,
    Connecting,
    Initializing {
    // identity might be unknown during handshake
        runtime: Option<RuntimeIdentity>,
    },
    Ready {
        runtime: RuntimeIdentity,
    },
    Failed {
        error: AppError,
    },
    Stopping {
        runtime: Option<RuntimeIdentity>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ready_snapshot_requires_identity() {
        assert!(serde_json::from_value::<SessionState>(json!({"state": "ready"})).is_err());
        assert!(
            serde_json::from_value::<SessionState>(json!({"state": "ready", "runtime": null}))
                .is_err()
        );
    }

    #[test]
    fn ready_snapshot_preserves_runtime_identity() {
        let json = json!({
            "state": "ready",
            "runtime": {
                "instance_id": "runtime-1",
                "process_id": 42,
                "version": "0.1.0"
            }
        });
        let state: SessionState = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(state).unwrap(), json);
    }

    #[test]
    fn failed_snapshot_requires_a_structured_error() {
        assert!(serde_json::from_value::<SessionState>(json!({"state": "failed"})).is_err());
        assert!(
            serde_json::from_value::<SessionState>(
                json!({"state": "failed", "error": "something failed"})
            )
            .is_err()
        );
    }
}
