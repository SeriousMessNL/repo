//! Application errors shared by native commands and user interfaces.

use serde::{Deserialize, Serialize};
use std::fmt;


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Unavailable,
    InvalidInput,
    PermissionDenied,
    Timeout,
    Cancelled,
    ProtocolMismatch,
    Internal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorStage {
    Discovery,
    Connection,
    Initialization,
    Execution,
    Configuration,
    Shutdown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppError {
    pub code: ErrorCode,
    pub stage: ErrorStage,
    pub message: String,
    #[serde(default)]
    pub context: DiagnosticContext,
}

impl AppError {
    pub fn new(code: ErrorCode, stage: ErrorStage, message: impl Into<String>) -> Self {
        Self {
            code,
            stage,
            message: message.into(),
            context: DiagnosticContext::default(),
        }
    }

    pub fn with_context(mut self, context: DiagnosticContext) -> Self {
        self.context = context;
        self
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AppError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialized_error_preserves_classification_and_correlation() {
        let error = AppError::new(
            ErrorCode::Timeout,
            ErrorStage::Connection,
            "Runtime did not respond",
        )
        .with_context(DiagnosticContext {
            operation: Some("handshake".into()),
            instance_id: Some("runtime-1".into()),
            request_id: Some("request-1".into()),
        });
        let json = serde_json::to_value(&error).unwrap();
        assert_eq!(json["code"], "timeout");
        assert_eq!(json["stage"], "connection");
        assert_eq!(json["context"]["request_id"], "request-1");
        assert_eq!(serde_json::from_value::<AppError>(json).unwrap(), error);
    }
}
