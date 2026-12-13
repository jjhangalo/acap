//! Typed error definitions and serializable Tauri IPC error payloads for `acap-desktop-core`.

use acap_core::AcapError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

/// Serializable structured error payload returned across Tauri v2 IPC commands.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DesktopIpcError {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// Unified error type for `acap-desktop-core` vault and service operations.
#[derive(Debug, Error)]
pub enum DesktopError {
    /// Underlying `acap-core` cryptographic, PDF, QR, template, store, or trust error.
    #[error(transparent)]
    Core(#[from] AcapError),

    /// Filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Invalid user/IPC input (e.g., malformed base64, empty field, short passphrase).
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Required workspace prerequisite (e.g., `hangalo.pub`, `.acap-tb`, or `local_org_id`) is not configured yet.
    #[error("workspace not configured: {0}")]
    NotConfigured(String),

    /// Requested entity (mandate, template, company profile) was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Requested author key identifier was not found in the local encrypted vault.
    #[error("vault key '{0}' not found")]
    VaultKeyNotFound(String),

    /// Attempted to seal a key under a `kid` that already exists in the local vault.
    #[error("vault key '{0}' already exists")]
    VaultKeyAlreadyExists(String),

    /// Vault decryption failed due to wrong passphrase, AAD mismatch, or tampered ciphertext.
    #[error("failed to unlock vault key: invalid passphrase or tampered vault file")]
    VaultDecryptFailed,

    /// General local key vault failure (corrupted vault metadata, KDF failure, etc.).
    #[error("vault error: {0}")]
    Vault(String),

    /// Admin mode has not been configured yet (`admin_auth.json` missing).
    #[error("administrator passphrase is not configured")]
    AdminNotConfigured,

    /// Admin passphrase is already configured and cannot be overwritten without authorization.
    #[error("administrator passphrase is already configured")]
    AdminAlreadyConfigured,

    /// Supplied administrator passphrase did not match.
    #[error("invalid administrator passphrase")]
    AdminInvalidPassphrase,

    /// Admin-only operation attempted without a valid, active unlocked administrator session token.
    #[error("administrator mode is locked; unlock with administrator passphrase to perform this action")]
    AdminLocked,
}

impl DesktopError {
    /// Converts this error into a structured [`DesktopIpcError`] preserving typed metadata
    /// such as `recommended_size_mm`, `existing_bbox_mm`, and `TrustBundleRollbackRejected` fields.
    pub fn to_ipc_error(&self) -> DesktopIpcError {
        match self {
            DesktopError::Core(core_err) => match core_err {
                AcapError::QrModuleTooSmall {
                    actual_mm,
                    min_mm,
                    recommended_size_mm,
                } => DesktopIpcError {
                    code: "QR_MODULE_TOO_SMALL".into(),
                    message: core_err.to_string(),
                    details: Some(json!({
                        "actual_mm": actual_mm,
                        "min_mm": min_mm,
                        "recommended_size_mm": recommended_size_mm,
                    })),
                },
                AcapError::QrLogoAreaTooLarge { ratio, max } => DesktopIpcError {
                    code: "QR_LOGO_AREA_TOO_LARGE".into(),
                    message: core_err.to_string(),
                    details: Some(json!({
                        "ratio": ratio,
                        "max": max,
                    })),
                },
                AcapError::QrPreFlightUnreadable { reason } => DesktopIpcError {
                    code: "QR_PREFLIGHT_UNREADABLE".into(),
                    message: core_err.to_string(),
                    details: Some(json!({ "reason": reason })),
                },
                AcapError::QrCollisionWithExistingCode {
                    page,
                    existing_bbox_mm,
                } => DesktopIpcError {
                    code: "QR_COLLISION_WITH_EXISTING_CODE".into(),
                    message: core_err.to_string(),
                    details: Some(json!({
                        "page": page,
                        "existing_bbox_mm": existing_bbox_mm,
                    })),
                },
                AcapError::TrustBundleRollbackRejected {
                    bundle_seq,
                    bundle_issued_at,
                    floor_seq,
                    floor_issued_at,
                } => DesktopIpcError {
                    code: "TRUST_BUNDLE_ROLLBACK_REJECTED".into(),
                    message: core_err.to_string(),
                    details: Some(json!({
                        "bundle_seq": bundle_seq,
                        "bundle_issued_at": bundle_issued_at,
                        "floor_seq": floor_seq,
                        "floor_issued_at": floor_issued_at,
                    })),
                },
                AcapError::TrustBundleExpiredForSigning { age_days } => DesktopIpcError {
                    code: "TRUST_BUNDLE_EXPIRED_FOR_SIGNING".into(),
                    message: core_err.to_string(),
                    details: Some(json!({ "age_days": age_days })),
                },
                AcapError::ClockAnomalyBlocked => DesktopIpcError {
                    code: "CLOCK_ANOMALY_BLOCKED".into(),
                    message: core_err.to_string(),
                    details: None,
                },
                AcapError::CriticalFieldsTooLarge { actual, max } => DesktopIpcError {
                    code: "CRITICAL_FIELDS_TOO_LARGE".into(),
                    message: core_err.to_string(),
                    details: Some(json!({
                        "actual": actual,
                        "max": max,
                    })),
                },
                AcapError::TemplateValidation(_) => DesktopIpcError {
                    code: "TEMPLATE_VALIDATION".into(),
                    message: core_err.to_string(),
                    details: None,
                },
                AcapError::InvalidMandate(_) => DesktopIpcError {
                    code: "INVALID_MANDATE".into(),
                    message: core_err.to_string(),
                    details: None,
                },
                other => DesktopIpcError {
                    code: "CORE_ERROR".into(),
                    message: other.to_string(),
                    details: None,
                },
            },
            DesktopError::Io(e) => DesktopIpcError {
                code: "IO_ERROR".into(),
                message: e.to_string(),
                details: None,
            },
            DesktopError::InvalidInput(msg) => DesktopIpcError {
                code: "INVALID_INPUT".into(),
                message: msg.clone(),
                details: None,
            },
            DesktopError::NotConfigured(msg) => DesktopIpcError {
                code: "NOT_CONFIGURED".into(),
                message: msg.clone(),
                details: None,
            },
            DesktopError::NotFound(msg) => DesktopIpcError {
                code: "NOT_FOUND".into(),
                message: msg.clone(),
                details: None,
            },
            DesktopError::VaultKeyNotFound(_) => DesktopIpcError {
                code: "VAULT_KEY_NOT_FOUND".into(),
                message: self.to_string(),
                details: None,
            },
            DesktopError::VaultKeyAlreadyExists(_) => DesktopIpcError {
                code: "VAULT_KEY_ALREADY_EXISTS".into(),
                message: self.to_string(),
                details: None,
            },
            DesktopError::VaultDecryptFailed => DesktopIpcError {
                code: "VAULT_DECRYPT_FAILED".into(),
                message: self.to_string(),
                details: None,
            },
            DesktopError::Vault(msg) => DesktopIpcError {
                code: "VAULT_ERROR".into(),
                message: msg.clone(),
                details: None,
            },
            DesktopError::AdminNotConfigured => DesktopIpcError {
                code: "ADMIN_NOT_CONFIGURED".into(),
                message: self.to_string(),
                details: None,
            },
            DesktopError::AdminAlreadyConfigured => DesktopIpcError {
                code: "ADMIN_ALREADY_CONFIGURED".into(),
                message: self.to_string(),
                details: None,
            },
            DesktopError::AdminInvalidPassphrase => DesktopIpcError {
                code: "ADMIN_INVALID_PASSPHRASE".into(),
                message: self.to_string(),
                details: None,
            },
            DesktopError::AdminLocked => DesktopIpcError {
                code: "ADMIN_LOCKED".into(),
                message: self.to_string(),
                details: None,
            },
        }
    }
}

impl From<DesktopError> for DesktopIpcError {
    fn from(err: DesktopError) -> Self {
        err.to_ipc_error()
    }
}

/// Convenience `Result` alias for `acap-desktop-core`.
pub type DesktopResult<T> = std::result::Result<T, DesktopError>;
