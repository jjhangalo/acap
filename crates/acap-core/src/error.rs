//! Error types for the ACAP (`AuthorityEnvelope`) SDK.

use thiserror::Error;

/// Unified error type returned by all `acap-core` operations.
#[derive(Debug, Error)]
pub enum AcapError {
    /// Input document or artifact format is unsupported, malformed, or polyglot.
    #[error("invalid format: {0}")]
    InvalidFormat(String),

    /// Error reading, updating, extracting, or stamping a PDF document.
    #[error("PDF error: {0}")]
    Pdf(String),

    /// Error encoding or decoding a physical print QR payload or image.
    #[error("QR error: {0}")]
    Qr(String),

    /// Error packing or parsing an ISO/IEC 19566-5 JUMBF container.
    #[error("JUMBF error: {0}")]
    Jumbf(String),

    /// Error during deterministic CBOR encoding or decoding.
    #[error("CBOR error: {0}")]
    Cbor(String),

    /// Cryptographic key, signature, or COSE_Sign1 validation failure.
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// `critical_fields` exceeded the strict v1.4/v1.5 CBOR capacity limit for QR printing.
    #[error("critical_fields CBOR size ({actual} bytes) exceeds maximum allowed ({max} bytes)")]
    CriticalFieldsTooLarge { actual: usize, max: usize },

    /// Local trust bundle has exceeded the signing freshness limit (> 365 days; v1.0 §4.3).
    #[error("trust bundle is {age_days} days old and blocked for signing until reinstalled")]
    TrustBundleExpiredForSigning { age_days: i64 },

    /// Local anti-rollback floor rejected a downgraded or older trust bundle.
    #[error(
        "trust bundle rollback rejected: bundle (sequence={bundle_seq}, issued_at={bundle_issued_at}) is older than persisted floor (max_sequence={floor_seq}, max_issued_at={floor_issued_at})"
    )]
    TrustBundleRollbackRejected {
        bundle_seq: u64,
        bundle_issued_at: String,
        floor_seq: u64,
        floor_issued_at: String,
    },

    /// Active clock governance detected a system clock anomaly; exact expected time is intentionally omitted (v1.3 §4.3).
    #[error("system date/time alteration detected; please correct the system clock before signing")]
    ClockAnomalyBlocked,

    /// Corporate mandate is structurally invalid, expired, revoked, or fails org root verification.
    #[error("invalid mandate: {0}")]
    InvalidMandate(String),

    /// Append-only generation store or mandate repository error.
    #[error("store error: {0}")]
    Store(String),

    /// Underlying filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `acap-core`.
pub type Result<T> = std::result::Result<T, AcapError>;
