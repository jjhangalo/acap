//! ACAP Desktop Core — Offline workstation backend, Argon2id + ChaCha20-Poly1305 encrypted
//! Ed25519 key vault, Administrator Mode role lock, and Tauri v2 IPC DTOs.

pub mod error;
pub mod service;
pub mod vault;

pub use acap_core::{
    CompanyContacts, CompanyLogo, CompanyProfile, DefaultQrStyle, DetectedPageQr,
    DocumentTemplate, FieldType, LegalIdentityView, OpticalReadabilityReport, PageDimensionsMm,
    PageSelection, QrAnchor, QrCaptionMode, QrPlacement, QrVisualStyle, SyncReport, SyncState,
    TemplateFieldDef, TrustDataReport, TrustFloor, VerificationResult, VerificationStatus,
};
pub use error::{DesktopError, DesktopIpcError, DesktopResult};
pub use service::{
    decode_base64_input, AdminStatusDto, ApplyTrustBundleResult, CborBudgetDto,
    DeclaredCompanyProfileDto, DesktopConfig, DesktopService, DesktopVerifyResponse,
    DetectPageQrsResponse, EstimateCborBudgetInput, ExportPrintInput, ExportPrintResult,
    MandateSummaryDto, OrganizationSummaryDto, PreviewQrStampInput, PreviewQrStampResponse,
    SaveTemplateResult, SignDocumentInput, SignDocumentResult, VerifyArtifactInput,
    WorkspaceStatusDto,
};
pub use vault::{
    sanitize_kid_filename, AdminSessionDto, Argon2Params, LocalKeyVault, VaultKeyEntry,
    ADMIN_AUTH_SCHEMA_VERSION, ADMIN_SESSION_TTL_MINUTES, DEFAULT_ARGON2_M_COST_KIB,
    DEFAULT_ARGON2_P_COST, DEFAULT_ARGON2_T_COST, VAULT_NONCE_LEN, VAULT_SALT_LEN,
    VAULT_SCHEMA_VERSION,
};
