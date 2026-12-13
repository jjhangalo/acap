//! AuthorityEnvelope (ACAP) pure-Rust offline document signing and verification SDK.
//!
//! Exposes a zero-UI, 100% offline SDK implementing specifications v1.0 through v1.6:
//! - Deterministic CBOR (RFC 8949 §4.2) and fixed-algorithm Ed25519 `COSE_Sign1` (RFC 9052)
//! - ISO/IEC 19566-5 JUMBF container packing (`[mandate_cose, attestation_cose, print_cose]`)
//! - PDF incremental-update hard binding with exhaustive byte-range coverage, free-placement
//!   print stamping, and Angolan AGT fiscal QR coexistence
//! - EU-DCC-style `AC1:` Base45 + zlib + QR Level H optical print pipeline with optional center
//!   company logo, 2-stage Pre-Flight Optical Readability Guard, and Crockford Base32 short codes
//! - Active clock governance (`±300s` drift tolerance), persistent anti-rollback `TrustFloor`,
//!   and asymmetric trust bundle staleness
//! - Append-only content-addressed LAN `GenerationStore` (records, templates, company profile),
//!   pluggable `GenerationStoreBackend` (SQL/S3), and local `MandateRepository`
//! - Commercial SDK licensing (`license.acap`) with strict asymmetric degradation and hot-reloadable
//!   `AcapSdkContext` / `TrustBundleCache` / `TrustBundleTransport`

pub mod clock;
pub mod compliance;
pub mod crypto;
pub mod error;
pub mod jumbf;
pub mod license;
pub mod model;
pub mod pdf;
pub mod qr;
pub mod sdk_context;
pub mod store;
pub mod template;

pub use clock::{ClockProvider, FixedClock, SystemClock};
pub use compliance::{
    export_print_code, export_print_code_with_style, inspect, sign, stamp_pdf_for_print,
    stamp_pdf_for_print_with_options, verify, verify_digital, verify_printed_image, SignOutput,
    SignRequest, VerifyRequest,
};
pub use crypto::{
    sign_mandate, sign_trust_bundle, verify_mandate, verify_trust_bundle, Keypair,
};
pub use error::{AcapError, Result};
pub use license::{
    inspect_sdk_license_unverified, sign_sdk_license, validate_license_for_signing,
    verify_sdk_license, LicenseMode, SdkLicensePayload, LICENSE_EXPIRY_WARNING_DAYS,
    SDK_LICENSE_VERSION, VALID_LICENSE_TIERS,
};
pub use model::{
    Advisory, AdvisorySeverity, AuditTrail, AuthorSignatureCheck, ByteRegion, ClockStatus,
    CorporateAuthorityCheck, DocumentInfo, EnvelopeBundle, FileAttestationPayload,
    FormatConsistencyCheck, GenerationRecord, IntegrityCheck, MandateComplianceCheck,
    MandatePayload, OrganizationRecord, PrintChannel, PrintProjectionPayload, RawEnvelopeBundle,
    StalenessTier, TrustBundlePayload, TrustDataReport, VerificationChecks, VerificationResult,
    VerificationSource, VerificationStatus, ENGINE_VERSION, MAX_CRITICAL_FIELDS_CBOR_BYTES,
    PROTOCOL_VERSION,
};
pub use pdf::{
    create_sample_invoice_pdf_with_agt_qr, create_sample_pdf, detect_existing_page_qrs,
    extract_agt_portal_url, stamp_pdf_with_options, DetectedPageQr, PageSelection,
    PrintStampCaption, QrAnchor, QrPlacement, StampPdfOptions, DEFAULT_ANCHOR_MARGIN_MM,
    PT_PER_MM, QR_COLLISION_MARGIN_MM,
};
pub use qr::{
    decode_all_qr_texts_from_image, encode_print_qr_with_style, format_short_code,
    normalize_and_validate_company_logo, OpticalReadabilityReport, QrCaptionMode, QrPrintArtifact,
    QrVisualStyle, MAX_COMPANY_LOGO_PNG_BYTES, MAX_LOGO_AREA_RATIO, MIN_MODULE_SIZE_MM,
    RECOMMENDED_LOGO_AREA_RATIO, RECOMMENDED_MODULE_SIZE_MM,
};
pub use sdk_context::{
    AcapSdkContext, LoadedLicense, LoadedTrustBundle, SdkSignParams, TrustBundleCache,
    TrustBundleTransport,
};
pub use store::{
    resolve_print_projection_from_backend, GenerationStore, GenerationStoreBackend,
    MandateRepository, StoreResolution, SyncReport, SyncState, TrustFloor, TrustFloorStore,
};
pub use template::{
    CompanyContacts, CompanyLogo, CompanyProfile, DefaultQrStyle, DocumentTemplate, FieldType,
    LegalIdentityView, PageDimensionsMm, TemplateFieldDef, COMPANY_PROFILE_SCHEMA_VERSION,
    DOCUMENT_TEMPLATE_SCHEMA_VERSION,
};
