//! AuthorityEnvelope (ACAP) pure-Rust offline document signing and verification SDK.
//!
//! Exposes a zero-UI, 100% offline SDK implementing specifications v1.0 through v1.5:
//! - Deterministic CBOR (RFC 8949 §4.2) and fixed-algorithm Ed25519 `COSE_Sign1` (RFC 9052)
//! - ISO/IEC 19566-5 JUMBF container packing (`[mandate_cose, attestation_cose, print_cose]`)
//! - PDF incremental-update hard binding with exhaustive byte-range coverage & print stamping
//! - EU-DCC-style `AC1:` Base45 + zlib + QR Level H optical print pipeline & Crockford Base32 short codes
//! - Active clock governance (`±300s` drift tolerance) and asymmetric trust bundle staleness
//! - Append-only content-addressed LAN `GenerationStore` and local `MandateRepository`

pub mod clock;
pub mod compliance;
pub mod crypto;
pub mod error;
pub mod jumbf;
pub mod model;
pub mod pdf;
pub mod qr;
pub mod store;

pub use clock::{ClockProvider, FixedClock, SystemClock};
pub use compliance::{
    export_print_code, inspect, sign, stamp_pdf_for_print, verify, verify_digital,
    verify_printed_image, SignOutput, SignRequest, VerifyRequest,
};
pub use crypto::{
    sign_mandate, sign_trust_bundle, verify_mandate, verify_trust_bundle, Keypair,
};
pub use error::{AcapError, Result};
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
pub use store::{
    GenerationStore, MandateRepository, StoreResolution, SyncReport, SyncState, TrustFloor,
    TrustFloorStore,
};
