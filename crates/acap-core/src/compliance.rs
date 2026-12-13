//! Unified ACAP Compliance Engine: signing, print export/stamping, inspection, and verification
//! across digital PDF envelopes (v1.0) and printed QR captures (v1.2 through v1.6).

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, SecondsFormat, Utc};

use crate::clock::{self, ClockProvider, CLOCK_DRIFT_TOLERANCE_SECS};
use crate::crypto::{
    decode_print_projection_cbor, encode_and_validate_critical_fields,
    encode_print_projection_cbor, from_cbor, inspect_mandate_unverified,
    inspect_trust_bundle_unverified, peek_cose_sign1, sha256, sign_cose_sign1,
    to_deterministic_cbor, verify_cose_sign1, verify_mandate, verify_trust_bundle, Keypair,
};
use crate::error::{AcapError, Result};
use crate::jumbf;
use crate::license;
use crate::model::{
    Advisory, AdvisorySeverity, AuditTrail, AuthorSignatureCheck, ClockStatus,
    CorporateAuthorityCheck, DocumentInfo, EnvelopeBundle, FileAttestationPayload,
    FormatConsistencyCheck, GenerationRecord, IntegrityCheck, MandateComplianceCheck,
    MandatePayload, PrintChannel, PrintProjectionPayload, RawEnvelopeBundle, StalenessTier,
    TrustBundlePayload, TrustDataReport, VerificationChecks, VerificationResult,
    VerificationSource, VerificationStatus, ENGINE_VERSION, PROTOCOL_VERSION,
};
use crate::pdf::{self, PrintStampCaption, StampPdfOptions};
use crate::qr::{self, OpticalReadabilityReport, QrPrintArtifact, QrVisualStyle};
use crate::store::{
    resolve_print_projection_from_backend, GenerationStore, GenerationStoreBackend,
    MandateRepository, StoreResolution, TrustFloorStore,
};
use crate::template::CompanyProfile;

/// Input parameters for signing a document via [`sign`].
pub struct SignRequest<'a> {
    /// Original document bytes (Milestone 1/2 supports PDF).
    pub document_bytes: &'a [u8],
    /// 32-byte Ed25519 secret key of the authorized signer (never retained beyond this call).
    pub author_private_key: &'a [u8; 32],
    /// Raw `.acap-mnd` `COSE_Sign1` corporate mandate bytes.
    pub mandate_cose: &'a [u8],
    /// Raw `.acap-tb` `COSE_Sign1` trust bundle bytes.
    pub trust_bundle_cose: &'a [u8],
    /// Optional distributor Ed25519 public key to cryptographically verify `trust_bundle_cose`
    /// and `sdk_license_cose`.
    pub distributor_pubkey: Option<&'a [u8; 32]>,
    /// Optional contextual claims (e.g. `environmental_snapshot.capture_device_uuid`).
    pub context_claims: BTreeMap<String, serde_json::Value>,
    /// Optional critical business fields for printed QR verification (`<= 256` bytes CBOR).
    pub critical_fields: BTreeMap<String, serde_json::Value>,
    /// Optional predecessor manifest SHA-256 hash for derivation chaining (v1.0 §7.3).
    pub predecessor_manifest_hash: Option<[u8; 32]>,
    /// Optional declared MIME format override (defaults to detected `"application/pdf"`).
    pub format_override: Option<String>,
    /// Optional filesystem `GenerationStore` where the signed record is persisted immediately (v1.4 §3).
    pub store: Option<&'a GenerationStore>,
    /// Optional pluggable [`GenerationStoreBackend`] (SQL/S3/custom ERP adapter, v1.6 §4.3).
    pub store_backend: Option<&'a dyn GenerationStoreBackend>,
    /// Optional persistent `TrustFloorStore` enforcing anti-rollback (`trust_floor.json`).
    /// When `None` and `store` is `Some(s)`, defaults automatically to `s.trust_floor_store()`.
    pub trust_floor: Option<&'a TrustFloorStore>,
    /// Optional `license.acap` `COSE_Sign1` bytes enforcing SDK commercial authorization (v1.6 §3).
    pub sdk_license_cose: Option<&'a [u8]>,
    /// When `true`, requires a valid `sdk_license_cose` verified against `distributor_pubkey`.
    pub require_sdk_license: bool,
    /// Commercial SDK feature flags required by this signing call (e.g. `"pdf_sign"`, `"service_mandates"`).
    pub requested_features: &'a [&'a str],
    /// Optional operational [`CompanyProfile`] whose metadata (excluding `png_base64`) is injected
    /// into `context_claims.company_profile` (v1.6 §8.2).
    pub company_profile: Option<&'a CompanyProfile>,
    /// When `true`, scans input PDF for a pre-existing Angolan AGT fiscal QR code and records
    /// `context_claims.fiscal_links.agt_portal_url` (v1.6 §7.2).
    pub detect_agt_qr: bool,
    /// Clock provider enforcing active clock governance and staleness policy.
    pub clock: &'a dyn ClockProvider,
}

/// Output returned by [`sign`].
#[derive(Debug, Clone)]
pub struct SignOutput {
    /// Archival signed PDF bytes containing the incremental JUMBF update.
    pub signed_document: Vec<u8>,
    /// `SHA-256(attestation_cose)` identifying this envelope in the QR code and `GenerationStore`.
    pub envelope_sha256: [u8; 32],
    /// Manual Crockford Base32 short confirmation code (`ACAP-XXXX-XXXX`).
    pub short_code: String,
    /// Exact UTC timestamp injected into `environmental_snapshot.signed_at` and `print_projection.issued_at`.
    pub signed_at: DateTime<Utc>,
    /// Trust bundle freshness report at signing time.
    pub trust_data: TrustDataReport,
    /// Clock governance state at signing time.
    pub clock_status: ClockStatus,
    /// Non-blocking operational advisories (e.g., short-notice/medium staleness or license expiry warnings).
    pub advisories: Vec<Advisory>,
    /// Deterministic CBOR byte length of `critical_fields` (guaranteed `<= 256`).
    pub critical_fields_cbor_bytes: usize,
    /// Canonical deterministic CBOR bytes of [`GenerationRecord`] (with `bstr` COSE blobs),
    /// returned unconditionally so ERPs can persist it in the same ACID database transaction (v1.6 §4.3).
    pub generation_record_cbor: Vec<u8>,
}

/// Input parameters for verifying a digital PDF or captured printed image via [`verify`],
/// [`verify_digital`], or [`verify_printed_image`].
pub struct VerifyRequest<'a> {
    /// Raw bytes of a signed PDF or a captured photo/scan (PNG/JPEG) of a printed QR page.
    pub input_bytes: &'a [u8],
    /// Raw `.acap-tb` `COSE_Sign1` trust bundle bytes.
    pub trust_bundle_cose: &'a [u8],
    /// Pinned distributor Ed25519 public key used to authenticate `trust_bundle_cose`.
    pub distributor_pubkey: &'a [u8; 32],
    /// Optional expected contextual attributes checked for divergences (v1.3 §2.3).
    pub expected_context: BTreeMap<String, serde_json::Value>,
    /// Optional local organization ID enabling v1.4 §4.2 internal vs external QR classification.
    pub local_org_id: Option<&'a str>,
    /// Optional filesystem `GenerationStore` used to resolve printed QR `envelope_sha256` records.
    pub store: Option<&'a GenerationStore>,
    /// Optional pluggable [`GenerationStoreBackend`] used to resolve printed QR `envelope_sha256` records (v1.6 §4.3).
    pub store_backend: Option<&'a dyn GenerationStoreBackend>,
    /// Optional persistent `TrustFloorStore` enforcing anti-rollback (`trust_floor.json`).
    /// When `None` and `store` is `Some(s)`, defaults automatically to `s.trust_floor_store()`.
    pub trust_floor: Option<&'a TrustFloorStore>,
    /// Optional local `MandateRepository` containing imported `.acap-mnd` files (v1.3 §3.1).
    pub mandate_repo: Option<&'a MandateRepository>,
    /// Clock provider for freshness and clock-status reporting (never blocks verification).
    pub clock: &'a dyn ClockProvider,
}

fn resolve_trust_floor(
    explicit_floor: Option<&TrustFloorStore>,
    store: Option<&GenerationStore>,
) -> Option<TrustFloorStore> {
    match explicit_floor {
        Some(tf) => Some(tf.clone()),
        None => store.map(GenerationStore::trust_floor_store),
    }
}

/// Signs a PDF document, unconditionally embedding `mandate_cose`, `attestation_cose`, and
/// `print_cose` inside an ISO/IEC 19566-5 JUMBF container via PDF incremental update (v1.0–v1.5).
pub fn sign(req: &SignRequest<'_>) -> Result<SignOutput> {
    // 1. Load (and optionally verify) TrustBundle
    let trust_bundle = match req.distributor_pubkey {
        Some(pk) => verify_trust_bundle(req.trust_bundle_cose, pk)?.0,
        None => inspect_trust_bundle_unverified(req.trust_bundle_cose)?,
    };

    // 2. Enforce persistent anti-rollback floor BEFORE staleness/clock checks so downgraded
    //    bundles always fail with TrustBundleRollbackRejected. Never advance floor from an
    //    unverified bundle (`distributor_pubkey == None`) to prevent floor-poisoning DoS.
    let effective_floor = resolve_trust_floor(req.trust_floor, req.store);
    if let Some(ref floor) = effective_floor {
        floor.check_against_floor(&trust_bundle)?;
    }

    // 3. Enforce clock governance & asymmetric staleness policy (may block sign())
    let (signed_at, trust_data, clock_status) =
        clock::check_signing_policy(req.clock, &trust_bundle)?;

    if req.distributor_pubkey.is_some() {
        if let Some(ref floor) = effective_floor {
            floor.check_and_advance(&trust_bundle, signed_at)?;
        }
    }

    let mut advisories = Vec::new();
    collect_trust_and_clock_advisories(&trust_data, clock_status, &mut advisories);

    // 3b. Cryptographically verify commercial SDK license (v1.6 §3) when required or provided.
    let verified_sdk_license = if req.require_sdk_license || req.sdk_license_cose.is_some() {
        let license_cose = req.sdk_license_cose.ok_or(AcapError::LicenseMissing)?;
        let dist_pub = req.distributor_pubkey.ok_or_else(|| {
            AcapError::LicenseInvalid(
                "distributor_pubkey is required to cryptographically verify license.acap".into(),
            )
        })?;
        let (lic_payload, _) = license::verify_sdk_license(license_cose, dist_pub)?;
        Some(lic_payload)
    } else {
        None
    };

    // 4. Validate corporate mandate against trust bundle
    let (mandate, org) = verify_mandate(req.mandate_cose, &trust_bundle)?;

    // 4b. Enforce SDK commercial license validity window, org authorization, and required features
    if let Some(ref lic_payload) = verified_sdk_license {
        if let Some(lic_adv) = license::validate_license_for_signing(
            lic_payload,
            &org.org_id,
            signed_at,
            req.requested_features,
        )? {
            advisories.push(lic_adv);
        }
    }

    if signed_at > mandate.expires_at {
        return Err(AcapError::InvalidMandate(format!(
            "mandate '{}' expired at {}",
            mandate.mandate_id,
            mandate.expires_at.to_rfc3339()
        )));
    }
    if signed_at + Duration::seconds(CLOCK_DRIFT_TOLERANCE_SECS) < mandate.issued_at {
        return Err(AcapError::InvalidMandate(format!(
            "mandate '{}' is not yet valid (starts at {})",
            mandate.mandate_id,
            mandate.issued_at.to_rfc3339()
        )));
    }
    if trust_bundle.is_mandate_revoked_at(&mandate.mandate_id, signed_at) {
        return Err(AcapError::InvalidMandate(format!(
            "mandate '{}' has been revoked in the trust bundle",
            mandate.mandate_id
        )));
    }
    if trust_bundle.is_kid_revoked_at(&mandate.author_public_key_kid, signed_at) {
        return Err(AcapError::InvalidMandate(format!(
            "author key '{}' has been revoked in the trust bundle",
            mandate.author_public_key_kid
        )));
    }

    // Confirm provided author private key matches pre-registered public key for mandate kid
    let expected_author_pub = org
        .author_pubkey_bytes(&mandate.author_public_key_kid)?
        .ok_or_else(|| {
            AcapError::InvalidMandate(format!(
                "author key '{}' is not pre-registered under organization '{}' in trust bundle",
                mandate.author_public_key_kid, org.org_id
            ))
        })?;
    let derived_keypair = Keypair::from_secret_bytes(req.author_private_key)?;
    if derived_keypair.public_bytes() != expected_author_pub {
        return Err(AcapError::Crypto(format!(
            "provided author_private_key does not match public key registered for kid '{}'",
            mandate.author_public_key_kid
        )));
    }

    // 4. Validate PDF format (anti-polyglot)
    let detected_format = pdf::detect_format(req.document_bytes);
    let declared_format = req.format_override.as_deref().unwrap_or(detected_format);
    if declared_format != pdf::PDF_MIME || !pdf::is_valid_pdf_format(req.document_bytes) {
        return Err(AcapError::InvalidFormat(format!(
            "unsupported or invalid PDF format (declared='{declared_format}', detected='{detected_format}')"
        )));
    }

    // 5. Inject environmental_snapshot.signed_at (v1.3 §2.2) and mirror capture_device_uuid (v1.3 §2.3)
    let mut context_claims = req.context_claims.clone();
    let signed_at_iso = signed_at.to_rfc3339_opts(SecondsFormat::Secs, true);
    let env_entry = context_claims
        .entry("environmental_snapshot".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    let env_obj = env_entry.as_object_mut().ok_or_else(|| {
        AcapError::InvalidFormat(
            "context_claims.environmental_snapshot must be a JSON object".into(),
        )
    })?;
    env_obj.insert(
        "signed_at".to_string(),
        serde_json::Value::String(signed_at_iso),
    );
    let capture_device_uuid = env_obj
        .get("capture_device_uuid")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut critical_fields = req.critical_fields.clone();
    if let Some(dev_uuid) = capture_device_uuid {
        critical_fields.insert(
            "capture_device_uuid".to_string(),
            serde_json::Value::String(dev_uuid),
        );
    }

    // 5b. Inject validated CompanyProfile operational claims (excluding png_base64, v1.6 §8.2)
    if let Some(profile) = req.company_profile {
        profile.validate()?;
        if profile.org_id != org.org_id {
            return Err(AcapError::TemplateValidation(format!(
                "company_profile org_id '{}' does not match signing organization '{}'",
                profile.org_id, org.org_id
            )));
        }
        context_claims.insert(
            "company_profile".to_string(),
            profile.to_context_claims_value(),
        );
    }

    // 5c. Optional Angolan AGT fiscal QR coexistence URL capture (v1.6 §7.2)
    if req.detect_agt_qr {
        if let Some(agt_url) = pdf::extract_agt_portal_url(req.document_bytes)? {
            let fiscal_entry = context_claims
                .entry("fiscal_links".to_string())
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
            let fiscal_obj = fiscal_entry.as_object_mut().ok_or_else(|| {
                AcapError::InvalidFormat(
                    "context_claims.fiscal_links must be a JSON object".into(),
                )
            })?;
            fiscal_obj.insert(
                "agt_portal_url".to_string(),
                serde_json::Value::String(agt_url),
            );
        }
    }

    // 6. Enforce strict <= 256-byte deterministic CBOR cap on critical_fields (v1.4 §2.1 & v1.5)
    let (_, critical_fields_cbor_bytes) = encode_and_validate_critical_fields(&critical_fields)?;

    // 7. Build JUMBF superbox inside PDF incremental update with fixed-point byte-range convergence
    let (signed_document, final_jumbf) =
        pdf::embed_jumbf_incremental(req.document_bytes, |coverage_index, content_hash| {
            let attestation = FileAttestationPayload {
                version: PROTOCOL_VERSION.to_string(),
                mandate_id: mandate.mandate_id.clone(),
                document: DocumentInfo {
                    declared_format: declared_format.to_string(),
                    hash_algorithm: "SHA-256".to_string(),
                    coverage_index: coverage_index.to_vec(),
                    content_hash,
                },
                context_claims: context_claims.clone(),
                predecessor_manifest_hash: req.predecessor_manifest_hash,
            };

            let attestation_cbor = to_deterministic_cbor(&attestation)?;
            let attestation_cose = sign_cose_sign1(
                &attestation_cbor,
                req.author_private_key,
                &mandate.author_public_key_kid,
            )?;
            let envelope_sha256 = sha256(&attestation_cose);

            let print_projection = PrintProjectionPayload {
                org_id: org.org_id.clone(),
                org_name: org.org_name.clone(),
                author_id: mandate.author_id.clone(),
                author_role: mandate.role.clone(),
                mandate_id: mandate.mandate_id.clone(),
                author_public_key_kid: mandate.author_public_key_kid.clone(),
                issued_at: signed_at,
                envelope_sha256,
                index_timestamp: signed_at,
                critical_fields: critical_fields.clone(),
            };
            let print_cbor = encode_print_projection_cbor(&print_projection)?;
            let print_cose = sign_cose_sign1(
                &print_cbor,
                req.author_private_key,
                &mandate.author_public_key_kid,
            )?;

            let bundle = RawEnvelopeBundle {
                mandate_cose: req.mandate_cose.to_vec(),
                attestation_cose,
                print_cose,
            };
            jumbf::pack_jumbf(&bundle)
        })?;

    // 8. Extract finalized COSE blobs, build canonical GenerationRecord CBOR unconditionally (v1.6 §4.3),
    //    and optionally persist record into GenerationStore and/or pluggable GenerationStoreBackend.
    let final_bundle = jumbf::unpack_jumbf(&final_jumbf)?;
    let envelope_sha256 = sha256(&final_bundle.attestation_cose);
    let short_code = qr::format_short_code(&envelope_sha256);

    let record = GenerationRecord {
        envelope_sha256,
        org_id: org.org_id.clone(),
        recorded_at: signed_at,
        mandate_cose: final_bundle.mandate_cose,
        attestation_cose: final_bundle.attestation_cose,
        print_cose: final_bundle.print_cose,
    };
    let generation_record_cbor = to_deterministic_cbor(&record)?;

    if let Some(store) = req.store {
        store.put(&record)?;
    }
    if let Some(backend) = req.store_backend {
        backend.put_record(&envelope_sha256, &generation_record_cbor)?;
    }

    Ok(SignOutput {
        signed_document,
        envelope_sha256,
        short_code,
        signed_at,
        trust_data,
        clock_status,
        advisories,
        critical_fields_cbor_bytes,
        generation_record_cbor,
    })
}

/// Pure extraction of the printed QR artifact from an archival signed PDF — requires ZERO
/// private keys, ZERO `license.acap`, and performs no new cryptographic signing (v1.2 §3.1 & §7.2).
pub fn export_print_code(
    signed_pdf_bytes: &[u8],
    _channel: PrintChannel,
) -> Result<QrPrintArtifact> {
    let extracted = pdf::extract_jumbf(signed_pdf_bytes)?;
    let bundle = jumbf::unpack_jumbf(&extracted.jumbf_bytes)?;
    let envelope_sha256 = sha256(&bundle.attestation_cose);

    // Sanity check that embedded print_projection references the exact attestation hash
    let peeked = peek_cose_sign1(&bundle.print_cose)?;
    let projection = decode_print_projection_cbor(&peeked.payload)?;
    if projection.envelope_sha256 != envelope_sha256 {
        return Err(AcapError::InvalidFormat(
            "embedded print_projection envelope_sha256 does not match SHA-256(attestation_cose)"
                .into(),
        ));
    }

    qr::encode_print_qr(&bundle.print_cose, &envelope_sha256)
}

/// Pure extraction of a v1.6 styled print QR artifact (optional center company logo + mandatory
/// 2-stage Pre-Flight Optical Readability Guard) — requires ZERO private keys and ZERO `license.acap`.
pub fn export_print_code_with_style(
    signed_pdf_bytes: &[u8],
    style: &QrVisualStyle,
    size_mm: f64,
    center_logo_png: Option<&[u8]>,
) -> Result<(QrPrintArtifact, OpticalReadabilityReport)> {
    let extracted = pdf::extract_jumbf(signed_pdf_bytes)?;
    let bundle = jumbf::unpack_jumbf(&extracted.jumbf_bytes)?;
    let envelope_sha256 = sha256(&bundle.attestation_cose);

    let peeked = peek_cose_sign1(&bundle.print_cose)?;
    let projection = decode_print_projection_cbor(&peeked.payload)?;
    if projection.envelope_sha256 != envelope_sha256 {
        return Err(AcapError::InvalidFormat(
            "embedded print_projection envelope_sha256 does not match SHA-256(attestation_cose)"
                .into(),
        ));
    }

    qr::encode_print_qr_with_style(
        &bundle.print_cose,
        &envelope_sha256,
        style,
        size_mm,
        center_logo_png,
    )
}

/// Produces a derivative print-ready Stamped PDF with the QR code, manual short code
/// (`ACAP-XXXX-XXXX`), and issuer/author caption overlaid on Page 1 — requires ZERO private keys
/// and ZERO `license.acap` (v1.5 §2).
pub fn stamp_pdf_for_print(signed_pdf_bytes: &[u8]) -> Result<(Vec<u8>, QrPrintArtifact)> {
    let extracted = pdf::extract_jumbf(signed_pdf_bytes)?;
    let bundle = jumbf::unpack_jumbf(&extracted.jumbf_bytes)?;
    let envelope_sha256 = sha256(&bundle.attestation_cose);

    let peeked = peek_cose_sign1(&bundle.print_cose)?;
    let projection = decode_print_projection_cbor(&peeked.payload)?;
    if projection.envelope_sha256 != envelope_sha256 {
        return Err(AcapError::InvalidFormat(
            "embedded print_projection envelope_sha256 does not match SHA-256(attestation_cose)"
                .into(),
        ));
    }

    let qr_artifact = qr::encode_print_qr(&bundle.print_cose, &envelope_sha256)?;
    let caption = PrintStampCaption {
        short_code: qr_artifact.short_code.clone(),
        org_name: projection.org_name,
        author_role: projection.author_role,
        issued_at_iso: projection
            .issued_at
            .to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    let stamped_pdf = pdf::stamp_pdf_for_print(signed_pdf_bytes, &qr_artifact.png_bytes, &caption)?;
    Ok((stamped_pdf, qr_artifact))
}

/// Produces a derivative print-ready Stamped PDF using v1.6 free placement, caption mode,
/// optional center company logo, 2-stage Pre-Flight Optical Readability Guard, and AGT QR
/// collision protection — requires ZERO private keys and ZERO `license.acap` (v1.6 §5 & §7).
pub fn stamp_pdf_for_print_with_options(
    signed_pdf_bytes: &[u8],
    options: &StampPdfOptions,
    center_logo_png: Option<&[u8]>,
) -> Result<(Vec<u8>, QrPrintArtifact, OpticalReadabilityReport)> {
    let extracted = pdf::extract_jumbf(signed_pdf_bytes)?;
    let bundle = jumbf::unpack_jumbf(&extracted.jumbf_bytes)?;
    let envelope_sha256 = sha256(&bundle.attestation_cose);

    let peeked = peek_cose_sign1(&bundle.print_cose)?;
    let projection = decode_print_projection_cbor(&peeked.payload)?;
    if projection.envelope_sha256 != envelope_sha256 {
        return Err(AcapError::InvalidFormat(
            "embedded print_projection envelope_sha256 does not match SHA-256(attestation_cose)"
                .into(),
        ));
    }

    let (qr_artifact, report) = qr::encode_print_qr_with_style(
        &bundle.print_cose,
        &envelope_sha256,
        &options.style,
        options.placement.size_mm,
        center_logo_png,
    )?;

    let caption = PrintStampCaption {
        short_code: qr_artifact.short_code.clone(),
        org_name: projection.org_name,
        author_role: projection.author_role,
        issued_at_iso: projection
            .issued_at
            .to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    let stamped_pdf =
        pdf::stamp_pdf_with_options(signed_pdf_bytes, &qr_artifact.png_bytes, &caption, options)?;
    Ok((stamped_pdf, qr_artifact, report))
}

/// Diagnostic metadata inspection without strict cryptographic verification (v1.0 §8).
///
/// Accepts either a signed PDF (`application/pdf`) or a QR image (`image/png`, `image/jpeg`).
pub fn inspect(input_bytes: &[u8]) -> Result<Option<EnvelopeBundle>> {
    let detected = pdf::detect_format(input_bytes);
    match detected {
        "application/pdf" => {
            let extracted = match pdf::extract_jumbf(input_bytes) {
                Ok(e) => e,
                Err(_) => return Ok(None),
            };
            let bundle = jumbf::unpack_jumbf(&extracted.jumbf_bytes)?;
            let envelope_sha256 = sha256(&bundle.attestation_cose);
            let short_code = qr::format_short_code(&envelope_sha256);

            let mandate = inspect_mandate_unverified(&bundle.mandate_cose).ok();
            let attestation = peek_cose_sign1(&bundle.attestation_cose)
                .ok()
                .and_then(|p| from_cbor::<FileAttestationPayload>(&p.payload).ok());
            let print_projection = peek_cose_sign1(&bundle.print_cose)
                .ok()
                .and_then(|p| decode_print_projection_cbor(&p.payload).ok());

            Ok(Some(EnvelopeBundle {
                mandate,
                attestation,
                print_projection,
                envelope_sha256: Some(envelope_sha256),
                short_code: Some(short_code),
            }))
        }
        "image/png" | "image/jpeg" => {
            let (print_cose, _) = match qr::decode_print_qr_image(input_bytes) {
                Ok(decoded) => decoded,
                Err(_) => return Ok(None),
            };
            let peeked = peek_cose_sign1(&print_cose)?;
            let projection = decode_print_projection_cbor(&peeked.payload)?;
            let short_code = qr::format_short_code(&projection.envelope_sha256);
            Ok(Some(EnvelopeBundle {
                mandate: None,
                attestation: None,
                print_projection: Some(projection.clone()),
                envelope_sha256: Some(projection.envelope_sha256),
                short_code: Some(short_code),
            }))
        }
        _ => Ok(None),
    }
}

/// Unified verification entrypoint (v1.0 §8 & v1.2 §7.2): detects whether `input_bytes` is a
/// digital PDF or a printed image (PNG/JPEG) and runs the appropriate verification pipeline.
pub fn verify(req: &VerifyRequest<'_>) -> Result<VerificationResult> {
    let detected = pdf::detect_format(req.input_bytes);
    match detected {
        "image/png" | "image/jpeg" => verify_printed_image(req),
        _ => verify_digital(req),
    }
}

/// Verifies a digital PDF document containing an embedded JUMBF `AuthorityEnvelope` (v1.0 & v1.3).
pub fn verify_digital(req: &VerifyRequest<'_>) -> Result<VerificationResult> {
    // 1. Authenticate trust bundle against pinned Hangalo distributor public key & enforce anti-rollback floor
    let (trust_bundle, _) = verify_trust_bundle(req.trust_bundle_cose, req.distributor_pubkey)?;
    let (verified_at, trust_data, clock_status) =
        clock::check_verification_policy(req.clock, &trust_bundle);
    if let Some(floor) = resolve_trust_floor(req.trust_floor, req.store) {
        floor.check_and_advance(&trust_bundle, verified_at)?;
    }

    let mut advisories = Vec::new();
    collect_trust_and_clock_advisories(&trust_data, clock_status, &mut advisories);

    let detected_mime = pdf::detect_format(req.input_bytes).to_string();
    let valid_pdf_structure = pdf::is_valid_pdf_format(req.input_bytes);

    let source = VerificationSource {
        origin: "digital_file".to_string(),
        channel: "jumbf_pdf".to_string(),
        decode_confidence: 1.0,
        index_resolved: true,
    };
    let audit_trail = AuditTrail {
        verified_at,
        engine_version: ENGINE_VERSION.to_string(),
        clock_status,
    };

    // 2. Extract JUMBF container (attempted even on polyglot inputs so format_consistency is reported accurately)
    let extracted = match pdf::extract_jumbf(req.input_bytes) {
        Ok(ext) => ext,
        Err(e) => {
            advisories.push(Advisory {
                code: "ENVELOPE_EXTRACTION_FAILED".into(),
                severity: AdvisorySeverity::Error,
                message: e.to_string(),
            });
            return Ok(VerificationResult {
                status: VerificationStatus::Invalid,
                is_valid: false,
                source,
                advisories,
                checks: VerificationChecks {
                    integrity: IntegrityCheck {
                        passed: false,
                        coverage_exhaustive: false,
                        computed_hash: None,
                        envelope_hash: None,
                    },
                    author_signature: AuthorSignatureCheck {
                        passed: false,
                        signer_id: None,
                        signer_kid: None,
                    },
                    corporate_authority: CorporateAuthorityCheck {
                        passed: false,
                        organization_id: None,
                        organization_name: None,
                        mandate_id: None,
                    },
                    mandate_compliance: MandateComplianceCheck {
                        passed: false,
                        expired: false,
                        revoked: false,
                        context_divergences: Vec::new(),
                    },
                    format_consistency: FormatConsistencyCheck {
                        passed: false,
                        declared: pdf::PDF_MIME.to_string(),
                        detected: detected_mime,
                    },
                },
                trust_data,
                envelope: None,
                audit_trail,
            });
        }
    };

    let raw_bundle = match jumbf::unpack_jumbf(&extracted.jumbf_bytes) {
        Ok(b) => b,
        Err(e) => {
            advisories.push(Advisory {
                code: "JUMBF_INVALID".into(),
                severity: AdvisorySeverity::Error,
                message: e.to_string(),
            });
            return Ok(VerificationResult {
                status: VerificationStatus::Invalid,
                is_valid: false,
                source,
                advisories,
                checks: VerificationChecks {
                    integrity: IntegrityCheck {
                        passed: false,
                        coverage_exhaustive: false,
                        computed_hash: None,
                        envelope_hash: None,
                    },
                    author_signature: AuthorSignatureCheck {
                        passed: false,
                        signer_id: None,
                        signer_kid: None,
                    },
                    corporate_authority: CorporateAuthorityCheck {
                        passed: false,
                        organization_id: None,
                        organization_name: None,
                        mandate_id: None,
                    },
                    mandate_compliance: MandateComplianceCheck {
                        passed: false,
                        expired: false,
                        revoked: false,
                        context_divergences: Vec::new(),
                    },
                    format_consistency: FormatConsistencyCheck {
                        passed: valid_pdf_structure && detected_mime == pdf::PDF_MIME,
                        declared: pdf::PDF_MIME.to_string(),
                        detected: detected_mime,
                    },
                },
                trust_data,
                envelope: None,
                audit_trail,
            });
        }
    };

    let envelope_sha256 = sha256(&raw_bundle.attestation_cose);
    let short_code = qr::format_short_code(&envelope_sha256);

    // 3. Check corporate authority (verify Mandate COSE_Sign1 against org_root_pubkey in trust_bundle)
    let mut unknown_trust_entry = false;
    let mut verified_mandate: Option<(MandatePayload, crate::model::OrganizationRecord)> = None;
    let corporate_authority = match verify_mandate(&raw_bundle.mandate_cose, &trust_bundle) {
        Ok((mnd, org)) => {
            let check = CorporateAuthorityCheck {
                passed: true,
                organization_id: Some(org.org_id.clone()),
                organization_name: Some(org.org_name.clone()),
                mandate_id: Some(mnd.mandate_id.clone()),
            };
            verified_mandate = Some((mnd, org));
            check
        }
        Err(e) => {
            let preview = inspect_mandate_unverified(&raw_bundle.mandate_cose).ok();
            if let Some(ref p) = preview {
                if trust_bundle.find_org(&p.org_id).is_none() {
                    unknown_trust_entry = true;
                }
            }
            advisories.push(Advisory {
                code: "CORPORATE_AUTHORITY_FAILED".into(),
                severity: AdvisorySeverity::Error,
                message: e.to_string(),
            });
            CorporateAuthorityCheck {
                passed: false,
                organization_id: preview.as_ref().map(|m| m.org_id.clone()),
                organization_name: None,
                mandate_id: preview.as_ref().map(|m| m.mandate_id.clone()),
            }
        }
    };

    // 4. Check author signature (strict kid-only resolution in trust_bundle, verify raw payload BEFORE CBOR parse)
    let mut verified_attestation: Option<FileAttestationPayload> = None;
    let mut verified_print: Option<PrintProjectionPayload> = None;
    let mut print_binding_ok = false;

    let peeked_att = peek_cose_sign1(&raw_bundle.attestation_cose).ok();
    let att_kid = peeked_att.as_ref().and_then(|p| p.kid.clone());

    let author_signature = if let Some((ref mandate, ref org)) = verified_mandate {
        let kid_to_check = att_kid
            .as_deref()
            .unwrap_or(mandate.author_public_key_kid.as_str());
        if kid_to_check != mandate.author_public_key_kid {
            advisories.push(Advisory {
                code: "AUTHOR_KID_MISMATCH".into(),
                severity: AdvisorySeverity::Error,
                message: format!(
                    "attestation kid '{kid_to_check}' does not match mandate kid '{}'",
                    mandate.author_public_key_kid
                ),
            });
            AuthorSignatureCheck {
                passed: false,
                signer_id: Some(mandate.author_id.clone()),
                signer_kid: Some(kid_to_check.to_string()),
            }
        } else {
            match org.author_pubkey_bytes(kid_to_check) {
                Ok(Some(author_pub)) => {
                    match verify_cose_sign1(&raw_bundle.attestation_cose, &author_pub) {
                        Ok(verified_cose) => {
                            match from_cbor::<FileAttestationPayload>(&verified_cose.payload) {
                                Ok(att) => {
                                    let version_ok = att.version == PROTOCOL_VERSION;
                                    let mnd_match = att.mandate_id == mandate.mandate_id;
                                    if !version_ok {
                                        advisories.push(Advisory {
                                            code: "UNSUPPORTED_PROTOCOL_VERSION".into(),
                                            severity: AdvisorySeverity::Error,
                                            message: format!(
                                                "unexpected protocol version '{}'",
                                                att.version
                                            ),
                                        });
                                    }
                                    if !mnd_match {
                                        advisories.push(Advisory {
                                            code: "MANDATE_ID_MISMATCH".into(),
                                            severity: AdvisorySeverity::Error,
                                            message: format!(
                                                "attestation mandate_id '{}' != mandate '{}'",
                                                att.mandate_id, mandate.mandate_id
                                            ),
                                        });
                                    }

                                    // Also verify sibling print_cose with same author_pub
                                    if let Ok(vp) =
                                        verify_cose_sign1(&raw_bundle.print_cose, &author_pub)
                                    {
                                        if let Ok(proj) = decode_print_projection_cbor(&vp.payload)
                                        {
                                            let ts_matches = att
                                                .signed_at()
                                                .is_some_and(|st| st == proj.issued_at);
                                            let print_kid_ok = vp.kid.as_deref().is_none_or(|k| {
                                                k == mandate.author_public_key_kid
                                            });
                                            print_binding_ok = proj.envelope_sha256
                                                == envelope_sha256
                                                && proj.mandate_id == mandate.mandate_id
                                                && proj.org_id == org.org_id
                                                && proj.org_name == org.org_name
                                                && proj.author_id == mandate.author_id
                                                && proj.author_role == mandate.role
                                                && proj.author_public_key_kid
                                                    == mandate.author_public_key_kid
                                                && print_kid_ok
                                                && ts_matches;
                                            verified_print = Some(proj);
                                        }
                                    }
                                    if !print_binding_ok {
                                        advisories.push(Advisory {
                                            code: "PRINT_PROJECTION_MISMATCH".into(),
                                            severity: AdvisorySeverity::Error,
                                            message: "embedded print_cose failed signature or binding check against attestation_cose".into(),
                                        });
                                    }

                                    verified_attestation = Some(att);
                                    AuthorSignatureCheck {
                                        passed: version_ok && mnd_match && print_binding_ok,
                                        signer_id: Some(mandate.author_id.clone()),
                                        signer_kid: Some(kid_to_check.to_string()),
                                    }
                                }
                                Err(e) => {
                                    advisories.push(Advisory {
                                        code: "ATTESTATION_CBOR_INVALID".into(),
                                        severity: AdvisorySeverity::Error,
                                        message: e.to_string(),
                                    });
                                    AuthorSignatureCheck {
                                        passed: false,
                                        signer_id: Some(mandate.author_id.clone()),
                                        signer_kid: Some(kid_to_check.to_string()),
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            advisories.push(Advisory {
                                code: "AUTHOR_SIGNATURE_INVALID".into(),
                                severity: AdvisorySeverity::Error,
                                message: e.to_string(),
                            });
                            AuthorSignatureCheck {
                                passed: false,
                                signer_id: Some(mandate.author_id.clone()),
                                signer_kid: Some(kid_to_check.to_string()),
                            }
                        }
                    }
                }
                Ok(None) => {
                    unknown_trust_entry = true;
                    advisories.push(Advisory {
                        code: "UNKNOWN_AUTHOR_KEY".into(),
                        severity: AdvisorySeverity::Warning,
                        message: format!(
                            "author key '{kid_to_check}' is not registered in local trust bundle"
                        ),
                    });
                    AuthorSignatureCheck {
                        passed: false,
                        signer_id: Some(mandate.author_id.clone()),
                        signer_kid: Some(kid_to_check.to_string()),
                    }
                }
                Err(e) => {
                    advisories.push(Advisory {
                        code: "TRUST_BUNDLE_KEY_ERROR".into(),
                        severity: AdvisorySeverity::Error,
                        message: e.to_string(),
                    });
                    AuthorSignatureCheck {
                        passed: false,
                        signer_id: Some(mandate.author_id.clone()),
                        signer_kid: Some(kid_to_check.to_string()),
                    }
                }
            }
        }
    } else {
        AuthorSignatureCheck {
            passed: false,
            signer_id: None,
            signer_kid: att_kid,
        }
    };

    // Fallback diagnostic decode of attestation if signature failed (so format/integrity diagnostics populate)
    let diag_attestation = verified_attestation.clone().or_else(|| {
        peeked_att
            .as_ref()
            .and_then(|p| from_cbor::<FileAttestationPayload>(&p.payload).ok())
    });

    // 5. Check integrity (exhaustive byte-range coverage + SHA-256 hash)
    let integrity = if let Some(ref att) = diag_attestation {
        let alg_ok = att.document.hash_algorithm == "SHA-256";
        let (coverage_exhaustive, computed_hash) = pdf::verify_exhaustive_coverage(
            req.input_bytes,
            &att.document.coverage_index,
            extracted.jumbf_offset,
            extracted.jumbf_length,
        );
        let hash_matches = computed_hash == att.document.content_hash;
        if !coverage_exhaustive {
            advisories.push(Advisory {
                code: "COVERAGE_NOT_EXHAUSTIVE".into(),
                severity: AdvisorySeverity::Error,
                message: "PDF contains unaccounted bytes outside signed coverage_index (possible Shadow Attack)".into(),
            });
        }
        if !hash_matches {
            advisories.push(Advisory {
                code: "CONTENT_HASH_MISMATCH".into(),
                severity: AdvisorySeverity::Error,
                message: "computed SHA-256 over PDF bytes does not match signed content_hash".into(),
            });
        }
        IntegrityCheck {
            passed: alg_ok && coverage_exhaustive && hash_matches,
            coverage_exhaustive,
            computed_hash: Some(hex::encode(computed_hash)),
            envelope_hash: Some(hex::encode(att.document.content_hash)),
        }
    } else {
        IntegrityCheck {
            passed: false,
            coverage_exhaustive: false,
            computed_hash: None,
            envelope_hash: None,
        }
    };

    // 6. Check format consistency (anti-polyglot, v1.0 §7.2)
    let declared_format = diag_attestation
        .as_ref()
        .map(|a| a.document.declared_format.clone())
        .unwrap_or_else(|| pdf::PDF_MIME.to_string());
    let format_consistency = FormatConsistencyCheck {
        passed: valid_pdf_structure
            && detected_mime == pdf::PDF_MIME
            && declared_format == detected_mime,
        declared: declared_format,
        detected: detected_mime,
    };
    if !format_consistency.passed {
        advisories.push(Advisory {
            code: "FORMAT_INCONSISTENCY".into(),
            severity: AdvisorySeverity::Error,
            message: format!(
                "format check failed (declared='{}', detected='{}', valid_pdf={valid_pdf_structure})",
                format_consistency.declared, format_consistency.detected
            ),
        });
    }

    // 7. Check mandate compliance (validity window + non-retroactive revocation + expected_context)
    let mandate_compliance = if let (Some((ref mandate, _)), Some(ref att)) =
        (&verified_mandate, &verified_attestation)
    {
        evaluate_mandate_compliance(
            mandate,
            att.signed_at(),
            &trust_bundle,
            &req.expected_context,
            Some(&att.context_claims),
            verified_print.as_ref().map(|p| &p.critical_fields),
            &mut advisories,
        )
    } else {
        MandateComplianceCheck {
            passed: false,
            expired: false,
            revoked: false,
            context_divergences: Vec::new(),
        }
    };

    let all_passed = integrity.passed
        && author_signature.passed
        && corporate_authority.passed
        && mandate_compliance.passed
        && format_consistency.passed;

    let status = if all_passed {
        VerificationStatus::Valid
    } else if unknown_trust_entry && integrity.passed && format_consistency.passed {
        VerificationStatus::Indeterminate
    } else {
        VerificationStatus::Invalid
    };

    let envelope = EnvelopeBundle {
        mandate: verified_mandate
            .map(|(m, _)| m)
            .or_else(|| inspect_mandate_unverified(&raw_bundle.mandate_cose).ok()),
        attestation: diag_attestation,
        print_projection: verified_print.or_else(|| {
            peek_cose_sign1(&raw_bundle.print_cose)
                .ok()
                .and_then(|p| decode_print_projection_cbor(&p.payload).ok())
        }),
        envelope_sha256: Some(envelope_sha256),
        short_code: Some(short_code),
    };

    Ok(VerificationResult {
        status,
        is_valid: status == VerificationStatus::Valid,
        source,
        advisories,
        checks: VerificationChecks {
            integrity,
            author_signature,
            corporate_authority,
            mandate_compliance,
            format_consistency,
        },
        trust_data,
        envelope: Some(envelope),
        audit_trail,
    })
}

/// Verifies a captured image (PNG/JPEG photo or scan) of a printed ACAP QR code (v1.2, v1.3, v1.4).
pub fn verify_printed_image(req: &VerifyRequest<'_>) -> Result<VerificationResult> {
    // 1. Authenticate trust bundle against pinned Hangalo distributor public key & enforce anti-rollback floor
    let (trust_bundle, _) = verify_trust_bundle(req.trust_bundle_cose, req.distributor_pubkey)?;
    let (verified_at, trust_data, clock_status) =
        clock::check_verification_policy(req.clock, &trust_bundle);
    if let Some(floor) = resolve_trust_floor(req.trust_floor, req.store) {
        floor.check_and_advance(&trust_bundle, verified_at)?;
    }

    let mut advisories = Vec::new();
    collect_trust_and_clock_advisories(&trust_data, clock_status, &mut advisories);

    let detected_mime = pdf::detect_format(req.input_bytes).to_string();
    let audit_trail = AuditTrail {
        verified_at,
        engine_version: ENGINE_VERSION.to_string(),
        clock_status,
    };

    // 2. Decode QR code from captured image
    let (print_cose_bytes, _raw_qr_text) = match qr::decode_print_qr_image(req.input_bytes) {
        Ok(decoded) => decoded,
        Err(e) => {
            advisories.push(Advisory {
                code: "QR_DECODE_FAILED".into(),
                severity: AdvisorySeverity::Error,
                message: e.to_string(),
            });
            return Ok(VerificationResult {
                status: VerificationStatus::Invalid,
                is_valid: false,
                source: VerificationSource {
                    origin: "printed_scan".into(),
                    channel: "qr_code".into(),
                    decode_confidence: 0.0,
                    index_resolved: false,
                },
                advisories,
                checks: VerificationChecks {
                    integrity: IntegrityCheck {
                        passed: false,
                        coverage_exhaustive: false,
                        computed_hash: None,
                        envelope_hash: None,
                    },
                    author_signature: AuthorSignatureCheck {
                        passed: false,
                        signer_id: None,
                        signer_kid: None,
                    },
                    corporate_authority: CorporateAuthorityCheck {
                        passed: false,
                        organization_id: None,
                        organization_name: None,
                        mandate_id: None,
                    },
                    mandate_compliance: MandateComplianceCheck {
                        passed: false,
                        expired: false,
                        revoked: false,
                        context_divergences: Vec::new(),
                    },
                    format_consistency: FormatConsistencyCheck {
                        passed: false,
                        declared: "qr_code".into(),
                        detected: detected_mime,
                    },
                },
                trust_data,
                envelope: None,
                audit_trail,
            });
        }
    };

    // 3. Peek protected header + unverified org_id/kid ONLY to locate public key in trust_bundle
    let peeked = match peek_cose_sign1(&print_cose_bytes) {
        Ok(p) => p,
        Err(e) => {
            advisories.push(Advisory {
                code: "PRINT_COSE_INVALID".into(),
                severity: AdvisorySeverity::Error,
                message: e.to_string(),
            });
            return Ok(failed_qr_result(
                detected_mime,
                advisories,
                trust_data,
                audit_trail,
                VerificationStatus::Invalid,
            ));
        }
    };
    let preview_projection = match decode_print_projection_cbor(&peeked.payload) {
        Ok(p) => p,
        Err(e) => {
            advisories.push(Advisory {
                code: "PRINT_CBOR_INVALID".into(),
                severity: AdvisorySeverity::Error,
                message: e.to_string(),
            });
            return Ok(failed_qr_result(
                detected_mime,
                advisories,
                trust_data,
                audit_trail,
                VerificationStatus::Invalid,
            ));
        }
    };

    let lookup_kid = peeked
        .kid
        .as_deref()
        .unwrap_or(preview_projection.author_public_key_kid.as_str());

    // 4. Resolve org & author public key strictly from trust_bundle (v1.3 §2.1)
    let Some(org) = trust_bundle.find_org(&preview_projection.org_id) else {
        advisories.push(Advisory {
            code: "UNKNOWN_ORGANIZATION".into(),
            severity: AdvisorySeverity::Warning,
            message: format!(
                "organization '{}' is not present in local trust bundle",
                preview_projection.org_id
            ),
        });
        return Ok(indeterminate_qr_result(
            preview_projection,
            advisories,
            trust_data,
            audit_trail,
        ));
    };

    let author_pub = match org.author_pubkey_bytes(lookup_kid)? {
        Some(pk) => pk,
        None => {
            advisories.push(Advisory {
                code: "UNKNOWN_AUTHOR_KEY".into(),
                severity: AdvisorySeverity::Warning,
                message: format!(
                    "author key '{lookup_kid}' is not pre-registered under organization '{}' in trust bundle",
                    org.org_id
                ),
            });
            return Ok(indeterminate_qr_result(
                preview_projection,
                advisories,
                trust_data,
                audit_trail,
            ));
        }
    };

    // 5. Cryptographically verify print_cose signature over raw payload bytes BEFORE trusting fields
    let verified_cose = match verify_cose_sign1(&print_cose_bytes, &author_pub) {
        Ok(v) => v,
        Err(e) => {
            advisories.push(Advisory {
                code: "PRINT_SIGNATURE_INVALID".into(),
                severity: AdvisorySeverity::Error,
                message: e.to_string(),
            });
            return Ok(failed_qr_result(
                detected_mime,
                advisories,
                trust_data,
                audit_trail,
                VerificationStatus::Invalid,
            ));
        }
    };
    let projection = decode_print_projection_cbor(&verified_cose.payload)?;

    let kid_consistent = verified_cose
        .kid
        .as_deref()
        .is_none_or(|k| k == projection.author_public_key_kid)
        && projection.org_id == org.org_id
        && projection.org_name == org.org_name;

    let author_signature = AuthorSignatureCheck {
        passed: kid_consistent,
        signer_id: Some(projection.author_id.clone()),
        signer_kid: Some(projection.author_public_key_kid.clone()),
    };
    if !kid_consistent {
        advisories.push(Advisory {
            code: "PRINT_IDENTITY_MISMATCH".into(),
            severity: AdvisorySeverity::Error,
            message: "print_projection identity fields do not match protected kid or trust bundle organization".into(),
        });
    }

    // 6. Execute v1.4 §4.2 / v1.6 §4.3 4-branch GenerationStore resolution tree
    let mut index_resolved = false;
    let mut store_tampered = false;
    let mut resolved_mandate: Option<MandatePayload> = None;
    let mut resolved_attestation: Option<FileAttestationPayload> = None;
    let mut computed_store_hash: Option<String> = None;

    let effective_backend: Option<&dyn GenerationStoreBackend> =
        match (req.store_backend, req.store) {
            (Some(b), _) => Some(b),
            (None, Some(s)) => Some(s),
            (None, None) => None,
        };

    if let Some(backend) = effective_backend {
        match resolve_print_projection_from_backend(backend, &projection, req.local_org_id) {
            StoreResolution::ExternalOrganization { issuer_org_id } => {
                advisories.push(Advisory {
                    code: "EXTERNAL_ORGANIZATION".into(),
                    severity: AdvisorySeverity::Info,
                    message: format!(
                        "Document issued by external organization '{}' ({issuer_org_id}). Local generation_store ignored; contact the issuing organization for full archival verification.",
                        projection.org_name
                    ),
                });
            }
            StoreResolution::InternalResolved { record } => {
                // Verify stored record's cryptographic chain against trust_bundle and QR projection
                let computed = sha256(&record.attestation_cose);
                computed_store_hash = Some(hex::encode(computed));
                let mnd_res = verify_mandate(&record.mandate_cose, &trust_bundle);
                let att_res = verify_cose_sign1(&record.attestation_cose, &author_pub).and_then(
                    |v| {
                        let att = from_cbor::<FileAttestationPayload>(&v.payload)?;
                        Ok((v.kid, att))
                    },
                );

                match (mnd_res, att_res) {
                    (Ok((mnd, _)), Ok((att_kid, att)))
                        if computed == projection.envelope_sha256
                            && record.org_id == projection.org_id
                            && mnd.mandate_id == projection.mandate_id
                            && mnd.org_id == projection.org_id
                            && mnd.author_id == projection.author_id
                            && mnd.author_public_key_kid == projection.author_public_key_kid
                            && mnd.role == projection.author_role
                            && att_kid.as_deref() == Some(projection.author_public_key_kid.as_str())
                            && att.version == PROTOCOL_VERSION
                            && att.mandate_id == projection.mandate_id
                            && att.signed_at() == Some(projection.issued_at) =>
                    {
                        index_resolved = true;
                        resolved_mandate = Some(mnd);
                        resolved_attestation = Some(att);
                    }
                    _ => {
                        store_tampered = true;
                        advisories.push(Advisory {
                            code: "STORE_RECORD_TAMPERED".into(),
                            severity: AdvisorySeverity::Error,
                            message: "generation_store record failed cryptographic consistency check against signed QR projection".into(),
                        });
                    }
                }
            }
            StoreResolution::InternalTampered { reason } => {
                store_tampered = true;
                advisories.push(Advisory {
                    code: "STORE_RECORD_TAMPERED".into(),
                    severity: AdvisorySeverity::Error,
                    message: reason,
                });
            }
            StoreResolution::InternalIndexOutdated {
                index_timestamp,
                last_sync_at,
            } => {
                advisories.push(Advisory {
                    code: "LOCAL_INDEX_OUTDATED".into(),
                    severity: AdvisorySeverity::Warning,
                    message: format!(
                        "Local generation_store is outdated (QR index_timestamp={}, last_sync={:?}); synchronize with LAN store to resolve full audit record.",
                        index_timestamp.to_rfc3339(),
                        last_sync_at.map(|t| t.to_rfc3339())
                    ),
                });
            }
            StoreResolution::InternalRecordMissing {
                index_timestamp,
                last_sync_at,
            } => {
                advisories.push(Advisory {
                    code: "RECORD_MISSING_FROM_INDEX".into(),
                    severity: AdvisorySeverity::Warning,
                    message: format!(
                        "Record missing from local generation_store despite sync at {} (after QR index_timestamp={}); issuing workstation may not have synced or data was lost.",
                        last_sync_at.to_rfc3339(),
                        index_timestamp.to_rfc3339()
                    ),
                });
            }
        }
    } else if req
        .local_org_id
        .is_some_and(|local_id| local_id != projection.org_id)
    {
        advisories.push(Advisory {
            code: "EXTERNAL_ORGANIZATION".into(),
            severity: AdvisorySeverity::Info,
            message: format!(
                "Document issued by external organization '{}' ({}). Contact the issuing organization for full archival verification.",
                projection.org_name, projection.org_id
            ),
        });
    }

    // 7. If mandate not resolved via generation_store, consult local MandateRepository (v1.3 §3.1)
    let mut corporate_authority_passed = true;
    if resolved_mandate.is_none() && !store_tampered {
        if let Some(mnd_cose) = req
            .mandate_repo
            .and_then(|repo| repo.get_cose(&projection.mandate_id))
        {
            match verify_mandate(mnd_cose, &trust_bundle) {
                Ok((mnd, _)) => {
                    let binding_ok = mnd.mandate_id == projection.mandate_id
                        && mnd.org_id == projection.org_id
                        && mnd.author_id == projection.author_id
                        && mnd.author_public_key_kid == projection.author_public_key_kid
                        && mnd.role == projection.author_role;
                    if binding_ok {
                        resolved_mandate = Some(mnd);
                    } else {
                        corporate_authority_passed = false;
                        advisories.push(Advisory {
                            code: "MANDATE_PROJECTION_MISMATCH".into(),
                            severity: AdvisorySeverity::Error,
                            message: "cached mandate metadata does not match signed QR print_projection".into(),
                        });
                    }
                }
                Err(e) => {
                    corporate_authority_passed = false;
                    advisories.push(Advisory {
                        code: "CACHED_MANDATE_INVALID".into(),
                        severity: AdvisorySeverity::Error,
                        message: e.to_string(),
                    });
                }
            }
        } else {
            advisories.push(Advisory {
                code: "MANDATE_NOT_LOCALLY_CACHED".into(),
                severity: AdvisorySeverity::Info,
                message: format!(
                    "Mandate '{}' is not cached locally; authority validated via pre-registered key and revocations in trust_bundle.",
                    projection.mandate_id
                ),
            });
        }
    }

    let corporate_authority = CorporateAuthorityCheck {
        passed: corporate_authority_passed,
        organization_id: Some(org.org_id.clone()),
        organization_name: Some(org.org_name.clone()),
        mandate_id: Some(projection.mandate_id.clone()),
    };

    // 8. Evaluate mandate compliance (validity window if mandate resolved, non-retroactive revocation, expected_context)
    let mandate_compliance = if let Some(ref mnd) = resolved_mandate {
        evaluate_mandate_compliance(
            mnd,
            Some(projection.issued_at),
            &trust_bundle,
            &req.expected_context,
            resolved_attestation.as_ref().map(|a| &a.context_claims),
            Some(&projection.critical_fields),
            &mut advisories,
        )
    } else {
        let revoked = trust_bundle.is_mandate_revoked_at(&projection.mandate_id, projection.issued_at)
            || trust_bundle
                .is_kid_revoked_at(&projection.author_public_key_kid, projection.issued_at);
        if !revoked {
            maybe_emit_post_sign_revocation_info(
                &trust_bundle,
                &projection.mandate_id,
                &projection.author_public_key_kid,
                projection.issued_at,
                &mut advisories,
            );
        }
        let context_divergences = check_expected_context(
            &req.expected_context,
            resolved_attestation.as_ref().map(|a| &a.context_claims),
            Some(&projection.critical_fields),
        );
        MandateComplianceCheck {
            passed: corporate_authority_passed && !revoked && context_divergences.is_empty(),
            expired: false,
            revoked,
            context_divergences,
        }
    };

    // 9. Fill checks.integrity and checks.format_consistency per v1.3 §2.4
    let env_hex = hex::encode(projection.envelope_sha256);
    let integrity = IntegrityCheck {
        passed: !store_tampered,
        coverage_exhaustive: !store_tampered,
        computed_hash: computed_store_hash.or_else(|| Some(env_hex.clone())),
        envelope_hash: Some(env_hex),
    };
    let format_consistency = FormatConsistencyCheck {
        passed: detected_mime == "image/png" || detected_mime == "image/jpeg",
        declared: "qr_code".to_string(),
        detected: format!("qr_code ({detected_mime})"),
    };

    // Mandatory anti-transplant visual confirmation advisory (v1.2 §6)
    advisories.push(Advisory {
        code: "VISUAL_CONFIRMATION_REQUIRED".into(),
        severity: AdvisorySeverity::Info,
        message: "Compare decoded issuer, author, date, and critical_fields visually against the printed sheet to prevent QR transplant fraud.".into(),
    });

    let all_passed = integrity.passed
        && author_signature.passed
        && corporate_authority.passed
        && mandate_compliance.passed
        && format_consistency.passed;

    let status = if all_passed {
        VerificationStatus::Valid
    } else {
        VerificationStatus::Invalid
    };

    let short_code = qr::format_short_code(&projection.envelope_sha256);
    let envelope = EnvelopeBundle {
        mandate: resolved_mandate,
        attestation: resolved_attestation,
        print_projection: Some(projection.clone()),
        envelope_sha256: Some(projection.envelope_sha256),
        short_code: Some(short_code),
    };

    Ok(VerificationResult {
        status,
        is_valid: status == VerificationStatus::Valid,
        source: VerificationSource {
            origin: "printed_scan".to_string(),
            channel: "qr_code".to_string(),
            decode_confidence: 1.0,
            index_resolved,
        },
        advisories,
        checks: VerificationChecks {
            integrity,
            author_signature,
            corporate_authority,
            mandate_compliance,
            format_consistency,
        },
        trust_data,
        envelope: Some(envelope),
        audit_trail,
    })
}

fn evaluate_mandate_compliance(
    mandate: &MandatePayload,
    signed_at: Option<DateTime<Utc>>,
    trust_bundle: &TrustBundlePayload,
    expected_context: &BTreeMap<String, serde_json::Value>,
    context_claims: Option<&BTreeMap<String, serde_json::Value>>,
    critical_fields: Option<&BTreeMap<String, serde_json::Value>>,
    advisories: &mut Vec<Advisory>,
) -> MandateComplianceCheck {
    let Some(at) = signed_at else {
        advisories.push(Advisory {
            code: "MISSING_SIGNED_AT".into(),
            severity: AdvisorySeverity::Error,
            message: "document attestation is missing environmental_snapshot.signed_at".into(),
        });
        return MandateComplianceCheck {
            passed: false,
            expired: false,
            revoked: false,
            context_divergences: Vec::new(),
        };
    };

    let expired =
        at > mandate.expires_at || (at + Duration::seconds(CLOCK_DRIFT_TOLERANCE_SECS)) < mandate.issued_at;
    let revoked = trust_bundle.is_mandate_revoked_at(&mandate.mandate_id, at)
        || trust_bundle.is_kid_revoked_at(&mandate.author_public_key_kid, at);

    if !revoked {
        maybe_emit_post_sign_revocation_info(
            trust_bundle,
            &mandate.mandate_id,
            &mandate.author_public_key_kid,
            at,
            advisories,
        );
    }

    let context_divergences =
        check_expected_context(expected_context, context_claims, critical_fields);

    MandateComplianceCheck {
        passed: !expired && !revoked && context_divergences.is_empty(),
        expired,
        revoked,
        context_divergences,
    }
}

fn maybe_emit_post_sign_revocation_info(
    trust_bundle: &TrustBundlePayload,
    mandate_id: &str,
    kid: &str,
    signed_at: DateTime<Utc>,
    advisories: &mut Vec<Advisory>,
) {
    if let Some(rev_at) = trust_bundle.revoked_mandate_ids.get(mandate_id) {
        if signed_at < *rev_at {
            advisories.push(Advisory {
                code: "POST_SIGN_REVOCATION_NOTICE".into(),
                severity: AdvisorySeverity::Info,
                message: format!(
                    "Mandate '{mandate_id}' was revoked at {}, after this document was signed at {} (non-retroactive per v1.0 §4.4).",
                    rev_at.to_rfc3339(),
                    signed_at.to_rfc3339()
                ),
            });
        }
    }
    if let Some(rev_at) = trust_bundle.revoked_kids.get(kid) {
        if signed_at < *rev_at {
            advisories.push(Advisory {
                code: "POST_SIGN_KEY_REVOCATION_NOTICE".into(),
                severity: AdvisorySeverity::Info,
                message: format!(
                    "Author key '{kid}' was revoked at {}, after this document was signed at {} (non-retroactive per v1.0 §4.4).",
                    rev_at.to_rfc3339(),
                    signed_at.to_rfc3339()
                ),
            });
        }
    }
}

fn check_expected_context(
    expected_context: &BTreeMap<String, serde_json::Value>,
    context_claims: Option<&BTreeMap<String, serde_json::Value>>,
    critical_fields: Option<&BTreeMap<String, serde_json::Value>>,
) -> Vec<String> {
    let mut divergences = Vec::new();
    for (key, expected_val) in expected_context {
        let actual_val = lookup_context_value(key, context_claims, critical_fields);
        match actual_val {
            Some(v) if v == expected_val => {}
            Some(v) => divergences.push(format!(
                "context '{key}' mismatch: expected {expected_val}, found {v}"
            )),
            None => divergences.push(format!("expected context '{key}' missing from document")),
        }
    }
    divergences
}

fn lookup_context_value<'a>(
    key: &str,
    context_claims: Option<&'a BTreeMap<String, serde_json::Value>>,
    critical_fields: Option<&'a BTreeMap<String, serde_json::Value>>,
) -> Option<&'a serde_json::Value> {
    if let Some(claims) = context_claims {
        if let Some(v) = claims.get(key) {
            return Some(v);
        }
        if let Some(env) = claims
            .get("environmental_snapshot")
            .and_then(|v| v.as_object())
        {
            if let Some(v) = env.get(key) {
                return Some(v);
            }
        }
    }
    if let Some(cf) = critical_fields {
        if let Some(v) = cf.get(key) {
            return Some(v);
        }
    }
    None
}

fn collect_trust_and_clock_advisories(
    trust_data: &TrustDataReport,
    clock_status: ClockStatus,
    advisories: &mut Vec<Advisory>,
) {
    match trust_data.staleness_tier {
        StalenessTier::Fresh => {}
        StalenessTier::ShortNotice => advisories.push(Advisory {
            code: "TRUST_BUNDLE_UPDATE_NOTICE".into(),
            severity: AdvisorySeverity::Info,
            message: format!(
                "Local trust bundle is {} days old; schedule a routine assisted update.",
                trust_data.age_days
            ),
        }),
        StalenessTier::MediumStale => advisories.push(Advisory {
            code: "TRUST_BUNDLE_STALE".into(),
            severity: AdvisorySeverity::Warning,
            message: format!(
                "Local trust bundle is {} days old (stale); contact a recognized technician for reinstallation.",
                trust_data.age_days
            ),
        }),
        StalenessTier::ExpiredForSign => advisories.push(Advisory {
            code: "TRUST_BUNDLE_EXPIRED_FOR_SIGNING".into(),
            severity: AdvisorySeverity::Warning,
            message: format!(
                "Local trust bundle is {} days old (> 365d). Signing is blocked, but verification remains active.",
                trust_data.age_days
            ),
        }),
    }

    match clock_status {
        ClockStatus::Ok => {}
        ClockStatus::DriftWithinTolerance => advisories.push(Advisory {
            code: "CLOCK_DRIFT_WITHIN_TOLERANCE".into(),
            severity: AdvisorySeverity::Info,
            message: "System clock is slightly behind trust bundle issuance timestamp but within ±300s tolerance.".into(),
        }),
        ClockStatus::AnomalyDetected => advisories.push(Advisory {
            code: "CLOCK_ANOMALY_DETECTED".into(),
            severity: AdvisorySeverity::Warning,
            message: "System date/time alteration detected; correct the system clock (verification remains allowed).".into(),
        }),
    }
}

fn failed_qr_result(
    detected_mime: String,
    advisories: Vec<Advisory>,
    trust_data: TrustDataReport,
    audit_trail: AuditTrail,
    status: VerificationStatus,
) -> VerificationResult {
    VerificationResult {
        status,
        is_valid: false,
        source: VerificationSource {
            origin: "printed_scan".into(),
            channel: "qr_code".into(),
            decode_confidence: 1.0,
            index_resolved: false,
        },
        advisories,
        checks: VerificationChecks {
            integrity: IntegrityCheck {
                passed: false,
                coverage_exhaustive: false,
                computed_hash: None,
                envelope_hash: None,
            },
            author_signature: AuthorSignatureCheck {
                passed: false,
                signer_id: None,
                signer_kid: None,
            },
            corporate_authority: CorporateAuthorityCheck {
                passed: false,
                organization_id: None,
                organization_name: None,
                mandate_id: None,
            },
            mandate_compliance: MandateComplianceCheck {
                passed: false,
                expired: false,
                revoked: false,
                context_divergences: Vec::new(),
            },
            format_consistency: FormatConsistencyCheck {
                passed: detected_mime == "image/png" || detected_mime == "image/jpeg",
                declared: "qr_code".into(),
                detected: format!("qr_code ({detected_mime})"),
            },
        },
        trust_data,
        envelope: None,
        audit_trail,
    }
}

fn indeterminate_qr_result(
    projection: PrintProjectionPayload,
    advisories: Vec<Advisory>,
    trust_data: TrustDataReport,
    audit_trail: AuditTrail,
) -> VerificationResult {
    let env_hex = hex::encode(projection.envelope_sha256);
    let short_code = qr::format_short_code(&projection.envelope_sha256);
    VerificationResult {
        status: VerificationStatus::Indeterminate,
        is_valid: false,
        source: VerificationSource {
            origin: "printed_scan".into(),
            channel: "qr_code".into(),
            decode_confidence: 1.0,
            index_resolved: false,
        },
        advisories,
        checks: VerificationChecks {
            integrity: IntegrityCheck {
                passed: true,
                coverage_exhaustive: true,
                computed_hash: Some(env_hex.clone()),
                envelope_hash: Some(env_hex),
            },
            author_signature: AuthorSignatureCheck {
                passed: false,
                signer_id: Some(projection.author_id.clone()),
                signer_kid: Some(projection.author_public_key_kid.clone()),
            },
            corporate_authority: CorporateAuthorityCheck {
                passed: false,
                organization_id: Some(projection.org_id.clone()),
                organization_name: Some(projection.org_name.clone()),
                mandate_id: Some(projection.mandate_id.clone()),
            },
            mandate_compliance: MandateComplianceCheck {
                passed: false,
                expired: false,
                revoked: false,
                context_divergences: Vec::new(),
            },
            format_consistency: FormatConsistencyCheck {
                passed: true,
                declared: "qr_code".into(),
                detected: "qr_code".into(),
            },
        },
        trust_data,
        envelope: Some(EnvelopeBundle {
            mandate: None,
            attestation: None,
            print_projection: Some(projection.clone()),
            envelope_sha256: Some(projection.envelope_sha256),
            short_code: Some(short_code),
        }),
        audit_trail,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use chrono::{Duration, TimeZone};
    use image::codecs::jpeg::JpegEncoder;

    use super::*;
    use crate::clock::FixedClock;
    use crate::crypto::{sign_mandate, sign_trust_bundle};
    use crate::model::OrganizationRecord;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "acap_compliance_test_{}_{}_{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct TestFixture {
        dist_kp: Keypair,
        org_kp: Keypair,
        author_kp: Keypair,
        org_id: String,
        author_kid: String,
        t0: DateTime<Utc>,
        trust_bundle_payload: TrustBundlePayload,
        trust_bundle_cose: Vec<u8>,
        mandate_payload: MandatePayload,
        mandate_cose: Vec<u8>,
        sample_pdf: Vec<u8>,
    }

    impl TestFixture {
        fn new() -> Self {
            let dist_kp = Keypair::generate();
            let org_kp = Keypair::generate();
            let author_kp = Keypair::generate();
            let org_id = "org_ao_5412093".to_string();
            let author_kid = "org_ao_5412093:usr_948201:2026-10".to_string();
            let t0 = Utc.with_ymd_and_hms(2026, 10, 14, 12, 0, 0).unwrap();

            let mut pre_keys = BTreeMap::new();
            pre_keys.insert(author_kid.clone(), author_kp.public_hex());

            let trust_bundle_payload = TrustBundlePayload {
                version: "2026-10-14".into(),
                sequence: 1,
                issued_at: t0,
                organizations: vec![OrganizationRecord {
                    org_id: org_id.clone(),
                    org_name: "Empresa Emissora Lda".into(),
                    tax_id: "5412093".into(),
                    org_root_pubkey: org_kp.public_hex(),
                    pre_registered_author_keys: pre_keys,
                }],
                revoked_kids: BTreeMap::new(),
                revoked_mandate_ids: BTreeMap::new(),
            };
            let trust_bundle_cose =
                sign_trust_bundle(&trust_bundle_payload, dist_kp.secret_bytes(), "hangalo-root")
                    .unwrap();

            let mandate_payload = MandatePayload {
                mandate_id: "mnd_7f2a19".into(),
                org_id: org_id.clone(),
                author_id: "usr_948201".into(),
                author_public_key_kid: author_kid.clone(),
                role: "Diretor Operacional".into(),
                issued_at: t0,
                expires_at: t0 + Duration::days(10),
                scope: "internal_audit".into(),
            };
            let mandate_cose = sign_mandate(&mandate_payload, org_kp.secret_bytes()).unwrap();

            let sample_pdf = pdf::create_sample_pdf(
                "Contrato Comercial ACAP",
                &[
                    "Referencia: CTR-2026-00812",
                    "Valor: 500000.00 AOA",
                    "Decisao: Aprovado",
                ],
            )
            .unwrap();

            Self {
                dist_kp,
                org_kp,
                author_kp,
                org_id,
                author_kid,
                t0,
                trust_bundle_payload,
                trust_bundle_cose,
                mandate_payload,
                mandate_cose,
                sample_pdf,
            }
        }

        fn sign_default(&self, at: DateTime<Utc>, store: Option<&GenerationStore>) -> SignOutput {
            let mut context_claims = BTreeMap::new();
            context_claims.insert(
                "environmental_snapshot".into(),
                serde_json::json!({
                    "capture_device_uuid": "dev_pc_luanda_01"
                }),
            );
            let mut critical_fields = BTreeMap::new();
            critical_fields.insert("referencia".into(), serde_json::json!("CTR-2026-00812"));
            critical_fields.insert("valor".into(), serde_json::json!("500000.00 AOA"));
            critical_fields.insert("decisao".into(), serde_json::json!("Aprovado"));

            let clock = FixedClock::new(at);
            let req = SignRequest {
                document_bytes: &self.sample_pdf,
                author_private_key: self.author_kp.secret_bytes(),
                mandate_cose: &self.mandate_cose,
                trust_bundle_cose: &self.trust_bundle_cose,
                distributor_pubkey: Some(&self.dist_kp.public_bytes()),
                context_claims,
                critical_fields,
                predecessor_manifest_hash: None,
                format_override: None,
                store,
                store_backend: None,
                trust_floor: None,
                sdk_license_cose: None,
                require_sdk_license: false,
                requested_features: &[],
                company_profile: None,
                detect_agt_qr: false,
                clock: &clock,
            };
            sign(&req).unwrap()
        }
    }

    #[test]
    fn full_digital_sign_inspect_verify_and_print_export_pipeline() {
        let fx = TestFixture::new();
        let store_dir = temp_dir("digital");
        let store = GenerationStore::open(&store_dir).unwrap();

        let sign_out = fx.sign_default(fx.t0 + Duration::days(1), Some(&store));
        assert!(sign_out.short_code.starts_with("ACAP-"));
        assert!(sign_out.critical_fields_cbor_bytes <= 256);

        // inspect() extracts full envelope without private keys or trust bundle
        let inspected = inspect(&sign_out.signed_document).unwrap().unwrap();
        assert_eq!(inspected.envelope_sha256, Some(sign_out.envelope_sha256));
        assert_eq!(inspected.short_code.as_deref(), Some(sign_out.short_code.as_str()));
        let proj = inspected.print_projection.unwrap();
        let att = inspected.attestation.unwrap();
        // v1.3 §2.2: signed_at mirrored identically to print_projection.issued_at
        assert_eq!(att.signed_at(), Some(proj.issued_at));
        // v1.3 §2.3: capture_device_uuid automatically mirrored into critical_fields
        assert_eq!(
            proj.critical_fields.get("capture_device_uuid"),
            Some(&serde_json::json!("dev_pc_luanda_01"))
        );

        // verify() digital PDF with matching expected_context passes all 5 checks
        let v_clock = FixedClock::new(fx.t0 + Duration::days(2));
        let mut expected_ctx = BTreeMap::new();
        expected_ctx.insert(
            "capture_device_uuid".into(),
            serde_json::json!("dev_pc_luanda_01"),
        );
        let v_res = verify(&VerifyRequest {
            input_bytes: &sign_out.signed_document,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: expected_ctx,
            local_org_id: Some(&fx.org_id),
            store: Some(&store),
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap();
        assert!(v_res.is_valid);
        assert_eq!(v_res.status, VerificationStatus::Valid);
        assert!(v_res.checks.integrity.coverage_exhaustive);
        assert!(v_res.checks.author_signature.passed);
        assert!(v_res.checks.corporate_authority.passed);
        assert!(v_res.checks.mandate_compliance.passed);
        assert!(v_res.checks.format_consistency.passed);

        // Mismatched expected_context fails mandate_compliance with divergence
        let mut wrong_ctx = BTreeMap::new();
        wrong_ctx.insert(
            "capture_device_uuid".into(),
            serde_json::json!("dev_pc_other_99"),
        );
        let v_bad_ctx = verify_digital(&VerifyRequest {
            input_bytes: &sign_out.signed_document,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: wrong_ctx,
            local_org_id: Some(&fx.org_id),
            store: Some(&store),
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap();
        assert!(!v_bad_ctx.is_valid);
        assert!(!v_bad_ctx.checks.mandate_compliance.passed);
        assert!(!v_bad_ctx.checks.mandate_compliance.context_divergences.is_empty());

        // export_print_code and stamp_pdf_for_print require ZERO private keys
        let qr_art = export_print_code(&sign_out.signed_document, PrintChannel::Auto).unwrap();
        assert_eq!(qr_art.short_code, sign_out.short_code);
        let (stamped_pdf, stamped_qr) = stamp_pdf_for_print(&sign_out.signed_document).unwrap();
        assert_eq!(stamped_qr.short_code, sign_out.short_code);
        assert!(lopdf::Document::load_mem(&stamped_pdf).is_ok());

        let _ = fs::remove_dir_all(&store_dir);
    }

    #[test]
    fn digital_attacks_body_tamper_shadow_append_and_polyglot_prefix() {
        let fx = TestFixture::new();
        let sign_out = fx.sign_default(fx.t0 + Duration::days(1), None);
        let v_clock = FixedClock::new(fx.t0 + Duration::days(2));

        // 1. 1-byte flip in PDF body -> integrity.passed == false
        let mut flipped = sign_out.signed_document.clone();
        flipped[100] ^= 0x01;
        let res_flip = verify_digital(&VerifyRequest {
            input_bytes: &flipped,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap();
        assert!(!res_flip.is_valid);
        assert!(!res_flip.checks.integrity.passed);

        // 2. Shadow attack: 1 byte appended after %%EOF -> coverage_exhaustive == false
        let mut shadow = sign_out.signed_document.clone();
        shadow.push(b' ');
        let res_shadow = verify_digital(&VerifyRequest {
            input_bytes: &shadow,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap();
        assert!(!res_shadow.is_valid);
        assert!(!res_shadow.checks.integrity.coverage_exhaustive);
        assert!(!res_shadow.checks.integrity.passed);

        // 3. Polyglot attack: bytes prepended before %PDF- -> format_consistency.passed == false
        let mut polyglot = b"POLYGLOT_HEADER".to_vec();
        polyglot.extend_from_slice(&sign_out.signed_document);
        let res_poly = verify(&VerifyRequest {
            input_bytes: &polyglot,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap();
        assert!(!res_poly.is_valid);
        assert!(!res_poly.checks.format_consistency.passed);
    }

    #[test]
    fn staleness_at_400_days_blocks_sign_while_verify_succeeds() {
        let fx = TestFixture::new();
        let sign_out = fx.sign_default(fx.t0 + Duration::days(1), None);

        // At +400 days: sign() MUST fail with TrustBundleExpiredForSigning
        let clock_400 = FixedClock::new(fx.t0 + Duration::days(400));
        let sign_err = sign(&SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &fx.mandate_cose,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            sdk_license_cose: None,
            require_sdk_license: false,
            requested_features: &[],
            company_profile: None,
            detect_agt_qr: false,
            clock: &clock_400,
        })
        .unwrap_err();
        assert!(matches!(
            sign_err,
            AcapError::TrustBundleExpiredForSigning { age_days: 400 }
        ));

        // At +400 days: verify() on previously signed PDF MUST STILL SUCCEED with stale: true
        let v_res = verify(&VerifyRequest {
            input_bytes: &sign_out.signed_document,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &clock_400,
        })
        .unwrap();
        assert!(v_res.is_valid);
        assert!(v_res.trust_data.stale);
        assert_eq!(v_res.trust_data.age_days, 400);
        assert_eq!(v_res.trust_data.staleness_tier, StalenessTier::ExpiredForSign);
    }

    #[test]
    fn clock_tolerance_minus_2m_passes_while_minus_2h_blocks_sign_only() {
        let fx = TestFixture::new();

        // -2 minutes from trust_bundle.issued_at: passes within ±5 min tolerance
        let clock_m2m = FixedClock::new(fx.t0 - Duration::seconds(120));
        let out_m2m = sign(&SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &fx.mandate_cose,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            sdk_license_cose: None,
            require_sdk_license: false,
            requested_features: &[],
            company_profile: None,
            detect_agt_qr: false,
            clock: &clock_m2m,
        })
        .unwrap();
        assert_eq!(out_m2m.clock_status, ClockStatus::DriftWithinTolerance);

        // -2 hours: sign() blocked with ClockAnomalyBlocked; verify() remains allowed
        let clock_m2h = FixedClock::new(fx.t0 - Duration::hours(2));
        let err = sign(&SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &fx.mandate_cose,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            sdk_license_cose: None,
            require_sdk_license: false,
            requested_features: &[],
            company_profile: None,
            detect_agt_qr: false,
            clock: &clock_m2h,
        })
        .unwrap_err();
        assert!(matches!(err, AcapError::ClockAnomalyBlocked));

        let v_res = verify(&VerifyRequest {
            input_bytes: &out_m2m.signed_document,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &clock_m2h,
        })
        .unwrap();
        assert!(v_res.is_valid);
        assert_eq!(v_res.audit_trail.clock_status, ClockStatus::AnomalyDetected);
    }

    #[test]
    fn non_retroactive_revocation_before_vs_after_signed_at() {
        let fx = TestFixture::new();

        // Doc A signed legitimately at day 2
        let doc_before = fx.sign_default(fx.t0 + Duration::days(2), None);
        // Doc B signed at day 6 using the old unrevoked trust bundle
        let doc_after = fx.sign_default(fx.t0 + Duration::days(6), None);

        // Distributor publishes updated trust bundle revoking mnd_7f2a19 effective day 5
        let mut updated_tb = fx.trust_bundle_payload.clone();
        updated_tb.version = "2026-10-19".into();
        updated_tb.issued_at = fx.t0 + Duration::days(5);
        updated_tb
            .revoked_mandate_ids
            .insert("mnd_7f2a19".into(), fx.t0 + Duration::days(5));
        let updated_tb_cose =
            sign_trust_bundle(&updated_tb, fx.dist_kp.secret_bytes(), "hangalo-root").unwrap();

        let v_clock = FixedClock::new(fx.t0 + Duration::days(7));

        // Doc A (day 2 < revocation day 5) MUST remain VALID (non-retroactive per v1.0 §4.4)
        let res_before = verify(&VerifyRequest {
            input_bytes: &doc_before.signed_document,
            trust_bundle_cose: &updated_tb_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap();
        assert!(res_before.is_valid);
        assert!(!res_before.checks.mandate_compliance.revoked);
        assert!(res_before
            .advisories
            .iter()
            .any(|a| a.code == "POST_SIGN_REVOCATION_NOTICE"));

        // Doc B (day 6 >= revocation day 5) MUST be INVALID with revoked == true
        let res_after = verify(&VerifyRequest {
            input_bytes: &doc_after.signed_document,
            trust_bundle_cose: &updated_tb_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap();
        assert!(!res_after.is_valid);
        assert!(res_after.checks.mandate_compliance.revoked);

        // Attempting new sign() at day 6 against updated bundle fails immediately
        let sign_clock = FixedClock::new(fx.t0 + Duration::days(6));
        assert!(matches!(
            sign(&SignRequest {
                document_bytes: &fx.sample_pdf,
                author_private_key: fx.author_kp.secret_bytes(),
                mandate_cose: &fx.mandate_cose,
                trust_bundle_cose: &updated_tb_cose,
                distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
                context_claims: BTreeMap::new(),
                critical_fields: BTreeMap::new(),
                predecessor_manifest_hash: None,
                format_override: None,
                store: None,
                store_backend: None,
                trust_floor: None,
                sdk_license_cose: None,
                require_sdk_license: false,
                requested_features: &[],
                company_profile: None,
                detect_agt_qr: false,
                clock: &sign_clock,
            })
            .unwrap_err(),
            AcapError::InvalidMandate(_)
        ));
    }

    #[test]
    fn critical_fields_over_256_bytes_rejected_by_sign() {
        let fx = TestFixture::new();
        let clock = FixedClock::new(fx.t0 + Duration::days(1));
        let mut huge_fields = BTreeMap::new();
        huge_fields.insert("oversized".into(), serde_json::json!("A".repeat(270)));

        let err = sign(&SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &fx.mandate_cose,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
            context_claims: BTreeMap::new(),
            critical_fields: huge_fields,
            predecessor_manifest_hash: None,
            format_override: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            sdk_license_cose: None,
            require_sdk_license: false,
            requested_features: &[],
            company_profile: None,
            detect_agt_qr: false,
            clock: &clock,
        })
        .unwrap_err();
        assert!(matches!(err, AcapError::CriticalFieldsTooLarge { .. }));
    }

    #[test]
    fn printed_qr_verification_all_four_generation_store_branches_and_tamper_detection() {
        let fx = TestFixture::new();
        let store_dir = temp_dir("qr_full");
        let empty_outdated_dir = temp_dir("qr_outdated");
        let empty_synced_dir = temp_dir("qr_missing");

        let full_store = GenerationStore::open(&store_dir).unwrap();
        let outdated_store = GenerationStore::open(&empty_outdated_dir).unwrap();
        let synced_empty_store = GenerationStore::open(&empty_synced_dir).unwrap();

        let sign_ts = fx.t0 + Duration::days(1);
        let sign_out = fx.sign_default(sign_ts, Some(&full_store));

        // Configure sync timestamps for Branches 3 and 4
        outdated_store
            .record_sync_timestamp(sign_ts - Duration::hours(1), None)
            .unwrap();
        synced_empty_store
            .record_sync_timestamp(sign_ts + Duration::hours(1), None)
            .unwrap();

        // Export QR PNG and also re-encode as JPEG quality 75 (simulated phone camera photo)
        let qr_art = export_print_code(&sign_out.signed_document, PrintChannel::Qr).unwrap();
        let rgb = image::load_from_memory(&qr_art.png_bytes).unwrap().to_rgb8();
        let mut jpeg_bytes = Vec::new();
        let mut enc = JpegEncoder::new_with_quality(&mut jpeg_bytes, 75);
        enc.encode_image(&rgb).unwrap();

        let v_clock = FixedClock::new(sign_ts + Duration::hours(3));
        let mut mnd_repo = MandateRepository::new();
        mnd_repo.add_mandate_cose(fx.mandate_cose.clone()).unwrap();

        // Branch 1: External organization (qr.org_id != local.org_id)
        let res_ext = verify(&VerifyRequest {
            input_bytes: &jpeg_bytes,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some("org_external_999"),
            store: Some(&full_store),
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap();
        assert!(res_ext.is_valid);
        assert_eq!(res_ext.source.origin, "printed_scan");
        assert!(!res_ext.source.index_resolved);
        assert!(res_ext
            .advisories
            .iter()
            .any(|a| a.code == "EXTERNAL_ORGANIZATION"));

        // Branch 2a: Internal resolved (qr.org_id == local.org_id and found in generation_store)
        let res_resolved = verify(&VerifyRequest {
            input_bytes: &jpeg_bytes,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: Some(&full_store),
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap();
        assert!(res_resolved.is_valid);
        assert!(res_resolved.source.index_resolved);
        let env = res_resolved.envelope.as_ref().unwrap();
        assert!(env.mandate.is_some());
        assert!(env.attestation.is_some());
        assert!(env.print_projection.is_some());

        // Branch 3: Internal outdated local index (index_timestamp > last_sync) + MandateRepository
        let res_outdated = verify(&VerifyRequest {
            input_bytes: &qr_art.png_bytes,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: Some(&outdated_store),
            store_backend: None,
            trust_floor: None,
            mandate_repo: Some(&mnd_repo),
            clock: &v_clock,
        })
        .unwrap();
        assert!(res_outdated.is_valid);
        assert!(!res_outdated.source.index_resolved);
        assert!(res_outdated.envelope.as_ref().unwrap().mandate.is_some());
        assert!(res_outdated
            .advisories
            .iter()
            .any(|a| a.code == "LOCAL_INDEX_OUTDATED"));

        // Branch 4: Internal missing record (index_timestamp <= last_sync)
        let res_missing = verify(&VerifyRequest {
            input_bytes: &qr_art.png_bytes,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: Some(&synced_empty_store),
            store_backend: None,
            trust_floor: None,
            mandate_repo: Some(&mnd_repo),
            clock: &v_clock,
        })
        .unwrap();
        assert!(res_missing.is_valid);
        assert!(!res_missing.source.index_resolved);
        assert!(res_missing
            .advisories
            .iter()
            .any(|a| a.code == "RECORD_MISSING_FROM_INDEX"));

        // Branch 2b: Tampered store record MUST be caught via SHA-256 mismatch!
        let mut tampered_rec = full_store.get(&sign_out.envelope_sha256).unwrap().unwrap();
        tampered_rec.attestation_cose[0] ^= 0xff;
        let tampered_cbor = to_deterministic_cbor(&tampered_rec).unwrap();
        fs::write(full_store.record_path(&sign_out.envelope_sha256), tampered_cbor).unwrap();

        let res_tampered = verify(&VerifyRequest {
            input_bytes: &qr_art.png_bytes,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: Some(&full_store),
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap();
        assert!(!res_tampered.is_valid);
        assert_eq!(res_tampered.status, VerificationStatus::Invalid);
        assert!(!res_tampered.checks.integrity.passed);
        assert!(res_tampered
            .advisories
            .iter()
            .any(|a| a.code == "STORE_RECORD_TAMPERED"));

        let _ = fs::remove_dir_all(&store_dir);
        let _ = fs::remove_dir_all(&empty_outdated_dir);
        let _ = fs::remove_dir_all(&empty_synced_dir);
    }

    #[test]
    fn mandate_repository_import_and_rogue_mandate_rejection() {
        let fx = TestFixture::new();
        let mnd_dir = temp_dir("mnd_repo");

        let mut repo = MandateRepository::new();
        let imported = repo
            .import_verified_mandate(&mnd_dir, &fx.mandate_cose, &fx.trust_bundle_payload)
            .unwrap();
        assert_eq!(imported, fx.mandate_payload);
        assert_eq!(imported.author_public_key_kid, fx.author_kid);

        // Reload from disk and confirm .acap-mnd file persists
        let reloaded = MandateRepository::load_from_dir(&mnd_dir).unwrap();
        assert_eq!(reloaded.len(), 1);
        assert!(reloaded.get_cose(&fx.mandate_payload.mandate_id).is_some());

        // Rogue org key signing a fake mandate MUST be rejected
        let rogue_org_kp = Keypair::generate();
        let fake_mnd_cose = sign_mandate(&fx.mandate_payload, rogue_org_kp.secret_bytes()).unwrap();
        assert!(repo
            .import_verified_mandate(&mnd_dir, &fake_mnd_cose, &fx.trust_bundle_payload)
            .is_err());

        // Expired mandate signed with valid org_kp MUST be rejected by sign()
        let mut expired_mnd = fx.mandate_payload.clone();
        expired_mnd.mandate_id = "mnd_expired".into();
        expired_mnd.expires_at = fx.t0 + Duration::hours(1);
        let expired_mnd_cose = sign_mandate(&expired_mnd, fx.org_kp.secret_bytes()).unwrap();
        let late_clock = FixedClock::new(fx.t0 + Duration::days(2));
        let err = sign(&SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &expired_mnd_cose,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            sdk_license_cose: None,
            require_sdk_license: false,
            requested_features: &[],
            company_profile: None,
            detect_agt_qr: false,
            clock: &late_clock,
        })
        .unwrap_err();
        assert!(matches!(err, AcapError::InvalidMandate(_)));

        let _ = fs::remove_dir_all(&mnd_dir);
    }

    #[test]
    fn swapped_store_mandate_and_mismatched_digital_print_projection_are_rejected() {
        let fx = TestFixture::new();
        let store_dir = temp_dir("swap_mandate");
        let store = GenerationStore::open(&store_dir).unwrap();
        let sign_ts = fx.t0 + Duration::days(1);
        let sign_out = fx.sign_default(sign_ts, Some(&store));
        let qr_art = export_print_code(&sign_out.signed_document, PrintChannel::Qr).unwrap();

        // 1. Swap record.mandate_cose in GenerationStore with another valid org-signed mandate
        //    sharing the same mandate_id (e.g., altered author_role and extended expiry) while
        //    keeping record.attestation_cose untouched so SHA-256(attestation_cose) still matches.
        let mut swapped_mnd = fx.mandate_payload.clone();
        swapped_mnd.role = "CEO Forjado".into();
        swapped_mnd.expires_at = fx.t0 + Duration::days(365);
        let swapped_mnd_cose = sign_mandate(&swapped_mnd, fx.org_kp.secret_bytes()).unwrap();

        let mut rec = store.get(&sign_out.envelope_sha256).unwrap().unwrap();
        rec.mandate_cose = swapped_mnd_cose;
        let rec_cbor = to_deterministic_cbor(&rec).unwrap();
        fs::write(store.record_path(&sign_out.envelope_sha256), rec_cbor).unwrap();

        let v_clock = FixedClock::new(sign_ts + Duration::hours(1));
        let res_swapped = verify(&VerifyRequest {
            input_bytes: &qr_art.png_bytes,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: Some(&store),
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap();
        assert!(!res_swapped.is_valid);
        assert_eq!(res_swapped.status, VerificationStatus::Invalid);
        assert!(!res_swapped.checks.integrity.passed);
        assert!(res_swapped
            .advisories
            .iter()
            .any(|a| a.code == "STORE_RECORD_TAMPERED"));

        // 2. Digital PDF with sibling print_cose carrying mismatched author_role / org_name
        //    MUST fail verify_digital() author_signature check with PRINT_PROJECTION_MISMATCH.
        let (bad_print_pdf, _) = pdf::embed_jumbf_incremental(&fx.sample_pdf, |regions, hash| {
            let mut ctx = BTreeMap::new();
            ctx.insert(
                "environmental_snapshot".into(),
                serde_json::json!({
                    "signed_at": sign_ts.to_rfc3339_opts(SecondsFormat::Secs, true)
                }),
            );
            let att = FileAttestationPayload {
                version: PROTOCOL_VERSION.to_string(),
                mandate_id: fx.mandate_payload.mandate_id.clone(),
                document: DocumentInfo {
                    declared_format: pdf::PDF_MIME.to_string(),
                    hash_algorithm: "SHA-256".to_string(),
                    coverage_index: regions.to_vec(),
                    content_hash: hash,
                },
                context_claims: ctx,
                predecessor_manifest_hash: None,
            };
            let att_cbor = to_deterministic_cbor(&att)?;
            let att_cose = sign_cose_sign1(&att_cbor, fx.author_kp.secret_bytes(), &fx.author_kid)?;
            let env_sha = sha256(&att_cose);

            let mismatched_proj = PrintProjectionPayload {
                org_id: fx.org_id.clone(),
                org_name: "Empresa Emissora Lda".into(),
                author_id: fx.mandate_payload.author_id.clone(),
                author_role: "Cargo Divergente".into(), // mismatch vs mandate.role!
                mandate_id: fx.mandate_payload.mandate_id.clone(),
                author_public_key_kid: fx.author_kid.clone(),
                issued_at: sign_ts,
                envelope_sha256: env_sha,
                index_timestamp: sign_ts,
                critical_fields: BTreeMap::new(),
            };
            let print_cbor = encode_print_projection_cbor(&mismatched_proj)?;
            let print_cose =
                sign_cose_sign1(&print_cbor, fx.author_kp.secret_bytes(), &fx.author_kid)?;

            jumbf::pack_jumbf(&RawEnvelopeBundle {
                mandate_cose: fx.mandate_cose.clone(),
                attestation_cose: att_cose,
                print_cose,
            })
        })
        .unwrap();

        let res_bad_print = verify_digital(&VerifyRequest {
            input_bytes: &bad_print_pdf,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: None,
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap();
        assert!(!res_bad_print.is_valid);
        assert_eq!(res_bad_print.status, VerificationStatus::Invalid);
        assert!(!res_bad_print.checks.author_signature.passed);
        assert!(res_bad_print
            .advisories
            .iter()
            .any(|a| a.code == "PRINT_PROJECTION_MISMATCH"));

        let _ = fs::remove_dir_all(&store_dir);
    }

    #[test]
    fn trust_floor_blocks_rolled_back_revocation_bypass_across_sign_and_verify() {
        let fx = TestFixture::new();
        let store_dir = temp_dir("rollback_store");
        let explicit_floor_dir = temp_dir("rollback_explicit_floor");
        let store = GenerationStore::open(&store_dir).unwrap();
        let explicit_floor = TrustFloorStore::open(&explicit_floor_dir).unwrap();

        // 1. Sign a document at day 1 with bundle v1 (sequence=1) -> persists floor v1 in store
        let sign_out = fx.sign_default(fx.t0 + Duration::days(1), Some(&store));
        let qr_art = export_print_code(&sign_out.signed_document, PrintChannel::Qr).unwrap();
        assert_eq!(sign_out.trust_data.sequence, 1);
        assert_eq!(
            store.trust_floor_store().read_floor().unwrap().unwrap().max_sequence,
            1
        );

        // 2. Hangalo issues bundle v2 (sequence=2, issued_at=t0+3d) revoking mnd_7f2a19 effective t0+3d
        let mut tb_v2 = fx.trust_bundle_payload.clone();
        tb_v2.version = "2026-10-17".into();
        tb_v2.sequence = 2;
        tb_v2.issued_at = fx.t0 + Duration::days(3);
        tb_v2
            .revoked_mandate_ids
            .insert("mnd_7f2a19".into(), fx.t0 + Duration::days(3));
        let tb_v2_cose =
            sign_trust_bundle(&tb_v2, fx.dist_kp.secret_bytes(), "hangalo-root").unwrap();

        // 3. Verifying day-1 document against bundle v2 advances both store floor and explicit floor to v2
        let v_clock = FixedClock::new(fx.t0 + Duration::days(4));
        let v_res = verify(&VerifyRequest {
            input_bytes: &sign_out.signed_document,
            trust_bundle_cose: &tb_v2_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: Some(&store),
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap();
        assert!(v_res.is_valid);
        assert_eq!(v_res.trust_data.sequence, 2);
        assert_eq!(
            store.trust_floor_store().read_floor().unwrap().unwrap().max_sequence,
            2
        );

        let v_qr_v2 = verify_printed_image(&VerifyRequest {
            input_bytes: &qr_art.png_bytes,
            trust_bundle_cose: &tb_v2_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: None,
            store_backend: None,
            trust_floor: Some(&explicit_floor),
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap();
        assert!(v_qr_v2.is_valid);
        assert_eq!(explicit_floor.read_floor().unwrap().unwrap().max_sequence, 2);

        // 4. Subsequent sign() with rolled-back bundle v1 MUST fail with TrustBundleRollbackRejected
        let sign_rollback_err = sign(&SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &fx.mandate_cose,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: Some(&store),
            store_backend: None,
            trust_floor: None,
            sdk_license_cose: None,
            require_sdk_license: false,
            requested_features: &[],
            company_profile: None,
            detect_agt_qr: false,
            clock: &v_clock,
        })
        .unwrap_err();
        assert!(matches!(
            sign_rollback_err,
            AcapError::TrustBundleRollbackRejected {
                bundle_seq: 1,
                floor_seq: 2,
                ..
            }
        ));

        // 5. Subsequent verify() (both digital PDF and printed QR) with rolled-back bundle v1 MUST fail
        let verify_dig_err = verify_digital(&VerifyRequest {
            input_bytes: &sign_out.signed_document,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: Some(&store),
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap_err();
        assert!(matches!(
            verify_dig_err,
            AcapError::TrustBundleRollbackRejected {
                bundle_seq: 1,
                floor_seq: 2,
                ..
            }
        ));

        let verify_qr_err = verify_printed_image(&VerifyRequest {
            input_bytes: &qr_art.png_bytes,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: None,
            store_backend: None,
            trust_floor: Some(&explicit_floor),
            mandate_repo: None,
            clock: &v_clock,
        })
        .unwrap_err();
        assert!(matches!(
            verify_qr_err,
            AcapError::TrustBundleRollbackRejected {
                bundle_seq: 1,
                floor_seq: 2,
                ..
            }
        ));

        let _ = fs::remove_dir_all(&store_dir);
        let _ = fs::remove_dir_all(&explicit_floor_dir);
    }

    #[test]
    fn unverified_sign_never_poisons_trust_floor_but_still_enforces_existing_floor() {
        let fx = TestFixture::new();
        let floor_dir = temp_dir("anti_poison_floor");
        let floor_store = TrustFloorStore::open(&floor_dir).unwrap();

        // Attacker crafts a fake unverified bundle signed by a rogue key with huge sequence/future date
        let rogue_dist = Keypair::generate();
        let mut poisoned_tb = fx.trust_bundle_payload.clone();
        poisoned_tb.version = "2099-01-01-dos".into();
        poisoned_tb.sequence = 999_999;
        poisoned_tb.issued_at = fx.t0 + Duration::days(30);
        let poisoned_cose =
            sign_trust_bundle(&poisoned_tb, rogue_dist.secret_bytes(), "rogue").unwrap();

        let future_mnd = MandatePayload {
            issued_at: fx.t0,
            expires_at: fx.t0 + Duration::days(60),
            ..fx.mandate_payload.clone()
        };
        let future_mnd_cose = sign_mandate(&future_mnd, fx.org_kp.secret_bytes()).unwrap();

        // 1. Unverified sign (distributor_pubkey: None) succeeds locally WITHOUT writing trust_floor.json
        let poison_clock = FixedClock::new(fx.t0 + Duration::days(31));
        sign(&SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &future_mnd_cose,
            trust_bundle_cose: &poisoned_cose,
            distributor_pubkey: None,
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: None,
            store_backend: None,
            trust_floor: Some(&floor_store),
            sdk_license_cose: None,
            require_sdk_license: false,
            requested_features: &[],
            company_profile: None,
            detect_agt_qr: false,
            clock: &poison_clock,
        })
        .unwrap();
        assert_eq!(
            floor_store.read_floor().unwrap(),
            None,
            "unverified bundle MUST NOT create or advance trust_floor.json"
        );

        // 2. Legitimate Hangalo-authenticated bundle v2 (seq=2) advances floor cleanly
        let mut tb_v2 = fx.trust_bundle_payload.clone();
        tb_v2.sequence = 2;
        tb_v2.issued_at = fx.t0 + Duration::days(2);
        let tb_v2_cose =
            sign_trust_bundle(&tb_v2, fx.dist_kp.secret_bytes(), "hangalo-root").unwrap();
        let day3_clock = FixedClock::new(fx.t0 + Duration::days(3));
        sign(&SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &fx.mandate_cose,
            trust_bundle_cose: &tb_v2_cose,
            distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: None,
            store_backend: None,
            trust_floor: Some(&floor_store),
            sdk_license_cose: None,
            require_sdk_license: false,
            requested_features: &[],
            company_profile: None,
            detect_agt_qr: false,
            clock: &day3_clock,
        })
        .unwrap();
        assert_eq!(floor_store.read_floor().unwrap().unwrap().max_sequence, 2);

        // 3. Another unverified sign with poisoned seq=999_999 still does NOT advance max_sequence beyond 2
        sign(&SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &future_mnd_cose,
            trust_bundle_cose: &poisoned_cose,
            distributor_pubkey: None,
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: None,
            store_backend: None,
            trust_floor: Some(&floor_store),
            sdk_license_cose: None,
            require_sdk_license: false,
            requested_features: &[],
            company_profile: None,
            detect_agt_qr: false,
            clock: &poison_clock,
        })
        .unwrap();
        assert_eq!(floor_store.read_floor().unwrap().unwrap().max_sequence, 2);

        // 4. Unverified sign with rolled-back bundle v1 (seq=1 < 2) IS blocked by check_against_floor!
        let unverified_rollback_err = sign(&SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &fx.mandate_cose,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: None,
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: None,
            store_backend: None,
            trust_floor: Some(&floor_store),
            sdk_license_cose: None,
            require_sdk_license: false,
            requested_features: &[],
            company_profile: None,
            detect_agt_qr: false,
            clock: &day3_clock,
        })
        .unwrap_err();
        assert!(matches!(
            unverified_rollback_err,
            AcapError::TrustBundleRollbackRejected {
                bundle_seq: 1,
                floor_seq: 2,
                ..
            }
        ));

        let _ = fs::remove_dir_all(&floor_dir);
    }

    #[test]
    fn persisted_floor_at_400_days_allows_same_bundle_verify_while_blocking_sign() {
        let fx = TestFixture::new();
        let store_dir = temp_dir("floor_400d");
        let store = GenerationStore::open(&store_dir).unwrap();

        // Day 1: sign document and persist floor (seq=1, issued_at=t0)
        let sign_out = fx.sign_default(fx.t0 + Duration::days(1), Some(&store));
        let qr_art = export_print_code(&sign_out.signed_document, PrintChannel::Qr).unwrap();
        assert_eq!(
            store.trust_floor_store().read_floor().unwrap().unwrap().max_sequence,
            1
        );

        // Day 400 with the SAME bundle (`bundle == floor`):
        // sign() fails with TrustBundleExpiredForSigning (NOT TrustBundleRollbackRejected)
        let clock_400 = FixedClock::new(fx.t0 + Duration::days(400));
        let sign_err = sign(&SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &fx.mandate_cose,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: Some(&store),
            store_backend: None,
            trust_floor: None,
            sdk_license_cose: None,
            require_sdk_license: false,
            requested_features: &[],
            company_profile: None,
            detect_agt_qr: false,
            clock: &clock_400,
        })
        .unwrap_err();
        assert!(matches!(
            sign_err,
            AcapError::TrustBundleExpiredForSigning { age_days: 400 }
        ));

        // verify() (both digital PDF and printed QR) with `store` enabled STILL SUCCEEDS with stale: true
        let v_dig = verify(&VerifyRequest {
            input_bytes: &sign_out.signed_document,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: Some(&store),
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &clock_400,
        })
        .unwrap();
        assert!(v_dig.is_valid);
        assert!(v_dig.trust_data.stale);
        assert_eq!(v_dig.trust_data.age_days, 400);
        assert_eq!(v_dig.trust_data.staleness_tier, StalenessTier::ExpiredForSign);

        let v_qr = verify(&VerifyRequest {
            input_bytes: &qr_art.png_bytes,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: Some(&store),
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &clock_400,
        })
        .unwrap();
        assert!(v_qr.is_valid);
        assert!(v_qr.trust_data.stale);
        assert_eq!(v_qr.trust_data.age_days, 400);

        let _ = fs::remove_dir_all(&store_dir);
    }

    #[test]
    fn v16_sdk_license_enforcement_enterprise_oem_expiry_org_feature_and_unlocked_verify_print() {
        use crate::license::{sign_sdk_license, LicenseMode, SdkLicensePayload, SDK_LICENSE_VERSION};

        let fx = TestFixture::new();
        // Long-lived mandate so license expiry tests isolate license rules cleanly
        let mut long_mnd = fx.mandate_payload.clone();
        long_mnd.mandate_id = "mnd_long_sdk".into();
        long_mnd.expires_at = fx.t0 + Duration::days(300);
        let long_mnd_cose = sign_mandate(&long_mnd, fx.org_kp.secret_bytes()).unwrap();

        let ent_lic = SdkLicensePayload {
            version: SDK_LICENSE_VERSION.into(),
            license_id: "lic_ent_001".into(),
            licensee_name: "Empresa Emissora Lda".into(),
            license_mode: LicenseMode::Enterprise,
            allowed_org_ids: vec![fx.org_id.clone()],
            issued_at: fx.t0,
            expires_at: fx.t0 + Duration::days(60),
            tier: "enterprise".into(),
            features: vec!["pdf_sign".into(), "print_qr".into()],
            max_monthly_signatures: Some(50_000),
        };
        let ent_cose =
            sign_sdk_license(&ent_lic, fx.dist_kp.secret_bytes(), "hangalo-root").unwrap();

        let oem_lic = SdkLicensePayload {
            version: SDK_LICENSE_VERSION.into(),
            license_id: "lic_oem_001".into(),
            licensee_name: "DS Angola Lda".into(),
            license_mode: LicenseMode::OemPartner,
            allowed_org_ids: vec!["*".into()],
            issued_at: fx.t0,
            expires_at: fx.t0 + Duration::days(60),
            tier: "oem_isv".into(),
            features: vec!["pdf_sign".into(), "service_mandates".into()],
            max_monthly_signatures: None,
        };
        let oem_cose =
            sign_sdk_license(&oem_lic, fx.dist_kp.secret_bytes(), "hangalo-root").unwrap();

        let wrong_org_lic = SdkLicensePayload {
            allowed_org_ids: vec!["org_other_only".into()],
            ..ent_lic.clone()
        };
        let wrong_org_cose =
            sign_sdk_license(&wrong_org_lic, fx.dist_kp.secret_bytes(), "hangalo-root").unwrap();

        let day5 = FixedClock::new(fx.t0 + Duration::days(5));
        let day45 = FixedClock::new(fx.t0 + Duration::days(45)); // 15 days left -> <= 30d warning
        let day70 = FixedClock::new(fx.t0 + Duration::days(70)); // expired!

        // 1. Missing license when required -> LicenseMissing
        assert!(matches!(
            sign(&SignRequest {
                document_bytes: &fx.sample_pdf,
                author_private_key: fx.author_kp.secret_bytes(),
                mandate_cose: &long_mnd_cose,
                trust_bundle_cose: &fx.trust_bundle_cose,
                distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
                context_claims: BTreeMap::new(),
                critical_fields: BTreeMap::new(),
                predecessor_manifest_hash: None,
                format_override: None,
                store: None,
                store_backend: None,
                trust_floor: None,
                sdk_license_cose: None,
                require_sdk_license: true,
                requested_features: &["pdf_sign"],
                company_profile: None,
                detect_agt_qr: false,
                clock: &day5,
            })
            .unwrap_err(),
            AcapError::LicenseMissing
        ));

        // 2. Valid enterprise license at day 5 -> succeeds with NO expiry warning
        let ent_out = sign(&SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &long_mnd_cose,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            sdk_license_cose: Some(&ent_cose),
            require_sdk_license: true,
            requested_features: &["pdf_sign", "print_qr"],
            company_profile: None,
            detect_agt_qr: false,
            clock: &day5,
        })
        .unwrap();
        assert!(!ent_out
            .advisories
            .iter()
            .any(|a| a.code == "SDK_LICENSE_EXPIRING_SOON"));

        // 3. Valid OEM "*" license at day 45 (<= 30d left) -> succeeds WITH warning advisory
        let oem_out = sign(&SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &long_mnd_cose,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            sdk_license_cose: Some(&oem_cose),
            require_sdk_license: true,
            requested_features: &["pdf_sign", "service_mandates"],
            company_profile: None,
            detect_agt_qr: false,
            clock: &day45,
        })
        .unwrap();
        assert!(oem_out
            .advisories
            .iter()
            .any(|a| a.code == "SDK_LICENSE_EXPIRING_SOON"
                && a.severity == AdvisorySeverity::Warning));

        // 4. Unauthorized org_id -> LicenseOrgNotAuthorized
        assert!(matches!(
            sign(&SignRequest {
                document_bytes: &fx.sample_pdf,
                author_private_key: fx.author_kp.secret_bytes(),
                mandate_cose: &long_mnd_cose,
                trust_bundle_cose: &fx.trust_bundle_cose,
                distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
                context_claims: BTreeMap::new(),
                critical_fields: BTreeMap::new(),
                predecessor_manifest_hash: None,
                format_override: None,
                store: None,
                store_backend: None,
                trust_floor: None,
                sdk_license_cose: Some(&wrong_org_cose),
                require_sdk_license: true,
                requested_features: &["pdf_sign"],
                company_profile: None,
                detect_agt_qr: false,
                clock: &day5,
            })
            .unwrap_err(),
            AcapError::LicenseOrgNotAuthorized { .. }
        ));

        // 5. Missing required feature -> LicenseFeatureNotEnabled
        assert!(matches!(
            sign(&SignRequest {
                document_bytes: &fx.sample_pdf,
                author_private_key: fx.author_kp.secret_bytes(),
                mandate_cose: &long_mnd_cose,
                trust_bundle_cose: &fx.trust_bundle_cose,
                distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
                context_claims: BTreeMap::new(),
                critical_fields: BTreeMap::new(),
                predecessor_manifest_hash: None,
                format_override: None,
                store: None,
                store_backend: None,
                trust_floor: None,
                sdk_license_cose: Some(&ent_cose),
                require_sdk_license: true,
                requested_features: &["pdf_sign", "custom_qr_logo"],
                company_profile: None,
                detect_agt_qr: false,
                clock: &day5,
            })
            .unwrap_err(),
            AcapError::LicenseFeatureNotEnabled { .. }
        ));

        // 6. Expired license at day 70 -> blocks sign() with LicenseExpiredForSigning,
        //    while verify(), inspect(), export_print_code_with_style(), and
        //    stamp_pdf_for_print_with_options() remain 100% unlocked!
        assert!(matches!(
            sign(&SignRequest {
                document_bytes: &fx.sample_pdf,
                author_private_key: fx.author_kp.secret_bytes(),
                mandate_cose: &long_mnd_cose,
                trust_bundle_cose: &fx.trust_bundle_cose,
                distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
                context_claims: BTreeMap::new(),
                critical_fields: BTreeMap::new(),
                predecessor_manifest_hash: None,
                format_override: None,
                store: None,
                store_backend: None,
                trust_floor: None,
                sdk_license_cose: Some(&ent_cose),
                require_sdk_license: true,
                requested_features: &["pdf_sign"],
                company_profile: None,
                detect_agt_qr: false,
                clock: &day70,
            })
            .unwrap_err(),
            AcapError::LicenseExpiredForSigning { .. }
        ));

        let v_res = verify(&VerifyRequest {
            input_bytes: &ent_out.signed_document,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: None,
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &day70,
        })
        .unwrap();
        assert!(v_res.is_valid);
        assert!(inspect(&ent_out.signed_document).unwrap().is_some());

        let (styled_qr, report) = export_print_code_with_style(
            &ent_out.signed_document,
            &QrVisualStyle::default(),
            30.0,
            None,
        )
        .unwrap();
        assert!(report.passed);
        assert_eq!(styled_qr.short_code, ent_out.short_code);

        let stamp_opts = StampPdfOptions {
            placement: crate::pdf::QrPlacement {
                size_mm: 30.0,
                ..crate::pdf::QrPlacement::default()
            },
            ..StampPdfOptions::default()
        };
        let (stamped, _, stamp_report) =
            stamp_pdf_for_print_with_options(&ent_out.signed_document, &stamp_opts, None).unwrap();
        assert!(stamp_report.passed);
        assert!(lopdf::Document::load_mem(&stamped).is_ok());
    }

    #[test]
    fn v16_sign_injects_company_profile_and_agt_portal_url_and_stamps_with_logo_without_collision()
    {
        use crate::pdf::{PageSelection, QrAnchor, QrPlacement};
        use crate::qr::QrCaptionMode;
        use crate::template::{
            CompanyContacts, CompanyLogo, CompanyProfile, DefaultQrStyle,
            COMPANY_PROFILE_SCHEMA_VERSION,
        };
        use image::codecs::png::PngEncoder;
        use image::{ExtendedColorType, ImageEncoder, Rgb, RgbImage};

        let fx = TestFixture::new();
        let agt_url = "https://portaldocontribuinte.minfin.gov.ao/validar-fatura?f=FT2026-00142";
        let agt_invoice_pdf = pdf::create_sample_invoice_pdf_with_agt_qr(
            "FATURA FT 2026/00142",
            &["Cliente: Hangalo Tecnologias", "Total: 500000.00 AOA"],
            agt_url,
        )
        .unwrap();

        let mut logo_img = RgbImage::from_pixel(64, 64, Rgb([255, 255, 255]));
        for y in 10..54 {
            for x in 10..54 {
                logo_img.put_pixel(x, y, Rgb([10, 75, 130]));
            }
        }
        let mut raw_logo_png = Vec::new();
        PngEncoder::new(&mut raw_logo_png)
            .write_image(logo_img.as_raw(), 64, 64, ExtendedColorType::Rgb8)
            .unwrap();
        let logo = CompanyLogo::from_raw_image(&raw_logo_png, 0.14).unwrap();
        let logo_bytes = logo.decode_png_bytes().unwrap();

        let profile = CompanyProfile {
            schema_version: COMPANY_PROFILE_SCHEMA_VERSION.into(),
            org_id: fx.org_id.clone(),
            updated_at: fx.t0,
            trade_name: Some("Hangalo Cloud Empresarial".into()),
            branch_name: Some("Agência Talatona".into()),
            contacts: CompanyContacts {
                email: Some("faturacao@empresa.co.ao".into()),
                phone: Some("+244 923 000 000".into()),
                website: None,
                address: None,
            },
            center_logo: Some(logo.clone()),
            default_qr_style: DefaultQrStyle {
                caption_mode: QrCaptionMode::CompactCode,
                use_company_logo: true,
                logo_area_ratio: 0.14,
                default_size_mm: 25.0,
            },
        };

        let sign_clock = FixedClock::new(fx.t0 + Duration::days(1));

        // Foreign company_profile org_id must be rejected
        let mut wrong_profile = profile.clone();
        wrong_profile.org_id = "org_other_999".into();
        assert!(matches!(
            sign(&SignRequest {
                document_bytes: &agt_invoice_pdf,
                author_private_key: fx.author_kp.secret_bytes(),
                mandate_cose: &fx.mandate_cose,
                trust_bundle_cose: &fx.trust_bundle_cose,
                distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
                context_claims: BTreeMap::new(),
                critical_fields: BTreeMap::new(),
                predecessor_manifest_hash: None,
                format_override: None,
                store: None,
                store_backend: None,
                trust_floor: None,
                sdk_license_cose: None,
                require_sdk_license: false,
                requested_features: &[],
                company_profile: Some(&wrong_profile),
                detect_agt_qr: true,
                clock: &sign_clock,
            })
            .unwrap_err(),
            AcapError::TemplateValidation(_)
        ));

        // Valid sign with company_profile + detect_agt_qr
        let out = sign(&SignRequest {
            document_bytes: &agt_invoice_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &fx.mandate_cose,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: None,
            store_backend: None,
            trust_floor: None,
            sdk_license_cose: None,
            require_sdk_license: false,
            requested_features: &[],
            company_profile: Some(&profile),
            detect_agt_qr: true,
            clock: &sign_clock,
        })
        .unwrap();

        let v_res = verify(&VerifyRequest {
            input_bytes: &out.signed_document,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: None,
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &sign_clock,
        })
        .unwrap();
        assert!(v_res.is_valid);

        let att = v_res.envelope.unwrap().attestation.unwrap();
        let cp_claims = att.context_claims.get("company_profile").unwrap();
        assert_eq!(cp_claims["trade_name"], serde_json::json!("Hangalo Cloud Empresarial"));
        assert_eq!(cp_claims["center_logo_sha256"], serde_json::json!(logo.sha256_hex));
        let cp_str = serde_json::to_string(cp_claims).unwrap();
        assert!(!cp_str.contains("png_base64"));
        assert_eq!(
            att.context_claims["fiscal_links"]["agt_portal_url"],
            serde_json::json!(agt_url)
        );

        // Stamping over TopRight AGT QR collides -> QrCollisionWithExistingCode
        let colliding_opts = StampPdfOptions {
            placement: QrPlacement {
                page_selection: PageSelection::First,
                anchor: QrAnchor::TopRight,
                x_mm: None,
                y_mm: None,
                size_mm: 30.0,
            },
            style: QrVisualStyle {
                caption_mode: QrCaptionMode::CompactCode,
                use_company_logo: true,
                logo_area_ratio: 0.14,
                border: false,
            },
            prevent_qr_collision: true,
        };
        assert!(matches!(
            stamp_pdf_for_print_with_options(
                &out.signed_document,
                &colliding_opts,
                Some(&logo_bytes),
            )
            .unwrap_err(),
            AcapError::QrCollisionWithExistingCode { page: 1, .. }
        ));

        // Stamping at TopCenter with center company logo coexists cleanly with AGT QR!
        let safe_opts = StampPdfOptions {
            placement: QrPlacement {
                page_selection: PageSelection::First,
                anchor: QrAnchor::TopCenter,
                x_mm: None,
                y_mm: None,
                size_mm: 30.0,
            },
            style: QrVisualStyle {
                caption_mode: QrCaptionMode::CompactCode,
                use_company_logo: true,
                logo_area_ratio: 0.14,
                border: false,
            },
            prevent_qr_collision: true,
        };
        let (stamped_pdf, qr_art, report) =
            stamp_pdf_for_print_with_options(&out.signed_document, &safe_opts, Some(&logo_bytes))
                .unwrap();
        assert!(report.passed);
        assert!(report.decoded_roundtrip_ok);
        assert!(lopdf::Document::load_mem(&stamped_pdf).is_ok());

        // Decoded logo-branded QR image verifies cleanly
        let qr_verify = verify_printed_image(&VerifyRequest {
            input_bytes: &qr_art.png_bytes,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: None,
            store_backend: None,
            trust_floor: None,
            mandate_repo: None,
            clock: &sign_clock,
        })
        .unwrap();
        assert!(qr_verify.is_valid);
    }

    #[test]
    fn v16_sign_output_generation_record_cbor_bstr_and_pluggable_store_backend_verify() {
        use std::sync::RwLock;
        use ciborium::value::Value as CborValue;
        use crate::crypto::decode_cbor_value;

        struct CustomSqlLikeBackend {
            rows: RwLock<BTreeMap<[u8; 32], Vec<u8>>>,
            synced_at: Option<DateTime<Utc>>,
        }

        impl GenerationStoreBackend for CustomSqlLikeBackend {
            fn put_record(&self, envelope_sha256: &[u8; 32], record_cbor: &[u8]) -> Result<()> {
                self.rows
                    .write()
                    .unwrap()
                    .insert(*envelope_sha256, record_cbor.to_vec());
                Ok(())
            }
            fn get_record(&self, envelope_sha256: &[u8; 32]) -> Result<Option<Vec<u8>>> {
                Ok(self.rows.read().unwrap().get(envelope_sha256).cloned())
            }
            fn last_sync_at(&self) -> Result<Option<DateTime<Utc>>> {
                Ok(self.synced_at)
            }
        }

        let fx = TestFixture::new();
        let sign_ts = fx.t0 + Duration::days(1);
        let clock = FixedClock::new(sign_ts);

        let backend = CustomSqlLikeBackend {
            rows: RwLock::new(BTreeMap::new()),
            synced_at: Some(sign_ts + Duration::minutes(10)),
        };

        let out = sign(&SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &fx.mandate_cose,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: Some(&fx.dist_kp.public_bytes()),
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: None,
            store_backend: Some(&backend),
            trust_floor: None,
            sdk_license_cose: None,
            require_sdk_license: false,
            requested_features: &[],
            company_profile: None,
            detect_agt_qr: false,
            clock: &clock,
        })
        .unwrap();

        // Confirm SignOutput.generation_record_cbor uses canonical CBOR bstr for all COSE blobs
        let decoded = decode_cbor_value(&out.generation_record_cbor).unwrap();
        if let CborValue::Map(entries) = decoded {
            for field in ["envelope_sha256", "mandate_cose", "attestation_cose", "print_cose"] {
                let val = entries
                    .iter()
                    .find_map(|(k, v)| matches!(k, CborValue::Text(s) if s == field).then_some(v))
                    .unwrap();
                assert!(matches!(val, CborValue::Bytes(_)), "expected bstr for {field}");
            }
        } else {
            panic!("expected CBOR map");
        }

        // Printed QR resolves cleanly against the pluggable backend
        let qr = export_print_code(&out.signed_document, PrintChannel::Qr).unwrap();
        let v_res = verify_printed_image(&VerifyRequest {
            input_bytes: &qr.png_bytes,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: None,
            store_backend: Some(&backend),
            trust_floor: None,
            mandate_repo: None,
            clock: &clock,
        })
        .unwrap();
        assert!(v_res.is_valid);
        assert!(v_res.source.index_resolved);

        // Tampering the custom SQL backend row triggers STORE_RECORD_TAMPERED
        let mut tampered_rec: GenerationRecord = from_cbor(&out.generation_record_cbor).unwrap();
        tampered_rec.attestation_cose[0] ^= 0xff;
        let bad_cbor = to_deterministic_cbor(&tampered_rec).unwrap();
        backend.put_record(&out.envelope_sha256, &bad_cbor).unwrap();

        let v_tampered = verify_printed_image(&VerifyRequest {
            input_bytes: &qr.png_bytes,
            trust_bundle_cose: &fx.trust_bundle_cose,
            distributor_pubkey: &fx.dist_kp.public_bytes(),
            expected_context: BTreeMap::new(),
            local_org_id: Some(&fx.org_id),
            store: None,
            store_backend: Some(&backend),
            trust_floor: None,
            mandate_repo: None,
            clock: &clock,
        })
        .unwrap();
        assert!(!v_tampered.is_valid);
        assert!(v_tampered
            .advisories
            .iter()
            .any(|a| a.code == "STORE_RECORD_TAMPERED"));
    }
}
