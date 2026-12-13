//! Comprehensive offline integration tests for `acap-desktop-core`:
//! - TrustBundle application, persistent `TrustFloor` anti-rollback, and legal identity isolation
//! - Admin PIN lock rejecting unauthorized template/profile edits while allowing read-only operator queries
//! - Live CBOR `<= 256 B` budget estimator, AGT QR detector, and live Pre-Flight optical + collision preview
//! - Signing with explicit `include_visible_qr: false` (no `.print.pdf`) + zero-key derivative print export
//! - Full AGT invoice flow (`include_visible_qr: true`, center company logo, `agt_portal_url` capture,
//!   collision guard, digital & printed QR verification) + bidirectional LAN sync to a second workstation

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use acap_core::clock::FixedClock;
use acap_core::crypto::{sign_mandate, sign_trust_bundle, Keypair};
use acap_core::{
    create_sample_invoice_pdf_with_agt_qr, create_sample_pdf, AcapError, CompanyContacts,
    CompanyProfile, DefaultQrStyle, DocumentTemplate, FieldType, MandatePayload,
    OrganizationRecord, PageDimensionsMm, PageSelection, QrAnchor, QrCaptionMode, QrPlacement,
    QrVisualStyle, TemplateFieldDef, TrustBundlePayload, VerificationStatus,
    COMPANY_PROFILE_SCHEMA_VERSION, DOCUMENT_TEMPLATE_SCHEMA_VERSION,
};
use acap_desktop_core::{
    Argon2Params, DesktopError, DesktopService, EstimateCborBudgetInput, ExportPrintInput,
    SignDocumentInput,
};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Duration, TimeZone, Utc};
use image::codecs::png::PngEncoder;
use image::{ExtendedColorType, ImageEncoder, Rgba, RgbaImage};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "acap_desktop_core_it_{}_{}_{}",
        tag,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Synthesizes a realistic RGBA PNG logo with transparency (transparent corners + brand emblem)
/// so `CompanyLogo::from_raw_image` exercises opaque white compositing, <= 32 KiB normalization,
/// and 2-stage Pre-Flight optical readability checking.
fn create_sample_rgba_logo_png() -> Vec<u8> {
    let mut img = RgbaImage::from_pixel(128, 128, Rgba([0, 0, 0, 0]));
    for y in 12..116 {
        for x in 12..116 {
            let border = x < 22 || x >= 106 || y < 22 || y >= 106;
            let bar = (x >= 44 && x < 84 && (y >= 40 && y < 54 || y >= 74 && y < 88))
                || (x >= 44 && x < 58 && y >= 40 && y < 88);
            let px = if border {
                Rgba([15, 39, 71, 255]) // deep navy
            } else if bar {
                Rgba([5, 150, 105, 255]) // emerald brand mark
            } else {
                Rgba([245, 248, 252, 230]) // semi-transparent light surface
            };
            img.put_pixel(x, y, px);
        }
    }

    let mut out = Vec::new();
    let encoder = PngEncoder::new(&mut out);
    encoder
        .write_image(img.as_raw(), 128, 128, ExtendedColorType::Rgba8)
        .unwrap();
    out
}

struct TestPki {
    distributor: Keypair,
    org_root: Keypair,
    author: Keypair,
    org_id: String,
    author_kid: String,
    base_time: DateTime<Utc>,
}

impl TestPki {
    fn new() -> Self {
        let org_id = "org_ao_5412093".to_string();
        let author_kid = format!("{org_id}:usr_maria:2026-11");
        Self {
            distributor: Keypair::generate(),
            org_root: Keypair::generate(),
            author: Keypair::generate(),
            org_id,
            author_kid,
            base_time: Utc.with_ymd_and_hms(2026, 11, 26, 10, 0, 0).unwrap(),
        }
    }

    fn make_trust_bundle(&self, sequence: u64, issued_at: DateTime<Utc>, version: &str) -> Vec<u8> {
        let mut author_keys = BTreeMap::new();
        author_keys.insert(self.author_kid.clone(), self.author.public_hex());

        let org = OrganizationRecord {
            org_id: self.org_id.clone(),
            org_name: "Hangalo Soluções Empresariais Lda".to_string(),
            tax_id: "5412093011".to_string(),
            org_root_pubkey: self.org_root.public_hex(),
            pre_registered_author_keys: author_keys,
        };

        let payload = TrustBundlePayload {
            version: version.to_string(),
            sequence,
            issued_at,
            organizations: vec![org],
            revoked_kids: BTreeMap::new(),
            revoked_mandate_ids: BTreeMap::new(),
        };

        sign_trust_bundle(&payload, self.distributor.secret_bytes(), "hangalo-root-2026").unwrap()
    }

    fn make_mandate(&self, mandate_id: &str) -> Vec<u8> {
        let payload = MandatePayload {
            mandate_id: mandate_id.to_string(),
            org_id: self.org_id.clone(),
            author_id: "usr_maria".to_string(),
            author_public_key_kid: self.author_kid.clone(),
            role: "Diretora Financeira".to_string(),
            issued_at: self.base_time - Duration::days(1),
            expires_at: self.base_time + Duration::days(180),
            scope: "commercial_invoicing".to_string(),
        };
        sign_mandate(&payload, self.org_root.secret_bytes()).unwrap()
    }

    fn make_agt_invoice_template(&self) -> DocumentTemplate {
        DocumentTemplate {
            schema_version: DOCUMENT_TEMPLATE_SCHEMA_VERSION.to_string(),
            template_id: "tpl_fatura_ds_facto_agt".to_string(),
            org_id: self.org_id.clone(),
            name: "Fatura Comercial (Coexistência AGT / DS Facto)".to_string(),
            description: Some("Faturas A4 certificadas AGT com selo ACAP no topo central.".into()),
            updated_at: self.base_time + Duration::minutes(15),
            include_visible_qr: true,
            detect_agt_qr: true,
            critical_fields: vec![
                TemplateFieldDef {
                    key: "doc_no".into(),
                    label: "Nº da Fatura".into(),
                    field_type: FieldType::Text,
                    currency_code: None,
                    required: true,
                    max_length: Some(20),
                    default_value: None,
                    options: None,
                },
                TemplateFieldDef {
                    key: "total".into(),
                    label: "Total Geral".into(),
                    field_type: FieldType::Currency,
                    currency_code: Some("AOA".into()),
                    required: true,
                    max_length: Some(20),
                    default_value: None,
                    options: None,
                },
                TemplateFieldDef {
                    key: "data_doc".into(),
                    label: "Data de Emissão".into(),
                    field_type: FieldType::Date,
                    currency_code: None,
                    required: true,
                    max_length: Some(10),
                    default_value: None,
                    options: None,
                },
                TemplateFieldDef {
                    key: "estado".into(),
                    label: "Estado Comercial".into(),
                    field_type: FieldType::Enum,
                    currency_code: None,
                    required: true,
                    max_length: None,
                    default_value: Some("Emitida".into()),
                    options: Some(vec!["Emitida".into(), "Paga".into(), "Crédito".into()]),
                },
            ],
            reference_page_mm: Some(PageDimensionsMm {
                width_mm: 210.0,
                height_mm: 297.0,
            }),
            qr_placement: QrPlacement {
                page_selection: PageSelection::First,
                anchor: QrAnchor::TopCenter,
                x_mm: None,
                y_mm: None,
                size_mm: 34.0,
            },
            qr_visual_style: QrVisualStyle {
                caption_mode: QrCaptionMode::CompactCode,
                use_company_logo: true,
                logo_area_ratio: 0.14,
                border: false,
            },
        }
    }
}

#[test]
fn trust_bundle_application_anti_rollback_and_legal_identity_isolation() {
    let dir = temp_test_dir("tb_rollback");
    let pki = TestPki::new();
    let clock = Arc::new(FixedClock::new(pki.base_time + Duration::hours(2)));
    let svc = DesktopService::open_with_options(&dir, clock, Argon2Params::fast_for_tests()).unwrap();

    // Initially unconfigured
    let st0 = svc.get_workspace_status().unwrap();
    assert!(!st0.trust_bundle_loaded);
    assert!(st0.legal_identity.is_none());
    assert!(!st0.device_uuid.is_empty());

    // Pin Hangalo distributor pubkey
    let st1 = svc
        .configure_distributor_pubkey(&pki.distributor.public_hex())
        .unwrap();
    assert_eq!(
        st1.distributor_pubkey_hex.as_deref(),
        Some(pki.distributor.public_hex().as_str())
    );

    // Apply TrustBundle sequence 2
    let tb2 = pki.make_trust_bundle(2, pki.base_time, "2026-11-26-r2");
    let applied2 = svc.apply_trust_bundle(&tb2).unwrap();
    assert_eq!(applied2.trust_data.sequence, 2);
    assert_eq!(applied2.trust_floor.max_sequence, 2);
    let legal = applied2.legal_identity.unwrap();
    assert_eq!(legal.org_id, "org_ao_5412093");
    assert_eq!(legal.org_name, "Hangalo Soluções Empresariais Lda");
    assert_eq!(legal.tax_id, "5412093011");

    // Attempt rollback to sequence 1 -> strictly rejected with TrustBundleRollbackRejected
    let tb1 = pki.make_trust_bundle(1, pki.base_time - Duration::hours(1), "2026-11-26-r1");
    let err = svc.apply_trust_bundle(&tb1).unwrap_err();
    assert!(matches!(
        err,
        DesktopError::Core(AcapError::TrustBundleRollbackRejected {
            bundle_seq: 1,
            floor_seq: 2,
            ..
        })
    ));
    let ipc_err = err.to_ipc_error();
    assert_eq!(ipc_err.code, "TRUST_BUNDLE_ROLLBACK_REJECTED");
    assert_eq!(ipc_err.details.as_ref().unwrap()["floor_seq"], 2);

    // Active bundle remains sequence 2
    let st2 = svc.get_workspace_status().unwrap();
    assert_eq!(st2.trust_data.unwrap().sequence, 2);
    assert_eq!(st2.trust_floor.unwrap().max_sequence, 2);

    // Advance to sequence 3 -> succeeds
    let tb3 = pki.make_trust_bundle(3, pki.base_time + Duration::minutes(30), "2026-11-26-r3");
    let applied3 = svc.apply_trust_bundle(&tb3).unwrap();
    assert_eq!(applied3.trust_floor.max_sequence, 3);

    // Admin cannot forge a CompanyProfile under a different org_id than LegalIdentityView
    svc.admin_configure_passphrase("Admin#2026").unwrap();
    let admin = svc.admin_unlock("Admin#2026").unwrap();
    let forged_profile = CompanyProfile {
        schema_version: COMPANY_PROFILE_SCHEMA_VERSION.into(),
        org_id: "org_ao_forged_999".into(),
        updated_at: pki.base_time,
        trade_name: Some("Impostor Corp".into()),
        branch_name: None,
        contacts: CompanyContacts::default(),
        center_logo: None,
        default_qr_style: DefaultQrStyle::default(),
    };
    let forge_err = svc
        .save_company_profile(&admin.admin_token, forged_profile)
        .unwrap_err();
    assert!(matches!(forge_err, DesktopError::InvalidInput(_)));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn admin_pin_lock_blocks_unauthorized_template_and_profile_edits() {
    let dir = temp_test_dir("admin_gate");
    let pki = TestPki::new();
    let clock = Arc::new(FixedClock::new(pki.base_time + Duration::hours(1)));
    let svc = DesktopService::open_with_options(&dir, clock, Argon2Params::fast_for_tests()).unwrap();

    svc.configure_distributor_pubkey(&pki.distributor.public_hex())
        .unwrap();
    let tb = pki.make_trust_bundle(1, pki.base_time, "2026-11-26");
    svc.apply_trust_bundle(&tb).unwrap();

    let tpl = pki.make_agt_invoice_template();
    let logo_png = create_sample_rgba_logo_png();

    // Before Admin PIN is configured, mutations fail with AdminNotConfigured
    assert!(matches!(
        svc.save_template("any", tpl.clone()),
        Err(DesktopError::AdminNotConfigured)
    ));
    assert!(matches!(
        svc.upload_company_logo("any", &logo_png, 0.14),
        Err(DesktopError::AdminNotConfigured)
    ));

    // Configure Admin PIN -> starts locked (Common Operator mode)
    let admin_status = svc.admin_configure_passphrase("PinSec#88").unwrap();
    assert!(admin_status.admin_configured);
    assert!(!admin_status.admin_unlocked);

    // Common Operator cannot mutate templates or profile while locked
    assert!(matches!(
        svc.save_template("", tpl.clone()),
        Err(DesktopError::AdminLocked)
    ));
    assert!(matches!(
        svc.upload_company_logo("forged-token", &logo_png, 0.14),
        Err(DesktopError::AdminLocked)
    ));
    assert!(matches!(
        svc.delete_template("forged-token", &tpl.template_id),
        Err(DesktopError::AdminLocked)
    ));

    // Read-only queries remain available to Common Operators without any admin token
    assert!(svc.list_templates().unwrap().is_empty());
    assert!(svc.get_company_profile().unwrap().is_none());

    // Unlock Admin Mode -> mutations succeed
    let session = svc.admin_unlock("PinSec#88").unwrap();
    let uploaded_logo = svc
        .upload_company_logo(&session.admin_token, &logo_png, 0.14)
        .unwrap();
    assert_eq!(uploaded_logo.mime_type, "image/png");
    assert_eq!(uploaded_logo.sha256_hex.len(), 64);

    let saved = svc.save_template(&session.admin_token, tpl.clone()).unwrap();
    assert!(saved.optical_report.as_ref().unwrap().passed);
    assert!(saved.worst_case_cbor_bytes <= 256);

    // Operator can read and export template JSON read-only
    let exported_json = svc.export_template_json(&tpl.template_id).unwrap();
    assert!(exported_json.contains("tpl_fatura_ds_facto_agt"));

    // Delete and re-import template while unlocked
    svc.delete_template(&session.admin_token, &tpl.template_id)
        .unwrap();
    assert!(svc.list_templates().unwrap().is_empty());
    let reimported = svc
        .import_template_json(&session.admin_token, &exported_json)
        .unwrap();
    assert_eq!(reimported.template.template_id, tpl.template_id);

    // Lock Admin Mode -> previous session token is immediately invalidated
    svc.admin_lock();
    assert!(!svc.get_workspace_status().unwrap().admin_unlocked);
    let locked_err = svc
        .delete_template(&session.admin_token, &tpl.template_id)
        .unwrap_err();
    assert!(matches!(locked_err, DesktopError::AdminLocked));
    assert_eq!(locked_err.to_ipc_error().code, "ADMIN_LOCKED");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cbor_budget_and_preview_qr_stamp_enforce_optical_and_agt_collision_guards() {
    let dir = temp_test_dir("preview_guards");
    let pki = TestPki::new();
    let clock = Arc::new(FixedClock::new(pki.base_time + Duration::hours(1)));
    let svc = DesktopService::open_with_options(&dir, clock, Argon2Params::fast_for_tests()).unwrap();

    svc.configure_distributor_pubkey(&pki.distributor.public_hex())
        .unwrap();
    svc.apply_trust_bundle(&pki.make_trust_bundle(1, pki.base_time, "2026-11-26"))
        .unwrap();
    svc.admin_configure_passphrase("Admin#2026").unwrap();
    let admin = svc.admin_unlock("Admin#2026").unwrap();

    let logo_png = create_sample_rgba_logo_png();
    svc.upload_company_logo(&admin.admin_token, &logo_png, 0.14)
        .unwrap();
    let tpl = pki.make_agt_invoice_template();
    svc.save_template(&admin.admin_token, tpl.clone()).unwrap();

    // 1. Live CBOR budget with valid template fields
    let mut valid_fields = BTreeMap::new();
    valid_fields.insert("doc_no".into(), "FT 2026/00142".into());
    valid_fields.insert("total".into(), "500000".into());
    valid_fields.insert("data_doc".into(), "2026-11-26".into());
    let ok_budget = svc
        .estimate_cbor_budget(&EstimateCborBudgetInput {
            template_id: Some(tpl.template_id.clone()),
            raw_fields: valid_fields,
            include_device_uuid: true,
        })
        .unwrap();
    assert!(ok_budget.within_budget);
    assert_eq!(ok_budget.max_bytes, 256);
    assert!(ok_budget.validation_errors.is_empty());
    assert_eq!(ok_budget.canonical_fields["total"], "500000.00 AOA");
    assert_eq!(ok_budget.canonical_fields["estado"], "Emitida"); // default applied

    // 2. Oversized ad-hoc fields exceed 256 bytes CBOR cap
    let mut huge_fields = BTreeMap::new();
    huge_fields.insert("campo_gigante".into(), "A".repeat(280));
    let over_budget = svc
        .estimate_cbor_budget(&EstimateCborBudgetInput {
            template_id: None,
            raw_fields: huge_fields,
            include_device_uuid: true,
        })
        .unwrap();
    assert!(!over_budget.within_budget);
    assert!(over_budget.bytes > 256);
    assert!(!over_budget.validation_errors.is_empty());

    // 3. Detect pre-existing AGT fiscal QR on sample invoice PDF
    let agt_url = "https://portaldocontribuinte.minfin.gov.ao/consulta-fatura?nif=5412093011&doc=FT00142";
    let agt_pdf = create_sample_invoice_pdf_with_agt_qr(
        "FATURA FT 2026/00142",
        &["Total: 500 000,00 AOA"],
        agt_url,
    )
    .unwrap();

    let detected = svc.detect_page_qrs(&agt_pdf, 1).unwrap();
    assert_eq!(detected.qrs.len(), 1);
    assert!(detected.qrs[0].is_agt_candidate);
    assert!(!detected.qrs[0].is_acap);
    assert_eq!(detected.agt_portal_url.as_deref(), Some(agt_url));

    // 4. Preview with size_mm too small -> passed=false with exact recommended_size_mm
    let tiny_preview = svc
        .preview_qr_stamp(
            Some(&agt_pdf),
            &QrPlacement {
                page_selection: PageSelection::First,
                anchor: QrAnchor::TopCenter,
                x_mm: None,
                y_mm: None,
                size_mm: 15.0,
            },
            &QrVisualStyle::default(),
            true,
            Some(&tpl.template_id),
        )
        .unwrap();
    assert!(!tiny_preview.passed);
    assert_eq!(tiny_preview.error_code.as_deref(), Some("QR_MODULE_TOO_SMALL"));
    assert!(tiny_preview.recommended_size_mm.unwrap() >= 22.0);
    assert_eq!(tiny_preview.detected_qrs.len(), 1);

    // 5. Preview with logo_area_ratio > 0.16 -> passed=false with QR_LOGO_AREA_TOO_LARGE
    let huge_logo_preview = svc
        .preview_qr_stamp(
            Some(&agt_pdf),
            &tpl.qr_placement,
            &QrVisualStyle {
                caption_mode: QrCaptionMode::CompactCode,
                use_company_logo: true,
                logo_area_ratio: 0.25,
                border: false,
            },
            true,
            Some(&tpl.template_id),
        )
        .unwrap();
    assert!(!huge_logo_preview.passed);
    assert_eq!(
        huge_logo_preview.error_code.as_deref(),
        Some("QR_LOGO_AREA_TOO_LARGE")
    );

    // 6. Preview placed over TopRight AGT QR -> collision_detected=true
    let colliding_preview = svc
        .preview_qr_stamp(
            Some(&agt_pdf),
            &QrPlacement {
                page_selection: PageSelection::First,
                anchor: QrAnchor::TopRight,
                x_mm: None,
                y_mm: None,
                size_mm: 34.0,
            },
            &tpl.qr_visual_style,
            true,
            Some(&tpl.template_id),
        )
        .unwrap();
    assert!(!colliding_preview.passed);
    assert!(colliding_preview.collision_detected);
    assert_eq!(
        colliding_preview.error_code.as_deref(),
        Some("QR_COLLISION_WITH_EXISTING_CODE")
    );
    assert!(colliding_preview.collision_bbox_mm.is_some());

    // 7. Preview at safe TopCenter with company logo -> PASSES both Pre-Flight and AGT collision check
    let ok_preview = svc
        .preview_qr_stamp(
            Some(&agt_pdf),
            &tpl.qr_placement,
            &tpl.qr_visual_style,
            true,
            Some(&tpl.template_id),
        )
        .unwrap();
    assert!(ok_preview.passed);
    assert!(!ok_preview.collision_detected);
    assert!(ok_preview.qr_png_base64.is_some());
    assert!(ok_preview.report.as_ref().unwrap().passed);
    assert!(ok_preview.report.as_ref().unwrap().logo_area_ratio > 0.0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sign_without_visible_qr_then_zero_key_export_print_and_verify() {
    let dir = temp_test_dir("sign_no_qr");
    let pki = TestPki::new();
    let clock = Arc::new(FixedClock::new(pki.base_time + Duration::hours(1)));
    let svc = DesktopService::open_with_options(&dir, clock, Argon2Params::fast_for_tests()).unwrap();

    svc.configure_distributor_pubkey(&pki.distributor.public_hex())
        .unwrap();
    svc.apply_trust_bundle(&pki.make_trust_bundle(1, pki.base_time, "2026-11-26"))
        .unwrap();
    svc.vault_import_key_hex(
        &pki.author_kid,
        "Maria (Direção)",
        "VaultPass#2026",
        &pki.author.secret_hex(),
    )
    .unwrap();
    let mnd_summary = svc.import_mandate(&pki.make_mandate("mnd_2026_01")).unwrap();
    assert!(mnd_summary.has_vault_key);
    assert!(!mnd_summary.is_expired);
    assert!(!mnd_summary.is_revoked);

    // Configure company profile + logo under Admin Mode
    svc.admin_configure_passphrase("Admin#2026").unwrap();
    let admin = svc.admin_unlock("Admin#2026").unwrap();
    let logo = svc
        .upload_company_logo(&admin.admin_token, &create_sample_rgba_logo_png(), 0.14)
        .unwrap();
    let profile = CompanyProfile {
        schema_version: COMPANY_PROFILE_SCHEMA_VERSION.into(),
        org_id: pki.org_id.clone(),
        updated_at: pki.base_time + Duration::minutes(10),
        trade_name: Some("Hangalo Cloud Empresarial".into()),
        branch_name: Some("Sede Talatona".into()),
        contacts: CompanyContacts {
            email: Some("docs@hangalo.ao".into()),
            phone: Some("+244 923 000 000".into()),
            website: Some("https://hangalo.ao".into()),
            address: Some("Via S8, Talatona, Luanda".into()),
        },
        center_logo: Some(logo.clone()),
        default_qr_style: DefaultQrStyle {
            caption_mode: QrCaptionMode::CompactCode,
            use_company_logo: true,
            logo_area_ratio: 0.14,
            default_size_mm: 26.0,
        },
    };
    svc.save_company_profile(&admin.admin_token, profile).unwrap();

    // Sign contract PDF with explicit `include_visible_qr: false` (v1.6 §6.2 default!)
    let pdf = create_sample_pdf(
        "CONTRATO DE PRESTACAO DE SERVICOS",
        &["Contrato confidencial apenas para arquivo digital."],
    )
    .unwrap();

    let mut raw_fields = BTreeMap::new();
    raw_fields.insert("doc_no".into(), "CTR-2026-099".into());

    let sign_res = svc
        .sign_document(&SignDocumentInput {
            pdf_base64: BASE64_STANDARD.encode(&pdf),
            author_kid: pki.author_kid.clone(),
            passphrase: "VaultPass#2026".into(),
            mandate_id: "mnd_2026_01".into(),
            template_id: None,
            raw_fields,
            include_visible_qr: false,
            detect_agt_qr: Some(false),
            include_device_uuid: true,
            qr_placement: None,
            qr_visual_style: None,
            prevent_qr_collision: true,
        })
        .unwrap();

    // Strictly NO print artifact emitted when include_visible_qr == false!
    assert!(sign_res.print_pdf_base64.is_none());
    assert!(sign_res.qr_png_base64.is_none());
    assert!(sign_res.optical_report.is_none());
    assert!(sign_res.short_code.starts_with("ACAP-"));

    // Verify digital `.signed.pdf`
    let signed_pdf_bytes = BASE64_STANDARD.decode(&sign_res.signed_pdf_base64).unwrap();
    let v_dig = svc.verify_artifact(&signed_pdf_bytes, BTreeMap::new()).unwrap();
    assert_eq!(v_dig.verification.status, VerificationStatus::Valid);
    assert!(v_dig.verification.is_valid);
    let legal = v_dig.legal_identity.unwrap();
    assert_eq!(legal.org_name, "Hangalo Soluções Empresariais Lda");
    assert_eq!(legal.tax_id, "5412093011");
    let declared = v_dig.declared_company_profile.unwrap();
    assert_eq!(declared.trade_name.as_deref(), Some("Hangalo Cloud Empresarial"));
    assert_eq!(
        declared.center_logo_sha256.as_deref(),
        Some(logo.sha256_hex.as_str())
    );

    // Delete the author private key from the vault to PROVE derivative print export requires ZERO keys!
    svc.vault_delete_key(&pki.author_kid).unwrap();
    assert!(svc.vault_list_keys().unwrap().is_empty());

    let exported = svc
        .export_print_from_signed(&ExportPrintInput {
            signed_pdf_base64: sign_res.signed_pdf_base64.clone(),
            placement: QrPlacement {
                page_selection: PageSelection::First,
                anchor: QrAnchor::BottomRight,
                x_mm: None,
                y_mm: None,
                size_mm: 32.0,
            },
            style: QrVisualStyle {
                caption_mode: QrCaptionMode::CompactCode,
                use_company_logo: true,
                logo_area_ratio: 0.14,
                border: false,
            },
            use_company_logo: true,
            prevent_qr_collision: true,
        })
        .unwrap();

    assert!(exported.optical_report.passed);
    assert_eq!(exported.short_code, sign_res.short_code);

    // Verify exported `.qr.png` optically against local GenerationStore
    let qr_png_bytes = BASE64_STANDARD.decode(&exported.qr_png_base64).unwrap();
    let v_qr = svc.verify_artifact(&qr_png_bytes, BTreeMap::new()).unwrap();
    assert_eq!(v_qr.verification.status, VerificationStatus::Valid);
    assert_eq!(v_qr.verification.source.origin, "printed_scan");
    assert!(v_qr.verification.source.index_resolved);
    assert_eq!(v_qr.legal_identity.unwrap().tax_id, "5412093011");
    assert_eq!(
        v_qr.declared_company_profile.unwrap().branch_name.as_deref(),
        Some("Sede Talatona")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn full_agt_invoice_visible_qr_collision_guard_and_lan_sync_to_second_workstation() {
    let pc1_dir = temp_test_dir("pc1");
    let pc2_dir = temp_test_dir("pc2");
    let lan_dir = temp_test_dir("lan");

    let pki = TestPki::new();
    let clock = Arc::new(FixedClock::new(pki.base_time + Duration::hours(2)));
    let tb_bytes = pki.make_trust_bundle(1, pki.base_time, "2026-11-26");
    let mnd_bytes = pki.make_mandate("mnd_faturacao_2026");

    // --- Workstation 1: Setup TrustBundle, Vault, Mandate, Admin Profile/Logo & AGT Template ---
    let pc1 =
        DesktopService::open_with_options(&pc1_dir, clock.clone(), Argon2Params::fast_for_tests())
            .unwrap();
    pc1.configure_distributor_pubkey(&pki.distributor.public_hex())
        .unwrap();
    pc1.apply_trust_bundle(&tb_bytes).unwrap();
    pc1.vault_import_key_hex(
        &pki.author_kid,
        "Maria (Faturação)",
        "SenhaMaria#2026",
        &pki.author.secret_hex(),
    )
    .unwrap();
    pc1.import_mandate(&mnd_bytes).unwrap();

    pc1.admin_configure_passphrase("AdminMaster#2026").unwrap();
    let admin = pc1.admin_unlock("AdminMaster#2026").unwrap();

    let logo = pc1
        .upload_company_logo(&admin.admin_token, &create_sample_rgba_logo_png(), 0.14)
        .unwrap();
    let profile = CompanyProfile {
        schema_version: COMPANY_PROFILE_SCHEMA_VERSION.into(),
        org_id: pki.org_id.clone(),
        updated_at: pki.base_time + Duration::minutes(20),
        trade_name: Some("Hangalo Faturação Certificada".into()),
        branch_name: Some("Agência Luanda Sul".into()),
        contacts: CompanyContacts {
            email: Some("faturacao@hangalo.ao".into()),
            phone: Some("+244 923 111 222".into()),
            website: Some("https://hangalo.ao".into()),
            address: Some("Talatona, Luanda, Angola".into()),
        },
        center_logo: Some(logo.clone()),
        default_qr_style: DefaultQrStyle {
            caption_mode: QrCaptionMode::CompactCode,
            use_company_logo: true,
            logo_area_ratio: 0.14,
            default_size_mm: 26.0,
        },
    };
    pc1.save_company_profile(&admin.admin_token, profile.clone())
        .unwrap();

    let tpl = pki.make_agt_invoice_template();
    pc1.save_template(&admin.admin_token, tpl.clone()).unwrap();
    pc1.admin_lock();

    // Realistic Angolan AGT invoice PDF (top-right AGT QR)
    let agt_url = "https://portaldocontribuinte.minfin.gov.ao/consulta-fatura?nif=5412093011&doc=FT2026-00142&hash=A1B2C3D4";
    let agt_pdf = create_sample_invoice_pdf_with_agt_qr(
        "FATURA FT 2026/00142",
        &["Cliente: Banco Exemplo SA", "Total: 1 250 000,00 AOA"],
        agt_url,
    )
    .unwrap();
    let agt_pdf_b64 = BASE64_STANDARD.encode(&agt_pdf);

    let mut fields = BTreeMap::new();
    fields.insert("doc_no".into(), "FT 2026/00142".into());
    fields.insert("total".into(), "1250000.00".into());
    fields.insert("data_doc".into(), "2026-11-26".into());
    fields.insert("estado".into(), "Emitida".into());

    // 1. Attempting to stamp over TopRight AGT QR MUST fail with QrCollisionWithExistingCode
    //    and leave 0 orphan records in GenerationStore!
    let collision_err = pc1
        .sign_document(&SignDocumentInput {
            pdf_base64: agt_pdf_b64.clone(),
            author_kid: pki.author_kid.clone(),
            passphrase: "SenhaMaria#2026".into(),
            mandate_id: "mnd_faturacao_2026".into(),
            template_id: Some(tpl.template_id.clone()),
            raw_fields: fields.clone(),
            include_visible_qr: true,
            detect_agt_qr: Some(true),
            include_device_uuid: true,
            qr_placement: Some(QrPlacement {
                page_selection: PageSelection::First,
                anchor: QrAnchor::TopRight,
                x_mm: None,
                y_mm: None,
                size_mm: 34.0,
            }),
            qr_visual_style: None,
            prevent_qr_collision: true,
        })
        .unwrap_err();
    assert!(matches!(
        collision_err,
        DesktopError::Core(AcapError::QrCollisionWithExistingCode { page: 1, .. })
    ));
    assert_eq!(
        collision_err.to_ipc_error().code,
        "QR_COLLISION_WITH_EXISTING_CODE"
    );
    assert_eq!(pc1.get_workspace_status().unwrap().records_count, 0);

    // 2. Signing with template's safe TopCenter placement & include_visible_qr: true succeeds!
    let signed = pc1
        .sign_document(&SignDocumentInput {
            pdf_base64: agt_pdf_b64,
            author_kid: pki.author_kid.clone(),
            passphrase: "SenhaMaria#2026".into(),
            mandate_id: "mnd_faturacao_2026".into(),
            template_id: Some(tpl.template_id.clone()),
            raw_fields: fields,
            include_visible_qr: true,
            detect_agt_qr: Some(true),
            include_device_uuid: true,
            qr_placement: None,
            qr_visual_style: None,
            prevent_qr_collision: true,
        })
        .unwrap();

    assert!(signed.print_pdf_base64.is_some());
    assert!(signed.qr_png_base64.is_some());
    assert!(signed.optical_report.as_ref().unwrap().passed);
    assert!(signed.optical_report.as_ref().unwrap().logo_area_ratio > 0.0);
    assert_eq!(signed.agt_portal_url.as_deref(), Some(agt_url));

    // Confirm stamped `.print.pdf` preserves the untouched AGT QR alongside the new ACAP QR
    let print_pdf_bytes = BASE64_STANDARD
        .decode(signed.print_pdf_base64.as_ref().unwrap())
        .unwrap();
    let print_qrs = pc1.detect_page_qrs(&print_pdf_bytes, 1).unwrap();
    assert_eq!(print_qrs.qrs.len(), 2);
    assert!(print_qrs.qrs.iter().any(|q| q.is_agt_candidate));
    assert!(print_qrs.qrs.iter().any(|q| q.is_acap));

    // Verify digital `.signed.pdf` on Workstation 1
    let signed_pdf_bytes = BASE64_STANDARD.decode(&signed.signed_pdf_base64).unwrap();
    let v1_dig = pc1.verify_artifact(&signed_pdf_bytes, BTreeMap::new()).unwrap();
    assert_eq!(v1_dig.verification.status, VerificationStatus::Valid);
    assert_eq!(v1_dig.agt_portal_url.as_deref(), Some(agt_url));
    assert_eq!(v1_dig.legal_identity.as_ref().unwrap().tax_id, "5412093011");
    assert_eq!(
        v1_dig
            .declared_company_profile
            .as_ref()
            .unwrap()
            .trade_name
            .as_deref(),
        Some("Hangalo Faturação Certificada")
    );

    // --- LAN Synchronization from Workstation 1 -> Shared LAN Dir -> Workstation 2 ---
    let lan_path_str = lan_dir.to_string_lossy().to_string();
    pc1.set_lan_sync_dir(Some(&lan_path_str)).unwrap();
    let sync1 = pc1.sync_lan_workspace().unwrap();
    assert_eq!(sync1.pushed_to_lan, 1);
    assert_eq!(sync1.templates_pushed, 1);

    // Workstation 2: fresh workstation with ZERO author private keys in its vault
    let pc2 = DesktopService::open_with_options(&pc2_dir, clock, Argon2Params::fast_for_tests())
        .unwrap();
    pc2.configure_distributor_pubkey(&pki.distributor.public_hex())
        .unwrap();
    pc2.apply_trust_bundle(&tb_bytes).unwrap();
    pc2.set_lan_sync_dir(Some(&lan_path_str)).unwrap();

    let sync2 = pc2.sync_lan_workspace().unwrap();
    assert_eq!(sync2.pulled_from_lan, 1);
    assert_eq!(sync2.templates_pulled, 1);
    assert!(sync2.profile_updated);
    assert_eq!(sync2.total_local_records, 1);

    // Workstation 2 received both the template and CompanyProfile (including center_logo)
    let pc2_templates = pc2.list_templates().unwrap();
    assert_eq!(pc2_templates.len(), 1);
    assert_eq!(pc2_templates[0].template_id, tpl.template_id);
    let pc2_profile = pc2.get_company_profile().unwrap().unwrap();
    assert_eq!(pc2_profile.trade_name, profile.trade_name);
    assert_eq!(
        pc2_profile.center_logo.as_ref().unwrap().sha256_hex,
        logo.sha256_hex
    );

    // Workstation 2 verifies Workstation 1's printed `.qr.png` offline with full GenerationStore audit trail!
    let qr_png_bytes = BASE64_STANDARD
        .decode(signed.qr_png_base64.as_ref().unwrap())
        .unwrap();
    let v2_qr = pc2.verify_artifact(&qr_png_bytes, BTreeMap::new()).unwrap();
    assert_eq!(v2_qr.verification.status, VerificationStatus::Valid);
    assert!(v2_qr.verification.is_valid);
    assert_eq!(v2_qr.verification.source.origin, "printed_scan");
    assert!(v2_qr.verification.source.index_resolved);
    assert_eq!(v2_qr.legal_identity.unwrap().org_id, pki.org_id);
    assert_eq!(
        v2_qr.declared_company_profile.unwrap().trade_name.as_deref(),
        Some("Hangalo Faturação Certificada")
    );
    assert_eq!(v2_qr.agt_portal_url.as_deref(), Some(agt_url));

    // Confirm critical_fields canonical values survived the QR round-trip intact
    let proj = v2_qr
        .verification
        .envelope
        .unwrap()
        .print_projection
        .unwrap();
    assert_eq!(proj.critical_fields["doc_no"], "FT 2026/00142");
    assert_eq!(proj.critical_fields["total"], "1250000.00 AOA");
    assert_eq!(proj.critical_fields["data_doc"], "2026-11-26");
    assert_eq!(proj.critical_fields["estado"], "Emitida");

    let _ = fs::remove_dir_all(&pc1_dir);
    let _ = fs::remove_dir_all(&pc2_dir);
    let _ = fs::remove_dir_all(&lan_dir);
}
