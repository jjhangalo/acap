//! End-to-end integration tests driving the compiled `acap` CLI binary across:
//! - Distributor & Organization key generation (0600 permissions, zero secret logging)
//! - Multi-organization TrustBundle provisioning and corporate mandate issuance
//! - Sample PDF generation, offline signing with `--store` and `--field` / `--device-uuid`
//! - Zero-private-key print export (Level-H QR PNG + stamped print PDF)
//! - Digital PDF verification (human & JSON) + anti-tamper / Shadow Attack rejection
//! - Optical QR verification (PNG & simulated JPEG phone photo + visual confirmation table)
//! - Append-only LAN `GenerationStore` sync to second PC + internal vs. external org resolution
//! - `acap inspect`, derivation chaining (`--predecessor-hash`), and non-retroactive revocation

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{Duration, SecondsFormat, Utc};
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::{ExtendedColorType, GrayImage, ImageEncoder, Luma, Rgb, RgbImage};
use serde_json::json;

use acap_core::crypto::from_cbor;
use acap_core::{
    create_sample_invoice_pdf_with_agt_qr, CompanyContacts, CompanyLogo, CompanyProfile,
    DefaultQrStyle, DocumentTemplate, EnvelopeBundle, FieldType, GenerationRecord,
    GenerationStore, LicenseMode, PageDimensionsMm, PageSelection, QrAnchor, QrCaptionMode,
    QrPlacement, QrVisualStyle, SdkLicensePayload, TemplateFieldDef, TrustFloor,
    VerificationResult, VerificationStatus, COMPANY_PROFILE_SCHEMA_VERSION,
    DOCUMENT_TEMPLATE_SCHEMA_VERSION,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "acap_cli_e2e_{}_{}_{}",
            label,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_acap(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_acap"))
        .args(args)
        .output()
        .expect("failed to execute compiled acap binary")
}

fn assert_ok(output: &Output, step: &str) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "step '{step}' failed (exit={:?})\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
        output.status.code()
    );
    stdout
}

fn p(path: &Path) -> String {
    path.to_str().expect("UTF-8 test path").to_string()
}

#[cfg(unix)]
fn assert_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).expect("stat secret key").permissions().mode() & 0o777;
    assert_eq!(
        mode,
        0o600,
        "expected secret key '{}' to have mode 0600, got {:o}",
        path.display(),
        mode
    );
}

#[cfg(not(unix))]
fn assert_mode_0600(_path: &Path) {}

/// Simulates a real phone photograph of a printed QR sheet: embeds the QR on an off-white
/// paper margin, slightly softens brightness, and encodes as lossy JPEG (quality 72).
fn create_simulated_jpeg_photo(qr_png_path: &Path, jpeg_out_path: &Path) {
    let qr_img = image::open(qr_png_path)
        .expect("decode QR PNG")
        .to_luma8();
    let (qw, qh) = qr_img.dimensions();
    let margin = 48u32;
    let canvas_w = qw + margin * 2;
    let canvas_h = qh + margin * 2;

    let mut photo = GrayImage::from_pixel(canvas_w, canvas_h, Luma([242u8]));
    for y in 0..qh {
        for x in 0..qw {
            let src = qr_img.get_pixel(x, y)[0];
            // Simulate printed ink & paper reflectance (~25 for toner, ~240 for paper)
            let mapped = if src < 128 { 24u8 } else { 240u8 };
            photo.put_pixel(x + margin, y + margin, Luma([mapped]));
        }
    }

    let mut jpeg_bytes = Vec::new();
    let mut encoder = JpegEncoder::new_with_quality(&mut jpeg_bytes, 72);
    encoder
        .encode(photo.as_raw(), canvas_w, canvas_h, image::ExtendedColorType::L8)
        .expect("encode JPEG photo");
    fs::write(jpeg_out_path, jpeg_bytes).expect("write simulated JPEG photo");
}

#[test]
fn cli_end_to_end_digital_optical_store_and_tamper_workflow() {
    let tmp = TempDir::new("full_workflow");
    let root = tmp.path();

    let hangalo_dir = root.join("hangalo");
    let org1_dir = root.join("org1");
    let org2_dir = root.join("org2");
    let author_dir = root.join("author");
    let mandates_dir = root.join("mandates");
    let lan_store_dir = root.join("lan_store");
    let pc2_store_dir = root.join("pc2_store");

    // 1. Distributor keygen (0600 perms, secret never logged)
    let out = run_acap(&["distributor", "keygen", "--out-dir", &p(&hangalo_dir)]);
    let dist_stdout = assert_ok(&out, "distributor keygen");
    let hangalo_sec = hangalo_dir.join("hangalo.sec");
    let hangalo_pub = hangalo_dir.join("hangalo.pub");
    assert_mode_0600(&hangalo_sec);
    let hangalo_sec_hex = fs::read_to_string(&hangalo_sec).unwrap().trim().to_string();
    assert_eq!(hangalo_sec_hex.len(), 64);
    assert!(
        !dist_stdout.contains(&hangalo_sec_hex),
        "secret key leaked to stdout!"
    );

    // 2. Client Org 1, Org 2, and Author keygens
    let out = run_acap(&[
        "org",
        "keygen",
        "--org-id",
        "org_ao_5412093",
        "--out-dir",
        &p(&org1_dir),
    ]);
    let org1_stdout = assert_ok(&out, "org1 keygen");
    let org1_sec = org1_dir.join("org.sec");
    let org1_pub = org1_dir.join("org.pub");
    assert_mode_0600(&org1_sec);
    let org1_sec_hex = fs::read_to_string(&org1_sec).unwrap().trim().to_string();
    assert!(!org1_stdout.contains(&org1_sec_hex));
    let org1_pub_hex = fs::read_to_string(&org1_pub).unwrap().trim().to_string();

    let out = run_acap(&[
        "org",
        "keygen",
        "--org-id",
        "org_ao_9999999",
        "--out-dir",
        &p(&org2_dir),
    ]);
    assert_ok(&out, "org2 keygen");
    let org2_pub_hex = fs::read_to_string(org2_dir.join("org.pub"))
        .unwrap()
        .trim()
        .to_string();

    let kid = "org_ao_5412093:usr_948201:2026-11";
    let out = run_acap(&[
        "org",
        "author-keygen",
        "--kid",
        kid,
        "--out-dir",
        &p(&author_dir),
    ]);
    let author_stdout = assert_ok(&out, "author keygen");
    let author_sec = author_dir.join("author.sec");
    let author_pub = author_dir.join("author.pub");
    assert_mode_0600(&author_sec);
    let author_sec_hex = fs::read_to_string(&author_sec).unwrap().trim().to_string();
    assert!(!author_stdout.contains(&author_sec_hex));
    let author_pub_hex = fs::read_to_string(&author_pub).unwrap().trim().to_string();

    // 3. Build multi-org TrustBundle via registry.json
    let registry_path = hangalo_dir.join("registry.json");
    let registry_json = json!({
        "organizations": [
            {
                "org_id": "org_ao_5412093",
                "org_name": "Empresa Emissora Lda",
                "tax_id": "5412093001",
                "org_root_pubkey_hex": org1_pub_hex,
                "pre_registered_author_keys": {
                    kid: author_pub_hex
                }
            },
            {
                "org_id": "org_ao_9999999",
                "org_name": "Entidade Receptora SA",
                "tax_id": "5999999002",
                "org_root_pubkey_hex": org2_pub_hex,
                "pre_registered_author_keys": {}
            }
        ],
        "revoked_kids": {},
        "revoked_mandate_ids": {}
    });
    fs::write(
        &registry_path,
        serde_json::to_vec_pretty(&registry_json).unwrap(),
    )
    .unwrap();

    let bundle_path = root.join("trust_bundle.acap-tb");
    let out = run_acap(&[
        "distributor",
        "build-bundle",
        "--distributor-key",
        &p(&hangalo_sec),
        "--orgs-config",
        &p(&registry_path),
        "--version",
        "2026.11.26-e2e",
        "--out",
        &p(&bundle_path),
    ]);
    assert_ok(&out, "distributor build-bundle");
    assert!(bundle_path.exists());

    // 4. Issue short-lived corporate mandate
    fs::create_dir_all(&mandates_dir).unwrap();
    let mandate_path = mandates_dir.join("mnd_7f2a19.acap-mnd");
    let out = run_acap(&[
        "org",
        "issue-mandate",
        "--org-key",
        &p(&org1_sec),
        "--mandate-id",
        "mnd_7f2a19",
        "--org-id",
        "org_ao_5412093",
        "--author-id",
        "usr_948201",
        "--author-kid",
        kid,
        "--role",
        "Diretor Operacional",
        "--scope",
        "internal_audit",
        "--valid-days",
        "7",
        "--out",
        &p(&mandate_path),
    ]);
    assert_ok(&out, "org issue-mandate");
    assert!(mandate_path.exists());

    // 5. Generate sample PDF
    let contract_pdf = root.join("contract.pdf");
    let out = run_acap(&[
        "demo-pdf",
        "--out",
        &p(&contract_pdf),
        "--title",
        "Contrato de Prestacao de Servicos",
        "--line",
        "Referencia: CTR-2026-00812",
        "--line",
        "Valor: 500000.00 AOA",
        "--line",
        "Decisao: Aprovado",
    ]);
    assert_ok(&out, "demo-pdf");
    assert!(fs::read(&contract_pdf).unwrap().starts_with(b"%PDF-1."));

    // 6. Sign PDF with --store, --device-uuid, and --field
    let signed_pdf = root.join("contract.signed.pdf");
    let out = run_acap(&[
        "sign",
        &p(&contract_pdf),
        "--author-key",
        &p(&author_sec),
        "--mandate",
        &p(&mandate_path),
        "--trust-bundle",
        &p(&bundle_path),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--device-uuid",
        "dev_pc_luanda_01",
        "--field",
        "referencia=CTR-2026-00812",
        "--field",
        "valor=500000.00 AOA",
        "--field",
        "decisao=Aprovado",
        "--store",
        &p(&lan_store_dir),
        "--out",
        &p(&signed_pdf),
    ]);
    let sign_stdout = assert_ok(&out, "sign");
    assert!(sign_stdout.contains("ACAP-"));
    assert!(signed_pdf.exists());

    // 7. Export print QR PNG + stamped print PDF (zero private keys!)
    let qr_png = root.join("contract.qr.png");
    let print_pdf = root.join("contract.print.pdf");
    let out = run_acap(&[
        "export-print",
        &p(&signed_pdf),
        "--qr-out",
        &p(&qr_png),
        "--stamp-pdf",
        &p(&print_pdf),
    ]);
    let export_stdout = assert_ok(&out, "export-print");
    assert!(export_stdout.contains("ACAP-"));
    assert!(export_stdout.contains("Version "));
    assert!(export_stdout.contains("Payload Length"));
    assert!(qr_png.exists());
    assert!(print_pdf.exists());
    assert!(fs::read(&print_pdf).unwrap().starts_with(b"%PDF-1."));

    // 8. Verify digital PDF (human-readable & JSON + expected-context)
    let out = run_acap(&[
        "verify",
        &p(&signed_pdf),
        "--trust-bundle",
        &p(&bundle_path),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--local-org",
        "org_ao_5412093",
        "--store",
        &p(&lan_store_dir),
        "--expected-context",
        "capture_device_uuid=dev_pc_luanda_01",
        "--expected-context",
        "referencia=CTR-2026-00812",
    ]);
    let human_digital = assert_ok(&out, "verify digital human");
    assert!(human_digital.contains("ACAP VERIFICATION RESULT: VALID"));
    assert!(human_digital.contains("[PASS] integrity"));
    assert!(human_digital.contains("[PASS] author_signature"));
    assert!(human_digital.contains("[PASS] corporate_authority"));
    assert!(human_digital.contains("[PASS] mandate_compliance"));
    assert!(human_digital.contains("[PASS] format_consistency"));

    let out = run_acap(&[
        "verify",
        &p(&signed_pdf),
        "--trust-bundle",
        &p(&bundle_path),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--local-org",
        "org_ao_5412093",
        "--store",
        &p(&lan_store_dir),
        "--json",
    ]);
    let digital_json = assert_ok(&out, "verify digital json");
    let digital_res: VerificationResult =
        serde_json::from_str(&digital_json).expect("valid VerificationResult JSON");
    assert!(digital_res.is_valid);
    assert_eq!(digital_res.status, VerificationStatus::Valid);
    assert_eq!(digital_res.source.origin, "digital_file");
    assert_eq!(digital_res.source.channel, "jumbf_pdf");
    assert!(digital_res.source.index_resolved);
    assert!(digital_res.checks.integrity.coverage_exhaustive);

    // 9. Verify QR PNG directly (human report must include v1.2 §6 visual confirmation box)
    let out = run_acap(&[
        "verify",
        &p(&qr_png),
        "--trust-bundle",
        &p(&bundle_path),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--mandate-dir",
        &p(&mandates_dir),
        "--local-org",
        "org_ao_5412093",
        "--store",
        &p(&lan_store_dir),
    ]);
    let human_qr = assert_ok(&out, "verify QR PNG human");
    assert!(human_qr.contains("ACAP VERIFICATION RESULT: VALID"));
    assert!(human_qr.contains("VISUAL CONFIRMATION REQUIRED (compare against physical paper)"));
    assert!(human_qr.contains("Empresa Emissora Lda"));
    assert!(human_qr.contains("usr_948201"));
    assert!(human_qr.contains("Diretor Operacional"));
    assert!(human_qr.contains("CTR-2026-00812"));
    assert!(human_qr.contains("500000.00 AOA"));
    assert!(human_qr.contains("Aprovado"));
    assert!(human_qr.contains("dev_pc_luanda_01"));

    // 10. Verify JPEG-compressed simulated phone photo of QR
    let photo_jpg = root.join("photo_of_qr.jpg");
    create_simulated_jpeg_photo(&qr_png, &photo_jpg);
    let out = run_acap(&[
        "verify",
        &p(&photo_jpg),
        "--trust-bundle",
        &p(&bundle_path),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--local-org",
        "org_ao_5412093",
        "--store",
        &p(&lan_store_dir),
        "--json",
    ]);
    let photo_json = assert_ok(&out, "verify JPEG photo json");
    let photo_res: VerificationResult =
        serde_json::from_str(&photo_json).expect("valid JPEG VerificationResult JSON");
    assert!(photo_res.is_valid);
    assert_eq!(photo_res.source.origin, "printed_scan");
    assert_eq!(photo_res.source.channel, "qr_code");
    assert!(photo_res.source.index_resolved);

    // 11. Tampered PDF (body flip) & Shadow Attack (trailing byte) must fail with non-zero exit
    let mut tampered_bytes = fs::read(&signed_pdf).unwrap();
    tampered_bytes[16] ^= 0xFF;
    let tampered_pdf = root.join("tampered.pdf");
    fs::write(&tampered_pdf, &tampered_bytes).unwrap();
    let out = run_acap(&[
        "verify",
        &p(&tampered_pdf),
        "--trust-bundle",
        &p(&bundle_path),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--json",
    ]);
    assert!(
        !out.status.success(),
        "tampered PDF verification unexpectedly exited 0"
    );
    let tampered_res: VerificationResult =
        serde_json::from_slice(&out.stdout).expect("tampered verify still outputs JSON");
    assert!(!tampered_res.is_valid);
    assert!(!tampered_res.checks.integrity.passed);

    let mut shadow_bytes = fs::read(&signed_pdf).unwrap();
    shadow_bytes.push(b'X');
    let shadow_pdf = root.join("shadow.pdf");
    fs::write(&shadow_pdf, &shadow_bytes).unwrap();
    let out = run_acap(&[
        "verify",
        &p(&shadow_pdf),
        "--trust-bundle",
        &p(&bundle_path),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--json",
    ]);
    assert!(
        !out.status.success(),
        "shadow-attack PDF verification unexpectedly exited 0"
    );
    let shadow_res: VerificationResult =
        serde_json::from_slice(&out.stdout).expect("shadow verify still outputs JSON");
    assert!(!shadow_res.is_valid);
    assert!(!shadow_res.checks.integrity.coverage_exhaustive);

    // Expected context divergence also fails with non-zero exit
    let out = run_acap(&[
        "verify",
        &p(&signed_pdf),
        "--trust-bundle",
        &p(&bundle_path),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--expected-context",
        "referencia=WRONG-REF",
        "--json",
    ]);
    assert!(!out.status.success());
    let mismatch_res: VerificationResult = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!mismatch_res.is_valid);
    assert!(!mismatch_res.checks.mandate_compliance.passed);
    assert_eq!(
        mismatch_res.checks.mandate_compliance.context_divergences.len(),
        1
    );

    // 12. Store sync to second PC (pc2_store) -> internal resolved vs external org (index_resolved: false)
    let out = run_acap(&[
        "store",
        "sync",
        "--local",
        &p(&pc2_store_dir),
        "--lan",
        &p(&lan_store_dir),
        "--local-org",
        "org_ao_5412093",
    ]);
    let sync_stdout = assert_ok(&out, "store sync to pc2");
    assert!(sync_stdout.contains("Pulled From LAN  : 1"));
    assert!(sync_stdout.contains("Local Org Records: 1"));

    // PC2 verifying internal org QR resolves full record from synced pc2_store
    let out = run_acap(&[
        "verify",
        &p(&qr_png),
        "--trust-bundle",
        &p(&bundle_path),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--local-org",
        "org_ao_5412093",
        "--store",
        &p(&pc2_store_dir),
        "--json",
    ]);
    let pc2_internal_res: VerificationResult =
        serde_json::from_str(&assert_ok(&out, "pc2 internal verify")).unwrap();
    assert!(pc2_internal_res.is_valid);
    assert!(pc2_internal_res.source.index_resolved);
    assert!(pc2_internal_res
        .envelope
        .as_ref()
        .and_then(|e| e.attestation.as_ref())
        .is_some());

    // External org verifying the same QR against its own store ignores local store (index_resolved: false)
    let out = run_acap(&[
        "verify",
        &p(&qr_png),
        "--trust-bundle",
        &p(&bundle_path),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--local-org",
        "org_ao_9999999",
        "--store",
        &p(&pc2_store_dir),
        "--json",
    ]);
    let ext_res: VerificationResult =
        serde_json::from_str(&assert_ok(&out, "external org verify")).unwrap();
    assert!(ext_res.is_valid);
    assert!(!ext_res.source.index_resolved);
    assert!(ext_res
        .advisories
        .iter()
        .any(|a| a.code == "EXTERNAL_ORGANIZATION"));

    // 13. Inspect signed PDF (human & JSON) and QR PNG (JSON)
    let out = run_acap(&["inspect", &p(&signed_pdf)]);
    let inspect_human = assert_ok(&out, "inspect signed pdf human");
    assert!(inspect_human.contains("ACAP ENVELOPE INSPECTION"));
    assert!(inspect_human.contains("mnd_7f2a19"));
    assert!(inspect_human.contains("CTR-2026-00812"));

    let out = run_acap(&["inspect", &p(&signed_pdf), "--json"]);
    let bundle: EnvelopeBundle =
        serde_json::from_str(&assert_ok(&out, "inspect signed pdf json")).unwrap();
    assert!(bundle.mandate.is_some());
    assert!(bundle.attestation.is_some());
    assert!(bundle.print_projection.is_some());
    assert!(bundle.envelope_sha256.is_some());
    assert!(bundle.short_code.as_deref().unwrap().starts_with("ACAP-"));

    let out = run_acap(&["inspect", &p(&qr_png), "--json"]);
    let qr_bundle: EnvelopeBundle =
        serde_json::from_str(&assert_ok(&out, "inspect qr png json")).unwrap();
    assert_eq!(qr_bundle.envelope_sha256, bundle.envelope_sha256);
    assert_eq!(qr_bundle.short_code, bundle.short_code);
}

#[test]
fn cli_non_retroactive_revocation_and_predecessor_chain() {
    let tmp = TempDir::new("revocation_chain");
    let root = tmp.path();

    let hangalo_dir = root.join("hangalo");
    let org_dir = root.join("org");
    let author_dir = root.join("author");

    assert_ok(
        &run_acap(&["distributor", "keygen", "--out-dir", &p(&hangalo_dir)]),
        "distributor keygen",
    );
    assert_ok(
        &run_acap(&[
            "org",
            "keygen",
            "--org-id",
            "org_ao_777",
            "--out-dir",
            &p(&org_dir),
        ]),
        "org keygen",
    );
    let kid = "org_ao_777:usr_01:2026-11";
    assert_ok(
        &run_acap(&[
            "org",
            "author-keygen",
            "--kid",
            kid,
            "--out-dir",
            &p(&author_dir),
        ]),
        "author keygen",
    );

    let hangalo_sec = hangalo_dir.join("hangalo.sec");
    let hangalo_pub = hangalo_dir.join("hangalo.pub");
    let org_sec = org_dir.join("org.sec");
    let org_pub_hex = fs::read_to_string(org_dir.join("org.pub"))
        .unwrap()
        .trim()
        .to_string();
    let author_sec = author_dir.join("author.sec");
    let author_pub_hex = fs::read_to_string(author_dir.join("author.pub"))
        .unwrap()
        .trim()
        .to_string();

    // Build initial unrevoked TrustBundle
    let reg_initial = root.join("reg_initial.json");
    fs::write(
        &reg_initial,
        serde_json::to_vec_pretty(&json!({
            "organizations": [{
                "org_id": "org_ao_777",
                "org_name": "Auditoria Nacional Lda",
                "tax_id": "5777000111",
                "org_root_pubkey_hex": org_pub_hex,
                "pre_registered_author_keys": { kid: author_pub_hex }
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let tb_initial = root.join("tb_initial.acap-tb");
    assert_ok(
        &run_acap(&[
            "distributor",
            "build-bundle",
            "--distributor-key",
            &p(&hangalo_sec),
            "--orgs-config",
            &p(&reg_initial),
            "--out",
            &p(&tb_initial),
        ]),
        "build initial bundle",
    );

    let mandate_path = root.join("mnd_rev_test.acap-mnd");
    assert_ok(
        &run_acap(&[
            "org",
            "issue-mandate",
            "--org-key",
            &p(&org_sec),
            "--mandate-id",
            "mnd_rev_test",
            "--org-id",
            "org_ao_777",
            "--author-id",
            "usr_01",
            "--author-kid",
            kid,
            "--role",
            "Auditor Senior",
            "--scope",
            "contracts",
            "--valid-days",
            "10",
            "--out",
            &p(&mandate_path),
        ]),
        "issue mandate",
    );

    let doc1 = root.join("v1.pdf");
    let doc1_signed = root.join("v1.signed.pdf");
    assert_ok(
        &run_acap(&["demo-pdf", "--out", &p(&doc1), "--title", "Versao 1"]),
        "demo-pdf v1",
    );
    assert_ok(
        &run_acap(&[
            "sign",
            &p(&doc1),
            "--author-key",
            &p(&author_sec),
            "--mandate",
            &p(&mandate_path),
            "--trust-bundle",
            &p(&tb_initial),
            "--out",
            &p(&doc1_signed),
        ]),
        "sign v1",
    );

    // Extract v1 envelope_sha256 and chain v2 via --predecessor-hash
    let v1_bundle: EnvelopeBundle = serde_json::from_str(&assert_ok(
        &run_acap(&["inspect", &p(&doc1_signed), "--json"]),
        "inspect v1",
    ))
    .unwrap();
    let v1_hash_hex = hex::encode(v1_bundle.envelope_sha256.unwrap());

    let doc2 = root.join("v2.pdf");
    let doc2_signed = root.join("v2.signed.pdf");
    assert_ok(
        &run_acap(&["demo-pdf", "--out", &p(&doc2), "--title", "Versao 2"]),
        "demo-pdf v2",
    );
    assert_ok(
        &run_acap(&[
            "sign",
            &p(&doc2),
            "--author-key",
            &p(&author_sec),
            "--mandate",
            &p(&mandate_path),
            "--trust-bundle",
            &p(&tb_initial),
            "--predecessor-hash",
            &v1_hash_hex,
            "--out",
            &p(&doc2_signed),
        ]),
        "sign v2 with predecessor",
    );

    let v2_bundle: EnvelopeBundle = serde_json::from_str(&assert_ok(
        &run_acap(&["inspect", &p(&doc2_signed), "--json"]),
        "inspect v2",
    ))
    .unwrap();
    assert_eq!(
        v2_bundle
            .attestation
            .unwrap()
            .predecessor_manifest_hash
            .map(hex::encode),
        Some(v1_hash_hex)
    );

    // Non-retroactive revocation: revoke mandate 1 hour AFTER v1 was signed -> v1 STILL VALID!
    let now = Utc::now();
    let future_rev = (now + Duration::hours(1)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let reg_after = root.join("reg_rev_after.json");
    fs::write(
        &reg_after,
        serde_json::to_vec_pretty(&json!({
            "organizations": [{
                "org_id": "org_ao_777",
                "org_name": "Auditoria Nacional Lda",
                "tax_id": "5777000111",
                "org_root_pubkey_hex": org_pub_hex,
                "pre_registered_author_keys": { kid: author_pub_hex }
            }],
            "revoked_mandate_ids": {
                "mnd_rev_test": future_rev
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let tb_after = root.join("tb_rev_after.acap-tb");
    assert_ok(
        &run_acap(&[
            "distributor",
            "build-bundle",
            "--distributor-key",
            &p(&hangalo_sec),
            "--orgs-config",
            &p(&reg_after),
            "--out",
            &p(&tb_after),
        ]),
        "build post-sign revocation bundle",
    );

    let res_after: VerificationResult = serde_json::from_str(&assert_ok(
        &run_acap(&[
            "verify",
            &p(&doc1_signed),
            "--trust-bundle",
            &p(&tb_after),
            "--distributor-pubkey",
            &p(&hangalo_pub),
            "--json",
        ]),
        "verify with post-sign revocation",
    ))
    .unwrap();
    assert!(res_after.is_valid);
    assert!(!res_after.checks.mandate_compliance.revoked);
    assert!(res_after
        .advisories
        .iter()
        .any(|a| a.code == "POST_SIGN_REVOCATION_NOTICE"));

    // Pre-sign revocation: revoke mandate 1 hour BEFORE v1 was signed -> v1 INVALID and new sign blocked!
    let past_rev = (now - Duration::hours(1)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let reg_before = root.join("reg_rev_before.json");
    fs::write(
        &reg_before,
        serde_json::to_vec_pretty(&json!({
            "organizations": [{
                "org_id": "org_ao_777",
                "org_name": "Auditoria Nacional Lda",
                "tax_id": "5777000111",
                "org_root_pubkey_hex": org_pub_hex,
                "pre_registered_author_keys": { kid: author_pub_hex }
            }],
            "revoked_mandate_ids": {
                "mnd_rev_test": past_rev
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let tb_before = root.join("tb_rev_before.acap-tb");
    assert_ok(
        &run_acap(&[
            "distributor",
            "build-bundle",
            "--distributor-key",
            &p(&hangalo_sec),
            "--orgs-config",
            &p(&reg_before),
            "--out",
            &p(&tb_before),
        ]),
        "build pre-sign revocation bundle",
    );

    let out = run_acap(&[
        "verify",
        &p(&doc1_signed),
        "--trust-bundle",
        &p(&tb_before),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--json",
    ]);
    assert!(!out.status.success());
    let res_before: VerificationResult = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!res_before.is_valid);
    assert!(res_before.checks.mandate_compliance.revoked);

    // Signing with revoked mandate is rejected
    let doc3_signed = root.join("v3.signed.pdf");
    let sign_revoked = run_acap(&[
        "sign",
        &p(&doc1),
        "--author-key",
        &p(&author_sec),
        "--mandate",
        &p(&mandate_path),
        "--trust-bundle",
        &p(&tb_before),
        "--out",
        &p(&doc3_signed),
    ]);
    assert!(!sign_revoked.status.success());
    assert!(!doc3_signed.exists());
}

#[test]
fn cli_trust_bundle_sequence_and_persistent_anti_rollback() {
    let tmp = TempDir::new("anti_rollback");
    let root = tmp.path();

    let hangalo_dir = root.join("hangalo");
    let rogue_dir = root.join("rogue");
    let org_dir = root.join("org");
    let author_dir = root.join("author");
    let store_dir = root.join("store");
    let trust_state_dir = root.join("trust_state");

    assert_ok(
        &run_acap(&["distributor", "keygen", "--out-dir", &p(&hangalo_dir)]),
        "hangalo keygen",
    );
    assert_ok(
        &run_acap(&["distributor", "keygen", "--out-dir", &p(&rogue_dir)]),
        "rogue keygen",
    );
    assert_ok(
        &run_acap(&[
            "org",
            "keygen",
            "--org-id",
            "org_ao_300",
            "--out-dir",
            &p(&org_dir),
        ]),
        "org keygen",
    );
    let kid = "org_ao_300:usr_01:2026-11";
    assert_ok(
        &run_acap(&[
            "org",
            "author-keygen",
            "--kid",
            kid,
            "--out-dir",
            &p(&author_dir),
        ]),
        "author keygen",
    );

    let hangalo_sec = hangalo_dir.join("hangalo.sec");
    let hangalo_pub = hangalo_dir.join("hangalo.pub");
    let rogue_sec = rogue_dir.join("hangalo.sec");
    let org_sec = org_dir.join("org.sec");
    let org_pub_hex = fs::read_to_string(org_dir.join("org.pub"))
        .unwrap()
        .trim()
        .to_string();
    let author_sec = author_dir.join("author.sec");
    let author_pub_hex = fs::read_to_string(author_dir.join("author.pub"))
        .unwrap()
        .trim()
        .to_string();

    let now = Utc::now();
    let t_v1 = (now - Duration::minutes(2)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let t_v2 = (now - Duration::minutes(1)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let t_poison = now.to_rfc3339_opts(SecondsFormat::Secs, true);

    // Build bundle v1 (sequence=1)
    let reg_v1 = root.join("reg_v1.json");
    fs::write(
        &reg_v1,
        serde_json::to_vec_pretty(&json!({
            "version": "2026.11.27-v1",
            "issued_at": t_v1,
            "organizations": [{
                "org_id": "org_ao_300",
                "org_name": "Banco Solido SA",
                "tax_id": "5300111222",
                "org_root_pubkey_hex": org_pub_hex,
                "pre_registered_author_keys": { kid: author_pub_hex }
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let tb_v1 = root.join("tb_v1.acap-tb");
    let b1_stdout = assert_ok(
        &run_acap(&[
            "distributor",
            "build-bundle",
            "--distributor-key",
            &p(&hangalo_sec),
            "--orgs-config",
            &p(&reg_v1),
            "--sequence",
            "1",
            "--out",
            &p(&tb_v1),
        ]),
        "build bundle v1",
    );
    assert!(b1_stdout.contains("Sequence       : 1"));

    // Build rogue unverified bundle with huge sequence=999999
    let reg_poison = root.join("reg_poison.json");
    fs::write(
        &reg_poison,
        serde_json::to_vec_pretty(&json!({
            "version": "2099.01.01-poison",
            "sequence": 999999,
            "issued_at": t_poison,
            "organizations": [{
                "org_id": "org_ao_300",
                "org_name": "Banco Solido SA",
                "tax_id": "5300111222",
                "org_root_pubkey_hex": org_pub_hex,
                "pre_registered_author_keys": { kid: author_pub_hex }
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let tb_poison = root.join("tb_poison.acap-tb");
    assert_ok(
        &run_acap(&[
            "distributor",
            "build-bundle",
            "--distributor-key",
            &p(&rogue_sec),
            "--orgs-config",
            &p(&reg_poison),
            "--out",
            &p(&tb_poison),
        ]),
        "build poison bundle",
    );

    // Build bundle v2 (sequence=2, revoking mnd_rb_1 after t_v1)
    let reg_v2 = root.join("reg_v2.json");
    fs::write(
        &reg_v2,
        serde_json::to_vec_pretty(&json!({
            "version": "2026.11.27-v2",
            "sequence": 2,
            "issued_at": t_v2,
            "organizations": [{
                "org_id": "org_ao_300",
                "org_name": "Banco Solido SA",
                "tax_id": "5300111222",
                "org_root_pubkey_hex": org_pub_hex,
                "pre_registered_author_keys": { kid: author_pub_hex }
            }],
            "revoked_mandate_ids": {
                "mnd_rb_1": (now + Duration::hours(2)).to_rfc3339_opts(SecondsFormat::Secs, true)
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let tb_v2 = root.join("tb_v2.acap-tb");
    let b2_stdout = assert_ok(
        &run_acap(&[
            "distributor",
            "build-bundle",
            "--distributor-key",
            &p(&hangalo_sec),
            "--orgs-config",
            &p(&reg_v2),
            "--out",
            &p(&tb_v2),
        ]),
        "build bundle v2",
    );
    assert!(b2_stdout.contains("Sequence       : 2"));

    // Issue mandate & sample PDF
    let mandate_path = root.join("mnd_rb_1.acap-mnd");
    assert_ok(
        &run_acap(&[
            "org",
            "issue-mandate",
            "--org-key",
            &p(&org_sec),
            "--mandate-id",
            "mnd_rb_1",
            "--org-id",
            "org_ao_300",
            "--author-id",
            "usr_01",
            "--author-kid",
            kid,
            "--role",
            "Diretor",
            "--scope",
            "payments",
            "--valid-days",
            "7",
            "--out",
            &p(&mandate_path),
        ]),
        "issue mandate",
    );
    let doc = root.join("doc.pdf");
    assert_ok(&run_acap(&["demo-pdf", "--out", &p(&doc)]), "demo-pdf");

    // 1. Unverified sign (no --distributor-pubkey) with poison seq=999999 MUST NOT write trust_floor.json
    let signed_unverified = root.join("doc.unverified.pdf");
    assert_ok(
        &run_acap(&[
            "sign",
            &p(&doc),
            "--author-key",
            &p(&author_sec),
            "--mandate",
            &p(&mandate_path),
            "--trust-bundle",
            &p(&tb_poison),
            "--trust-state-dir",
            &p(&trust_state_dir),
            "--out",
            &p(&signed_unverified),
        ]),
        "unverified sign with poison bundle",
    );
    assert!(
        !trust_state_dir.join("trust_floor.json").exists(),
        "unverified sign must never create trust_floor.json"
    );

    // 2. Verified sign with v1 persists trust_floor.json (seq=1) in --store
    let signed_v1 = root.join("doc.v1.pdf");
    assert_ok(
        &run_acap(&[
            "sign",
            &p(&doc),
            "--author-key",
            &p(&author_sec),
            "--mandate",
            &p(&mandate_path),
            "--trust-bundle",
            &p(&tb_v1),
            "--distributor-pubkey",
            &p(&hangalo_pub),
            "--store",
            &p(&store_dir),
            "--out",
            &p(&signed_v1),
        ]),
        "verified sign v1",
    );
    let floor_v1: TrustFloor =
        serde_json::from_slice(&fs::read(store_dir.join("trust_floor.json")).unwrap()).unwrap();
    assert_eq!(floor_v1.max_sequence, 1);

    let qr_png = root.join("doc.v1.qr.png");
    assert_ok(
        &run_acap(&["export-print", &p(&signed_v1), "--qr-out", &p(&qr_png)]),
        "export-print",
    );

    // 3. Verify with v2 advances BOTH --store and standalone --trust-state-dir to max_sequence=2
    let v2_res: VerificationResult = serde_json::from_str(&assert_ok(
        &run_acap(&[
            "verify",
            &p(&signed_v1),
            "--trust-bundle",
            &p(&tb_v2),
            "--distributor-pubkey",
            &p(&hangalo_pub),
            "--store",
            &p(&store_dir),
            "--json",
        ]),
        "verify digital with v2",
    ))
    .unwrap();
    assert!(v2_res.is_valid);
    assert_eq!(v2_res.trust_data.sequence, 2);
    let floor_v2: TrustFloor =
        serde_json::from_slice(&fs::read(store_dir.join("trust_floor.json")).unwrap()).unwrap();
    assert_eq!(floor_v2.max_sequence, 2);

    assert_ok(
        &run_acap(&[
            "verify",
            &p(&qr_png),
            "--trust-bundle",
            &p(&tb_v2),
            "--distributor-pubkey",
            &p(&hangalo_pub),
            "--trust-state-dir",
            &p(&trust_state_dir),
        ]),
        "verify qr with v2 and trust-state-dir",
    );
    let state_floor_v2: TrustFloor =
        serde_json::from_slice(&fs::read(trust_state_dir.join("trust_floor.json")).unwrap())
            .unwrap();
    assert_eq!(state_floor_v2.max_sequence, 2);

    // 4. Rolled-back bundle v1 MUST be rejected by both `sign` and `verify` (store & trust-state-dir)
    let rollback_sign = run_acap(&[
        "sign",
        &p(&doc),
        "--author-key",
        &p(&author_sec),
        "--mandate",
        &p(&mandate_path),
        "--trust-bundle",
        &p(&tb_v1),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--store",
        &p(&store_dir),
        "--out",
        &p(&root.join("blocked.pdf")),
    ]);
    assert!(!rollback_sign.status.success());
    assert!(
        String::from_utf8_lossy(&rollback_sign.stderr).contains("trust bundle rollback rejected")
    );

    let rollback_verify_store = run_acap(&[
        "verify",
        &p(&signed_v1),
        "--trust-bundle",
        &p(&tb_v1),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--store",
        &p(&store_dir),
    ]);
    assert_eq!(rollback_verify_store.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&rollback_verify_store.stderr)
        .contains("trust bundle rollback rejected"));

    let rollback_verify_state = run_acap(&[
        "verify",
        &p(&qr_png),
        "--trust-bundle",
        &p(&tb_v1),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--trust-state-dir",
        &p(&trust_state_dir),
    ]);
    assert_eq!(rollback_verify_state.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&rollback_verify_state.stderr)
        .contains("trust bundle rollback rejected"));
}

/// Creates a crisp 64x64 RGB PNG company emblem suitable for Level-H QR center embedding.
fn create_test_logo_png(path: &Path) -> Vec<u8> {
    let mut img = RgbImage::from_pixel(64, 64, Rgb([255, 255, 255]));
    for y in 10..54 {
        for x in 10..54 {
            let color = if (22..42).contains(&x) && (22..42).contains(&y) {
                Rgb([210, 48, 32])
            } else {
                Rgb([12, 72, 132])
            };
            img.put_pixel(x, y, color);
        }
    }
    let mut png_bytes = Vec::new();
    PngEncoder::new(&mut png_bytes)
        .write_image(img.as_raw(), 64, 64, ExtendedColorType::Rgb8)
        .expect("encode test logo PNG");
    fs::write(path, &png_bytes).expect("write test logo PNG");
    png_bytes
}

/// Asserts that `key` inside a deterministic CBOR map is encoded as Major Type 2 (`bstr`),
/// NOT as Major Type 4 (`array` of integers).
fn assert_cbor_map_field_is_bstr(cbor_bytes: &[u8], key: &str) {
    assert!(key.len() < 24, "test helper expects short CBOR text key");
    let mut needle = Vec::with_capacity(1 + key.len());
    needle.push(0x60 | (key.len() as u8));
    needle.extend_from_slice(key.as_bytes());
    let pos = cbor_bytes
        .windows(needle.len())
        .position(|w| w == needle.as_slice())
        .unwrap_or_else(|| panic!("CBOR map missing expected text key '{key}'"));
    let val_initial_byte = cbor_bytes[pos + needle.len()];
    let major_type = val_initial_byte >> 5;
    assert_eq!(
        major_type, 2,
        "expected CBOR Major Type 2 (bstr) for field '{key}', got major type {major_type} (0x{val_initial_byte:02x})"
    );
}

#[test]
fn cli_v16_license_profile_template_agt_coexistence_and_compact_logo_qr() {
    let tmp = TempDir::new("v16_full");
    let root = tmp.path();

    let hangalo_dir = root.join("hangalo");
    let rogue_dir = root.join("rogue");
    let org_dir = root.join("org");
    let author_dir = root.join("author");
    let store_dir = root.join("lan_store");

    // 1. Provision distributor, rogue distributor, org, author, TrustBundle, and mandate
    assert_ok(
        &run_acap(&["distributor", "keygen", "--out-dir", &p(&hangalo_dir)]),
        "hangalo keygen",
    );
    assert_ok(
        &run_acap(&["distributor", "keygen", "--out-dir", &p(&rogue_dir)]),
        "rogue keygen",
    );
    let org_id = "ao540";
    let kid = "ao540:u1:26";
    assert_ok(
        &run_acap(&["org", "keygen", "--org-id", org_id, "--out-dir", &p(&org_dir)]),
        "org keygen",
    );
    assert_ok(
        &run_acap(&[
            "org",
            "author-keygen",
            "--kid",
            kid,
            "--out-dir",
            &p(&author_dir),
        ]),
        "author keygen",
    );

    let hangalo_sec = hangalo_dir.join("hangalo.sec");
    let hangalo_pub = hangalo_dir.join("hangalo.pub");
    let rogue_pub = rogue_dir.join("hangalo.pub");
    let org_sec = org_dir.join("org.sec");
    let org_pub_hex = fs::read_to_string(org_dir.join("org.pub"))
        .unwrap()
        .trim()
        .to_string();
    let author_sec = author_dir.join("author.sec");
    let author_pub_hex = fs::read_to_string(author_dir.join("author.pub"))
        .unwrap()
        .trim()
        .to_string();

    let registry_path = root.join("registry.json");
    fs::write(
        &registry_path,
        serde_json::to_vec_pretty(&json!({
            "version": "2026.11.27-v16",
            "sequence": 1,
            "organizations": [{
                "org_id": org_id,
                "org_name": "Hangalo Lda",
                "tax_id": "5412093001",
                "org_root_pubkey_hex": org_pub_hex,
                "pre_registered_author_keys": { kid: author_pub_hex }
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let bundle_path = root.join("trust.acap-tb");
    assert_ok(
        &run_acap(&[
            "distributor",
            "build-bundle",
            "--distributor-key",
            &p(&hangalo_sec),
            "--orgs-config",
            &p(&registry_path),
            "--out",
            &p(&bundle_path),
        ]),
        "build bundle",
    );

    let mandate_path = root.join("mnd_v16.acap-mnd");
    assert_ok(
        &run_acap(&[
            "org",
            "issue-mandate",
            "--org-key",
            &p(&org_sec),
            "--mandate-id",
            "mnd01",
            "--org-id",
            org_id,
            "--author-id",
            "u1",
            "--author-kid",
            kid,
            "--role",
            "Dir Fin",
            "--scope",
            "faturacao",
            "--valid-days",
            "15",
            "--out",
            &p(&mandate_path),
        ]),
        "issue mandate",
    );

    // 2. Distributor commercial SDK license issuance & inspection (enterprise + oem-partner)
    let ent_license = root.join("ent.license.acap");
    let issue_stdout = assert_ok(
        &run_acap(&[
            "distributor",
            "issue-license",
            "--distributor-key",
            &p(&hangalo_sec),
            "--license-id",
            "lic_ao_2026_001",
            "--licensee-name",
            "Hangalo Lda",
            "--mode",
            "enterprise",
            "--allow-org",
            org_id,
            "--valid-days",
            "365",
            "--tier",
            "enterprise",
            "--max-monthly",
            "50000",
            "--out",
            &p(&ent_license),
        ]),
        "issue enterprise license",
    );
    let hangalo_sec_hex = fs::read_to_string(&hangalo_sec).unwrap().trim().to_string();
    assert!(!issue_stdout.contains(&hangalo_sec_hex), "secret key leaked!");
    assert!(issue_stdout.contains("lic_ao_2026_001"));

    // Enterprise mode MUST reject wildcard '*'
    let bad_ent_out = run_acap(&[
        "distributor",
        "issue-license",
        "--distributor-key",
        &p(&hangalo_sec),
        "--license-id",
        "lic_bad",
        "--licensee-name",
        "Bad Enterprise",
        "--mode",
        "enterprise",
        "--allow-org",
        "*",
        "--out",
        &p(&root.join("bad.acap")),
    ]);
    assert!(!bad_ent_out.status.success());

    // OEM partner mode allows wildcard '*'
    let oem_license = root.join("oem.license.acap");
    assert_ok(
        &run_acap(&[
            "distributor",
            "issue-license",
            "--distributor-key",
            &p(&hangalo_sec),
            "--license-id",
            "lic_oem_ds_01",
            "--licensee-name",
            "DS Angola ISV",
            "--mode",
            "oem-partner",
            "--allow-org",
            "*",
            "--tier",
            "oem_isv",
            "--feature",
            "pdf_sign",
            "--feature",
            "service_mandates",
            "--out",
            &p(&oem_license),
        ]),
        "issue oem-partner license",
    );

    // Foreign-org license for negative sign test
    let foreign_license = root.join("foreign.license.acap");
    assert_ok(
        &run_acap(&[
            "distributor",
            "issue-license",
            "--distributor-key",
            &p(&hangalo_sec),
            "--license-id",
            "lic_foreign_999",
            "--licensee-name",
            "Outra Empresa SA",
            "--mode",
            "enterprise",
            "--allow-org",
            "org_other_999",
            "--out",
            &p(&foreign_license),
        ]),
        "issue foreign license",
    );

    // Inspect license: unverified human, verified human, verified JSON, and wrong pubkey rejection
    let insp_unverified = assert_ok(
        &run_acap(&["distributor", "inspect-license", &p(&ent_license)]),
        "inspect-license unverified",
    );
    assert!(insp_unverified.contains("UNVERIFIED"));
    assert!(insp_unverified.contains("lic_ao_2026_001"));
    assert!(insp_unverified.contains("50000"));

    let insp_verified = assert_ok(
        &run_acap(&[
            "distributor",
            "inspect-license",
            &p(&ent_license),
            "--distributor-pubkey",
            &p(&hangalo_pub),
        ]),
        "inspect-license verified",
    );
    assert!(insp_verified.contains("VERIFIED (Ed25519 signature valid)"));
    assert!(insp_verified.contains("Signature       : VERIFIED"));

    let insp_json_str = assert_ok(
        &run_acap(&[
            "distributor",
            "inspect-license",
            &p(&ent_license),
            "--distributor-pubkey",
            &p(&hangalo_pub),
            "--json",
        ]),
        "inspect-license json",
    );
    let insp_val: serde_json::Value = serde_json::from_str(&insp_json_str).unwrap();
    assert_eq!(insp_val["signature_verified"], json!(true));
    assert_eq!(insp_val["distributor_kid"], json!("hangalo-root"));
    let parsed_lic: SdkLicensePayload = serde_json::from_str(&insp_json_str).unwrap();
    assert_eq!(parsed_lic.license_id, "lic_ao_2026_001");
    assert_eq!(parsed_lic.license_mode, LicenseMode::Enterprise);
    assert_eq!(parsed_lic.max_monthly_signatures, Some(50_000));
    assert!(parsed_lic.has_feature("pdf_sign"));
    assert!(parsed_lic.has_feature("custom_qr_logo"));

    let oem_json: serde_json::Value = serde_json::from_str(&assert_ok(
        &run_acap(&[
            "distributor",
            "inspect-license",
            &p(&oem_license),
            "--distributor-pubkey",
            &p(&hangalo_pub),
            "--json",
        ]),
        "inspect oem json",
    ))
    .unwrap();
    assert_eq!(oem_json["license_mode"], json!("oem_partner"));
    assert_eq!(oem_json["allowed_org_ids"], json!(["*"]));
    assert_eq!(oem_json["tier"], json!("oem_isv"));

    let wrong_pub_res = run_acap(&[
        "distributor",
        "inspect-license",
        &p(&ent_license),
        "--distributor-pubkey",
        &p(&rogue_pub),
    ]);
    assert!(!wrong_pub_res.status.success());

    // 3. Create realistic AGT invoice PDF, logo PNG, CompanyProfile JSON, and DocumentTemplates
    let agt_url = "https://portaldocontribuinte.minfin.gov.ao/validar-fatura?f=FT2026-00142";
    let agt_invoice_pdf = root.join("fatura_agt.pdf");
    let agt_pdf_bytes = create_sample_invoice_pdf_with_agt_qr(
        "FATURA FT 2026/00142",
        &["NIF: 5412093001", "Total: 500000.00 AOA"],
        agt_url,
    )
    .expect("create AGT invoice PDF");
    fs::write(&agt_invoice_pdf, &agt_pdf_bytes).unwrap();

    let logo_path = root.join("company_logo.png");
    let raw_logo_png = create_test_logo_png(&logo_path);
    let company_logo = CompanyLogo::from_raw_image(&raw_logo_png, 0.14).unwrap();

    let profile = CompanyProfile {
        schema_version: COMPANY_PROFILE_SCHEMA_VERSION.to_string(),
        org_id: org_id.to_string(),
        updated_at: Utc::now(),
        trade_name: Some("Hangalo Cloud Empresarial".to_string()),
        branch_name: Some("Agencia Talatona".to_string()),
        contacts: CompanyContacts {
            email: Some("faturacao@hangalo.ao".to_string()),
            phone: Some("+244 923 000 000".to_string()),
            website: Some("https://hangalo.ao".to_string()),
            address: Some("Luanda, Angola".to_string()),
        },
        center_logo: Some(company_logo.clone()),
        default_qr_style: DefaultQrStyle {
            caption_mode: QrCaptionMode::CompactCode,
            use_company_logo: true,
            logo_area_ratio: 0.14,
            default_size_mm: 24.0,
        },
    };
    let profile_path = root.join("company_profile.json");
    fs::write(&profile_path, serde_json::to_vec_pretty(&profile).unwrap()).unwrap();

    let template = DocumentTemplate {
        schema_version: DOCUMENT_TEMPLATE_SCHEMA_VERSION.to_string(),
        template_id: "tpl_fatura_ao".to_string(),
        org_id: org_id.to_string(),
        name: "Fatura AGT Angola".to_string(),
        description: Some("Fatura fiscal certificada com QR AGT no topo direito".to_string()),
        updated_at: Utc::now(),
        include_visible_qr: true,
        detect_agt_qr: true,
        critical_fields: vec![
            TemplateFieldDef {
                key: "f".to_string(),
                label: "Fatura".to_string(),
                field_type: FieldType::Text,
                currency_code: None,
                required: true,
                max_length: Some(12),
                default_value: None,
                options: None,
            },
            TemplateFieldDef {
                key: "v".to_string(),
                label: "Total".to_string(),
                field_type: FieldType::Currency,
                currency_code: Some("AOA".to_string()),
                required: true,
                max_length: Some(18),
                default_value: None,
                options: None,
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
            size_mm: 30.0,
        },
        qr_visual_style: QrVisualStyle {
            caption_mode: QrCaptionMode::CompactCode,
            use_company_logo: true,
            logo_area_ratio: 0.14,
            border: false,
        },
    };
    let tpl_path = root.join("tpl_fatura_ao.acap-tpl");
    fs::write(&tpl_path, serde_json::to_vec_pretty(&template).unwrap()).unwrap();

    // 4. `acap template detect-qrs` & `acap template validate`
    let detect_human = assert_ok(
        &run_acap(&["template", "detect-qrs", &p(&agt_invoice_pdf), "--page", "1"]),
        "template detect-qrs human",
    );
    assert!(detect_human.contains("AGT Fiscal QR  : FOUND"));
    assert!(detect_human.contains(agt_url));
    assert!(detect_human.contains("bbox_mm="));

    let detect_json: serde_json::Value = serde_json::from_str(&assert_ok(
        &run_acap(&[
            "template",
            "detect-qrs",
            &p(&agt_invoice_pdf),
            "--page",
            "1",
            "--json",
        ]),
        "template detect-qrs json",
    ))
    .unwrap();
    assert_eq!(detect_json["count"], json!(1));
    assert_eq!(detect_json["agt_qr_found"], json!(true));
    assert_eq!(detect_json["agt_portal_url"], json!(agt_url));
    assert_eq!(detect_json["detected_qrs"][0]["is_agt_candidate"], json!(true));
    assert_eq!(detect_json["detected_qrs"][0]["is_acap"], json!(false));

    let val_human = assert_ok(
        &run_acap(&[
            "template",
            "validate",
            &p(&tpl_path),
            "--logo",
            &p(&logo_path),
        ]),
        "template validate human",
    );
    assert!(val_human.contains("Document Template Validation: PASS"));
    assert!(val_human.contains("Module Size"));
    assert!(val_human.contains("300 DPI Sim"));
    assert!(val_human.contains("Pre-Flight: PASS"));

    let val_json: serde_json::Value = serde_json::from_str(&assert_ok(
        &run_acap(&[
            "template",
            "validate",
            &p(&tpl_path),
            "--logo",
            &p(&logo_path),
            "--json",
        ]),
        "template validate json",
    ))
    .unwrap();
    assert_eq!(val_json["valid"], json!(true));
    assert!(val_json["worst_case_cbor_bytes"].as_u64().unwrap() <= 256);
    assert_eq!(val_json["optical_readability"]["passed"], json!(true));
    assert_eq!(
        val_json["optical_readability"]["decoded_roundtrip_ok"],
        json!(true)
    );

    // Invalid over-budget (> 256 B) template must exit 1 with structured JSON error
    let mut overbudget_tpl = template.clone();
    overbudget_tpl.template_id = "tpl_overbudget".to_string();
    overbudget_tpl.critical_fields.push(TemplateFieldDef {
        key: "observacoes_longas".to_string(),
        label: "Observacoes".to_string(),
        field_type: FieldType::Text,
        currency_code: None,
        required: false,
        max_length: Some(250),
        default_value: None,
        options: None,
    });
    let overbudget_path = root.join("overbudget.acap-tpl");
    fs::write(
        &overbudget_path,
        serde_json::to_vec_pretty(&overbudget_tpl).unwrap(),
    )
    .unwrap();
    let over_out = run_acap(&["template", "validate", &p(&overbudget_path), "--json"]);
    assert_eq!(over_out.status.code(), Some(1));
    let over_json: serde_json::Value = serde_json::from_slice(&over_out.stdout).unwrap();
    assert_eq!(over_json["valid"], json!(false));
    assert!(over_json["worst_case_cbor_bytes"].as_u64().unwrap() > 256);
    assert!(over_json["error"].as_str().is_some());

    // Invalid tiny-QR template must fail Pre-Flight
    let mut tiny_tpl = template.clone();
    tiny_tpl.template_id = "tpl_tiny_qr".to_string();
    tiny_tpl.qr_placement.size_mm = 10.0;
    let tiny_path = root.join("tiny.acap-tpl");
    fs::write(&tiny_path, serde_json::to_vec_pretty(&tiny_tpl).unwrap()).unwrap();
    let tiny_out = run_acap(&["template", "validate", &p(&tiny_path)]);
    assert_eq!(tiny_out.status.code(), Some(1));

    // 5. `acap sign` with `--license`, `--profile`, `--template`, `--detect-agt-qr`, `--record-out`
    // Negative: `--license` without `--distributor-pubkey` rejected
    let no_pub_sign = run_acap(&[
        "sign",
        &p(&agt_invoice_pdf),
        "--author-key",
        &p(&author_sec),
        "--mandate",
        &p(&mandate_path),
        "--trust-bundle",
        &p(&bundle_path),
        "--license",
        &p(&ent_license),
        "--out",
        &p(&root.join("blocked_no_pub.pdf")),
    ]);
    assert!(!no_pub_sign.status.success());

    // Negative: unauthorized org license rejected
    let foreign_sign = run_acap(&[
        "sign",
        &p(&agt_invoice_pdf),
        "--author-key",
        &p(&author_sec),
        "--mandate",
        &p(&mandate_path),
        "--trust-bundle",
        &p(&bundle_path),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--license",
        &p(&foreign_license),
        "--out",
        &p(&root.join("blocked_foreign.pdf")),
    ]);
    assert!(!foreign_sign.status.success());

    // Negative: missing required template field rejected
    let missing_field_sign = run_acap(&[
        "sign",
        &p(&agt_invoice_pdf),
        "--author-key",
        &p(&author_sec),
        "--mandate",
        &p(&mandate_path),
        "--trust-bundle",
        &p(&bundle_path),
        "--distributor-pubkey",
        &p(&hangalo_pub),
        "--license",
        &p(&ent_license),
        "--template",
        &p(&tpl_path),
        "--field",
        "f=FT26-142",
        "--out",
        &p(&root.join("blocked_missing_field.pdf")),
    ]);
    assert!(!missing_field_sign.status.success());

    // Positive: full v1.6 sign with enterprise license, profile, template, detect-agt-qr, and record-out
    let signed_pdf = root.join("fatura_agt.signed.pdf");
    let record_out_path = root.join("fatura_agt.record.cbor");
    let sign_stdout = assert_ok(
        &run_acap(&[
            "sign",
            &p(&agt_invoice_pdf),
            "--author-key",
            &p(&author_sec),
            "--mandate",
            &p(&mandate_path),
            "--trust-bundle",
            &p(&bundle_path),
            "--distributor-pubkey",
            &p(&hangalo_pub),
            "--license",
            &p(&ent_license),
            "--profile",
            &p(&profile_path),
            "--template",
            &p(&tpl_path),
            "--detect-agt-qr",
            "--field",
            "f=FT26-142",
            "--field",
            "v=500000",
            "--record-out",
            &p(&record_out_path),
            "--store",
            &p(&store_dir),
            "--out",
            &p(&signed_pdf),
        ]),
        "sign v1.6 invoice",
    );
    assert!(sign_stdout.contains("SDK License     : verified"));
    assert!(sign_stdout.contains("Record CBOR     :"));
    assert!(signed_pdf.exists());
    assert!(record_out_path.exists());

    // Verify `--record-out` contains canonical CBOR with Major Type 2 `bstr` for all COSE blobs
    let record_cbor_bytes = fs::read(&record_out_path).unwrap();
    assert_cbor_map_field_is_bstr(&record_cbor_bytes, "envelope_sha256");
    assert_cbor_map_field_is_bstr(&record_cbor_bytes, "mandate_cose");
    assert_cbor_map_field_is_bstr(&record_cbor_bytes, "attestation_cose");
    assert_cbor_map_field_is_bstr(&record_cbor_bytes, "print_cose");
    let decoded_record: GenerationRecord =
        from_cbor(&record_cbor_bytes).expect("decode canonical GenerationRecord CBOR");
    assert_eq!(decoded_record.org_id, org_id);

    // Inspect signed PDF -> verify template currency canonicalization, company_profile (no png_base64!), and AGT URL
    let inspected: EnvelopeBundle = serde_json::from_str(&assert_ok(
        &run_acap(&["inspect", &p(&signed_pdf), "--json"]),
        "inspect signed invoice",
    ))
    .unwrap();
    assert_eq!(
        inspected.envelope_sha256,
        Some(decoded_record.envelope_sha256)
    );
    let att = inspected.attestation.expect("attestation present");
    let cp_claims = att
        .context_claims
        .get("company_profile")
        .expect("company_profile claim present");
    assert_eq!(cp_claims["trade_name"], json!("Hangalo Cloud Empresarial"));
    assert_eq!(
        cp_claims["center_logo_sha256"],
        json!(company_logo.sha256_hex)
    );
    assert!(
        !serde_json::to_string(cp_claims)
            .unwrap()
            .contains("png_base64"),
        "company_profile context claim must NEVER contain png_base64"
    );
    assert_eq!(
        att.context_claims["fiscal_links"]["agt_portal_url"],
        json!(agt_url)
    );
    let proj = inspected.print_projection.expect("print_projection present");
    assert_eq!(proj.critical_fields["f"], json!("FT26-142"));
    assert_eq!(proj.critical_fields["v"], json!("500000.00 AOA"));

    // Also confirm `--template` automatically honors `tpl.detect_agt_qr` even WITHOUT `--detect-agt-qr`
    let signed_auto_agt = root.join("fatura_auto_agt.signed.pdf");
    assert_ok(
        &run_acap(&[
            "sign",
            &p(&agt_invoice_pdf),
            "--author-key",
            &p(&author_sec),
            "--mandate",
            &p(&mandate_path),
            "--trust-bundle",
            &p(&bundle_path),
            "--distributor-pubkey",
            &p(&hangalo_pub),
            "--license",
            &p(&oem_license),
            "--template",
            &p(&tpl_path),
            "--field",
            "f=FT26-143",
            "--field",
            "v=1250.5",
            "--out",
            &p(&signed_auto_agt),
        ]),
        "sign with oem-partner wildcard license and template auto detect_agt_qr",
    );
    let auto_inspected: EnvelopeBundle = serde_json::from_str(&assert_ok(
        &run_acap(&["inspect", &p(&signed_auto_agt), "--json"]),
        "inspect auto-agt invoice",
    ))
    .unwrap();
    assert_eq!(
        auto_inspected.attestation.unwrap().context_claims["fiscal_links"]["agt_portal_url"],
        json!(agt_url)
    );
    assert_eq!(
        auto_inspected.print_projection.unwrap().critical_fields["v"],
        json!("1250.50 AOA")
    );

    // 6. `acap export-print` with v1.6 custom QR, center logo, and AGT collision protection
    // Collision on top-right MUST be rejected by default (`prevent_qr_collision = true`)
    let top_right_collision = run_acap(&[
        "export-print",
        &p(&signed_pdf),
        "--qr-out",
        &p(&root.join("collide.qr.png")),
        "--stamp-pdf",
        &p(&root.join("collide.print.pdf")),
        "--caption-mode",
        "compact",
        "--anchor",
        "top-right",
        "--size-mm",
        "27",
        "--logo",
        &p(&logo_path),
    ]);
    assert!(
        !top_right_collision.status.success(),
        "top-right stamp over AGT QR unexpectedly succeeded"
    );
    let collision_stderr = String::from_utf8_lossy(&top_right_collision.stderr).to_lowercase();
    assert!(
        collision_stderr.contains("collision") || collision_stderr.contains("existing qr"),
        "expected collision error message, got: {collision_stderr}"
    );

    // Explicit `--allow-qr-collision` allows overriding collision guard
    assert_ok(
        &run_acap(&[
            "export-print",
            &p(&signed_pdf),
            "--qr-out",
            &p(&root.join("override.qr.png")),
            "--stamp-pdf",
            &p(&root.join("override.print.pdf")),
            "--caption-mode",
            "compact",
            "--anchor",
            "top-right",
            "--size-mm",
            "27",
            "--logo",
            &p(&logo_path),
            "--allow-qr-collision",
        ]),
        "export-print with --allow-qr-collision",
    );

    // Pre-Flight rejections: tiny `--size-mm 10` and oversized `--logo-ratio 0.25`
    let tiny_export = run_acap(&[
        "export-print",
        &p(&signed_pdf),
        "--qr-out",
        &p(&root.join("tiny.qr.png")),
        "--size-mm",
        "10",
    ]);
    assert!(!tiny_export.status.success());

    let huge_logo_export = run_acap(&[
        "export-print",
        &p(&signed_pdf),
        "--qr-out",
        &p(&root.join("huge_logo.qr.png")),
        "--size-mm",
        "27",
        "--logo",
        &p(&logo_path),
        "--logo-ratio",
        "0.25",
    ]);
    assert!(!huge_logo_export.status.success());

    // Success on `--caption-mode compact --anchor top-center --size-mm 27 --logo ...`!
    let compact_qr_png = root.join("fatura_agt.compact_logo.qr.png");
    let compact_print_pdf = root.join("fatura_agt.compact_logo.print.pdf");
    let export_stdout = assert_ok(
        &run_acap(&[
            "export-print",
            &p(&signed_pdf),
            "--qr-out",
            &p(&compact_qr_png),
            "--stamp-pdf",
            &p(&compact_print_pdf),
            "--caption-mode",
            "compact",
            "--anchor",
            "top-center",
            "--size-mm",
            "27",
            "--logo",
            &p(&logo_path),
            "--logo-ratio",
            "0.14",
        ]),
        "export-print compact top-center 27mm with logo",
    );
    assert!(export_stdout.contains("Module Size"));
    assert!(export_stdout.contains("300 DPI Sim"));
    assert!(export_stdout.contains("Pre-Flight: PASS"));
    assert!(export_stdout.contains("Center Logo"));
    assert!(compact_qr_png.exists());
    assert!(compact_print_pdf.exists());

    // Also verify `--size-mm 24` with compact center logo succeeds on a concise V15 invoice
    let signed_minimal_pdf = root.join("fatura_minimal.signed.pdf");
    assert_ok(
        &run_acap(&[
            "sign",
            &p(&agt_invoice_pdf),
            "--author-key",
            &p(&author_sec),
            "--mandate",
            &p(&mandate_path),
            "--trust-bundle",
            &p(&bundle_path),
            "--distributor-pubkey",
            &p(&hangalo_pub),
            "--license",
            &p(&ent_license),
            "--detect-agt-qr",
            "--out",
            &p(&signed_minimal_pdf),
        ]),
        "sign minimal invoice for 24mm compact logo QR",
    );
    let qr_24mm_png = root.join("fatura_minimal.24mm.qr.png");
    let print_24mm_pdf = root.join("fatura_minimal.24mm.print.pdf");
    let export_24_stdout = assert_ok(
        &run_acap(&[
            "export-print",
            &p(&signed_minimal_pdf),
            "--qr-out",
            &p(&qr_24mm_png),
            "--stamp-pdf",
            &p(&print_24mm_pdf),
            "--caption-mode",
            "compact",
            "--anchor",
            "top-center",
            "--size-mm",
            "24",
            "--logo",
            &p(&logo_path),
        ]),
        "export-print compact top-center 24mm with logo",
    );
    assert!(export_24_stdout.contains("Pre-Flight: PASS"));
    let verify_24_res: VerificationResult = serde_json::from_str(&assert_ok(
        &run_acap(&[
            "verify",
            &p(&qr_24mm_png),
            "--trust-bundle",
            &p(&bundle_path),
            "--distributor-pubkey",
            &p(&hangalo_pub),
            "--json",
        ]),
        "verify 24mm compact-logo QR",
    ))
    .unwrap();
    assert!(verify_24_res.is_valid);

    // Confirm BOTH QRs (AGT top-right + ACAP top-center) coexist on the stamped PDF!
    let coex_json: serde_json::Value = serde_json::from_str(&assert_ok(
        &run_acap(&[
            "template",
            "detect-qrs",
            &p(&compact_print_pdf),
            "--page",
            "1",
            "--json",
        ]),
        "detect coexisting QRs on stamped PDF",
    ))
    .unwrap();
    assert_eq!(coex_json["count"], json!(2));
    assert_eq!(coex_json["agt_qr_found"], json!(true));
    let detected_arr = coex_json["detected_qrs"].as_array().unwrap();
    assert!(detected_arr.iter().any(|q| q["is_agt_candidate"] == json!(true)));
    assert!(detected_arr.iter().any(|q| q["is_acap"] == json!(true)));

    // Custom placement (`--caption-mode qr-only --anchor custom --x-mm 18 --y-mm 240 --page first --border`)
    assert_ok(
        &run_acap(&[
            "export-print",
            &p(&signed_pdf),
            "--qr-out",
            &p(&root.join("custom.qr.png")),
            "--stamp-pdf",
            &p(&root.join("custom.print.pdf")),
            "--caption-mode",
            "qr-only",
            "--anchor",
            "custom",
            "--x-mm",
            "18",
            "--y-mm",
            "240",
            "--size-mm",
            "26",
            "--page",
            "first",
            "--border",
        ]),
        "export-print custom xy qr-only with border",
    );

    // 7. Optical verification of the compact-logo QR PNG & simulated phone photo + digital verify
    let qr_verify_res: VerificationResult = serde_json::from_str(&assert_ok(
        &run_acap(&[
            "verify",
            &p(&compact_qr_png),
            "--trust-bundle",
            &p(&bundle_path),
            "--distributor-pubkey",
            &p(&hangalo_pub),
            "--local-org",
            org_id,
            "--store",
            &p(&store_dir),
            "--json",
        ]),
        "verify compact-logo QR PNG",
    ))
    .unwrap();
    assert!(qr_verify_res.is_valid);
    assert_eq!(qr_verify_res.status, VerificationStatus::Valid);
    assert_eq!(qr_verify_res.source.origin, "printed_scan");
    assert!(qr_verify_res.source.index_resolved);
    let verified_proj = qr_verify_res
        .envelope
        .as_ref()
        .and_then(|e| e.print_projection.as_ref())
        .unwrap();
    assert_eq!(verified_proj.critical_fields["v"], json!("500000.00 AOA"));

    // Simulated JPEG phone photo of the logo-embedded compact QR also verifies cleanly
    let compact_photo_jpg = root.join("compact_logo_photo.jpg");
    create_simulated_jpeg_photo(&compact_qr_png, &compact_photo_jpg);
    let photo_verify_res: VerificationResult = serde_json::from_str(&assert_ok(
        &run_acap(&[
            "verify",
            &p(&compact_photo_jpg),
            "--trust-bundle",
            &p(&bundle_path),
            "--distributor-pubkey",
            &p(&hangalo_pub),
            "--local-org",
            org_id,
            "--store",
            &p(&store_dir),
            "--json",
        ]),
        "verify compact-logo QR JPEG photo",
    ))
    .unwrap();
    assert!(photo_verify_res.is_valid);

    // Digital human report surfaces v1.6 Trade Name & AGT Fiscal URL
    let digital_human = assert_ok(
        &run_acap(&[
            "verify",
            &p(&signed_pdf),
            "--trust-bundle",
            &p(&bundle_path),
            "--distributor-pubkey",
            &p(&hangalo_pub),
        ]),
        "verify digital human v1.6 report",
    );
    assert!(digital_human.contains("ACAP VERIFICATION RESULT: VALID"));
    assert!(digital_human.contains("Hangalo Cloud Empresarial"));
    assert!(digital_human.contains(agt_url));
}

#[test]
fn cli_v16_store_sync_workspace_templates_and_profile() {
    let tmp = TempDir::new("v16_workspace_sync");
    let root = tmp.path();

    let lan_store_dir = root.join("lan_store");
    let pc2_store_dir = root.join("pc2_store");
    let org_id = "org_ao_sync_16";

    let logo_path = root.join("logo.png");
    let raw_logo = create_test_logo_png(&logo_path);
    let logo = CompanyLogo::from_raw_image(&raw_logo, 0.14).unwrap();

    let lan_store = GenerationStore::open(&lan_store_dir).unwrap();
    let profile = CompanyProfile {
        schema_version: COMPANY_PROFILE_SCHEMA_VERSION.to_string(),
        org_id: org_id.to_string(),
        updated_at: Utc::now(),
        trade_name: Some("Sync Corp Angola".to_string()),
        branch_name: Some("Sede Luanda".to_string()),
        contacts: CompanyContacts::default(),
        center_logo: Some(logo),
        default_qr_style: DefaultQrStyle::default(),
    };
    lan_store.save_company_profile(&profile).unwrap();

    let tpl_lan = DocumentTemplate {
        schema_version: DOCUMENT_TEMPLATE_SCHEMA_VERSION.to_string(),
        template_id: "tpl_lan_recibo".to_string(),
        org_id: org_id.to_string(),
        name: "Recibo LAN".to_string(),
        description: None,
        updated_at: Utc::now(),
        include_visible_qr: false,
        detect_agt_qr: false,
        critical_fields: vec![TemplateFieldDef {
            key: "recibo".to_string(),
            label: "Numero".to_string(),
            field_type: FieldType::Text,
            currency_code: None,
            required: true,
            max_length: Some(24),
            default_value: None,
            options: None,
        }],
        reference_page_mm: None,
        qr_placement: QrPlacement::default(),
        qr_visual_style: QrVisualStyle::default(),
    };
    lan_store.save_template(&tpl_lan).unwrap();

    // First sync pulls template + profile from LAN into pc2_store
    let sync1 = assert_ok(
        &run_acap(&[
            "store",
            "sync",
            "--local",
            &p(&pc2_store_dir),
            "--lan",
            &p(&lan_store_dir),
            "--local-org",
            org_id,
        ]),
        "workspace sync pull",
    );
    assert!(sync1.contains("Templates Pulled : 1"));
    assert!(sync1.contains("Templates Pushed : 0"));
    assert!(sync1.contains("Profile Updated  : true"));

    let pc2_store = GenerationStore::open(&pc2_store_dir).unwrap();
    assert!(pc2_store.load_template("tpl_lan_recibo").unwrap().is_some());
    assert_eq!(
        pc2_store
            .load_company_profile()
            .unwrap()
            .unwrap()
            .trade_name
            .as_deref(),
        Some("Sync Corp Angola")
    );

    // Save a new local template on pc2 and sync -> pushes 1 template to LAN
    let mut tpl_local = tpl_lan.clone();
    tpl_local.template_id = "tpl_pc2_declaracao".to_string();
    tpl_local.name = "Declaracao PC2".to_string();
    pc2_store.save_template(&tpl_local).unwrap();

    let sync2 = assert_ok(
        &run_acap(&[
            "store",
            "sync",
            "--local",
            &p(&pc2_store_dir),
            "--lan",
            &p(&lan_store_dir),
            "--local-org",
            org_id,
        ]),
        "workspace sync push",
    );
    assert!(sync2.contains("Templates Pulled : 0"));
    assert!(sync2.contains("Templates Pushed : 1"));
    assert!(sync2.contains("Profile Updated  : false"));
    assert!(lan_store
        .load_template("tpl_pc2_declaracao")
        .unwrap()
        .is_some());
}
