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
use image::{GrayImage, Luma};
use serde_json::json;

use acap_core::{EnvelopeBundle, TrustFloor, VerificationResult, VerificationStatus};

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
