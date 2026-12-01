//! Offline test fixture generator for cross-language ACAP SDK smoke/E2E tests
//! (Python, Java, Node.js, .NET, PHP).
//!
//! Usage:
//!   cargo run --release -p acap-ffi --example gen_test_fixtures --offline -- <out_dir>
//!
//! Writes fresh current-UTC test artifacts into `<out_dir>`:
//!   - `hangalo.pub` (32 raw bytes)
//!   - `author.sec` (32 raw bytes)
//!   - `tb_v1.acap-tb` (sequence = 1)
//!   - `tb_v2.acap-tb` (sequence = 2)
//!   - `mandate.acap-mnd`
//!   - `license_valid.acap` (valid 90 days)
//!   - `license_expired.acap` (expired 1 hour ago — tests asymmetric degradation live!)
//!   - `agt_invoice.pdf` (sample Angolan invoice with pre-existing AGT fiscal QR)
//!   - `metadata.json` (`org_id`, `author_kid`, `mandate_id`)

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;

use acap_core::{
    create_sample_invoice_pdf_with_agt_qr, sign_mandate, sign_sdk_license, sign_trust_bundle,
    Keypair, LicenseMode, MandatePayload, OrganizationRecord, SdkLicensePayload,
    TrustBundlePayload, SDK_LICENSE_VERSION,
};
use chrono::{Duration, Utc};

fn main() {
    let out_dir: PathBuf = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| env::temp_dir().join("acap_sdk_fixtures"));
    fs::create_dir_all(&out_dir).expect("create fixture output dir");

    let dist_kp = Keypair::generate();
    let org_kp = Keypair::generate();
    let author_kp = Keypair::generate();

    let org_id = "org_ao_erp_demo";
    let author_kid = "org_ao_erp_demo:svc_billing:2026-12";
    let now = Utc::now();

    let mut pre_keys = BTreeMap::new();
    pre_keys.insert(author_kid.to_string(), author_kp.public_hex());

    let tb_v1 = TrustBundlePayload {
        version: "2026-12-01.1".into(),
        sequence: 1,
        issued_at: now - Duration::hours(6),
        organizations: vec![OrganizationRecord {
            org_id: org_id.into(),
            org_name: "Hangalo ERP Demo Lda".into(),
            tax_id: "5412093888".into(),
            org_root_pubkey: org_kp.public_hex(),
            pre_registered_author_keys: pre_keys,
        }],
        revoked_kids: BTreeMap::new(),
        revoked_mandate_ids: BTreeMap::new(),
    };
    let tb_v1_cose = sign_trust_bundle(&tb_v1, dist_kp.secret_bytes(), "hangalo-root")
        .expect("sign tb_v1");

    let mut tb_v2 = tb_v1.clone();
    tb_v2.version = "2026-12-01.2".into();
    tb_v2.sequence = 2;
    tb_v2.issued_at = now - Duration::hours(2);
    let tb_v2_cose = sign_trust_bundle(&tb_v2, dist_kp.secret_bytes(), "hangalo-root")
        .expect("sign tb_v2");

    let mandate = MandatePayload {
        mandate_id: "mnd_erp_billing_01".into(),
        org_id: org_id.into(),
        author_id: "svc_billing_01".into(),
        author_public_key_kid: author_kid.into(),
        role: "Sistema de Faturacao ERP".into(),
        issued_at: now - Duration::hours(4),
        expires_at: now + Duration::days(30),
        scope: "automated_invoicing".into(),
    };
    let mandate_cose = sign_mandate(&mandate, org_kp.secret_bytes()).expect("sign mandate");

    let lic_valid = SdkLicensePayload {
        version: SDK_LICENSE_VERSION.into(),
        license_id: "lic_sdk_demo_valid".into(),
        licensee_name: "Hangalo ERP Demo Lda".into(),
        license_mode: LicenseMode::Enterprise,
        allowed_org_ids: vec![org_id.into()],
        issued_at: now - Duration::hours(4),
        expires_at: now + Duration::days(90),
        tier: "enterprise".into(),
        features: vec![
            "pdf_sign".into(),
            "print_qr".into(),
            "custom_qr_logo".into(),
            "service_mandates".into(),
        ],
        max_monthly_signatures: None,
    };
    let lic_valid_cose =
        sign_sdk_license(&lic_valid, dist_kp.secret_bytes(), "hangalo-root").expect("sign valid lic");

    let lic_expired = SdkLicensePayload {
        license_id: "lic_sdk_demo_expired".into(),
        issued_at: now - Duration::days(30),
        expires_at: now - Duration::hours(1),
        ..lic_valid
    };
    let lic_expired_cose = sign_sdk_license(&lic_expired, dist_kp.secret_bytes(), "hangalo-root")
        .expect("sign expired lic");

    let agt_pdf = create_sample_invoice_pdf_with_agt_qr(
        "Fatura AGT FT 2026/00142",
        &[
            "Cliente: Empresa Cliente Angola SA",
            "NIF: 5412093888",
            "Total: 250000.00 AOA",
        ],
        "https://portaldocontribuinte.minfin.gov.ao/consultar-fatura?doc=FT202600142",
    )
    .expect("create agt invoice pdf");

    fs::write(out_dir.join("hangalo.pub"), dist_kp.public_bytes()).unwrap();
    fs::write(out_dir.join("author.sec"), author_kp.secret_bytes()).unwrap();
    fs::write(out_dir.join("tb_v1.acap-tb"), tb_v1_cose).unwrap();
    fs::write(out_dir.join("tb_v2.acap-tb"), tb_v2_cose).unwrap();
    fs::write(out_dir.join("mandate.acap-mnd"), mandate_cose).unwrap();
    fs::write(out_dir.join("license_valid.acap"), lic_valid_cose).unwrap();
    fs::write(out_dir.join("license_expired.acap"), lic_expired_cose).unwrap();
    fs::write(out_dir.join("agt_invoice.pdf"), agt_pdf).unwrap();
    let meta = serde_json::json!({
        "org_id": org_id,
        "author_kid": author_kid,
        "mandate_id": "mnd_erp_billing_01"
    });
    fs::write(
        out_dir.join("metadata.json"),
        serde_json::to_string_pretty(&meta).unwrap(),
    )
    .unwrap();

    println!("Generated ACAP SDK test fixtures in {}", out_dir.display());
}
