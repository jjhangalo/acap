//! End-to-end C-ABI integration tests for `crates/acap-ffi` (`libacap`).
//!
//! Exercises every `extern "C"` entrypoint, custom `AcapStoreCallbacks`, hot-reload anti-rollback,
//! offline restart rollback protection, strict asymmetric license degradation, canonical CBOR
//! `bstr` verification of `generation_record_cbor`, AGT QR detection/collision, and null safety.

use std::collections::BTreeMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::fs;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

use acap::{
    acap_buffer_free, acap_context_create, acap_context_destroy, acap_context_open,
    acap_create_sample_pdf, acap_detect_existing_page_qrs, acap_inspect, acap_json_output_free,
    acap_reload_license_bytes, acap_reload_trust_bundle_bytes, acap_reload_trust_bundle_from_path,
    acap_sign_output_free, acap_sign_pdf, acap_stamp_output_free, acap_stamp_pdf_for_print,
    acap_string_free, acap_verify, acap_version, AcapBuffer, AcapContext, AcapStoreCallbacks,
    ACAP_ERR_INVALID_ARG, ACAP_ERR_LICENSE_EXPIRED, ACAP_ERR_LICENSE_FEATURE_NOT_ENABLED,
    ACAP_ERR_LICENSE_MISSING, ACAP_ERR_LICENSE_ORG_NOT_AUTHORIZED, ACAP_ERR_QR_COLLISION,
    ACAP_ERR_QR_MODULE_TOO_SMALL, ACAP_ERR_TRUST_BUNDLE_ROLLBACK, ACAP_OK,
};
use acap_core::{
    create_sample_invoice_pdf_with_agt_qr, sign_mandate, sign_sdk_license, sign_trust_bundle,
    Keypair, LicenseMode, MandatePayload, OrganizationRecord, SdkLicensePayload,
    TrustBundlePayload, ENGINE_VERSION, SDK_LICENSE_VERSION,
};
use chrono::{Duration, Utc};
use ciborium::value::Value as CborValue;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "acap_ffi_e2e_{}_{}_{}",
        tag,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct MockCallbackStore {
    records: Mutex<BTreeMap<[u8; 32], Vec<u8>>>,
    put_calls: AtomicUsize,
    get_calls: AtomicUsize,
    free_calls: AtomicUsize,
    last_sync_calls: AtomicUsize,
    last_sync_unix: i64,
}

impl MockCallbackStore {
    fn new(last_sync_unix: i64) -> Self {
        Self {
            records: Mutex::new(BTreeMap::new()),
            put_calls: AtomicUsize::new(0),
            get_calls: AtomicUsize::new(0),
            free_calls: AtomicUsize::new(0),
            last_sync_calls: AtomicUsize::new(0),
            last_sync_unix,
        }
    }
}

unsafe extern "C" fn cb_put(
    user_data: *mut c_void,
    envelope_sha256_32: *const u8,
    record_cbor: *const u8,
    record_cbor_len: usize,
) -> i32 {
    let store = &*(user_data as *const MockCallbackStore);
    store.put_calls.fetch_add(1, Ordering::SeqCst);
    let mut key = [0u8; 32];
    ptr::copy_nonoverlapping(envelope_sha256_32, key.as_mut_ptr(), 32);
    let val = std::slice::from_raw_parts(record_cbor, record_cbor_len).to_vec();
    store.records.lock().unwrap().insert(key, val);
    0
}

unsafe extern "C" fn cb_get(
    user_data: *mut c_void,
    envelope_sha256_32: *const u8,
    out_data: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let store = &*(user_data as *const MockCallbackStore);
    store.get_calls.fetch_add(1, Ordering::SeqCst);
    let mut key = [0u8; 32];
    ptr::copy_nonoverlapping(envelope_sha256_32, key.as_mut_ptr(), 32);
    let guard = store.records.lock().unwrap();
    match guard.get(&key) {
        Some(bytes) => {
            let boxed = bytes.clone().into_boxed_slice();
            *out_len = boxed.len();
            *out_data = Box::into_raw(boxed) as *mut u8;
            1
        }
        None => {
            *out_data = ptr::null_mut();
            *out_len = 0;
            0
        }
    }
}

unsafe extern "C" fn cb_free(user_data: *mut c_void, data: *mut u8, len: usize) {
    let store = &*(user_data as *const MockCallbackStore);
    store.free_calls.fetch_add(1, Ordering::SeqCst);
    if !data.is_null() {
        let _ = Box::from_raw(ptr::slice_from_raw_parts_mut(data, len));
    }
}

unsafe extern "C" fn cb_last_sync(user_data: *mut c_void, out_unix_secs: *mut i64) -> i32 {
    let store = &*(user_data as *const MockCallbackStore);
    store.last_sync_calls.fetch_add(1, Ordering::SeqCst);
    *out_unix_secs = store.last_sync_unix;
    1
}

struct TestProvisioning {
    dist_kp: Keypair,
    author_kp: Keypair,
    org_id: String,
    tb_v1_cose: Vec<u8>,
    tb_v2_cose: Vec<u8>,
    tb_v3_cose: Vec<u8>,
    mandate_cose: Vec<u8>,
    lic_valid_cose: Vec<u8>,
    lic_expired_cose: Vec<u8>,
    lic_other_org_cose: Vec<u8>,
    lic_no_svc_feat_cose: Vec<u8>,
}

fn provision() -> TestProvisioning {
    let dist_kp = Keypair::generate();
    let org_kp = Keypair::generate();
    let author_kp = Keypair::generate();

    let org_id = "org_ao_ffi_01".to_string();
    let author_kid = "org_ao_ffi_01:svc_erp:2026-12".to_string();
    let now = Utc::now();

    let mut pre_keys = BTreeMap::new();
    pre_keys.insert(author_kid.clone(), author_kp.public_hex());

    let tb_v1 = TrustBundlePayload {
        version: "2026-12-01.1".into(),
        sequence: 1,
        issued_at: now - Duration::hours(6),
        organizations: vec![OrganizationRecord {
            org_id: org_id.clone(),
            org_name: "Hangalo ERP Teste Lda".into(),
            tax_id: "5412093001".into(),
            org_root_pubkey: org_kp.public_hex(),
            pre_registered_author_keys: pre_keys,
        }],
        revoked_kids: BTreeMap::new(),
        revoked_mandate_ids: BTreeMap::new(),
    };
    let tb_v1_cose = sign_trust_bundle(&tb_v1, dist_kp.secret_bytes(), "hangalo-root").unwrap();

    let mut tb_v2 = tb_v1.clone();
    tb_v2.version = "2026-12-01.2".into();
    tb_v2.sequence = 2;
    tb_v2.issued_at = now - Duration::hours(4);
    let tb_v2_cose = sign_trust_bundle(&tb_v2, dist_kp.secret_bytes(), "hangalo-root").unwrap();

    let mut tb_v3 = tb_v2.clone();
    tb_v3.version = "2026-12-01.3".into();
    tb_v3.sequence = 3;
    tb_v3.issued_at = now - Duration::hours(2);
    let tb_v3_cose = sign_trust_bundle(&tb_v3, dist_kp.secret_bytes(), "hangalo-root").unwrap();

    let mandate = MandatePayload {
        mandate_id: "mnd_ffi_svc_01".into(),
        org_id: org_id.clone(),
        author_id: "svc_erp_01".into(),
        author_public_key_kid: author_kid,
        role: "Sistema de Faturacao".into(),
        issued_at: now - Duration::hours(5),
        expires_at: now + Duration::days(30),
        scope: "automated_invoicing".into(),
    };
    let mandate_cose = sign_mandate(&mandate, org_kp.secret_bytes()).unwrap();

    let lic_valid = SdkLicensePayload {
        version: SDK_LICENSE_VERSION.into(),
        license_id: "lic_ffi_valid".into(),
        licensee_name: "Hangalo ERP Teste Lda".into(),
        license_mode: LicenseMode::Enterprise,
        allowed_org_ids: vec![org_id.clone()],
        issued_at: now - Duration::hours(5),
        expires_at: now + Duration::days(90),
        tier: "enterprise".into(),
        features: vec![
            "pdf_sign".into(),
            "print_qr".into(),
            "service_mandates".into(),
        ],
        max_monthly_signatures: None,
    };
    let lic_valid_cose =
        sign_sdk_license(&lic_valid, dist_kp.secret_bytes(), "hangalo-root").unwrap();

    let lic_expired = SdkLicensePayload {
        license_id: "lic_ffi_expired".into(),
        issued_at: now - Duration::days(30),
        expires_at: now - Duration::hours(1),
        ..lic_valid.clone()
    };
    let lic_expired_cose =
        sign_sdk_license(&lic_expired, dist_kp.secret_bytes(), "hangalo-root").unwrap();

    let lic_other_org = SdkLicensePayload {
        license_id: "lic_ffi_other_org".into(),
        allowed_org_ids: vec!["org_other_999".into()],
        ..lic_valid.clone()
    };
    let lic_other_org_cose =
        sign_sdk_license(&lic_other_org, dist_kp.secret_bytes(), "hangalo-root").unwrap();

    let lic_no_svc_feat = SdkLicensePayload {
        license_id: "lic_ffi_basic".into(),
        features: vec!["pdf_sign".into()],
        ..lic_valid.clone()
    };
    let lic_no_svc_feat_cose =
        sign_sdk_license(&lic_no_svc_feat, dist_kp.secret_bytes(), "hangalo-root").unwrap();

    TestProvisioning {
        dist_kp,
        author_kp,
        org_id,
        tb_v1_cose,
        tb_v2_cose,
        tb_v3_cose,
        mandate_cose,
        lic_valid_cose,
        lic_expired_cose,
        lic_other_org_cose,
        lic_no_svc_feat_cose,
    }
}

#[test]
fn ffi_full_lifecycle_callbacks_hot_reload_rollback_agt_and_license_asymmetry() {
    let prov = provision();
    let dir = temp_dir("full_e2e");
    let dir_c = CString::new(dir.to_str().unwrap()).unwrap();
    let org_c = CString::new(prov.org_id.as_str()).unwrap();

    // 1. Version & null-safety smoke checks
    unsafe {
        let ver = CStr::from_ptr(acap_version()).to_str().unwrap();
        assert_eq!(ver, ENGINE_VERSION);

        acap_context_destroy(ptr::null_mut());
        acap_sign_output_free(ptr::null_mut());
        acap_stamp_output_free(ptr::null_mut());
        acap_json_output_free(ptr::null_mut());
        acap_buffer_free(ptr::null_mut());
        acap_string_free(ptr::null_mut());

        // Invalid null context on sign
        let bad_sign = acap_sign_pdf(
            ptr::null(),
            ptr::null(),
            0,
            ptr::null(),
            ptr::null(),
            0,
            ptr::null(),
        );
        assert_eq!((*bad_sign).status_code, ACAP_ERR_INVALID_ARG);
        assert!(!(*bad_sign).error_message.is_null());
        acap_sign_output_free(bad_sign);
    }

    // 2. Sample PDF creation via C-ABI
    let sample_pdf = unsafe {
        let title = CString::new("Fatura FFI FT 2026/001").unwrap();
        let lines = CString::new(r#"["Cliente: Teste SA", "Total: 150000.00 AOA"]"#).unwrap();
        let mut pdf_buf = AcapBuffer {
            data: ptr::null_mut(),
            len: 0,
        };
        let mut err_ptr: *mut c_char = ptr::null_mut();
        let rc = acap_create_sample_pdf(title.as_ptr(), lines.as_ptr(), &mut pdf_buf, &mut err_ptr);
        assert_eq!(rc, ACAP_OK);
        assert!(err_ptr.is_null());
        assert!(!pdf_buf.data.is_null());
        assert!(pdf_buf.len > 100);
        let bytes = std::slice::from_raw_parts(pdf_buf.data, pdf_buf.len).to_vec();
        acap_buffer_free(&mut pdf_buf);
        assert!(pdf_buf.data.is_null());
        assert_eq!(pdf_buf.len, 0);
        bytes
    };

    // 3. Create context WITHOUT license + WITH custom AcapStoreCallbacks
    let mock_store = Box::new(MockCallbackStore::new(Utc::now().timestamp()));
    let callbacks = AcapStoreCallbacks {
        user_data: (&*mock_store as *const MockCallbackStore) as *mut c_void,
        put_fn: Some(cb_put),
        get_fn: Some(cb_get),
        free_fn: Some(cb_free),
        last_sync_fn: Some(cb_last_sync),
    };

    let mut ctx: *mut AcapContext = ptr::null_mut();
    let mut err_ptr: *mut c_char = ptr::null_mut();
    unsafe {
        let rc = acap_context_create(
            prov.dist_kp.public_bytes().as_ptr(),
            dir_c.as_ptr(),
            prov.tb_v1_cose.as_ptr(),
            prov.tb_v1_cose.len(),
            ptr::null(),
            0,
            org_c.as_ptr(),
            &callbacks,
            &mut ctx,
            &mut err_ptr,
        );
        assert_eq!(rc, ACAP_OK);
        assert!(!ctx.is_null());
        assert!(err_ptr.is_null());
    }

    // 4. Sign WITHOUT license -> ACAP_ERR_LICENSE_MISSING (10)
    unsafe {
        let out = acap_sign_pdf(
            ctx,
            sample_pdf.as_ptr(),
            sample_pdf.len(),
            prov.author_kp.secret_bytes().as_ptr(),
            prov.mandate_cose.as_ptr(),
            prov.mandate_cose.len(),
            ptr::null(),
        );
        assert_eq!((*out).status_code, ACAP_ERR_LICENSE_MISSING);
        acap_sign_output_free(out);
    }

    // 5. Hot-reload valid license -> sign succeeds & persists canonical CBOR bstr record via cb_put
    unsafe {
        let rel = acap_reload_license_bytes(
            ctx,
            prov.lic_valid_cose.as_ptr(),
            prov.lic_valid_cose.len(),
        );
        assert_eq!((*rel).status_code, ACAP_OK);
        let lic_json: serde_json::Value =
            serde_json::from_str(CStr::from_ptr((*rel).json).to_str().unwrap()).unwrap();
        assert_eq!(lic_json["license_id"], "lic_ffi_valid");
        acap_json_output_free(rel);
    }

    let sign_opts = CString::new(
        r#"{
            "critical_fields": { "invoice": "FT 2026/001", "total_aoa": "150000.00" },
            "requested_features": ["pdf_sign", "service_mandates"]
        }"#,
    )
    .unwrap();

    let (signed_pdf, gen_record_cbor, short_code) = unsafe {
        let out = acap_sign_pdf(
            ctx,
            sample_pdf.as_ptr(),
            sample_pdf.len(),
            prov.author_kp.secret_bytes().as_ptr(),
            prov.mandate_cose.as_ptr(),
            prov.mandate_cose.len(),
            sign_opts.as_ptr(),
        );
        assert_eq!(
            (*out).status_code,
            ACAP_OK,
            "sign failed: {:?}",
            if (*out).error_message.is_null() {
                ""
            } else {
                CStr::from_ptr((*out).error_message).to_str().unwrap()
            }
        );
        let pdf =
            std::slice::from_raw_parts((*out).signed_pdf.data, (*out).signed_pdf.len).to_vec();
        let rec = std::slice::from_raw_parts(
            (*out).generation_record_cbor.data,
            (*out).generation_record_cbor.len,
        )
        .to_vec();
        let meta: serde_json::Value =
            serde_json::from_str(CStr::from_ptr((*out).metadata_json).to_str().unwrap()).unwrap();
        let sc = meta["short_code"].as_str().unwrap().to_string();
        assert!(sc.starts_with("ACAP-"));
        assert_eq!(meta["envelope_sha256"].as_str().unwrap().len(), 64);
        acap_sign_output_free(out);
        (pdf, rec, sc)
    };

    // Verify custom store callback put_fn was called AND generation_record_cbor uses canonical CBOR bstr
    assert_eq!(mock_store.put_calls.load(Ordering::SeqCst), 1);
    let cbor_val: CborValue = ciborium::from_reader(gen_record_cbor.as_slice()).unwrap();
    let map = match cbor_val {
        CborValue::Map(m) => m,
        other => panic!("expected CBOR map, got {other:?}"),
    };
    for field in [
        "envelope_sha256",
        "mandate_cose",
        "attestation_cose",
        "print_cose",
    ] {
        let val = map
            .iter()
            .find_map(|(k, v)| matches!(k, CborValue::Text(s) if s == field).then_some(v))
            .unwrap_or_else(|| panic!("missing CBOR field {field}"));
        assert!(
            matches!(val, CborValue::Bytes(_)),
            "expected canonical CBOR bstr (Major Type 2) for {field}"
        );
    }

    // 6. Stamp compact QR (32 mm meets >= 0.28 mm/module with critical_fields) + verify both PDF and QR PNG
    let stamp_opts = CString::new(
        r#"{
            "placement": { "page_selection": { "mode": "first" }, "anchor": "top_center", "size_mm": 32.0 },
            "style": { "caption_mode": "compact_code", "use_company_logo": false, "border": false },
            "prevent_qr_collision": true
        }"#,
    )
    .unwrap();

    let (stamped_pdf, qr_png) = unsafe {
        let out = acap_stamp_pdf_for_print(
            ctx,
            signed_pdf.as_ptr(),
            signed_pdf.len(),
            stamp_opts.as_ptr(),
            ptr::null(),
            0,
        );
        assert_eq!(
            (*out).status_code,
            ACAP_OK,
            "stamp failed: {:?}",
            if (*out).error_message.is_null() {
                ""
            } else {
                CStr::from_ptr((*out).error_message).to_str().unwrap()
            }
        );
        let spdf =
            std::slice::from_raw_parts((*out).stamped_pdf.data, (*out).stamped_pdf.len).to_vec();
        let qpng = std::slice::from_raw_parts((*out).qr_png.data, (*out).qr_png.len).to_vec();
        let meta: serde_json::Value =
            serde_json::from_str(CStr::from_ptr((*out).metadata_json).to_str().unwrap()).unwrap();
        assert_eq!(meta["short_code"], short_code);
        assert_eq!(meta["readability_report"]["passed"], true);
        acap_stamp_output_free(out);
        (spdf, qpng)
    };
    assert!(stamped_pdf.starts_with(b"%PDF-"));
    assert!(qr_png.starts_with(b"\x89PNG"));

    // Too-small QR triggers ACAP_ERR_QR_MODULE_TOO_SMALL (30)
    unsafe {
        let tiny_opts = CString::new(r#"{"placement":{"size_mm":8.0}}"#).unwrap();
        let out = acap_stamp_pdf_for_print(
            ctx,
            signed_pdf.as_ptr(),
            signed_pdf.len(),
            tiny_opts.as_ptr(),
            ptr::null(),
            0,
        );
        assert_eq!((*out).status_code, ACAP_ERR_QR_MODULE_TOO_SMALL);
        acap_stamp_output_free(out);
    }

    // Verify signed PDF digitally and QR PNG optically (exercising cb_get & cb_free!)
    unsafe {
        let v_pdf = acap_verify(ctx, signed_pdf.as_ptr(), signed_pdf.len(), ptr::null());
        assert_eq!((*v_pdf).status_code, ACAP_OK);
        let v_json: serde_json::Value =
            serde_json::from_str(CStr::from_ptr((*v_pdf).json).to_str().unwrap()).unwrap();
        assert_eq!(v_json["is_valid"], true);
        assert_eq!(v_json["source"]["origin"], "digital_file");
        acap_json_output_free(v_pdf);

        let v_qr = acap_verify(ctx, qr_png.as_ptr(), qr_png.len(), ptr::null());
        assert_eq!((*v_qr).status_code, ACAP_OK);
        let qr_json: serde_json::Value =
            serde_json::from_str(CStr::from_ptr((*v_qr).json).to_str().unwrap()).unwrap();
        assert_eq!(qr_json["is_valid"], true);
        assert_eq!(qr_json["source"]["origin"], "printed_scan");
        assert_eq!(qr_json["source"]["index_resolved"], true);
        acap_json_output_free(v_qr);

        assert_eq!(mock_store.get_calls.load(Ordering::SeqCst), 1);
        assert_eq!(mock_store.free_calls.load(Ordering::SeqCst), 1);

        // Inspect signed PDF
        let insp = acap_inspect(ctx, signed_pdf.as_ptr(), signed_pdf.len());
        assert_eq!((*insp).status_code, ACAP_OK);
        let insp_json: serde_json::Value =
            serde_json::from_str(CStr::from_ptr((*insp).json).to_str().unwrap()).unwrap();
        assert_eq!(insp_json["short_code"], short_code);
        acap_json_output_free(insp);
    }

    // 7. AGT fiscal QR detection & collision protection
    let agt_pdf = create_sample_invoice_pdf_with_agt_qr(
        "Fatura AGT FT 2026/009",
        &["NIF: 5412093001", "Total: 99000.00 AOA"],
        "https://portaldocontribuinte.minfin.gov.ao/consultar-fatura?doc=FT2026009",
    )
    .unwrap();

    unsafe {
        let det = acap_detect_existing_page_qrs(agt_pdf.as_ptr(), agt_pdf.len(), 1);
        assert_eq!((*det).status_code, ACAP_OK);
        let qrs: serde_json::Value =
            serde_json::from_str(CStr::from_ptr((*det).json).to_str().unwrap()).unwrap();
        let arr = qrs.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["is_agt_candidate"], true);
        acap_json_output_free(det);

        // Sign AGT PDF with detect_agt_qr: true and attempt colliding top_right stamp
        let agt_sign_opts = CString::new(r#"{"detect_agt_qr": true}"#).unwrap();
        let s_agt = acap_sign_pdf(
            ctx,
            agt_pdf.as_ptr(),
            agt_pdf.len(),
            prov.author_kp.secret_bytes().as_ptr(),
            prov.mandate_cose.as_ptr(),
            prov.mandate_cose.len(),
            agt_sign_opts.as_ptr(),
        );
        assert_eq!((*s_agt).status_code, ACAP_OK);
        let signed_agt_pdf =
            std::slice::from_raw_parts((*s_agt).signed_pdf.data, (*s_agt).signed_pdf.len).to_vec();
        acap_sign_output_free(s_agt);

        let collide_opts = CString::new(
            r#"{"placement":{"anchor":"top_right","size_mm":30.0},"prevent_qr_collision":true}"#,
        )
        .unwrap();
        let collided = acap_stamp_pdf_for_print(
            ctx,
            signed_agt_pdf.as_ptr(),
            signed_agt_pdf.len(),
            collide_opts.as_ptr(),
            ptr::null(),
            0,
        );
        assert_eq!((*collided).status_code, ACAP_ERR_QR_COLLISION);
        acap_stamp_output_free(collided);
    }

    // 8. Hot-reload TrustBundle v1 -> v2 (bytes), reject rollback v2 -> v1, v2 -> v3 (path)
    unsafe {
        let up2 = acap_reload_trust_bundle_bytes(
            ctx,
            prov.tb_v2_cose.as_ptr(),
            prov.tb_v2_cose.len(),
        );
        assert_eq!((*up2).status_code, ACAP_OK);
        let v2_json: serde_json::Value =
            serde_json::from_str(CStr::from_ptr((*up2).json).to_str().unwrap()).unwrap();
        assert_eq!(v2_json["sequence"], 2);
        acap_json_output_free(up2);

        let rb1 = acap_reload_trust_bundle_bytes(
            ctx,
            prov.tb_v1_cose.as_ptr(),
            prov.tb_v1_cose.len(),
        );
        assert_eq!((*rb1).status_code, ACAP_ERR_TRUST_BUNDLE_ROLLBACK);
        acap_json_output_free(rb1);

        let v3_path = dir.join("tb_v3.acap-tb");
        fs::write(&v3_path, &prov.tb_v3_cose).unwrap();
        let v3_path_c = CString::new(v3_path.to_str().unwrap()).unwrap();
        let up3 = acap_reload_trust_bundle_from_path(ctx, v3_path_c.as_ptr());
        assert_eq!((*up3).status_code, ACAP_OK);
        let v3_json: serde_json::Value =
            serde_json::from_str(CStr::from_ptr((*up3).json).to_str().unwrap()).unwrap();
        assert_eq!(v3_json["sequence"], 3);
        acap_json_output_free(up3);
    }

    // 9. License error matrix & strict asymmetric degradation:
    //    - Unauthorized org -> ACAP_ERR_LICENSE_ORG_NOT_AUTHORIZED (14)
    //    - Missing feature -> ACAP_ERR_LICENSE_FEATURE_NOT_ENABLED (15)
    //    - Expired license -> sign fails with ACAP_ERR_LICENSE_EXPIRED (12),
    //      while verify, inspect, and stamp remain 100% unlocked!
    unsafe {
        let rel_other = acap_reload_license_bytes(
            ctx,
            prov.lic_other_org_cose.as_ptr(),
            prov.lic_other_org_cose.len(),
        );
        assert_eq!((*rel_other).status_code, ACAP_OK);
        acap_json_output_free(rel_other);

        let s_other = acap_sign_pdf(
            ctx,
            sample_pdf.as_ptr(),
            sample_pdf.len(),
            prov.author_kp.secret_bytes().as_ptr(),
            prov.mandate_cose.as_ptr(),
            prov.mandate_cose.len(),
            ptr::null(),
        );
        assert_eq!((*s_other).status_code, ACAP_ERR_LICENSE_ORG_NOT_AUTHORIZED);
        acap_sign_output_free(s_other);

        let rel_basic = acap_reload_license_bytes(
            ctx,
            prov.lic_no_svc_feat_cose.as_ptr(),
            prov.lic_no_svc_feat_cose.len(),
        );
        assert_eq!((*rel_basic).status_code, ACAP_OK);
        acap_json_output_free(rel_basic);

        let s_feat = acap_sign_pdf(
            ctx,
            sample_pdf.as_ptr(),
            sample_pdf.len(),
            prov.author_kp.secret_bytes().as_ptr(),
            prov.mandate_cose.as_ptr(),
            prov.mandate_cose.len(),
            sign_opts.as_ptr(),
        );
        assert_eq!((*s_feat).status_code, ACAP_ERR_LICENSE_FEATURE_NOT_ENABLED);
        acap_sign_output_free(s_feat);

        // Reload EXPIRED license
        let rel_exp = acap_reload_license_bytes(
            ctx,
            prov.lic_expired_cose.as_ptr(),
            prov.lic_expired_cose.len(),
        );
        assert_eq!((*rel_exp).status_code, ACAP_OK);
        acap_json_output_free(rel_exp);

        let s_exp = acap_sign_pdf(
            ctx,
            sample_pdf.as_ptr(),
            sample_pdf.len(),
            prov.author_kp.secret_bytes().as_ptr(),
            prov.mandate_cose.as_ptr(),
            prov.mandate_cose.len(),
            ptr::null(),
        );
        assert_eq!((*s_exp).status_code, ACAP_ERR_LICENSE_EXPIRED);
        acap_sign_output_free(s_exp);

        // Verify, inspect, and stamp remain UNLOCKED even with expired license!
        let v_exp = acap_verify(ctx, signed_pdf.as_ptr(), signed_pdf.len(), ptr::null());
        assert_eq!((*v_exp).status_code, ACAP_OK);
        let vj: serde_json::Value =
            serde_json::from_str(CStr::from_ptr((*v_exp).json).to_str().unwrap()).unwrap();
        assert_eq!(vj["is_valid"], true);
        acap_json_output_free(v_exp);

        let i_exp = acap_inspect(ctx, signed_pdf.as_ptr(), signed_pdf.len());
        assert_eq!((*i_exp).status_code, ACAP_OK);
        acap_json_output_free(i_exp);

        let st_exp = acap_stamp_pdf_for_print(
            ctx,
            signed_pdf.as_ptr(),
            signed_pdf.len(),
            stamp_opts.as_ptr(),
            ptr::null(),
            0,
        );
        assert_eq!((*st_exp).status_code, ACAP_OK);
        acap_stamp_output_free(st_exp);

        acap_context_destroy(ctx);
    }

    // 10. Reopen context from persisted data_dir + detect offline disk rollback across restarts
    unsafe {
        let mut reopened: *mut AcapContext = ptr::null_mut();
        let mut open_err: *mut c_char = ptr::null_mut();
        let rc = acap_context_open(
            prov.dist_kp.public_bytes().as_ptr(),
            dir_c.as_ptr(),
            org_c.as_ptr(),
            &callbacks,
            &mut reopened,
            &mut open_err,
        );
        assert_eq!(rc, ACAP_OK);
        assert!(!reopened.is_null());
        assert!(open_err.is_null());
        acap_context_destroy(reopened);

        // Tamper persisted current.acap-tb back to v1 while trust_floor.json is at seq=3
        fs::write(dir.join("trust").join("current.acap-tb"), &prov.tb_v1_cose).unwrap();
        let mut rb_ctx: *mut AcapContext = ptr::null_mut();
        let mut rb_err: *mut c_char = ptr::null_mut();
        let rb_rc = acap_context_open(
            prov.dist_kp.public_bytes().as_ptr(),
            dir_c.as_ptr(),
            org_c.as_ptr(),
            ptr::null(),
            &mut rb_ctx,
            &mut rb_err,
        );
        assert_eq!(rb_rc, ACAP_ERR_TRUST_BUNDLE_ROLLBACK);
        assert!(rb_ctx.is_null());
        assert!(!rb_err.is_null());
        acap_string_free(rb_err);
    }

    // Confirm last_sync_fn is exercised when record is absent from custom callback store
    {
        let dir2 = temp_dir("last_sync_check");
        let dir2_c = CString::new(dir2.to_str().unwrap()).unwrap();
        let empty_store = Box::new(MockCallbackStore::new(Utc::now().timestamp() + 3600));
        let empty_cb = AcapStoreCallbacks {
            user_data: (&*empty_store as *const MockCallbackStore) as *mut c_void,
            put_fn: Some(cb_put),
            get_fn: Some(cb_get),
            free_fn: Some(cb_free),
            last_sync_fn: Some(cb_last_sync),
        };
        unsafe {
            let mut ctx2: *mut AcapContext = ptr::null_mut();
            let mut e2: *mut c_char = ptr::null_mut();
            let rc = acap_context_create(
                prov.dist_kp.public_bytes().as_ptr(),
                dir2_c.as_ptr(),
                prov.tb_v1_cose.as_ptr(),
                prov.tb_v1_cose.len(),
                ptr::null(),
                0,
                org_c.as_ptr(),
                &empty_cb,
                &mut ctx2,
                &mut e2,
            );
            assert_eq!(rc, ACAP_OK);
            let v_missing = acap_verify(ctx2, qr_png.as_ptr(), qr_png.len(), ptr::null());
            assert_eq!((*v_missing).status_code, ACAP_OK);
            let j: serde_json::Value =
                serde_json::from_str(CStr::from_ptr((*v_missing).json).to_str().unwrap()).unwrap();
            assert_eq!(j["source"]["index_resolved"], false);
            assert_eq!(empty_store.last_sync_calls.load(Ordering::SeqCst), 1);
            acap_json_output_free(v_missing);
            acap_context_destroy(ctx2);
        }
        let _ = fs::remove_dir_all(&dir2);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ffi_default_fs_store_and_additional_error_codes() {
    use acap::{
        ACAP_ERR_CRITICAL_FIELDS_TOO_LARGE, ACAP_ERR_LICENSE_INVALID,
        ACAP_ERR_LICENSE_NOT_YET_VALID, ACAP_ERR_QR_LOGO_TOO_LARGE,
    };

    let prov = provision();
    let dir = temp_dir("fs_store_errors");
    let dir_c = CString::new(dir.to_str().unwrap()).unwrap();
    let org_c = CString::new(prov.org_id.as_str()).unwrap();

    // Create context with callbacks == NULL -> uses default filesystem GenerationStore
    let mut ctx: *mut AcapContext = ptr::null_mut();
    let mut err_ptr: *mut c_char = ptr::null_mut();
    unsafe {
        let rc = acap_context_create(
            prov.dist_kp.public_bytes().as_ptr(),
            dir_c.as_ptr(),
            prov.tb_v1_cose.as_ptr(),
            prov.tb_v1_cose.len(),
            prov.lic_valid_cose.as_ptr(),
            prov.lic_valid_cose.len(),
            org_c.as_ptr(),
            ptr::null(),
            &mut ctx,
            &mut err_ptr,
        );
        assert_eq!(rc, ACAP_OK);
        assert!(!ctx.is_null());
        assert!(err_ptr.is_null());

        // Generate sample PDF
        let mut pdf_buf = AcapBuffer {
            data: ptr::null_mut(),
            len: 0,
        };
        let mut pdf_err: *mut c_char = ptr::null_mut();
        assert_eq!(
            acap_create_sample_pdf(ptr::null(), ptr::null(), &mut pdf_buf, &mut pdf_err),
            ACAP_OK
        );
        let sample_pdf = std::slice::from_raw_parts(pdf_buf.data, pdf_buf.len).to_vec();
        acap_buffer_free(&mut pdf_buf);

        // Oversized critical_fields (> 256 bytes CBOR) -> ACAP_ERR_CRITICAL_FIELDS_TOO_LARGE (34)
        let big_val = "X".repeat(300);
        let big_opts =
            CString::new(format!(r#"{{"critical_fields":{{"huge":"{big_val}"}}}}"#)).unwrap();
        let big_sign = acap_sign_pdf(
            ctx,
            sample_pdf.as_ptr(),
            sample_pdf.len(),
            prov.author_kp.secret_bytes().as_ptr(),
            prov.mandate_cose.as_ptr(),
            prov.mandate_cose.len(),
            big_opts.as_ptr(),
        );
        assert_eq!((*big_sign).status_code, ACAP_ERR_CRITICAL_FIELDS_TOO_LARGE);
        acap_sign_output_free(big_sign);

        // Normal sign -> persists into <dir>/generation_store/records/...
        let ok_sign = acap_sign_pdf(
            ctx,
            sample_pdf.as_ptr(),
            sample_pdf.len(),
            prov.author_kp.secret_bytes().as_ptr(),
            prov.mandate_cose.as_ptr(),
            prov.mandate_cose.len(),
            ptr::null(),
        );
        assert_eq!((*ok_sign).status_code, ACAP_OK);
        let signed_pdf =
            std::slice::from_raw_parts((*ok_sign).signed_pdf.data, (*ok_sign).signed_pdf.len)
                .to_vec();
        acap_sign_output_free(ok_sign);

        // Logo ratio > 0.16 -> ACAP_ERR_QR_LOGO_TOO_LARGE (31)
        let bad_logo_opts = CString::new(
            r#"{"placement":{"size_mm":30.0},"style":{"use_company_logo":true,"logo_area_ratio":0.25}}"#,
        )
        .unwrap();
        let bad_stamp = acap_stamp_pdf_for_print(
            ctx,
            signed_pdf.as_ptr(),
            signed_pdf.len(),
            bad_logo_opts.as_ptr(),
            ptr::null(),
            0,
        );
        assert_eq!((*bad_stamp).status_code, ACAP_ERR_QR_LOGO_TOO_LARGE);
        acap_stamp_output_free(bad_stamp);

        // Valid stamp & optical verify resolves via default FsGenerationStore!
        let good_stamp_opts = CString::new(r#"{"placement":{"size_mm":30.0}}"#).unwrap();
        let good_stamp = acap_stamp_pdf_for_print(
            ctx,
            signed_pdf.as_ptr(),
            signed_pdf.len(),
            good_stamp_opts.as_ptr(),
            ptr::null(),
            0,
        );
        assert_eq!((*good_stamp).status_code, ACAP_OK);
        let qr_png =
            std::slice::from_raw_parts((*good_stamp).qr_png.data, (*good_stamp).qr_png.len)
                .to_vec();
        acap_stamp_output_free(good_stamp);

        let v_qr = acap_verify(ctx, qr_png.as_ptr(), qr_png.len(), ptr::null());
        assert_eq!((*v_qr).status_code, ACAP_OK);
        let vj: serde_json::Value =
            serde_json::from_str(CStr::from_ptr((*v_qr).json).to_str().unwrap()).unwrap();
        assert_eq!(vj["is_valid"], true);
        assert_eq!(vj["source"]["index_resolved"], true);
        acap_json_output_free(v_qr);

        // Invalid license bytes -> ACAP_ERR_LICENSE_INVALID (11)
        let garbage = b"not-a-valid-cose-license";
        let bad_lic = acap_reload_license_bytes(ctx, garbage.as_ptr(), garbage.len());
        assert_eq!((*bad_lic).status_code, ACAP_ERR_LICENSE_INVALID);
        acap_json_output_free(bad_lic);

        // Future license -> ACAP_ERR_LICENSE_NOT_YET_VALID (13)
        let now = Utc::now();
        let future_lic = SdkLicensePayload {
            version: SDK_LICENSE_VERSION.into(),
            license_id: "lic_future".into(),
            licensee_name: "Future Corp".into(),
            license_mode: LicenseMode::Enterprise,
            allowed_org_ids: vec![prov.org_id.clone()],
            issued_at: now + Duration::days(2),
            expires_at: now + Duration::days(90),
            tier: "enterprise".into(),
            features: vec!["pdf_sign".into()],
            max_monthly_signatures: None,
        };
        let future_lic_cose =
            sign_sdk_license(&future_lic, prov.dist_kp.secret_bytes(), "hangalo-root").unwrap();
        let rel_fut =
            acap_reload_license_bytes(ctx, future_lic_cose.as_ptr(), future_lic_cose.len());
        assert_eq!((*rel_fut).status_code, ACAP_OK);
        acap_json_output_free(rel_fut);

        let s_fut = acap_sign_pdf(
            ctx,
            sample_pdf.as_ptr(),
            sample_pdf.len(),
            prov.author_kp.secret_bytes().as_ptr(),
            prov.mandate_cose.as_ptr(),
            prov.mandate_cose.len(),
            ptr::null(),
        );
        assert_eq!((*s_fut).status_code, ACAP_ERR_LICENSE_NOT_YET_VALID);
        acap_sign_output_free(s_fut);

        acap_context_destroy(ctx);
    }

    let _ = fs::remove_dir_all(&dir);
}
