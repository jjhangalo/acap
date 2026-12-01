//! AuthorityEnvelope (ACAP) C-ABI shared library (`libacap.so` / `acap.dll` / `libacap.dylib`).
//!
//! Bridges `acap-core` (v1.0–v1.6) across a panic-safe, zero-UI, 100%-offline C-ABI surface
//! documented 1:1 in `include/acap.h`.

use std::collections::BTreeMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::ptr;
use std::sync::Arc;

use acap_core::{
    create_sample_pdf, detect_existing_page_qrs, AcapError, AcapSdkContext, Advisory, ClockStatus,
    CompanyProfile, GenerationStore, GenerationStoreBackend, OpticalReadabilityReport,
    SdkSignParams, StampPdfOptions, SystemClock, TrustDataReport,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Static NUL-terminated ACAP engine version string.
const VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

// ---------------------------------------------------------------------------
// Typed status / error codes (1:1 with include/acap.h)
// ---------------------------------------------------------------------------

pub const ACAP_OK: i32 = 0;
pub const ACAP_ERR_INVALID_ARG: i32 = 1;

pub const ACAP_ERR_LICENSE_MISSING: i32 = 10;
pub const ACAP_ERR_LICENSE_INVALID: i32 = 11;
pub const ACAP_ERR_LICENSE_EXPIRED: i32 = 12;
pub const ACAP_ERR_LICENSE_NOT_YET_VALID: i32 = 13;
pub const ACAP_ERR_LICENSE_ORG_NOT_AUTHORIZED: i32 = 14;
pub const ACAP_ERR_LICENSE_FEATURE_NOT_ENABLED: i32 = 15;

pub const ACAP_ERR_TRUST_BUNDLE_ROLLBACK: i32 = 20;
pub const ACAP_ERR_TRUST_BUNDLE_EXPIRED: i32 = 21;
pub const ACAP_ERR_CLOCK_ANOMALY: i32 = 22;

pub const ACAP_ERR_QR_MODULE_TOO_SMALL: i32 = 30;
pub const ACAP_ERR_QR_LOGO_TOO_LARGE: i32 = 31;
pub const ACAP_ERR_QR_PREFLIGHT_UNREADABLE: i32 = 32;
pub const ACAP_ERR_QR_COLLISION: i32 = 33;
pub const ACAP_ERR_CRITICAL_FIELDS_TOO_LARGE: i32 = 34;

pub const ACAP_ERR_CRYPTO: i32 = 40;
pub const ACAP_ERR_PDF: i32 = 41;
pub const ACAP_ERR_STORE: i32 = 42;

pub const ACAP_ERR_INTERNAL: i32 = 99;

// ---------------------------------------------------------------------------
// C-ABI structs & callback function pointer types (1:1 with include/acap.h)
// ---------------------------------------------------------------------------

/// Opaque thread-safe SDK runtime context.
pub struct AcapContext {
    inner: AcapSdkContext,
}

/// Heap-allocated byte buffer owned by ACAP.
#[repr(C)]
#[derive(Debug)]
pub struct AcapBuffer {
    pub data: *mut u8,
    pub len: usize,
}

impl AcapBuffer {
    fn empty() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
        }
    }

    fn from_vec(v: Vec<u8>) -> Self {
        if v.is_empty() {
            return Self::empty();
        }
        let len = v.len();
        let boxed: Box<[u8]> = v.into_boxed_slice();
        let data = Box::into_raw(boxed) as *mut u8;
        Self { data, len }
    }

    unsafe fn free_in_place(&mut self) {
        if !self.data.is_null() {
            let slice_ptr = ptr::slice_from_raw_parts_mut(self.data, self.len);
            let _ = Box::from_raw(slice_ptr);
        }
        self.data = ptr::null_mut();
        self.len = 0;
    }
}

/// Output of `acap_sign_pdf`.
#[repr(C)]
pub struct AcapSignOutput {
    pub status_code: i32,
    pub error_message: *mut c_char,
    pub signed_pdf: AcapBuffer,
    pub generation_record_cbor: AcapBuffer,
    pub metadata_json: *mut c_char,
}

/// Output of `acap_stamp_pdf_for_print`.
#[repr(C)]
pub struct AcapStampOutput {
    pub status_code: i32,
    pub error_message: *mut c_char,
    pub stamped_pdf: AcapBuffer,
    pub qr_png: AcapBuffer,
    pub metadata_json: *mut c_char,
}

/// Output of JSON-returning operations.
#[repr(C)]
pub struct AcapJsonOutput {
    pub status_code: i32,
    pub error_message: *mut c_char,
    pub json: *mut c_char,
}

pub type AcapStorePutFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    envelope_sha256_32: *const u8,
    record_cbor: *const u8,
    record_cbor_len: usize,
) -> i32;

pub type AcapStoreGetFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    envelope_sha256_32: *const u8,
    out_data: *mut *mut u8,
    out_len: *mut usize,
) -> i32;

pub type AcapStoreFreeFn =
    unsafe extern "C" fn(user_data: *mut c_void, data: *mut u8, len: usize);

pub type AcapStoreLastSyncFn =
    unsafe extern "C" fn(user_data: *mut c_void, out_unix_secs: *mut i64) -> i32;

/// Pluggable store backend callback table passed to `acap_context_create` / `acap_context_open`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AcapStoreCallbacks {
    pub user_data: *mut c_void,
    pub put_fn: Option<AcapStorePutFn>,
    pub get_fn: Option<AcapStoreGetFn>,
    pub free_fn: Option<AcapStoreFreeFn>,
    pub last_sync_fn: Option<AcapStoreLastSyncFn>,
}

// ---------------------------------------------------------------------------
// Internal bridge: AcapStoreCallbacks -> acap_core::GenerationStoreBackend
// ---------------------------------------------------------------------------

struct CallbackStoreBackend {
    user_data: *mut c_void,
    put_fn: AcapStorePutFn,
    get_fn: AcapStoreGetFn,
    free_fn: Option<AcapStoreFreeFn>,
    last_sync_fn: Option<AcapStoreLastSyncFn>,
}

// SAFETY: Documented C-ABI contract in acap.h requires host callbacks and user_data
// to be thread-safe when an AcapContext is shared concurrently across threads.
unsafe impl Send for CallbackStoreBackend {}
unsafe impl Sync for CallbackStoreBackend {}

impl GenerationStoreBackend for CallbackStoreBackend {
    fn put_record(&self, envelope_sha256: &[u8; 32], record_cbor: &[u8]) -> acap_core::Result<()> {
        let rc = unsafe {
            (self.put_fn)(
                self.user_data,
                envelope_sha256.as_ptr(),
                record_cbor.as_ptr(),
                record_cbor.len(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(AcapError::Store(format!(
                "custom store put_fn returned non-zero status {rc}"
            )))
        }
    }

    fn get_record(&self, envelope_sha256: &[u8; 32]) -> acap_core::Result<Option<Vec<u8>>> {
        let mut out_data: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        let rc = unsafe {
            (self.get_fn)(
                self.user_data,
                envelope_sha256.as_ptr(),
                &mut out_data,
                &mut out_len,
            )
        };
        match rc {
            0 => {
                if !out_data.is_null() {
                    if let Some(free_fn) = self.free_fn {
                        unsafe { free_fn(self.user_data, out_data, out_len) };
                    }
                }
                Ok(None)
            }
            1 => {
                if out_len == 0 {
                    if !out_data.is_null() {
                        if let Some(free_fn) = self.free_fn {
                            unsafe { free_fn(self.user_data, out_data, out_len) };
                        }
                    }
                    return Ok(Some(Vec::new()));
                }
                if out_data.is_null() {
                    return Err(AcapError::Store(
                        "custom store get_fn returned 1 with NULL data pointer and non-zero length"
                            .into(),
                    ));
                }
                let copied = unsafe { std::slice::from_raw_parts(out_data, out_len) }.to_vec();
                if let Some(free_fn) = self.free_fn {
                    unsafe { free_fn(self.user_data, out_data, out_len) };
                }
                Ok(Some(copied))
            }
            other => Err(AcapError::Store(format!(
                "custom store get_fn failed with status {other}"
            ))),
        }
    }

    fn last_sync_at(&self) -> acap_core::Result<Option<DateTime<Utc>>> {
        let Some(last_sync_fn) = self.last_sync_fn else {
            return Ok(None);
        };
        let mut unix_secs: i64 = 0;
        let rc = unsafe { last_sync_fn(self.user_data, &mut unix_secs) };
        match rc {
            0 => Ok(None),
            1 => DateTime::<Utc>::from_timestamp(unix_secs, 0)
                .map(Some)
                .ok_or_else(|| {
                    AcapError::Store(format!(
                        "custom store last_sync_fn returned out-of-range Unix timestamp {unix_secs}"
                    ))
                }),
            other => Err(AcapError::Store(format!(
                "custom store last_sync_fn failed with status {other}"
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// JSON wire models for FFI options and metadata outputs
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct FfiSignOptions {
    #[serde(default)]
    context_claims: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    critical_fields: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    predecessor_manifest_hash_hex: Option<String>,
    #[serde(default)]
    format_override: Option<String>,
    #[serde(default)]
    requested_features: Vec<String>,
    #[serde(default)]
    company_profile: Option<CompanyProfile>,
    #[serde(default)]
    detect_agt_qr: bool,
}

#[derive(Debug, Serialize)]
struct FfiSignMetadata {
    envelope_sha256: String,
    short_code: String,
    signed_at: String,
    trust_data: TrustDataReport,
    clock_status: ClockStatus,
    advisories: Vec<Advisory>,
    critical_fields_cbor_bytes: usize,
}

#[derive(Debug, Serialize)]
struct FfiStampMetadata {
    payload_string: String,
    short_code: String,
    qr_version: i16,
    readability_report: OpticalReadabilityReport,
}

// ---------------------------------------------------------------------------
// Internal helpers: error mapping, string/slice validation, output builders
// ---------------------------------------------------------------------------

struct FfiError {
    code: i32,
    message: String,
}

impl FfiError {
    fn invalid_arg(msg: impl Into<String>) -> Self {
        Self {
            code: ACAP_ERR_INVALID_ARG,
            message: msg.into(),
        }
    }

    fn internal(msg: impl Into<String>) -> Self {
        Self {
            code: ACAP_ERR_INTERNAL,
            message: msg.into(),
        }
    }
}

impl From<AcapError> for FfiError {
    fn from(err: AcapError) -> Self {
        let code = map_error_code(&err);
        Self {
            code,
            message: err.to_string(),
        }
    }
}

fn map_error_code(err: &AcapError) -> i32 {
    match err {
        AcapError::LicenseMissing => ACAP_ERR_LICENSE_MISSING,
        AcapError::LicenseInvalid(_) => ACAP_ERR_LICENSE_INVALID,
        AcapError::LicenseExpiredForSigning { .. } => ACAP_ERR_LICENSE_EXPIRED,
        AcapError::LicenseNotYetValid { .. } => ACAP_ERR_LICENSE_NOT_YET_VALID,
        AcapError::LicenseOrgNotAuthorized { .. } => ACAP_ERR_LICENSE_ORG_NOT_AUTHORIZED,
        AcapError::LicenseFeatureNotEnabled { .. } => ACAP_ERR_LICENSE_FEATURE_NOT_ENABLED,
        AcapError::TrustBundleRollbackRejected { .. } => ACAP_ERR_TRUST_BUNDLE_ROLLBACK,
        AcapError::TrustBundleExpiredForSigning { .. } => ACAP_ERR_TRUST_BUNDLE_EXPIRED,
        AcapError::ClockAnomalyBlocked => ACAP_ERR_CLOCK_ANOMALY,
        AcapError::QrModuleTooSmall { .. } => ACAP_ERR_QR_MODULE_TOO_SMALL,
        AcapError::QrLogoAreaTooLarge { .. } => ACAP_ERR_QR_LOGO_TOO_LARGE,
        AcapError::QrPreFlightUnreadable { .. } => ACAP_ERR_QR_PREFLIGHT_UNREADABLE,
        AcapError::QrCollisionWithExistingCode { .. } => ACAP_ERR_QR_COLLISION,
        AcapError::CriticalFieldsTooLarge { .. } => ACAP_ERR_CRITICAL_FIELDS_TOO_LARGE,
        AcapError::Crypto(_)
        | AcapError::InvalidMandate(_)
        | AcapError::Jumbf(_)
        | AcapError::Cbor(_) => ACAP_ERR_CRYPTO,
        AcapError::Pdf(_) | AcapError::Qr(_) => ACAP_ERR_PDF,
        AcapError::Store(_) | AcapError::Io(_) => ACAP_ERR_STORE,
        AcapError::InvalidFormat(_) | AcapError::TemplateValidation(_) => ACAP_ERR_INVALID_ARG,
    }
}

fn into_c_string(s: &str) -> *mut c_char {
    match CString::new(s) {
        Ok(cs) => cs.into_raw(),
        Err(_) => {
            let sanitized = s.replace('\0', " ");
            CString::new(sanitized)
                .unwrap_or_else(|_| CString::new("error formatting UTF-8 string").unwrap())
                .into_raw()
        }
    }
}

unsafe fn free_c_string_ptr(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

unsafe fn write_out_error(out_error: *mut *mut c_char, msg: Option<&str>) {
    if !out_error.is_null() {
        *out_error = match msg {
            Some(m) => into_c_string(m),
            None => ptr::null_mut(),
        };
    }
}

unsafe fn required_c_str<'a>(ptr: *const c_char, name: &str) -> Result<&'a str, FfiError> {
    if ptr.is_null() {
        return Err(FfiError::invalid_arg(format!(
            "argument '{name}' must not be NULL"
        )));
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map_err(|e| FfiError::invalid_arg(format!("argument '{name}' is not valid UTF-8: {e}")))
}

unsafe fn optional_c_str<'a>(ptr: *const c_char, name: &str) -> Result<Option<&'a str>, FfiError> {
    if ptr.is_null() {
        return Ok(None);
    }
    let s = CStr::from_ptr(ptr)
        .to_str()
        .map_err(|e| FfiError::invalid_arg(format!("argument '{name}' is not valid UTF-8: {e}")))?;
    if s.is_empty() {
        Ok(None)
    } else {
        Ok(Some(s))
    }
}

unsafe fn required_bytes<'a>(
    ptr: *const u8,
    len: usize,
    name: &str,
) -> Result<&'a [u8], FfiError> {
    if ptr.is_null() || len == 0 {
        return Err(FfiError::invalid_arg(format!(
            "buffer '{name}' must be non-NULL and non-empty"
        )));
    }
    Ok(std::slice::from_raw_parts(ptr, len))
}

unsafe fn optional_bytes<'a>(
    ptr: *const u8,
    len: usize,
    name: &str,
) -> Result<Option<&'a [u8]>, FfiError> {
    if ptr.is_null() {
        if len > 0 {
            return Err(FfiError::invalid_arg(format!(
                "buffer '{name}' is NULL but len is {len}"
            )));
        }
        return Ok(None);
    }
    if len == 0 {
        return Ok(None);
    }
    Ok(Some(std::slice::from_raw_parts(ptr, len)))
}

unsafe fn required_bytes_32(ptr: *const u8, name: &str) -> Result<[u8; 32], FfiError> {
    if ptr.is_null() {
        return Err(FfiError::invalid_arg(format!(
            "32-byte key '{name}' must not be NULL"
        )));
    }
    let mut out = [0u8; 32];
    ptr::copy_nonoverlapping(ptr, out.as_mut_ptr(), 32);
    Ok(out)
}

unsafe fn build_store_backend(
    callbacks: *const AcapStoreCallbacks,
    data_dir: &Path,
) -> Result<Arc<dyn GenerationStoreBackend>, FfiError> {
    if callbacks.is_null() {
        let fs_store = GenerationStore::open(data_dir.join("generation_store"))?;
        return Ok(Arc::new(fs_store));
    }
    let cb = *callbacks;
    let put_fn = cb.put_fn.ok_or_else(|| {
        FfiError::invalid_arg("AcapStoreCallbacks.put_fn must not be NULL when callbacks is set")
    })?;
    let get_fn = cb.get_fn.ok_or_else(|| {
        FfiError::invalid_arg("AcapStoreCallbacks.get_fn must not be NULL when callbacks is set")
    })?;
    Ok(Arc::new(CallbackStoreBackend {
        user_data: cb.user_data,
        put_fn,
        get_fn,
        free_fn: cb.free_fn,
        last_sync_fn: cb.last_sync_fn,
    }))
}

fn json_output_ok(json: String) -> *mut AcapJsonOutput {
    Box::into_raw(Box::new(AcapJsonOutput {
        status_code: ACAP_OK,
        error_message: ptr::null_mut(),
        json: into_c_string(&json),
    }))
}

fn json_output_err(err: FfiError) -> *mut AcapJsonOutput {
    Box::into_raw(Box::new(AcapJsonOutput {
        status_code: err.code,
        error_message: into_c_string(&err.message),
        json: ptr::null_mut(),
    }))
}

fn sign_output_err(err: FfiError) -> *mut AcapSignOutput {
    Box::into_raw(Box::new(AcapSignOutput {
        status_code: err.code,
        error_message: into_c_string(&err.message),
        signed_pdf: AcapBuffer::empty(),
        generation_record_cbor: AcapBuffer::empty(),
        metadata_json: ptr::null_mut(),
    }))
}

fn stamp_output_err(err: FfiError) -> *mut AcapStampOutput {
    Box::into_raw(Box::new(AcapStampOutput {
        status_code: err.code,
        error_message: into_c_string(&err.message),
        stamped_pdf: AcapBuffer::empty(),
        qr_png: AcapBuffer::empty(),
        metadata_json: ptr::null_mut(),
    }))
}

fn panic_to_ffi_error(payload: Box<dyn std::any::Any + Send>) -> FfiError {
    let msg = if let Some(s) = payload.downcast_ref::<&str>() {
        format!("internal panic in ACAP FFI: {s}")
    } else if let Some(s) = payload.downcast_ref::<String>() {
        format!("internal panic in ACAP FFI: {s}")
    } else {
        "internal panic in ACAP FFI".to_string()
    };
    FfiError::internal(msg)
}

fn parse_optional_hex_32(hex_opt: Option<&str>, field: &str) -> Result<Option<[u8; 32]>, FfiError> {
    let Some(raw) = hex_opt else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let bytes = hex::decode(trimmed)
        .map_err(|e| FfiError::invalid_arg(format!("invalid hex for {field}: {e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        FfiError::invalid_arg(format!("expected 32 bytes (64 hex chars) for {field}"))
    })?;
    Ok(Some(arr))
}

// ---------------------------------------------------------------------------
// Public C-ABI entrypoints (every entrypoint wrapped in catch_unwind)
// ---------------------------------------------------------------------------

/// Returns the static NUL-terminated ACAP engine version string.
#[no_mangle]
pub extern "C" fn acap_version() -> *const c_char {
    VERSION_CSTR.as_ptr() as *const c_char
}

/// Creates a new `AcapContext` from distributor key, data directory, `.acap-tb`, optional
/// `license.acap`, optional `local_org_id`, and optional custom `AcapStoreCallbacks`.
///
/// # Safety
/// All non-null pointer arguments must be valid for reads/writes per `include/acap.h`.
#[no_mangle]
pub unsafe extern "C" fn acap_context_create(
    distributor_pubkey_32: *const u8,
    data_dir: *const c_char,
    trust_bundle_cose: *const u8,
    trust_bundle_len: usize,
    license_cose: *const u8,
    license_len: usize,
    local_org_id: *const c_char,
    callbacks: *const AcapStoreCallbacks,
    out_ctx: *mut *mut AcapContext,
    out_error: *mut *mut c_char,
) -> i32 {
    let res = panic::catch_unwind(AssertUnwindSafe(|| -> Result<*mut AcapContext, FfiError> {
        if out_ctx.is_null() {
            return Err(FfiError::invalid_arg("argument 'out_ctx' must not be NULL"));
        }
        *out_ctx = ptr::null_mut();
        write_out_error(out_error, None);

        let dist_pub = required_bytes_32(distributor_pubkey_32, "distributor_pubkey_32")?;
        let dir_str = required_c_str(data_dir, "data_dir")?;
        if dir_str.trim().is_empty() {
            return Err(FfiError::invalid_arg("argument 'data_dir' must not be empty"));
        }
        let tb_bytes = required_bytes(trust_bundle_cose, trust_bundle_len, "trust_bundle_cose")?;
        let lic_bytes = optional_bytes(license_cose, license_len, "license_cose")?;
        let org_id = optional_c_str(local_org_id, "local_org_id")?.map(str::to_string);

        let dir_path = Path::new(dir_str);
        let backend = build_store_backend(callbacks, dir_path)?;

        let inner = AcapSdkContext::new(
            dist_pub,
            dir_path,
            tb_bytes,
            lic_bytes,
            Some(backend),
            org_id,
        )?;
        Ok(Box::into_raw(Box::new(AcapContext { inner })))
    }));

    match res {
        Ok(Ok(ctx_ptr)) => {
            *out_ctx = ctx_ptr;
            ACAP_OK
        }
        Ok(Err(err)) => {
            write_out_error(out_error, Some(&err.message));
            err.code
        }
        Err(payload) => {
            let err = panic_to_ffi_error(payload);
            write_out_error(out_error, Some(&err.message));
            err.code
        }
    }
}

/// Reopens an `AcapContext` from persisted `<data_dir>/trust/current.acap-tb` (and optional
/// `license.acap`), enforcing `<data_dir>/trust/trust_floor.json` across restarts.
///
/// # Safety
/// All non-null pointer arguments must be valid for reads/writes per `include/acap.h`.
#[no_mangle]
pub unsafe extern "C" fn acap_context_open(
    distributor_pubkey_32: *const u8,
    data_dir: *const c_char,
    local_org_id: *const c_char,
    callbacks: *const AcapStoreCallbacks,
    out_ctx: *mut *mut AcapContext,
    out_error: *mut *mut c_char,
) -> i32 {
    let res = panic::catch_unwind(AssertUnwindSafe(|| -> Result<*mut AcapContext, FfiError> {
        if out_ctx.is_null() {
            return Err(FfiError::invalid_arg("argument 'out_ctx' must not be NULL"));
        }
        *out_ctx = ptr::null_mut();
        write_out_error(out_error, None);

        let dist_pub = required_bytes_32(distributor_pubkey_32, "distributor_pubkey_32")?;
        let dir_str = required_c_str(data_dir, "data_dir")?;
        if dir_str.trim().is_empty() {
            return Err(FfiError::invalid_arg("argument 'data_dir' must not be empty"));
        }
        let org_id = optional_c_str(local_org_id, "local_org_id")?.map(str::to_string);

        let dir_path = Path::new(dir_str);
        // Validate persisted trust bundle presence before opening/creating default fs store.
        let current_tb_path = dir_path.join("trust").join("current.acap-tb");
        if !current_tb_path.exists() {
            return Err(FfiError::from(AcapError::Store(format!(
                "persisted trust bundle not found at {}",
                current_tb_path.display()
            ))));
        }

        let backend = build_store_backend(callbacks, dir_path)?;
        let inner = AcapSdkContext::open_from_data_dir(dist_pub, dir_path, Some(backend), org_id)?;
        Ok(Box::into_raw(Box::new(AcapContext { inner })))
    }));

    match res {
        Ok(Ok(ctx_ptr)) => {
            *out_ctx = ctx_ptr;
            ACAP_OK
        }
        Ok(Err(err)) => {
            write_out_error(out_error, Some(&err.message));
            err.code
        }
        Err(payload) => {
            let err = panic_to_ffi_error(payload);
            write_out_error(out_error, Some(&err.message));
            err.code
        }
    }
}

/// Destroys an `AcapContext` created by `acap_context_create` or `acap_context_open`.
///
/// # Safety
/// `ctx` must be NULL or a live pointer previously returned by `acap_context_create`/`open`
/// that has not yet been destroyed.
#[no_mangle]
pub unsafe extern "C" fn acap_context_destroy(ctx: *mut AcapContext) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if !ctx.is_null() {
            let _ = Box::from_raw(ctx);
        }
    }));
}

/// Atomically verifies and hot-reloads a newer `.acap-tb` TrustBundle from raw COSE bytes.
///
/// # Safety
/// `ctx` must be a valid `AcapContext` pointer and `bundle_cose` valid for `bundle_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn acap_reload_trust_bundle_bytes(
    ctx: *mut AcapContext,
    bundle_cose: *const u8,
    bundle_len: usize,
) -> *mut AcapJsonOutput {
    let res = panic::catch_unwind(AssertUnwindSafe(|| -> Result<String, FfiError> {
        if ctx.is_null() {
            return Err(FfiError::invalid_arg("argument 'ctx' must not be NULL"));
        }
        let ctx_ref = &*ctx;
        let bytes = required_bytes(bundle_cose, bundle_len, "bundle_cose")?;
        let payload = ctx_ref.inner.reload_trust_bundle_bytes(bytes, Utc::now())?;
        serde_json::to_string(&payload)
            .map_err(|e| FfiError::internal(format!("failed to serialize TrustBundlePayload: {e}")))
    }));

    match res {
        Ok(Ok(json)) => json_output_ok(json),
        Ok(Err(err)) => json_output_err(err),
        Err(payload) => json_output_err(panic_to_ffi_error(payload)),
    }
}

/// Atomically verifies and hot-reloads a newer `.acap-tb` TrustBundle from a UTF-8 file path.
///
/// # Safety
/// `ctx` must be a valid `AcapContext` pointer and `path` a NUL-terminated UTF-8 path string.
#[no_mangle]
pub unsafe extern "C" fn acap_reload_trust_bundle_from_path(
    ctx: *mut AcapContext,
    path: *const c_char,
) -> *mut AcapJsonOutput {
    let res = panic::catch_unwind(AssertUnwindSafe(|| -> Result<String, FfiError> {
        if ctx.is_null() {
            return Err(FfiError::invalid_arg("argument 'ctx' must not be NULL"));
        }
        let ctx_ref = &*ctx;
        let path_str = required_c_str(path, "path")?;
        if path_str.trim().is_empty() {
            return Err(FfiError::invalid_arg("argument 'path' must not be empty"));
        }
        let payload = ctx_ref
            .inner
            .reload_trust_bundle_from_path(Path::new(path_str), Utc::now())?;
        serde_json::to_string(&payload)
            .map_err(|e| FfiError::internal(format!("failed to serialize TrustBundlePayload: {e}")))
    }));

    match res {
        Ok(Ok(json)) => json_output_ok(json),
        Ok(Err(err)) => json_output_err(err),
        Err(payload) => json_output_err(panic_to_ffi_error(payload)),
    }
}

/// Atomically verifies and hot-reloads a commercial `license.acap` from raw COSE bytes.
///
/// # Safety
/// `ctx` must be a valid `AcapContext` pointer and `license_cose` valid for `license_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn acap_reload_license_bytes(
    ctx: *mut AcapContext,
    license_cose: *const u8,
    license_len: usize,
) -> *mut AcapJsonOutput {
    let res = panic::catch_unwind(AssertUnwindSafe(|| -> Result<String, FfiError> {
        if ctx.is_null() {
            return Err(FfiError::invalid_arg("argument 'ctx' must not be NULL"));
        }
        let ctx_ref = &*ctx;
        let bytes = required_bytes(license_cose, license_len, "license_cose")?;
        let payload = ctx_ref.inner.reload_license_bytes(bytes)?;
        serde_json::to_string(&payload)
            .map_err(|e| FfiError::internal(format!("failed to serialize SdkLicensePayload: {e}")))
    }));

    match res {
        Ok(Ok(json)) => json_output_ok(json),
        Ok(Err(err)) => json_output_err(err),
        Err(payload) => json_output_err(panic_to_ffi_error(payload)),
    }
}

/// Signs a PDF document 100% offline, returning the archival signed PDF, canonical CBOR
/// `GenerationRecord`, and JSON metadata. Copies and immediately zeroizes `author_secret_32`.
///
/// # Safety
/// All non-null pointers must be valid for reads according to `include/acap.h`.
#[no_mangle]
pub unsafe extern "C" fn acap_sign_pdf(
    ctx: *const AcapContext,
    pdf_bytes: *const u8,
    pdf_len: usize,
    author_secret_32: *const u8,
    mandate_cose: *const u8,
    mandate_len: usize,
    options_json: *const c_char,
) -> *mut AcapSignOutput {
    let res = panic::catch_unwind(AssertUnwindSafe(
        || -> Result<*mut AcapSignOutput, FfiError> {
            if ctx.is_null() {
                return Err(FfiError::invalid_arg("argument 'ctx' must not be NULL"));
            }
            let ctx_ref = &*ctx;
            let pdf = required_bytes(pdf_bytes, pdf_len, "pdf_bytes")?;
            let secret = Zeroizing::new(required_bytes_32(author_secret_32, "author_secret_32")?);
            let mandate = required_bytes(mandate_cose, mandate_len, "mandate_cose")?;

            let opts: FfiSignOptions = match optional_c_str(options_json, "options_json")? {
                Some(raw_json) => serde_json::from_str(raw_json).map_err(|e| {
                    FfiError::invalid_arg(format!("invalid sign options_json: {e}"))
                })?,
                None => FfiSignOptions::default(),
            };

            let predecessor_hash = parse_optional_hex_32(
                opts.predecessor_manifest_hash_hex.as_deref(),
                "predecessor_manifest_hash_hex",
            )?;
            let feature_refs: Vec<&str> =
                opts.requested_features.iter().map(String::as_str).collect();

            let clock = SystemClock;
            let sign_out = ctx_ref.inner.sign_pdf(&SdkSignParams {
                document_bytes: pdf,
                author_private_key: &secret,
                mandate_cose: mandate,
                context_claims: opts.context_claims,
                critical_fields: opts.critical_fields,
                predecessor_manifest_hash: predecessor_hash,
                format_override: opts.format_override,
                requested_features: &feature_refs,
                company_profile: opts.company_profile.as_ref(),
                detect_agt_qr: opts.detect_agt_qr,
                clock: &clock,
            })?;

            // Explicit drop triggers Zeroizing<[u8; 32]> zeroization immediately after signing.
            drop(secret);

            let meta = FfiSignMetadata {
                envelope_sha256: hex::encode(sign_out.envelope_sha256),
                short_code: sign_out.short_code,
                signed_at: sign_out.signed_at.to_rfc3339_opts(SecondsFormat::Secs, true),
                trust_data: sign_out.trust_data,
                clock_status: sign_out.clock_status,
                advisories: sign_out.advisories,
                critical_fields_cbor_bytes: sign_out.critical_fields_cbor_bytes,
            };
            let meta_json = serde_json::to_string(&meta).map_err(|e| {
                FfiError::internal(format!("failed to serialize sign metadata JSON: {e}"))
            })?;

            Ok(Box::into_raw(Box::new(AcapSignOutput {
                status_code: ACAP_OK,
                error_message: ptr::null_mut(),
                signed_pdf: AcapBuffer::from_vec(sign_out.signed_document),
                generation_record_cbor: AcapBuffer::from_vec(sign_out.generation_record_cbor),
                metadata_json: into_c_string(&meta_json),
            })))
        },
    ));

    match res {
        Ok(Ok(ptr_out)) => ptr_out,
        Ok(Err(err)) => sign_output_err(err),
        Err(payload) => sign_output_err(panic_to_ffi_error(payload)),
    }
}

/// Verifies a signed PDF or printed QR image (PNG/JPEG) 100% offline. NEVER requires `license.acap`.
///
/// # Safety
/// All non-null pointers must be valid for reads according to `include/acap.h`.
#[no_mangle]
pub unsafe extern "C" fn acap_verify(
    ctx: *const AcapContext,
    input_bytes: *const u8,
    input_len: usize,
    expected_context_json: *const c_char,
) -> *mut AcapJsonOutput {
    let res = panic::catch_unwind(AssertUnwindSafe(|| -> Result<String, FfiError> {
        if ctx.is_null() {
            return Err(FfiError::invalid_arg("argument 'ctx' must not be NULL"));
        }
        let ctx_ref = &*ctx;
        let input = required_bytes(input_bytes, input_len, "input_bytes")?;
        let expected_context: BTreeMap<String, serde_json::Value> =
            match optional_c_str(expected_context_json, "expected_context_json")? {
                Some(raw_json) => serde_json::from_str(raw_json).map_err(|e| {
                    FfiError::invalid_arg(format!("invalid expected_context_json: {e}"))
                })?,
                None => BTreeMap::new(),
            };

        let clock = SystemClock;
        let result = ctx_ref
            .inner
            .verify_input(input, expected_context, None, &clock)?;
        serde_json::to_string(&result)
            .map_err(|e| FfiError::internal(format!("failed to serialize VerificationResult: {e}")))
    }));

    match res {
        Ok(Ok(json)) => json_output_ok(json),
        Ok(Err(err)) => json_output_err(err),
        Err(payload) => json_output_err(panic_to_ffi_error(payload)),
    }
}

/// Inspects a signed PDF or printed QR image without cryptographic verification or `license.acap`.
///
/// # Safety
/// All non-null pointers must be valid for reads according to `include/acap.h`.
#[no_mangle]
pub unsafe extern "C" fn acap_inspect(
    ctx: *const AcapContext,
    input_bytes: *const u8,
    input_len: usize,
) -> *mut AcapJsonOutput {
    let res = panic::catch_unwind(AssertUnwindSafe(|| -> Result<String, FfiError> {
        if ctx.is_null() {
            return Err(FfiError::invalid_arg("argument 'ctx' must not be NULL"));
        }
        let ctx_ref = &*ctx;
        let input = required_bytes(input_bytes, input_len, "input_bytes")?;
        let inspected = ctx_ref.inner.inspect_input(input)?;
        serde_json::to_string(&inspected)
            .map_err(|e| FfiError::internal(format!("failed to serialize EnvelopeBundle: {e}")))
    }));

    match res {
        Ok(Ok(json)) => json_output_ok(json),
        Ok(Err(err)) => json_output_err(err),
        Err(payload) => json_output_err(panic_to_ffi_error(payload)),
    }
}

/// Stamps a derivative print-ready PDF with a Level-H ACAP QR code and returns both stamped PDF
/// and standalone QR PNG. Requires ZERO private keys and ZERO `license.acap`.
///
/// # Safety
/// All non-null pointers must be valid for reads according to `include/acap.h`.
#[no_mangle]
pub unsafe extern "C" fn acap_stamp_pdf_for_print(
    ctx: *const AcapContext,
    signed_pdf_bytes: *const u8,
    signed_pdf_len: usize,
    options_json: *const c_char,
    center_logo_png: *const u8,
    center_logo_len: usize,
) -> *mut AcapStampOutput {
    let res = panic::catch_unwind(AssertUnwindSafe(
        || -> Result<*mut AcapStampOutput, FfiError> {
            if ctx.is_null() {
                return Err(FfiError::invalid_arg("argument 'ctx' must not be NULL"));
            }
            let ctx_ref = &*ctx;
            let signed_pdf = required_bytes(signed_pdf_bytes, signed_pdf_len, "signed_pdf_bytes")?;
            let logo = optional_bytes(center_logo_png, center_logo_len, "center_logo_png")?;
            let options: StampPdfOptions = match optional_c_str(options_json, "options_json")? {
                Some(raw_json) => serde_json::from_str(raw_json).map_err(|e| {
                    FfiError::invalid_arg(format!("invalid stamp options_json: {e}"))
                })?,
                None => StampPdfOptions::default(),
            };

            let (stamped_pdf, qr_artifact, readability_report) = ctx_ref
                .inner
                .stamp_pdf_for_print_with_options(signed_pdf, &options, logo)?;

            let meta = FfiStampMetadata {
                payload_string: qr_artifact.payload_string,
                short_code: qr_artifact.short_code,
                qr_version: qr_artifact.qr_version,
                readability_report,
            };
            let meta_json = serde_json::to_string(&meta).map_err(|e| {
                FfiError::internal(format!("failed to serialize stamp metadata JSON: {e}"))
            })?;

            Ok(Box::into_raw(Box::new(AcapStampOutput {
                status_code: ACAP_OK,
                error_message: ptr::null_mut(),
                stamped_pdf: AcapBuffer::from_vec(stamped_pdf),
                qr_png: AcapBuffer::from_vec(qr_artifact.png_bytes),
                metadata_json: into_c_string(&meta_json),
            })))
        },
    ));

    match res {
        Ok(Ok(ptr_out)) => ptr_out,
        Ok(Err(err)) => stamp_output_err(err),
        Err(payload) => stamp_output_err(panic_to_ffi_error(payload)),
    }
}

/// Detects pre-existing QR codes on a 1-indexed PDF page (e.g. Angolan AGT fiscal QR codes).
///
/// # Safety
/// `pdf_bytes` must be valid for `pdf_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn acap_detect_existing_page_qrs(
    pdf_bytes: *const u8,
    pdf_len: usize,
    page_number: u32,
) -> *mut AcapJsonOutput {
    let res = panic::catch_unwind(AssertUnwindSafe(|| -> Result<String, FfiError> {
        let pdf = required_bytes(pdf_bytes, pdf_len, "pdf_bytes")?;
        if page_number == 0 {
            return Err(FfiError::invalid_arg(
                "argument 'page_number' must be >= 1 (1-indexed)",
            ));
        }
        let detected = detect_existing_page_qrs(pdf, page_number)?;
        serde_json::to_string(&detected)
            .map_err(|e| FfiError::internal(format!("failed to serialize DetectedPageQr list: {e}")))
    }));

    match res {
        Ok(Ok(json)) => json_output_ok(json),
        Ok(Err(err)) => json_output_err(err),
        Err(payload) => json_output_err(panic_to_ffi_error(payload)),
    }
}

/// Generates a minimal valid single-page PDF document (handy for cross-language SDK smoke tests).
///
/// # Safety
/// `out_pdf` must be a valid non-null pointer to `AcapBuffer`. Optional string pointers must be
/// NULL or valid NUL-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn acap_create_sample_pdf(
    title: *const c_char,
    body_lines_json: *const c_char,
    out_pdf: *mut AcapBuffer,
    out_error: *mut *mut c_char,
) -> i32 {
    let res = panic::catch_unwind(AssertUnwindSafe(|| -> Result<AcapBuffer, FfiError> {
        if out_pdf.is_null() {
            return Err(FfiError::invalid_arg("argument 'out_pdf' must not be NULL"));
        }
        *out_pdf = AcapBuffer::empty();
        write_out_error(out_error, None);

        let title_str = optional_c_str(title, "title")?.unwrap_or("ACAP Sample Document");
        let lines: Vec<String> = match optional_c_str(body_lines_json, "body_lines_json")? {
            Some(raw_json) => serde_json::from_str(raw_json).map_err(|e| {
                FfiError::invalid_arg(format!(
                    "body_lines_json must be a JSON array of strings: {e}"
                ))
            })?,
            None => vec!["Generated by AuthorityEnvelope (ACAP) SDK".to_string()],
        };
        let line_refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let pdf_bytes = create_sample_pdf(title_str, &line_refs)?;
        Ok(AcapBuffer::from_vec(pdf_bytes))
    }));

    match res {
        Ok(Ok(buf)) => {
            *out_pdf = buf;
            ACAP_OK
        }
        Ok(Err(err)) => {
            write_out_error(out_error, Some(&err.message));
            err.code
        }
        Err(payload) => {
            let err = panic_to_ffi_error(payload);
            write_out_error(out_error, Some(&err.message));
            err.code
        }
    }
}

/// Frees an `AcapSignOutput` allocated by `acap_sign_pdf`. Safe on NULL.
///
/// # Safety
/// `out` must be NULL or a live pointer returned by `acap_sign_pdf`.
#[no_mangle]
pub unsafe extern "C" fn acap_sign_output_free(out: *mut AcapSignOutput) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if !out.is_null() {
            let mut boxed = Box::from_raw(out);
            free_c_string_ptr(boxed.error_message);
            boxed.signed_pdf.free_in_place();
            boxed.generation_record_cbor.free_in_place();
            free_c_string_ptr(boxed.metadata_json);
        }
    }));
}

/// Frees an `AcapStampOutput` allocated by `acap_stamp_pdf_for_print`. Safe on NULL.
///
/// # Safety
/// `out` must be NULL or a live pointer returned by `acap_stamp_pdf_for_print`.
#[no_mangle]
pub unsafe extern "C" fn acap_stamp_output_free(out: *mut AcapStampOutput) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if !out.is_null() {
            let mut boxed = Box::from_raw(out);
            free_c_string_ptr(boxed.error_message);
            boxed.stamped_pdf.free_in_place();
            boxed.qr_png.free_in_place();
            free_c_string_ptr(boxed.metadata_json);
        }
    }));
}

/// Frees an `AcapJsonOutput` allocated by JSON-returning ACAP functions. Safe on NULL.
///
/// # Safety
/// `out` must be NULL or a live pointer returned by a JSON-returning ACAP function.
#[no_mangle]
pub unsafe extern "C" fn acap_json_output_free(out: *mut AcapJsonOutput) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if !out.is_null() {
            let boxed = Box::from_raw(out);
            free_c_string_ptr(boxed.error_message);
            free_c_string_ptr(boxed.json);
        }
    }));
}

/// Frees heap bytes held by an `AcapBuffer` and resets `data=NULL`, `len=0`. Safe on NULL.
///
/// # Safety
/// `buf` must be NULL or point to an `AcapBuffer` populated by `acap_create_sample_pdf`.
#[no_mangle]
pub unsafe extern "C" fn acap_buffer_free(buf: *mut AcapBuffer) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if !buf.is_null() {
            (*buf).free_in_place();
        }
    }));
}

/// Frees a UTF-8 C string returned via `out_error`. Safe on NULL.
///
/// # Safety
/// `s` must be NULL or a live pointer returned via an `out_error` parameter.
#[no_mangle]
pub unsafe extern "C" fn acap_string_free(s: *mut c_char) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        free_c_string_ptr(s);
    }));
}
