/**
 * AuthorityEnvelope (ACAP) C-ABI Header (v1.6)
 *
 * Pure-Rust offline signing, print QR stamping, and verification shared library
 * (libacap.so / acap.dll / libacap.dylib) for server, ERP, and Tier-1 SDK bindings.
 *
 * Architectural guarantees:
 * - 100% offline deterministic execution on sign, verify, inspect, and stamp.
 * - No GUI, no kernel daemons, no network calls in the critical path.
 * - Thread-safe AcapContext with lock-free atomic hot-reload of .acap-tb and license.acap.
 * - Commercial license.acap enforced strictly on acap_sign_pdf(); verification, inspection,
 *   and print stamping NEVER require a license (strict v1.6 asymmetric degradation).
 * - Never unwinds Rust panics across the C-ABI boundary.
 */

#ifndef ACAP_H
#define ACAP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Typed status and error codes returned by ACAP C-ABI functions.
 */
typedef enum AcapStatusCode {
    ACAP_OK = 0,
    ACAP_ERR_INVALID_ARG = 1,

    ACAP_ERR_LICENSE_MISSING = 10,
    ACAP_ERR_LICENSE_INVALID = 11,
    ACAP_ERR_LICENSE_EXPIRED = 12,
    ACAP_ERR_LICENSE_NOT_YET_VALID = 13,
    ACAP_ERR_LICENSE_ORG_NOT_AUTHORIZED = 14,
    ACAP_ERR_LICENSE_FEATURE_NOT_ENABLED = 15,

    ACAP_ERR_TRUST_BUNDLE_ROLLBACK = 20,
    ACAP_ERR_TRUST_BUNDLE_EXPIRED = 21,
    ACAP_ERR_CLOCK_ANOMALY = 22,

    ACAP_ERR_QR_MODULE_TOO_SMALL = 30,
    ACAP_ERR_QR_LOGO_TOO_LARGE = 31,
    ACAP_ERR_QR_PREFLIGHT_UNREADABLE = 32,
    ACAP_ERR_QR_COLLISION = 33,
    ACAP_ERR_CRITICAL_FIELDS_TOO_LARGE = 34,

    ACAP_ERR_CRYPTO = 40,
    ACAP_ERR_PDF = 41,
    ACAP_ERR_STORE = 42,

    ACAP_ERR_INTERNAL = 99
} AcapStatusCode;

/**
 * Opaque thread-safe SDK runtime context holding pinned distributor trust,
 * hot-reloadable .acap-tb and license.acap snapshots, persistent TrustFloor
 * anti-rollback protection, and the GenerationStore backend.
 */
typedef struct AcapContext AcapContext;

/**
 * Heap-allocated byte buffer owned by ACAP.
 * Must be released via its enclosing acap_*_output_free() or acap_buffer_free().
 */
typedef struct AcapBuffer {
    uint8_t *data;
    size_t len;
} AcapBuffer;

/**
 * Output of acap_sign_pdf().
 * Free with acap_sign_output_free().
 */
typedef struct AcapSignOutput {
    int32_t status_code;
    char *error_message;
    AcapBuffer signed_pdf;
    AcapBuffer generation_record_cbor;
    char *metadata_json;
} AcapSignOutput;

/**
 * Output of acap_stamp_pdf_for_print().
 * Free with acap_stamp_output_free().
 */
typedef struct AcapStampOutput {
    int32_t status_code;
    char *error_message;
    AcapBuffer stamped_pdf;
    AcapBuffer qr_png;
    char *metadata_json;
} AcapStampOutput;

/**
 * Output of JSON-returning operations (verify, inspect, reload, detect QRs).
 * Free with acap_json_output_free().
 */
typedef struct AcapJsonOutput {
    int32_t status_code;
    char *error_message;
    char *json;
} AcapJsonOutput;

/**
 * Pluggable GenerationStoreBackend put callback (v1.6 §4.3).
 *
 * Persists canonical CBOR GenerationRecord bytes keyed by 32-byte envelope_sha256.
 * Return 0 on success, non-zero on error.
 */
typedef int32_t (*AcapStorePutFn)(
    void *user_data,
    const uint8_t *envelope_sha256_32,
    const uint8_t *record_cbor,
    size_t record_cbor_len
);

/**
 * Pluggable GenerationStoreBackend get callback (v1.6 §4.3).
 *
 * Looks up canonical CBOR GenerationRecord bytes by 32-byte envelope_sha256.
 * Return:
 *   1  if found and *out_data / *out_len are populated (freed via free_fn after copy),
 *   0  if not found,
 *  <0  on backend error.
 */
typedef int32_t (*AcapStoreGetFn)(
    void *user_data,
    const uint8_t *envelope_sha256_32,
    uint8_t **out_data,
    size_t *out_len
);

/**
 * Optional destructor for buffers returned by AcapStoreGetFn.
 * Invoked immediately after ACAP copies the returned bytes.
 */
typedef void (*AcapStoreFreeFn)(
    void *user_data,
    uint8_t *data,
    size_t len
);

/**
 * Optional callback querying the store's last synchronization UTC timestamp (Unix epoch seconds).
 * Return:
 *   1  if known and *out_unix_secs is populated,
 *   0  if unknown / never synced,
 *  <0  on backend error.
 */
typedef int32_t (*AcapStoreLastSyncFn)(
    void *user_data,
    int64_t *out_unix_secs
);

/**
 * Pluggable GenerationStoreBackend callback table (SQL / NoSQL / S3 / custom ERP store).
 * When passed as NULL to acap_context_create/open, ACAP defaults to the built-in
 * content-addressed filesystem GenerationStore under <data_dir>/generation_store.
 *
 * Note: If the same AcapContext is shared across multiple threads, the host callbacks
 * must be thread-safe and remain valid for the entire lifetime of the AcapContext.
 */
typedef struct AcapStoreCallbacks {
    void *user_data;
    AcapStorePutFn put_fn;
    AcapStoreGetFn get_fn;
    AcapStoreFreeFn free_fn;
    AcapStoreLastSyncFn last_sync_fn;
} AcapStoreCallbacks;

/**
 * Returns the static NUL-terminated ACAP engine version string (e.g. "0.1.0").
 * Caller must NOT free the returned pointer.
 */
const char *acap_version(void);

/**
 * Creates a new AcapContext, verifying trust_bundle_cose (and optional license_cose)
 * against distributor_pubkey_32, enforcing persistent anti-rollback under <data_dir>/trust,
 * and persisting current.acap-tb (and license.acap if provided).
 *
 * Returns ACAP_OK (0) on success and writes the handle to *out_ctx.
 * On failure, sets *out_ctx = NULL, optionally writes an error string to *out_error
 * (free with acap_string_free), and returns a non-zero AcapStatusCode.
 */
int32_t acap_context_create(
    const uint8_t *distributor_pubkey_32,
    const char *data_dir,
    const uint8_t *trust_bundle_cose,
    size_t trust_bundle_len,
    const uint8_t *license_cose,
    size_t license_len,
    const char *local_org_id,
    const AcapStoreCallbacks *callbacks,
    AcapContext **out_ctx,
    char **out_error
);

/**
 * Reopens an existing AcapContext from persisted <data_dir>/trust/current.acap-tb
 * (and optional <data_dir>/trust/license.acap), enforcing <data_dir>/trust/trust_floor.json
 * across process restarts to detect offline disk rollback.
 */
int32_t acap_context_open(
    const uint8_t *distributor_pubkey_32,
    const char *data_dir,
    const char *local_org_id,
    const AcapStoreCallbacks *callbacks,
    AcapContext **out_ctx,
    char **out_error
);

/**
 * Destroys an AcapContext created by acap_context_create or acap_context_open.
 * Safe to call with NULL.
 */
void acap_context_destroy(AcapContext *ctx);

/**
 * Atomically verifies and hot-reloads a newer .acap-tb TrustBundle from raw COSE_Sign1 bytes.
 * Enforces distributor signature, structural integrity, and persistent anti-rollback.
 * On failure, the previously active TrustBundle remains intact.
 * Free returned output with acap_json_output_free().
 */
AcapJsonOutput *acap_reload_trust_bundle_bytes(
    AcapContext *ctx,
    const uint8_t *bundle_cose,
    size_t bundle_len
);

/**
 * Atomically verifies and hot-reloads a newer .acap-tb TrustBundle from a UTF-8 file path.
 * Free returned output with acap_json_output_free().
 */
AcapJsonOutput *acap_reload_trust_bundle_from_path(
    AcapContext *ctx,
    const char *path
);

/**
 * Atomically verifies and hot-reloads a commercial license.acap from raw COSE_Sign1 bytes.
 * On failure, the previously active license remains intact.
 * Free returned output with acap_json_output_free().
 */
AcapJsonOutput *acap_reload_license_bytes(
    AcapContext *ctx,
    const uint8_t *license_cose,
    size_t license_len
);

/**
 * Signs a PDF document 100% offline, embedding [mandate_cose, attestation_cose, print_cose]
 * inside a JUMBF incremental update and returning:
 * - signed_pdf: archival signed PDF (zero visual page mutation)
 * - generation_record_cbor: canonical deterministic CBOR GenerationRecord (bstr COSE blobs)
 * - metadata_json: JSON summary (envelope_sha256, short_code, signed_at, trust_data, advisories...)
 *
 * Enforces commercial license.acap (v1.6 §3.3). Copies and immediately zeroizes author_secret_32.
 *
 * options_json (optional, NULL or empty for defaults) accepts a JSON object:
 * {
 *   "context_claims": { ... },
 *   "critical_fields": { ... },
 *   "predecessor_manifest_hash_hex": "<64-char hex>",
 *   "format_override": "application/pdf",
 *   "requested_features": ["pdf_sign"],
 *   "company_profile": { ... },
 *   "detect_agt_qr": false
 * }
 *
 * Free returned output with acap_sign_output_free().
 */
AcapSignOutput *acap_sign_pdf(
    const AcapContext *ctx,
    const uint8_t *pdf_bytes,
    size_t pdf_len,
    const uint8_t *author_secret_32,
    const uint8_t *mandate_cose,
    size_t mandate_len,
    const char *options_json
);

/**
 * Verifies a signed PDF or printed QR image (PNG/JPEG) 100% offline.
 * NEVER requires license.acap (strict v1.6 §3.3 asymmetric degradation).
 *
 * expected_context_json (optional, NULL or empty for none): JSON object of expected claims.
 * Returns AcapJsonOutput with json = serialized VerificationResult.
 * Free returned output with acap_json_output_free().
 */
AcapJsonOutput *acap_verify(
    const AcapContext *ctx,
    const uint8_t *input_bytes,
    size_t input_len,
    const char *expected_context_json
);

/**
 * Inspects a signed PDF or printed QR image without cryptographic verification or license.acap.
 * Returns AcapJsonOutput with json = serialized EnvelopeBundle (or "null" if no envelope found).
 * Free returned output with acap_json_output_free().
 */
AcapJsonOutput *acap_inspect(
    const AcapContext *ctx,
    const uint8_t *input_bytes,
    size_t input_len
);

/**
 * Stamps a derivative print-ready PDF with an ACAP QR code and returns both the stamped PDF
 * and standalone QR PNG, enforcing the 2-stage Pre-Flight Optical Readability Guard and
 * AGT fiscal QR anti-collision guard.
 * Requires ZERO private keys and ZERO license.acap (v1.6 §3.3, §5, §7).
 *
 * options_json (optional, NULL or empty for v1.6 compact top-center 24mm defaults):
 * JSON matching StampPdfOptions ({ "placement": {...}, "style": {...}, "prevent_qr_collision": true }).
 * center_logo_png / center_logo_len: optional normalized PNG center logo bytes (NULL / 0 for none).
 *
 * Free returned output with acap_stamp_output_free().
 */
AcapStampOutput *acap_stamp_pdf_for_print(
    const AcapContext *ctx,
    const uint8_t *signed_pdf_bytes,
    size_t signed_pdf_len,
    const char *options_json,
    const uint8_t *center_logo_png,
    size_t center_logo_len
);

/**
 * Detects pre-existing QR codes (e.g., Angolan AGT fiscal QR codes) on a 1-indexed PDF page,
 * returning JSON array of DetectedPageQr objects with visible top-left bounding boxes in mm.
 * Free returned output with acap_json_output_free().
 */
AcapJsonOutput *acap_detect_existing_page_qrs(
    const uint8_t *pdf_bytes,
    size_t pdf_len,
    uint32_t page_number
);

/**
 * Generates a minimal valid single-page PDF document (handy for cross-language SDK smoke tests).
 *
 * title: optional UTF-8 title string (NULL defaults to "ACAP Document").
 * body_lines_json: optional JSON array of UTF-8 strings (NULL defaults to a single sample line).
 * out_pdf: required output buffer; free with acap_buffer_free().
 * out_error: optional error string output; free with acap_string_free().
 */
int32_t acap_create_sample_pdf(
    const char *title,
    const char *body_lines_json,
    AcapBuffer *out_pdf,
    char **out_error
);

/** Frees an AcapSignOutput returned by acap_sign_pdf(). Safe on NULL. */
void acap_sign_output_free(AcapSignOutput *out);

/** Frees an AcapStampOutput returned by acap_stamp_pdf_for_print(). Safe on NULL. */
void acap_stamp_output_free(AcapStampOutput *out);

/** Frees an AcapJsonOutput returned by JSON-returning ACAP functions. Safe on NULL. */
void acap_json_output_free(AcapJsonOutput *out);

/** Frees the heap memory inside an AcapBuffer and resets data=NULL, len=0. Safe on NULL. */
void acap_buffer_free(AcapBuffer *buf);

/** Frees a NUL-terminated UTF-8 string returned via out_error. Safe on NULL. */
void acap_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif /* ACAP_H */
