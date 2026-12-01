/**
 * Zero-dependency Node-API (N-API v8) C bridge for AuthorityEnvelope (ACAP) `libacap`.
 *
 * Exposes all ACAP C-ABI operations with deterministic memory cleanup, Uint8Array binary
 * outputs (including canonical CBOR `generationRecordCbor`), typed `statusCode` errors,
 * and synchronous JS `StoreBackend` callback bridging.
 */

#ifndef NAPI_VERSION
#define NAPI_VERSION 8
#endif

#include <node_api.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "acap.h"

typedef struct NodeAcapContext {
    AcapContext *ctx;
    napi_env env;
    napi_ref put_ref;
    napi_ref get_ref;
    napi_ref last_sync_ref;
    bool has_callbacks;
    AcapStoreCallbacks callbacks;
} NodeAcapContext;

static napi_value throw_acap_error(napi_env env, int32_t code, const char *msg) {
    napi_value err_msg = NULL;
    napi_value err_obj = NULL;
    napi_value code_val = NULL;
    const char *text = (msg && msg[0] != '\0') ? msg : "ACAP native operation failed";

    napi_create_string_utf8(env, text, NAPI_AUTO_LENGTH, &err_msg);
    napi_create_error(env, NULL, err_msg, &err_obj);
    napi_create_int32(env, code, &code_val);
    napi_set_named_property(env, err_obj, "statusCode", code_val);
    napi_throw(env, err_obj);
    return NULL;
}

static bool is_null_or_undefined(napi_env env, napi_value val) {
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, val, &t) != napi_ok) {
        return true;
    }
    return t == napi_undefined || t == napi_null;
}

static bool get_bytes_view(
    napi_env env,
    napi_value val,
    bool optional,
    const uint8_t **out_ptr,
    size_t *out_len
) {
    *out_ptr = NULL;
    *out_len = 0;

    if (is_null_or_undefined(env, val)) {
        if (optional) {
            return true;
        }
        throw_acap_error(env, ACAP_ERR_INVALID_ARG, "Expected Uint8Array or Buffer");
        return false;
    }

    bool is_buf = false;
    if (napi_is_buffer(env, val, &is_buf) == napi_ok && is_buf) {
        void *data = NULL;
        size_t len = 0;
        if (napi_get_buffer_info(env, val, &data, &len) != napi_ok) {
            throw_acap_error(env, ACAP_ERR_INVALID_ARG, "Failed to read Buffer");
            return false;
        }
        *out_ptr = (const uint8_t *)data;
        *out_len = len;
        return true;
    }

    bool is_ta = false;
    if (napi_is_typedarray(env, val, &is_ta) == napi_ok && is_ta) {
        napi_typedarray_type ta_type;
        size_t len = 0;
        void *data = NULL;
        napi_value ab = NULL;
        size_t byte_offset = 0;
        if (napi_get_typedarray_info(env, val, &ta_type, &len, &data, &ab, &byte_offset) != napi_ok ||
            ta_type != napi_uint8_array) {
            throw_acap_error(env, ACAP_ERR_INVALID_ARG, "Expected Uint8Array");
            return false;
        }
        *out_ptr = (const uint8_t *)data;
        *out_len = len;
        return true;
    }

    throw_acap_error(env, ACAP_ERR_INVALID_ARG, "Expected Uint8Array or Buffer");
    return false;
}

static bool dup_optional_utf8(napi_env env, napi_value val, bool optional, char **out_str) {
    *out_str = NULL;
    if (is_null_or_undefined(env, val)) {
        if (optional) {
            return true;
        }
        throw_acap_error(env, ACAP_ERR_INVALID_ARG, "Expected UTF-8 string");
        return false;
    }

    size_t len = 0;
    if (napi_get_value_string_utf8(env, val, NULL, 0, &len) != napi_ok) {
        throw_acap_error(env, ACAP_ERR_INVALID_ARG, "Expected UTF-8 string");
        return false;
    }
    char *buf = (char *)malloc(len + 1);
    if (!buf) {
        throw_acap_error(env, ACAP_ERR_INTERNAL, "Out of memory copying UTF-8 string");
        return false;
    }
    size_t copied = 0;
    if (napi_get_value_string_utf8(env, val, buf, len + 1, &copied) != napi_ok) {
        free(buf);
        throw_acap_error(env, ACAP_ERR_INVALID_ARG, "Failed to read UTF-8 string");
        return false;
    }
    buf[copied] = '\0';
    *out_str = buf;
    return true;
}

static napi_value create_uint8_array_copy(napi_env env, const uint8_t *src, size_t len) {
    void *ab_data = NULL;
    napi_value ab = NULL;
    napi_value ta = NULL;
    if (napi_create_arraybuffer(env, len, &ab_data, &ab) != napi_ok) {
        return NULL;
    }
    if (len > 0 && src != NULL && ab_data != NULL) {
        memcpy(ab_data, src, len);
    }
    if (napi_create_typedarray(env, napi_uint8_array, len, ab, 0, &ta) != napi_ok) {
        return NULL;
    }
    return ta;
}

static napi_value consume_json_output(napi_env env, AcapJsonOutput *out) {
    if (!out) {
        return throw_acap_error(env, ACAP_ERR_INTERNAL, "ACAP returned NULL AcapJsonOutput");
    }
    if (out->status_code != ACAP_OK) {
        int32_t code = out->status_code;
        char *msg_copy = out->error_message ? strdup(out->error_message) : NULL;
        acap_json_output_free(out);
        napi_value res = throw_acap_error(env, code, msg_copy);
        free(msg_copy);
        return res;
    }
    napi_value js_str = NULL;
    const char *json = out->json ? out->json : "";
    napi_create_string_utf8(env, json, NAPI_AUTO_LENGTH, &js_str);
    acap_json_output_free(out);
    return js_str;
}

// ---------------------------------------------------------------------------
// StoreBackend JS callback trampolines
// ---------------------------------------------------------------------------

static int32_t node_store_put(
    void *user_data,
    const uint8_t *envelope_sha256_32,
    const uint8_t *record_cbor,
    size_t record_cbor_len
) {
    NodeAcapContext *wrap = (NodeAcapContext *)user_data;
    if (!wrap || !wrap->put_ref) {
        return -1;
    }
    napi_handle_scope scope = NULL;
    if (napi_open_handle_scope(wrap->env, &scope) != napi_ok) {
        return -1;
    }
    int32_t rc = -1;
    napi_value fn = NULL;
    napi_value recv = NULL;
    if (napi_get_reference_value(wrap->env, wrap->put_ref, &fn) == napi_ok &&
        napi_get_undefined(wrap->env, &recv) == napi_ok) {
        napi_value argv[2];
        argv[0] = create_uint8_array_copy(wrap->env, envelope_sha256_32, 32);
        argv[1] = create_uint8_array_copy(wrap->env, record_cbor, record_cbor_len);
        napi_value ret = NULL;
        if (argv[0] && argv[1] &&
            napi_call_function(wrap->env, recv, fn, 2, argv, &ret) == napi_ok) {
            bool pending = false;
            if (napi_is_exception_pending(wrap->env, &pending) == napi_ok && !pending) {
                rc = 0;
            }
        }
    }
    napi_close_handle_scope(wrap->env, scope);
    return rc;
}

static int32_t node_store_get(
    void *user_data,
    const uint8_t *envelope_sha256_32,
    uint8_t **out_data,
    size_t *out_len
) {
    *out_data = NULL;
    *out_len = 0;
    NodeAcapContext *wrap = (NodeAcapContext *)user_data;
    if (!wrap || !wrap->get_ref) {
        return -1;
    }
    napi_handle_scope scope = NULL;
    if (napi_open_handle_scope(wrap->env, &scope) != napi_ok) {
        return -1;
    }
    int32_t rc = -1;
    napi_value fn = NULL;
    napi_value recv = NULL;
    if (napi_get_reference_value(wrap->env, wrap->get_ref, &fn) == napi_ok &&
        napi_get_undefined(wrap->env, &recv) == napi_ok) {
        napi_value argv[1];
        argv[0] = create_uint8_array_copy(wrap->env, envelope_sha256_32, 32);
        napi_value ret = NULL;
        if (argv[0] && napi_call_function(wrap->env, recv, fn, 1, argv, &ret) == napi_ok) {
            bool pending = false;
            if (napi_is_exception_pending(wrap->env, &pending) == napi_ok && !pending) {
                if (is_null_or_undefined(wrap->env, ret)) {
                    rc = 0;
                } else {
                    const uint8_t *src = NULL;
                    size_t len = 0;
                    if (get_bytes_view(wrap->env, ret, false, &src, &len)) {
                        if (len == 0) {
                            rc = 1;
                        } else {
                            uint8_t *copy = (uint8_t *)malloc(len);
                            if (copy) {
                                memcpy(copy, src, len);
                                *out_data = copy;
                                *out_len = len;
                                rc = 1;
                            }
                        }
                    }
                }
            }
        }
    }
    napi_close_handle_scope(wrap->env, scope);
    return rc;
}

static void node_store_free(void *user_data, uint8_t *data, size_t len) {
    (void)user_data;
    (void)len;
    free(data);
}

static int32_t node_store_last_sync(void *user_data, int64_t *out_unix_secs) {
    NodeAcapContext *wrap = (NodeAcapContext *)user_data;
    if (!wrap || !wrap->last_sync_ref) {
        return 0;
    }
    napi_handle_scope scope = NULL;
    if (napi_open_handle_scope(wrap->env, &scope) != napi_ok) {
        return -1;
    }
    int32_t rc = -1;
    napi_value fn = NULL;
    napi_value recv = NULL;
    if (napi_get_reference_value(wrap->env, wrap->last_sync_ref, &fn) == napi_ok &&
        napi_get_undefined(wrap->env, &recv) == napi_ok) {
        napi_value ret = NULL;
        if (napi_call_function(wrap->env, recv, fn, 0, NULL, &ret) == napi_ok) {
            bool pending = false;
            if (napi_is_exception_pending(wrap->env, &pending) == napi_ok && !pending) {
                if (is_null_or_undefined(wrap->env, ret)) {
                    rc = 0;
                } else {
                    int64_t secs = 0;
                    if (napi_get_value_int64(wrap->env, ret, &secs) == napi_ok) {
                        *out_unix_secs = secs;
                        rc = 1;
                    }
                }
            }
        }
    }
    napi_close_handle_scope(wrap->env, scope);
    return rc;
}

static void release_wrap_resources(NodeAcapContext *wrap) {
    if (!wrap) {
        return;
    }
    if (wrap->ctx) {
        acap_context_destroy(wrap->ctx);
        wrap->ctx = NULL;
    }
    if (wrap->put_ref) {
        napi_delete_reference(wrap->env, wrap->put_ref);
        wrap->put_ref = NULL;
    }
    if (wrap->get_ref) {
        napi_delete_reference(wrap->env, wrap->get_ref);
        wrap->get_ref = NULL;
    }
    if (wrap->last_sync_ref) {
        napi_delete_reference(wrap->env, wrap->last_sync_ref);
        wrap->last_sync_ref = NULL;
    }
}

static void node_ctx_finalize(napi_env env, void *finalize_data, void *finalize_hint) {
    (void)env;
    (void)finalize_hint;
    NodeAcapContext *wrap = (NodeAcapContext *)finalize_data;
    release_wrap_resources(wrap);
    free(wrap);
}

static bool bind_store_callbacks(napi_env env, napi_value cb_obj, NodeAcapContext *wrap) {
    if (is_null_or_undefined(env, cb_obj)) {
        wrap->has_callbacks = false;
        return true;
    }

    napi_value put_fn = NULL;
    napi_value get_fn = NULL;
    napi_value sync_fn = NULL;
    napi_valuetype pt = napi_undefined, gt = napi_undefined, st = napi_undefined;

    if (napi_get_named_property(env, cb_obj, "putRecord", &put_fn) != napi_ok ||
        napi_typeof(env, put_fn, &pt) != napi_ok || pt != napi_function) {
        throw_acap_error(env, ACAP_ERR_INVALID_ARG, "storeBackend.putRecord must be a function");
        return false;
    }
    if (napi_get_named_property(env, cb_obj, "getRecord", &get_fn) != napi_ok ||
        napi_typeof(env, get_fn, &gt) != napi_ok || gt != napi_function) {
        throw_acap_error(env, ACAP_ERR_INVALID_ARG, "storeBackend.getRecord must be a function");
        return false;
    }

    napi_create_reference(env, put_fn, 1, &wrap->put_ref);
    napi_create_reference(env, get_fn, 1, &wrap->get_ref);

    if (napi_get_named_property(env, cb_obj, "lastSyncAt", &sync_fn) == napi_ok &&
        napi_typeof(env, sync_fn, &st) == napi_ok && st == napi_function) {
        napi_create_reference(env, sync_fn, 1, &wrap->last_sync_ref);
    }

    wrap->callbacks.user_data = wrap;
    wrap->callbacks.put_fn = node_store_put;
    wrap->callbacks.get_fn = node_store_get;
    wrap->callbacks.free_fn = node_store_free;
    wrap->callbacks.last_sync_fn = wrap->last_sync_ref ? node_store_last_sync : NULL;
    wrap->has_callbacks = true;
    return true;
}

static NodeAcapContext *unwrap_ctx(napi_env env, napi_value ext_val) {
    void *raw = NULL;
    if (napi_get_value_external(env, ext_val, &raw) != napi_ok || !raw) {
        throw_acap_error(env, ACAP_ERR_INVALID_ARG, "Invalid AcapContext handle");
        return NULL;
    }
    NodeAcapContext *wrap = (NodeAcapContext *)raw;
    if (!wrap->ctx) {
        throw_acap_error(env, ACAP_ERR_INVALID_ARG, "AcapContext has been destroyed");
        return NULL;
    }
    return wrap;
}

// ---------------------------------------------------------------------------
// Exported N-API functions
// ---------------------------------------------------------------------------

static napi_value napi_acap_version(napi_env env, napi_callback_info info) {
    (void)info;
    napi_value out = NULL;
    napi_create_string_utf8(env, acap_version(), NAPI_AUTO_LENGTH, &out);
    return out;
}

static napi_value napi_acap_create_sample_pdf(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {NULL, NULL};
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);

    char *title = NULL;
    char *lines_json = NULL;
    if (argc >= 1 && !dup_optional_utf8(env, argv[0], true, &title)) {
        return NULL;
    }
    if (argc >= 2 && !dup_optional_utf8(env, argv[1], true, &lines_json)) {
        free(title);
        return NULL;
    }

    AcapBuffer buf = {NULL, 0};
    char *err_msg = NULL;
    int32_t rc = acap_create_sample_pdf(title, lines_json, &buf, &err_msg);
    free(title);
    free(lines_json);

    if (rc != ACAP_OK) {
        napi_value res = throw_acap_error(env, rc, err_msg);
        acap_string_free(err_msg);
        acap_buffer_free(&buf);
        return res;
    }
    napi_value pdf_ta = create_uint8_array_copy(env, buf.data, buf.len);
    acap_buffer_free(&buf);
    acap_string_free(err_msg);
    return pdf_ta;
}

static napi_value napi_acap_detect_existing_page_qrs(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {NULL, NULL};
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 2) {
        return throw_acap_error(env, ACAP_ERR_INVALID_ARG, "Expected (pdfBytes, pageNumber)");
    }

    const uint8_t *pdf_ptr = NULL;
    size_t pdf_len = 0;
    uint32_t page_num = 1;
    if (!get_bytes_view(env, argv[0], false, &pdf_ptr, &pdf_len)) {
        return NULL;
    }
    if (napi_get_value_uint32(env, argv[1], &page_num) != napi_ok) {
        return throw_acap_error(env, ACAP_ERR_INVALID_ARG, "pageNumber must be uint32");
    }

    AcapJsonOutput *out = acap_detect_existing_page_qrs(pdf_ptr, pdf_len, page_num);
    return consume_json_output(env, out);
}

static napi_value napi_acap_context_create(napi_env env, napi_callback_info info) {
    size_t argc = 6;
    napi_value argv[6] = {NULL, NULL, NULL, NULL, NULL, NULL};
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 3) {
        return throw_acap_error(
            env,
            ACAP_ERR_INVALID_ARG,
            "Expected (distributorPubkey32, dataDir, trustBundleCose, [licenseCose], [localOrgId], [storeBackend])"
        );
    }

    const uint8_t *pk_ptr = NULL;
    size_t pk_len = 0;
    const uint8_t *tb_ptr = NULL;
    size_t tb_len = 0;
    const uint8_t *lic_ptr = NULL;
    size_t lic_len = 0;
    char *data_dir = NULL;
    char *local_org_id = NULL;

    if (!get_bytes_view(env, argv[0], false, &pk_ptr, &pk_len) || pk_len != 32) {
        bool pending = false;
        napi_is_exception_pending(env, &pending);
        if (!pending) {
            throw_acap_error(env, ACAP_ERR_INVALID_ARG, "distributorPubkey32 must be 32 bytes");
        }
        return NULL;
    }
    if (!dup_optional_utf8(env, argv[1], false, &data_dir)) {
        return NULL;
    }
    if (!get_bytes_view(env, argv[2], false, &tb_ptr, &tb_len)) {
        free(data_dir);
        return NULL;
    }
    if (argc >= 4 && !get_bytes_view(env, argv[3], true, &lic_ptr, &lic_len)) {
        free(data_dir);
        return NULL;
    }
    if (argc >= 5 && !dup_optional_utf8(env, argv[4], true, &local_org_id)) {
        free(data_dir);
        return NULL;
    }

    NodeAcapContext *wrap = (NodeAcapContext *)calloc(1, sizeof(NodeAcapContext));
    if (!wrap) {
        free(data_dir);
        free(local_org_id);
        return throw_acap_error(env, ACAP_ERR_INTERNAL, "Out of memory");
    }
    wrap->env = env;

    if (argc >= 6 && !bind_store_callbacks(env, argv[5], wrap)) {
        release_wrap_resources(wrap);
        free(wrap);
        free(data_dir);
        free(local_org_id);
        return NULL;
    }

    char *err_msg = NULL;
    int32_t rc = acap_context_create(
        pk_ptr,
        data_dir,
        tb_ptr,
        tb_len,
        lic_ptr,
        lic_len,
        local_org_id,
        wrap->has_callbacks ? &wrap->callbacks : NULL,
        &wrap->ctx,
        &err_msg
    );
    free(data_dir);
    free(local_org_id);

    if (rc != ACAP_OK) {
        napi_value res = throw_acap_error(env, rc, err_msg);
        acap_string_free(err_msg);
        release_wrap_resources(wrap);
        free(wrap);
        return res;
    }
    acap_string_free(err_msg);

    napi_value ext = NULL;
    if (napi_create_external(env, wrap, node_ctx_finalize, NULL, &ext) != napi_ok) {
        release_wrap_resources(wrap);
        free(wrap);
        return throw_acap_error(env, ACAP_ERR_INTERNAL, "Failed to wrap AcapContext");
    }
    return ext;
}

static napi_value napi_acap_context_open(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4] = {NULL, NULL, NULL, NULL};
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 2) {
        return throw_acap_error(
            env,
            ACAP_ERR_INVALID_ARG,
            "Expected (distributorPubkey32, dataDir, [localOrgId], [storeBackend])"
        );
    }

    const uint8_t *pk_ptr = NULL;
    size_t pk_len = 0;
    char *data_dir = NULL;
    char *local_org_id = NULL;

    if (!get_bytes_view(env, argv[0], false, &pk_ptr, &pk_len) || pk_len != 32) {
        bool pending = false;
        napi_is_exception_pending(env, &pending);
        if (!pending) {
            throw_acap_error(env, ACAP_ERR_INVALID_ARG, "distributorPubkey32 must be 32 bytes");
        }
        return NULL;
    }
    if (!dup_optional_utf8(env, argv[1], false, &data_dir)) {
        return NULL;
    }
    if (argc >= 3 && !dup_optional_utf8(env, argv[2], true, &local_org_id)) {
        free(data_dir);
        return NULL;
    }

    NodeAcapContext *wrap = (NodeAcapContext *)calloc(1, sizeof(NodeAcapContext));
    if (!wrap) {
        free(data_dir);
        free(local_org_id);
        return throw_acap_error(env, ACAP_ERR_INTERNAL, "Out of memory");
    }
    wrap->env = env;

    if (argc >= 4 && !bind_store_callbacks(env, argv[3], wrap)) {
        release_wrap_resources(wrap);
        free(wrap);
        free(data_dir);
        free(local_org_id);
        return NULL;
    }

    char *err_msg = NULL;
    int32_t rc = acap_context_open(
        pk_ptr,
        data_dir,
        local_org_id,
        wrap->has_callbacks ? &wrap->callbacks : NULL,
        &wrap->ctx,
        &err_msg
    );
    free(data_dir);
    free(local_org_id);

    if (rc != ACAP_OK) {
        napi_value res = throw_acap_error(env, rc, err_msg);
        acap_string_free(err_msg);
        release_wrap_resources(wrap);
        free(wrap);
        return res;
    }
    acap_string_free(err_msg);

    napi_value ext = NULL;
    if (napi_create_external(env, wrap, node_ctx_finalize, NULL, &ext) != napi_ok) {
        release_wrap_resources(wrap);
        free(wrap);
        return throw_acap_error(env, ACAP_ERR_INTERNAL, "Failed to wrap AcapContext");
    }
    return ext;
}

static napi_value napi_acap_context_destroy(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1] = {NULL};
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc >= 1 && !is_null_or_undefined(env, argv[0])) {
        void *raw = NULL;
        if (napi_get_value_external(env, argv[0], &raw) == napi_ok && raw) {
            release_wrap_resources((NodeAcapContext *)raw);
        }
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value napi_acap_reload_trust_bundle_bytes(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {NULL, NULL};
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 2) {
        return throw_acap_error(env, ACAP_ERR_INVALID_ARG, "Expected (ctx, bundleBytes)");
    }
    NodeAcapContext *wrap = unwrap_ctx(env, argv[0]);
    if (!wrap) return NULL;
    const uint8_t *ptr = NULL;
    size_t len = 0;
    if (!get_bytes_view(env, argv[1], false, &ptr, &len)) return NULL;
    return consume_json_output(env, acap_reload_trust_bundle_bytes(wrap->ctx, ptr, len));
}

static napi_value napi_acap_reload_trust_bundle_from_path(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {NULL, NULL};
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 2) {
        return throw_acap_error(env, ACAP_ERR_INVALID_ARG, "Expected (ctx, path)");
    }
    NodeAcapContext *wrap = unwrap_ctx(env, argv[0]);
    if (!wrap) return NULL;
    char *path = NULL;
    if (!dup_optional_utf8(env, argv[1], false, &path)) return NULL;
    AcapJsonOutput *out = acap_reload_trust_bundle_from_path(wrap->ctx, path);
    free(path);
    return consume_json_output(env, out);
}

static napi_value napi_acap_reload_license_bytes(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {NULL, NULL};
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 2) {
        return throw_acap_error(env, ACAP_ERR_INVALID_ARG, "Expected (ctx, licenseBytes)");
    }
    NodeAcapContext *wrap = unwrap_ctx(env, argv[0]);
    if (!wrap) return NULL;
    const uint8_t *ptr = NULL;
    size_t len = 0;
    if (!get_bytes_view(env, argv[1], false, &ptr, &len)) return NULL;
    return consume_json_output(env, acap_reload_license_bytes(wrap->ctx, ptr, len));
}

static napi_value napi_acap_sign_pdf(napi_env env, napi_callback_info info) {
    size_t argc = 5;
    napi_value argv[5] = {NULL, NULL, NULL, NULL, NULL};
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 4) {
        return throw_acap_error(
            env,
            ACAP_ERR_INVALID_ARG,
            "Expected (ctx, pdfBytes, authorSecret32, mandateCose, [optionsJson])"
        );
    }
    NodeAcapContext *wrap = unwrap_ctx(env, argv[0]);
    if (!wrap) return NULL;

    const uint8_t *pdf_ptr = NULL, *sec_ptr = NULL, *mnd_ptr = NULL;
    size_t pdf_len = 0, sec_len = 0, mnd_len = 0;
    char *opts_json = NULL;

    if (!get_bytes_view(env, argv[1], false, &pdf_ptr, &pdf_len)) return NULL;
    if (!get_bytes_view(env, argv[2], false, &sec_ptr, &sec_len) || sec_len != 32) {
        bool pending = false;
        napi_is_exception_pending(env, &pending);
        if (!pending) {
            throw_acap_error(env, ACAP_ERR_INVALID_ARG, "authorSecret32 must be 32 bytes");
        }
        return NULL;
    }
    if (!get_bytes_view(env, argv[3], false, &mnd_ptr, &mnd_len)) return NULL;
    if (argc >= 5 && !dup_optional_utf8(env, argv[4], true, &opts_json)) return NULL;

    AcapSignOutput *out =
        acap_sign_pdf(wrap->ctx, pdf_ptr, pdf_len, sec_ptr, mnd_ptr, mnd_len, opts_json);
    free(opts_json);

    if (!out) {
        return throw_acap_error(env, ACAP_ERR_INTERNAL, "acap_sign_pdf returned NULL");
    }
    if (out->status_code != ACAP_OK) {
        int32_t code = out->status_code;
        char *msg = out->error_message ? strdup(out->error_message) : NULL;
        acap_sign_output_free(out);
        napi_value err = throw_acap_error(env, code, msg);
        free(msg);
        return err;
    }

    napi_value result = NULL;
    napi_create_object(env, &result);
    napi_set_named_property(
        env, result, "signedPdf",
        create_uint8_array_copy(env, out->signed_pdf.data, out->signed_pdf.len)
    );
    napi_set_named_property(
        env, result, "generationRecordCbor",
        create_uint8_array_copy(env, out->generation_record_cbor.data, out->generation_record_cbor.len)
    );
    napi_value meta_str = NULL;
    napi_create_string_utf8(env, out->metadata_json ? out->metadata_json : "{}", NAPI_AUTO_LENGTH, &meta_str);
    napi_set_named_property(env, result, "metadataJson", meta_str);

    acap_sign_output_free(out);
    return result;
}

static napi_value napi_acap_verify(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3] = {NULL, NULL, NULL};
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 2) {
        return throw_acap_error(env, ACAP_ERR_INVALID_ARG, "Expected (ctx, inputBytes, [expectedContextJson])");
    }
    NodeAcapContext *wrap = unwrap_ctx(env, argv[0]);
    if (!wrap) return NULL;
    const uint8_t *in_ptr = NULL;
    size_t in_len = 0;
    char *exp_json = NULL;
    if (!get_bytes_view(env, argv[1], false, &in_ptr, &in_len)) return NULL;
    if (argc >= 3 && !dup_optional_utf8(env, argv[2], true, &exp_json)) return NULL;
    AcapJsonOutput *out = acap_verify(wrap->ctx, in_ptr, in_len, exp_json);
    free(exp_json);
    return consume_json_output(env, out);
}

static napi_value napi_acap_inspect(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2] = {NULL, NULL};
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 2) {
        return throw_acap_error(env, ACAP_ERR_INVALID_ARG, "Expected (ctx, inputBytes)");
    }
    NodeAcapContext *wrap = unwrap_ctx(env, argv[0]);
    if (!wrap) return NULL;
    const uint8_t *in_ptr = NULL;
    size_t in_len = 0;
    if (!get_bytes_view(env, argv[1], false, &in_ptr, &in_len)) return NULL;
    return consume_json_output(env, acap_inspect(wrap->ctx, in_ptr, in_len));
}

static napi_value napi_acap_stamp_pdf_for_print(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4] = {NULL, NULL, NULL, NULL};
    napi_get_cb_info(env, info, &argc, argv, NULL, NULL);
    if (argc < 2) {
        return throw_acap_error(
            env,
            ACAP_ERR_INVALID_ARG,
            "Expected (ctx, signedPdfBytes, [optionsJson], [centerLogoPng])"
        );
    }
    NodeAcapContext *wrap = unwrap_ctx(env, argv[0]);
    if (!wrap) return NULL;

    const uint8_t *pdf_ptr = NULL, *logo_ptr = NULL;
    size_t pdf_len = 0, logo_len = 0;
    char *opts_json = NULL;
    if (!get_bytes_view(env, argv[1], false, &pdf_ptr, &pdf_len)) return NULL;
    if (argc >= 3 && !dup_optional_utf8(env, argv[2], true, &opts_json)) return NULL;
    if (argc >= 4 && !get_bytes_view(env, argv[3], true, &logo_ptr, &logo_len)) {
        free(opts_json);
        return NULL;
    }

    AcapStampOutput *out =
        acap_stamp_pdf_for_print(wrap->ctx, pdf_ptr, pdf_len, opts_json, logo_ptr, logo_len);
    free(opts_json);

    if (!out) {
        return throw_acap_error(env, ACAP_ERR_INTERNAL, "acap_stamp_pdf_for_print returned NULL");
    }
    if (out->status_code != ACAP_OK) {
        int32_t code = out->status_code;
        char *msg = out->error_message ? strdup(out->error_message) : NULL;
        acap_stamp_output_free(out);
        napi_value err = throw_acap_error(env, code, msg);
        free(msg);
        return err;
    }

    napi_value result = NULL;
    napi_create_object(env, &result);
    napi_set_named_property(
        env, result, "stampedPdf",
        create_uint8_array_copy(env, out->stamped_pdf.data, out->stamped_pdf.len)
    );
    napi_set_named_property(
        env, result, "qrPng",
        create_uint8_array_copy(env, out->qr_png.data, out->qr_png.len)
    );
    napi_value meta_str = NULL;
    napi_create_string_utf8(env, out->metadata_json ? out->metadata_json : "{}", NAPI_AUTO_LENGTH, &meta_str);
    napi_set_named_property(env, result, "metadataJson", meta_str);

    acap_stamp_output_free(out);
    return result;
}

static napi_value init_module(napi_env env, napi_value exports) {
    napi_property_descriptor props[] = {
        {"version", NULL, napi_acap_version, NULL, NULL, NULL, napi_default, NULL},
        {"createSamplePdf", NULL, napi_acap_create_sample_pdf, NULL, NULL, NULL, napi_default, NULL},
        {"detectExistingPageQrs", NULL, napi_acap_detect_existing_page_qrs, NULL, NULL, NULL, napi_default, NULL},
        {"contextCreate", NULL, napi_acap_context_create, NULL, NULL, NULL, napi_default, NULL},
        {"contextOpen", NULL, napi_acap_context_open, NULL, NULL, NULL, napi_default, NULL},
        {"contextDestroy", NULL, napi_acap_context_destroy, NULL, NULL, NULL, napi_default, NULL},
        {"reloadTrustBundleBytes", NULL, napi_acap_reload_trust_bundle_bytes, NULL, NULL, NULL, napi_default, NULL},
        {"reloadTrustBundleFromPath", NULL, napi_acap_reload_trust_bundle_from_path, NULL, NULL, NULL, napi_default, NULL},
        {"reloadLicenseBytes", NULL, napi_acap_reload_license_bytes, NULL, NULL, NULL, napi_default, NULL},
        {"signPdf", NULL, napi_acap_sign_pdf, NULL, NULL, NULL, napi_default, NULL},
        {"verify", NULL, napi_acap_verify, NULL, NULL, NULL, napi_default, NULL},
        {"inspect", NULL, napi_acap_inspect, NULL, NULL, NULL, napi_default, NULL},
        {"stampPdfForPrint", NULL, napi_acap_stamp_pdf_for_print, NULL, NULL, NULL, napi_default, NULL},
    };
    napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props);
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init_module)
