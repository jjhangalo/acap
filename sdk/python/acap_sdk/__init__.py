"""Official Python 3.9+ ctypes SDK for AuthorityEnvelope (ACAP) C-ABI (`libacap`)."""

from __future__ import annotations

import ctypes
import json
import os
import sys
import threading
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Sequence, Union


class AcapStatusCode(IntEnum):
    """Typed status codes matching `AcapStatusCode` in `include/acap.h`."""

    OK = 0
    ERR_INVALID_ARG = 1

    ERR_LICENSE_MISSING = 10
    ERR_LICENSE_INVALID = 11
    ERR_LICENSE_EXPIRED = 12
    ERR_LICENSE_NOT_YET_VALID = 13
    ERR_LICENSE_ORG_NOT_AUTHORIZED = 14
    ERR_LICENSE_FEATURE_NOT_ENABLED = 15

    ERR_TRUST_BUNDLE_ROLLBACK = 20
    ERR_TRUST_BUNDLE_EXPIRED = 21
    ERR_CLOCK_ANOMALY = 22

    ERR_QR_MODULE_TOO_SMALL = 30
    ERR_QR_LOGO_TOO_LARGE = 31
    ERR_QR_PREFLIGHT_UNREADABLE = 32
    ERR_QR_COLLISION = 33
    ERR_CRITICAL_FIELDS_TOO_LARGE = 34

    ERR_CRYPTO = 40
    ERR_PDF = 41
    ERR_STORE = 42

    ERR_INTERNAL = 99


class AcapError(Exception):
    """Typed exception raised when an ACAP C-ABI operation returns a non-zero status code."""

    def __init__(self, status_code: int, message: str) -> None:
        try:
            self.status_code: Union[AcapStatusCode, int] = AcapStatusCode(status_code)
        except ValueError:
            self.status_code = status_code
        self.raw_status_code: int = status_code
        self.message: str = message
        super().__init__(f"[ACAP {status_code}] {message}")


class StoreBackend(Protocol):
    """Pluggable ERP/SQL/S3 GenerationStore backend protocol (v1.6 §4.3)."""

    def put_record(self, envelope_sha256: bytes, record_cbor: bytes) -> None:
        """Persist canonical deterministic CBOR GenerationRecord bytes."""
        ...

    def get_record(self, envelope_sha256: bytes) -> Optional[bytes]:
        """Return canonical CBOR GenerationRecord bytes, or None if not found."""
        ...

    def last_sync_at(self) -> Optional[int]:
        """Return last synchronization UTC timestamp in Unix epoch seconds, or None."""
        ...


@dataclass(frozen=True)
class AcapSignResult:
    """Result of `AcapClient.sign_pdf()`."""

    signed_pdf: bytes
    generation_record_cbor: bytes
    metadata: Dict[str, Any]

    @property
    def envelope_sha256(self) -> str:
        return str(self.metadata["envelope_sha256"])

    @property
    def short_code(self) -> str:
        return str(self.metadata["short_code"])

    @property
    def signed_at(self) -> str:
        return str(self.metadata["signed_at"])


@dataclass(frozen=True)
class AcapStampResult:
    """Result of `AcapClient.stamp_pdf_for_print()`."""

    stamped_pdf: bytes
    qr_png: bytes
    metadata: Dict[str, Any]

    @property
    def short_code(self) -> str:
        return str(self.metadata["short_code"])

    @property
    def payload_string(self) -> str:
        return str(self.metadata["payload_string"])

    @property
    def readability_report(self) -> Dict[str, Any]:
        return dict(self.metadata["readability_report"])


# ---------------------------------------------------------------------------
# Low-level ctypes struct & callback declarations matching include/acap.h 1:1
# ---------------------------------------------------------------------------

_C_UINT8_P = ctypes.POINTER(ctypes.c_uint8)
_C_UINT8_PP = ctypes.POINTER(_C_UINT8_P)
_C_SIZE_P = ctypes.POINTER(ctypes.c_size_t)
_C_INT64_P = ctypes.POINTER(ctypes.c_int64)


class _AcapBuffer(ctypes.Structure):
    _fields_ = [
        ("data", _C_UINT8_P),
        ("len", ctypes.c_size_t),
    ]


class _AcapSignOutput(ctypes.Structure):
    _fields_ = [
        ("status_code", ctypes.c_int32),
        ("error_message", ctypes.c_void_p),
        ("signed_pdf", _AcapBuffer),
        ("generation_record_cbor", _AcapBuffer),
        ("metadata_json", ctypes.c_void_p),
    ]


class _AcapStampOutput(ctypes.Structure):
    _fields_ = [
        ("status_code", ctypes.c_int32),
        ("error_message", ctypes.c_void_p),
        ("stamped_pdf", _AcapBuffer),
        ("qr_png", _AcapBuffer),
        ("metadata_json", ctypes.c_void_p),
    ]


class _AcapJsonOutput(ctypes.Structure):
    _fields_ = [
        ("status_code", ctypes.c_int32),
        ("error_message", ctypes.c_void_p),
        ("json", ctypes.c_void_p),
    ]


_PUT_FN_TYPE = ctypes.CFUNCTYPE(
    ctypes.c_int32, ctypes.c_void_p, _C_UINT8_P, _C_UINT8_P, ctypes.c_size_t
)
_GET_FN_TYPE = ctypes.CFUNCTYPE(
    ctypes.c_int32, ctypes.c_void_p, _C_UINT8_P, _C_UINT8_PP, _C_SIZE_P
)
_FREE_FN_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, _C_UINT8_P, ctypes.c_size_t)
_LAST_SYNC_FN_TYPE = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, _C_INT64_P)


class _AcapStoreCallbacks(ctypes.Structure):
    _fields_ = [
        ("user_data", ctypes.c_void_p),
        ("put_fn", _PUT_FN_TYPE),
        ("get_fn", _GET_FN_TYPE),
        ("free_fn", _FREE_FN_TYPE),
        ("last_sync_fn", _LAST_SYNC_FN_TYPE),
    ]


def _default_lib_name() -> str:
    if sys.platform == "win32":
        return "acap.dll"
    if sys.platform == "darwin":
        return "libacap.dylib"
    return "libacap.so"


def _resolve_library_path(lib_path: Optional[Union[str, Path]]) -> str:
    if lib_path is not None:
        return str(Path(lib_path))
    env_path = os.environ.get("ACAP_LIB_PATH")
    if env_path:
        return env_path
    lib_name = _default_lib_name()
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "target" / "release" / lib_name
        if candidate.is_file():
            return str(candidate)
    return lib_name


_LIB_CACHE: Dict[str, ctypes.CDLL] = {}
_LIB_LOCK = threading.Lock()


def load_acap_library(lib_path: Optional[Union[str, Path]] = None) -> ctypes.CDLL:
    """Loads and configures ctypes signatures for `libacap`."""
    resolved = _resolve_library_path(lib_path)
    with _LIB_LOCK:
        cached = _LIB_CACHE.get(resolved)
        if cached is not None:
            return cached

        lib = ctypes.CDLL(resolved)

        lib.acap_version.argtypes = []
        lib.acap_version.restype = ctypes.c_char_p

        lib.acap_context_create.argtypes = [
            _C_UINT8_P,
            ctypes.c_char_p,
            _C_UINT8_P,
            ctypes.c_size_t,
            _C_UINT8_P,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.POINTER(_AcapStoreCallbacks),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        lib.acap_context_create.restype = ctypes.c_int32

        lib.acap_context_open.argtypes = [
            _C_UINT8_P,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(_AcapStoreCallbacks),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        lib.acap_context_open.restype = ctypes.c_int32

        lib.acap_context_destroy.argtypes = [ctypes.c_void_p]
        lib.acap_context_destroy.restype = None

        lib.acap_reload_trust_bundle_bytes.argtypes = [
            ctypes.c_void_p,
            _C_UINT8_P,
            ctypes.c_size_t,
        ]
        lib.acap_reload_trust_bundle_bytes.restype = ctypes.POINTER(_AcapJsonOutput)

        lib.acap_reload_trust_bundle_from_path.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
        ]
        lib.acap_reload_trust_bundle_from_path.restype = ctypes.POINTER(_AcapJsonOutput)

        lib.acap_reload_license_bytes.argtypes = [
            ctypes.c_void_p,
            _C_UINT8_P,
            ctypes.c_size_t,
        ]
        lib.acap_reload_license_bytes.restype = ctypes.POINTER(_AcapJsonOutput)

        lib.acap_sign_pdf.argtypes = [
            ctypes.c_void_p,
            _C_UINT8_P,
            ctypes.c_size_t,
            _C_UINT8_P,
            _C_UINT8_P,
            ctypes.c_size_t,
            ctypes.c_char_p,
        ]
        lib.acap_sign_pdf.restype = ctypes.POINTER(_AcapSignOutput)

        lib.acap_verify.argtypes = [
            ctypes.c_void_p,
            _C_UINT8_P,
            ctypes.c_size_t,
            ctypes.c_char_p,
        ]
        lib.acap_verify.restype = ctypes.POINTER(_AcapJsonOutput)

        lib.acap_inspect.argtypes = [
            ctypes.c_void_p,
            _C_UINT8_P,
            ctypes.c_size_t,
        ]
        lib.acap_inspect.restype = ctypes.POINTER(_AcapJsonOutput)

        lib.acap_stamp_pdf_for_print.argtypes = [
            ctypes.c_void_p,
            _C_UINT8_P,
            ctypes.c_size_t,
            ctypes.c_char_p,
            _C_UINT8_P,
            ctypes.c_size_t,
        ]
        lib.acap_stamp_pdf_for_print.restype = ctypes.POINTER(_AcapStampOutput)

        lib.acap_detect_existing_page_qrs.argtypes = [
            _C_UINT8_P,
            ctypes.c_size_t,
            ctypes.c_uint32,
        ]
        lib.acap_detect_existing_page_qrs.restype = ctypes.POINTER(_AcapJsonOutput)

        lib.acap_create_sample_pdf.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(_AcapBuffer),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        lib.acap_create_sample_pdf.restype = ctypes.c_int32

        lib.acap_sign_output_free.argtypes = [ctypes.POINTER(_AcapSignOutput)]
        lib.acap_sign_output_free.restype = None

        lib.acap_stamp_output_free.argtypes = [ctypes.POINTER(_AcapStampOutput)]
        lib.acap_stamp_output_free.restype = None

        lib.acap_json_output_free.argtypes = [ctypes.POINTER(_AcapJsonOutput)]
        lib.acap_json_output_free.restype = None

        lib.acap_buffer_free.argtypes = [ctypes.POINTER(_AcapBuffer)]
        lib.acap_buffer_free.restype = None

        lib.acap_string_free.argtypes = [ctypes.c_void_p]
        lib.acap_string_free.restype = None

        _LIB_CACHE[resolved] = lib
        return lib


def _read_c_str(ptr: Optional[int]) -> str:
    if not ptr:
        return ""
    return ctypes.string_at(ptr).decode("utf-8", errors="replace")


def _read_buffer(buf: _AcapBuffer) -> bytes:
    if not buf.data or buf.len == 0:
        return b""
    return ctypes.string_at(buf.data, buf.len)


def _bytes_ptr(data: Optional[bytes]) -> tuple[Any, int]:
    if not data:
        return (ctypes.cast(None, _C_UINT8_P), 0)
    arr = (ctypes.c_uint8 * len(data)).from_buffer_copy(data)
    return (arr, len(data))


class _StoreCallbackBridge:
    """Bridges a Python `StoreBackend` safely across C-ABI callbacks without GC leaks."""

    def __init__(self, backend: StoreBackend) -> None:
        self._backend = backend
        self._lock = threading.Lock()
        self._live_buffers: Dict[int, Any] = {}

        def _put(_ud: Any, sha_ptr: Any, rec_ptr: Any, rec_len: int) -> int:
            try:
                sha = ctypes.string_at(sha_ptr, 32)
                cbor = ctypes.string_at(rec_ptr, rec_len) if rec_len > 0 else b""
                self._backend.put_record(sha, cbor)
                return 0
            except Exception:
                return -1

        def _get(_ud: Any, sha_ptr: Any, out_data: Any, out_len: Any) -> int:
            try:
                sha = ctypes.string_at(sha_ptr, 32)
                res = self._backend.get_record(sha)
                if res is None:
                    out_data[0] = ctypes.cast(None, _C_UINT8_P)
                    out_len[0] = 0
                    return 0
                if len(res) == 0:
                    out_data[0] = ctypes.cast(None, _C_UINT8_P)
                    out_len[0] = 0
                    return 1
                buf = (ctypes.c_uint8 * len(res)).from_buffer_copy(res)
                addr = ctypes.addressof(buf)
                with self._lock:
                    self._live_buffers[addr] = buf
                out_data[0] = ctypes.cast(buf, _C_UINT8_P)
                out_len[0] = len(res)
                return 1
            except Exception:
                return -1

        def _free(_ud: Any, data_ptr: Any, _len: int) -> None:
            if not data_ptr:
                return
            addr = ctypes.cast(data_ptr, ctypes.c_void_p).value
            if addr is not None:
                with self._lock:
                    self._live_buffers.pop(addr, None)

        def _last_sync(_ud: Any, out_secs: Any) -> int:
            try:
                ts = self._backend.last_sync_at()
                if ts is None:
                    return 0
                out_secs[0] = int(ts)
                return 1
            except Exception:
                return -1

        self._put_cb = _PUT_FN_TYPE(_put)
        self._get_cb = _GET_FN_TYPE(_get)
        self._free_cb = _FREE_FN_TYPE(_free)
        self._last_sync_cb = _LAST_SYNC_FN_TYPE(_last_sync)
        self.struct = _AcapStoreCallbacks(
            user_data=None,
            put_fn=self._put_cb,
            get_fn=self._get_cb,
            free_fn=self._free_cb,
            last_sync_fn=self._last_sync_cb,
        )


class AcapClient:
    """Thread-safe high-level Python SDK client wrapping `AcapContext`."""

    def __init__(
        self,
        lib: ctypes.CDLL,
        ctx_handle: ctypes.c_void_p,
        callback_bridge: Optional[_StoreCallbackBridge] = None,
    ) -> None:
        self._lib = lib
        self._ctx: Optional[ctypes.c_void_p] = ctx_handle
        self._callback_bridge = callback_bridge

    @staticmethod
    def version(lib_path: Optional[Union[str, Path]] = None) -> str:
        """Returns the compiled ACAP native engine version string."""
        lib = load_acap_library(lib_path)
        raw = lib.acap_version()
        return raw.decode("utf-8") if raw else ""

    @staticmethod
    def create_sample_pdf(
        title: str = "ACAP Sample Document",
        body_lines: Optional[Sequence[str]] = None,
        lib_path: Optional[Union[str, Path]] = None,
    ) -> bytes:
        """Creates a minimal valid single-page PDF via `acap_create_sample_pdf`."""
        lib = load_acap_library(lib_path)
        out_buf = _AcapBuffer()
        err_ptr = ctypes.c_void_p(0)
        lines_json = (
            json.dumps(list(body_lines)).encode("utf-8") if body_lines is not None else None
        )
        rc = lib.acap_create_sample_pdf(
            title.encode("utf-8") if title is not None else None,
            lines_json,
            ctypes.byref(out_buf),
            ctypes.byref(err_ptr),
        )
        try:
            if rc != AcapStatusCode.OK:
                msg = _read_c_str(err_ptr.value) or "acap_create_sample_pdf failed"
                raise AcapError(rc, msg)
            return _read_buffer(out_buf)
        finally:
            lib.acap_buffer_free(ctypes.byref(out_buf))
            if err_ptr.value:
                lib.acap_string_free(err_ptr)

    @staticmethod
    def detect_existing_page_qrs(
        pdf_bytes: bytes,
        page_number: int = 1,
        lib_path: Optional[Union[str, Path]] = None,
    ) -> List[Dict[str, Any]]:
        """Detects pre-existing QR codes (e.g., Angolan AGT fiscal QR) on a 1-indexed PDF page."""
        lib = load_acap_library(lib_path)
        pdf_arr, pdf_len = _bytes_ptr(pdf_bytes)
        out_ptr = lib.acap_detect_existing_page_qrs(pdf_arr, pdf_len, int(page_number))
        return _consume_json_output(lib, out_ptr)

    @classmethod
    def create(
        cls,
        *,
        distributor_pubkey_32: bytes,
        data_dir: Union[str, Path],
        trust_bundle_cose: bytes,
        license_cose: Optional[bytes] = None,
        local_org_id: Optional[str] = None,
        store_backend: Optional[StoreBackend] = None,
        lib_path: Optional[Union[str, Path]] = None,
    ) -> "AcapClient":
        """Creates a new `AcapClient` context and persists `.acap-tb` (and optional `license.acap`)."""
        if len(distributor_pubkey_32) != 32:
            raise AcapError(
                AcapStatusCode.ERR_INVALID_ARG,
                f"distributor_pubkey_32 must be exactly 32 bytes (got {len(distributor_pubkey_32)})",
            )
        lib = load_acap_library(lib_path)
        pk_arr, _ = _bytes_ptr(distributor_pubkey_32)
        tb_arr, tb_len = _bytes_ptr(trust_bundle_cose)
        lic_arr, lic_len = _bytes_ptr(license_cose)
        bridge = _StoreCallbackBridge(store_backend) if store_backend is not None else None
        cb_ptr = ctypes.byref(bridge.struct) if bridge is not None else None

        ctx_ptr = ctypes.c_void_p(0)
        err_ptr = ctypes.c_void_p(0)
        rc = lib.acap_context_create(
            pk_arr,
            str(Path(data_dir)).encode("utf-8"),
            tb_arr,
            tb_len,
            lic_arr,
            lic_len,
            local_org_id.encode("utf-8") if local_org_id else None,
            cb_ptr,
            ctypes.byref(ctx_ptr),
            ctypes.byref(err_ptr),
        )
        try:
            if rc != AcapStatusCode.OK:
                msg = _read_c_str(err_ptr.value) or "acap_context_create failed"
                raise AcapError(rc, msg)
            return cls(lib=lib, ctx_handle=ctx_ptr, callback_bridge=bridge)
        finally:
            if err_ptr.value:
                lib.acap_string_free(err_ptr)

    @classmethod
    def open(
        cls,
        *,
        distributor_pubkey_32: bytes,
        data_dir: Union[str, Path],
        local_org_id: Optional[str] = None,
        store_backend: Optional[StoreBackend] = None,
        lib_path: Optional[Union[str, Path]] = None,
    ) -> "AcapClient":
        """Reopens an existing `AcapClient` from `<data_dir>/trust/current.acap-tb`."""
        if len(distributor_pubkey_32) != 32:
            raise AcapError(
                AcapStatusCode.ERR_INVALID_ARG,
                f"distributor_pubkey_32 must be exactly 32 bytes (got {len(distributor_pubkey_32)})",
            )
        lib = load_acap_library(lib_path)
        pk_arr, _ = _bytes_ptr(distributor_pubkey_32)
        bridge = _StoreCallbackBridge(store_backend) if store_backend is not None else None
        cb_ptr = ctypes.byref(bridge.struct) if bridge is not None else None

        ctx_ptr = ctypes.c_void_p(0)
        err_ptr = ctypes.c_void_p(0)
        rc = lib.acap_context_open(
            pk_arr,
            str(Path(data_dir)).encode("utf-8"),
            local_org_id.encode("utf-8") if local_org_id else None,
            cb_ptr,
            ctypes.byref(ctx_ptr),
            ctypes.byref(err_ptr),
        )
        try:
            if rc != AcapStatusCode.OK:
                msg = _read_c_str(err_ptr.value) or "acap_context_open failed"
                raise AcapError(rc, msg)
            return cls(lib=lib, ctx_handle=ctx_ptr, callback_bridge=bridge)
        finally:
            if err_ptr.value:
                lib.acap_string_free(err_ptr)

    def _require_ctx(self) -> ctypes.c_void_p:
        if self._ctx is None or not self._ctx.value:
            raise AcapError(AcapStatusCode.ERR_INVALID_ARG, "AcapClient context is closed")
        return self._ctx

    def close(self) -> None:
        """Deterministically releases the underlying native `AcapContext`."""
        if self._ctx is not None and self._ctx.value:
            self._lib.acap_context_destroy(self._ctx)
            self._ctx = None
        self._callback_bridge = None

    def __enter__(self) -> "AcapClient":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def reload_trust_bundle_bytes(self, bundle_cose: bytes) -> Dict[str, Any]:
        """Atomically verifies and hot-reloads a newer `.acap-tb` TrustBundle from bytes."""
        ctx = self._require_ctx()
        arr, length = _bytes_ptr(bundle_cose)
        out_ptr = self._lib.acap_reload_trust_bundle_bytes(ctx, arr, length)
        return _consume_json_output(self._lib, out_ptr)

    def reload_trust_bundle_from_path(self, path: Union[str, Path]) -> Dict[str, Any]:
        """Atomically verifies and hot-reloads a newer `.acap-tb` TrustBundle from disk."""
        ctx = self._require_ctx()
        out_ptr = self._lib.acap_reload_trust_bundle_from_path(
            ctx, str(Path(path)).encode("utf-8")
        )
        return _consume_json_output(self._lib, out_ptr)

    def reload_license_bytes(self, license_cose: bytes) -> Dict[str, Any]:
        """Atomically verifies and hot-reloads `license.acap` commercial license bytes."""
        ctx = self._require_ctx()
        arr, length = _bytes_ptr(license_cose)
        out_ptr = self._lib.acap_reload_license_bytes(ctx, arr, length)
        return _consume_json_output(self._lib, out_ptr)

    def sign_pdf(
        self,
        pdf_bytes: bytes,
        author_secret_32: bytes,
        mandate_cose: bytes,
        options: Optional[Dict[str, Any]] = None,
    ) -> AcapSignResult:
        """Signs a PDF 100% offline, returning archival PDF + canonical CBOR GenerationRecord."""
        ctx = self._require_ctx()
        if len(author_secret_32) != 32:
            raise AcapError(
                AcapStatusCode.ERR_INVALID_ARG,
                f"author_secret_32 must be exactly 32 bytes (got {len(author_secret_32)})",
            )
        pdf_arr, pdf_len = _bytes_ptr(pdf_bytes)
        sec_arr, _ = _bytes_ptr(author_secret_32)
        mnd_arr, mnd_len = _bytes_ptr(mandate_cose)
        opts_c = json.dumps(options).encode("utf-8") if options is not None else None

        out_ptr = self._lib.acap_sign_pdf(
            ctx, pdf_arr, pdf_len, sec_arr, mnd_arr, mnd_len, opts_c
        )
        if not out_ptr:
            raise AcapError(AcapStatusCode.ERR_INTERNAL, "acap_sign_pdf returned NULL")
        try:
            out = out_ptr.contents
            if out.status_code != AcapStatusCode.OK:
                msg = _read_c_str(out.error_message) or "acap_sign_pdf failed"
                raise AcapError(out.status_code, msg)
            signed_pdf = _read_buffer(out.signed_pdf)
            record_cbor = _read_buffer(out.generation_record_cbor)
            metadata = json.loads(_read_c_str(out.metadata_json))
            return AcapSignResult(
                signed_pdf=signed_pdf,
                generation_record_cbor=record_cbor,
                metadata=metadata,
            )
        finally:
            self._lib.acap_sign_output_free(out_ptr)

    def verify(
        self,
        input_bytes: bytes,
        expected_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Verifies a signed PDF or printed QR image 100% offline (NEVER requires license.acap)."""
        ctx = self._require_ctx()
        arr, length = _bytes_ptr(input_bytes)
        exp_c = (
            json.dumps(expected_context).encode("utf-8")
            if expected_context is not None
            else None
        )
        out_ptr = self._lib.acap_verify(ctx, arr, length, exp_c)
        return _consume_json_output(self._lib, out_ptr)

    def inspect(self, input_bytes: bytes) -> Optional[Dict[str, Any]]:
        """Inspects a signed PDF or printed QR image without cryptographic verification."""
        ctx = self._require_ctx()
        arr, length = _bytes_ptr(input_bytes)
        out_ptr = self._lib.acap_inspect(ctx, arr, length)
        return _consume_json_output(self._lib, out_ptr)

    def stamp_pdf_for_print(
        self,
        signed_pdf_bytes: bytes,
        options: Optional[Dict[str, Any]] = None,
        center_logo_png: Optional[bytes] = None,
    ) -> AcapStampResult:
        """Stamps a derivative print-ready PDF with a Level-H ACAP QR (zero keys, zero license)."""
        ctx = self._require_ctx()
        pdf_arr, pdf_len = _bytes_ptr(signed_pdf_bytes)
        opts_c = json.dumps(options).encode("utf-8") if options is not None else None
        logo_arr, logo_len = _bytes_ptr(center_logo_png)

        out_ptr = self._lib.acap_stamp_pdf_for_print(
            ctx, pdf_arr, pdf_len, opts_c, logo_arr, logo_len
        )
        if not out_ptr:
            raise AcapError(
                AcapStatusCode.ERR_INTERNAL, "acap_stamp_pdf_for_print returned NULL"
            )
        try:
            out = out_ptr.contents
            if out.status_code != AcapStatusCode.OK:
                msg = _read_c_str(out.error_message) or "acap_stamp_pdf_for_print failed"
                raise AcapError(out.status_code, msg)
            stamped_pdf = _read_buffer(out.stamped_pdf)
            qr_png = _read_buffer(out.qr_png)
            metadata = json.loads(_read_c_str(out.metadata_json))
            return AcapStampResult(
                stamped_pdf=stamped_pdf,
                qr_png=qr_png,
                metadata=metadata,
            )
        finally:
            self._lib.acap_stamp_output_free(out_ptr)


def _consume_json_output(lib: ctypes.CDLL, out_ptr: Any) -> Any:
    if not out_ptr:
        raise AcapError(AcapStatusCode.ERR_INTERNAL, "ACAP C-ABI function returned NULL")
    try:
        out = out_ptr.contents
        if out.status_code != AcapStatusCode.OK:
            msg = _read_c_str(out.error_message) or "ACAP operation failed"
            raise AcapError(out.status_code, msg)
        raw_json = _read_c_str(out.json)
        return json.loads(raw_json) if raw_json else None
    finally:
        lib.acap_json_output_free(out_ptr)


__all__ = [
    "AcapClient",
    "AcapError",
    "AcapSignResult",
    "AcapStampResult",
    "AcapStatusCode",
    "StoreBackend",
    "load_acap_library",
]
