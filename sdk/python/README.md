# ACAP Python SDK (`acap-sdk`)

Official Python 3.9+ zero-dependency `ctypes` binding for the **AuthorityEnvelope (ACAP)** native C-ABI library (`libacap.so` / `acap.dll` / `libacap.dylib`).

## Features

- 100% offline signing, compact/expanded QR print stamping, inspection, and verification
- Automatic native memory cleanup (`with AcapClient.create(...) as client:`)
- Canonical CBOR `bstr` `generation_record_cbor: bytes` returned directly by `sign_pdf()`
- Pluggable `StoreBackend` protocol (`put_record`, `get_record`, `last_sync_at`) bridged via `CFUNCTYPE` for SQL/S3 ERP persistence
- Atomic hot-reload for `.acap-tb` (with persistent anti-rollback) and `license.acap`
- Typed `AcapError` with `AcapStatusCode` matching `crates/acap-ffi/include/acap.h`

## Quick Start

```python
from pathlib import Path
from acap_sdk import AcapClient

with AcapClient.create(
    distributor_pubkey_32=Path("hangalo.pub").read_bytes(),
    data_dir="./acap_data",
    trust_bundle_cose=Path("trust_bundle.acap-tb").read_bytes(),
    license_cose=Path("license.acap").read_bytes(),
    local_org_id="org_ao_erp_demo",
) as client:
    sign_res = client.sign_pdf(
        pdf_bytes=Path("invoice.pdf").read_bytes(),
        author_secret_32=Path("author.sec").read_bytes(),
        mandate_cose=Path("mandate.acap-mnd").read_bytes(),
        options={"critical_fields": {"invoice": "FT 2026/00142"}},
    )
    stamp_res = client.stamp_pdf_for_print(sign_res.signed_pdf)
    verification = client.verify(stamp_res.qr_png)
    assert verification["is_valid"]
```

## Running the Live E2E Test

```bash
cargo build --release -p acap-ffi --offline
PYTHONDONTWRITEBYTECODE=1 python3 sdk/python/tests/test_sdk_e2e.py
```
