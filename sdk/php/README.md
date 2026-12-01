# ACAP PHP SDK (`hangalo/acap-sdk`)

Official **PHP 8.1+** Composer package using PHP's native **`ext-ffi`** extension to call the **AuthorityEnvelope (ACAP)** C-ABI library (`libacap.so` / `acap.dll` / `libacap.dylib`).

## Features

- Zero external PECL/C extensions beyond PHP's built-in `FFI` (`ffi.enable=true` or `ffi.enable=preload`)
- 1:1 C-ABI definitions matching `crates/acap-ffi/include/acap.h`
- Deterministic `acap_*_free` cleanup inside `try / finally` and immediate secret key zeroization (`FFI::memset`)
- Pluggable callback store adapter (`put`, `get`, `last_sync`) for PDO/MySQL/PostgreSQL/S3 ERPs
- Canonical CBOR `bstr` binary string returned directly as `$res['generation_record_cbor']`

## Running the Example

```bash
cargo build --release -p acap-ffi --offline
cargo run --release -p acap-ffi --example gen_test_fixtures --offline -- /tmp/acap_fix
php -d ffi.enable=true sdk/php/examples/erp_invoice_flow.php /tmp/acap_fix target/release/libacap.so
```
