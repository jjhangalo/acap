# ACAP Node.js / TypeScript SDK (`@hangalo/acap-sdk`)

Official zero-dependency **N-API (v8)** + strict **TypeScript** binding for the **AuthorityEnvelope (ACAP)** C-ABI library (`libacap.so` / `acap.dll` / `libacap.dylib`).

## Features

- Native Node-API C addon (`native/acap_napi.c`) with ABI stability across Node 18 / 20 / 22+
- Strict TypeScript definitions (`src/index.ts`) with `Uint8Array` binary buffers (`generationRecordCbor`, `signedPdf`, `stampedPdf`, `qrPng`)
- Pluggable JS `StoreBackend` (`putRecord`, `getRecord`, `lastSyncAt`) bridged cleanly into `AcapStoreCallbacks`
- Typed `AcapError` with `statusCode: AcapStatusCode`

## Build & Run Live Against `target/release/libacap.so`

```bash
cargo build --release -p acap-ffi --offline
cargo run --release -p acap-ffi --example gen_test_fixtures --offline -- /tmp/acap_fix

# Compile zero-dep N-API addon directly with gcc (or run `npm run build:native` with node-gyp):
NODE_INC=$(dirname "$(find /usr/include ~/.cache/node-gyp -name node_api.h 2>/dev/null | head -n1)")
gcc -shared -fPIC -O2 -Wall -Wextra -Werror -DNAPI_VERSION=8 \
  -I"$NODE_INC" -Icrates/acap-ffi/include \
  sdk/node/native/acap_napi.c \
  -L"$(pwd)/target/release" -lacap -Wl,-rpath,"$(pwd)/target/release" \
  -o /tmp/acap_napi.node

ACAP_NAPI_ADDON=/tmp/acap_napi.node node sdk/node/examples/erp_invoice_flow.mjs /tmp/acap_fix
```
