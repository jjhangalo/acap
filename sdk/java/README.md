# ACAP Java SDK (`ao.hangalo:acap-sdk`)

Official **Java 22+ Foreign Function & Memory (FFM) API** binding for the **AuthorityEnvelope (ACAP)** C-ABI library (`libacap.so` / `acap.dll` / `libacap.dylib`).

## Highlights

- **Zero external Maven dependencies** — uses standard `java.lang.foreign` APIs directly.
- Deterministic native resource cleanup via `AutoCloseable` (`try (AcapClient client = ...)`) and automatic zeroization of temporary secret key buffers.
- Pluggable `AcapClient.StoreBackend` interface bridged via FFM upcall stubs for PostgreSQL/Oracle/SQL Server/S3 persistence.
- 1:1 typed `AcapException` status codes matching `crates/acap-ffi/include/acap.h`.

## Compile & Run Live Against `target/release/libacap.so`

```bash
cargo build --release -p acap-ffi --offline
cargo run --release -p acap-ffi --example gen_test_fixtures --offline -- /tmp/acap_fix

mkdir -p /tmp/acap_java_classes
javac --release 22 -d /tmp/acap_java_classes \
  sdk/java/src/main/java/ao/hangalo/acap/*.java \
  sdk/java/examples/ErpInvoiceExample.java

java --enable-native-access=ALL-UNNAMED -cp /tmp/acap_java_classes \
  ErpInvoiceExample /tmp/acap_fix target/release/libacap.so
```
