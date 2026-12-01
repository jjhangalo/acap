# ACAP .NET 8.0 SDK (`Hangalo.Acap.Sdk`)

Official **.NET 8.0** source-generated `[LibraryImport("acap")]` P/Invoke SDK for the **AuthorityEnvelope (ACAP)** C-ABI library (`acap.dll` / `libacap.so` / `libacap.dylib`).

## Features

- NativeAOT-compatible `[LibraryImport("acap")]` + `[UnmanagedCallersOnly]` C-ABI bindings matching `crates/acap-ffi/include/acap.h` 1:1
- Deterministic memory management (`IDisposable` + `try / finally` `acap_*_free` calls)
- Pluggable `IAcapStoreBackend` for SQL Server, PostgreSQL, Oracle, or S3 persistence
- Canonical CBOR `bstr` `byte[] GenerationRecordCbor` returned directly by `SignPdf()`
- Typed `AcapException` with `AcapStatusCode`

## Build & Usage

Place `acap.dll` (Windows), `libacap.so` (Linux), or `libacap.dylib` (macOS) alongside your application binary (or on `LD_LIBRARY_PATH` / `PATH`):

```bash
cargo build --release -p acap-ffi --offline
dotnet build sdk/dotnet/Hangalo.Acap.Sdk.csproj -c Release
```
