# ACAP (`AuthorityEnvelope`) — Application Structure Diagrams

> Consolidated architectural diagrams derived from specifications [`v1.0`](../specs/v1.0-especificacao-arquitetura.md) through [`v1.6`](../specs/v1.6-modelo-dual-sdk-templates-qr.md) and aligned with the current Rust/Tauri/SDK workspace.

## Table of Contents

1. [Dual-Product Ecosystem & Workspace Architecture](#1-dual-product-ecosystem--workspace-architecture)
2. [Trust Hierarchy, Offline Provisioning & Licensing Model](#2-trust-hierarchy-offline-provisioning--licensing-model)
3. [Cryptographic Container, Dual-Artifact PDF & QR Wire Format](#3-cryptographic-container-dual-artifact-pdf--qr-wire-format)
4. [End-to-End Signing & Print Export Sequence](#4-end-to-end-signing--print-export-sequence)
5. [Verification & Printed-Document Index Resolution](#5-verification--printed-document-index-resolution)
6. [Storage Topology, LAN Replication, Governance & Security Boundaries](#6-storage-topology-lan-replication-governance--security-boundaries)

---

## 1. Dual-Product Ecosystem & Workspace Architecture

The platform is built around a single pure-Rust cryptographic and compliance core (`acap-core`) that powers two commercial products (**ACAP Desktop** and **ACAP SDK**) plus the **ACAP CLI**, guaranteeing 100% binary interoperability across all surfaces.

```mermaid
flowchart TB
    subgraph Core["acap-core (Pure Rust Cryptographic & Compliance Engine)"]
        direction TB
        subgraph L1["Layer 1: Format Adapters & Optical Transport"]
            pdf["pdf.rs - PDF Incremental Update, Exhaustive Coverage, Anti-Polyglot, Print Stamping"]
            qr["qr.rs - AC1: Base45/zlib QR Level H, Crockford Base32, Pre-Flight Guard, AGT Collision"]
        end
        subgraph L2["Layer 2: Envelope & Wire Cryptography"]
            jumbf["jumbf.rs - ISO/IEC 19566-5 JUMBF Superbox (jumb / jumd / cbor)"]
            crypto["crypto.rs - Deterministic CBOR (RFC 8949), COSE_Sign1 Ed25519 (-8), Zeroize"]
            model["model.rs - Mandate, Attestation, PrintProjection (Keys 1..10), VerificationResult"]
        end
        subgraph L3["Layer 3: Compliance, Governance & State"]
            compliance["compliance.rs - 5-Check Aggregate Verifier, Staleness Tiers, Non-Retroactive Revocation"]
            store["store.rs - Content-Addressed GenerationStore, TrustFloorStore, LAN Sync"]
            clock["clock.rs - ClockProvider Trait, +/-300s Drift Guard"]
            license["license.rs - license.acap COSE_Sign1 Validator (Asymmetric Degradation)"]
            template["template.rs - DocumentTemplate (.acap-tpl) & CompanyProfile"]
            sdkctx["sdk_context.rs - AcapSdkContext (Lock-Free ArcSwap Hot-Reload)"]
        end
    end

    subgraph Desktop["Product 1: ACAP Desktop (Corporate Workstation App)"]
        direction TB
        ui["acap-desktop/ui - TypeScript + Vite GUI (Sign, Verify, Webcam/Scan, QR Drag-and-Drop, Template Builder)"]
        tauri["acap-desktop/src-tauri - Tauri v2 Native Shell & IPC Commands"]
        dcore["acap-desktop-core - Encrypted Key Vault (vault.rs) & Desktop Service (service.rs)"]
        osclock["Privileged OS Temporal Service - WM_TIMECHANGE / timerfd_create, Monotonic Clock, ACL Snapshot, Optional TPM 2.0"]
        ui --> tauri --> dcore
        osclock -. "Clock Integrity" .-> dcore
    end

    subgraph SDK["Product 2: ACAP SDK (Third-Party Server / ERP Integration)"]
        direction TB
        ffi["acap-ffi - Stable C-ABI (acap.dll / libacap.so / libacap.dylib + acap.h)"]
        subgraph Bindings["Tier-1 Official Language Bindings"]
            b_node["Node.js / TypeScript (@hangalo/acap-sdk - N-API)"]
            b_py["Python (acap-sdk - abi3 / cffi)"]
            b_net["C# / .NET (Hangalo.Acap.Sdk - LibraryImport)"]
            b_java["Java / Kotlin (ao.hangalo:acap-sdk - JNI / FFM)"]
            b_php["PHP (hangalo/acap-sdk - Native FFI)"]
        end
        erp["Host Systems - ERPs (e.g. DS Facto), Invoicing, Backends, Docker/K8s"]
        erp --> Bindings --> ffi
    end

    subgraph CLI["CLI & Provisioning Tooling"]
        cli["acap-cli - Offline Provisioning (.acap-tb, .acap-mnd), Sign, Verify, Stamp, LAN Sync"]
    end

    dcore --> Core
    ffi --> Core
    cli --> Core
```

---

## 2. Trust Hierarchy, Offline Provisioning & Licensing Model

ACAP replaces traditional PKI/X.509 and online OCSP/CRL checks with an offline-first trust model rooted in human vetting by the distributor (**Hangalo Tecnologias**) and short-lived corporate mandates issued by each client organization.

```mermaid
flowchart TD
    subgraph Distributor["Hangalo Tecnologias (Root of Trust)"]
        hkey["Distributor Root Key (hangalo.sec / pinned hangalo.pub)"]
        vetting["Human Onboarding & Vetting (Uniqueness of org_id, org_name, tax_id)"]
        vetting --> hkey
    end

    subgraph Artifacts["Distributor-Signed Artifacts (COSE_Sign1 EdDSA / -8)"]
        tb[".acap-tb (TrustBundle) - sequence, issued_at, org_root_pubkeys, pre_registered_author_keys, revoked_kids, revoked_mandate_ids"]
        lic["license.acap (SDK Only) - license_mode, allowed_org_ids, tier, features, expires_at"]
    end

    hkey -- "Signs global neutral directory" --> tb
    hkey -- "Signs commercial license" --> lic

    subgraph ClientHQ["Client Organization HQ"]
        orgkey["Organization Root Key (org_root_key)"]
        mnd[".acap-mnd (Mandate) - mandate_id, org_id, author_id, author_public_key_kid, role, issued_at..expires_at, scope"]
        orgkey -- "Signs short-lived or service mandates" --> mnd
    end

    subgraph Author["Author / System Service"]
        akey["Author Private Key (Ed25519 32B, zeroized after sign)"]
        doc["Signed Document - attestation_cose + print_cose"]
        akey -- "Signs document + print projection" --> doc
    end

    subgraph DesktopDist["Desktop Distribution (100% Offline)"]
        hq_inst["HQ Assisted Reinstall by Hangalo Technician"]
        branch_it["Authorized Client IT Propagates Signed .acap-tb via USB / Internal LAN"]
        branch_pc["Provincial Branch Workstations (Local Signature + trust_floor.json Anti-Rollback)"]
        hq_inst --> branch_it --> branch_pc
    end

    subgraph SdkDist["SDK Distribution (Zero Network in Critical Path)"]
        chan_a["Channel A: Local File Upload / Volume Mount (Air-Gapped)"]
        chan_b["Channel B: Async Background HTTPS Pull (TLS 1.3)"]
        hotreload["AcapSdkContext: Verify vs hangalo.pub + trust_floor.json -> Atomic ArcSwap Hot-Reload"]
        chan_a --> hotreload
        chan_b --> hotreload
    end

    tb --> DesktopDist
    tb --> SdkDist
    lic --> hotreload
    mnd --> Author
```

### Asymmetric Degradation Policy (`v1.0 §4.3`, `v1.5 §5.2`, `v1.5 §6.1.3`, `v1.6 §3.3`)

| Condition | `sign()` | `verify()` / `inspect()` | `export_print_code()` / `stamp_pdf_for_print()` |
|---|---|---|---|
| `TrustBundle` age `0..=30d` (`FRESH`) | Allowed | Allowed (`stale: false`) | Allowed |
| `TrustBundle` age `31..=45d` (`SHORT_NOTICE`) | Allowed with routine notice | Allowed (`stale: false`) | Allowed |
| `TrustBundle` age `46..=365d` (`MEDIUM_STALE`) | Allowed with reinforced warning | Allowed (`stale: true`) | Allowed |
| `TrustBundle` age `> 365d` (`EXPIRED_FOR_SIGN`) | **Blocked** (`TrustBundleExpiredForSigning`) | **Always allowed** (`stale: true`) | **Always allowed** |
| `TrustBundle` rollback (`seq < floor` or `issued_at < floor`) | **Blocked** (`TrustBundleRollbackRejected`) | **Blocked** (`TrustBundleRollbackRejected`) | N/A |
| `license.acap` missing / invalid / expired (SDK only) | **Blocked** (`License*` error) | **Always allowed** | **Always allowed** |

---

## 3. Cryptographic Container, Dual-Artifact PDF & QR Wire Format

To satisfy both exhaustive PDF byte coverage (preventing *Shadow Attacks*) and visual QR stamping without requiring a private key at print time, ACAP separates the archival signed PDF from the derived print PDF and breaks the `envelope_sha256` hash cycle via three sibling `COSE_Sign1` objects inside a JUMBF superbox.

```mermaid
flowchart LR
    subgraph Artifact1["Artifact 1: Archival Digital PDF (.signed.pdf)"]
        direction TB
        r0["Region 0: Original PDF Bytes (Starts strictly at offset 0 with %PDF-1./2.)"]
        subgraph JUMBF["JUMBF Superbox (jumb) in Indirect EmbeddedFile Stream"]
            jumd["Description Box (jumd): ACAP UUID + 'acap.authority_envelope'"]
            subgraph CBORBox["CBOR Content Box (cbor): 3 Sibling COSE_Sign1 (alg = EdDSA / -8)"]
                c0["[0] mandate_cose - Signed by org_root_pubkey"]
                c1["[1] attestation_cose - Signed by author_private_key (coverage_index, content_hash, context_claims)"]
                c2["[2] print_cose - Signed by author_private_key (CBOR map keys 1..10, critical_fields <= 256 B)"]
            end
        end
        r1["Region 1: Incremental xref, trailer (/Prev, /ACAPEnvelope), startxref, PDF EOF (0 trailing bytes)"]
        r0 --> JUMBF --> r1
        c1 -- "envelope_sha256 = SHA-256(attestation_cose) [bstr 32B]" --> c2
    end

    subgraph PrintPipeline["Pure Extraction Pipeline (Zero Private Keys, Gated by include_visible_qr)"]
        direction TB
        extract["export_print_code() - Extracts print_cose + envelope_sha256"]
        encode["zlib (RFC 1950) -> Base45 (RFC 9285) -> Prefix 'AC1:'"]
        short["Crockford Base32 of first 40 bits of envelope_sha256 -> ACAP-XXXX-XXXX"]
        guard["Pre-Flight Optical Readability Guard - d_mod >= 0.28 mm, Logo <= 16% area, 300 DPI sim + rqrr round-trip"]
        agt["AGT Coexistence Guard - detect_existing_page_qrs(), >= 4.0 mm isolation, never modifies AGT QR"]
        extract --> encode --> guard
        extract --> short --> guard
        guard --> agt
    end

    subgraph Artifact2["Artifact 2: Derived Print Output"]
        printpdf[".print.pdf - Compact QR (~20-25 mm, Level H ~30%) + Optional Center Logo + ACAP-XXXX-XXXX"]
        qrpng[".qr.png - Standalone High-Contrast QR Image"]
    end

    c2 --> extract
    agt --> printpdf
    agt --> qrpng
```

---

## 4. End-to-End Signing & Print Export Sequence

Shows the exact non-circular signing order (`v1.5 §1.3`), memory hygiene (`zeroize`), atomic `GenerationStore` recording, and optional print-copy stamping (`v1.6 §6.2`).

```mermaid
sequenceDiagram
    autonumber
    actor Caller as Operator (Desktop) / ERP (SDK)
    participant App as Desktop Service / AcapSdkContext
    participant Core as acap-core (sign / stamp)
    participant Guard as ClockProvider & TrustFloor
    participant Store as GenerationStore (FS / SQL / S3)

    Caller->>App: Request sign(pdf_bytes, mandate, critical_fields, context_claims, include_visible_qr)
    App->>Guard: Validate clock (+/-300s), TrustBundle age (<=365d), anti-rollback (trust_floor.json)
    Guard-->>App: ClockStatus::Ok + Verified TrustBundle
    Note over App: SDK validates license.acap (org_id, expires_at, features); Desktop decrypts author_private_key from local vault

    App->>Core: sign(pdf_bytes, author_private_key, mandate, ...)
    Core->>Core: Anti-polyglot check (%PDF- at offset 0) & critical_fields <= 256 B CBOR
    Core->>Core: Mirror signed_at -> print_projection.issued_at & capture_device_uuid -> critical_fields
    Core->>Core: Fixed-point loop to stabilize PDF incremental offsets (Region 0 & Region 1)
    Core->>Core: Compute content_hash = SHA-256(Region 0 || Region 1)
    Core->>Core: Sign attestation_cose (COSE_Sign1 Ed25519)
    Core->>Core: Compute envelope_sha256 = SHA-256(attestation_cose)
    Core->>Core: Sign print_cose (COSE_Sign1 Ed25519 with CBOR keys 1..10)
    Core->>Core: Pack JUMBF [mandate_cose, attestation_cose, print_cose] into PDF incremental update
    Core->>Core: Zeroize author_private_key from memory
    Core-->>App: SignOutput { signed_pdf, envelope_sha256, generation_record_cbor (bstr) }

    App->>Store: put_record(envelope_sha256, generation_record_cbor) [Atomic temp + rename or ACID SQL]
    Store-->>App: Persisted

    alt include_visible_qr == true
        App->>Core: stamp_pdf_for_print(signed_pdf, qr_placement, qr_visual_style)
        Core->>Core: Extract print_cose (zero private keys)
        Core->>Core: Run Pre-Flight Optical Readability Guard (d_mod >= 0.28 mm + rqrr 300 DPI sim)
        Core->>Core: Run detect_existing_page_qrs() anti-collision check (AGT QR protected)
        Core-->>App: Derived .print.pdf (+ optional .qr.png)
    else include_visible_qr == false (Default)
        Note over App: Only intact .signed.pdf is emitted (print copy can be exported later without keys)
    end

    App-->>Caller: Return archival .signed.pdf (+ optional .print.pdf) & generation_record_cbor
```

---

## 5. Verification & Printed-Document Index Resolution

Verification never depends on a single signal and is **never blocked** by `TrustBundle` staleness (`> 365d`) or expired SDK licenses (only active `TrustBundle` rollbacks are rejected). For printed documents, a 4-branch decision tree resolves audit depth against the local/LAN `GenerationStore`.

```mermaid
flowchart TD
    input["verify(input, trust_bundle, expected_context)"]
    tbcheck["Authenticate TrustBundle vs hangalo.pub + Check trust_floor.json"]
    rollback{"Rollback Detected? (seq < floor or issued_at < floor)"}
    err_rb["Reject: TrustBundleRollbackRejected"]

    input --> tbcheck --> rollback
    rollback -- "Yes" --> err_rb
    rollback -- "No (Includes stale >365d)" --> branch{"Input Origin"}

    subgraph DigitalPath["Digital Flow (origin: digital_file)"]
        d_parse["Anti-Polyglot Format Check + Extract JUMBF [mandate, attestation, print]"]
        d_cov["Exhaustive Coverage Check: Region 0 + JUMBF + Region 1 == EOF (0 extra bytes)"]
        d_hash["Recompute SHA-256(Region 0 || Region 1) == document.content_hash"]
        d_parse --> d_cov --> d_hash
    end

    subgraph PrintPath["Printed Flow (origin: printed_scan)"]
        p_scan["Scan Image via rqrr (Ignore non-'AC1:' QRs such as AGT) / Phase 2 Invisible Decoder"]
        p_dec["Strip 'AC1:' -> Base45 Decode -> zlib Decompress (Limit <= 8192 B anti-bomb)"]
        p_cose["Verify print_cose Ed25519 (alg = -8) BEFORE CBOR Parsing (No re-serialization)"]
        p_org{"qr.org_id == local.org_id?"}
        p_ext["Branch 1: External Org - Ignore local store, index_resolved = false, advise contacting issuer"]
        p_lookup{"envelope_sha256 in GenerationStore?"}
        p_verify_rec{"SHA-256(rec.attestation_cose) == qr.envelope_sha256 & Cross-Check mandate/kid"}
        p_ok["Branch 2: Internal Complete Audit - index_resolved = true, Full Envelope Reconstructed"]
        p_tamper["StoreResolution::InternalTampered - Flag local store tampering"]
        p_ts{"qr.index_timestamp > last_sync_at?"}
        p_stale["Branch 3: Local Index Outdated - index_resolved = false, Advisory: Sync LAN"]
        p_miss["Branch 4: Record Missing - index_resolved = false, Advisory: Missing in Company Index"]

        p_scan --> p_dec --> p_cose --> p_org
        p_org -- "No" --> p_ext
        p_org -- "Yes" --> p_lookup
        p_lookup -- "Found" --> p_verify_rec
        p_verify_rec -- "Match" --> p_ok
        p_verify_rec -- "Mismatch" --> p_tamper
        p_lookup -- "Missing" --> p_ts
        p_ts -- "Yes" --> p_stale
        p_ts -- "No" --> p_miss
    end

    branch -- "Digital PDF" --> DigitalPath
    branch -- "Captured Image / Scan" --> PrintPath

    subgraph Compliance["5-Check Aggregate Compliance Engine"]
        chk1["1. integrity (hash + coverage_exhaustive)"]
        chk2["2. author_signature (resolved via kid in TrustBundle, never embedded raw keys)"]
        chk3["3. corporate_authority (org_root_pubkey in TrustBundle -> Mandate root_signature)"]
        chk4["4. mandate_compliance (signed_at in issued_at..expires_at, non-retroactive signed_at < revoked_at, context_divergences)"]
        chk5["5. format_consistency (declared == detected)"]
    end

    d_hash --> Compliance
    p_ext --> Compliance
    p_ok --> Compliance
    p_tamper --> Compliance
    p_stale --> Compliance
    p_miss --> Compliance

    result["VerificationResult: status, is_valid, source (index_resolved, decode_confidence), checks, trust_data (age_days, stale, staleness_tier), advisories, audit_trail"]
    Compliance --> result
    result -. "Printed Scan: Visual Human Confirmation of critical_fields vs Paper (Anti-Transplant)" .-> human["Human Verifier"]
```

---

## 6. Storage Topology, LAN Replication, Governance & Security Boundaries

Illustrates how persistent state is partitioned so that distributor `.acap-tb` updates never touch client historical records, templates, or company profiles, and how Desktop vs. SDK storage and governance models differ.

```mermaid
flowchart TB
    subgraph ClientStorage["Client Persistent Directory (<store_dir>) - Preserved Across Reinstallations"]
        direction TB
        rec["records/<2-hex>/<sha256>.cbor - Append-Only Content-Addressed GenerationRecords (bstr CBOR, Zero Keys, Zero PDF Bytes)"]
        tpl["templates/<template_id>.acap-tpl - Shared Document Templates (Typed critical_fields <= 256 B, QR Placement/Style)"]
        prof["profile/company_profile.json - Operational/Visual Profile (trade_name, branch, contacts, center_logo <= 32 KiB)"]
        floor["trust_floor.json - Monotonic Anti-Rollback Floor (max_sequence, max_issued_at)"]
        sync["sync_state.json - Workstation-Local last_sync_at UTC"]
    end

    subgraph DesktopTopology["ACAP Desktop LAN & Offline Topology"]
        direction LR
        pc1["Workstation A (Local Encrypted Replica + Key Vault)"]
        lan["Shared LAN Directory (SMB / CIFS - Lock-Free Atomic Temp + Rename)"]
        pc2["Workstation B (Local Encrypted Replica + MandateRepo)"]
        usb["USB / External Drive (Isolated Single-PC Backup & Branch .acap-tpl Export)"]
        pc1 <-->|"Bidirectional Idempotent Union Sync"| lan
        pc2 <-->|"Bidirectional Idempotent Union Sync"| lan
        pc1 -. "Isolated PC / Branch Transfer" .-> usb
    end

    subgraph SdkTopology["ACAP SDK Server Storage Topology"]
        direction LR
        sdk_mem["AcapSdkContext Memory (ArcSwap TrustBundle + License)"]
        sdk_disk["<sdk_data_dir>/trust/ (current.acap-tb + trust_floor.json)"]
        sdk_backend["Pluggable GenerationStoreBackend (Default FsGenerationStore OR SQL/S3 Callbacks)"]
        sdk_disk --> sdk_mem
        sdk_mem --> sdk_backend
    end

    subgraph SecurityBoundaries["GUI Role & Identity Security Boundaries (Desktop)"]
        direction TB
        ro_legal["Read-Only Legal Identity (From .acap-tb): org_id, org_name, tax_id, org_root_pubkey"]
        admin_only["Company Administrator Only: Edit CompanyProfile, Create/Edit .acap-tpl, Publish to LAN"]
        operator["Common Operator: Select Existing .acap-tpl, Fill critical_fields, Sign & Verify"]
        ro_legal -. "Always Displayed as Primary Authority" .-> operator
        admin_only --> prof
        admin_only --> tpl
    end

    DesktopTopology --> ClientStorage
```
