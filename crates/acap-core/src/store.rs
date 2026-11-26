//! Append-only content-addressed LAN `GenerationStore` and local `MandateRepository` (v1.3 §3.1, v1.4 §3–4, v1.5 §4).
//!
//! Disk layout of a `GenerationStore`:
//! ```text
//! <store_root>/
//!   ├── sync_state.json
//!   └── records/
//!         └── <sha256[0..2]>/
//!               └── <sha256>.cbor
//! ```
//! All writes use atomic temp-file + rename semantics for lock-free SMB/LAN sharing.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::crypto::{
    from_cbor, inspect_mandate_unverified, sha256, to_deterministic_cbor, verify_mandate,
};
use crate::error::{AcapError, Result};
use crate::model::{
    GenerationRecord, MandatePayload, PrintProjectionPayload, TrustBundlePayload,
};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Synchronization metadata stored in `<store_root>/sync_state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SyncState {
    pub last_sync_at: Option<DateTime<Utc>>,
    pub synced_from: Option<String>,
    pub record_count: usize,
}

/// Summary returned by `GenerationStore::sync_from_lan_dir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    pub pulled_from_lan: usize,
    pub pushed_to_lan: usize,
    pub skipped_invalid: usize,
    pub total_local_records: usize,
    pub synced_at: DateTime<Utc>,
}

/// Result of resolving a printed QR code against the local `GenerationStore` (v1.4 §4.2 4-branch tree).
#[derive(Debug, Clone)]
pub enum StoreResolution {
    /// Branch 1 (`qr.org_id != local_org_id`): document belongs to an external organization.
    ExternalOrganization { issuer_org_id: String },
    /// Branch 2a (`qr.org_id == local_org_id`, found & verified): full audit record reconstructed.
    InternalResolved { record: GenerationRecord },
    /// Branch 2b (`qr.org_id == local_org_id`, found on disk, but hash mismatch or corrupt CBOR!).
    InternalTampered { reason: String },
    /// Branch 3 (`qr.org_id == local_org_id`, absent, `index_timestamp > last_sync` or never synced).
    InternalIndexOutdated {
        index_timestamp: DateTime<Utc>,
        last_sync_at: Option<DateTime<Utc>>,
    },
    /// Branch 4 (`qr.org_id == local_org_id`, absent, `index_timestamp <= last_sync`).
    InternalRecordMissing {
        index_timestamp: DateTime<Utc>,
        last_sync_at: DateTime<Utc>,
    },
}

/// Append-only content-addressed store for generated digital envelopes (`records/<2-hex>/<sha256>.cbor`).
#[derive(Debug, Clone)]
pub struct GenerationStore {
    root: PathBuf,
}

impl GenerationStore {
    /// Opens or initializes a `GenerationStore` rooted at `root`.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("records"))?;
        Ok(Self { root })
    }

    /// Returns the store root directory path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Computes the content-addressed path `records/<2-hex>/<64-hex>.cbor` for an `envelope_sha256`.
    pub fn record_path(&self, envelope_sha256: &[u8; 32]) -> PathBuf {
        let hex_hash = hex::encode(envelope_sha256);
        self.root
            .join("records")
            .join(&hex_hash[0..2])
            .join(format!("{hex_hash}.cbor"))
    }

    /// Path to `sync_state.json`.
    pub fn sync_state_path(&self) -> PathBuf {
        self.root.join("sync_state.json")
    }

    /// Persists an immutable `GenerationRecord` using atomic temp-file write + rename.
    ///
    /// Verifies that `SHA-256(record.attestation_cose) == record.envelope_sha256` prior to writing.
    pub fn put(&self, record: &GenerationRecord) -> Result<PathBuf> {
        let computed = sha256(&record.attestation_cose);
        if computed != record.envelope_sha256 {
            return Err(AcapError::Store(format!(
                "refusing to store record: SHA-256(attestation_cose) {} != envelope_sha256 {}",
                hex::encode(computed),
                hex::encode(record.envelope_sha256)
            )));
        }

        let dest = self.record_path(&record.envelope_sha256);
        if dest.exists() {
            return Ok(dest);
        }

        let cbor_bytes = to_deterministic_cbor(record)?;
        atomic_write_file(&dest, &cbor_bytes)?;
        Ok(dest)
    }

    /// Retrieves a `GenerationRecord` by `envelope_sha256`, returning `Ok(None)` if absent.
    ///
    /// Returns `Err(AcapError::Store(_))` if the file exists but cannot be decoded as valid CBOR.
    pub fn get(&self, envelope_sha256: &[u8; 32]) -> Result<Option<GenerationRecord>> {
        let path = self.record_path(envelope_sha256);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path)?;
        let record: GenerationRecord = from_cbor(&bytes).map_err(|e| {
            AcapError::Store(format!(
                "corrupted generation store record {}: {e}",
                path.display()
            ))
        })?;
        Ok(Some(record))
    }

    /// Checks whether a record file exists for `envelope_sha256`.
    pub fn contains(&self, envelope_sha256: &[u8; 32]) -> bool {
        self.record_path(envelope_sha256).exists()
    }

    /// Reads `sync_state.json` (returns default empty state if not yet created).
    pub fn read_sync_state(&self) -> Result<SyncState> {
        let path = self.sync_state_path();
        if !path.exists() {
            return Ok(SyncState::default());
        }
        let bytes = fs::read(&path)?;
        serde_json::from_slice(&bytes)
            .map_err(|e| AcapError::Store(format!("invalid sync_state.json: {e}")))
    }

    /// Writes `sync_state.json` atomically.
    pub fn write_sync_state(&self, state: &SyncState) -> Result<()> {
        let json = serde_json::to_vec_pretty(state)
            .map_err(|e| AcapError::Store(format!("failed to serialize sync_state.json: {e}")))?;
        atomic_write_file(&self.sync_state_path(), &json)
    }

    /// Updates `last_sync_at` in `sync_state.json` (useful for tests and explicit sync checkpoints).
    pub fn record_sync_timestamp(&self, synced_at: DateTime<Utc>, source: Option<String>) -> Result<()> {
        let record_count = self.list_record_hashes()?.len();
        let state = SyncState {
            last_sync_at: Some(synced_at),
            synced_from: source,
            record_count,
        };
        self.write_sync_state(&state)
    }

    /// Enumerates all valid 32-byte `envelope_sha256` hashes currently stored under `records/`.
    pub fn list_record_hashes(&self) -> Result<Vec<[u8; 32]>> {
        let records_dir = self.root.join("records");
        if !records_dir.exists() {
            return Ok(Vec::new());
        }
        let mut hashes = Vec::new();
        for shard_entry in fs::read_dir(&records_dir)? {
            let shard_entry = shard_entry?;
            let shard_path = shard_entry.path();
            if !shard_path.is_dir() {
                continue;
            }
            for file_entry in fs::read_dir(&shard_path)? {
                let file_entry = file_entry?;
                let path = file_entry.path();
                if !path.is_file() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with('.') || !name.ends_with(".cbor") {
                    continue;
                }
                let hex_part = &name[..name.len() - 5];
                if let Ok(decoded) = hex::decode(hex_part) {
                    if let Ok(arr) = <[u8; 32]>::try_from(decoded) {
                        hashes.push(arr);
                    }
                }
            }
        }
        hashes.sort();
        Ok(hashes)
    }

    /// Performs lock-free bidirectional union synchronization with a shared LAN store directory
    /// (v1.4 §3.2 & v1.5 §4). Every copied record is hash-verified against its content address.
    pub fn sync_from_lan_dir(
        &self,
        lan_dir: impl AsRef<Path>,
        now: DateTime<Utc>,
    ) -> Result<SyncReport> {
        let lan_path = lan_dir.as_ref();
        let lan_store = GenerationStore::open(lan_path)?;

        let local_hashes = self.list_record_hashes()?;
        let lan_hashes = lan_store.list_record_hashes()?;

        let mut pulled_from_lan = 0usize;
        let mut pushed_to_lan = 0usize;
        let mut skipped_invalid = 0usize;

        // Pull missing records from LAN into local replica
        for hash in &lan_hashes {
            if self.contains(hash) {
                continue;
            }
            match lan_store.get(hash) {
                Ok(Some(rec)) if rec.envelope_sha256 == *hash && sha256(&rec.attestation_cose) == *hash => {
                    self.put(&rec)?;
                    pulled_from_lan += 1;
                }
                _ => {
                    skipped_invalid += 1;
                }
            }
        }

        // Push local records missing from LAN into shared LAN store
        for hash in &local_hashes {
            if lan_store.contains(hash) {
                continue;
            }
            match self.get(hash) {
                Ok(Some(rec)) if rec.envelope_sha256 == *hash && sha256(&rec.attestation_cose) == *hash => {
                    lan_store.put(&rec)?;
                    pushed_to_lan += 1;
                }
                _ => {
                    skipped_invalid += 1;
                }
            }
        }

        let total_local_records = self.list_record_hashes()?.len();
        let state = SyncState {
            last_sync_at: Some(now),
            synced_from: Some(lan_path.display().to_string()),
            record_count: total_local_records,
        };
        self.write_sync_state(&state)?;

        Ok(SyncReport {
            pulled_from_lan,
            pushed_to_lan,
            skipped_invalid,
            total_local_records,
            synced_at: now,
        })
    }

    /// Resolves a decoded `PrintProjectionPayload` following the exact 4-branch decision tree
    /// in v1.4 §4.2, including cryptographic hash verification of any retrieved record.
    pub fn resolve_print_projection(
        &self,
        projection: &PrintProjectionPayload,
        local_org_id: Option<&str>,
    ) -> StoreResolution {
        // Branch 1: external organization (or no local org configured)
        match local_org_id {
            Some(local_org) if local_org == projection.org_id => {}
            _ => {
                return StoreResolution::ExternalOrganization {
                    issuer_org_id: projection.org_id.clone(),
                };
            }
        }

        // Internal organization: query content-addressed record by envelope_sha256
        match self.get(&projection.envelope_sha256) {
            Ok(Some(record)) => {
                let computed = sha256(&record.attestation_cose);
                if record.envelope_sha256 != projection.envelope_sha256
                    || computed != projection.envelope_sha256
                {
                    StoreResolution::InternalTampered {
                        reason: format!(
                            "generation_store record hash mismatch: expected {}, computed {}",
                            hex::encode(projection.envelope_sha256),
                            hex::encode(computed)
                        ),
                    }
                } else {
                    StoreResolution::InternalResolved { record }
                }
            }
            Err(e) => StoreResolution::InternalTampered {
                reason: e.to_string(),
            },
            Ok(None) => {
                let last_sync = self.read_sync_state().ok().and_then(|s| s.last_sync_at);
                match last_sync {
                    Some(ts) if projection.index_timestamp <= ts => {
                        StoreResolution::InternalRecordMissing {
                            index_timestamp: projection.index_timestamp,
                            last_sync_at: ts,
                        }
                    }
                    other => StoreResolution::InternalIndexOutdated {
                        index_timestamp: projection.index_timestamp,
                        last_sync_at: other,
                    },
                }
            }
        }
    }
}

/// Local repository of imported `.acap-mnd` corporate mandate files (v1.3 §3.1).
///
/// Stores raw `COSE_Sign1` bytes indexed by `mandate_id` so every verification still checks
/// the organization's `root_signature` against the trusted `TrustBundle`.
#[derive(Debug, Default, Clone)]
pub struct MandateRepository {
    mandates: BTreeMap<String, Vec<u8>>,
}

impl MandateRepository {
    /// Creates an empty in-memory mandate repository.
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads all `*.acap-mnd` files from `dir` (non-recursive). Non-existent directories return
    /// an error; unreadable or malformed individual files return `AcapError::Store`.
    pub fn load_from_dir(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref();
        let mut repo = Self::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let is_mnd = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("acap-mnd"));
            if !is_mnd {
                continue;
            }
            let raw = fs::read(&path)?;
            repo.add_mandate_cose(raw)?;
        }
        Ok(repo)
    }

    /// Registers a raw `.acap-mnd` `COSE_Sign1` blob into the in-memory repository.
    pub fn add_mandate_cose(&mut self, cose_bytes: Vec<u8>) -> Result<String> {
        let preview = inspect_mandate_unverified(&cose_bytes)?;
        let id = preview.mandate_id.clone();
        self.mandates.insert(id.clone(), cose_bytes);
        Ok(id)
    }

    /// Verifies a `.acap-mnd` file against `trust_bundle` and imports it atomically into `dir`.
    pub fn import_verified_mandate(
        &mut self,
        dir: impl AsRef<Path>,
        cose_bytes: &[u8],
        trust_bundle: &TrustBundlePayload,
    ) -> Result<MandatePayload> {
        let (mandate, _) = verify_mandate(cose_bytes, trust_bundle)?;
        let safe_name: String = mandate
            .mandate_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let dest = dir.as_ref().join(format!("{safe_name}.acap-mnd"));
        atomic_write_file(&dest, cose_bytes)?;
        self.mandates
            .insert(mandate.mandate_id.clone(), cose_bytes.to_vec());
        Ok(mandate)
    }

    /// Looks up raw `COSE_Sign1` mandate bytes by `mandate_id`.
    pub fn get_cose(&self, mandate_id: &str) -> Option<&[u8]> {
        self.mandates.get(mandate_id).map(|v| v.as_slice())
    }

    /// Returns the number of cached mandates.
    pub fn len(&self) -> usize {
        self.mandates.len()
    }

    /// Returns `true` if the repository holds no mandates.
    pub fn is_empty(&self) -> bool {
        self.mandates.is_empty()
    }
}

/// Atomically writes `data` to `dest` via sibling temp file + `sync_all` + `rename`.
fn atomic_write_file(dest: &Path, data: &[u8]) -> Result<()> {
    let parent = dest.parent().ok_or_else(|| {
        AcapError::Store(format!("cannot determine parent dir for {}", dest.display()))
    })?;
    fs::create_dir_all(parent)?;

    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("record");
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
    }

    fs::rename(&tmp_path, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        AcapError::Io(e)
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone};

    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("acap_store_test_{}_{}_{}", tag, std::process::id(), seq));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_record(org_id: &str, payload: &[u8], ts: DateTime<Utc>) -> GenerationRecord {
        let attestation_cose = payload.to_vec();
        let envelope_sha256 = sha256(&attestation_cose);
        GenerationRecord {
            envelope_sha256,
            org_id: org_id.to_string(),
            recorded_at: ts,
            mandate_cose: vec![0xd2, 1, 2],
            attestation_cose,
            print_cose: vec![0xd2, 3, 4],
        }
    }

    fn make_projection(org_id: &str, hash: [u8; 32], ts: DateTime<Utc>) -> PrintProjectionPayload {
        PrintProjectionPayload {
            org_id: org_id.into(),
            org_name: "Org".into(),
            author_id: "usr_1".into(),
            author_role: "Dir".into(),
            mandate_id: "mnd_1".into(),
            author_public_key_kid: "org:usr:1".into(),
            issued_at: ts,
            envelope_sha256: hash,
            index_timestamp: ts,
            critical_fields: BTreeMap::new(),
        }
    }

    #[test]
    fn put_get_and_bidirectional_lan_sync() {
        let pc1_dir = temp_test_dir("pc1");
        let lan_dir = temp_test_dir("lan");
        let pc2_dir = temp_test_dir("pc2");

        let pc1 = GenerationStore::open(&pc1_dir).unwrap();
        let lan = GenerationStore::open(&lan_dir).unwrap();
        let pc2 = GenerationStore::open(&pc2_dir).unwrap();

        let t0 = Utc.with_ymd_and_hms(2026, 10, 14, 12, 0, 0).unwrap();
        let rec1 = make_record("org_a", b"att-1", t0);
        let rec2 = make_record("org_a", b"att-2", t0 + Duration::minutes(5));

        let path1 = pc1.put(&rec1).unwrap();
        assert!(path1.exists());
        assert_eq!(pc1.get(&rec1.envelope_sha256).unwrap().unwrap(), rec1);

        lan.put(&rec2).unwrap();

        // Sync PC1 <-> LAN: pulls rec2 and pushes rec1
        let rep1 = pc1.sync_from_lan_dir(&lan_dir, t0 + Duration::minutes(10)).unwrap();
        assert_eq!(rep1.pulled_from_lan, 1);
        assert_eq!(rep1.pushed_to_lan, 1);
        assert_eq!(rep1.total_local_records, 2);

        // Sync PC2 <-> LAN: pulls both rec1 and rec2
        let rep2 = pc2.sync_from_lan_dir(&lan_dir, t0 + Duration::minutes(12)).unwrap();
        assert_eq!(rep2.pulled_from_lan, 2);
        assert_eq!(rep2.pushed_to_lan, 0);
        assert_eq!(pc2.get(&rec1.envelope_sha256).unwrap().unwrap(), rec1);
        assert_eq!(pc2.get(&rec2.envelope_sha256).unwrap().unwrap(), rec2);

        let _ = fs::remove_dir_all(&pc1_dir);
        let _ = fs::remove_dir_all(&lan_dir);
        let _ = fs::remove_dir_all(&pc2_dir);
    }

    #[test]
    fn four_branch_resolution_and_tamper_detection() {
        let dir = temp_test_dir("branches");
        let store = GenerationStore::open(&dir).unwrap();
        let t0 = Utc.with_ymd_and_hms(2026, 10, 14, 12, 0, 0).unwrap();

        let rec = make_record("org_local", b"authentic-att", t0);
        store.put(&rec).unwrap();
        store.record_sync_timestamp(t0 + Duration::minutes(30), None).unwrap();

        // Branch 1: External org
        let ext_proj = make_projection("org_other", rec.envelope_sha256, t0);
        assert!(matches!(
            store.resolve_print_projection(&ext_proj, Some("org_local")),
            StoreResolution::ExternalOrganization { .. }
        ));

        // Branch 2a: Internal resolved
        let int_proj = make_projection("org_local", rec.envelope_sha256, t0);
        assert!(matches!(
            store.resolve_print_projection(&int_proj, Some("org_local")),
            StoreResolution::InternalResolved { .. }
        ));

        // Branch 3: Internal outdated (index_timestamp > last_sync)
        let newer_proj = make_projection(
            "org_local",
            sha256(b"missing-newer"),
            t0 + Duration::hours(2),
        );
        assert!(matches!(
            store.resolve_print_projection(&newer_proj, Some("org_local")),
            StoreResolution::InternalIndexOutdated { .. }
        ));

        // Branch 4: Internal missing (index_timestamp <= last_sync)
        let older_proj = make_projection(
            "org_local",
            sha256(b"missing-older"),
            t0 + Duration::minutes(10),
        );
        assert!(matches!(
            store.resolve_print_projection(&older_proj, Some("org_local")),
            StoreResolution::InternalRecordMissing { .. }
        ));

        // Branch 2b: Tampered store record caught via SHA-256 mismatch
        let mut tampered_rec = rec.clone();
        tampered_rec.attestation_cose = b"evil-modified-att".to_vec();
        let bad_cbor = to_deterministic_cbor(&tampered_rec).unwrap();
        fs::write(store.record_path(&rec.envelope_sha256), bad_cbor).unwrap();
        assert!(matches!(
            store.resolve_print_projection(&int_proj, Some("org_local")),
            StoreResolution::InternalTampered { .. }
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
