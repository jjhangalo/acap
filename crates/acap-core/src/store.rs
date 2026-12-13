//! Append-only content-addressed LAN `GenerationStore`, pluggable `GenerationStoreBackend`,
//! persistent `TrustFloorStore`, and local `MandateRepository` (v1.3 §3.1, v1.4 §3–4, v1.5 §4 & §6,
//! v1.6 §4.3 & §9.3).
//!
//! Disk layout of a `GenerationStore`:
//! ```text
//! <store_root>/
//!   ├── sync_state.json
//!   ├── trust_floor.json
//!   ├── records/
//!   │     └── <sha256[0..2]>/
//!   │           └── <sha256>.cbor
//!   ├── templates/
//!   │     └── <template_id>.acap-tpl
//!   └── profile/
//!         └── company_profile.json
//! ```
//! All writes use atomic temp-file + rename semantics for lock-free SMB/LAN sharing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::crypto::{
    from_cbor, inspect_mandate_unverified, sha256, to_deterministic_cbor, verify_mandate,
};
use crate::error::{AcapError, Result};
use crate::model::{
    GenerationRecord, MandatePayload, PrintProjectionPayload, TrustBundlePayload,
};
use crate::template::{CompanyProfile, DocumentTemplate};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Synchronization metadata stored in `<store_root>/sync_state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SyncState {
    pub last_sync_at: Option<DateTime<Utc>>,
    pub synced_from: Option<String>,
    pub record_count: usize,
}

/// Summary returned by `GenerationStore::sync_from_lan_dir` and
/// `GenerationStore::sync_workspace_from_lan_dir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    pub pulled_from_lan: usize,
    pub pushed_to_lan: usize,
    pub skipped_invalid: usize,
    pub total_local_records: usize,
    pub synced_at: DateTime<Utc>,
    #[serde(default)]
    pub templates_pulled: usize,
    #[serde(default)]
    pub templates_pushed: usize,
    #[serde(default)]
    pub profile_updated: bool,
}

/// Pluggable persistence backend for `GenerationRecord` CBOR blobs (v1.6 §4.3).
///
/// Enables ERPs and clustered server deployments to back the ACAP generation index with
/// PostgreSQL, MySQL, SQL Server, Oracle, or S3/MinIO while preserving identical `SHA-256`
/// tamper detection and 4-branch QR verification resolution.
pub trait GenerationStoreBackend: Send + Sync {
    /// Persists canonical deterministic CBOR bytes for `envelope_sha256`.
    fn put_record(&self, envelope_sha256: &[u8; 32], record_cbor: &[u8]) -> Result<()>;

    /// Retrieves canonical CBOR bytes for `envelope_sha256`, or `Ok(None)` if absent.
    fn get_record(&self, envelope_sha256: &[u8; 32]) -> Result<Option<Vec<u8>>>;

    /// Returns the last synchronization UTC timestamp for this store (if available).
    fn last_sync_at(&self) -> Result<Option<DateTime<Utc>>>;
}

/// Result of resolving a printed QR code against a `GenerationStore` or custom
/// [`GenerationStoreBackend`] (v1.4 §4.2 4-branch tree).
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

/// Resolves a decoded [`PrintProjectionPayload`] against any pluggable [`GenerationStoreBackend`]
/// following the exact v1.4 §4.2 4-branch decision tree and v1.6 §4.3 `SHA-256` tamper protection.
pub fn resolve_print_projection_from_backend(
    backend: &dyn GenerationStoreBackend,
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

    // Internal organization: query record CBOR by envelope_sha256
    match backend.get_record(&projection.envelope_sha256) {
        Ok(Some(cbor_bytes)) => match from_cbor::<GenerationRecord>(&cbor_bytes) {
            Ok(record) => {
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
                reason: format!("corrupted generation store record CBOR: {e}"),
            },
        },
        Err(e) => StoreResolution::InternalTampered {
            reason: e.to_string(),
        },
        Ok(None) => {
            let last_sync = backend.last_sync_at().ok().flatten();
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

    /// Returns a [`TrustFloorStore`] backed by `<store_root>/trust_floor.json`.
    pub fn trust_floor_store(&self) -> TrustFloorStore {
        TrustFloorStore::new(&self.root)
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

    /// Returns the `<store_root>/templates` directory path (v1.6 §9.3).
    pub fn templates_dir(&self) -> PathBuf {
        self.root.join("templates")
    }

    /// Computes `<store_root>/templates/<safe_id>.acap-tpl` for a template identifier.
    pub fn template_path(&self, id: &str) -> PathBuf {
        let safe = sanitize_template_id(id);
        self.templates_dir().join(format!("{safe}.acap-tpl"))
    }

    /// Returns the `<store_root>/profile/company_profile.json` path (v1.6 §9.3).
    pub fn profile_path(&self) -> PathBuf {
        self.root.join("profile").join("company_profile.json")
    }

    /// Validates and atomically saves a [`DocumentTemplate`] under
    /// `<store_root>/templates/<safe_id>.acap-tpl` (v1.6 §9.3).
    pub fn save_template(&self, tpl: &DocumentTemplate) -> Result<PathBuf> {
        let logo_png = self
            .load_company_profile()
            .ok()
            .flatten()
            .filter(|p| p.org_id == tpl.org_id)
            .and_then(|p| p.center_logo_png_bytes().ok().flatten());
        let _ = tpl.validate(logo_png.as_deref())?;

        let safe = sanitize_template_id(&tpl.template_id);
        if safe.is_empty() {
            return Err(AcapError::TemplateValidation(
                "template_id must contain valid filename characters".into(),
            ));
        }
        let dest = self.templates_dir().join(format!("{safe}.acap-tpl"));
        let json = serde_json::to_vec_pretty(tpl)
            .map_err(|e| AcapError::Store(format!("failed to serialize template JSON: {e}")))?;
        atomic_write_file(&dest, &json)?;
        Ok(dest)
    }

    /// Loads a [`DocumentTemplate`] by `template_id` from `<store_root>/templates/`, returning
    /// `Ok(None)` if not found.
    pub fn load_template(&self, id: &str) -> Result<Option<DocumentTemplate>> {
        if id.trim().is_empty() {
            return Ok(None);
        }
        let path = self.template_path(id);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path)?;
        let tpl: DocumentTemplate = serde_json::from_slice(&bytes).map_err(|e| {
            AcapError::Store(format!(
                "corrupted template file {}: {e}",
                path.display()
            ))
        })?;
        if tpl.template_id != id {
            return Err(AcapError::Store(format!(
                "template file {} contains mismatched template_id '{}' (expected '{id}')",
                path.display(),
                tpl.template_id
            )));
        }
        Ok(Some(tpl))
    }

    /// Lists all valid `*.acap-tpl` templates stored in `<store_root>/templates/`, sorted by
    /// `template_id`.
    pub fn list_templates(&self) -> Result<Vec<DocumentTemplate>> {
        let dir = self.templates_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut templates = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !name.ends_with(".acap-tpl") {
                continue;
            }
            let bytes = fs::read(&path)?;
            let tpl: DocumentTemplate = serde_json::from_slice(&bytes).map_err(|e| {
                AcapError::Store(format!(
                    "corrupted template file {}: {e}",
                    path.display()
                ))
            })?;
            templates.push(tpl);
        }
        templates.sort_by(|a, b| a.template_id.cmp(&b.template_id));
        Ok(templates)
    }

    /// Validates and atomically persists [`CompanyProfile`] to
    /// `<store_root>/profile/company_profile.json` (v1.6 §8.2 & §9.3).
    pub fn save_company_profile(&self, profile: &CompanyProfile) -> Result<PathBuf> {
        profile.validate()?;
        let dest = self.profile_path();
        let json = serde_json::to_vec_pretty(profile).map_err(|e| {
            AcapError::Store(format!("failed to serialize company_profile.json: {e}"))
        })?;
        atomic_write_file(&dest, &json)?;
        Ok(dest)
    }

    /// Loads `<store_root>/profile/company_profile.json`, returning `Ok(None)` if absent.
    pub fn load_company_profile(&self) -> Result<Option<CompanyProfile>> {
        let path = self.profile_path();
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path)?;
        let profile: CompanyProfile = serde_json::from_slice(&bytes).map_err(|e| {
            AcapError::Store(format!(
                "corrupted company_profile.json at {}: {e}",
                path.display()
            ))
        })?;
        Ok(Some(profile))
    }

    /// Performs lock-free bidirectional union synchronization of `records/` with a shared LAN
    /// store directory (v1.4 §3.2 & v1.5 §4). Every copied record is hash-verified against its
    /// content address.
    pub fn sync_from_lan_dir(
        &self,
        lan_dir: impl AsRef<Path>,
        now: DateTime<Utc>,
    ) -> Result<SyncReport> {
        let lan_path = lan_dir.as_ref();
        let lan_store = GenerationStore::open(lan_path)?;
        let (pulled_from_lan, pushed_to_lan, skipped_invalid) =
            self.sync_records_with_lan(&lan_store)?;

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
            templates_pulled: 0,
            templates_pushed: 0,
            profile_updated: false,
        })
    }

    /// Performs lock-free bidirectional synchronization of `records/`, `templates/*.acap-tpl`,
    /// and `profile/company_profile.json` with a shared LAN directory (v1.6 §9.3).
    ///
    /// Reconciliation rules for templates and `company_profile.json`:
    /// - Rejects any file whose `org_id` does not match `local_org_id` (when set) or that fails
    ///   schema / Pre-Flight validation, incrementing `skipped_invalid`.
    /// - Reconciles differing valid versions deterministically by max `updated_at` UTC with
    ///   lexicographic `SHA-256` tie-breaker on the file bytes.
    pub fn sync_workspace_from_lan_dir(
        &self,
        lan_dir: impl AsRef<Path>,
        local_org_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<SyncReport> {
        let lan_path = lan_dir.as_ref();
        let lan_store = GenerationStore::open(lan_path)?;
        let (pulled_from_lan, pushed_to_lan, mut skipped_invalid) =
            self.sync_records_with_lan(&lan_store)?;

        // 1. Reconcile profile/company_profile.json first so any updated center logo is active
        //    for template Pre-Flight validation.
        let local_prof = read_validated_profile(&self.profile_path(), local_org_id, &mut skipped_invalid);
        let lan_prof =
            read_validated_profile(&lan_store.profile_path(), local_org_id, &mut skipped_invalid);

        let mut profile_updated = false;
        let active_profile: Option<CompanyProfile> = match (local_prof, lan_prof) {
            (None, None) => None,
            (Some((local_bytes, local_p)), None) => {
                atomic_write_file(&lan_store.profile_path(), &local_bytes)?;
                Some(local_p)
            }
            (None, Some((lan_bytes, lan_p))) => {
                atomic_write_file(&self.profile_path(), &lan_bytes)?;
                profile_updated = true;
                Some(lan_p)
            }
            (Some((local_bytes, local_p)), Some((lan_bytes, lan_p))) => {
                if local_bytes == lan_bytes {
                    Some(local_p)
                } else {
                    let local_rank = (local_p.updated_at, sha256(&local_bytes));
                    let lan_rank = (lan_p.updated_at, sha256(&lan_bytes));
                    if lan_rank > local_rank {
                        atomic_write_file(&self.profile_path(), &lan_bytes)?;
                        profile_updated = true;
                        Some(lan_p)
                    } else {
                        atomic_write_file(&lan_store.profile_path(), &local_bytes)?;
                        Some(local_p)
                    }
                }
            }
        };

        let active_logo_png = active_profile
            .as_ref()
            .and_then(|p| p.center_logo_png_bytes().ok().flatten());

        // 2. Reconcile templates/*.acap-tpl deterministically by (updated_at, sha256(bytes)).
        let local_templates = read_validated_templates(
            &self.templates_dir(),
            local_org_id,
            active_logo_png.as_deref(),
            &mut skipped_invalid,
        )?;
        let lan_templates = read_validated_templates(
            &lan_store.templates_dir(),
            local_org_id,
            active_logo_png.as_deref(),
            &mut skipped_invalid,
        )?;

        let mut all_ids: BTreeSet<String> = BTreeSet::new();
        all_ids.extend(local_templates.keys().cloned());
        all_ids.extend(lan_templates.keys().cloned());

        let mut templates_pulled = 0usize;
        let mut templates_pushed = 0usize;

        for id in all_ids {
            match (local_templates.get(&id), lan_templates.get(&id)) {
                (None, Some((lan_bytes, _))) => {
                    atomic_write_file(&self.template_path(&id), lan_bytes)?;
                    templates_pulled += 1;
                }
                (Some((local_bytes, _)), None) => {
                    atomic_write_file(&lan_store.template_path(&id), local_bytes)?;
                    templates_pushed += 1;
                }
                (Some((local_bytes, local_tpl)), Some((lan_bytes, lan_tpl))) => {
                    if local_bytes == lan_bytes {
                        continue;
                    }
                    let local_rank = (local_tpl.updated_at, sha256(local_bytes));
                    let lan_rank = (lan_tpl.updated_at, sha256(lan_bytes));
                    if lan_rank > local_rank {
                        atomic_write_file(&self.template_path(&id), lan_bytes)?;
                        templates_pulled += 1;
                    } else {
                        atomic_write_file(&lan_store.template_path(&id), local_bytes)?;
                        templates_pushed += 1;
                    }
                }
                (None, None) => {}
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
            templates_pulled,
            templates_pushed,
            profile_updated,
        })
    }

    fn sync_records_with_lan(
        &self,
        lan_store: &GenerationStore,
    ) -> Result<(usize, usize, usize)> {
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
                Ok(Some(rec))
                    if rec.envelope_sha256 == *hash && sha256(&rec.attestation_cose) == *hash =>
                {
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
                Ok(Some(rec))
                    if rec.envelope_sha256 == *hash && sha256(&rec.attestation_cose) == *hash =>
                {
                    lan_store.put(&rec)?;
                    pushed_to_lan += 1;
                }
                _ => {
                    skipped_invalid += 1;
                }
            }
        }

        Ok((pulled_from_lan, pushed_to_lan, skipped_invalid))
    }

    /// Resolves a decoded `PrintProjectionPayload` following the exact 4-branch decision tree
    /// in v1.4 §4.2, including cryptographic hash verification of any retrieved record.
    pub fn resolve_print_projection(
        &self,
        projection: &PrintProjectionPayload,
        local_org_id: Option<&str>,
    ) -> StoreResolution {
        resolve_print_projection_from_backend(self, projection, local_org_id)
    }
}

impl GenerationStoreBackend for GenerationStore {
    fn put_record(&self, envelope_sha256: &[u8; 32], record_cbor: &[u8]) -> Result<()> {
        let record: GenerationRecord = from_cbor(record_cbor)
            .map_err(|e| AcapError::Store(format!("invalid GenerationRecord CBOR: {e}")))?;
        if record.envelope_sha256 != *envelope_sha256 {
            return Err(AcapError::Store(format!(
                "refusing to store record: record envelope_sha256 {} != key {}",
                hex::encode(record.envelope_sha256),
                hex::encode(envelope_sha256)
            )));
        }
        let computed = sha256(&record.attestation_cose);
        if computed != *envelope_sha256 {
            return Err(AcapError::Store(format!(
                "refusing to store record: SHA-256(attestation_cose) {} != envelope_sha256 {}",
                hex::encode(computed),
                hex::encode(envelope_sha256)
            )));
        }
        let _ = self.put(&record)?;
        Ok(())
    }

    fn get_record(&self, envelope_sha256: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        match self.get(envelope_sha256)? {
            Some(record) => Ok(Some(to_deterministic_cbor(&record)?)),
            None => Ok(None),
        }
    }

    fn last_sync_at(&self) -> Result<Option<DateTime<Utc>>> {
        Ok(self.read_sync_state()?.last_sync_at)
    }
}

fn sanitize_template_id(id: &str) -> String {
    id.trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn read_validated_profile(
    path: &Path,
    local_org_id: Option<&str>,
    skipped_invalid: &mut usize,
) -> Option<(Vec<u8>, CompanyProfile)> {
    if !path.exists() {
        return None;
    }
    let Ok(bytes) = fs::read(path) else {
        *skipped_invalid += 1;
        return None;
    };
    let Ok(profile) = serde_json::from_slice::<CompanyProfile>(&bytes) else {
        *skipped_invalid += 1;
        return None;
    };
    if let Some(expected_org) = local_org_id {
        if profile.org_id != expected_org {
            *skipped_invalid += 1;
            return None;
        }
    }
    if profile.validate().is_err() {
        *skipped_invalid += 1;
        return None;
    }
    Some((bytes, profile))
}

fn read_validated_templates(
    dir: &Path,
    local_org_id: Option<&str>,
    logo_png: Option<&[u8]>,
    skipped_invalid: &mut usize,
) -> Result<BTreeMap<String, (Vec<u8>, DocumentTemplate)>> {
    let mut out: BTreeMap<String, (Vec<u8>, DocumentTemplate)> = BTreeMap::new();
    if !dir.exists() {
        return Ok(out);
    }

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || !name.ends_with(".acap-tpl") {
            continue;
        }

        let Ok(bytes) = fs::read(&path) else {
            *skipped_invalid += 1;
            continue;
        };
        let Ok(tpl) = serde_json::from_slice::<DocumentTemplate>(&bytes) else {
            *skipped_invalid += 1;
            continue;
        };
        if let Some(expected_org) = local_org_id {
            if tpl.org_id != expected_org {
                *skipped_invalid += 1;
                continue;
            }
        }
        if tpl.validate(logo_png).is_err() {
            *skipped_invalid += 1;
            continue;
        }

        let id = tpl.template_id.clone();
        match out.get(&id) {
            Some((prev_bytes, prev_tpl)) => {
                let prev_rank = (prev_tpl.updated_at, sha256(prev_bytes));
                let cur_rank = (tpl.updated_at, sha256(&bytes));
                if cur_rank > prev_rank {
                    out.insert(id, (bytes, tpl));
                }
            }
            None => {
                out.insert(id, (bytes, tpl));
            }
        }
    }

    Ok(out)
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

/// Monotonic anti-rollback watermark persisted in `<dir>/trust_floor.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustFloor {
    pub max_sequence: u64,
    pub max_issued_at: DateTime<Utc>,
    pub last_version: String,
    pub updated_at: DateTime<Utc>,
}

/// Persistent anti-rollback store backed by `<dir>/trust_floor.json` using atomic writes.
#[derive(Debug, Clone)]
pub struct TrustFloorStore {
    dir: PathBuf,
}

impl TrustFloorStore {
    /// Creates a `TrustFloorStore` handle pointing to `dir` (`<dir>/trust_floor.json`).
    pub fn new(dir: impl AsRef<Path>) -> Self {
        Self {
            dir: dir.as_ref().to_path_buf(),
        }
    }

    /// Opens or initializes `dir` on disk and returns a `TrustFloorStore` backed by `<dir>/trust_floor.json`.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    /// Returns the directory containing `trust_floor.json`.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns the full path to `<dir>/trust_floor.json`.
    pub fn floor_path(&self) -> PathBuf {
        self.dir.join("trust_floor.json")
    }

    /// Reads `<dir>/trust_floor.json`, returning `Ok(None)` if not yet created.
    ///
    /// Fails closed with `Err(AcapError::Store(...))` if `trust_floor.json` exists on disk
    /// but is unreadable, corrupted, or unparseable.
    pub fn read_floor(&self) -> Result<Option<TrustFloor>> {
        let path = self.floor_path();
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path).map_err(|e| {
            AcapError::Store(format!(
                "failed to read trust_floor.json at {}: {e}",
                path.display()
            ))
        })?;
        let floor: TrustFloor = serde_json::from_slice(&bytes).map_err(|e| {
            AcapError::Store(format!(
                "corrupted trust_floor.json at {}: {e}",
                path.display()
            ))
        })?;
        Ok(Some(floor))
    }

    /// Validates `bundle` against any persisted `trust_floor.json` without advancing the floor.
    ///
    /// Rejects with [`AcapError::TrustBundleRollbackRejected`] if
    /// `bundle.sequence < floor.max_sequence || bundle.issued_at < floor.max_issued_at`.
    pub fn check_against_floor(&self, bundle: &TrustBundlePayload) -> Result<()> {
        if let Some(floor) = self.read_floor()? {
            Self::ensure_not_rolled_back(bundle, &floor)?;
        }
        Ok(())
    }

    /// Validates `bundle` against any persisted `trust_floor.json` and atomically advances the
    /// persisted watermark when no floor exists yet or when
    /// `bundle.sequence > floor.max_sequence || bundle.issued_at > floor.max_issued_at`.
    ///
    /// Security invariant: callers MUST cryptographically authenticate `bundle` against the pinned
    /// distributor public key (`hangalo.pub`) BEFORE calling `check_and_advance`.
    pub fn check_and_advance(
        &self,
        bundle: &TrustBundlePayload,
        now: DateTime<Utc>,
    ) -> Result<TrustFloor> {
        match self.read_floor()? {
            None => {
                let floor = TrustFloor {
                    max_sequence: bundle.sequence,
                    max_issued_at: bundle.issued_at,
                    last_version: bundle.version.clone(),
                    updated_at: now,
                };
                self.write_floor(&floor)?;
                Ok(floor)
            }
            Some(floor) => {
                Self::ensure_not_rolled_back(bundle, &floor)?;
                if bundle.sequence > floor.max_sequence || bundle.issued_at > floor.max_issued_at {
                    let updated = TrustFloor {
                        max_sequence: bundle.sequence,
                        max_issued_at: bundle.issued_at,
                        last_version: bundle.version.clone(),
                        updated_at: now,
                    };
                    self.write_floor(&updated)?;
                    Ok(updated)
                } else {
                    Ok(floor)
                }
            }
        }
    }

    fn ensure_not_rolled_back(bundle: &TrustBundlePayload, floor: &TrustFloor) -> Result<()> {
        if bundle.sequence < floor.max_sequence || bundle.issued_at < floor.max_issued_at {
            return Err(AcapError::TrustBundleRollbackRejected {
                bundle_seq: bundle.sequence,
                bundle_issued_at: bundle
                    .issued_at
                    .to_rfc3339_opts(SecondsFormat::AutoSi, true),
                floor_seq: floor.max_sequence,
                floor_issued_at: floor
                    .max_issued_at
                    .to_rfc3339_opts(SecondsFormat::AutoSi, true),
            });
        }
        Ok(())
    }

    fn write_floor(&self, floor: &TrustFloor) -> Result<()> {
        let json = serde_json::to_vec_pretty(floor)
            .map_err(|e| AcapError::Store(format!("failed to serialize trust_floor.json: {e}")))?;
        atomic_write_file(&self.floor_path(), &json)
    }
}

/// Atomically writes `data` to `dest` via sibling temp file + `sync_all` + `rename`.
pub(crate) fn atomic_write_file(dest: &Path, data: &[u8]) -> Result<()> {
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

    #[test]
    fn generation_record_cbor_encodes_cose_blobs_as_bstr_and_shrinks_size() {
        use crate::crypto::{decode_cbor_value, encode_deterministic_cbor_value};
        use ciborium::value::{Integer, Value as CborValue};

        let ts = Utc.with_ymd_and_hms(2026, 10, 14, 12, 0, 0).unwrap();
        let mandate_cose: Vec<u8> = (0u8..=255).collect();
        let attestation_cose: Vec<u8> = (0u8..=255).rev().collect();
        let print_cose: Vec<u8> = (0u16..300).map(|i| (i * 37 % 256) as u8).collect();
        let envelope_sha256 = sha256(&attestation_cose);

        let rec = GenerationRecord {
            envelope_sha256,
            org_id: "org_ao_5412093".to_string(),
            recorded_at: ts,
            mandate_cose: mandate_cose.clone(),
            attestation_cose: attestation_cose.clone(),
            print_cose: print_cose.clone(),
        };

        let cbor_bytes = to_deterministic_cbor(&rec).unwrap();
        let decoded_val = decode_cbor_value(&cbor_bytes).unwrap();
        let entries = match decoded_val {
            CborValue::Map(m) => m,
            other => panic!("expected CBOR Map for GenerationRecord, got {other:?}"),
        };

        let find_field = |name: &str| -> &CborValue {
            entries
                .iter()
                .find_map(|(k, v)| match k {
                    CborValue::Text(s) if s == name => Some(v),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing field {name}"))
        };

        assert_eq!(
            find_field("envelope_sha256"),
            &CborValue::Bytes(envelope_sha256.to_vec())
        );
        assert_eq!(find_field("mandate_cose"), &CborValue::Bytes(mandate_cose.clone()));
        assert_eq!(
            find_field("attestation_cose"),
            &CborValue::Bytes(attestation_cose.clone())
        );
        assert_eq!(find_field("print_cose"), &CborValue::Bytes(print_cose.clone()));

        // Compare against legacy Major Type 4 array<uint> encoding (values >= 24 take 2 bytes each)
        let to_uint_array = |bytes: &[u8]| -> CborValue {
            CborValue::Array(
                bytes
                    .iter()
                    .map(|&b| CborValue::Integer(Integer::from(b)))
                    .collect(),
            )
        };
        let legacy_map = CborValue::Map(vec![
            (
                CborValue::Text("envelope_sha256".into()),
                CborValue::Bytes(envelope_sha256.to_vec()),
            ),
            (
                CborValue::Text("org_id".into()),
                CborValue::Text(rec.org_id.clone()),
            ),
            (
                CborValue::Text("recorded_at".into()),
                CborValue::Text(ts.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
            ),
            (
                CborValue::Text("mandate_cose".into()),
                to_uint_array(&mandate_cose),
            ),
            (
                CborValue::Text("attestation_cose".into()),
                to_uint_array(&attestation_cose),
            ),
            (
                CborValue::Text("print_cose".into()),
                to_uint_array(&print_cose),
            ),
        ]);
        let legacy_bytes = encode_deterministic_cbor_value(&legacy_map).unwrap();

        // Canonical bstr saves ~1 byte per byte >= 24 across all three COSE blobs (>700 bytes saved here)
        assert!(
            cbor_bytes.len() + 700 < legacy_bytes.len(),
            "expected canonical bstr ({}) to be much smaller than uint array ({})",
            cbor_bytes.len(),
            legacy_bytes.len()
        );
        assert_eq!(from_cbor::<GenerationRecord>(&cbor_bytes).unwrap(), rec);
    }

    #[test]
    fn legacy_uint_array_generation_record_decodes_and_rejects_out_of_range_ints() {
        use crate::crypto::{decode_cbor_value, encode_deterministic_cbor_value};
        use ciborium::value::{Integer, Value as CborValue};

        let ts = Utc.with_ymd_and_hms(2026, 10, 14, 12, 30, 0).unwrap();
        let expected = make_record("org_legacy", &[0x00, 0x17, 0x18, 0xd2, 0xff], ts);

        let build_legacy_map = |mandate_items: Vec<CborValue>, att_items: Vec<CborValue>| {
            CborValue::Map(vec![
                (
                    CborValue::Text("envelope_sha256".into()),
                    CborValue::Bytes(expected.envelope_sha256.to_vec()),
                ),
                (
                    CborValue::Text("org_id".into()),
                    CborValue::Text(expected.org_id.clone()),
                ),
                (
                    CborValue::Text("recorded_at".into()),
                    CborValue::Text(ts.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
                ),
                (
                    CborValue::Text("mandate_cose".into()),
                    CborValue::Array(mandate_items),
                ),
                (
                    CborValue::Text("attestation_cose".into()),
                    CborValue::Array(att_items),
                ),
                (
                    CborValue::Text("print_cose".into()),
                    CborValue::Array(
                        expected
                            .print_cose
                            .iter()
                            .map(|&b| CborValue::Integer(Integer::from(b)))
                            .collect(),
                    ),
                ),
            ])
        };

        let valid_mandate_arr: Vec<CborValue> = expected
            .mandate_cose
            .iter()
            .map(|&b| CborValue::Integer(Integer::from(b)))
            .collect();
        let valid_att_arr: Vec<CborValue> = expected
            .attestation_cose
            .iter()
            .map(|&b| CborValue::Integer(Integer::from(b)))
            .collect();

        // 1. Valid legacy 0..=255 integer arrays decode seamlessly and re-emit canonical bstr on sync
        let legacy_cbor = encode_deterministic_cbor_value(&build_legacy_map(
            valid_mandate_arr.clone(),
            valid_att_arr.clone(),
        ))
        .unwrap();
        let decoded: GenerationRecord = from_cbor(&legacy_cbor).unwrap();
        assert_eq!(decoded, expected);

        let lan_dir = temp_test_dir("legacy_lan");
        let local_dir = temp_test_dir("legacy_local");
        let lan_store = GenerationStore::open(&lan_dir).unwrap();
        let local_store = GenerationStore::open(&local_dir).unwrap();
        let lan_rec_path = lan_store.record_path(&expected.envelope_sha256);
        fs::create_dir_all(lan_rec_path.parent().unwrap()).unwrap();
        fs::write(&lan_rec_path, &legacy_cbor).unwrap();

        let sync_rep = local_store
            .sync_from_lan_dir(&lan_dir, ts + Duration::minutes(5))
            .unwrap();
        assert_eq!(sync_rep.pulled_from_lan, 1);
        let synced_raw = fs::read(local_store.record_path(&expected.envelope_sha256)).unwrap();
        if let CborValue::Map(entries) = decode_cbor_value(&synced_raw).unwrap() {
            for field in ["mandate_cose", "attestation_cose", "print_cose"] {
                let val = entries
                    .iter()
                    .find_map(|(k, v)| matches!(k, CborValue::Text(s) if s == field).then_some(v))
                    .unwrap();
                assert!(
                    matches!(val, CborValue::Bytes(_)),
                    "re-persisted field {field} must be canonical bstr"
                );
            }
        } else {
            panic!("expected CBOR map");
        }
        let _ = fs::remove_dir_all(&lan_dir);
        let _ = fs::remove_dir_all(&local_dir);

        // 2. Out-of-range element 256 fails cleanly
        let over_255_cbor = encode_deterministic_cbor_value(&build_legacy_map(
            vec![CborValue::Integer(Integer::from(256u16))],
            valid_att_arr.clone(),
        ))
        .unwrap();
        assert!(from_cbor::<GenerationRecord>(&over_255_cbor).is_err());

        // 3. Negative element -1 fails cleanly
        let neg_cbor = encode_deterministic_cbor_value(&build_legacy_map(
            valid_mandate_arr,
            vec![CborValue::Integer(Integer::from(-1i8))],
        ))
        .unwrap();
        assert!(from_cbor::<GenerationRecord>(&neg_cbor).is_err());
    }

    #[test]
    fn generation_record_json_round_trip_uses_lowercase_hex_strings() {
        let ts = Utc.with_ymd_and_hms(2026, 10, 14, 13, 0, 0).unwrap();
        let rec = make_record("org_json", &[0xde, 0xad, 0xbe, 0xef], ts);

        let json_val = serde_json::to_value(&rec).unwrap();
        assert_eq!(
            json_val["envelope_sha256"].as_str().unwrap(),
            hex::encode(rec.envelope_sha256)
        );
        assert_eq!(json_val["mandate_cose"].as_str().unwrap(), "d20102");
        assert_eq!(json_val["attestation_cose"].as_str().unwrap(), "deadbeef");
        assert_eq!(json_val["print_cose"].as_str().unwrap(), "d20304");

        let json_str = serde_json::to_string_pretty(&rec).unwrap();
        let round_tripped: GenerationRecord = serde_json::from_str(&json_str).unwrap();
        assert_eq!(round_tripped, rec);
    }

    #[test]
    fn trust_floor_store_advances_rejects_rollback_and_fails_closed_on_corruption() {
        let dir = temp_test_dir("trust_floor");
        let floor_store = TrustFloorStore::open(&dir).unwrap();
        assert_eq!(floor_store.read_floor().unwrap(), None);

        let t1 = Utc.with_ymd_and_hms(2026, 10, 14, 12, 0, 0).unwrap();
        let t2 = t1 + Duration::days(7);

        let tb_v1 = TrustBundlePayload {
            version: "2026-10-14".into(),
            sequence: 1,
            issued_at: t1,
            organizations: Vec::new(),
            revoked_kids: BTreeMap::new(),
            revoked_mandate_ids: BTreeMap::new(),
        };
        let tb_v2 = TrustBundlePayload {
            version: "2026-10-21".into(),
            sequence: 2,
            issued_at: t2,
            organizations: Vec::new(),
            revoked_kids: BTreeMap::new(),
            revoked_mandate_ids: BTreeMap::new(),
        };

        // Initial check_against_floor passes with no file yet; check_and_advance persists v1
        floor_store.check_against_floor(&tb_v1).unwrap();
        assert_eq!(floor_store.read_floor().unwrap(), None);

        let f1 = floor_store
            .check_and_advance(&tb_v1, t1 + Duration::hours(1))
            .unwrap();
        assert_eq!(f1.max_sequence, 1);
        assert_eq!(f1.max_issued_at, t1);
        assert_eq!(f1.last_version, "2026-10-14");
        assert_eq!(floor_store.read_floor().unwrap(), Some(f1.clone()));

        // Same bundle (bundle == floor) passes without advancing updated_at
        let f1_same = floor_store
            .check_and_advance(&tb_v1, t1 + Duration::days(400))
            .unwrap();
        assert_eq!(f1_same, f1);

        // Advance to v2
        let f2 = floor_store
            .check_and_advance(&tb_v2, t2 + Duration::hours(2))
            .unwrap();
        assert_eq!(f2.max_sequence, 2);
        assert_eq!(f2.max_issued_at, t2);
        assert_eq!(f2.last_version, "2026-10-21");

        // Rollback on sequence+issued_at rejected
        assert!(matches!(
            floor_store.check_against_floor(&tb_v1).unwrap_err(),
            AcapError::TrustBundleRollbackRejected {
                bundle_seq: 1,
                floor_seq: 2,
                ..
            }
        ));
        assert!(matches!(
            floor_store
                .check_and_advance(&tb_v1, t2 + Duration::hours(3))
                .unwrap_err(),
            AcapError::TrustBundleRollbackRejected {
                bundle_seq: 1,
                floor_seq: 2,
                ..
            }
        ));

        // Rollback on issued_at alone (even with higher sequence) rejected
        let tb_time_rollback = TrustBundlePayload {
            sequence: 3,
            issued_at: t1,
            ..tb_v2.clone()
        };
        assert!(matches!(
            floor_store.check_against_floor(&tb_time_rollback).unwrap_err(),
            AcapError::TrustBundleRollbackRejected {
                bundle_seq: 3,
                floor_seq: 2,
                ..
            }
        ));

        // Rollback on sequence alone (even with newer issued_at) rejected
        let tb_seq_rollback = TrustBundlePayload {
            sequence: 1,
            issued_at: t2 + Duration::days(1),
            ..tb_v2
        };
        assert!(matches!(
            floor_store.check_against_floor(&tb_seq_rollback).unwrap_err(),
            AcapError::TrustBundleRollbackRejected {
                bundle_seq: 1,
                floor_seq: 2,
                ..
            }
        ));

        // Corrupted trust_floor.json fails closed with AcapError::Store
        fs::write(floor_store.floor_path(), b"{corrupted json").unwrap();
        assert!(matches!(
            floor_store.read_floor().unwrap_err(),
            AcapError::Store(_)
        ));
        assert!(matches!(
            floor_store.check_against_floor(&tb_v1).unwrap_err(),
            AcapError::Store(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn custom_in_memory_generation_store_backend_resolution_and_tamper_detection() {
        use std::sync::RwLock;

        struct InMemoryBackend {
            records: RwLock<BTreeMap<[u8; 32], Vec<u8>>>,
            last_sync: RwLock<Option<DateTime<Utc>>>,
        }

        impl GenerationStoreBackend for InMemoryBackend {
            fn put_record(&self, envelope_sha256: &[u8; 32], record_cbor: &[u8]) -> Result<()> {
                self.records
                    .write()
                    .unwrap()
                    .insert(*envelope_sha256, record_cbor.to_vec());
                Ok(())
            }
            fn get_record(&self, envelope_sha256: &[u8; 32]) -> Result<Option<Vec<u8>>> {
                Ok(self.records.read().unwrap().get(envelope_sha256).cloned())
            }
            fn last_sync_at(&self) -> Result<Option<DateTime<Utc>>> {
                Ok(*self.last_sync.read().unwrap())
            }
        }

        let t0 = Utc.with_ymd_and_hms(2026, 11, 26, 12, 0, 0).unwrap();
        let backend = InMemoryBackend {
            records: RwLock::new(BTreeMap::new()),
            last_sync: RwLock::new(Some(t0 + Duration::minutes(30))),
        };

        let rec = make_record("org_erp", b"erp-att-bytes", t0);
        let rec_cbor = to_deterministic_cbor(&rec).unwrap();
        backend.put_record(&rec.envelope_sha256, &rec_cbor).unwrap();

        let int_proj = make_projection("org_erp", rec.envelope_sha256, t0);
        assert!(matches!(
            resolve_print_projection_from_backend(&backend, &int_proj, Some("org_erp")),
            StoreResolution::InternalResolved { .. }
        ));

        let ext_proj = make_projection("org_other", rec.envelope_sha256, t0);
        assert!(matches!(
            resolve_print_projection_from_backend(&backend, &ext_proj, Some("org_erp")),
            StoreResolution::ExternalOrganization { .. }
        ));

        let newer_missing = make_projection("org_erp", sha256(b"new"), t0 + Duration::hours(1));
        assert!(matches!(
            resolve_print_projection_from_backend(&backend, &newer_missing, Some("org_erp")),
            StoreResolution::InternalIndexOutdated { .. }
        ));

        let older_missing = make_projection("org_erp", sha256(b"old"), t0 + Duration::minutes(10));
        assert!(matches!(
            resolve_print_projection_from_backend(&backend, &older_missing, Some("org_erp")),
            StoreResolution::InternalRecordMissing { .. }
        ));

        // Tamper stored SQL/memory CBOR blob -> caught as InternalTampered!
        let mut tampered = rec.clone();
        tampered.attestation_cose = b"tampered-in-sql-db".to_vec();
        let bad_cbor = to_deterministic_cbor(&tampered).unwrap();
        backend.put_record(&rec.envelope_sha256, &bad_cbor).unwrap();
        assert!(matches!(
            resolve_print_projection_from_backend(&backend, &int_proj, Some("org_erp")),
            StoreResolution::InternalTampered { .. }
        ));
    }

    #[test]
    fn workspace_lan_sync_reconciles_templates_and_profile_and_rejects_foreign_org() {
        use crate::pdf::QrPlacement;
        use crate::qr::QrVisualStyle;
        use crate::template::{
            CompanyContacts, CompanyProfile, DefaultQrStyle, DocumentTemplate, FieldType,
            TemplateFieldDef, COMPANY_PROFILE_SCHEMA_VERSION, DOCUMENT_TEMPLATE_SCHEMA_VERSION,
        };

        let pc1_dir = temp_test_dir("ws_pc1");
        let lan_dir = temp_test_dir("ws_lan");
        let pc2_dir = temp_test_dir("ws_pc2");

        let pc1 = GenerationStore::open(&pc1_dir).unwrap();
        let lan = GenerationStore::open(&lan_dir).unwrap();
        let pc2 = GenerationStore::open(&pc2_dir).unwrap();

        let t1 = Utc.with_ymd_and_hms(2026, 11, 26, 10, 0, 0).unwrap();
        let t2 = t1 + Duration::hours(1);

        let make_tpl = |id: &str, org_id: &str, name: &str, updated_at: DateTime<Utc>| {
            DocumentTemplate {
                schema_version: DOCUMENT_TEMPLATE_SCHEMA_VERSION.into(),
                template_id: id.into(),
                org_id: org_id.into(),
                name: name.into(),
                description: None,
                updated_at,
                include_visible_qr: false,
                detect_agt_qr: false,
                critical_fields: vec![TemplateFieldDef {
                    key: "doc_no".into(),
                    label: "Doc No".into(),
                    field_type: FieldType::Text,
                    currency_code: None,
                    required: true,
                    max_length: Some(20),
                    default_value: None,
                    options: None,
                }],
                reference_page_mm: None,
                qr_placement: QrPlacement::default(),
                qr_visual_style: QrVisualStyle::default(),
            }
        };

        let make_profile = |org_id: &str, trade: &str, updated_at: DateTime<Utc>| CompanyProfile {
            schema_version: COMPANY_PROFILE_SCHEMA_VERSION.into(),
            org_id: org_id.into(),
            updated_at,
            trade_name: Some(trade.into()),
            branch_name: Some("Sede Luanda".into()),
            contacts: CompanyContacts::default(),
            center_logo: None,
            default_qr_style: DefaultQrStyle::default(),
        };

        // PC1 has v1 of tpl_invoice and profile v1
        let tpl_v1 = make_tpl("tpl_invoice", "org_local", "Fatura v1", t1);
        pc1.save_template(&tpl_v1).unwrap();
        pc1.save_company_profile(&make_profile("org_local", "Brand v1", t1))
            .unwrap();

        // LAN has newer v2 of tpl_invoice, a second valid template, a newer profile v2,
        // PLUS a foreign org template and a corrupted template file that MUST be rejected!
        let tpl_v2 = make_tpl("tpl_invoice", "org_local", "Fatura v2", t2);
        let tpl_recibo = make_tpl("tpl_recibo", "org_local", "Recibo", t1);
        let tpl_foreign = make_tpl("tpl_foreign", "org_attacker", "Evil Foreign", t2);
        lan.save_template(&tpl_v2).unwrap();
        lan.save_template(&tpl_recibo).unwrap();
        lan.save_template(&tpl_foreign).unwrap();
        lan.save_company_profile(&make_profile("org_local", "Brand v2", t2))
            .unwrap();
        fs::write(lan.templates_dir().join("corrupt.acap-tpl"), b"{not json").unwrap();

        // PC1 syncs workspace with LAN under local_org_id = "org_local"
        let rep1 = pc1
            .sync_workspace_from_lan_dir(&lan_dir, Some("org_local"), t2 + Duration::minutes(5))
            .unwrap();
        assert_eq!(rep1.templates_pulled, 2); // tpl_invoice updated to v2 + tpl_recibo pulled
        assert_eq!(rep1.templates_pushed, 0);
        assert!(rep1.profile_updated);
        assert_eq!(rep1.skipped_invalid, 2); // tpl_foreign + corrupt.acap-tpl

        assert_eq!(pc1.load_template("tpl_invoice").unwrap().unwrap().name, "Fatura v2");
        assert!(pc1.load_template("tpl_recibo").unwrap().is_some());
        assert!(pc1.load_template("tpl_foreign").unwrap().is_none());
        assert_eq!(
            pc1.load_company_profile()
                .unwrap()
                .unwrap()
                .trade_name
                .as_deref(),
            Some("Brand v2")
        );

        // Equal updated_at tie-breaker: PC2 has tpl_tie at t2 with different content from PC1/LAN
        let tpl_tie_a = make_tpl("tpl_tie", "org_local", "Tie Variant A", t2);
        let tpl_tie_b = make_tpl("tpl_tie", "org_local", "Tie Variant B", t2);
        pc1.save_template(&tpl_tie_a).unwrap();
        pc2.save_template(&tpl_tie_b).unwrap();

        pc1.sync_workspace_from_lan_dir(&lan_dir, Some("org_local"), t2 + Duration::minutes(10))
            .unwrap();
        pc2.sync_workspace_from_lan_dir(&lan_dir, Some("org_local"), t2 + Duration::minutes(11))
            .unwrap();
        pc1.sync_workspace_from_lan_dir(&lan_dir, Some("org_local"), t2 + Duration::minutes(12))
            .unwrap();

        // Both PC1 and PC2 deterministically converged to the exact same winning bytes!
        assert_eq!(
            pc1.load_template("tpl_tie").unwrap().unwrap(),
            pc2.load_template("tpl_tie").unwrap().unwrap()
        );
        assert_eq!(pc1.list_templates().unwrap().len(), 3);

        let _ = fs::remove_dir_all(&pc1_dir);
        let _ = fs::remove_dir_all(&lan_dir);
        let _ = fs::remove_dir_all(&pc2_dir);
    }
}
