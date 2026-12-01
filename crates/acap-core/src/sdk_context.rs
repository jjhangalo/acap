//! Hot-reloadable `AcapSdkContext`, `TrustBundleCache`, and pluggable `TrustBundleTransport`
//! for server/ERP ACAP SDK deployments (v1.6 §2, §3, §4).
//!
//! Architectural guarantees:
//! - `.acap-tb` is strictly externalized from compiled SDK binaries; only `distributor_pubkey`
//!   (`hangalo.pub`) is pinned.
//! - `sign_pdf`, `verify_input`, `inspect_input`, `export_print_code*`, and `stamp_pdf_for_print*`
//!   execute 100% offline against lock-free in-memory `Arc` snapshots.
//! - Persistent anti-rollback watermark (`<data_dir>/trust/trust_floor.json`) blocks downgraded
//!   `.acap-tb` bundles both during live hot-reload and across process restarts (`open_from_data_dir`).
//! - Failed reloads leave the previously active `TrustBundle` and `SdkLicensePayload` completely intact.
//! - Commercial `license.acap` is enforced ONLY on `sign_pdf`; verification, inspection, and print
//!   export/stamping NEVER require a license.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, SecondsFormat, Utc};

use crate::clock::{truncate_to_whole_seconds, ClockProvider};
use crate::compliance::{self, SignOutput, SignRequest, VerifyRequest};
use crate::crypto::verify_trust_bundle;
use crate::error::{AcapError, Result};
use crate::license::{verify_sdk_license, SdkLicensePayload};
use crate::model::{EnvelopeBundle, PrintChannel, TrustBundlePayload, VerificationResult};
use crate::pdf::StampPdfOptions;
use crate::qr::{OpticalReadabilityReport, QrPrintArtifact, QrVisualStyle};
use crate::store::{
    atomic_write_file, GenerationStoreBackend, MandateRepository, TrustFloorStore,
};
use crate::template::CompanyProfile;

/// Pluggable transport for pulling updated `.acap-tb` TrustBundles over HTTPS or another
/// external channel without introducing mandatory network dependencies into `acap-core`
/// (v1.6 §2.3 Channel B).
pub trait TrustBundleTransport: Send + Sync {
    /// Fetches a newer `.acap-tb` `COSE_Sign1` byte vector if available, or returns `Ok(None)`
    /// when the remote endpoint indicates no newer release exists (e.g., HTTP 304).
    fn fetch_latest_bundle(
        &self,
        current_issued_at: Option<DateTime<Utc>>,
        current_sequence: Option<u64>,
    ) -> Result<Option<Vec<u8>>>;
}

/// Immutable verified snapshot of an active `.acap-tb` TrustBundle held in memory.
#[derive(Debug, Clone)]
pub struct LoadedTrustBundle {
    pub raw_cose: Vec<u8>,
    pub payload: TrustBundlePayload,
    pub distributor_kid: Option<String>,
}

/// Immutable verified snapshot of an active `license.acap` commercial SDK license.
#[derive(Debug, Clone)]
pub struct LoadedLicense {
    pub raw_cose: Vec<u8>,
    pub payload: SdkLicensePayload,
    pub distributor_kid: Option<String>,
}

/// Thread-safe, persistently rollback-protected `.acap-tb` cache backed by
/// `<trust_dir>/current.acap-tb` and `<trust_dir>/trust_floor.json` (v1.6 §2.2).
pub struct TrustBundleCache {
    distributor_pubkey: [u8; 32],
    trust_dir: PathBuf,
    trust_floor: TrustFloorStore,
    active: RwLock<Arc<LoadedTrustBundle>>,
}

impl TrustBundleCache {
    /// Initializes a `TrustBundleCache`, verifying `initial_bundle_cose` against
    /// `distributor_pubkey`, enforcing any pre-existing `trust_floor.json`, atomically persisting
    /// `<trust_dir>/current.acap-tb`, and advancing `trust_floor.json`.
    pub fn new(
        distributor_pubkey: [u8; 32],
        trust_dir: impl AsRef<Path>,
        initial_bundle_cose: &[u8],
        now: DateTime<Utc>,
    ) -> Result<Self> {
        let trust_dir = trust_dir.as_ref().to_path_buf();
        let (payload, distributor_kid) =
            verify_trust_bundle(initial_bundle_cose, &distributor_pubkey)?;
        let trust_floor = TrustFloorStore::open(&trust_dir)?;

        // Check existing floor BEFORE touching current.acap-tb on disk.
        trust_floor.check_against_floor(&payload)?;
        atomic_write_file(&trust_dir.join("current.acap-tb"), initial_bundle_cose)?;
        trust_floor.check_and_advance(&payload, now)?;

        let loaded = Arc::new(LoadedTrustBundle {
            raw_cose: initial_bundle_cose.to_vec(),
            payload,
            distributor_kid,
        });

        Ok(Self {
            distributor_pubkey,
            trust_dir,
            trust_floor,
            active: RwLock::new(loaded),
        })
    }

    /// Reopens a persisted `TrustBundleCache` from `<trust_dir>/current.acap-tb`, verifying its
    /// Ed25519 signature against `distributor_pubkey` and enforcing `<trust_dir>/trust_floor.json`
    /// to detect any offline disk rollback across process restarts (v1.6 §2.2).
    pub fn open_from_dir(
        distributor_pubkey: [u8; 32],
        trust_dir: impl AsRef<Path>,
        now: DateTime<Utc>,
    ) -> Result<Self> {
        let trust_dir = trust_dir.as_ref().to_path_buf();
        let current_path = trust_dir.join("current.acap-tb");
        let raw_cose = fs::read(&current_path).map_err(|e| {
            AcapError::Store(format!(
                "failed to load persisted trust bundle at {}: {e}",
                current_path.display()
            ))
        })?;
        let (payload, distributor_kid) = verify_trust_bundle(&raw_cose, &distributor_pubkey)?;
        let trust_floor = TrustFloorStore::open(&trust_dir)?;
        trust_floor.check_and_advance(&payload, now)?;

        let loaded = Arc::new(LoadedTrustBundle {
            raw_cose,
            payload,
            distributor_kid,
        });

        Ok(Self {
            distributor_pubkey,
            trust_dir,
            trust_floor,
            active: RwLock::new(loaded),
        })
    }

    /// Returns the `<trust_dir>/current.acap-tb` file path.
    pub fn current_bundle_path(&self) -> PathBuf {
        self.trust_dir.join("current.acap-tb")
    }

    /// Returns the persistent [`TrustFloorStore`] protecting this cache.
    pub fn trust_floor(&self) -> &TrustFloorStore {
        &self.trust_floor
    }

    /// Returns a cloned `Arc` handle to the active verified `TrustBundle` snapshot.
    pub fn snapshot(&self) -> Arc<LoadedTrustBundle> {
        let guard = self.active.read().unwrap_or_else(|e| e.into_inner());
        Arc::clone(&guard)
    }

    /// Atomically verifies and hot-reloads a new `.acap-tb` byte slice.
    ///
    /// Enforces Ed25519 signature authenticity against `distributor_pubkey`, structural integrity,
    /// in-memory monotonicity, and persistent `trust_floor.json` anti-rollback. If ANY check fails,
    /// the previously active snapshot remains completely intact.
    pub fn reload_bytes(
        &self,
        new_cose: &[u8],
        now: DateTime<Utc>,
    ) -> Result<TrustBundlePayload> {
        let (payload, distributor_kid) =
            verify_trust_bundle(new_cose, &self.distributor_pubkey)?;

        let mut guard = self.active.write().unwrap_or_else(|e| e.into_inner());

        // Enforce monotonicity against active in-memory snapshot as well as persistent disk floor.
        if payload.sequence < guard.payload.sequence || payload.issued_at < guard.payload.issued_at
        {
            return Err(AcapError::TrustBundleRollbackRejected {
                bundle_seq: payload.sequence,
                bundle_issued_at: payload
                    .issued_at
                    .to_rfc3339_opts(SecondsFormat::AutoSi, true),
                floor_seq: guard.payload.sequence,
                floor_issued_at: guard
                    .payload
                    .issued_at
                    .to_rfc3339_opts(SecondsFormat::AutoSi, true),
            });
        }

        // Validate against disk floor BEFORE touching current.acap-tb.
        self.trust_floor.check_against_floor(&payload)?;
        atomic_write_file(&self.current_bundle_path(), new_cose)?;
        self.trust_floor.check_and_advance(&payload, now)?;

        *guard = Arc::new(LoadedTrustBundle {
            raw_cose: new_cose.to_vec(),
            payload: payload.clone(),
            distributor_kid,
        });

        Ok(payload)
    }

    /// Reads `.acap-tb` bytes from `path` and atomically hot-reloads them via [`Self::reload_bytes`].
    pub fn reload_from_path(
        &self,
        path: &Path,
        now: DateTime<Utc>,
    ) -> Result<TrustBundlePayload> {
        let bytes = fs::read(path).map_err(|e| {
            AcapError::Store(format!(
                "failed to read trust bundle from {}: {e}",
                path.display()
            ))
        })?;
        self.reload_bytes(&bytes, now)
    }

    /// Pulls the latest `.acap-tb` from `transport` and hot-reloads it if a new bundle was
    /// returned. Returns `Ok(true)` when updated, `Ok(false)` when remote returned `None`.
    pub fn sync_via_transport(
        &self,
        transport: &dyn TrustBundleTransport,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        let current = self.snapshot();
        let fetched = transport.fetch_latest_bundle(
            Some(current.payload.issued_at),
            Some(current.payload.sequence),
        )?;
        match fetched {
            Some(new_cose) => {
                let _ = self.reload_bytes(&new_cose, now)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

/// Parameters for signing a PDF document via [`AcapSdkContext::sign_pdf`].
pub struct SdkSignParams<'a> {
    pub document_bytes: &'a [u8],
    pub author_private_key: &'a [u8; 32],
    pub mandate_cose: &'a [u8],
    pub context_claims: BTreeMap<String, serde_json::Value>,
    pub critical_fields: BTreeMap<String, serde_json::Value>,
    pub predecessor_manifest_hash: Option<[u8; 32]>,
    pub format_override: Option<String>,
    pub requested_features: &'a [&'a str],
    pub company_profile: Option<&'a CompanyProfile>,
    pub detect_agt_qr: bool,
    pub clock: &'a dyn ClockProvider,
}

/// Server/ERP runtime context holding pinned distributor trust, hot-reloadable `.acap-tb` and
/// `license.acap` snapshots, persistent `TrustFloor` state, and an optional pluggable
/// [`GenerationStoreBackend`] (v1.6 §2–§4).
pub struct AcapSdkContext {
    distributor_pubkey: [u8; 32],
    data_dir: PathBuf,
    trust_cache: TrustBundleCache,
    license: RwLock<Option<Arc<LoadedLicense>>>,
    store_backend: Option<Arc<dyn GenerationStoreBackend>>,
    local_org_id: Option<String>,
}

impl AcapSdkContext {
    /// Creates a new `AcapSdkContext`, verifying `initial_bundle_cose` against
    /// `distributor_pubkey`, enforcing `trust_floor.json` under `<data_dir>/trust`, persisting
    /// `<data_dir>/trust/current.acap-tb`, and verifying optional `initial_license_cose`.
    pub fn new(
        distributor_pubkey: [u8; 32],
        data_dir: impl AsRef<Path>,
        initial_bundle_cose: &[u8],
        initial_license_cose: Option<&[u8]>,
        store_backend: Option<Arc<dyn GenerationStoreBackend>>,
        local_org_id: Option<String>,
    ) -> Result<Self> {
        Self::new_at(
            distributor_pubkey,
            data_dir,
            initial_bundle_cose,
            initial_license_cose,
            store_backend,
            local_org_id,
            truncate_to_whole_seconds(Utc::now()),
        )
    }

    /// Deterministic timestamp variant of [`Self::new`] (useful for tests and audit checkpoints).
    pub fn new_at(
        distributor_pubkey: [u8; 32],
        data_dir: impl AsRef<Path>,
        initial_bundle_cose: &[u8],
        initial_license_cose: Option<&[u8]>,
        store_backend: Option<Arc<dyn GenerationStoreBackend>>,
        local_org_id: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<Self> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let trust_dir = data_dir.join("trust");
        let trust_cache =
            TrustBundleCache::new(distributor_pubkey, &trust_dir, initial_bundle_cose, now)?;

        let loaded_license = match initial_license_cose {
            Some(lic_bytes) => {
                let (payload, distributor_kid) =
                    verify_sdk_license(lic_bytes, &distributor_pubkey)?;
                atomic_write_file(&trust_dir.join("license.acap"), lic_bytes)?;
                Some(Arc::new(LoadedLicense {
                    raw_cose: lic_bytes.to_vec(),
                    payload,
                    distributor_kid,
                }))
            }
            None => None,
        };

        Ok(Self {
            distributor_pubkey,
            data_dir,
            trust_cache,
            license: RwLock::new(loaded_license),
            store_backend,
            local_org_id,
        })
    }

    /// Reopens an `AcapSdkContext` from persisted `<data_dir>/trust/current.acap-tb` (and
    /// optional `<data_dir>/trust/license.acap`), enforcing `<data_dir>/trust/trust_floor.json`
    /// across process restarts (v1.6 §2.2).
    pub fn open_from_data_dir(
        distributor_pubkey: [u8; 32],
        data_dir: impl AsRef<Path>,
        store_backend: Option<Arc<dyn GenerationStoreBackend>>,
        local_org_id: Option<String>,
    ) -> Result<Self> {
        Self::open_from_data_dir_at(
            distributor_pubkey,
            data_dir,
            store_backend,
            local_org_id,
            truncate_to_whole_seconds(Utc::now()),
        )
    }

    /// Deterministic timestamp variant of [`Self::open_from_data_dir`].
    pub fn open_from_data_dir_at(
        distributor_pubkey: [u8; 32],
        data_dir: impl AsRef<Path>,
        store_backend: Option<Arc<dyn GenerationStoreBackend>>,
        local_org_id: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<Self> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let trust_dir = data_dir.join("trust");
        let trust_cache = TrustBundleCache::open_from_dir(distributor_pubkey, &trust_dir, now)?;

        let license_path = trust_dir.join("license.acap");
        let loaded_license = if license_path.exists() {
            let lic_bytes = fs::read(&license_path).map_err(|e| {
                AcapError::Store(format!(
                    "failed to read persisted license.acap at {}: {e}",
                    license_path.display()
                ))
            })?;
            let (payload, distributor_kid) =
                verify_sdk_license(&lic_bytes, &distributor_pubkey)?;
            Some(Arc::new(LoadedLicense {
                raw_cose: lic_bytes,
                payload,
                distributor_kid,
            }))
        } else {
            None
        };

        Ok(Self {
            distributor_pubkey,
            data_dir,
            trust_cache,
            license: RwLock::new(loaded_license),
            store_backend,
            local_org_id,
        })
    }

    /// Returns the root SDK data directory path.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Returns the pinned distributor Ed25519 public key (`hangalo.pub`).
    pub fn distributor_pubkey(&self) -> &[u8; 32] {
        &self.distributor_pubkey
    }

    /// Returns a reference to the underlying [`TrustBundleCache`].
    pub fn trust_bundle_cache(&self) -> &TrustBundleCache {
        &self.trust_cache
    }

    /// Returns the currently active verified `TrustBundle` snapshot.
    pub fn active_trust_bundle(&self) -> Arc<LoadedTrustBundle> {
        self.trust_cache.snapshot()
    }

    /// Returns the currently active verified `SdkLicensePayload` snapshot, if loaded.
    pub fn active_license(&self) -> Option<Arc<LoadedLicense>> {
        let guard = self.license.read().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(Arc::clone)
    }

    /// Returns the configured local `org_id`, if any.
    pub fn local_org_id(&self) -> Option<&str> {
        self.local_org_id.as_deref()
    }

    /// Returns the configured pluggable [`GenerationStoreBackend`], if any.
    pub fn store_backend(&self) -> Option<&Arc<dyn GenerationStoreBackend>> {
        self.store_backend.as_ref()
    }

    /// Atomically verifies and hot-reloads `.acap-tb` bytes into memory and disk cache.
    pub fn reload_trust_bundle_bytes(
        &self,
        new_cose: &[u8],
        now: DateTime<Utc>,
    ) -> Result<TrustBundlePayload> {
        self.trust_cache.reload_bytes(new_cose, now)
    }

    /// Atomically verifies and hot-reloads a `.acap-tb` file from `path`.
    pub fn reload_trust_bundle_from_path(
        &self,
        path: &Path,
        now: DateTime<Utc>,
    ) -> Result<TrustBundlePayload> {
        self.trust_cache.reload_from_path(path, now)
    }

    /// Pulls and hot-reloads `.acap-tb` via a pluggable [`TrustBundleTransport`].
    pub fn sync_trust_bundle_via_transport(
        &self,
        transport: &dyn TrustBundleTransport,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        self.trust_cache.sync_via_transport(transport, now)
    }

    /// Atomically verifies and hot-reloads `license.acap` bytes without stopping in-flight calls.
    /// Leaves the previously loaded license intact if verification or persistence fails.
    pub fn reload_license_bytes(&self, new_license_cose: &[u8]) -> Result<SdkLicensePayload> {
        let (payload, distributor_kid) =
            verify_sdk_license(new_license_cose, &self.distributor_pubkey)?;
        let license_path = self.data_dir.join("trust").join("license.acap");
        atomic_write_file(&license_path, new_license_cose)?;

        let mut guard = self.license.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(Arc::new(LoadedLicense {
            raw_cose: new_license_cose.to_vec(),
            payload: payload.clone(),
            distributor_kid,
        }));
        Ok(payload)
    }

    /// Reads `license.acap` bytes from `path` and hot-reloads them via [`Self::reload_license_bytes`].
    pub fn reload_license_from_path(&self, path: &Path) -> Result<SdkLicensePayload> {
        let bytes = fs::read(path).map_err(|e| {
            AcapError::Store(format!(
                "failed to read license.acap from {}: {e}",
                path.display()
            ))
        })?;
        self.reload_license_bytes(&bytes)
    }

    /// Signs a PDF document 100% offline using the active in-memory `TrustBundle` and commercial
    /// `license.acap` (`require_sdk_license: true`, v1.6 §3.3).
    pub fn sign_pdf(&self, params: &SdkSignParams<'_>) -> Result<SignOutput> {
        let bundle = self.active_trust_bundle();
        let license = self.active_license();

        let req = SignRequest {
            document_bytes: params.document_bytes,
            author_private_key: params.author_private_key,
            mandate_cose: params.mandate_cose,
            trust_bundle_cose: &bundle.raw_cose,
            distributor_pubkey: Some(&self.distributor_pubkey),
            context_claims: params.context_claims.clone(),
            critical_fields: params.critical_fields.clone(),
            predecessor_manifest_hash: params.predecessor_manifest_hash,
            format_override: params.format_override.clone(),
            store: None,
            store_backend: self.store_backend.as_deref(),
            trust_floor: Some(self.trust_cache.trust_floor()),
            sdk_license_cose: license.as_deref().map(|l| l.raw_cose.as_slice()),
            require_sdk_license: true,
            requested_features: params.requested_features,
            company_profile: params.company_profile,
            detect_agt_qr: params.detect_agt_qr,
            clock: params.clock,
        };

        compliance::sign(&req)
    }

    /// Verifies a signed PDF or printed QR image 100% offline against the active `TrustBundle`.
    ///
    /// NEVER requires or checks `license.acap` (strict v1.6 §3.3 asymmetric degradation).
    pub fn verify_input(
        &self,
        input_bytes: &[u8],
        expected_context: BTreeMap<String, serde_json::Value>,
        mandate_repo: Option<&MandateRepository>,
        clock: &dyn ClockProvider,
    ) -> Result<VerificationResult> {
        let bundle = self.active_trust_bundle();

        let req = VerifyRequest {
            input_bytes,
            trust_bundle_cose: &bundle.raw_cose,
            distributor_pubkey: &self.distributor_pubkey,
            expected_context,
            local_org_id: self.local_org_id.as_deref(),
            store: None,
            store_backend: self.store_backend.as_deref(),
            trust_floor: Some(self.trust_cache.trust_floor()),
            mandate_repo,
            clock,
        };

        compliance::verify(&req)
    }

    /// Inspects a signed PDF or QR image without cryptographic verification or `license.acap`.
    pub fn inspect_input(&self, input_bytes: &[u8]) -> Result<Option<EnvelopeBundle>> {
        compliance::inspect(input_bytes)
    }

    /// Extracts the Level-H print QR artifact from a signed PDF — requires ZERO private keys and
    /// ZERO `license.acap` (v1.6 §3.3).
    pub fn export_print_code(
        &self,
        signed_pdf_bytes: &[u8],
        channel: PrintChannel,
    ) -> Result<QrPrintArtifact> {
        compliance::export_print_code(signed_pdf_bytes, channel)
    }

    /// Extracts a styled print QR artifact with Pre-Flight Optical Readability Guard — requires
    /// ZERO private keys and ZERO `license.acap` (v1.6 §3.3 & §5.3).
    pub fn export_print_code_with_style(
        &self,
        signed_pdf_bytes: &[u8],
        style: &QrVisualStyle,
        size_mm: f64,
        center_logo_png: Option<&[u8]>,
    ) -> Result<(QrPrintArtifact, OpticalReadabilityReport)> {
        compliance::export_print_code_with_style(signed_pdf_bytes, style, size_mm, center_logo_png)
    }

    /// Stamps a derivative print-ready PDF using the classic bottom-right layout — requires ZERO
    /// private keys and ZERO `license.acap`.
    pub fn stamp_pdf_for_print(
        &self,
        signed_pdf_bytes: &[u8],
    ) -> Result<(Vec<u8>, QrPrintArtifact)> {
        compliance::stamp_pdf_for_print(signed_pdf_bytes)
    }

    /// Stamps a derivative print-ready PDF using v1.6 placement, visual style, Pre-Flight Optical
    /// Readability Guard, and AGT collision protection — requires ZERO private keys and ZERO
    /// `license.acap`.
    pub fn stamp_pdf_for_print_with_options(
        &self,
        signed_pdf_bytes: &[u8],
        options: &StampPdfOptions,
        center_logo_png: Option<&[u8]>,
    ) -> Result<(Vec<u8>, QrPrintArtifact, OpticalReadabilityReport)> {
        compliance::stamp_pdf_for_print_with_options(signed_pdf_bytes, options, center_logo_png)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    use chrono::{Duration, TimeZone};
    use ciborium::value::Value as CborValue;

    use super::*;
    use crate::clock::FixedClock;
    use crate::crypto::{
        decode_cbor_value, sign_mandate, sign_trust_bundle, Keypair,
    };
    use crate::license::{sign_sdk_license, LicenseMode, SDK_LICENSE_VERSION};
    use crate::model::{MandatePayload, OrganizationRecord};
    use crate::pdf;

    static SDK_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_sdk_dir(tag: &str) -> PathBuf {
        let seq = SDK_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "acap_sdk_ctx_test_{}_{}_{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct InMemoryErpStore {
        records: RwLock<BTreeMap<[u8; 32], Vec<u8>>>,
        last_sync: Option<DateTime<Utc>>,
    }

    impl InMemoryErpStore {
        fn new(last_sync: Option<DateTime<Utc>>) -> Self {
            Self {
                records: RwLock::new(BTreeMap::new()),
                last_sync,
            }
        }
    }

    impl GenerationStoreBackend for InMemoryErpStore {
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
            Ok(self.last_sync)
        }
    }

    struct MockTransport {
        next_bundle: Mutex<Option<Vec<u8>>>,
        last_seen_seq: Mutex<Option<u64>>,
    }

    impl TrustBundleTransport for MockTransport {
        fn fetch_latest_bundle(
            &self,
            _current_issued_at: Option<DateTime<Utc>>,
            current_sequence: Option<u64>,
        ) -> Result<Option<Vec<u8>>> {
            *self.last_seen_seq.lock().unwrap() = current_sequence;
            Ok(self.next_bundle.lock().unwrap().take())
        }
    }

    #[test]
    fn sdk_context_hot_reload_restart_anti_rollback_transport_and_custom_backend() {
        let dist_kp = Keypair::generate();
        let rogue_kp = Keypair::generate();
        let org_kp = Keypair::generate();
        let author_kp = Keypair::generate();

        let org_id = "org_ao_erp_01".to_string();
        let author_kid = "org_ao_erp_01:svc_erp:2026-11".to_string();
        let t0 = Utc.with_ymd_and_hms(2026, 11, 26, 12, 0, 0).unwrap();

        let mut pre_keys = BTreeMap::new();
        pre_keys.insert(author_kid.clone(), author_kp.public_hex());

        let tb_v1 = TrustBundlePayload {
            version: "2026-11-26".into(),
            sequence: 1,
            issued_at: t0,
            organizations: vec![OrganizationRecord {
                org_id: org_id.clone(),
                org_name: "ERP Emissor Lda".into(),
                tax_id: "5400001".into(),
                org_root_pubkey: org_kp.public_hex(),
                pre_registered_author_keys: pre_keys,
            }],
            revoked_kids: BTreeMap::new(),
            revoked_mandate_ids: BTreeMap::new(),
        };
        let tb_v1_cose =
            sign_trust_bundle(&tb_v1, dist_kp.secret_bytes(), "hangalo-root").unwrap();

        let mut tb_v2 = tb_v1.clone();
        tb_v2.version = "2026-11-28".into();
        tb_v2.sequence = 2;
        tb_v2.issued_at = t0 + Duration::days(2);
        let tb_v2_cose =
            sign_trust_bundle(&tb_v2, dist_kp.secret_bytes(), "hangalo-root").unwrap();

        let mut tb_v3 = tb_v2.clone();
        tb_v3.version = "2026-11-30".into();
        tb_v3.sequence = 3;
        tb_v3.issued_at = t0 + Duration::days(4);
        let tb_v3_cose =
            sign_trust_bundle(&tb_v3, dist_kp.secret_bytes(), "hangalo-root").unwrap();

        let rogue_v99_cose =
            sign_trust_bundle(&tb_v3, rogue_kp.secret_bytes(), "rogue-root").unwrap();

        let lic = SdkLicensePayload {
            version: SDK_LICENSE_VERSION.into(),
            license_id: "lic_erp_01".into(),
            licensee_name: "ERP Emissor Lda".into(),
            license_mode: LicenseMode::Enterprise,
            allowed_org_ids: vec![org_id.clone()],
            issued_at: t0,
            expires_at: t0 + Duration::days(180),
            tier: "enterprise".into(),
            features: vec!["pdf_sign".into(), "service_mandates".into()],
            max_monthly_signatures: None,
        };
        let lic_cose = sign_sdk_license(&lic, dist_kp.secret_bytes(), "hangalo-root").unwrap();

        let mnd = MandatePayload {
            mandate_id: "mnd_svc_01".into(),
            org_id: org_id.clone(),
            author_id: "svc_erp".into(),
            author_public_key_kid: author_kid.clone(),
            role: "Sistema de Faturacao".into(),
            issued_at: t0,
            expires_at: t0 + Duration::days(90),
            scope: "automated_invoicing".into(),
        };
        let mnd_cose = sign_mandate(&mnd, org_kp.secret_bytes()).unwrap();
        let sample_pdf = pdf::create_sample_pdf("Fatura ERP", &["Total: 1000.00 AOA"]).unwrap();

        let data_dir = temp_sdk_dir("hot_reload");
        let erp_store = Arc::new(InMemoryErpStore::new(Some(t0 + Duration::days(5))));

        let ctx = AcapSdkContext::new_at(
            dist_kp.public_bytes(),
            &data_dir,
            &tb_v1_cose,
            Some(&lic_cose),
            Some(erp_store.clone()),
            Some(org_id.clone()),
            t0,
        )
        .unwrap();
        assert_eq!(ctx.active_trust_bundle().payload.sequence, 1);

        // 1. Rogue bundle reload fails and leaves v1 completely intact!
        assert!(ctx
            .reload_trust_bundle_bytes(&rogue_v99_cose, t0 + Duration::days(1))
            .is_err());
        assert_eq!(ctx.active_trust_bundle().payload.sequence, 1);

        // 2. Valid hot-reload to v2 succeeds atomically
        let loaded_v2 = ctx
            .reload_trust_bundle_bytes(&tb_v2_cose, t0 + Duration::days(2))
            .unwrap();
        assert_eq!(loaded_v2.sequence, 2);
        assert_eq!(ctx.active_trust_bundle().payload.sequence, 2);

        // 3. Hot-reload rollback to v1 rejected with TrustBundleRollbackRejected & v2 stays active
        assert!(matches!(
            ctx.reload_trust_bundle_bytes(&tb_v1_cose, t0 + Duration::days(3))
                .unwrap_err(),
            AcapError::TrustBundleRollbackRejected {
                bundle_seq: 1,
                floor_seq: 2,
                ..
            }
        ));
        assert_eq!(ctx.active_trust_bundle().payload.sequence, 2);

        // 4. Sync via pluggable TrustBundleTransport advances v2 -> v3, then returns false on None
        let transport = MockTransport {
            next_bundle: Mutex::new(Some(tb_v3_cose.clone())),
            last_seen_seq: Mutex::new(None),
        };
        assert!(ctx
            .sync_trust_bundle_via_transport(&transport, t0 + Duration::days(4))
            .unwrap());
        assert_eq!(*transport.last_seen_seq.lock().unwrap(), Some(2));
        assert_eq!(ctx.active_trust_bundle().payload.sequence, 3);
        assert!(!ctx
            .sync_trust_bundle_via_transport(&transport, t0 + Duration::days(4))
            .unwrap());

        // 5. Sign PDF via AcapSdkContext -> persists canonical bstr GenerationRecord to custom backend
        let sign_clock = FixedClock::new(t0 + Duration::days(4));
        let sign_out = ctx
            .sign_pdf(&SdkSignParams {
                document_bytes: &sample_pdf,
                author_private_key: author_kp.secret_bytes(),
                mandate_cose: &mnd_cose,
                context_claims: BTreeMap::new(),
                critical_fields: BTreeMap::new(),
                predecessor_manifest_hash: None,
                format_override: None,
                requested_features: &["pdf_sign", "service_mandates"],
                company_profile: None,
                detect_agt_qr: false,
                clock: &sign_clock,
            })
            .unwrap();

        // Confirm SignOutput.generation_record_cbor encodes COSE blobs as canonical CBOR bstr
        assert!(!sign_out.generation_record_cbor.is_empty());
        let cbor_root = decode_cbor_value(&sign_out.generation_record_cbor).unwrap();
        if let CborValue::Map(entries) = cbor_root {
            for field in ["envelope_sha256", "mandate_cose", "attestation_cose", "print_cose"] {
                let val = entries
                    .iter()
                    .find_map(|(k, v)| matches!(k, CborValue::Text(s) if s == field).then_some(v))
                    .unwrap();
                assert!(matches!(val, CborValue::Bytes(_)), "expected bstr for {field}");
            }
        } else {
            panic!("expected CBOR map");
        }
        assert!(erp_store
            .get_record(&sign_out.envelope_sha256)
            .unwrap()
            .is_some());

        // Export QR & verify printed image resolves cleanly via pluggable InMemoryErpStore
        let qr = ctx
            .export_print_code(&sign_out.signed_document, PrintChannel::Qr)
            .unwrap();
        let v_res = ctx
            .verify_input(&qr.png_bytes, BTreeMap::new(), None, &sign_clock)
            .unwrap();
        assert!(v_res.is_valid);
        assert!(v_res.source.index_resolved);

        // 6. Simulate process restart via open_from_data_dir: succeeds with persisted v3
        drop(ctx);
        let reopened = AcapSdkContext::open_from_data_dir_at(
            dist_kp.public_bytes(),
            &data_dir,
            Some(erp_store.clone()),
            Some(org_id.clone()),
            t0 + Duration::days(5),
        )
        .unwrap();
        assert_eq!(reopened.active_trust_bundle().payload.sequence, 3);
        assert!(reopened.active_license().is_some());
        drop(reopened);

        // 7. Offline disk rollback attack between restarts: overwrite current.acap-tb with v1
        //    MUST be rejected with TrustBundleRollbackRejected by open_from_data_dir!
        fs::write(data_dir.join("trust").join("current.acap-tb"), &tb_v1_cose).unwrap();
        let restart_err = AcapSdkContext::open_from_data_dir_at(
            dist_kp.public_bytes(),
            &data_dir,
            Some(erp_store),
            Some(org_id),
            t0 + Duration::days(5),
        )
        .err()
        .expect("offline rollback must fail on restart");
        assert!(matches!(
            restart_err,
            AcapError::TrustBundleRollbackRejected {
                bundle_seq: 1,
                floor_seq: 3,
                ..
            }
        ));

        let _ = fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn sdk_context_without_license_blocks_sign_while_verify_inspect_and_print_stay_unlocked() {
        let dist_kp = Keypair::generate();
        let org_kp = Keypair::generate();
        let author_kp = Keypair::generate();

        let org_id = "org_ao_lic_test".to_string();
        let author_kid = "org_ao_lic_test:usr_1:2026-11".to_string();
        let t0 = Utc.with_ymd_and_hms(2026, 11, 26, 12, 0, 0).unwrap();

        let mut pre_keys = BTreeMap::new();
        pre_keys.insert(author_kid.clone(), author_kp.public_hex());

        let tb = TrustBundlePayload {
            version: "2026-11-26".into(),
            sequence: 1,
            issued_at: t0,
            organizations: vec![OrganizationRecord {
                org_id: org_id.clone(),
                org_name: "Empresa Teste Lda".into(),
                tax_id: "5400002".into(),
                org_root_pubkey: org_kp.public_hex(),
                pre_registered_author_keys: pre_keys,
            }],
            revoked_kids: BTreeMap::new(),
            revoked_mandate_ids: BTreeMap::new(),
        };
        let tb_cose = sign_trust_bundle(&tb, dist_kp.secret_bytes(), "hangalo-root").unwrap();

        let mnd = MandatePayload {
            mandate_id: "mnd_1".into(),
            org_id: org_id.clone(),
            author_id: "usr_1".into(),
            author_public_key_kid: author_kid,
            role: "Diretor".into(),
            issued_at: t0,
            expires_at: t0 + Duration::days(120),
            scope: "general".into(),
        };
        let mnd_cose = sign_mandate(&mnd, org_kp.secret_bytes()).unwrap();
        let sample_pdf = pdf::create_sample_pdf("Contrato", &["Linha 1"]).unwrap();

        let short_lic = SdkLicensePayload {
            version: SDK_LICENSE_VERSION.into(),
            license_id: "lic_short".into(),
            licensee_name: "Empresa Teste Lda".into(),
            license_mode: LicenseMode::OemPartner,
            allowed_org_ids: vec!["*".into()],
            issued_at: t0,
            expires_at: t0 + Duration::days(10),
            tier: "oem_isv".into(),
            features: vec!["pdf_sign".into()],
            max_monthly_signatures: None,
        };
        let short_lic_cose =
            sign_sdk_license(&short_lic, dist_kp.secret_bytes(), "hangalo-root").unwrap();

        let data_dir = temp_sdk_dir("asymmetric_license");
        // Start with NO license loaded
        let ctx = AcapSdkContext::new_at(
            dist_kp.public_bytes(),
            &data_dir,
            &tb_cose,
            None,
            None,
            Some(org_id),
            t0,
        )
        .unwrap();

        let day1 = FixedClock::new(t0 + Duration::days(1));
        assert!(matches!(
            ctx.sign_pdf(&SdkSignParams {
                document_bytes: &sample_pdf,
                author_private_key: author_kp.secret_bytes(),
                mandate_cose: &mnd_cose,
                context_claims: BTreeMap::new(),
                critical_fields: BTreeMap::new(),
                predecessor_manifest_hash: None,
                format_override: None,
                requested_features: &["pdf_sign"],
                company_profile: None,
                detect_agt_qr: false,
                clock: &day1,
            })
            .unwrap_err(),
            AcapError::LicenseMissing
        ));

        // Hot-reload valid OEM wildcard license -> sign succeeds with <=30d expiring-soon warning
        ctx.reload_license_bytes(&short_lic_cose).unwrap();
        let signed = ctx
            .sign_pdf(&SdkSignParams {
                document_bytes: &sample_pdf,
                author_private_key: author_kp.secret_bytes(),
                mandate_cose: &mnd_cose,
                context_claims: BTreeMap::new(),
                critical_fields: BTreeMap::new(),
                predecessor_manifest_hash: None,
                format_override: None,
                requested_features: &["pdf_sign"],
                company_profile: None,
                detect_agt_qr: false,
                clock: &day1,
            })
            .unwrap();
        assert!(signed
            .advisories
            .iter()
            .any(|a| a.code == "SDK_LICENSE_EXPIRING_SOON"));

        // After license expires (day 20): sign_pdf is blocked with LicenseExpiredForSigning,
        // while verify_input, inspect_input, export_print_code, and stamp_pdf_for_print stay 100% unlocked!
        let day20 = FixedClock::new(t0 + Duration::days(20));
        assert!(matches!(
            ctx.sign_pdf(&SdkSignParams {
                document_bytes: &sample_pdf,
                author_private_key: author_kp.secret_bytes(),
                mandate_cose: &mnd_cose,
                context_claims: BTreeMap::new(),
                critical_fields: BTreeMap::new(),
                predecessor_manifest_hash: None,
                format_override: None,
                requested_features: &["pdf_sign"],
                company_profile: None,
                detect_agt_qr: false,
                clock: &day20,
            })
            .unwrap_err(),
            AcapError::LicenseExpiredForSigning { .. }
        ));

        let v_dig = ctx
            .verify_input(&signed.signed_document, BTreeMap::new(), None, &day20)
            .unwrap();
        assert!(v_dig.is_valid);
        assert!(ctx.inspect_input(&signed.signed_document).unwrap().is_some());
        let qr = ctx
            .export_print_code(&signed.signed_document, PrintChannel::Auto)
            .unwrap();
        assert_eq!(qr.short_code, signed.short_code);
        let (stamped, _) = ctx.stamp_pdf_for_print(&signed.signed_document).unwrap();
        assert!(lopdf::Document::load_mem(&stamped).is_ok());

        let _ = fs::remove_dir_all(&data_dir);
    }
}
