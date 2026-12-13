//! `DesktopService`: 1:1 offline backend service for all 4 ACAP Desktop screens.
//!
//! Disk layout under `<app_dir>`:
//! ```text
//! <app_dir>/
//!   ├── config.json                 # local_org_id, lan_sync_dir, persistent device_uuid
//!   ├── trust/
//!   │     ├── hangalo.pub           # pinned Hangalo Ed25519 distributor root public key
//!   │     ├── current.acap-tb       # active verified TrustBundle COSE_Sign1
//!   │     └── trust_floor.json      # persistent anti-rollback TrustFloor watermark
//!   ├── mandates/
//!   │     └── <mandate_id>.acap-mnd # imported verified corporate mandates
//!   ├── store/                      # GenerationStore (records/, templates/, profile/, sync_state.json)
//!   └── vault/                      # LocalKeyVault (*.acap-vault, admin_auth.json)
//! ```

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use acap_core::clock::{self, ClockProvider, SystemClock};
use acap_core::crypto::{
    encode_print_projection_cbor, inspect_mandate_unverified, parse_public_key_bytes,
    parse_secret_key_bytes, sha256, sign_cose_sign1,
};
use acap_core::{
    create_sample_invoice_pdf_with_agt_qr, detect_existing_page_qrs, encode_print_qr_with_style,
    extract_agt_portal_url, inspect, sign, stamp_pdf_for_print_with_options,
    stamp_pdf_with_options, verify, verify_mandate, verify_trust_bundle, AcapError, Advisory,
    ClockStatus, CompanyContacts, CompanyLogo, CompanyProfile, DefaultQrStyle, DetectedPageQr,
    DocumentTemplate, GenerationStore, GenerationStoreBackend, LegalIdentityView,
    MandateRepository, OpticalReadabilityReport, OrganizationRecord, PageSelection,
    PrintProjectionPayload, PrintStampCaption, QrPlacement, QrVisualStyle, SignRequest,
    StampPdfOptions, SyncReport, SyncState, TrustBundlePayload, TrustDataReport, TrustFloor,
    TrustFloorStore, VerificationResult, VerifyRequest, COMPANY_PROFILE_SCHEMA_VERSION,
    MAX_CRITICAL_FIELDS_CBOR_BYTES,
};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chrono::{DateTime, TimeZone, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{DesktopError, DesktopResult};
use crate::vault::{AdminSessionDto, Argon2Params, LocalKeyVault, VaultKeyEntry};

static SERVICE_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn default_true() -> bool {
    true
}

/// Persistent workstation settings stored in `<app_dir>/config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopConfig {
    #[serde(default)]
    pub local_org_id: Option<String>,
    #[serde(default)]
    pub lan_sync_dir: Option<String>,
    pub device_uuid: String,
}

/// Public summary of an organization registered in `.acap-tb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationSummaryDto {
    pub org_id: String,
    pub org_name: String,
    pub tax_id: String,
    pub org_root_pubkey: String,
    pub pre_registered_kids: Vec<String>,
}

/// Public summary of an imported `.acap-mnd` corporate mandate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MandateSummaryDto {
    pub mandate_id: String,
    pub org_id: String,
    pub author_id: String,
    pub author_public_key_kid: String,
    pub role: String,
    pub scope: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub is_expired: bool,
    pub is_revoked: bool,
    pub has_vault_key: bool,
}

/// Aggregated workstation status returned to the desktop shell across all 4 screens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceStatusDto {
    pub app_dir: String,
    pub distributor_pubkey_hex: Option<String>,
    pub trust_bundle_loaded: bool,
    pub trust_data: Option<TrustDataReport>,
    pub trust_floor: Option<TrustFloor>,
    pub organizations: Vec<OrganizationSummaryDto>,
    pub local_org_id: Option<String>,
    pub legal_identity: Option<LegalIdentityView>,
    pub legal_org_root_pubkey: Option<String>,
    pub pre_registered_author_keys: BTreeMap<String, String>,
    pub vault_keys: Vec<VaultKeyEntry>,
    pub mandates: Vec<MandateSummaryDto>,
    pub templates_count: usize,
    pub records_count: usize,
    pub company_profile_configured: bool,
    pub lan_sync_dir: Option<String>,
    pub sync_state: SyncState,
    pub device_uuid: String,
    pub admin_configured: bool,
    pub admin_unlocked: bool,
}

/// Result returned when applying a verified `.acap-tb` TrustBundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyTrustBundleResult {
    pub trust_data: TrustDataReport,
    pub trust_floor: TrustFloor,
    pub organizations_count: usize,
    pub legal_identity: Option<LegalIdentityView>,
}

/// Administrator Mode configuration status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminStatusDto {
    pub admin_configured: bool,
    pub admin_unlocked: bool,
}

/// Input for live deterministic CBOR byte budget estimation (`<= 256 B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstimateCborBudgetInput {
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub raw_fields: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub include_device_uuid: bool,
}

/// Result of deterministic CBOR byte budget estimation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CborBudgetDto {
    pub bytes: usize,
    pub max_bytes: usize,
    pub within_budget: bool,
    pub validation_errors: Vec<String>,
    pub canonical_fields: BTreeMap<String, serde_json::Value>,
}

/// Result of scanning a PDF page for pre-existing QR codes (including AGT fiscal QR).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectPageQrsResponse {
    pub page: u32,
    pub qrs: Vec<DetectedPageQr>,
    pub agt_portal_url: Option<String>,
}

/// Input for live QR stamp preview and 2-stage Pre-Flight Optical Readability check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreviewQrStampInput {
    #[serde(default)]
    pub sample_pdf_base64: Option<String>,
    #[serde(default)]
    pub placement: QrPlacement,
    #[serde(default)]
    pub style: QrVisualStyle,
    #[serde(default)]
    pub include_logo: bool,
    #[serde(default)]
    pub template_id: Option<String>,
}

/// Live preview output including PNG preview, optical report, AGT zones, and real-time errors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreviewQrStampResponse {
    pub passed: bool,
    pub qr_png_base64: Option<String>,
    pub short_code: Option<String>,
    pub report: Option<OpticalReadabilityReport>,
    pub detected_qrs: Vec<DetectedPageQr>,
    pub agt_portal_url: Option<String>,
    pub collision_detected: bool,
    pub collision_page: Option<u32>,
    pub collision_bbox_mm: Option<[f64; 4]>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub recommended_size_mm: Option<f64>,
    pub actual_module_size_mm: Option<f64>,
}

/// Input for signing a PDF document via `DesktopService::sign_document`.
///
/// Note: `include_visible_qr` explicitly defaults to `false` per v1.6 §6.2.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignDocumentInput {
    pub pdf_base64: String,
    pub author_kid: String,
    pub passphrase: String,
    pub mandate_id: String,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub raw_fields: BTreeMap<String, String>,
    /// Explicit visible QR opt-in; strictly defaults to `false` (v1.6 §6.2).
    #[serde(default)]
    pub include_visible_qr: bool,
    #[serde(default)]
    pub detect_agt_qr: Option<bool>,
    #[serde(default = "default_true")]
    pub include_device_uuid: bool,
    #[serde(default)]
    pub qr_placement: Option<QrPlacement>,
    #[serde(default)]
    pub qr_visual_style: Option<QrVisualStyle>,
    #[serde(default = "default_true")]
    pub prevent_qr_collision: bool,
}

/// Output of `DesktopService::sign_document`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignDocumentResult {
    pub signed_pdf_base64: String,
    pub print_pdf_base64: Option<String>,
    pub qr_png_base64: Option<String>,
    pub envelope_sha256: String,
    pub short_code: String,
    pub signed_at: DateTime<Utc>,
    pub critical_fields_cbor_bytes: usize,
    pub trust_data: TrustDataReport,
    pub clock_status: ClockStatus,
    pub advisories: Vec<Advisory>,
    pub optical_report: Option<OpticalReadabilityReport>,
    pub agt_portal_url: Option<String>,
}

/// Input for zero-key derivative print export from an already-signed PDF.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExportPrintInput {
    pub signed_pdf_base64: String,
    #[serde(default)]
    pub placement: QrPlacement,
    #[serde(default)]
    pub style: QrVisualStyle,
    #[serde(default)]
    pub use_company_logo: bool,
    #[serde(default = "default_true")]
    pub prevent_qr_collision: bool,
}

/// Output of zero-key derivative print export.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExportPrintResult {
    pub print_pdf_base64: String,
    pub qr_png_base64: String,
    pub short_code: String,
    pub qr_version: i16,
    pub optical_report: OpticalReadabilityReport,
}

/// Input for verifying a signed PDF or printed scan/photo/webcam snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyArtifactInput {
    pub input_base64: String,
    #[serde(default)]
    pub expected_context: BTreeMap<String, serde_json::Value>,
}

/// Self-declared operational profile metadata extracted from `context_claims.company_profile`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DeclaredCompanyProfileDto {
    #[serde(default)]
    pub trade_name: Option<String>,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub contacts: Option<CompanyContacts>,
    #[serde(default)]
    pub center_logo_sha256: Option<String>,
}

/// Complete verification response separating Hangalo-verified legal identity from declared operational claims.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DesktopVerifyResponse {
    pub verification: VerificationResult,
    pub legal_identity: Option<LegalIdentityView>,
    pub declared_company_profile: Option<DeclaredCompanyProfileDto>,
    pub agt_portal_url: Option<String>,
    pub trust_floor: Option<TrustFloor>,
}

/// Output of saving or importing a validated `.acap-tpl` template.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SaveTemplateResult {
    pub template: DocumentTemplate,
    pub optical_report: Option<OpticalReadabilityReport>,
    pub worst_case_cbor_bytes: usize,
}

/// Offline desktop backend service coordinating trust bundles, mandates, encrypted vault,
/// templates, company profile, signing, print stamping, verification, and LAN workspace sync.
pub struct DesktopService {
    app_dir: PathBuf,
    trust_dir: PathBuf,
    mandates_dir: PathBuf,
    store: GenerationStore,
    trust_floor: TrustFloorStore,
    vault: LocalKeyVault,
    config: Mutex<DesktopConfig>,
    clock: Arc<dyn ClockProvider>,
}

impl DesktopService {
    /// Opens or initializes an ACAP Desktop workspace under `app_dir` using the OS clock and
    /// production strong Argon2id vault parameters.
    pub fn open(app_dir: impl AsRef<Path>) -> DesktopResult<Self> {
        Self::open_with_options(app_dir, Arc::new(SystemClock), Argon2Params::strong())
    }

    /// Opens or initializes an ACAP Desktop workspace with custom `ClockProvider` and Argon2id
    /// KDF parameters (primarily for deterministic offline testing).
    pub fn open_with_options(
        app_dir: impl AsRef<Path>,
        clock: Arc<dyn ClockProvider>,
        kdf_params: Argon2Params,
    ) -> DesktopResult<Self> {
        let app_dir = app_dir.as_ref().to_path_buf();
        let trust_dir = app_dir.join("trust");
        let mandates_dir = app_dir.join("mandates");
        let store_dir = app_dir.join("store");
        let vault_dir = app_dir.join("vault");

        fs::create_dir_all(&app_dir)?;
        fs::create_dir_all(&trust_dir)?;
        fs::create_dir_all(&mandates_dir)?;

        let store = GenerationStore::open(&store_dir)?;
        let trust_floor = TrustFloorStore::open(&trust_dir)?;
        let vault = LocalKeyVault::open_with_kdf_params(&vault_dir, kdf_params)?;
        let config = load_or_init_config(&app_dir.join("config.json"))?;

        Ok(Self {
            app_dir,
            trust_dir,
            mandates_dir,
            store,
            trust_floor,
            vault,
            config: Mutex::new(config),
            clock,
        })
    }

    /// Returns the workspace root directory.
    pub fn app_dir(&self) -> &Path {
        &self.app_dir
    }

    /// Returns a reference to the underlying encrypted local key vault.
    pub fn vault(&self) -> &LocalKeyVault {
        &self.vault
    }

    /// Returns a reference to the underlying `GenerationStore`.
    pub fn store(&self) -> &GenerationStore {
        &self.store
    }

    /// Returns a reference to the persistent `TrustFloorStore` under `trust/trust_floor.json`.
    pub fn trust_floor(&self) -> &TrustFloorStore {
        &self.trust_floor
    }

    fn config_path(&self) -> PathBuf {
        self.app_dir.join("config.json")
    }

    fn distributor_pubkey_path(&self) -> PathBuf {
        self.trust_dir.join("hangalo.pub")
    }

    fn trust_bundle_path(&self) -> PathBuf {
        self.trust_dir.join("current.acap-tb")
    }

    fn config_snapshot(&self) -> DesktopConfig {
        self.config
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn update_config<F>(&self, mutate: F) -> DesktopResult<DesktopConfig>
    where
        F: FnOnce(&mut DesktopConfig),
    {
        let mut guard = self.config.lock().unwrap_or_else(|p| p.into_inner());
        mutate(&mut guard);
        let json = serde_json::to_vec_pretty(&*guard)
            .map_err(|e| DesktopError::InvalidInput(format!("failed to serialize config.json: {e}")))?;
        atomic_write_file(&self.config_path(), &json)?;
        Ok(guard.clone())
    }

    fn load_distributor_pubkey(&self) -> DesktopResult<Option<[u8; 32]>> {
        let path = self.distributor_pubkey_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read(&path)?;
        let pk = parse_public_key_bytes(&raw)?;
        Ok(Some(pk))
    }

    fn require_distributor_pubkey(&self) -> DesktopResult<[u8; 32]> {
        self.load_distributor_pubkey()?.ok_or_else(|| {
            DesktopError::NotConfigured(
                "Hangalo distributor public key (trust/hangalo.pub) is not configured".into(),
            )
        })
    }

    fn load_verified_trust_bundle(&self) -> DesktopResult<Option<(Vec<u8>, TrustBundlePayload)>> {
        let tb_path = self.trust_bundle_path();
        if !tb_path.exists() {
            return Ok(None);
        }
        let Some(dist_pub) = self.load_distributor_pubkey()? else {
            return Ok(None);
        };
        let bytes = fs::read(&tb_path)?;
        let (payload, _) = verify_trust_bundle(&bytes, &dist_pub)?;
        Ok(Some((bytes, payload)))
    }

    fn require_verified_trust_bundle(&self) -> DesktopResult<(Vec<u8>, TrustBundlePayload, [u8; 32])> {
        let dist_pub = self.require_distributor_pubkey()?;
        let tb_path = self.trust_bundle_path();
        if !tb_path.exists() {
            return Err(DesktopError::NotConfigured(
                "no active TrustBundle (.acap-tb) has been applied yet".into(),
            ));
        }
        let bytes = fs::read(&tb_path)?;
        let (payload, _) = verify_trust_bundle(&bytes, &dist_pub)?;
        Ok((bytes, payload, dist_pub))
    }

    fn resolve_active_org<'a>(
        bundle: &'a TrustBundlePayload,
        local_org_id: Option<&str>,
    ) -> Option<&'a OrganizationRecord> {
        if let Some(id) = local_org_id {
            if let Some(org) = bundle.find_org(id) {
                return Some(org);
            }
        }
        bundle.organizations.first()
    }

    // =========================================================================
    // Workspace, TrustBundle, Mandates & LAN Sync
    // =========================================================================

    /// Returns the complete workstation state across all 4 desktop screens.
    pub fn get_workspace_status(&self) -> DesktopResult<WorkspaceStatusDto> {
        let now = self.clock.now();
        let cfg = self.config_snapshot();
        let dist_pub = self.load_distributor_pubkey()?;
        let trust_floor = self.trust_floor.read_floor()?;

        let loaded_tb = match self.load_verified_trust_bundle() {
            Ok(opt) => opt,
            Err(_) => None,
        };

        let (trust_data, organizations, active_org) = if let Some((_, ref bundle)) = loaded_tb {
            let td = clock::evaluate_trust_bundle_freshness(now, bundle);
            let orgs: Vec<OrganizationSummaryDto> = bundle
                .organizations
                .iter()
                .map(|o| OrganizationSummaryDto {
                    org_id: o.org_id.clone(),
                    org_name: o.org_name.clone(),
                    tax_id: o.tax_id.clone(),
                    org_root_pubkey: o.org_root_pubkey.clone(),
                    pre_registered_kids: o.pre_registered_author_keys.keys().cloned().collect(),
                })
                .collect();
            let active = Self::resolve_active_org(bundle, cfg.local_org_id.as_deref()).cloned();
            (Some(td), orgs, active)
        } else {
            (None, Vec::new(), None)
        };

        let legal_identity = active_org.as_ref().map(LegalIdentityView::from_org_record);
        let legal_org_root_pubkey = active_org.as_ref().map(|o| o.org_root_pubkey.clone());
        let pre_registered_author_keys = active_org
            .as_ref()
            .map(|o| o.pre_registered_author_keys.clone())
            .unwrap_or_default();

        let vault_keys = self.vault.list_keys()?;
        let vault_kid_set: HashSet<&str> = vault_keys.iter().map(|k| k.kid.as_str()).collect();
        let mandates = self.list_mandate_summaries(
            loaded_tb.as_ref().map(|(_, b)| b),
            &vault_kid_set,
            now,
        )?;

        let templates_count = self.store.list_templates()?.len();
        let records_count = self.store.list_record_hashes()?.len();
        let company_profile_configured = self.store.load_company_profile()?.is_some();
        let sync_state = self.store.read_sync_state()?;
        let admin_configured = self.vault.is_admin_configured()?;
        let admin_unlocked = self.vault.is_admin_unlocked_at(now);

        Ok(WorkspaceStatusDto {
            app_dir: self.app_dir.display().to_string(),
            distributor_pubkey_hex: dist_pub.map(hex::encode),
            trust_bundle_loaded: loaded_tb.is_some(),
            trust_data,
            trust_floor,
            organizations,
            local_org_id: cfg.local_org_id.or_else(|| legal_identity.as_ref().map(|l| l.org_id.clone())),
            legal_identity,
            legal_org_root_pubkey,
            pre_registered_author_keys,
            vault_keys,
            mandates,
            templates_count,
            records_count,
            company_profile_configured,
            lan_sync_dir: cfg.lan_sync_dir,
            sync_state,
            device_uuid: cfg.device_uuid,
            admin_configured,
            admin_unlocked,
        })
    }

    /// Selects the active `local_org_id` for this workstation and persists `config.json`.
    pub fn set_local_org_id(&self, org_id: &str) -> DesktopResult<WorkspaceStatusDto> {
        let org_id = org_id.trim();
        if org_id.is_empty() {
            return Err(DesktopError::InvalidInput("org_id cannot be empty".into()));
        }
        if let Some((_, bundle)) = self.load_verified_trust_bundle()? {
            if bundle.find_org(org_id).is_none() {
                return Err(DesktopError::NotFound(format!(
                    "organization '{org_id}' is not present in the active TrustBundle"
                )));
            }
        }
        self.update_config(|cfg| {
            cfg.local_org_id = Some(org_id.to_string());
        })?;
        self.get_workspace_status()
    }

    /// Pins the Hangalo distributor Ed25519 public key into `trust/hangalo.pub`.
    pub fn configure_distributor_pubkey(
        &self,
        pubkey_hex: &str,
    ) -> DesktopResult<WorkspaceStatusDto> {
        let parsed = parse_public_key_bytes(pubkey_hex.trim().as_bytes())?;
        let canonical_hex = hex::encode(parsed);
        atomic_write_file(&self.distributor_pubkey_path(), canonical_hex.as_bytes())?;
        self.get_workspace_status()
    }

    /// Verifies a `.acap-tb` TrustBundle against `trust/hangalo.pub`, enforces persistent
    /// `TrustFloor` anti-rollback (`trust/trust_floor.json`), and saves atomically to
    /// `trust/current.acap-tb`.
    pub fn apply_trust_bundle(&self, bundle_bytes: &[u8]) -> DesktopResult<ApplyTrustBundleResult> {
        if bundle_bytes.is_empty() {
            return Err(DesktopError::InvalidInput("TrustBundle file is empty".into()));
        }
        let dist_pub = self.require_distributor_pubkey()?;
        let (bundle, _) = verify_trust_bundle(bundle_bytes, &dist_pub)?;
        let now = self.clock.now();

        // Enforce persistent anti-rollback watermark BEFORE replacing current.acap-tb.
        let trust_floor = self.trust_floor.check_and_advance(&bundle, now)?;
        atomic_write_file(&self.trust_bundle_path(), bundle_bytes)?;

        // Auto-select the first organization if local_org_id has not been selected yet.
        let cfg = self.config_snapshot();
        let selected_org_id = if cfg.local_org_id.is_none() && !bundle.organizations.is_empty() {
            let first_id = bundle.organizations[0].org_id.clone();
            self.update_config(|c| {
                c.local_org_id = Some(first_id.clone());
            })?;
            Some(first_id)
        } else {
            cfg.local_org_id
        };

        let legal_identity = Self::resolve_active_org(&bundle, selected_org_id.as_deref())
            .map(LegalIdentityView::from_org_record);
        let trust_data = clock::evaluate_trust_bundle_freshness(now, &bundle);

        Ok(ApplyTrustBundleResult {
            trust_data,
            trust_floor,
            organizations_count: bundle.organizations.len(),
            legal_identity,
        })
    }

    /// Verifies an `.acap-mnd` corporate mandate against the active `.acap-tb` and persists it
    /// into `<app_dir>/mandates/`.
    pub fn import_mandate(&self, mandate_bytes: &[u8]) -> DesktopResult<MandateSummaryDto> {
        if mandate_bytes.is_empty() {
            return Err(DesktopError::InvalidInput("mandate file is empty".into()));
        }
        let (_, bundle, _) = self.require_verified_trust_bundle()?;
        let mut repo = MandateRepository::load_from_dir(&self.mandates_dir)?;
        let mandate = repo.import_verified_mandate(&self.mandates_dir, mandate_bytes, &bundle)?;

        let now = self.clock.now();
        let vault_keys = self.vault.list_keys()?;
        let has_vault_key = vault_keys
            .iter()
            .any(|k| k.kid == mandate.author_public_key_kid);

        Ok(MandateSummaryDto {
            is_expired: now > mandate.expires_at,
            is_revoked: bundle.is_mandate_revoked_at(&mandate.mandate_id, now)
                || bundle.is_kid_revoked_at(&mandate.author_public_key_kid, now),
            has_vault_key,
            mandate_id: mandate.mandate_id,
            org_id: mandate.org_id,
            author_id: mandate.author_id,
            author_public_key_kid: mandate.author_public_key_kid,
            role: mandate.role,
            scope: mandate.scope,
            issued_at: mandate.issued_at,
            expires_at: mandate.expires_at,
        })
    }

    /// Configures (or clears) the shared LAN / USB sync directory path in `config.json`.
    pub fn set_lan_sync_dir(&self, path: Option<&str>) -> DesktopResult<WorkspaceStatusDto> {
        let cleaned = match path {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            None => None,
        };
        self.update_config(|cfg| {
            cfg.lan_sync_dir = cleaned;
        })?;
        self.get_workspace_status()
    }

    /// Runs lock-free bidirectional LAN synchronization of `records/`, `templates/*.acap-tpl`,
    /// and `profile/company_profile.json` against the configured `lan_sync_dir`.
    pub fn sync_lan_workspace(&self) -> DesktopResult<SyncReport> {
        let cfg = self.config_snapshot();
        let lan_dir = cfg.lan_sync_dir.as_deref().ok_or_else(|| {
            DesktopError::NotConfigured(
                "LAN synchronization directory is not configured (call set_lan_sync_dir first)"
                    .into(),
            )
        })?;
        let report = self.store.sync_workspace_from_lan_dir(
            lan_dir,
            cfg.local_org_id.as_deref(),
            self.clock.now(),
        )?;
        Ok(report)
    }

    // =========================================================================
    // Vault & Admin Mode
    // =========================================================================

    pub fn vault_list_keys(&self) -> DesktopResult<Vec<VaultKeyEntry>> {
        self.vault.list_keys()
    }

    pub fn vault_generate_key(
        &self,
        kid: &str,
        label: &str,
        passphrase: &str,
    ) -> DesktopResult<VaultKeyEntry> {
        self.vault.generate_and_seal_key(kid, label, passphrase)
    }

    pub fn vault_import_key_hex(
        &self,
        kid: &str,
        label: &str,
        passphrase: &str,
        secret_key_hex: &str,
    ) -> DesktopResult<VaultKeyEntry> {
        let secret: Zeroizing<[u8; 32]> = parse_secret_key_bytes(secret_key_hex.trim().as_bytes())?;
        self.vault
            .import_and_seal_key(kid, label, passphrase, &secret)
    }

    pub fn vault_delete_key(&self, kid: &str) -> DesktopResult<()> {
        self.vault.delete_key(kid)
    }

    pub fn admin_configure_passphrase(&self, passphrase: &str) -> DesktopResult<AdminStatusDto> {
        self.vault.configure_admin_passphrase(passphrase)?;
        Ok(AdminStatusDto {
            admin_configured: true,
            admin_unlocked: self.vault.is_admin_unlocked_at(self.clock.now()),
        })
    }

    pub fn admin_unlock(&self, passphrase: &str) -> DesktopResult<AdminSessionDto> {
        self.vault
            .verify_admin_passphrase_at(passphrase, self.clock.now())
    }

    pub fn admin_lock(&self) {
        self.vault.lock_admin();
    }

    // =========================================================================
    // CBOR Budget, AGT Detection & Live QR Preview
    // =========================================================================

    /// Estimates the exact deterministic CBOR byte consumption (`<= 256 B`) of live operator inputs
    /// and collects per-field validation errors without blocking partial form entry.
    pub fn estimate_cbor_budget(
        &self,
        input: &EstimateCborBudgetInput,
    ) -> DesktopResult<CborBudgetDto> {
        let cfg = self.config_snapshot();
        let device_uuid = input
            .include_device_uuid
            .then_some(cfg.device_uuid.as_str());

        let mut validation_errors = Vec::new();
        let mut canonical_fields: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        let mut measured_fields: BTreeMap<String, serde_json::Value> = BTreeMap::new();

        if let Some(ref tpl_id) = input.template_id {
            let trimmed_id = tpl_id.trim();
            if !trimmed_id.is_empty() {
                let template = self.store.load_template(trimmed_id)?.ok_or_else(|| {
                    DesktopError::NotFound(format!("template '{trimmed_id}' not found"))
                })?;

                let defined: HashSet<&str> = template
                    .critical_fields
                    .iter()
                    .map(|f| f.key.as_str())
                    .collect();
                for k in input.raw_fields.keys() {
                    if !defined.contains(k.as_str()) {
                        validation_errors.push(format!(
                            "unexpected field '{k}' not defined in template '{}'",
                            template.template_id
                        ));
                    }
                }

                for field in &template.critical_fields {
                    let candidate = input
                        .raw_fields
                        .get(&field.key)
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            field
                                .default_value
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                        });

                    let Some(raw_val) = candidate else {
                        if field.required {
                            validation_errors.push(format!(
                                "required field '{}' ({}) is missing",
                                field.key, field.label
                            ));
                        }
                        continue;
                    };

                    // Reuse acap-core's exact per-field canonicalization and validation logic.
                    let single_tpl = DocumentTemplate {
                        critical_fields: vec![field.clone()],
                        ..template.clone()
                    };
                    let mut single_input = BTreeMap::new();
                    single_input.insert(field.key.clone(), raw_val.to_string());

                    match single_tpl.validate_and_build_critical_fields(&single_input) {
                        Ok(built) => {
                            if let Some(val) = built.get(&field.key) {
                                canonical_fields.insert(field.key.clone(), val.clone());
                                measured_fields.insert(field.key.clone(), val.clone());
                            }
                        }
                        Err(e) => {
                            validation_errors.push(e.to_string());
                            measured_fields.insert(
                                field.key.clone(),
                                serde_json::Value::String(raw_val.to_string()),
                            );
                        }
                    }
                }
            }
        } else {
            for (k, v) in &input.raw_fields {
                let key = k.trim();
                let val = v.trim();
                if key.is_empty() {
                    continue;
                }
                if key == "capture_device_uuid" {
                    validation_errors.push(
                        "field key 'capture_device_uuid' is reserved by the ACAP protocol".into(),
                    );
                    continue;
                }
                if val.is_empty() {
                    continue;
                }
                canonical_fields.insert(key.to_string(), serde_json::Value::String(val.to_string()));
                measured_fields.insert(key.to_string(), serde_json::Value::String(val.to_string()));
            }
        }

        let bytes = DocumentTemplate::estimate_live_cbor_bytes(&measured_fields, device_uuid)?;
        let within_budget = bytes <= MAX_CRITICAL_FIELDS_CBOR_BYTES;
        if !within_budget {
            validation_errors.push(format!(
                "critical_fields CBOR size ({bytes} B) exceeds maximum allowed ({MAX_CRITICAL_FIELDS_CBOR_BYTES} B)"
            ));
        }

        Ok(CborBudgetDto {
            bytes,
            max_bytes: MAX_CRITICAL_FIELDS_CBOR_BYTES,
            within_budget,
            validation_errors,
            canonical_fields,
        })
    }

    /// Estimates worst-case deterministic CBOR bytes (`<= 256 B`) for a draft template in
    /// Templates Studio.
    pub fn estimate_template_worst_case_cbor(
        &self,
        template: &DocumentTemplate,
        reserve_device_uuid: bool,
    ) -> DesktopResult<CborBudgetDto> {
        let bytes = template.estimate_worst_case_cbor_bytes(reserve_device_uuid)?;
        let within_budget = bytes <= MAX_CRITICAL_FIELDS_CBOR_BYTES;
        let mut validation_errors = Vec::new();
        if !within_budget {
            validation_errors.push(format!(
                "worst-case critical_fields CBOR size ({bytes} B) exceeds maximum allowed ({MAX_CRITICAL_FIELDS_CBOR_BYTES} B)"
            ));
        }
        // Run schema validation with include_visible_qr disabled to surface field definition issues
        let mut field_only_tpl = template.clone();
        field_only_tpl.include_visible_qr = false;
        if let Err(e) = field_only_tpl.validate(None) {
            if !matches!(e, AcapError::CriticalFieldsTooLarge { .. }) {
                validation_errors.push(e.to_string());
            }
        }

        Ok(CborBudgetDto {
            bytes,
            max_bytes: MAX_CRITICAL_FIELDS_CBOR_BYTES,
            within_budget,
            validation_errors,
            canonical_fields: BTreeMap::new(),
        })
    }

    /// Detects all pre-existing QR codes on `page_num` (1-indexed) and extracts any Angolan AGT
    /// fiscal portal URL found in the PDF.
    pub fn detect_page_qrs(
        &self,
        pdf_bytes: &[u8],
        page_num: u32,
    ) -> DesktopResult<DetectPageQrsResponse> {
        let qrs = detect_existing_page_qrs(pdf_bytes, page_num)?;
        let agt_portal_url = extract_agt_portal_url(pdf_bytes)?;
        Ok(DetectPageQrsResponse {
            page: page_num,
            qrs,
            agt_portal_url,
        })
    }

    /// Renders a live QR stamp preview PNG and runs the 2-stage Pre-Flight Optical Readability
    /// Guard + optional AGT collision guard against `sample_pdf_opt`.
    ///
    /// Optical threshold violations (`QrModuleTooSmall`, `QrLogoAreaTooLarge`,
    /// `QrPreFlightUnreadable`) and AGT collisions (`QrCollisionWithExistingCode`) are surfaced
    /// cleanly inside [`PreviewQrStampResponse`] with `passed = false` and exact
    /// `recommended_size_mm` so the live UI badge updates seamlessly while dragging sliders.
    pub fn preview_qr_stamp(
        &self,
        sample_pdf_opt: Option<&[u8]>,
        placement: &QrPlacement,
        style: &QrVisualStyle,
        include_logo: bool,
        template_id: Option<&str>,
    ) -> DesktopResult<PreviewQrStampResponse> {
        let cfg = self.config_snapshot();
        let active_tb = self.load_verified_trust_bundle().ok().flatten();
        let active_org = active_tb
            .as_ref()
            .and_then(|(_, b)| Self::resolve_active_org(b, cfg.local_org_id.as_deref()));

        let org_id = active_org
            .map(|o| o.org_id.clone())
            .or(cfg.local_org_id.clone())
            .unwrap_or_else(|| "org_ao_preview".to_string());
        let org_name = active_org
            .map(|o| o.org_name.clone())
            .unwrap_or_else(|| "Empresa Emissora Modelo Lda".to_string());

        let mut effective_style = style.clone();
        effective_style.use_company_logo = include_logo;

        let logo_png = if include_logo {
            self.store
                .load_company_profile()?
                .and_then(|p| p.center_logo_png_bytes().ok().flatten())
        } else {
            None
        };

        // Detect existing page QRs & AGT URL if sample PDF was supplied.
        let (detected_qrs, agt_portal_url) = if let Some(pdf_bytes) = sample_pdf_opt {
            let preview_page = match placement.page_selection {
                PageSelection::PageNumber { page } if page >= 1 => page,
                _ => 1,
            };
            let qrs = detect_existing_page_qrs(pdf_bytes, preview_page)?;
            let agt_url = extract_agt_portal_url(pdf_bytes)?;
            (qrs, agt_url)
        } else {
            (Vec::new(), None)
        };

        // Build representative synthetic PrintProjection COSE matching real payload density.
        let mut critical_fields = BTreeMap::new();
        if let Some(tpl_id) = template_id.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(tpl) = self.store.load_template(tpl_id)? {
                for field in &tpl.critical_fields {
                    let sample = match field.field_type {
                        acap_core::FieldType::Date => "2026-11-26".to_string(),
                        acap_core::FieldType::Currency => {
                            let code = field.currency_code.as_deref().unwrap_or("AOA");
                            format!("1450000.00 {code}")
                        }
                        acap_core::FieldType::Enum => field
                            .options
                            .as_deref()
                            .and_then(|opts| opts.iter().max_by_key(|o| o.len()))
                            .cloned()
                            .unwrap_or_else(|| "Emitida".to_string()),
                        acap_core::FieldType::Text => {
                            let len = field.max_length.unwrap_or(18).min(24);
                            "FT2026/00142-PREVIEW-AO"[..len.min(23)].to_string()
                        }
                    };
                    critical_fields.insert(field.key.clone(), serde_json::Value::String(sample));
                }
            }
        }
        if critical_fields.is_empty() {
            critical_fields.insert("doc_no".into(), serde_json::Value::String("FT 2026/00142".into()));
            critical_fields.insert("total".into(), serde_json::Value::String("500000.00 AOA".into()));
            critical_fields.insert("data_doc".into(), serde_json::Value::String("2026-11-26".into()));
        }
        critical_fields.insert(
            "capture_device_uuid".into(),
            serde_json::Value::String(cfg.device_uuid.clone()),
        );

        let ts = Utc.with_ymd_and_hms(2026, 11, 26, 16, 20, 0).unwrap();
        let synthetic_hash = sha256(format!("acap-desktop-preview:{org_id}").as_bytes());
        let synthetic_kid = format!("{org_id}:usr_preview:2026-11");
        let projection = PrintProjectionPayload {
            org_id: org_id.clone(),
            org_name: org_name.clone(),
            author_id: "usr_preview".to_string(),
            author_role: "Direção Operacional".to_string(),
            mandate_id: "mnd_preview_01".to_string(),
            author_public_key_kid: synthetic_kid.clone(),
            issued_at: ts,
            envelope_sha256: synthetic_hash,
            index_timestamp: ts,
            critical_fields,
        };
        let print_cbor = encode_print_projection_cbor(&projection)?;
        let dummy_secret = [0x42u8; 32];
        let print_cose = sign_cose_sign1(&print_cbor, &dummy_secret, &synthetic_kid)?;

        let (artifact, report) = match encode_print_qr_with_style(
            &print_cose,
            &synthetic_hash,
            &effective_style,
            placement.size_mm,
            logo_png.as_deref(),
        ) {
            Ok(pair) => pair,
            Err(AcapError::QrModuleTooSmall {
                actual_mm,
                min_mm: _,
                recommended_size_mm,
            }) => {
                let err_msg = AcapError::QrModuleTooSmall {
                    actual_mm,
                    min_mm: acap_core::MIN_MODULE_SIZE_MM,
                    recommended_size_mm,
                }
                .to_string();
                return Ok(PreviewQrStampResponse {
                    passed: false,
                    qr_png_base64: None,
                    short_code: Some(acap_core::format_short_code(&synthetic_hash)),
                    report: None,
                    detected_qrs,
                    agt_portal_url,
                    collision_detected: false,
                    collision_page: None,
                    collision_bbox_mm: None,
                    error_code: Some("QR_MODULE_TOO_SMALL".into()),
                    error_message: Some(err_msg),
                    recommended_size_mm: Some(recommended_size_mm),
                    actual_module_size_mm: Some(actual_mm),
                });
            }
            Err(AcapError::QrLogoAreaTooLarge { ratio, max }) => {
                let err_msg = AcapError::QrLogoAreaTooLarge { ratio, max }.to_string();
                return Ok(PreviewQrStampResponse {
                    passed: false,
                    qr_png_base64: None,
                    short_code: Some(acap_core::format_short_code(&synthetic_hash)),
                    report: None,
                    detected_qrs,
                    agt_portal_url,
                    collision_detected: false,
                    collision_page: None,
                    collision_bbox_mm: None,
                    error_code: Some("QR_LOGO_AREA_TOO_LARGE".into()),
                    error_message: Some(err_msg),
                    recommended_size_mm: None,
                    actual_module_size_mm: None,
                });
            }
            Err(AcapError::QrPreFlightUnreadable { reason }) => {
                let err_msg = AcapError::QrPreFlightUnreadable { reason }.to_string();
                return Ok(PreviewQrStampResponse {
                    passed: false,
                    qr_png_base64: None,
                    short_code: Some(acap_core::format_short_code(&synthetic_hash)),
                    report: None,
                    detected_qrs,
                    agt_portal_url,
                    collision_detected: false,
                    collision_page: None,
                    collision_bbox_mm: None,
                    error_code: Some("QR_PREFLIGHT_UNREADABLE".into()),
                    error_message: Some(err_msg),
                    recommended_size_mm: None,
                    actual_module_size_mm: None,
                });
            }
            Err(other) => return Err(DesktopError::Core(other)),
        };

        let qr_png_base64 = Some(BASE64_STANDARD.encode(&artifact.png_bytes));
        let recommended_size_mm = Some(report.recommended_size_mm);
        let actual_module_size_mm = Some(report.module_size_mm);

        // If a sample PDF was provided, run the real PDF bounds & AGT collision guard.
        if let Some(pdf_bytes) = sample_pdf_opt {
            let caption = PrintStampCaption {
                short_code: artifact.short_code.clone(),
                org_name,
                author_role: "Direção Operacional".into(),
                issued_at_iso: "2026-11-26T16:20:00Z".into(),
            };
            let opts = StampPdfOptions {
                placement: placement.clone(),
                style: effective_style,
                prevent_qr_collision: true,
            };
            match stamp_pdf_with_options(pdf_bytes, &artifact.png_bytes, &caption, &opts) {
                Ok(_) => {}
                Err(AcapError::QrCollisionWithExistingCode {
                    page,
                    existing_bbox_mm,
                }) => {
                    let msg = AcapError::QrCollisionWithExistingCode {
                        page,
                        existing_bbox_mm,
                    }
                    .to_string();
                    return Ok(PreviewQrStampResponse {
                        passed: false,
                        qr_png_base64,
                        short_code: Some(artifact.short_code),
                        report: Some(report),
                        detected_qrs,
                        agt_portal_url,
                        collision_detected: true,
                        collision_page: Some(page),
                        collision_bbox_mm: Some(existing_bbox_mm),
                        error_code: Some("QR_COLLISION_WITH_EXISTING_CODE".into()),
                        error_message: Some(msg),
                        recommended_size_mm,
                        actual_module_size_mm,
                    });
                }
                Err(AcapError::Pdf(msg)) => {
                    return Ok(PreviewQrStampResponse {
                        passed: false,
                        qr_png_base64,
                        short_code: Some(artifact.short_code),
                        report: Some(report),
                        detected_qrs,
                        agt_portal_url,
                        collision_detected: false,
                        collision_page: None,
                        collision_bbox_mm: None,
                        error_code: Some("PLACEMENT_OUT_OF_BOUNDS".into()),
                        error_message: Some(msg),
                        recommended_size_mm,
                        actual_module_size_mm,
                    });
                }
                Err(other) => return Err(DesktopError::Core(other)),
            }
        }

        Ok(PreviewQrStampResponse {
            passed: true,
            qr_png_base64,
            short_code: Some(artifact.short_code),
            report: Some(report),
            detected_qrs,
            agt_portal_url,
            collision_detected: false,
            collision_page: None,
            collision_bbox_mm: None,
            error_code: None,
            error_message: None,
            recommended_size_mm,
            actual_module_size_mm,
        })
    }

    // =========================================================================
    // Signing, Zero-Key Print Export & Verification
    // =========================================================================

    /// Signs a PDF document by unlocking the sealed author Ed25519 key in a zeroized closure,
    /// validating template fields, injecting active `CompanyProfile` claims and optional AGT URL,
    /// and ONLY producing `.print.pdf` / `.qr.png` when `input.include_visible_qr == true`.
    pub fn sign_document(&self, input: &SignDocumentInput) -> DesktopResult<SignDocumentResult> {
        let pdf_bytes = decode_base64_input(&input.pdf_base64, "pdf_base64")?;
        let (tb_bytes, trust_bundle, dist_pub) = self.require_verified_trust_bundle()?;

        let mandate_repo = MandateRepository::load_from_dir(&self.mandates_dir)?;
        let mandate_cose = mandate_repo
            .get_cose(input.mandate_id.trim())
            .ok_or_else(|| {
                DesktopError::NotFound(format!("mandate '{}' not found", input.mandate_id))
            })?;
        let (mandate, _) = verify_mandate(mandate_cose, &trust_bundle)?;

        if mandate.author_public_key_kid != input.author_kid.trim() {
            return Err(DesktopError::InvalidInput(format!(
                "selected author key '{}' does not match mandate '{}' key '{}'",
                input.author_kid, mandate.mandate_id, mandate.author_public_key_kid
            )));
        }

        let template = match input.template_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(tpl_id) => {
                let tpl = self.store.load_template(tpl_id)?.ok_or_else(|| {
                    DesktopError::NotFound(format!("template '{tpl_id}' not found"))
                })?;
                if tpl.org_id != mandate.org_id {
                    return Err(DesktopError::InvalidInput(format!(
                        "template '{}' belongs to org '{}' but mandate belongs to org '{}'",
                        tpl.template_id, tpl.org_id, mandate.org_id
                    )));
                }
                Some(tpl)
            }
            None => None,
        };

        let critical_fields = if let Some(ref tpl) = template {
            tpl.validate_and_build_critical_fields(&input.raw_fields)?
        } else {
            build_adhoc_critical_fields(&input.raw_fields)?
        };

        let company_profile = self
            .store
            .load_company_profile()?
            .filter(|p| p.org_id == mandate.org_id);

        let cfg = self.config_snapshot();
        let mut context_claims = BTreeMap::new();
        if input.include_device_uuid {
            let mut env_obj = serde_json::Map::new();
            env_obj.insert(
                "capture_device_uuid".to_string(),
                serde_json::Value::String(cfg.device_uuid.clone()),
            );
            context_claims.insert(
                "environmental_snapshot".to_string(),
                serde_json::Value::Object(env_obj),
            );
        }

        let detect_agt_qr = input
            .detect_agt_qr
            .unwrap_or_else(|| template.as_ref().is_some_and(|t| t.detect_agt_qr));

        // Unlock author key strictly for the cryptographic `sign()` call; zeroized immediately on drop.
        let sign_out =
            self.vault
                .with_unlocked_key(input.author_kid.trim(), &input.passphrase, |secret| {
                    let req = SignRequest {
                        document_bytes: &pdf_bytes,
                        author_private_key: secret,
                        mandate_cose,
                        trust_bundle_cose: &tb_bytes,
                        distributor_pubkey: Some(&dist_pub),
                        context_claims: context_claims.clone(),
                        critical_fields: critical_fields.clone(),
                        predecessor_manifest_hash: None,
                        format_override: None,
                        // Persist atomically after any requested print-QR collision/pre-flight checks pass.
                        store: None,
                        store_backend: None,
                        trust_floor: Some(&self.trust_floor),
                        sdk_license_cose: None,
                        require_sdk_license: false,
                        requested_features: &[],
                        company_profile: company_profile.as_ref(),
                        detect_agt_qr,
                        clock: self.clock.as_ref(),
                    };
                    sign(&req).map_err(DesktopError::Core)
                })?;

        // ONLY produce derivative `.print.pdf` / `.qr.png` if explicitly opted in (`include_visible_qr == true`).
        let (print_pdf_base64, qr_png_base64, optical_report) = if input.include_visible_qr {
            let placement = input
                .qr_placement
                .clone()
                .or_else(|| template.as_ref().map(|t| t.qr_placement.clone()))
                .unwrap_or_default();

            let style = input
                .qr_visual_style
                .clone()
                .or_else(|| template.as_ref().map(|t| t.qr_visual_style.clone()))
                .or_else(|| {
                    company_profile.as_ref().map(|p| QrVisualStyle {
                        caption_mode: p.default_qr_style.caption_mode,
                        use_company_logo: p.default_qr_style.use_company_logo,
                        logo_area_ratio: p.default_qr_style.logo_area_ratio,
                        border: false,
                    })
                })
                .unwrap_or_default();

            let logo_png = if style.use_company_logo {
                company_profile
                    .as_ref()
                    .and_then(|p| p.center_logo_png_bytes().ok().flatten())
            } else {
                None
            };

            let stamp_opts = StampPdfOptions {
                placement,
                style,
                prevent_qr_collision: input.prevent_qr_collision,
            };

            let (stamped_pdf, qr_artifact, report) = stamp_pdf_for_print_with_options(
                &sign_out.signed_document,
                &stamp_opts,
                logo_png.as_deref(),
            )?;

            (
                Some(BASE64_STANDARD.encode(stamped_pdf)),
                Some(BASE64_STANDARD.encode(qr_artifact.png_bytes)),
                Some(report),
            )
        } else {
            (None, None, None)
        };

        // Persist immutable GenerationRecord now that signing + optional stamping succeeded.
        self.store
            .put_record(&sign_out.envelope_sha256, &sign_out.generation_record_cbor)?;

        // Extract authenticated `agt_portal_url` from the signed attestation if captured.
        let agt_portal_url = extract_agt_url_from_signed_pdf(&sign_out.signed_document);

        Ok(SignDocumentResult {
            signed_pdf_base64: BASE64_STANDARD.encode(&sign_out.signed_document),
            print_pdf_base64,
            qr_png_base64,
            envelope_sha256: hex::encode(sign_out.envelope_sha256),
            short_code: sign_out.short_code,
            signed_at: sign_out.signed_at,
            critical_fields_cbor_bytes: sign_out.critical_fields_cbor_bytes,
            trust_data: sign_out.trust_data,
            clock_status: sign_out.clock_status,
            advisories: sign_out.advisories,
            optical_report,
            agt_portal_url,
        })
    }

    /// Produces a derivative `.print.pdf` and `.qr.png` from an already-signed archival PDF
    /// requiring ZERO private keys (v1.5 §2, v1.6 §6).
    pub fn export_print_from_signed(
        &self,
        input: &ExportPrintInput,
    ) -> DesktopResult<ExportPrintResult> {
        let signed_pdf_bytes = decode_base64_input(&input.signed_pdf_base64, "signed_pdf_base64")?;
        let mut effective_style = input.style.clone();
        effective_style.use_company_logo = input.use_company_logo;

        let logo_png = if input.use_company_logo {
            self.store
                .load_company_profile()?
                .and_then(|p| p.center_logo_png_bytes().ok().flatten())
        } else {
            None
        };

        let opts = StampPdfOptions {
            placement: input.placement.clone(),
            style: effective_style,
            prevent_qr_collision: input.prevent_qr_collision,
        };

        let (print_pdf, qr_artifact, optical_report) =
            stamp_pdf_for_print_with_options(&signed_pdf_bytes, &opts, logo_png.as_deref())?;

        Ok(ExportPrintResult {
            print_pdf_base64: BASE64_STANDARD.encode(print_pdf),
            qr_png_base64: BASE64_STANDARD.encode(qr_artifact.png_bytes),
            short_code: qr_artifact.short_code,
            qr_version: qr_artifact.qr_version,
            optical_report,
        })
    }

    /// Verifies a signed PDF or printed photo/scan/webcam frame against the active verified
    /// `.acap-tb`, persistent `TrustFloor`, local `GenerationStore`, and `MandateRepository`.
    pub fn verify_artifact(
        &self,
        input_bytes: &[u8],
        expected_context: BTreeMap<String, serde_json::Value>,
    ) -> DesktopResult<DesktopVerifyResponse> {
        if input_bytes.is_empty() {
            return Err(DesktopError::InvalidInput("input artifact is empty".into()));
        }
        let (tb_bytes, trust_bundle, dist_pub) = self.require_verified_trust_bundle()?;
        let mandate_repo = MandateRepository::load_from_dir(&self.mandates_dir)?;
        let cfg = self.config_snapshot();

        let req = VerifyRequest {
            input_bytes,
            trust_bundle_cose: &tb_bytes,
            distributor_pubkey: &dist_pub,
            expected_context,
            local_org_id: cfg.local_org_id.as_deref(),
            store: Some(&self.store),
            store_backend: None,
            trust_floor: Some(&self.trust_floor),
            mandate_repo: Some(&mandate_repo),
            clock: self.clock.as_ref(),
        };

        let verification = verify(&req)?;

        // Strictly source LegalIdentityView from the Hangalo-signed `.acap-tb` (NEVER self-declared claims).
        let legal_identity = verification
            .checks
            .corporate_authority
            .organization_id
            .as_deref()
            .and_then(|org_id| trust_bundle.find_org(org_id))
            .map(LegalIdentityView::from_org_record);

        let attestation = verification
            .envelope
            .as_ref()
            .and_then(|e| e.attestation.as_ref());

        let declared_company_profile = attestation
            .and_then(|att| att.context_claims.get("company_profile"))
            .and_then(|val| serde_json::from_value::<DeclaredCompanyProfileDto>(val.clone()).ok());

        let agt_portal_url = attestation
            .and_then(|att| att.context_claims.get("fiscal_links"))
            .and_then(|v| v.get("agt_portal_url"))
            .and_then(|v| v.as_str())
            .filter(|url| url.starts_with("https://"))
            .map(str::to_string);

        let trust_floor = self.trust_floor.read_floor()?;

        Ok(DesktopVerifyResponse {
            verification,
            legal_identity,
            declared_company_profile,
            agt_portal_url,
            trust_floor,
        })
    }

    // =========================================================================
    // Read-Only Queries (Available to Common Operators)
    // =========================================================================

    pub fn list_templates(&self) -> DesktopResult<Vec<DocumentTemplate>> {
        Ok(self.store.list_templates()?)
    }

    pub fn export_template_json(&self, template_id: &str) -> DesktopResult<String> {
        let tpl = self
            .store
            .load_template(template_id.trim())?
            .ok_or_else(|| {
                DesktopError::NotFound(format!("template '{}' not found", template_id.trim()))
            })?;
        serde_json::to_string_pretty(&tpl).map_err(|e| {
            DesktopError::InvalidInput(format!("failed to serialize template JSON: {e}"))
        })
    }

    pub fn get_company_profile(&self) -> DesktopResult<Option<CompanyProfile>> {
        Ok(self.store.load_company_profile()?)
    }

    /// Generates an offline A4 Angolan invoice sample PDF with a top-right AGT fiscal QR code.
    pub fn generate_sample_agt_invoice(&self) -> DesktopResult<String> {
        let pdf = create_sample_invoice_pdf_with_agt_qr(
            "FATURA COMERCIAL FT 2026/00142",
            &[
                "Emissor: Hangalo Tecnologias Lda — NIF 5412093011",
                "Cliente: Empresa Cliente Exemplo SA — NIF 5401982200",
                "Descricao: Licenca Corporativa ACAP Desktop + Suporte Anual",
                "Total Geral: 500 000,00 AOA (IVA 14% incluido)",
                "Processado por programa certificado n.o 000/AGT/2026 (DS Facto)",
            ],
            "https://portaldocontribuinte.minfin.gov.ao/consulta-fatura?nif=5412093011&doc=FT2026-00142&hash=A1B2C3D4",
        )?;
        Ok(BASE64_STANDARD.encode(pdf))
    }

    // =========================================================================
    // Admin-Gated Mutations (Strictly Require Valid Active `admin_token`!)
    // =========================================================================

    /// Validates and saves a [`DocumentTemplate`] (`.acap-tpl`). Requires unlocked Admin Mode.
    pub fn save_template(
        &self,
        admin_token: &str,
        template: DocumentTemplate,
    ) -> DesktopResult<SaveTemplateResult> {
        self.vault
            .validate_admin_token_at(admin_token, self.clock.now())?;
        self.enforce_org_ownership(&template.org_id, "template")?;

        let logo_png = self
            .store
            .load_company_profile()?
            .filter(|p| p.org_id == template.org_id)
            .and_then(|p| p.center_logo_png_bytes().ok().flatten());

        let optical_report = template.validate(logo_png.as_deref())?;
        let worst_case_cbor_bytes = template.estimate_worst_case_cbor_bytes(true)?;
        self.store.save_template(&template)?;

        Ok(SaveTemplateResult {
            template,
            optical_report,
            worst_case_cbor_bytes,
        })
    }

    /// Deletes a stored `.acap-tpl` template. Requires unlocked Admin Mode.
    pub fn delete_template(&self, admin_token: &str, template_id: &str) -> DesktopResult<()> {
        self.vault
            .validate_admin_token_at(admin_token, self.clock.now())?;
        let trimmed = template_id.trim();
        if trimmed.is_empty() {
            return Err(DesktopError::InvalidInput(
                "template_id cannot be empty".into(),
            ));
        }
        let path = self.store.template_path(trimmed);
        if !path.exists() {
            return Err(DesktopError::NotFound(format!(
                "template '{trimmed}' not found"
            )));
        }
        fs::remove_file(&path)?;
        Ok(())
    }

    /// Imports an offline `.acap-tpl` JSON document after full schema, `org_id`, and Pre-Flight
    /// validation. Requires unlocked Admin Mode.
    pub fn import_template_json(
        &self,
        admin_token: &str,
        template_json: &str,
    ) -> DesktopResult<SaveTemplateResult> {
        self.vault
            .validate_admin_token_at(admin_token, self.clock.now())?;
        let template: DocumentTemplate = serde_json::from_str(template_json).map_err(|e| {
            DesktopError::InvalidInput(format!("invalid .acap-tpl JSON format: {e}"))
        })?;
        self.save_template(admin_token, template)
    }

    /// Saves the admin-editable operational [`CompanyProfile`], strictly verifying that
    /// `profile.org_id` matches the read-only `LegalIdentityView.org_id` from `.acap-tb`.
    pub fn save_company_profile(
        &self,
        admin_token: &str,
        profile: CompanyProfile,
    ) -> DesktopResult<CompanyProfile> {
        self.vault
            .validate_admin_token_at(admin_token, self.clock.now())?;

        let legal = self.require_active_legal_identity()?;
        if profile.org_id != legal.org_id {
            return Err(DesktopError::InvalidInput(format!(
                "CompanyProfile org_id '{}' does not match active TrustBundle legal identity '{}'",
                profile.org_id, legal.org_id
            )));
        }

        self.store.save_company_profile(&profile)?;
        Ok(profile)
    }

    /// Normalizes a raw uploaded PNG/JPEG company logo (`<= 32 KiB`, opaque white background,
    /// mandatory 2-stage Pre-Flight Optical Readability Guard) and saves it onto the active
    /// `CompanyProfile`. Requires unlocked Admin Mode.
    pub fn upload_company_logo(
        &self,
        admin_token: &str,
        raw_image_bytes: &[u8],
        logo_area_ratio: f64,
    ) -> DesktopResult<CompanyLogo> {
        self.vault
            .validate_admin_token_at(admin_token, self.clock.now())?;

        let legal = self.require_active_legal_identity()?;
        let logo = CompanyLogo::from_raw_image(raw_image_bytes, logo_area_ratio)?;

        let mut profile = match self.store.load_company_profile()? {
            Some(existing) if existing.org_id == legal.org_id => existing,
            _ => CompanyProfile {
                schema_version: COMPANY_PROFILE_SCHEMA_VERSION.to_string(),
                org_id: legal.org_id.clone(),
                updated_at: self.clock.now(),
                trade_name: None,
                branch_name: None,
                contacts: CompanyContacts::default(),
                center_logo: None,
                default_qr_style: DefaultQrStyle {
                    logo_area_ratio,
                    ..DefaultQrStyle::default()
                },
            },
        };
        profile.center_logo = Some(logo.clone());
        profile.updated_at = self.clock.now();
        self.store.save_company_profile(&profile)?;

        Ok(logo)
    }

    // =========================================================================
    // Internal helpers
    // =========================================================================

    fn require_active_legal_identity(&self) -> DesktopResult<LegalIdentityView> {
        let (_, bundle, _) = self.require_verified_trust_bundle()?;
        let cfg = self.config_snapshot();
        let org = Self::resolve_active_org(&bundle, cfg.local_org_id.as_deref()).ok_or_else(|| {
            DesktopError::NotConfigured(
                "active TrustBundle contains no organizations matching local_org_id".into(),
            )
        })?;
        Ok(LegalIdentityView::from_org_record(org))
    }

    fn enforce_org_ownership(&self, entity_org_id: &str, kind: &str) -> DesktopResult<()> {
        let cfg = self.config_snapshot();
        if let Some(ref local_org) = cfg.local_org_id {
            if entity_org_id != local_org {
                return Err(DesktopError::InvalidInput(format!(
                    "{kind} org_id '{entity_org_id}' does not match active workstation organization '{local_org}'"
                )));
            }
        }
        if let Some((_, bundle)) = self.load_verified_trust_bundle()? {
            if bundle.find_org(entity_org_id).is_none() {
                return Err(DesktopError::InvalidInput(format!(
                    "{kind} org_id '{entity_org_id}' is not registered in the active TrustBundle"
                )));
            }
        }
        Ok(())
    }

    fn list_mandate_summaries(
        &self,
        bundle: Option<&TrustBundlePayload>,
        vault_kids: &HashSet<&str>,
        now: DateTime<Utc>,
    ) -> DesktopResult<Vec<MandateSummaryDto>> {
        if !self.mandates_dir.exists() {
            return Ok(Vec::new());
        }
        let mut summaries = Vec::new();
        for entry in fs::read_dir(&self.mandates_dir)? {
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
            let bytes = fs::read(&path)?;
            let mandate = if let Some(tb) = bundle {
                match verify_mandate(&bytes, tb) {
                    Ok((m, _)) => m,
                    Err(_) => continue,
                }
            } else {
                match inspect_mandate_unverified(&bytes) {
                    Ok(m) => m,
                    Err(_) => continue,
                }
            };

            let is_revoked = bundle.is_some_and(|tb| {
                tb.is_mandate_revoked_at(&mandate.mandate_id, now)
                    || tb.is_kid_revoked_at(&mandate.author_public_key_kid, now)
            });

            summaries.push(MandateSummaryDto {
                is_expired: now > mandate.expires_at,
                is_revoked,
                has_vault_key: vault_kids.contains(mandate.author_public_key_kid.as_str()),
                mandate_id: mandate.mandate_id,
                org_id: mandate.org_id,
                author_id: mandate.author_id,
                author_public_key_kid: mandate.author_public_key_kid,
                role: mandate.role,
                scope: mandate.scope,
                issued_at: mandate.issued_at,
                expires_at: mandate.expires_at,
            });
        }
        summaries.sort_by(|a, b| a.mandate_id.cmp(&b.mandate_id));
        Ok(summaries)
    }
}

fn build_adhoc_critical_fields(
    raw_fields: &BTreeMap<String, String>,
) -> DesktopResult<BTreeMap<String, serde_json::Value>> {
    let mut out = BTreeMap::new();
    for (k, v) in raw_fields {
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || val.is_empty() {
            continue;
        }
        if key == "capture_device_uuid" {
            return Err(DesktopError::InvalidInput(
                "field key 'capture_device_uuid' is reserved by the ACAP protocol".into(),
            ));
        }
        out.insert(key.to_string(), serde_json::Value::String(val.to_string()));
    }
    Ok(out)
}

fn extract_agt_url_from_signed_pdf(signed_pdf_bytes: &[u8]) -> Option<String> {
    inspect(signed_pdf_bytes)
        .ok()
        .flatten()
        .and_then(|env| env.attestation)
        .and_then(|att| att.context_claims.get("fiscal_links").cloned())
        .and_then(|v| v.get("agt_portal_url").and_then(|u| u.as_str()).map(str::to_string))
        .filter(|u| u.starts_with("https://"))
}

/// Decodes a Base64 string (standard or data-URI stripped) into raw bytes.
pub fn decode_base64_input(input: &str, field_name: &str) -> DesktopResult<Vec<u8>> {
    let trimmed = input.trim();
    let payload = match trimmed.split_once(";base64,") {
        Some((_, b64)) => b64.trim(),
        None => trimmed,
    };
    BASE64_STANDARD.decode(payload).map_err(|e| {
        DesktopError::InvalidInput(format!("invalid base64 payload for '{field_name}': {e}"))
    })
}

fn load_or_init_config(path: &Path) -> DesktopResult<DesktopConfig> {
    if path.exists() {
        let bytes = fs::read(path)?;
        let cfg: DesktopConfig = serde_json::from_slice(&bytes).map_err(|e| {
            DesktopError::InvalidInput(format!("corrupted config.json at {}: {e}", path.display()))
        })?;
        return Ok(cfg);
    }

    let cfg = DesktopConfig {
        local_org_id: None,
        lan_sync_dir: None,
        device_uuid: generate_uuid_v4(),
    };
    let json = serde_json::to_vec_pretty(&cfg)
        .map_err(|e| DesktopError::InvalidInput(format!("failed to serialize config.json: {e}")))?;
    atomic_write_file(path, &json)?;
    Ok(cfg)
}

fn generate_uuid_v4() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    // RFC 4122 version 4 & variant 1
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn atomic_write_file(dest: &Path, data: &[u8]) -> DesktopResult<()> {
    let parent = dest.parent().ok_or_else(|| {
        DesktopError::InvalidInput(format!("cannot determine parent dir for {}", dest.display()))
    })?;
    fs::create_dir_all(parent)?;

    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("desktop");
    let seq = SERVICE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
    }

    fs::rename(&tmp_path, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        DesktopError::Io(e)
    })?;
    Ok(())
}
