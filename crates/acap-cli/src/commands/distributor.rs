//! Hangalo Tecnologias (Distributor) offline provisioning commands (`acap distributor ...`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use acap_core::clock::truncate_to_whole_seconds;
use acap_core::crypto::peek_cose_sign1;
use acap_core::{
    inspect_sdk_license_unverified, sign_sdk_license, sign_trust_bundle, verify_sdk_license,
    Keypair, LicenseMode, OrganizationRecord, SdkLicensePayload, TrustBundlePayload,
    SDK_LICENSE_VERSION,
};

use crate::format::format_license_report;
use crate::io_helpers::{
    load_public_key, load_secret_key, write_bytes, write_public_key_hex, write_secret_key_hex,
};

/// Default commercial SDK feature flags granted when `--feature` is omitted.
const DEFAULT_LICENSE_FEATURES: [&str; 4] = [
    "pdf_sign",
    "print_qr",
    "custom_qr_logo",
    "service_mandates",
];

/// Distributor root provisioning subcommands (Hangalo Tecnologias).
#[derive(Debug, Args)]
pub struct DistributorArgs {
    #[command(subcommand)]
    pub command: DistributorCommand,
}

#[derive(Debug, Subcommand)]
pub enum DistributorCommand {
    /// Generate a fresh Hangalo distributor Ed25519 root keypair (`hangalo.sec` [0600] + `hangalo.pub`).
    Keygen(DistributorKeygenArgs),

    /// Build and sign a `.acap-tb` TrustBundle from a JSON organization & revocation registry.
    BuildBundle(BuildBundleArgs),

    /// Issue and sign a commercial `license.acap` SDK license (`COSE_Sign1`) with Hangalo's root key.
    IssueLicense(IssueLicenseArgs),

    /// Inspect (and optionally cryptographically verify) a `license.acap` SDK license file.
    InspectLicense(InspectLicenseArgs),
}

/// CLI selector for `SdkLicensePayload.license_mode` (`enterprise` or `oem-partner`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliLicenseMode {
    /// Explicit list of authorized `org_id` values; wildcard `*` is forbidden.
    #[value(name = "enterprise")]
    Enterprise,
    /// Multi-tenant ISV/OEM partner mode; permits explicit `org_id`s or wildcard `*`.
    #[value(name = "oem-partner", alias = "oem_partner")]
    OemPartner,
}

impl From<CliLicenseMode> for LicenseMode {
    fn from(value: CliLicenseMode) -> Self {
        match value {
            CliLicenseMode::Enterprise => LicenseMode::Enterprise,
            CliLicenseMode::OemPartner => LicenseMode::OemPartner,
        }
    }
}

/// CLI selector for `SdkLicensePayload.tier` (`standard`, `enterprise`, `oem_isv`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliLicenseTier {
    #[value(name = "standard")]
    Standard,
    #[value(name = "enterprise")]
    Enterprise,
    #[value(name = "oem_isv", alias = "oem-isv")]
    OemIsv,
}

impl CliLicenseTier {
    fn as_str(self) -> &'static str {
        match self {
            CliLicenseTier::Standard => "standard",
            CliLicenseTier::Enterprise => "enterprise",
            CliLicenseTier::OemIsv => "oem_isv",
        }
    }
}

#[derive(Debug, Args)]
pub struct IssueLicenseArgs {
    /// Path to the distributor Ed25519 secret key file (`hangalo.sec`, 64-char hex or raw 32 bytes).
    #[arg(long)]
    pub distributor_key: PathBuf,

    /// Unique commercial license identifier (e.g. `lic_ao_2026_00101`).
    #[arg(long)]
    pub license_id: String,

    /// Commercial licensee legal or partner name.
    #[arg(long)]
    pub licensee_name: String,

    /// Commercial licensing mode (`enterprise` or `oem-partner`).
    #[arg(long, value_enum)]
    pub mode: CliLicenseMode,

    /// Authorized organization ID(s) (repeatable; accepts `*` in `oem-partner` mode).
    #[arg(long = "allow-org", required = true)]
    pub allow_orgs: Vec<String>,

    /// License validity window in days from now (strictly positive; defaults to 365).
    #[arg(long, default_value_t = 365)]
    pub valid_days: u64,

    /// Commercial contract tier (`standard`, `enterprise`, or `oem_isv`).
    #[arg(long, value_enum, default_value_t = CliLicenseTier::Enterprise)]
    pub tier: CliLicenseTier,

    /// Enabled SDK feature flag(s) (repeatable or comma-separated; defaults to `pdf_sign,print_qr,custom_qr_logo,service_mandates`).
    #[arg(long = "feature", value_delimiter = ',')]
    pub features: Vec<String>,

    /// Optional contractual monthly signing ceiling (informational telemetry cap).
    #[arg(long)]
    pub max_monthly: Option<u64>,

    /// COSE protected `kid` for the distributor root key.
    #[arg(long, default_value = "hangalo-root")]
    pub distributor_kid: String,

    /// Output path for the signed `license.acap` file.
    #[arg(long)]
    pub out: PathBuf,
}

#[derive(Debug, Args)]
pub struct InspectLicenseArgs {
    /// Path to the `license.acap` COSE_Sign1 file to inspect.
    pub license: PathBuf,

    /// Optional distributor Ed25519 public key (`hangalo.pub`) to cryptographically verify the signature.
    #[arg(long)]
    pub distributor_pubkey: Option<PathBuf>,

    /// Emit machine-readable JSON to stdout instead of a human-readable report.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct LicenseInspectJson {
    signature_verified: bool,
    distributor_kid: Option<String>,
    #[serde(flatten)]
    payload: SdkLicensePayload,
}

#[derive(Debug, Args)]
pub struct DistributorKeygenArgs {
    /// Output directory where `hangalo.sec` and `hangalo.pub` will be created.
    #[arg(long)]
    pub out_dir: PathBuf,
}

#[derive(Debug, Args)]
pub struct BuildBundleArgs {
    /// Path to the distributor Ed25519 secret key file (`hangalo.sec`, 64-char hex or raw 32 bytes).
    #[arg(long)]
    pub distributor_key: PathBuf,

    /// Path to the JSON registry defining organizations, pre-registered author keys, and revocations.
    #[arg(long)]
    pub orgs_config: PathBuf,

    /// Optional TrustBundle version string (overrides `version` in JSON config).
    #[arg(long)]
    pub version: Option<String>,

    /// Optional monotonic TrustBundle sequence number (overrides `sequence` in JSON config; defaults to `1`).
    #[arg(long)]
    pub sequence: Option<u64>,

    /// Optional COSE protected `kid` for the distributor key (defaults to config or `hangalo-root`).
    #[arg(long)]
    pub distributor_kid: Option<String>,

    /// Output path for the signed `.acap-tb` TrustBundle file.
    #[arg(long)]
    pub out: PathBuf,
}

/// JSON configuration file consumed by `acap distributor build-bundle`.
#[derive(Debug, Deserialize)]
struct RegistryConfig {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    sequence: Option<u64>,
    #[serde(default)]
    issued_at: Option<DateTime<Utc>>,
    #[serde(default)]
    distributor_kid: Option<String>,
    organizations: Vec<RegistryOrganization>,
    #[serde(default)]
    revoked_kids: BTreeMap<String, DateTime<Utc>>,
    #[serde(default)]
    revoked_mandate_ids: BTreeMap<String, DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct RegistryOrganization {
    org_id: String,
    org_name: String,
    #[serde(default)]
    tax_id: String,
    #[serde(alias = "org_root_pubkey")]
    org_root_pubkey_hex: String,
    #[serde(default)]
    pre_registered_author_keys: BTreeMap<String, String>,
}

pub fn execute(args: DistributorArgs) -> Result<()> {
    match args.command {
        DistributorCommand::Keygen(cmd) => run_keygen(cmd),
        DistributorCommand::BuildBundle(cmd) => run_build_bundle(cmd),
        DistributorCommand::IssueLicense(cmd) => run_issue_license(cmd),
        DistributorCommand::InspectLicense(cmd) => run_inspect_license(cmd),
    }
}

fn run_keygen(args: DistributorKeygenArgs) -> Result<()> {
    fs::create_dir_all(&args.out_dir).with_context(|| {
        format!(
            "failed to create output directory '{}'",
            args.out_dir.display()
        )
    })?;

    let kp = Keypair::generate();
    let sec_path = args.out_dir.join("hangalo.sec");
    let pub_path = args.out_dir.join("hangalo.pub");

    let sec_hex = kp.secret_hex();
    let pub_hex = kp.public_hex();

    write_secret_key_hex(&sec_path, &sec_hex)?;
    write_public_key_hex(&pub_path, &pub_hex)?;
    drop(sec_hex);
    drop(kp);

    println!("Generated Hangalo distributor root keypair:");
    println!("  Secret key : {} (mode 0600, 64-char hex Ed25519 seed)", sec_path.display());
    println!("  Public key : {} (64-char hex Ed25519 verifying key)", pub_path.display());
    println!("  Public hex : {pub_hex}");
    Ok(())
}

fn run_build_bundle(args: BuildBundleArgs) -> Result<()> {
    let config_bytes = fs::read(&args.orgs_config).with_context(|| {
        format!(
            "failed to read organizations registry '{}'",
            args.orgs_config.display()
        )
    })?;
    let config: RegistryConfig = serde_json::from_slice(&config_bytes).with_context(|| {
        format!(
            "failed to parse registry JSON '{}'",
            args.orgs_config.display()
        )
    })?;

    let now = truncate_to_whole_seconds(Utc::now());
    let issued_at = config
        .issued_at
        .map(truncate_to_whole_seconds)
        .unwrap_or(now);
    let version = args
        .version
        .or(config.version)
        .unwrap_or_else(|| format!("tb-{}", issued_at.format("%Y.%m.%d")));
    let sequence = args.sequence.or(config.sequence).unwrap_or(1);
    let distributor_kid = args
        .distributor_kid
        .or(config.distributor_kid)
        .unwrap_or_else(|| "hangalo-root".to_string());

    let organizations: Vec<OrganizationRecord> = config
        .organizations
        .into_iter()
        .map(|org| OrganizationRecord {
            org_id: org.org_id,
            org_name: org.org_name,
            tax_id: org.tax_id,
            org_root_pubkey: org.org_root_pubkey_hex.trim().to_string(),
            pre_registered_author_keys: org
                .pre_registered_author_keys
                .into_iter()
                .map(|(kid, hex_pub)| (kid, hex_pub.trim().to_string()))
                .collect(),
        })
        .collect();

    let payload = TrustBundlePayload {
        version: version.clone(),
        sequence,
        issued_at,
        organizations,
        revoked_kids: config.revoked_kids,
        revoked_mandate_ids: config.revoked_mandate_ids,
    };

    let mut distributor_secret = load_secret_key(&args.distributor_key)?;
    let bundle_res = sign_trust_bundle(&payload, &distributor_secret, &distributor_kid);
    distributor_secret.zeroize();
    let bundle_bytes = bundle_res.context("failed to sign TrustBundle")?;

    write_bytes(&args.out, &bundle_bytes)?;

    println!("Built signed TrustBundle:");
    println!("  Output         : {} ({} bytes)", args.out.display(), bundle_bytes.len());
    println!("  Version        : {version}");
    println!("  Sequence       : {sequence}");
    println!(
        "  Issued At      : {}",
        issued_at.to_rfc3339_opts(SecondsFormat::Secs, true)
    );
    println!("  Organizations  : {}", payload.organizations.len());
    println!("  Revoked KIDs   : {}", payload.revoked_kids.len());
    println!(
        "  Revoked Mandates: {}",
        payload.revoked_mandate_ids.len()
    );
    Ok(())
}

fn run_issue_license(args: IssueLicenseArgs) -> Result<()> {
    if args.valid_days == 0 {
        bail!("--valid-days must be at least 1");
    }
    let valid_days_i64 = i64::try_from(args.valid_days)
        .context("--valid-days exceeds supported range")?;
    let validity_duration = Duration::try_days(valid_days_i64)
        .context("--valid-days exceeds supported timestamp range")?;

    let issued_at = truncate_to_whole_seconds(Utc::now());
    let expires_at = issued_at
        .checked_add_signed(validity_duration)
        .context("license expires_at timestamp overflow")?;

    let allowed_org_ids: Vec<String> = args
        .allow_orgs
        .iter()
        .map(|s| s.trim().to_string())
        .collect();

    let features: Vec<String> = if args.features.is_empty() {
        DEFAULT_LICENSE_FEATURES
            .iter()
            .map(|f| (*f).to_string())
            .collect()
    } else {
        args.features.iter().map(|s| s.trim().to_string()).collect()
    };

    let payload = SdkLicensePayload {
        version: SDK_LICENSE_VERSION.to_string(),
        license_id: args.license_id.trim().to_string(),
        licensee_name: args.licensee_name.trim().to_string(),
        license_mode: args.mode.into(),
        allowed_org_ids,
        issued_at,
        expires_at,
        tier: args.tier.as_str().to_string(),
        features,
        max_monthly_signatures: args.max_monthly,
    };

    let mut distributor_secret = load_secret_key(&args.distributor_key)?;
    let sign_res = sign_sdk_license(&payload, &distributor_secret, &args.distributor_kid);
    distributor_secret.zeroize();
    drop(distributor_secret);
    let license_bytes = sign_res.context("failed to sign SDK license")?;

    write_bytes(&args.out, &license_bytes)?;

    let mode_label = match payload.license_mode {
        LicenseMode::Enterprise => "enterprise",
        LicenseMode::OemPartner => "oem_partner",
    };

    println!("Issued signed commercial SDK license:");
    println!(
        "  Output          : {} ({} bytes)",
        args.out.display(),
        license_bytes.len()
    );
    println!("  License ID      : {}", payload.license_id);
    println!("  Licensee        : {}", payload.licensee_name);
    println!("  Mode / Tier     : {mode_label} / {}", payload.tier);
    println!("  Allowed Orgs    : {}", payload.allowed_org_ids.join(", "));
    println!("  Features        : {}", payload.features.join(", "));
    println!(
        "  Max Monthly     : {}",
        match payload.max_monthly_signatures {
            Some(max) => max.to_string(),
            None => "unlimited".to_string(),
        }
    );
    println!("  Distributor KID : {}", args.distributor_kid);
    println!(
        "  Validity        : {} -> {} ({} days)",
        issued_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        expires_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        args.valid_days
    );
    Ok(())
}

fn run_inspect_license(args: InspectLicenseArgs) -> Result<()> {
    let cose_bytes = fs::read(&args.license)
        .with_context(|| format!("failed to read SDK license '{}'", args.license.display()))?;

    let (payload, signature_verified, distributor_kid) = match &args.distributor_pubkey {
        Some(pubkey_path) => {
            let pubkey = load_public_key(pubkey_path)?;
            let (payload, kid) = verify_sdk_license(&cose_bytes, &pubkey)
                .context("SDK license signature verification failed")?;
            (payload, true, kid)
        }
        None => {
            let payload = inspect_sdk_license_unverified(&cose_bytes)
                .context("failed to inspect SDK license")?;
            let kid = peek_cose_sign1(&cose_bytes).ok().and_then(|p| p.kid);
            (payload, false, kid)
        }
    };

    if args.json {
        let json_out = LicenseInspectJson {
            signature_verified,
            distributor_kid,
            payload,
        };
        let json = serde_json::to_string_pretty(&json_out)
            .context("failed to serialize SDK license inspection output to JSON")?;
        println!("{json}");
    } else {
        let now = truncate_to_whole_seconds(Utc::now());
        print!(
            "{}",
            format_license_report(&payload, signature_verified, distributor_kid.as_deref(), now)
        );
    }

    Ok(())
}
