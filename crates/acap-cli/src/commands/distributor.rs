//! Hangalo Tecnologias (Distributor) offline provisioning commands (`acap distributor ...`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use clap::{Args, Subcommand};
use serde::Deserialize;
use zeroize::Zeroize;

use acap_core::clock::truncate_to_whole_seconds;
use acap_core::{sign_trust_bundle, Keypair, OrganizationRecord, TrustBundlePayload};

use crate::io_helpers::{load_secret_key, write_bytes, write_public_key_hex, write_secret_key_hex};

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
