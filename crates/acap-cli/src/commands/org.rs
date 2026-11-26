//! Client Organization Root provisioning commands (`acap org ...`).

use std::fs;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use chrono::{Duration, SecondsFormat, Utc};
use clap::{Args, Subcommand};
use zeroize::Zeroize;

use acap_core::clock::truncate_to_whole_seconds;
use acap_core::{sign_mandate, Keypair, MandatePayload};

use crate::io_helpers::{load_secret_key, write_bytes, write_public_key_hex, write_secret_key_hex};

/// Organization root and author provisioning subcommands (HQ IT / Security Officer).
#[derive(Debug, Args)]
pub struct OrgArgs {
    #[command(subcommand)]
    pub command: OrgCommand,
}

#[derive(Debug, Subcommand)]
pub enum OrgCommand {
    /// Generate an organization root Ed25519 keypair (`org.sec` [0600] + `org.pub`).
    Keygen(OrgKeygenArgs),

    /// Generate an authorized signer Ed25519 keypair (`author.sec` [0600] + `author.pub`).
    AuthorKeygen(AuthorKeygenArgs),

    /// Issue and sign a short-lived corporate mandate (`.acap-mnd`) with the organization root key.
    IssueMandate(IssueMandateArgs),
}

#[derive(Debug, Args)]
pub struct OrgKeygenArgs {
    /// Unique organization identifier registered in the distributor TrustBundle.
    #[arg(long)]
    pub org_id: String,

    /// Output directory where `org.sec` and `org.pub` will be created.
    #[arg(long)]
    pub out_dir: PathBuf,
}

#[derive(Debug, Args)]
pub struct AuthorKeygenArgs {
    /// Key identifier (`kid`) for this author key (recommended: `<org_id>:<author_id>:<YYYY-MM>`).
    #[arg(long)]
    pub kid: String,

    /// Output directory where `author.sec` and `author.pub` will be created.
    #[arg(long)]
    pub out_dir: PathBuf,
}

#[derive(Debug, Args)]
pub struct IssueMandateArgs {
    /// Path to the organization root Ed25519 secret key (`org.sec`).
    #[arg(long)]
    pub org_key: PathBuf,

    /// Unique mandate identifier (e.g. `mnd_7f2a19`).
    #[arg(long)]
    pub mandate_id: String,

    /// Issuing organization identifier (must match `TrustBundle`).
    #[arg(long)]
    pub org_id: String,

    /// Authorized signer identifier (e.g. `usr_948201`).
    #[arg(long)]
    pub author_id: String,

    /// Pre-registered author public key identifier (`kid`).
    #[arg(long)]
    pub author_kid: String,

    /// Corporate role / title displayed during verification (e.g. `"Diretor Operacional"`).
    #[arg(long)]
    pub role: String,

    /// Authorized operational scope (e.g. `"internal_audit"`).
    #[arg(long)]
    pub scope: String,

    /// Mandate validity window in days (strictly positive; short windows recommended per v1.0 §4.4).
    #[arg(long)]
    pub valid_days: u32,

    /// Output path for the signed `.acap-mnd` mandate file.
    #[arg(long)]
    pub out: PathBuf,
}

pub fn execute(args: OrgArgs) -> Result<()> {
    match args.command {
        OrgCommand::Keygen(cmd) => run_org_keygen(cmd),
        OrgCommand::AuthorKeygen(cmd) => run_author_keygen(cmd),
        OrgCommand::IssueMandate(cmd) => run_issue_mandate(cmd),
    }
}

fn run_org_keygen(args: OrgKeygenArgs) -> Result<()> {
    if args.org_id.trim().is_empty() {
        bail!("--org-id cannot be empty");
    }
    fs::create_dir_all(&args.out_dir).with_context(|| {
        format!(
            "failed to create output directory '{}'",
            args.out_dir.display()
        )
    })?;

    let kp = Keypair::generate();
    let sec_path = args.out_dir.join("org.sec");
    let pub_path = args.out_dir.join("org.pub");

    let sec_hex = kp.secret_hex();
    let pub_hex = kp.public_hex();

    write_secret_key_hex(&sec_path, &sec_hex)?;
    write_public_key_hex(&pub_path, &pub_hex)?;
    drop(sec_hex);
    drop(kp);

    println!("Generated organization root keypair for '{}':", args.org_id);
    println!("  Secret key : {} (mode 0600, 64-char hex Ed25519 seed)", sec_path.display());
    println!("  Public key : {} (64-char hex Ed25519 verifying key)", pub_path.display());
    println!("  Public hex : {pub_hex}");
    Ok(())
}

fn run_author_keygen(args: AuthorKeygenArgs) -> Result<()> {
    if args.kid.trim().is_empty() {
        bail!("--kid cannot be empty");
    }
    fs::create_dir_all(&args.out_dir).with_context(|| {
        format!(
            "failed to create output directory '{}'",
            args.out_dir.display()
        )
    })?;

    let kp = Keypair::generate();
    let sec_path = args.out_dir.join("author.sec");
    let pub_path = args.out_dir.join("author.pub");

    let sec_hex = kp.secret_hex();
    let pub_hex = kp.public_hex();

    write_secret_key_hex(&sec_path, &sec_hex)?;
    write_public_key_hex(&pub_path, &pub_hex)?;
    drop(sec_hex);
    drop(kp);

    println!("Generated author keypair for kid '{}':", args.kid);
    println!("  Secret key : {} (mode 0600, 64-char hex Ed25519 seed)", sec_path.display());
    println!("  Public key : {} (64-char hex Ed25519 verifying key)", pub_path.display());
    println!("  Public hex : {pub_hex}");
    Ok(())
}

fn run_issue_mandate(args: IssueMandateArgs) -> Result<()> {
    if args.valid_days == 0 {
        bail!("--valid-days must be at least 1");
    }

    let issued_at = truncate_to_whole_seconds(Utc::now());
    let expires_at = issued_at + Duration::days(i64::from(args.valid_days));

    let payload = MandatePayload {
        mandate_id: args.mandate_id.clone(),
        org_id: args.org_id.clone(),
        author_id: args.author_id.clone(),
        author_public_key_kid: args.author_kid.clone(),
        role: args.role.clone(),
        issued_at,
        expires_at,
        scope: args.scope.clone(),
    };

    let mut org_secret = load_secret_key(&args.org_key)?;
    let sign_res = sign_mandate(&payload, &org_secret);
    org_secret.zeroize();
    let mandate_bytes = sign_res.context("failed to sign corporate mandate")?;

    write_bytes(&args.out, &mandate_bytes)?;

    println!("Issued signed corporate mandate:");
    println!(
        "  Output     : {} ({} bytes)",
        args.out.display(),
        mandate_bytes.len()
    );
    println!("  Mandate ID : {}", payload.mandate_id);
    println!("  Org ID     : {}", payload.org_id);
    println!(
        "  Author     : {} (kid={})",
        payload.author_id, payload.author_public_key_kid
    );
    println!("  Role/Scope : {} / {}", payload.role, payload.scope);
    println!(
        "  Validity   : {} -> {} ({} days)",
        issued_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        expires_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        args.valid_days
    );
    Ok(())
}
