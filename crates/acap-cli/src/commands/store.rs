//! Append-only LAN `GenerationStore` synchronization commands (`acap store ...`).

use std::path::PathBuf;

use anyhow::{Context, Result};
use chrono::{SecondsFormat, Utc};
use clap::{Args, Subcommand};

use acap_core::clock::truncate_to_whole_seconds;
use acap_core::GenerationStore;

/// Append-only LAN `GenerationStore` management subcommands.
#[derive(Debug, Args)]
pub struct StoreArgs {
    #[command(subcommand)]
    pub command: StoreCommand,
}

#[derive(Debug, Subcommand)]
pub enum StoreCommand {
    /// Perform lock-free bidirectional union synchronization between a local store and a LAN store directory.
    Sync(StoreSyncArgs),
}

#[derive(Debug, Args)]
pub struct StoreSyncArgs {
    /// Path to the workstation's local `GenerationStore` directory.
    #[arg(long)]
    pub local: PathBuf,

    /// Path to the shared LAN/USB `GenerationStore` directory.
    #[arg(long)]
    pub lan: PathBuf,

    /// Optional local organization ID to summarize matching internal records after sync.
    #[arg(long)]
    pub local_org: Option<String>,
}

pub fn execute(args: StoreArgs) -> Result<()> {
    match args.command {
        StoreCommand::Sync(cmd) => run_sync(cmd),
    }
}

fn run_sync(args: StoreSyncArgs) -> Result<()> {
    let local_store = GenerationStore::open(&args.local).with_context(|| {
        format!(
            "failed to open local generation store '{}'",
            args.local.display()
        )
    })?;

    let now = truncate_to_whole_seconds(Utc::now());
    let report = local_store
        .sync_workspace_from_lan_dir(&args.lan, args.local_org.as_deref(), now)
        .with_context(|| {
            format!(
                "failed to sync local store '{}' with LAN store '{}'",
                args.local.display(),
                args.lan.display()
            )
        })?;

    println!("Synchronized GenerationStore:");
    println!("  Local Store      : {}", args.local.display());
    println!("  LAN Store        : {}", args.lan.display());
    println!(
        "  Synced At        : {}",
        report.synced_at.to_rfc3339_opts(SecondsFormat::Secs, true)
    );
    println!("  Pulled From LAN  : {}", report.pulled_from_lan);
    println!("  Pushed To LAN    : {}", report.pushed_to_lan);
    println!("  Skipped Invalid  : {}", report.skipped_invalid);
    println!("  Total Local Recs : {}", report.total_local_records);
    println!("  Templates Pulled : {}", report.templates_pulled);
    println!("  Templates Pushed : {}", report.templates_pushed);
    println!("  Profile Updated  : {}", report.profile_updated);

    if let Some(ref org_id) = args.local_org {
        let hashes = local_store.list_record_hashes()?;
        let mut org_matches = 0usize;
        for hash in &hashes {
            if let Ok(Some(rec)) = local_store.get(hash) {
                if rec.org_id == *org_id {
                    org_matches += 1;
                }
            }
        }
        println!("  Local Org Records: {org_matches} (org_id={org_id})");
    }

    Ok(())
}
