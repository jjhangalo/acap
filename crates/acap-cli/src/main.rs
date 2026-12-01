//! `acap` — AuthorityEnvelope (ACAP) offline provisioning, signing, print export,
//! verification, and LAN store synchronization CLI.

mod commands;
mod format;
mod io_helpers;

use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::commands::distributor::DistributorArgs;
use crate::commands::org::OrgArgs;
use crate::commands::store::StoreArgs;
use crate::commands::template::TemplateArgs;
use crate::commands::workstation::{
    DemoPdfArgs, ExportPrintArgs, InspectArgs, SignArgs, VerifyArgs,
};

#[derive(Debug, Parser)]
#[command(
    name = "acap",
    version,
    about = "AuthorityEnvelope (ACAP) — Offline Cryptographic Document Signing & Verification CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Hangalo Tecnologias distributor provisioning (`keygen`, `build-bundle`, `issue-license`, `inspect-license`).
    Distributor(DistributorArgs),

    /// Client organization root provisioning (`keygen`, `author-keygen`, `issue-mandate`).
    Org(OrgArgs),

    /// Generate a minimal A4 PDF document for offline testing and demos.
    DemoPdf(DemoPdfArgs),

    /// Sign a PDF document offline with JUMBF hard-binding and embedded print projection.
    Sign(SignArgs),

    /// Extract the Level-H QR PNG and optional stamped print PDF (zero private keys).
    ExportPrint(ExportPrintArgs),

    /// Verify a digital signed PDF or captured photo/scan (PNG/JPEG) of a printed QR code.
    Verify(VerifyArgs),

    /// Inspect ACAP envelope metadata from a signed PDF or QR image without verification.
    Inspect(InspectArgs),

    /// Synchronize the append-only LAN/USB `GenerationStore`, templates, and company profile (`sync`).
    Store(StoreArgs),

    /// Validate `.acap-tpl` templates and detect pre-existing QR codes on PDF pages (`validate`, `detect-qrs`).
    Template(TemplateArgs),
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Distributor(args) => {
            commands::distributor::execute(args)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Org(args) => {
            commands::org::execute(args)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::DemoPdf(args) => {
            commands::workstation::run_demo_pdf(args)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Sign(args) => {
            commands::workstation::run_sign(args)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::ExportPrint(args) => {
            commands::workstation::run_export_print(args)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Verify(args) => commands::workstation::run_verify(args),
        Commands::Inspect(args) => commands::workstation::run_inspect(args),
        Commands::Store(args) => {
            commands::store::execute(args)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Template(args) => commands::template::execute(args),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::Cli;

    #[test]
    fn clap_command_tree_is_valid() {
        Cli::command().debug_assert();
    }
}
