//! Workstation commands (`demo-pdf`, `sign`, `export-print`, `verify`, `inspect`).
//!
//! These map 1:1 to the future Milestone 2 Tauri v2 Desktop GUI operations.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{anyhow, bail, Context, Result};
use chrono::SecondsFormat;
use clap::Args;
use zeroize::Zeroize;

use acap_core::model::decode_hex_32;
use acap_core::{
    create_sample_pdf, export_print_code, inspect, sign, stamp_pdf_for_print, verify,
    GenerationStore, MandateRepository, PrintChannel, SignRequest, SystemClock, TrustFloorStore,
    VerifyRequest, MAX_CRITICAL_FIELDS_CBOR_BYTES,
};

use crate::format::{format_inspect_report, format_verification_report};
use crate::io_helpers::{load_public_key, load_secret_key, parse_key_value_pairs, write_bytes};

/// Arguments for `acap demo-pdf`.
#[derive(Debug, Args)]
pub struct DemoPdfArgs {
    /// Output PDF file path.
    #[arg(long)]
    pub out: PathBuf,

    /// Title rendered at the top of Page 1.
    #[arg(long, default_value = "ACAP Documento Corporativo de Demonstracao")]
    pub title: String,

    /// Body lines rendered on Page 1 (repeat `--line` for multiple lines).
    #[arg(long = "line")]
    pub lines: Vec<String>,
}

/// Arguments for `acap sign`.
#[derive(Debug, Args)]
pub struct SignArgs {
    /// Path to the input PDF document to sign.
    pub input: PathBuf,

    /// Path to the author's Ed25519 secret key (`author.sec`).
    #[arg(long)]
    pub author_key: PathBuf,

    /// Path to the signed corporate mandate (`.acap-mnd`).
    #[arg(long)]
    pub mandate: PathBuf,

    /// Path to the distributor-signed TrustBundle (`.acap-tb`).
    #[arg(long)]
    pub trust_bundle: PathBuf,

    /// Optional distributor Ed25519 public key (`hangalo.pub`) to verify the TrustBundle prior to signing.
    #[arg(long)]
    pub distributor_pubkey: Option<PathBuf>,

    /// Optional workstation/capture device UUID recorded in `environmental_snapshot` and mirrored to `critical_fields`.
    #[arg(long)]
    pub device_uuid: Option<String>,

    /// Critical business fields embedded in the printed QR code (`key=value`, repeatable; total CBOR <= 256 bytes).
    #[arg(long = "field")]
    pub fields: Vec<String>,

    /// Optional 64-char hex SHA-256 hash of a predecessor manifest for derivation chaining (v1.0 §7.3).
    #[arg(long)]
    pub predecessor_hash: Option<String>,

    /// Optional local/LAN `GenerationStore` directory where the signed record is persisted immediately.
    #[arg(long)]
    pub store: Option<PathBuf>,

    /// Optional directory persisting `trust_floor.json` anti-rollback state when `--store` is not used.
    #[arg(long)]
    pub trust_state_dir: Option<PathBuf>,

    /// Output path for the signed archival PDF.
    #[arg(long)]
    pub out: PathBuf,
}

/// Arguments for `acap export-print`.
#[derive(Debug, Args)]
pub struct ExportPrintArgs {
    /// Path to the archival signed PDF containing an embedded ACAP JUMBF envelope.
    pub input: PathBuf,

    /// Output path for the high-redundancy Level-H QR PNG image.
    #[arg(long)]
    pub qr_out: PathBuf,

    /// Optional output path for a derivative print-ready PDF stamped with QR + short code + caption.
    #[arg(long)]
    pub stamp_pdf: Option<PathBuf>,
}

/// Arguments for `acap verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Path to a signed PDF or captured photo/scan (PNG/JPEG) of a printed ACAP QR code.
    pub input: PathBuf,

    /// Path to the distributor-signed TrustBundle (`.acap-tb`).
    #[arg(long)]
    pub trust_bundle: PathBuf,

    /// Path to the pinned distributor Ed25519 public key (`hangalo.pub`).
    #[arg(long)]
    pub distributor_pubkey: PathBuf,

    /// Optional directory containing locally imported `.acap-mnd` corporate mandates (v1.3 §3.1).
    #[arg(long)]
    pub mandate_dir: Option<PathBuf>,

    /// Optional local organization ID enabling internal vs. external QR resolution (v1.4 §4.2).
    #[arg(long)]
    pub local_org: Option<String>,

    /// Optional local/LAN `GenerationStore` directory for printed QR audit resolution.
    #[arg(long)]
    pub store: Option<PathBuf>,

    /// Optional directory persisting `trust_floor.json` anti-rollback state when `--store` is not used.
    #[arg(long)]
    pub trust_state_dir: Option<PathBuf>,

    /// Optional expected contextual claims (`key=value`, repeatable) verified for divergences (v1.3 §2.3).
    #[arg(long = "expected-context")]
    pub expected_context: Vec<String>,

    /// Emit clean machine-readable `VerificationResult` JSON to stdout instead of a human report.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `acap inspect`.
#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Path to a signed PDF or QR PNG/JPEG artifact to inspect (unverified diagnostic view).
    pub input: PathBuf,

    /// Emit raw `EnvelopeBundle` JSON to stdout.
    #[arg(long)]
    pub json: bool,
}

pub fn run_demo_pdf(args: DemoPdfArgs) -> Result<()> {
    let default_lines = [
        "Documento gerado offline para testes e demonstracao ACAP (AuthorityEnvelope).",
        "Verificacao criptografica local sem dependencia de internet ou CA externa.",
    ];
    let line_refs: Vec<&str> = if args.lines.is_empty() {
        default_lines.to_vec()
    } else {
        args.lines.iter().map(String::as_str).collect()
    };

    let pdf_bytes = create_sample_pdf(&args.title, &line_refs)
        .context("failed to generate sample PDF document")?;
    write_bytes(&args.out, &pdf_bytes)?;

    println!("Created sample PDF:");
    println!(
        "  Output : {} ({} bytes)",
        args.out.display(),
        pdf_bytes.len()
    );
    println!("  Title  : {}", args.title);
    Ok(())
}

pub fn run_sign(args: SignArgs) -> Result<()> {
    let document_bytes = fs::read(&args.input)
        .with_context(|| format!("failed to read input PDF '{}'", args.input.display()))?;
    let mandate_cose = fs::read(&args.mandate)
        .with_context(|| format!("failed to read mandate '{}'", args.mandate.display()))?;
    let trust_bundle_cose = fs::read(&args.trust_bundle).with_context(|| {
        format!(
            "failed to read trust bundle '{}'",
            args.trust_bundle.display()
        )
    })?;

    let distributor_pubkey = match &args.distributor_pubkey {
        Some(path) => Some(load_public_key(path)?),
        None => None,
    };

    let mut context_claims = BTreeMap::new();
    if let Some(ref dev_uuid) = args.device_uuid {
        let trimmed = dev_uuid.trim();
        if trimmed.is_empty() {
            bail!("--device-uuid cannot be empty");
        }
        let mut env_obj = serde_json::Map::new();
        env_obj.insert(
            "capture_device_uuid".to_string(),
            serde_json::Value::String(trimmed.to_string()),
        );
        context_claims.insert(
            "environmental_snapshot".to_string(),
            serde_json::Value::Object(env_obj),
        );
    }

    let critical_fields = parse_key_value_pairs(&args.fields, "--field")?;

    let predecessor_manifest_hash = match &args.predecessor_hash {
        Some(h) => Some(
            decode_hex_32(h, "--predecessor-hash")
                .map_err(|e| anyhow!("invalid --predecessor-hash: {e}"))?,
        ),
        None => None,
    };

    let store = match &args.store {
        Some(dir) => Some(
            GenerationStore::open(dir)
                .with_context(|| format!("failed to open generation store '{}'", dir.display()))?,
        ),
        None => None,
    };

    let trust_floor = match &args.trust_state_dir {
        Some(dir) => Some(TrustFloorStore::open(dir).with_context(|| {
            format!("failed to open trust state dir '{}'", dir.display())
        })?),
        None => None,
    };

    let mut author_secret = load_secret_key(&args.author_key)?;
    let clock = SystemClock;

    let req = SignRequest {
        document_bytes: &document_bytes,
        author_private_key: &author_secret,
        mandate_cose: &mandate_cose,
        trust_bundle_cose: &trust_bundle_cose,
        distributor_pubkey: distributor_pubkey.as_ref(),
        context_claims,
        critical_fields,
        predecessor_manifest_hash,
        format_override: None,
        store: store.as_ref(),
        store_backend: None,
        trust_floor: trust_floor.as_ref(),
        sdk_license_cose: None,
        require_sdk_license: false,
        requested_features: &[],
        company_profile: None,
        detect_agt_qr: false,
        clock: &clock,
    };

    let sign_res = sign(&req);
    // Explicitly wipe the secret key buffer immediately after signing completes.
    author_secret.zeroize();
    drop(author_secret);

    let output = sign_res.context("signing failed")?;
    write_bytes(&args.out, &output.signed_document)?;

    println!("Signed PDF successfully:");
    println!(
        "  Signed PDF      : {} ({} bytes)",
        args.out.display(),
        output.signed_document.len()
    );
    println!(
        "  Envelope SHA256 : {}",
        hex::encode(output.envelope_sha256)
    );
    println!("  Short Code      : {}", output.short_code);
    println!(
        "  Signed At       : {}",
        output.signed_at.to_rfc3339_opts(SecondsFormat::Secs, true)
    );
    println!(
        "  Critical Fields : {} / {} CBOR bytes",
        output.critical_fields_cbor_bytes, MAX_CRITICAL_FIELDS_CBOR_BYTES
    );
    println!(
        "  Trust Bundle    : {} (seq={}, age={}d, stale={})",
        output.trust_data.version,
        output.trust_data.sequence,
        output.trust_data.age_days,
        output.trust_data.stale
    );
    if let Some(ref store_dir) = args.store {
        println!(
            "  GenerationStore : recorded in {}",
            store_dir.display()
        );
    }
    for adv in &output.advisories {
        println!("  Advisory [{:?}] {}: {}", adv.severity, adv.code, adv.message);
    }
    Ok(())
}

pub fn run_export_print(args: ExportPrintArgs) -> Result<()> {
    let signed_pdf = fs::read(&args.input)
        .with_context(|| format!("failed to read signed PDF '{}'", args.input.display()))?;

    let (artifact, stamped_written) = if let Some(ref stamp_path) = args.stamp_pdf {
        let (stamped_pdf, artifact) = stamp_pdf_for_print(&signed_pdf)
            .context("failed to export print code and stamp PDF")?;
        write_bytes(&args.qr_out, &artifact.png_bytes)?;
        write_bytes(stamp_path, &stamped_pdf)?;
        (artifact, Some((stamp_path.clone(), stamped_pdf.len())))
    } else {
        let artifact = export_print_code(&signed_pdf, PrintChannel::Auto)
            .context("failed to export print QR code from signed PDF")?;
        write_bytes(&args.qr_out, &artifact.png_bytes)?;
        (artifact, None)
    };

    println!("Exported offline print verification artifacts (zero private key):");
    println!("  Short Code     : {}", artifact.short_code);
    println!("  QR Version     : Version {} (EC Level H)", artifact.qr_version);
    println!(
        "  Payload Length : {} chars (AC1: Base45+zlib)",
        artifact.payload_string.len()
    );
    println!(
        "  QR PNG Output  : {} ({} bytes)",
        args.qr_out.display(),
        artifact.png_bytes.len()
    );
    if let Some((stamp_path, len)) = stamped_written {
        println!(
            "  Stamped PDF    : {} ({len} bytes)",
            stamp_path.display()
        );
    }
    Ok(())
}

pub fn run_verify(args: VerifyArgs) -> Result<ExitCode> {
    let input_bytes = fs::read(&args.input)
        .with_context(|| format!("failed to read verification input '{}'", args.input.display()))?;
    let trust_bundle_cose = fs::read(&args.trust_bundle).with_context(|| {
        format!(
            "failed to read trust bundle '{}'",
            args.trust_bundle.display()
        )
    })?;
    let distributor_pubkey = load_public_key(&args.distributor_pubkey)?;

    let mandate_repo = match &args.mandate_dir {
        Some(dir) => Some(MandateRepository::load_from_dir(dir).with_context(|| {
            format!("failed to load mandates from '{}'", dir.display())
        })?),
        None => None,
    };

    let store = match &args.store {
        Some(dir) => Some(
            GenerationStore::open(dir)
                .with_context(|| format!("failed to open generation store '{}'", dir.display()))?,
        ),
        None => None,
    };

    let trust_floor = match &args.trust_state_dir {
        Some(dir) => Some(TrustFloorStore::open(dir).with_context(|| {
            format!("failed to open trust state dir '{}'", dir.display())
        })?),
        None => None,
    };

    let expected_context = parse_key_value_pairs(&args.expected_context, "--expected-context")?;
    let clock = SystemClock;

    let req = VerifyRequest {
        input_bytes: &input_bytes,
        trust_bundle_cose: &trust_bundle_cose,
        distributor_pubkey: &distributor_pubkey,
        expected_context,
        local_org_id: args.local_org.as_deref(),
        store: store.as_ref(),
        store_backend: None,
        trust_floor: trust_floor.as_ref(),
        mandate_repo: mandate_repo.as_ref(),
        clock: &clock,
    };

    let result = verify(&req).context("verification failed")?;

    if args.json {
        let json = serde_json::to_string_pretty(&result)
            .context("failed to serialize VerificationResult to JSON")?;
        println!("{json}");
    } else {
        print!("{}", format_verification_report(&result));
    }

    if result.is_valid {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

pub fn run_inspect(args: InspectArgs) -> Result<ExitCode> {
    let input_bytes = fs::read(&args.input)
        .with_context(|| format!("failed to read input '{}'", args.input.display()))?;

    let maybe_bundle = inspect(&input_bytes).context("failed to inspect artifact")?;
    let Some(bundle) = maybe_bundle else {
        eprintln!(
            "No ACAP AuthorityEnvelope found in '{}'",
            args.input.display()
        );
        return Ok(ExitCode::from(1));
    };

    if args.json {
        let json = serde_json::to_string_pretty(&bundle)
            .context("failed to serialize EnvelopeBundle to JSON")?;
        println!("{json}");
    } else {
        print!("{}", format_inspect_report(&bundle));
    }

    Ok(ExitCode::SUCCESS)
}
