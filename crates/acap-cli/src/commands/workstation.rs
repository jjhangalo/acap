//! Workstation commands (`demo-pdf`, `sign`, `export-print`, `verify`, `inspect`).
//!
//! These map 1:1 to the future Milestone 2 Tauri v2 Desktop GUI operations.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{anyhow, bail, Context, Result};
use chrono::SecondsFormat;
use clap::{Args, ValueEnum};
use zeroize::Zeroize;

use acap_core::model::decode_hex_32;
use acap_core::{
    create_sample_pdf, export_print_code_with_style, inspect, sign,
    stamp_pdf_for_print_with_options, verify, AcapError, CompanyProfile, DocumentTemplate,
    GenerationStore, MandateRepository, PageSelection, QrAnchor, QrCaptionMode, QrPlacement,
    QrVisualStyle, SignRequest, StampPdfOptions, SystemClock, TrustFloorStore, VerifyRequest,
    DOCUMENT_TEMPLATE_SCHEMA_VERSION, MAX_CRITICAL_FIELDS_CBOR_BYTES, RECOMMENDED_LOGO_AREA_RATIO,
};

use crate::format::{
    format_inspect_report, format_optical_readability_lines, format_verification_report,
};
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

    /// Optional commercial SDK license (`license.acap`) enforced during signing (requires `--distributor-pubkey`).
    #[arg(long, requires = "distributor_pubkey")]
    pub license: Option<PathBuf>,

    /// Optional operational company profile JSON (`company_profile.json`) injected into `context_claims.company_profile` (excludes `png_base64`).
    #[arg(long)]
    pub profile: Option<PathBuf>,

    /// Optional `.acap-tpl` document template validating `--field` entries and auto-honoring `detect_agt_qr`.
    #[arg(long)]
    pub template: Option<PathBuf>,

    /// Scan input PDF for a pre-existing Angolan AGT fiscal QR code and record `context_claims.fiscal_links.agt_portal_url`.
    #[arg(long)]
    pub detect_agt_qr: bool,

    /// Optional output path to write canonical `GenerationRecord` CBOR (`bstr` COSE blobs) for external ERP ingestion.
    #[arg(long)]
    pub record_out: Option<PathBuf>,

    /// Output path for the signed archival PDF.
    #[arg(long)]
    pub out: PathBuf,
}

/// CLI selector for `QrCaptionMode` (`compact`, `expanded`, `qr-only`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliCaptionMode {
    /// Compact square QR with discrete centered `ACAP-XXXX-XXXX` line below.
    #[value(name = "compact", alias = "compact_code")]
    Compact,
    /// Classic expanded horizontal card with QR and issuer/author/timestamp metadata.
    #[value(name = "expanded", alias = "expanded_banner")]
    Expanded,
    /// Pure QR symbol with quiet zone and no text caption.
    #[value(name = "qr-only", alias = "qr_only")]
    QrOnly,
}

impl From<CliCaptionMode> for QrCaptionMode {
    fn from(value: CliCaptionMode) -> Self {
        match value {
            CliCaptionMode::Compact => QrCaptionMode::CompactCode,
            CliCaptionMode::Expanded => QrCaptionMode::ExpandedBanner,
            CliCaptionMode::QrOnly => QrCaptionMode::QrOnly,
        }
    }
}

/// CLI selector for `QrAnchor` (`top-center`, `top-left`, `top-right`, `bottom-right`, `bottom-left`, `custom`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliQrAnchor {
    #[value(name = "top-center", alias = "top_center")]
    TopCenter,
    #[value(name = "top-left", alias = "top_left")]
    TopLeft,
    #[value(name = "top-right", alias = "top_right")]
    TopRight,
    #[value(name = "bottom-right", alias = "bottom_right")]
    BottomRight,
    #[value(name = "bottom-left", alias = "bottom_left")]
    BottomLeft,
    #[value(name = "custom", alias = "custom_xy")]
    Custom,
}

impl From<CliQrAnchor> for QrAnchor {
    fn from(value: CliQrAnchor) -> Self {
        match value {
            CliQrAnchor::TopCenter => QrAnchor::TopCenter,
            CliQrAnchor::TopLeft => QrAnchor::TopLeft,
            CliQrAnchor::TopRight => QrAnchor::TopRight,
            CliQrAnchor::BottomRight => QrAnchor::BottomRight,
            CliQrAnchor::BottomLeft => QrAnchor::BottomLeft,
            CliQrAnchor::Custom => QrAnchor::CustomXy,
        }
    }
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

    /// Visual caption layout (`compact`, `expanded`, `qr-only`; defaults to `compact` when v1.6 flags are set, `expanded` otherwise).
    #[arg(long, value_enum)]
    pub caption_mode: Option<CliCaptionMode>,

    /// Placement anchor on the stamped PDF page (`top-center`, `top-left`, `top-right`, `bottom-right`, `bottom-left`, `custom`).
    #[arg(long, value_enum)]
    pub anchor: Option<CliQrAnchor>,

    /// Explicit X coordinate in mm from visible top-left (requires `--anchor custom` and `--y-mm`).
    #[arg(long)]
    pub x_mm: Option<f64>,

    /// Explicit Y coordinate in mm from visible top-left (requires `--anchor custom` and `--x-mm`).
    #[arg(long)]
    pub y_mm: Option<f64>,

    /// Physical QR square width/height in millimeters (defaults to `24.0` for v1.6 styled export).
    #[arg(long)]
    pub size_mm: Option<f64>,

    /// Target page selection for stamping: `first`, `last`, `all`, or a 1-indexed page number `<N>`.
    #[arg(long)]
    pub page: Option<String>,

    /// Optional center company logo image (PNG/JPEG) embedded inside the Level-H QR reserve.
    #[arg(long)]
    pub logo: Option<PathBuf>,

    /// Center logo area ratio relative to the QR matrix area (max `0.16`; defaults to `0.14`).
    #[arg(long)]
    pub logo_ratio: Option<f64>,

    /// Draw a subtle hairline border around the stamped QR card.
    #[arg(long)]
    pub border: bool,

    /// Disable pre-existing QR collision protection (e.g. AGT fiscal QR coexistence guard; default prevents collisions).
    #[arg(long)]
    pub allow_qr_collision: bool,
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

    let license_cose = match &args.license {
        Some(path) => Some(
            fs::read(path)
                .with_context(|| format!("failed to read SDK license '{}'", path.display()))?,
        ),
        None => None,
    };
    if license_cose.is_some() && distributor_pubkey.is_none() {
        bail!("--distributor-pubkey is required when --license is provided");
    }

    let company_profile: Option<CompanyProfile> = match &args.profile {
        Some(path) => {
            let bytes = fs::read(path).with_context(|| {
                format!("failed to read company profile '{}'", path.display())
            })?;
            let prof: CompanyProfile = serde_json::from_slice(&bytes).with_context(|| {
                format!("failed to parse company profile JSON '{}'", path.display())
            })?;
            prof.validate().with_context(|| {
                format!("company profile '{}' failed validation", path.display())
            })?;
            Some(prof)
        }
        None => None,
    };

    let template: Option<DocumentTemplate> = match &args.template {
        Some(path) => {
            let bytes = fs::read(path).with_context(|| {
                format!("failed to read document template '{}'", path.display())
            })?;
            let tpl: DocumentTemplate = serde_json::from_slice(&bytes).with_context(|| {
                format!("failed to parse document template JSON '{}'", path.display())
            })?;
            if tpl.schema_version != DOCUMENT_TEMPLATE_SCHEMA_VERSION {
                bail!(
                    "unsupported template schema_version '{}' in '{}' (expected '{}')",
                    tpl.schema_version,
                    path.display(),
                    DOCUMENT_TEMPLATE_SCHEMA_VERSION
                );
            }
            Some(tpl)
        }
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

    let critical_fields = if let Some(ref tpl) = template {
        let raw_fields = parse_string_key_value_pairs(&args.fields, "--field")?;
        tpl.validate_and_build_critical_fields(&raw_fields)
            .with_context(|| {
                format!(
                    "critical fields failed validation against template '{}'",
                    tpl.template_id
                )
            })?
    } else {
        parse_key_value_pairs(&args.fields, "--field")?
    };

    let detect_agt_qr =
        args.detect_agt_qr || template.as_ref().is_some_and(|tpl| tpl.detect_agt_qr);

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

    let requested_features: &[&str] = if license_cose.is_some() {
        &["pdf_sign"]
    } else {
        &[]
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
        sdk_license_cose: license_cose.as_deref(),
        require_sdk_license: license_cose.is_some(),
        requested_features,
        company_profile: company_profile.as_ref(),
        detect_agt_qr,
        clock: &clock,
    };

    let sign_res = sign(&req);
    // Explicitly wipe the secret key buffer immediately after signing completes.
    author_secret.zeroize();
    drop(author_secret);

    let output = sign_res.context("signing failed")?;
    write_bytes(&args.out, &output.signed_document)?;
    if let Some(ref record_path) = args.record_out {
        write_bytes(record_path, &output.generation_record_cbor)?;
    }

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
    if args.license.is_some() {
        println!("  SDK License     : verified");
    }
    if let Some(ref prof) = company_profile {
        println!(
            "  Company Profile : {} ({})",
            prof.trade_name.as_deref().unwrap_or(&prof.org_id),
            prof.org_id
        );
    }
    if let Some(ref tpl) = template {
        println!("  Template        : {} ({})", tpl.name, tpl.template_id);
    }
    if detect_agt_qr {
        println!("  AGT QR Scan     : enabled");
    }
    if let Some(ref record_path) = args.record_out {
        println!(
            "  Record CBOR     : {} ({} bytes)",
            record_path.display(),
            output.generation_record_cbor.len()
        );
    }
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

    let has_v16_flags = args.caption_mode.is_some()
        || args.anchor.is_some()
        || args.x_mm.is_some()
        || args.y_mm.is_some()
        || args.size_mm.is_some()
        || args.page.is_some()
        || args.logo.is_some()
        || args.logo_ratio.is_some()
        || args.border
        || args.allow_qr_collision;

    let anchor: QrAnchor = match args.anchor {
        Some(CliQrAnchor::Custom) => {
            if args.x_mm.is_none() || args.y_mm.is_none() {
                bail!("--x-mm and --y-mm are both required when --anchor custom is selected");
            }
            QrAnchor::CustomXy
        }
        Some(other) => {
            if args.x_mm.is_some() || args.y_mm.is_some() {
                bail!("--x-mm and --y-mm can only be used with --anchor custom");
            }
            other.into()
        }
        None => {
            if args.x_mm.is_some() || args.y_mm.is_some() {
                if args.x_mm.is_none() || args.y_mm.is_none() {
                    bail!("both --x-mm and --y-mm must be provided for custom coordinates");
                }
                QrAnchor::CustomXy
            } else if has_v16_flags {
                QrAnchor::TopCenter
            } else {
                QrAnchor::BottomRight
            }
        }
    };

    let caption_mode = match args.caption_mode {
        Some(mode) => mode.into(),
        None if has_v16_flags => QrCaptionMode::CompactCode,
        None => QrCaptionMode::ExpandedBanner,
    };

    let size_mm = match args.size_mm {
        Some(size) => size,
        None if has_v16_flags => 24.0,
        None => 29.0,
    };

    let page_selection = match &args.page {
        Some(raw) => parse_page_selection(raw)?,
        None => PageSelection::First,
    };

    let logo_bytes = match &args.logo {
        Some(path) => Some(
            fs::read(path)
                .with_context(|| format!("failed to read center logo '{}'", path.display()))?,
        ),
        None => None,
    };

    let logo_area_ratio = args.logo_ratio.unwrap_or(RECOMMENDED_LOGO_AREA_RATIO);
    let border = if has_v16_flags { args.border } else { true };

    let style = QrVisualStyle {
        caption_mode,
        use_company_logo: logo_bytes.is_some(),
        logo_area_ratio,
        border,
    };

    let options = StampPdfOptions {
        placement: QrPlacement {
            page_selection,
            anchor,
            x_mm: args.x_mm,
            y_mm: args.y_mm,
            size_mm,
        },
        style: style.clone(),
        prevent_qr_collision: !args.allow_qr_collision,
    };

    let (artifact, report, stamped_written) = if let Some(ref stamp_path) = args.stamp_pdf {
        let (stamped_pdf, artifact, report) =
            match stamp_pdf_for_print_with_options(&signed_pdf, &options, logo_bytes.as_deref()) {
                Ok(res) => res,
                Err(AcapError::QrModuleTooSmall {
                    recommended_size_mm,
                    ..
                }) if !has_v16_flags => {
                    let mut adjusted = options.clone();
                    adjusted.placement.size_mm = recommended_size_mm;
                    stamp_pdf_for_print_with_options(&signed_pdf, &adjusted, logo_bytes.as_deref())
                        .context("failed to export print code and stamp PDF")?
                }
                Err(err) => {
                    return Err(err).context("failed to export print code and stamp PDF");
                }
            };
        write_bytes(&args.qr_out, &artifact.png_bytes)?;
        write_bytes(stamp_path, &stamped_pdf)?;
        (artifact, report, Some((stamp_path.clone(), stamped_pdf.len())))
    } else {
        let (artifact, report) =
            match export_print_code_with_style(&signed_pdf, &style, size_mm, logo_bytes.as_deref())
            {
                Ok(res) => res,
                Err(AcapError::QrModuleTooSmall {
                    recommended_size_mm,
                    ..
                }) if !has_v16_flags => export_print_code_with_style(
                    &signed_pdf,
                    &style,
                    recommended_size_mm,
                    logo_bytes.as_deref(),
                )
                .context("failed to export print QR code from signed PDF")?,
                Err(err) => {
                    return Err(err).context("failed to export print QR code from signed PDF");
                }
            };
        write_bytes(&args.qr_out, &artifact.png_bytes)?;
        (artifact, report, None)
    };

    println!("Exported offline print verification artifacts (zero private key):");
    println!("  Short Code     : {}", artifact.short_code);
    println!(
        "  QR Version     : Version {} (EC Level H, {}x{} modules + quiet zone = {})",
        artifact.qr_version,
        report.matrix_modules,
        report.matrix_modules,
        report.total_modules_with_quiet_zone
    );
    println!(
        "  Payload Length : {} chars (AC1: Base45+zlib)",
        artifact.payload_string.len()
    );
    print!("{}", format_optical_readability_lines(&report));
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

fn parse_string_key_value_pairs(pairs: &[String], flag_name: &str) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for raw in pairs {
        let Some((k, v)) = raw.split_once('=') else {
            bail!("invalid {flag_name} entry '{raw}': expected 'key=value' format");
        };
        let key = k.trim();
        if key.is_empty() {
            bail!("invalid {flag_name} entry '{raw}': key cannot be empty");
        }
        map.insert(key.to_string(), v.to_string());
    }
    Ok(map)
}

fn parse_page_selection(raw: &str) -> Result<PageSelection> {
    let trimmed = raw.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "first" => Ok(PageSelection::First),
        "last" => Ok(PageSelection::Last),
        "all" => Ok(PageSelection::All),
        _ => match trimmed.parse::<u32>() {
            Ok(page) if page >= 1 => Ok(PageSelection::PageNumber { page }),
            _ => bail!(
                "invalid --page '{raw}': expected 'first', 'last', 'all', or a 1-indexed page number >= 1"
            ),
        },
    }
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
