//! Document template validation and PDF QR detection commands (`acap template ...`).

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use serde::Serialize;

use acap_core::{
    detect_existing_page_qrs, DetectedPageQr, DocumentTemplate, OpticalReadabilityReport,
    MAX_CRITICAL_FIELDS_CBOR_BYTES,
};

use crate::format::format_optical_readability_lines;

/// Document template validation and PDF QR pre-scan subcommands (`validate`, `detect-qrs`).
#[derive(Debug, Args)]
pub struct TemplateArgs {
    #[command(subcommand)]
    pub command: TemplateCommand,
}

#[derive(Debug, Subcommand)]
pub enum TemplateCommand {
    /// Validate a `.acap-tpl` document template (schema, <= 256 B CBOR budget, and optical Pre-Flight).
    Validate(TemplateValidateArgs),

    /// Detect pre-existing QR codes (including Angolan AGT fiscal QRs) and their millimeter bounding boxes on a PDF page.
    DetectQrs(TemplateDetectQrsArgs),
}

#[derive(Debug, Args)]
pub struct TemplateValidateArgs {
    /// Path to the `.acap-tpl` JSON DocumentTemplate file.
    pub template: PathBuf,

    /// Optional center company logo image (PNG/JPEG) tested during Pre-Flight optical validation.
    #[arg(long)]
    pub logo: Option<PathBuf>,

    /// Emit machine-readable JSON validation report to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct TemplateDetectQrsArgs {
    /// Path to the input PDF file to scan for pre-existing QR codes.
    pub input: PathBuf,

    /// 1-indexed PDF page number to scan (defaults to 1).
    #[arg(long, default_value_t = 1)]
    pub page: u32,

    /// Emit machine-readable JSON detection report to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct TemplateValidateJson {
    valid: bool,
    template_id: String,
    org_id: String,
    name: String,
    schema_version: String,
    include_visible_qr: bool,
    detect_agt_qr: bool,
    field_count: usize,
    worst_case_cbor_bytes: usize,
    max_cbor_bytes: usize,
    optical_readability: Option<OpticalReadabilityReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct DetectQrsJson {
    page: u32,
    count: usize,
    agt_qr_found: bool,
    agt_portal_url: Option<String>,
    detected_qrs: Vec<DetectedPageQr>,
}

pub fn execute(args: TemplateArgs) -> Result<ExitCode> {
    match args.command {
        TemplateCommand::Validate(cmd) => run_validate(cmd),
        TemplateCommand::DetectQrs(cmd) => run_detect_qrs(cmd),
    }
}

fn run_validate(args: TemplateValidateArgs) -> Result<ExitCode> {
    let tpl_bytes = fs::read(&args.template).with_context(|| {
        format!(
            "failed to read document template '{}'",
            args.template.display()
        )
    })?;
    let tpl: DocumentTemplate = serde_json::from_slice(&tpl_bytes).with_context(|| {
        format!(
            "failed to parse document template JSON '{}'",
            args.template.display()
        )
    })?;

    let logo_bytes = match &args.logo {
        Some(path) => Some(
            fs::read(path)
                .with_context(|| format!("failed to read logo image '{}'", path.display()))?,
        ),
        None => None,
    };

    let worst_case_cbor_bytes = tpl
        .estimate_worst_case_cbor_bytes(true)
        .context("failed to compute worst-case critical_fields CBOR byte length")?;

    let validation_res = tpl.validate(logo_bytes.as_deref());
    let (valid, optical_readability, error_msg) = match validation_res {
        Ok(report) => (true, report, None),
        Err(err) => (false, None, Some(err.to_string())),
    };

    if args.json {
        let out = TemplateValidateJson {
            valid,
            template_id: tpl.template_id.clone(),
            org_id: tpl.org_id.clone(),
            name: tpl.name.clone(),
            schema_version: tpl.schema_version.clone(),
            include_visible_qr: tpl.include_visible_qr,
            detect_agt_qr: tpl.detect_agt_qr,
            field_count: tpl.critical_fields.len(),
            worst_case_cbor_bytes,
            max_cbor_bytes: MAX_CRITICAL_FIELDS_CBOR_BYTES,
            optical_readability,
            error: error_msg,
        };
        let json = serde_json::to_string_pretty(&out)
            .context("failed to serialize template validation report to JSON")?;
        println!("{json}");
    } else {
        println!("Document Template Validation: {}", if valid { "PASS" } else { "FAIL" });
        println!("  Template ID    : {}", tpl.template_id);
        println!("  Name           : {}", tpl.name);
        println!("  Org ID         : {}", tpl.org_id);
        println!("  Schema Version : {}", tpl.schema_version);
        println!("  Visible QR     : {}", tpl.include_visible_qr);
        println!("  Detect AGT QR  : {}", tpl.detect_agt_qr);
        println!("  Critical Fields: {} field(s)", tpl.critical_fields.len());
        println!(
            "  CBOR Budget    : {} / {} bytes (worst-case incl. capture_device_uuid)",
            worst_case_cbor_bytes, MAX_CRITICAL_FIELDS_CBOR_BYTES
        );
        if let Some(ref report) = optical_readability {
            println!(
                "  QR Version     : Version {} ({}x{} modules + quiet zone = {})",
                report.qr_version,
                report.matrix_modules,
                report.matrix_modules,
                report.total_modules_with_quiet_zone
            );
            print!("{}", format_optical_readability_lines(report));
        } else if !tpl.include_visible_qr && valid {
            println!("  Optical Guard  : skipped (include_visible_qr=false)");
        }
        if let Some(ref err) = error_msg {
            println!("  Error          : {err}");
            eprintln!("Template validation failed: {err}");
        }
    }

    if valid {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn run_detect_qrs(args: TemplateDetectQrsArgs) -> Result<ExitCode> {
    let pdf_bytes = fs::read(&args.input)
        .with_context(|| format!("failed to read input PDF '{}'", args.input.display()))?;

    let detected_qrs = detect_existing_page_qrs(&pdf_bytes, args.page).with_context(|| {
        format!(
            "failed to detect existing QR codes on page {} of '{}'",
            args.page,
            args.input.display()
        )
    })?;

    let agt_portal_url = find_agt_url_in_detected(&detected_qrs);
    let agt_qr_found = agt_portal_url.is_some();

    if args.json {
        let out = DetectQrsJson {
            page: args.page,
            count: detected_qrs.len(),
            agt_qr_found,
            agt_portal_url,
            detected_qrs,
        };
        let json = serde_json::to_string_pretty(&out)
            .context("failed to serialize QR detection report to JSON")?;
        println!("{json}");
    } else {
        println!(
            "Detected {} QR code(s) on page {} of '{}':",
            detected_qrs.len(),
            args.page,
            args.input.display()
        );
        for (idx, qr) in detected_qrs.iter().enumerate() {
            let [x, y, w, h] = qr.bbox_mm;
            println!(
                "  [{}] bbox_mm=[x={x:.1}, y={y:.1}, w={w:.1}, h={h:.1}]  is_acap={}  is_agt_candidate={}",
                idx + 1,
                qr.is_acap,
                qr.is_agt_candidate
            );
            println!("      content: {}", qr.content);
        }
        match agt_portal_url {
            Some(ref url) => println!("  AGT Fiscal QR  : FOUND ({url})"),
            None => println!("  AGT Fiscal QR  : none detected"),
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn find_agt_url_in_detected(detected: &[DetectedPageQr]) -> Option<String> {
    let mut fallback: Option<String> = None;
    for qr in detected {
        if !qr.is_agt_candidate {
            continue;
        }
        if let Some(url) = extract_https_url_token(&qr.content) {
            let lower = url.to_ascii_lowercase();
            if lower.contains("minfin.gov.ao") || lower.contains("agt") {
                return Some(url);
            }
            if fallback.is_none() {
                fallback = Some(url);
            }
        }
    }
    fallback
}

fn extract_https_url_token(text: &str) -> Option<String> {
    let trimmed = text.trim();
    let lower = trimmed.to_ascii_lowercase();
    let start = lower.find("https://")?;
    let rest = &trimmed[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c.is_control())
        .unwrap_or(rest.len());
    let url = &rest[..end];
    if url.len() > "https://".len() {
        Some(url.to_string())
    } else {
        None
    }
}
