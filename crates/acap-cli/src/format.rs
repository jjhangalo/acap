//! Human-readable terminal report formatters for `acap verify` and `acap inspect`.

use chrono::{DateTime, SecondsFormat, Utc};

use acap_core::{
    AdvisorySeverity, ClockStatus, EnvelopeBundle, StalenessTier, VerificationResult,
    VerificationStatus,
};

fn fmt_utc(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn fmt_status(status: VerificationStatus) -> &'static str {
    match status {
        VerificationStatus::Valid => "VALID",
        VerificationStatus::Invalid => "INVALID",
        VerificationStatus::Indeterminate => "INDETERMINATE",
    }
}

fn fmt_pass(passed: bool) -> &'static str {
    if passed {
        "PASS"
    } else {
        "FAIL"
    }
}

fn fmt_tier(tier: StalenessTier) -> &'static str {
    match tier {
        StalenessTier::Fresh => "FRESH (0..=30d)",
        StalenessTier::ShortNotice => "SHORT_NOTICE (31..=45d)",
        StalenessTier::MediumStale => "MEDIUM_STALE (46..=365d)",
        StalenessTier::ExpiredForSign => "EXPIRED_FOR_SIGN (>365d; verify still allowed)",
    }
}

fn fmt_clock(status: ClockStatus) -> &'static str {
    match status {
        ClockStatus::Ok => "OK",
        ClockStatus::DriftWithinTolerance => "DRIFT_WITHIN_TOLERANCE (±300s)",
        ClockStatus::AnomalyDetected => "ANOMALY_DETECTED",
    }
}

fn fmt_severity(sev: AdvisorySeverity) -> &'static str {
    match sev {
        AdvisorySeverity::Info => "INFO",
        AdvisorySeverity::Warning => "WARNING",
        AdvisorySeverity::Error => "ERROR",
    }
}

fn fmt_json_scalar(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Formats a complete human-readable `VerificationResult` report, including the mandatory
/// v1.2 §6 visual confirmation table for `printed_scan` captures.
pub fn format_verification_report(result: &VerificationResult) -> String {
    let mut out = String::new();

    let status_str = fmt_status(result.status);
    out.push_str(&format!(
        "================================================================================\n\
         ACAP VERIFICATION RESULT: {status_str} (is_valid={})\n\
         ================================================================================\n",
        result.is_valid
    ));

    // Source details
    out.push_str("\n[Source]\n");
    out.push_str(&format!(
        "  Origin            : {}\n",
        result.source.origin
    ));
    out.push_str(&format!(
        "  Channel           : {}\n",
        result.source.channel
    ));
    out.push_str(&format!(
        "  Decode Confidence : {:.2}\n",
        result.source.decode_confidence
    ));
    out.push_str(&format!(
        "  Index Resolved    : {}\n",
        result.source.index_resolved
    ));

    // All 5 aggregated checks
    let c = &result.checks;
    out.push_str("\n[Checks]\n");
    out.push_str(&format!(
        "  [{}] integrity           : coverage_exhaustive={}\n",
        fmt_pass(c.integrity.passed),
        c.integrity.coverage_exhaustive
    ));
    if let Some(ref h) = c.integrity.computed_hash {
        out.push_str(&format!("         computed_hash     : {h}\n"));
    }
    if let Some(ref h) = c.integrity.envelope_hash {
        out.push_str(&format!("         envelope_hash     : {h}\n"));
    }

    out.push_str(&format!(
        "  [{}] author_signature    : signer_id={}, kid={}\n",
        fmt_pass(c.author_signature.passed),
        c.author_signature.signer_id.as_deref().unwrap_or("<none>"),
        c.author_signature.signer_kid.as_deref().unwrap_or("<none>"),
    ));

    out.push_str(&format!(
        "  [{}] corporate_authority : org={} ({}), mandate={}\n",
        fmt_pass(c.corporate_authority.passed),
        c.corporate_authority
            .organization_name
            .as_deref()
            .unwrap_or("<unknown>"),
        c.corporate_authority
            .organization_id
            .as_deref()
            .unwrap_or("<none>"),
        c.corporate_authority
            .mandate_id
            .as_deref()
            .unwrap_or("<none>"),
    ));

    out.push_str(&format!(
        "  [{}] mandate_compliance  : expired={}, revoked={}, divergences={}\n",
        fmt_pass(c.mandate_compliance.passed),
        c.mandate_compliance.expired,
        c.mandate_compliance.revoked,
        c.mandate_compliance.context_divergences.len()
    ));
    for div in &c.mandate_compliance.context_divergences {
        out.push_str(&format!("         divergence        : {div}\n"));
    }

    out.push_str(&format!(
        "  [{}] format_consistency  : declared={}, detected={}\n",
        fmt_pass(c.format_consistency.passed),
        c.format_consistency.declared,
        c.format_consistency.detected
    ));

    // Trust Data freshness
    let td = &result.trust_data;
    out.push_str("\n[Trust Data]\n");
    out.push_str(&format!("  Bundle Version    : {}\n", td.version));
    out.push_str(&format!("  Bundle Sequence   : {}\n", td.sequence));
    out.push_str(&format!("  Issued At         : {}\n", fmt_utc(td.issued_at)));
    out.push_str(&format!(
        "  Age               : {} day(s) (stale={}, tier={})\n",
        td.age_days,
        td.stale,
        fmt_tier(td.staleness_tier)
    ));

    // Audit trail
    out.push_str("\n[Audit Trail]\n");
    out.push_str(&format!(
        "  Verified At       : {}\n",
        fmt_utc(result.audit_trail.verified_at)
    ));
    out.push_str(&format!(
        "  Engine Version    : {}\n",
        result.audit_trail.engine_version
    ));
    out.push_str(&format!(
        "  Clock Status      : {}\n",
        fmt_clock(result.audit_trail.clock_status)
    ));

    // Envelope metadata
    if let Some(ref env) = result.envelope {
        out.push_str("\n[Envelope]\n");
        if let Some(ref sc) = env.short_code {
            out.push_str(&format!("  Short Code        : {sc}\n"));
        }
        if let Some(ref sha) = env.envelope_sha256 {
            out.push_str(&format!("  Envelope SHA-256  : {}\n", hex::encode(sha)));
        }
        if let Some(ref mnd) = env.mandate {
            out.push_str(&format!(
                "  Mandate           : {} (role='{}', scope='{}', valid {} .. {})\n",
                mnd.mandate_id,
                mnd.role,
                mnd.scope,
                fmt_utc(mnd.issued_at),
                fmt_utc(mnd.expires_at)
            ));
        }
        if let Some(ref att) = env.attestation {
            if let Some(st) = att.signed_at() {
                out.push_str(&format!("  Signed At         : {}\n", fmt_utc(st)));
            }
            if let Some(dev) = att.capture_device_uuid() {
                out.push_str(&format!("  Device UUID       : {dev}\n"));
            }
            if let Some(pred) = att.predecessor_manifest_hash {
                out.push_str(&format!("  Predecessor Hash  : {}\n", hex::encode(pred)));
            }
        }
    }

    // Mandatory v1.2 §6 anti-transplant visual confirmation table for printed scans
    if result.source.origin == "printed_scan" {
        if let Some(proj) = result
            .envelope
            .as_ref()
            .and_then(|e| e.print_projection.as_ref())
        {
            let short_code = result
                .envelope
                .as_ref()
                .and_then(|e| e.short_code.as_deref())
                .unwrap_or("<unavailable>");
            out.push_str("\n+------------------------------------------------------------------------------+\n");
            out.push_str("| VISUAL CONFIRMATION REQUIRED (compare against physical paper)                |\n");
            out.push_str("+------------------------------------------------------------------------------+\n");
            out.push_str(&format!(
                "| Organization : {} ({})\n",
                proj.org_name, proj.org_id
            ));
            out.push_str(&format!("| Author ID    : {}\n", proj.author_id));
            out.push_str(&format!("| Author Role  : {}\n", proj.author_role));
            out.push_str(&format!("| Issued At    : {}\n", fmt_utc(proj.issued_at)));
            out.push_str(&format!("| Short Code   : {short_code}\n"));
            out.push_str("| Critical Fields:\n");
            if proj.critical_fields.is_empty() {
                out.push_str("|   (none)\n");
            } else {
                for (k, v) in &proj.critical_fields {
                    out.push_str(&format!("|   {k:<20} : {}\n", fmt_json_scalar(v)));
                }
            }
            out.push_str("+------------------------------------------------------------------------------+\n");
        }
    }

    // Advisories
    if !result.advisories.is_empty() {
        out.push_str("\n[Advisories]\n");
        for adv in &result.advisories {
            out.push_str(&format!(
                "  [{}] {}: {}\n",
                fmt_severity(adv.severity),
                adv.code,
                adv.message
            ));
        }
    }

    out
}

/// Formats a human-readable diagnostic report for `acap inspect`.
pub fn format_inspect_report(bundle: &EnvelopeBundle) -> String {
    let mut out = String::new();
    out.push_str(
        "================================================================================\n\
         ACAP ENVELOPE INSPECTION (UNVERIFIED DIAGNOSTIC VIEW)\n\
         Note: Run `acap verify` for full cryptographic and trust-bundle validation.\n\
         ================================================================================\n",
    );

    if let Some(ref sc) = bundle.short_code {
        out.push_str(&format!("Short Code        : {sc}\n"));
    }
    if let Some(ref sha) = bundle.envelope_sha256 {
        out.push_str(&format!("Envelope SHA-256  : {}\n", hex::encode(sha)));
    }

    if let Some(ref mnd) = bundle.mandate {
        out.push_str("\n[Mandate]\n");
        out.push_str(&format!("  Mandate ID      : {}\n", mnd.mandate_id));
        out.push_str(&format!("  Organization ID : {}\n", mnd.org_id));
        out.push_str(&format!("  Author ID       : {}\n", mnd.author_id));
        out.push_str(&format!(
            "  Author Key KID  : {}\n",
            mnd.author_public_key_kid
        ));
        out.push_str(&format!("  Role            : {}\n", mnd.role));
        out.push_str(&format!("  Scope           : {}\n", mnd.scope));
        out.push_str(&format!("  Issued At       : {}\n", fmt_utc(mnd.issued_at)));
        out.push_str(&format!("  Expires At      : {}\n", fmt_utc(mnd.expires_at)));
    }

    if let Some(ref att) = bundle.attestation {
        out.push_str("\n[File Attestation]\n");
        out.push_str(&format!("  Protocol Version: {}\n", att.version));
        out.push_str(&format!("  Mandate ID      : {}\n", att.mandate_id));
        out.push_str(&format!(
            "  Declared Format : {}\n",
            att.document.declared_format
        ));
        out.push_str(&format!(
            "  Hash Algorithm  : {}\n",
            att.document.hash_algorithm
        ));
        out.push_str(&format!(
            "  Content Hash    : {}\n",
            hex::encode(att.document.content_hash)
        ));
        out.push_str("  Coverage Index  :\n");
        for (idx, reg) in att.document.coverage_index.iter().enumerate() {
            out.push_str(&format!(
                "    [{idx}] offset={}, length={}\n",
                reg.offset, reg.length
            ));
        }
        if let Some(pred) = att.predecessor_manifest_hash {
            out.push_str(&format!("  Predecessor Hash: {}\n", hex::encode(pred)));
        }
        if !att.context_claims.is_empty() {
            out.push_str("  Context Claims  :\n");
            for (k, v) in &att.context_claims {
                out.push_str(&format!("    {k}: {v}\n"));
            }
        }
    }

    if let Some(ref proj) = bundle.print_projection {
        out.push_str("\n[Print Projection]\n");
        out.push_str(&format!(
            "  Organization    : {} ({})\n",
            proj.org_name, proj.org_id
        ));
        out.push_str(&format!(
            "  Author          : {} ({})\n",
            proj.author_id, proj.author_role
        ));
        out.push_str(&format!("  Mandate ID      : {}\n", proj.mandate_id));
        out.push_str(&format!(
            "  Author Key KID  : {}\n",
            proj.author_public_key_kid
        ));
        out.push_str(&format!("  Issued At       : {}\n", fmt_utc(proj.issued_at)));
        out.push_str(&format!(
            "  Index Timestamp : {}\n",
            fmt_utc(proj.index_timestamp)
        ));
        out.push_str(&format!(
            "  Envelope SHA256 : {}\n",
            hex::encode(proj.envelope_sha256)
        ));
        out.push_str("  Critical Fields :\n");
        if proj.critical_fields.is_empty() {
            out.push_str("    (none)\n");
        } else {
            for (k, v) in &proj.critical_fields {
                out.push_str(&format!("    {k}: {}\n", fmt_json_scalar(v)));
            }
        }
    }

    out
}
