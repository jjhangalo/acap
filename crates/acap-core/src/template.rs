//! Document templates (`.acap-tpl`) and operational company profiles (`CompanyProfile`) per
//! ACAP v1.6 §8 and §9.
//!
//! Security and validation guarantees:
//! - Legal identity (`org_id`, `org_name`, `tax_id`) is exposed strictly read-only via
//!   [`LegalIdentityView`] sourced exclusively from `.acap-tb` (`OrganizationRecord`).
//! - Operational profile metadata injected into `context_claims.company_profile` strictly
//!   EXCLUDES `png_base64`, recording only `center_logo_sha256` alongside textual fields.
//! - `DocumentTemplate` defaults `include_visible_qr` to `false` (v1.6 §6.2), enforces typed
//!   `critical_fields` (`text`, `currency`, `date`, `enum`) under the strict `<= 256` byte
//!   deterministic CBOR cap, and runs the 2-stage Pre-Flight Optical Readability Guard when
//!   `include_visible_qr` is enabled.

use std::collections::{BTreeMap, HashSet};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use ciborium::value::Value as CborValue;
use serde::{Deserialize, Serialize};

use crate::crypto::{
    encode_and_validate_critical_fields, encode_deterministic_cbor_value,
    encode_print_projection_cbor, json_value_to_cbor, sha256, sign_cose_sign1,
};
use crate::error::{AcapError, Result};
use crate::model::{OrganizationRecord, PrintProjectionPayload};
use crate::pdf::{PageSelection, QrAnchor, QrPlacement};
use crate::qr::{
    self, OpticalReadabilityReport, QrCaptionMode, QrVisualStyle, MAX_COMPANY_LOGO_PNG_BYTES,
    MAX_LOGO_AREA_RATIO, RECOMMENDED_LOGO_AREA_RATIO,
};

/// Normative `CompanyProfile.schema_version` in ACAP v1.6 §8.2.
pub const COMPANY_PROFILE_SCHEMA_VERSION: &str = "1.0";

/// Normative `DocumentTemplate.schema_version` in ACAP v1.6 §9.1.
pub const DOCUMENT_TEMPLATE_SCHEMA_VERSION: &str = "1.0";

/// Canonical 36-byte UUID reservation value used when estimating worst-case CBOR capacity.
const CAPTURE_DEVICE_UUID_RESERVE: &str = "00000000-0000-0000-0000-000000000000";

/// High-entropy 36-byte UUID of identical CBOR length used for Pre-Flight zlib/QR simulation.
const CAPTURE_DEVICE_UUID_PREFLIGHT: &str = "9f86d081-884c-47d6-9a2f-eaa0c55ad015";

/// PNG 8-byte signature for validating decoded company logo images.
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Deterministic alphanumeric cycle used to populate incompressible worst-case text strings
/// of exact target byte lengths during Pre-Flight QR simulation.
const PREFLIGHT_ASCII_ALPHABET: &[u8] =
    b"A7kP3mQ9xR2vL8nW5cZ4bT6yH0jF1dG8sK2pM9qV3wN7rX4zC6hB5tY1fD0gJ";

/// Read-only legal identity view constructed exclusively from a distributor-signed
/// [`OrganizationRecord`] inside `.acap-tb` (v1.6 §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegalIdentityView {
    pub org_id: String,
    pub org_name: String,
    pub tax_id: String,
}

impl LegalIdentityView {
    /// Builds a read-only legal identity view from a verified `OrganizationRecord`.
    pub fn from_org_record(org: &OrganizationRecord) -> Self {
        Self {
            org_id: org.org_id.clone(),
            org_name: org.org_name.clone(),
            tax_id: org.tax_id.clone(),
        }
    }
}

impl From<&OrganizationRecord> for LegalIdentityView {
    fn from(org: &OrganizationRecord) -> Self {
        Self::from_org_record(org)
    }
}

/// Optional operational contact details in [`CompanyProfile`] (v1.6 §8.2).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CompanyContacts {
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub website: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
}

/// Normalized company center-logo stored in `profile/company_profile.json` (v1.6 §8.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanyLogo {
    pub mime_type: String,
    pub png_base64: String,
    pub sha256_hex: String,
}

impl CompanyLogo {
    /// Normalizes a raw uploaded PNG/JPEG logo onto an opaque white background (`<= 32 KiB`),
    /// runs the 2-stage Pre-Flight Optical Readability Guard at `logo_area_ratio`, and returns
    /// a validated [`CompanyLogo`] ready for persistence in `company_profile.json`.
    pub fn from_raw_image(raw_bytes: &[u8], logo_area_ratio: f64) -> Result<Self> {
        let (png_bytes, sha256_hex) =
            qr::normalize_and_validate_company_logo(raw_bytes, logo_area_ratio)?;
        let png_base64 = BASE64_STANDARD.encode(&png_bytes);
        Ok(Self {
            mime_type: "image/png".to_string(),
            png_base64,
            sha256_hex,
        })
    }

    /// Decodes `png_base64` into raw PNG bytes while strictly verifying:
    /// - `mime_type == "image/png"`
    /// - valid Base64 and PNG file signature
    /// - size `<= MAX_COMPANY_LOGO_PNG_BYTES` (`32 KiB`)
    /// - `SHA-256(png_bytes)` matches `sha256_hex`
    pub fn decode_png_bytes(&self) -> Result<Vec<u8>> {
        if !self.mime_type.eq_ignore_ascii_case("image/png") {
            return Err(AcapError::TemplateValidation(format!(
                "unsupported company logo mime_type '{}' (expected 'image/png')",
                self.mime_type
            )));
        }
        let decoded = BASE64_STANDARD.decode(self.png_base64.trim()).map_err(|e| {
            AcapError::TemplateValidation(format!("invalid base64 in company logo: {e}"))
        })?;
        if decoded.len() > MAX_COMPANY_LOGO_PNG_BYTES {
            return Err(AcapError::TemplateValidation(format!(
                "company logo PNG ({} bytes) exceeds maximum allowed {} bytes",
                decoded.len(),
                MAX_COMPANY_LOGO_PNG_BYTES
            )));
        }
        if !decoded.starts_with(PNG_MAGIC) {
            return Err(AcapError::TemplateValidation(
                "decoded company logo bytes are not a valid PNG image".into(),
            ));
        }
        let actual_hex = hex::encode(sha256(&decoded));
        if !actual_hex.eq_ignore_ascii_case(self.sha256_hex.trim()) {
            return Err(AcapError::TemplateValidation(format!(
                "company logo sha256_hex mismatch: declared '{}', computed '{actual_hex}'",
                self.sha256_hex
            )));
        }
        Ok(decoded)
    }
}

fn default_logo_area_ratio() -> f64 {
    RECOMMENDED_LOGO_AREA_RATIO
}

fn default_qr_size_mm() -> f64 {
    24.0
}

/// Default QR appearance preferences configured in [`CompanyProfile`] (v1.6 §8.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DefaultQrStyle {
    #[serde(default)]
    pub caption_mode: QrCaptionMode,
    #[serde(default)]
    pub use_company_logo: bool,
    #[serde(default = "default_logo_area_ratio")]
    pub logo_area_ratio: f64,
    #[serde(default = "default_qr_size_mm")]
    pub default_size_mm: f64,
}

impl Default for DefaultQrStyle {
    fn default() -> Self {
        Self {
            caption_mode: QrCaptionMode::CompactCode,
            use_company_logo: false,
            logo_area_ratio: RECOMMENDED_LOGO_AREA_RATIO,
            default_size_mm: 24.0,
        }
    }
}

/// Admin-editable operational and visual company profile (`profile/company_profile.json`, v1.6 §8.2).
///
/// Strictly separated from legal identity attributes (`org_name`, `tax_id`, `org_root_pubkey`),
/// which remain read-only in `.acap-tb`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompanyProfile {
    pub schema_version: String,
    pub org_id: String,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub trade_name: Option<String>,
    #[serde(default)]
    pub branch_name: Option<String>,
    #[serde(default)]
    pub contacts: CompanyContacts,
    #[serde(default)]
    pub center_logo: Option<CompanyLogo>,
    #[serde(default)]
    pub default_qr_style: DefaultQrStyle,
}

impl CompanyProfile {
    /// Validates `schema_version`, non-empty `org_id`, `logo_area_ratio <= MAX_LOGO_AREA_RATIO`,
    /// positive finite `default_size_mm`, and `center_logo` integrity (`<= 32 KiB` & SHA-256).
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != COMPANY_PROFILE_SCHEMA_VERSION {
            return Err(AcapError::TemplateValidation(format!(
                "unsupported CompanyProfile schema_version '{}' (expected '{COMPANY_PROFILE_SCHEMA_VERSION}')",
                self.schema_version
            )));
        }
        if self.org_id.trim().is_empty() {
            return Err(AcapError::TemplateValidation(
                "CompanyProfile org_id must be non-empty".into(),
            ));
        }

        let ratio = self.default_qr_style.logo_area_ratio;
        if !ratio.is_finite() || ratio < 0.0 || (self.default_qr_style.use_company_logo && ratio <= 0.0) {
            return Err(AcapError::TemplateValidation(format!(
                "invalid default_qr_style.logo_area_ratio ({ratio})"
            )));
        }
        if ratio > MAX_LOGO_AREA_RATIO + 1e-12 {
            return Err(AcapError::QrLogoAreaTooLarge {
                ratio,
                max: MAX_LOGO_AREA_RATIO,
            });
        }

        let size_mm = self.default_qr_style.default_size_mm;
        if !size_mm.is_finite() || size_mm <= 0.0 {
            return Err(AcapError::TemplateValidation(format!(
                "invalid default_qr_style.default_size_mm ({size_mm}): must be finite and > 0"
            )));
        }

        if let Some(ref logo) = self.center_logo {
            let _ = logo.decode_png_bytes()?;
        }

        Ok(())
    }

    /// Decodes and validates the embedded `center_logo` PNG bytes, if configured.
    pub fn center_logo_png_bytes(&self) -> Result<Option<Vec<u8>>> {
        match &self.center_logo {
            Some(logo) => Ok(Some(logo.decode_png_bytes()?)),
            None => Ok(None),
        }
    }

    /// Builds the compact JSON object injected into `context_claims.company_profile` during
    /// `sign()` per v1.6 §8.2 — includes `trade_name`, `branch_name`, `contacts`, and
    /// `center_logo_sha256` while strictly EXCLUDING `png_base64`.
    pub fn to_context_claims_value(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        if let Some(ref trade_name) = self.trade_name {
            obj.insert(
                "trade_name".to_string(),
                serde_json::Value::String(trade_name.clone()),
            );
        }
        if let Some(ref branch_name) = self.branch_name {
            obj.insert(
                "branch_name".to_string(),
                serde_json::Value::String(branch_name.clone()),
            );
        }

        let mut contacts_obj = serde_json::Map::new();
        if let Some(ref email) = self.contacts.email {
            contacts_obj.insert("email".to_string(), serde_json::Value::String(email.clone()));
        }
        if let Some(ref phone) = self.contacts.phone {
            contacts_obj.insert("phone".to_string(), serde_json::Value::String(phone.clone()));
        }
        if let Some(ref website) = self.contacts.website {
            contacts_obj.insert(
                "website".to_string(),
                serde_json::Value::String(website.clone()),
            );
        }
        if let Some(ref address) = self.contacts.address {
            contacts_obj.insert(
                "address".to_string(),
                serde_json::Value::String(address.clone()),
            );
        }
        obj.insert(
            "contacts".to_string(),
            serde_json::Value::Object(contacts_obj),
        );

        if let Some(ref logo) = self.center_logo {
            obj.insert(
                "center_logo_sha256".to_string(),
                serde_json::Value::String(logo.sha256_hex.trim().to_ascii_lowercase()),
            );
        }

        serde_json::Value::Object(obj)
    }
}

/// Canonical field type for template-guided `critical_fields` (v1.6 §9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
    /// Trimmed UTF-8 string bounded by `max_length` characters.
    Text,
    /// Non-negative 2-decimal monetary amount formatted as `"<amount> <ISO_4217>"`.
    Currency,
    /// Strict 10-byte ISO 8601 calendar date `"YYYY-MM-DD"`.
    Date,
    /// Exact match against a non-empty closed list `options`.
    Enum,
}

/// Definition of a single critical business field inside a [`DocumentTemplate`] (v1.6 §9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateFieldDef {
    pub key: String,
    pub label: String,
    pub field_type: FieldType,
    #[serde(default)]
    pub currency_code: Option<String>,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub max_length: Option<usize>,
    #[serde(default)]
    pub default_value: Option<String>,
    #[serde(default)]
    pub options: Option<Vec<String>>,
}

/// Physical reference page dimensions in millimeters (e.g., A4 = `210.0 x 297.0 mm`, v1.6 §9.1).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PageDimensionsMm {
    pub width_mm: f64,
    pub height_mm: f64,
}

/// Reusable document signing & print-QR template (`.acap-tpl`, v1.6 §9.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocumentTemplate {
    pub schema_version: String,
    pub template_id: String,
    pub org_id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub updated_at: DateTime<Utc>,
    /// Explicit visible QR toggle; strictly defaults to `false` (v1.6 §6.2).
    #[serde(default)]
    pub include_visible_qr: bool,
    /// When `true`, `sign()` detects any pre-existing AGT fiscal QR and records `agt_portal_url`.
    #[serde(default)]
    pub detect_agt_qr: bool,
    #[serde(default)]
    pub critical_fields: Vec<TemplateFieldDef>,
    #[serde(default)]
    pub reference_page_mm: Option<PageDimensionsMm>,
    #[serde(default)]
    pub qr_placement: QrPlacement,
    #[serde(default)]
    pub qr_visual_style: QrVisualStyle,
}

impl DocumentTemplate {
    /// Computes the exact deterministic CBOR byte length of a worst-case `critical_fields` map
    /// synthesized from this template's field definitions (v1.6 §9.2).
    ///
    /// Does not fail when the size exceeds `256` bytes so UI capacity meters can report the
    /// exact over-budget byte count (`<actual> / 256 B`).
    pub fn estimate_worst_case_cbor_bytes(&self, reserve_device_uuid: bool) -> Result<usize> {
        let map = self.build_worst_case_critical_fields(reserve_device_uuid, false);
        measure_critical_fields_cbor_bytes(&map)
    }

    /// Computes the exact deterministic CBOR byte length of live operator-entered `critical_fields`
    /// plus an optional mirrored `capture_device_uuid` (v1.6 §9.2).
    pub fn estimate_live_cbor_bytes(
        values: &BTreeMap<String, serde_json::Value>,
        device_uuid: Option<&str>,
    ) -> Result<usize> {
        let mut combined = values.clone();
        if let Some(uuid) = device_uuid.map(str::trim).filter(|s| !s.is_empty()) {
            combined.insert(
                "capture_device_uuid".to_string(),
                serde_json::Value::String(uuid.to_string()),
            );
        }
        measure_critical_fields_cbor_bytes(&combined)
    }

    /// Validates and canonicalizes operator string inputs against this template's typed
    /// `critical_fields` definitions, enforcing required fields, type formats, and the strict
    /// `<= 256` byte deterministic CBOR cap (v1.6 §9.2).
    pub fn validate_and_build_critical_fields(
        &self,
        raw_inputs: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, serde_json::Value>> {
        let defined_keys: HashSet<&str> =
            self.critical_fields.iter().map(|f| f.key.as_str()).collect();
        for key in raw_inputs.keys() {
            if !defined_keys.contains(key.as_str()) {
                return Err(AcapError::TemplateValidation(format!(
                    "unexpected critical field '{}' not defined in template '{}'",
                    key, self.template_id
                )));
            }
        }

        let mut canonical_map: BTreeMap<String, serde_json::Value> = BTreeMap::new();

        for field in &self.critical_fields {
            let input_val = raw_inputs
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

            let Some(raw) = input_val else {
                if field.required {
                    return Err(AcapError::TemplateValidation(format!(
                        "required field '{}' ({}) is missing or empty",
                        field.key, field.label
                    )));
                }
                continue;
            };

            let canonical = canonicalize_field_value(field, raw)?;
            canonical_map.insert(field.key.clone(), serde_json::Value::String(canonical));
        }

        // Enforce strict <= 256-byte deterministic CBOR limit.
        let _ = encode_and_validate_critical_fields(&canonical_map)?;

        Ok(canonical_map)
    }

    /// Validates structural invariants, field definitions, worst-case `<= 256 B` CBOR capacity
    /// (with `capture_device_uuid` reserved), and—when `include_visible_qr` is `true`—runs the
    /// mandatory 2-stage Pre-Flight Optical Readability Guard over a worst-case synthetic
    /// `PrintProjectionPayload` (v1.6 §5.3 & §9.2).
    pub fn validate(
        &self,
        center_logo_png: Option<&[u8]>,
    ) -> Result<Option<OpticalReadabilityReport>> {
        if self.schema_version != DOCUMENT_TEMPLATE_SCHEMA_VERSION {
            return Err(AcapError::TemplateValidation(format!(
                "unsupported DocumentTemplate schema_version '{}' (expected '{DOCUMENT_TEMPLATE_SCHEMA_VERSION}')",
                self.schema_version
            )));
        }
        if self.template_id.trim().is_empty() {
            return Err(AcapError::TemplateValidation(
                "DocumentTemplate template_id must be non-empty".into(),
            ));
        }
        if self.org_id.trim().is_empty() {
            return Err(AcapError::TemplateValidation(
                "DocumentTemplate org_id must be non-empty".into(),
            ));
        }
        if self.name.trim().is_empty() {
            return Err(AcapError::TemplateValidation(
                "DocumentTemplate name must be non-empty".into(),
            ));
        }

        if let Some(dims) = self.reference_page_mm {
            if !dims.width_mm.is_finite()
                || dims.width_mm <= 0.0
                || !dims.height_mm.is_finite()
                || dims.height_mm <= 0.0
            {
                return Err(AcapError::TemplateValidation(format!(
                    "invalid reference_page_mm ({}x{} mm): dimensions must be finite and > 0",
                    dims.width_mm, dims.height_mm
                )));
            }
        }

        // Validate field definitions and key uniqueness.
        let mut seen_keys: HashSet<&str> = HashSet::new();
        for field in &self.critical_fields {
            let key = field.key.trim();
            if key.is_empty() {
                return Err(AcapError::TemplateValidation(
                    "template field key cannot be empty".into(),
                ));
            }
            if key == "capture_device_uuid" {
                return Err(AcapError::TemplateValidation(
                    "field key 'capture_device_uuid' is reserved by the ACAP protocol".into(),
                ));
            }
            if !seen_keys.insert(key) {
                return Err(AcapError::TemplateValidation(format!(
                    "duplicate critical_fields key '{key}' in template '{}'",
                    self.template_id
                )));
            }
            if field.label.trim().is_empty() {
                return Err(AcapError::TemplateValidation(format!(
                    "template field '{key}' label cannot be empty"
                )));
            }
            if field.max_length == Some(0) {
                return Err(AcapError::TemplateValidation(format!(
                    "template field '{key}' max_length must be > 0"
                )));
            }

            match field.field_type {
                FieldType::Text => {}
                FieldType::Currency => {
                    let _ = validate_currency_code(field)?;
                }
                FieldType::Date => {
                    if let Some(max_len) = field.max_length {
                        if max_len < 10 {
                            return Err(AcapError::TemplateValidation(format!(
                                "date field '{key}' max_length ({max_len}) must be >= 10"
                            )));
                        }
                    }
                }
                FieldType::Enum => {
                    let opts = field.options.as_deref().unwrap_or(&[]);
                    if opts.is_empty() {
                        return Err(AcapError::TemplateValidation(format!(
                            "enum field '{key}' must define at least one option"
                        )));
                    }
                    if opts.iter().any(|o| o.trim().is_empty()) {
                        return Err(AcapError::TemplateValidation(format!(
                            "enum field '{key}' options cannot contain empty entries"
                        )));
                    }
                }
            }

            if let Some(ref def) = field.default_value {
                if !def.trim().is_empty() {
                    let _ = canonicalize_field_value(field, def.trim())?;
                }
            }
        }

        // Validate QR visual style logo ratio cap even when include_visible_qr is false.
        let ratio = self.qr_visual_style.logo_area_ratio;
        if !ratio.is_finite() || ratio < 0.0 || (self.qr_visual_style.use_company_logo && ratio <= 0.0) {
            return Err(AcapError::TemplateValidation(format!(
                "invalid qr_visual_style.logo_area_ratio ({ratio})"
            )));
        }
        if ratio > MAX_LOGO_AREA_RATIO + 1e-12 {
            return Err(AcapError::QrLogoAreaTooLarge {
                ratio,
                max: MAX_LOGO_AREA_RATIO,
            });
        }

        // Enforce strict worst-case CBOR capacity <= 256 bytes (with capture_device_uuid reserved).
        let worst_case_cbor_map = self.build_worst_case_critical_fields(true, false);
        let _ = encode_and_validate_critical_fields(&worst_case_cbor_map)?;

        if !self.include_visible_qr {
            return Ok(None);
        }

        // Validate placement metadata when visible QR is enabled.
        if let PageSelection::PageNumber { page: 0 } = self.qr_placement.page_selection {
            return Err(AcapError::TemplateValidation(
                "qr_placement.page_selection page number must be >= 1 (1-indexed)".into(),
            ));
        }

        if self.qr_placement.anchor == QrAnchor::CustomXy {
            let x_mm = self.qr_placement.x_mm.ok_or_else(|| {
                AcapError::TemplateValidation(
                    "qr_placement.x_mm is required when anchor is custom_xy".into(),
                )
            })?;
            let y_mm = self.qr_placement.y_mm.ok_or_else(|| {
                AcapError::TemplateValidation(
                    "qr_placement.y_mm is required when anchor is custom_xy".into(),
                )
            })?;
            if !x_mm.is_finite() || !y_mm.is_finite() || x_mm < 0.0 || y_mm < 0.0 {
                return Err(AcapError::TemplateValidation(format!(
                    "invalid custom_xy coordinates ({x_mm}, {y_mm}): must be finite and >= 0"
                )));
            }
            if let Some(dims) = self.reference_page_mm {
                let (box_w, box_h) = stamp_box_dimensions_mm(
                    self.qr_placement.size_mm,
                    self.qr_visual_style.caption_mode,
                );
                if x_mm + box_w > dims.width_mm + 1e-6 || y_mm + box_h > dims.height_mm + 1e-6 {
                    return Err(AcapError::TemplateValidation(format!(
                        "custom_xy QR stamp box [{x_mm:.1}, {y_mm:.1}, {box_w:.1}x{box_h:.1}] mm exceeds reference_page_mm ({:.1}x{:.1} mm)",
                        dims.width_mm, dims.height_mm
                    )));
                }
            }
        }

        // Run mandatory 2-stage Pre-Flight Optical Readability Guard over a deterministic
        // worst-case synthetic PrintProjectionPayload (v1.6 §5.3 & §9.2).
        let worst_case_preflight_map = self.build_worst_case_critical_fields(true, true);
        let ts = Utc.with_ymd_and_hms(2026, 11, 26, 16, 20, 0).unwrap();
        let synthetic_hash = sha256(format!("acap-tpl-preflight:{}", self.template_id).as_bytes());
        let synthetic_kid = format!("{}:usr_preflight:2026-11", self.org_id);
        let synthetic_projection = PrintProjectionPayload {
            org_id: self.org_id.clone(),
            org_name: "Empresa Emissora Modelo Lda".to_string(),
            author_id: "usr_preflight".to_string(),
            author_role: "Diretor Operacional".to_string(),
            mandate_id: "mnd_preflight_01".to_string(),
            author_public_key_kid: synthetic_kid.clone(),
            issued_at: ts,
            envelope_sha256: synthetic_hash,
            index_timestamp: ts,
            critical_fields: worst_case_preflight_map,
        };
        let print_cbor = encode_print_projection_cbor(&synthetic_projection)?;
        let dummy_secret = [0x5Au8; 32];
        let synthetic_print_cose = sign_cose_sign1(&print_cbor, &dummy_secret, &synthetic_kid)?;

        let (_, report) = qr::encode_print_qr_with_style(
            &synthetic_print_cose,
            &synthetic_hash,
            &self.qr_visual_style,
            self.qr_placement.size_mm,
            center_logo_png,
        )?;

        Ok(Some(report))
    }

    fn build_worst_case_critical_fields(
        &self,
        reserve_device_uuid: bool,
        high_entropy_values: bool,
    ) -> BTreeMap<String, serde_json::Value> {
        let mut map = BTreeMap::new();
        for (idx, field) in self.critical_fields.iter().enumerate() {
            let value_str = match field.field_type {
                FieldType::Text => {
                    let len = field.max_length.unwrap_or_else(|| {
                        field
                            .default_value
                            .as_deref()
                            .map(|s| s.chars().count())
                            .unwrap_or(32)
                            .max(32)
                    });
                    if high_entropy_values {
                        deterministic_ascii_string(len, idx * 7 + 3)
                    } else {
                        "X".repeat(len)
                    }
                }
                FieldType::Currency => {
                    let code = field
                        .currency_code
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("AOA")
                        .to_ascii_uppercase();
                    if let Some(max_len) = field.max_length {
                        let suffix = format!(".98 {code}");
                        if max_len > suffix.len() {
                            let int_len = max_len - suffix.len();
                            let int_part = if high_entropy_values {
                                deterministic_digit_string(int_len, idx * 5 + 1)
                            } else {
                                "9".repeat(int_len)
                            };
                            format!("{int_part}{suffix}")
                        } else if high_entropy_values {
                            deterministic_digit_string(max_len, idx * 5 + 1)
                        } else {
                            "9".repeat(max_len)
                        }
                    } else if high_entropy_values {
                        format!("987654321098.76 {code}")
                    } else {
                        format!("999999999999.99 {code}")
                    }
                }
                FieldType::Date => "2026-12-31".to_string(),
                FieldType::Enum => field
                    .options
                    .as_deref()
                    .and_then(|opts| opts.iter().max_by_key(|s| s.len()))
                    .cloned()
                    .unwrap_or_default(),
            };
            map.insert(field.key.clone(), serde_json::Value::String(value_str));
        }

        if reserve_device_uuid {
            let uuid = if high_entropy_values {
                CAPTURE_DEVICE_UUID_PREFLIGHT
            } else {
                CAPTURE_DEVICE_UUID_RESERVE
            };
            map.insert(
                "capture_device_uuid".to_string(),
                serde_json::Value::String(uuid.to_string()),
            );
        }

        map
    }
}

fn measure_critical_fields_cbor_bytes(
    map: &BTreeMap<String, serde_json::Value>,
) -> Result<usize> {
    let mut entries = Vec::with_capacity(map.len());
    for (k, v) in map {
        entries.push((CborValue::Text(k.clone()), json_value_to_cbor(v)?));
    }
    let encoded = encode_deterministic_cbor_value(&CborValue::Map(entries))?;
    Ok(encoded.len())
}

fn validate_currency_code(field: &TemplateFieldDef) -> Result<String> {
    let raw_code = field.currency_code.as_deref().unwrap_or("").trim();
    let code = raw_code.to_ascii_uppercase();
    if code.len() != 3 || !code.chars().all(|c| c.is_ascii_uppercase()) {
        return Err(AcapError::TemplateValidation(format!(
            "currency field '{}' requires a valid 3-letter ISO 4217 currency_code (got '{}')",
            field.key, raw_code
        )));
    }
    Ok(code)
}

fn canonicalize_field_value(field: &TemplateFieldDef, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    match field.field_type {
        FieldType::Text => {
            if let Some(max_len) = field.max_length {
                let char_count = trimmed.chars().count();
                if char_count > max_len {
                    return Err(AcapError::TemplateValidation(format!(
                        "text field '{}' length ({char_count}) exceeds max_length ({max_len})",
                        field.key
                    )));
                }
            }
            Ok(trimmed.to_string())
        }
        FieldType::Currency => {
            let code = validate_currency_code(field)?;
            let numeric_str = strip_matching_currency_suffix(trimmed, &code, &field.key)?;
            let formatted_amount = parse_and_format_non_negative_2dp(numeric_str, &field.key)?;
            let canonical = format!("{formatted_amount} {code}");
            if let Some(max_len) = field.max_length {
                let char_count = canonical.chars().count();
                if char_count > max_len {
                    return Err(AcapError::TemplateValidation(format!(
                        "currency field '{}' formatted value '{canonical}' ({char_count} chars) exceeds max_length ({max_len})",
                        field.key
                    )));
                }
            }
            Ok(canonical)
        }
        FieldType::Date => {
            if trimmed.len() != 10 {
                return Err(AcapError::TemplateValidation(format!(
                    "date field '{}' must be exact ISO 8601 YYYY-MM-DD (got '{trimmed}')",
                    field.key
                )));
            }
            let parsed = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d").map_err(|_| {
                AcapError::TemplateValidation(format!(
                    "date field '{}' is not a valid calendar date YYYY-MM-DD (got '{trimmed}')",
                    field.key
                ))
            })?;
            let canonical = parsed.format("%Y-%m-%d").to_string();
            if canonical != trimmed {
                return Err(AcapError::TemplateValidation(format!(
                    "date field '{}' must match canonical YYYY-MM-DD (got '{trimmed}')",
                    field.key
                )));
            }
            Ok(canonical)
        }
        FieldType::Enum => {
            let opts = field.options.as_deref().unwrap_or(&[]);
            if opts.is_empty() {
                return Err(AcapError::TemplateValidation(format!(
                    "enum field '{}' has no allowed options",
                    field.key
                )));
            }
            if !opts.iter().any(|opt| opt == trimmed) {
                return Err(AcapError::TemplateValidation(format!(
                    "enum field '{}' value '{trimmed}' is not in allowed options {:?}",
                    field.key, opts
                )));
            }
            Ok(trimmed.to_string())
        }
    }
}

fn strip_matching_currency_suffix<'a>(
    trimmed: &'a str,
    expected_code: &str,
    field_key: &str,
) -> Result<&'a str> {
    if let Some((amount_part, trailing)) = trimmed.rsplit_once(char::is_whitespace) {
        let code_token = trailing.trim();
        if code_token.eq_ignore_ascii_case(expected_code) {
            return Ok(amount_part.trim());
        }
        return Err(AcapError::TemplateValidation(format!(
            "currency field '{field_key}' suffix '{code_token}' does not match expected ISO 4217 code '{expected_code}'"
        )));
    }
    Ok(trimmed)
}

fn parse_and_format_non_negative_2dp(input: &str, field_key: &str) -> Result<String> {
    if input.is_empty() {
        return Err(AcapError::TemplateValidation(format!(
            "currency field '{field_key}' amount cannot be empty"
        )));
    }
    if input.starts_with('-') || input.starts_with('+') {
        return Err(AcapError::TemplateValidation(format!(
            "currency field '{field_key}' rejects signed/negative amounts (got '{input}')"
        )));
    }

    let (raw_int, raw_frac) = match input.split_once('.') {
        Some((int_part, frac_part)) => (int_part, Some(frac_part)),
        None => (input, None),
    };

    if raw_int.is_empty() || !raw_int.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AcapError::TemplateValidation(format!(
            "currency field '{field_key}' must be a non-negative finite decimal number (got '{input}')"
        )));
    }

    let frac_2dp = match raw_frac {
        None => "00".to_string(),
        Some(f) => {
            if f.is_empty() || f.len() > 2 || !f.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AcapError::TemplateValidation(format!(
                    "currency field '{field_key}' decimal part must contain 1 or 2 ASCII digits (got '{input}')"
                )));
            }
            if f.len() == 1 {
                format!("{f}0")
            } else {
                f.to_string()
            }
        }
    };

    let parsed_f64: f64 = input.parse().map_err(|_| {
        AcapError::TemplateValidation(format!(
            "currency field '{field_key}' is not a valid finite number (got '{input}')"
        ))
    })?;
    if !parsed_f64.is_finite() || parsed_f64 < 0.0 {
        return Err(AcapError::TemplateValidation(format!(
            "currency field '{field_key}' must be finite and non-negative (got '{input}')"
        )));
    }

    let trimmed_int = raw_int.trim_start_matches('0');
    let norm_int = if trimmed_int.is_empty() {
        "0"
    } else {
        trimmed_int
    };

    Ok(format!("{norm_int}.{frac_2dp}"))
}

fn deterministic_ascii_string(len: usize, seed: usize) -> String {
    let mut out = String::with_capacity(len);
    for i in 0..len {
        let idx = (seed + i * 13 + (i / 5) * 3) % PREFLIGHT_ASCII_ALPHABET.len();
        out.push(PREFLIGHT_ASCII_ALPHABET[idx] as char);
    }
    out
}

fn deterministic_digit_string(len: usize, seed: usize) -> String {
    let mut out = String::with_capacity(len);
    for i in 0..len {
        let d = if i == 0 {
            1 + ((seed + 7) % 9)
        } else {
            (seed + i * 7) % 10
        };
        out.push((b'0' + d as u8) as char);
    }
    out
}

fn stamp_box_dimensions_mm(size_mm: f64, mode: QrCaptionMode) -> (f64, f64) {
    match mode {
        QrCaptionMode::QrOnly => (size_mm, size_mm),
        QrCaptionMode::CompactCode => (size_mm, size_mm + 3.5),
        QrCaptionMode::ExpandedBanner => (size_mm + 2.0 * 2.1 + 59.0, size_mm + 2.0 * 2.1),
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use image::codecs::png::PngEncoder;
    use image::{ExtendedColorType, ImageEncoder, Rgba, RgbaImage};

    use super::*;
    use crate::model::MAX_CRITICAL_FIELDS_CBOR_BYTES;

    fn sample_logo_png() -> Vec<u8> {
        let mut img = RgbaImage::from_pixel(64, 64, Rgba([255, 255, 255, 0]));
        for y in 8..56 {
            for x in 8..56 {
                img.put_pixel(x, y, Rgba([18, 64, 140, 255]));
            }
        }
        let mut out = Vec::new();
        PngEncoder::new(&mut out)
            .write_image(img.as_raw(), 64, 64, ExtendedColorType::Rgba8)
            .unwrap();
        out
    }

    fn sample_invoice_template() -> DocumentTemplate {
        DocumentTemplate {
            schema_version: DOCUMENT_TEMPLATE_SCHEMA_VERSION.to_string(),
            template_id: "tpl_fatura_ds_facto_agt".to_string(),
            org_id: "org_ao_5412093".to_string(),
            name: "Fatura Comercial (Coexistência AGT / DS Facto)".to_string(),
            description: Some("Template A4 com QR ACAP no topo central.".to_string()),
            updated_at: Utc.with_ymd_and_hms(2026, 11, 26, 16, 20, 0).unwrap(),
            include_visible_qr: true,
            detect_agt_qr: true,
            critical_fields: vec![
                TemplateFieldDef {
                    key: "doc_no".into(),
                    label: "Nº da Fatura".into(),
                    field_type: FieldType::Text,
                    currency_code: None,
                    required: true,
                    max_length: Some(24),
                    default_value: None,
                    options: None,
                },
                TemplateFieldDef {
                    key: "total".into(),
                    label: "Total Geral".into(),
                    field_type: FieldType::Currency,
                    currency_code: Some("AOA".into()),
                    required: true,
                    max_length: Some(20),
                    default_value: None,
                    options: None,
                },
                TemplateFieldDef {
                    key: "data_doc".into(),
                    label: "Data de Emissão".into(),
                    field_type: FieldType::Date,
                    currency_code: None,
                    required: true,
                    max_length: Some(10),
                    default_value: None,
                    options: None,
                },
                TemplateFieldDef {
                    key: "estado".into(),
                    label: "Estado Comercial".into(),
                    field_type: FieldType::Enum,
                    currency_code: None,
                    required: true,
                    max_length: None,
                    default_value: Some("Emitida".into()),
                    options: Some(vec![
                        "Emitida".into(),
                        "Paga".into(),
                        "Crédito".into(),
                    ]),
                },
            ],
            reference_page_mm: Some(PageDimensionsMm {
                width_mm: 210.0,
                height_mm: 297.0,
            }),
            qr_placement: QrPlacement {
                page_selection: PageSelection::First,
                anchor: QrAnchor::CustomXy,
                x_mm: Some(88.0),
                y_mm: Some(12.0),
                size_mm: 34.0,
            },
            qr_visual_style: QrVisualStyle {
                caption_mode: QrCaptionMode::CompactCode,
                use_company_logo: true,
                logo_area_ratio: 0.14,
                border: false,
            },
        }
    }

    #[test]
    fn include_visible_qr_defaults_to_false_on_json_deserialization() {
        let minimal_json = serde_json::json!({
            "schema_version": "1.0",
            "template_id": "tpl_contrato",
            "org_id": "org_ao_5412093",
            "name": "Contrato Digital",
            "updated_at": "2026-11-26T16:20:00Z"
        });
        let tpl: DocumentTemplate = serde_json::from_value(minimal_json).unwrap();
        assert!(!tpl.include_visible_qr);
        assert!(!tpl.detect_agt_qr);
        assert_eq!(tpl.validate(None).unwrap(), None);
    }

    #[test]
    fn company_profile_logo_validation_and_context_claims_exclude_png_base64() {
        let raw_logo = sample_logo_png();
        let logo = CompanyLogo::from_raw_image(&raw_logo, 0.14).unwrap();
        let decoded = logo.decode_png_bytes().unwrap();
        assert!(decoded.len() <= MAX_COMPANY_LOGO_PNG_BYTES);

        let profile = CompanyProfile {
            schema_version: COMPANY_PROFILE_SCHEMA_VERSION.to_string(),
            org_id: "org_ao_5412093".to_string(),
            updated_at: Utc.with_ymd_and_hms(2026, 11, 26, 16, 0, 0).unwrap(),
            trade_name: Some("Hangalo Cloud Empresarial".into()),
            branch_name: Some("Agência Talatona".into()),
            contacts: CompanyContacts {
                email: Some("docs@empresa.co.ao".into()),
                phone: Some("+244 923 000 000".into()),
                website: Some("https://empresa.co.ao".into()),
                address: Some("Via S8, Talatona".into()),
            },
            center_logo: Some(logo.clone()),
            default_qr_style: DefaultQrStyle {
                caption_mode: QrCaptionMode::CompactCode,
                use_company_logo: true,
                logo_area_ratio: 0.14,
                default_size_mm: 25.0,
            },
        };
        profile.validate().unwrap();

        let claims_val = profile.to_context_claims_value();
        let obj = claims_val.as_object().unwrap();
        assert_eq!(
            obj.get("trade_name").and_then(|v| v.as_str()),
            Some("Hangalo Cloud Empresarial")
        );
        assert_eq!(
            obj.get("branch_name").and_then(|v| v.as_str()),
            Some("Agência Talatona")
        );
        assert_eq!(
            obj.get("center_logo_sha256").and_then(|v| v.as_str()),
            Some(logo.sha256_hex.as_str())
        );
        assert!(obj.get("contacts").and_then(|v| v.as_object()).is_some());
        let serialized = serde_json::to_string(&claims_val).unwrap();
        assert!(!serialized.contains("png_base64"));
        assert!(!serialized.contains(&logo.png_base64));

        // Tampered logo sha256_hex fails validate()
        let mut tampered = profile.clone();
        tampered.center_logo.as_mut().unwrap().sha256_hex = "0".repeat(64);
        assert!(matches!(
            tampered.validate().unwrap_err(),
            AcapError::TemplateValidation(_)
        ));

        // Logo area ratio > 0.16 rejected
        let mut bad_ratio = profile.clone();
        bad_ratio.default_qr_style.logo_area_ratio = 0.20;
        assert!(matches!(
            bad_ratio.validate().unwrap_err(),
            AcapError::QrLogoAreaTooLarge { .. }
        ));

        // LegalIdentityView is sourced strictly from OrganizationRecord
        let org = OrganizationRecord {
            org_id: "org_ao_5412093".into(),
            org_name: "Empresa Emissora Lda".into(),
            tax_id: "5412093".into(),
            org_root_pubkey: "0".repeat(64),
            pre_registered_author_keys: BTreeMap::new(),
        };
        let legal = LegalIdentityView::from_org_record(&org);
        assert_eq!(legal.org_id, "org_ao_5412093");
        assert_eq!(legal.org_name, "Empresa Emissora Lda");
        assert_eq!(legal.tax_id, "5412093");
    }

    #[test]
    fn template_typed_field_validation_cbor_budget_and_preflight_guard() {
        let tpl = sample_invoice_template();
        let logo = CompanyLogo::from_raw_image(&sample_logo_png(), 0.14).unwrap();
        let logo_bytes = logo.decode_png_bytes().unwrap();

        let worst_len = tpl.estimate_worst_case_cbor_bytes(true).unwrap();
        assert!(worst_len <= MAX_CRITICAL_FIELDS_CBOR_BYTES);

        // Full validation including Pre-Flight Optical Readability Guard with real center logo
        let report = tpl
            .validate(Some(&logo_bytes))
            .unwrap()
            .expect("expected preflight report when include_visible_qr == true");
        assert!(report.passed);
        assert!(report.decoded_roundtrip_ok);

        // Typed canonicalization: text, currency, date, enum (with default fallback)
        let mut inputs = BTreeMap::new();
        inputs.insert("doc_no".into(), "  FT 2026/00142  ".into());
        inputs.insert("total".into(), "500000.5".into());
        inputs.insert("data_doc".into(), "2026-11-26".into());
        let built = tpl.validate_and_build_critical_fields(&inputs).unwrap();
        assert_eq!(built["doc_no"], serde_json::json!("FT 2026/00142"));
        assert_eq!(built["total"], serde_json::json!("500000.50 AOA"));
        assert_eq!(built["data_doc"], serde_json::json!("2026-11-26"));
        assert_eq!(built["estado"], serde_json::json!("Emitida"));

        let live_bytes =
            DocumentTemplate::estimate_live_cbor_bytes(&built, Some("dev_pc_luanda_01")).unwrap();
        assert!(live_bytes <= MAX_CRITICAL_FIELDS_CBOR_BYTES);

        // Reject negative / NaN / non-numeric currency
        for bad in ["-10.00", "NaN", "inf", "abc", "12.345", "500.00 USD"] {
            let mut bad_in = inputs.clone();
            bad_in.insert("total".into(), bad.into());
            assert!(
                matches!(
                    tpl.validate_and_build_critical_fields(&bad_in).unwrap_err(),
                    AcapError::TemplateValidation(_)
                ),
                "expected currency input '{bad}' to be rejected"
            );
        }

        // Reject invalid date
        for bad_date in ["2026-02-30", "2026-1-1", "26/11/2026"] {
            let mut bad_in = inputs.clone();
            bad_in.insert("data_doc".into(), bad_date.into());
            assert!(matches!(
                tpl.validate_and_build_critical_fields(&bad_in).unwrap_err(),
                AcapError::TemplateValidation(_)
            ));
        }

        // Reject invalid enum option
        let mut bad_enum = inputs.clone();
        bad_enum.insert("estado".into(), "Cancelada".into());
        assert!(matches!(
            tpl.validate_and_build_critical_fields(&bad_enum).unwrap_err(),
            AcapError::TemplateValidation(_)
        ));

        // Reject worst-case > 256 B CBOR in template validate()
        let mut oversized = tpl.clone();
        oversized.critical_fields.push(TemplateFieldDef {
            key: "notas_longas".into(),
            label: "Notas".into(),
            field_type: FieldType::Text,
            currency_code: None,
            required: false,
            max_length: Some(180),
            default_value: None,
            options: None,
        });
        let over_len = oversized.estimate_worst_case_cbor_bytes(true).unwrap();
        assert!(over_len > MAX_CRITICAL_FIELDS_CBOR_BYTES);
        assert!(matches!(
            oversized.validate(None).unwrap_err(),
            AcapError::CriticalFieldsTooLarge { .. }
        ));

        // Reject tiny physical QR size_mm via Stage 1 Pre-Flight guard
        let mut tiny_qr = tpl.clone();
        tiny_qr.qr_placement.size_mm = 12.0;
        assert!(matches!(
            tiny_qr.validate(Some(&logo_bytes)).unwrap_err(),
            AcapError::QrModuleTooSmall { .. }
        ));
    }
}
