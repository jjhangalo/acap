//! Commercial SDK licensing (`license.acap`) per ACAP v1.6 §3.
//!
//! Security and business invariants:
//! - Strictly separated from `.acap-tb` (`TrustBundle`), which remains a neutral global directory.
//! - Encoded as a single `COSE_Sign1` (`alg = EdDSA / -8`) signed by Hangalo Tecnologias' root key
//!   over a deterministic CBOR (RFC 8949 §4.2) `SdkLicensePayload` map.
//! - `verify_sdk_license` verifies the Ed25519 signature over raw wire bytes BEFORE CBOR parsing.
//! - Strict asymmetric degradation: expiration, missing license, unauthorized `org_id`, or missing
//!   feature blocks ONLY `sign()`; `verify()`, `inspect()`, `export_print_code()`, and
//!   `stamp_pdf_for_print*()` NEVER require `license.acap`.

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::clock::CLOCK_DRIFT_TOLERANCE_SECS;
use crate::crypto::{
    from_cbor, peek_cose_sign1, sign_cose_sign1, to_deterministic_cbor, verify_cose_sign1,
};
use crate::error::{AcapError, Result};
use crate::model::{Advisory, AdvisorySeverity};

/// Normative `SdkLicensePayload.version` value in ACAP v1.6 §3.2.
pub const SDK_LICENSE_VERSION: &str = "1.0";

/// Preventive expiry warning window in days (`<= 30` days before `expires_at`, v1.6 §3.3).
pub const LICENSE_EXPIRY_WARNING_DAYS: i64 = 30;

/// Allowed commercial contract tier values in `SdkLicensePayload.tier` (v1.6 §3.2).
pub const VALID_LICENSE_TIERS: [&str; 3] = ["standard", "enterprise", "oem_isv"];

/// Serde helpers for Unix epoch UTC seconds (`int` in CBOR per v1.6 §3.2; integer epoch seconds
/// on serialization in JSON and accepts either integer epoch seconds or RFC 3339 string on JSON
/// deserialization).
pub mod serde_unix_epoch_secs {
    use std::fmt;

    use chrono::{DateTime, Utc};
    use serde::de::{Error as DeError, Visitor};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(dt: &DateTime<Utc>, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_i64(dt.timestamp())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<DateTime<Utc>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let human_readable = deserializer.is_human_readable();

        struct EpochSecsVisitor {
            human_readable: bool,
        }

        impl<'de> Visitor<'de> for EpochSecsVisitor {
            type Value = DateTime<Utc>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                if self.human_readable {
                    f.write_str("a Unix epoch timestamp in seconds or an RFC 3339 datetime string")
                } else {
                    f.write_str("a CBOR integer Unix epoch timestamp in seconds")
                }
            }

            fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E>
            where
                E: DeError,
            {
                DateTime::from_timestamp(v, 0)
                    .ok_or_else(|| E::custom(format!("Unix epoch timestamp out of range: {v}")))
            }

            fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E>
            where
                E: DeError,
            {
                let secs = i64::try_from(v)
                    .map_err(|_| E::custom(format!("Unix epoch timestamp out of i64 range: {v}")))?;
                self.visit_i64(secs)
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E>
            where
                E: DeError,
            {
                if !self.human_readable {
                    return Err(E::custom(
                        "CBOR license timestamps must be integer Unix epoch seconds, not text strings",
                    ));
                }
                let parsed = DateTime::parse_from_rfc3339(v)
                    .map_err(|e| E::custom(format!("invalid RFC 3339 timestamp '{v}': {e}")))?;
                let secs = parsed.timestamp();
                DateTime::from_timestamp(secs, 0)
                    .ok_or_else(|| E::custom(format!("timestamp out of range: '{v}'")))
            }
        }

        deserializer.deserialize_any(EpochSecsVisitor { human_readable })
    }
}

/// Commercial licensing mode controlling `allowed_org_ids` wildcard behavior (v1.6 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseMode {
    /// Closed list of explicitly named `org_id` entries; wildcard `"*"` is strictly forbidden.
    Enterprise,
    /// Multi-tenant ISV/OEM partner mode; permits explicit customer `org_id`s or wildcard `["*"]`.
    OemPartner,
}

/// Commercial SDK license payload signed inside `license.acap` (v1.6 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkLicensePayload {
    pub version: String,
    pub license_id: String,
    pub licensee_name: String,
    pub license_mode: LicenseMode,
    pub allowed_org_ids: Vec<String>,
    #[serde(with = "serde_unix_epoch_secs")]
    pub issued_at: DateTime<Utc>,
    #[serde(with = "serde_unix_epoch_secs")]
    pub expires_at: DateTime<Utc>,
    pub tier: String,
    pub features: Vec<String>,
    #[serde(default)]
    pub max_monthly_signatures: Option<u64>,
}

impl SdkLicensePayload {
    /// Validates structural and normative invariants of `SdkLicensePayload` (v1.6 §3.2).
    pub fn validate(&self) -> Result<()> {
        if self.version != SDK_LICENSE_VERSION {
            return Err(AcapError::LicenseInvalid(format!(
                "unsupported SDK license version '{}' (expected '{SDK_LICENSE_VERSION}')",
                self.version
            )));
        }
        if self.license_id.trim().is_empty() {
            return Err(AcapError::LicenseInvalid(
                "SDK license license_id must be non-empty".into(),
            ));
        }
        if self.licensee_name.trim().is_empty() {
            return Err(AcapError::LicenseInvalid(
                "SDK license licensee_name must be non-empty".into(),
            ));
        }
        if self.expires_at <= self.issued_at || self.expires_at.timestamp() <= self.issued_at.timestamp() {
            return Err(AcapError::LicenseInvalid(
                "SDK license expires_at must be strictly after issued_at".into(),
            ));
        }
        if !VALID_LICENSE_TIERS.contains(&self.tier.as_str()) {
            return Err(AcapError::LicenseInvalid(format!(
                "invalid SDK license tier '{}': expected one of {:?}",
                self.tier, VALID_LICENSE_TIERS
            )));
        }
        if self.allowed_org_ids.is_empty() {
            return Err(AcapError::LicenseInvalid(
                "SDK license allowed_org_ids must not be empty".into(),
            ));
        }
        for org in &self.allowed_org_ids {
            if org.trim().is_empty() {
                return Err(AcapError::LicenseInvalid(
                    "SDK license allowed_org_ids cannot contain empty entries".into(),
                ));
            }
            if self.license_mode == LicenseMode::Enterprise && org.trim() == "*" {
                return Err(AcapError::LicenseInvalid(
                    "wildcard '*' in allowed_org_ids is forbidden in enterprise license mode"
                        .into(),
                ));
            }
        }
        for feat in &self.features {
            if feat.trim().is_empty() {
                return Err(AcapError::LicenseInvalid(
                    "SDK license features cannot contain empty entries".into(),
                ));
            }
        }
        Ok(())
    }

    /// Returns `true` if `org_id` is authorized to sign under this license.
    pub fn is_org_authorized(&self, org_id: &str) -> bool {
        if self.allowed_org_ids.iter().any(|allowed| allowed == org_id) {
            return true;
        }
        self.license_mode == LicenseMode::OemPartner
            && self.allowed_org_ids.iter().any(|allowed| allowed == "*")
    }

    /// Returns `true` if `feature` is enabled in this license's feature list.
    pub fn has_feature(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }
}

/// Validates and signs an `SdkLicensePayload` into a deterministic CBOR `COSE_Sign1` (`EdDSA / -8`)
/// `license.acap` artifact using the distributor's Ed25519 root key.
pub fn sign_sdk_license(
    payload: &SdkLicensePayload,
    distributor_secret_key: &[u8; 32],
    distributor_kid: &str,
) -> Result<Vec<u8>> {
    payload.validate()?;
    let cbor = to_deterministic_cbor(payload)?;
    sign_cose_sign1(&cbor, distributor_secret_key, distributor_kid)
}

/// Verifies a `license.acap` `COSE_Sign1` artifact against the pinned distributor public key.
///
/// Cryptographic signature verification executes over the exact raw wire payload bytes BEFORE
/// any CBOR parsing occurs.
pub fn verify_sdk_license(
    cose_bytes: &[u8],
    distributor_pubkey: &[u8; 32],
) -> Result<(SdkLicensePayload, Option<String>)> {
    let verified = verify_cose_sign1(cose_bytes, distributor_pubkey)
        .map_err(|e| AcapError::LicenseInvalid(e.to_string()))?;
    let payload: SdkLicensePayload =
        from_cbor(&verified.payload).map_err(|e| AcapError::LicenseInvalid(e.to_string()))?;
    payload.validate()?;
    Ok((payload, verified.kid))
}

/// Inspects a `license.acap` `COSE_Sign1` payload WITHOUT verifying the distributor signature.
///
/// Strictly intended for diagnostics (`inspect_license`); callers MUST use [`verify_sdk_license`]
/// before enforcing authorization decisions.
pub fn inspect_sdk_license_unverified(cose_bytes: &[u8]) -> Result<SdkLicensePayload> {
    let peeked =
        peek_cose_sign1(cose_bytes).map_err(|e| AcapError::LicenseInvalid(e.to_string()))?;
    let payload: SdkLicensePayload =
        from_cbor(&peeked.payload).map_err(|e| AcapError::LicenseInvalid(e.to_string()))?;
    payload.validate()?;
    Ok(payload)
}

/// Validates an already-verified `SdkLicensePayload` for a signing operation at `signed_at`
/// under `org_id` and `required_features` (v1.6 §3.3).
///
/// Returns `Ok(Some(Advisory))` (`SDK_LICENSE_EXPIRING_SOON`, `Warning`) when the remaining
/// validity window is `<= 30` days.
pub fn validate_license_for_signing(
    license: &SdkLicensePayload,
    org_id: &str,
    signed_at: DateTime<Utc>,
    required_features: &[&str],
) -> Result<Option<Advisory>> {
    license.validate()?;

    if signed_at + Duration::seconds(CLOCK_DRIFT_TOLERANCE_SECS) < license.issued_at {
        return Err(AcapError::LicenseNotYetValid {
            license_id: license.license_id.clone(),
            starts_at: license.issued_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        });
    }

    if signed_at > license.expires_at {
        return Err(AcapError::LicenseExpiredForSigning {
            license_id: license.license_id.clone(),
            expired_at: license
                .expires_at
                .to_rfc3339_opts(SecondsFormat::Secs, true),
        });
    }

    if !license.is_org_authorized(org_id) {
        return Err(AcapError::LicenseOrgNotAuthorized {
            license_id: license.license_id.clone(),
            org_id: org_id.to_string(),
        });
    }

    for &feature in required_features {
        if !license.has_feature(feature) {
            return Err(AcapError::LicenseFeatureNotEnabled {
                license_id: license.license_id.clone(),
                feature: feature.to_string(),
            });
        }
    }

    let remaining = license.expires_at - signed_at;
    if remaining <= Duration::days(LICENSE_EXPIRY_WARNING_DAYS) {
        let remaining_days = remaining.num_days().max(0);
        return Ok(Some(Advisory {
            code: "SDK_LICENSE_EXPIRING_SOON".to_string(),
            severity: AdvisorySeverity::Warning,
            message: format!(
                "SDK license '{}' expires at {} ({remaining_days} day(s) remaining); renew license.acap to prevent signing interruptions.",
                license.license_id,
                license.expires_at.to_rfc3339_opts(SecondsFormat::Secs, true)
            ),
        }));
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use ciborium::value::Value as CborValue;

    use super::*;
    use crate::crypto::{decode_cbor_value, Keypair};

    fn sample_enterprise_license(issued_at: DateTime<Utc>) -> SdkLicensePayload {
        SdkLicensePayload {
            version: SDK_LICENSE_VERSION.to_string(),
            license_id: "lic_ao_2026_00101".to_string(),
            licensee_name: "Empresa Emissora Lda".to_string(),
            license_mode: LicenseMode::Enterprise,
            allowed_org_ids: vec!["org_ao_5412093".to_string()],
            issued_at,
            expires_at: issued_at + Duration::days(365),
            tier: "enterprise".to_string(),
            features: vec!["pdf_sign".to_string(), "print_qr".to_string()],
            max_monthly_signatures: Some(100_000),
        }
    }

    #[test]
    fn enterprise_and_oem_wildcard_sign_verify_cbor_int_epochs_and_json() {
        let dist = Keypair::generate();
        let t0 = Utc.with_ymd_and_hms(2026, 11, 26, 0, 0, 0).unwrap();

        // Enterprise license round-trip
        let ent = sample_enterprise_license(t0);
        let ent_cose = sign_sdk_license(&ent, dist.secret_bytes(), "hangalo-root").unwrap();
        let (verified_ent, kid) = verify_sdk_license(&ent_cose, &dist.public_bytes()).unwrap();
        assert_eq!(verified_ent, ent);
        assert_eq!(kid.as_deref(), Some("hangalo-root"));
        assert_eq!(inspect_sdk_license_unverified(&ent_cose).unwrap(), ent);

        // Confirm CBOR wire timestamps are integer Unix epoch seconds (v1.6 §3.2)
        let peeked = peek_cose_sign1(&ent_cose).unwrap();
        let root = decode_cbor_value(&peeked.payload).unwrap();
        let entries = match root {
            CborValue::Map(m) => m,
            other => panic!("expected CBOR map, got {other:?}"),
        };
        let issued_val = entries
            .iter()
            .find_map(|(k, v)| match k {
                CborValue::Text(s) if s == "issued_at" => Some(v),
                _ => None,
            })
            .unwrap();
        assert!(matches!(issued_val, CborValue::Integer(_)));

        // Confirm JSON accepts both integer epoch seconds and RFC 3339 strings
        let json_str = serde_json::to_string(&ent).unwrap();
        assert!(json_str.contains(&t0.timestamp().to_string()));
        let from_int_json: SdkLicensePayload = serde_json::from_str(&json_str).unwrap();
        assert_eq!(from_int_json, ent);

        let rfc3339_json = serde_json::json!({
            "version": "1.0",
            "license_id": "lic_json_rfc",
            "licensee_name": "DS Angola Lda",
            "license_mode": "oem_partner",
            "allowed_org_ids": ["*"],
            "issued_at": "2026-11-26T00:00:00Z",
            "expires_at": "2027-11-26T00:00:00Z",
            "tier": "oem_isv",
            "features": ["pdf_sign", "service_mandates"],
            "max_monthly_signatures": null
        });
        let oem: SdkLicensePayload = serde_json::from_value(rfc3339_json).unwrap();
        assert_eq!(oem.license_mode, LicenseMode::OemPartner);
        assert!(oem.is_org_authorized("org_any_client_999"));

        let oem_cose = sign_sdk_license(&oem, dist.secret_bytes(), "hangalo-root").unwrap();
        let (verified_oem, _) = verify_sdk_license(&oem_cose, &dist.public_bytes()).unwrap();
        assert_eq!(verified_oem, oem);
    }

    #[test]
    fn enterprise_rejects_wildcard_and_tampered_signature_fails_with_license_invalid() {
        let dist = Keypair::generate();
        let other = Keypair::generate();
        let t0 = Utc.with_ymd_and_hms(2026, 11, 26, 0, 0, 0).unwrap();

        let mut bad_ent = sample_enterprise_license(t0);
        bad_ent.allowed_org_ids = vec!["*".to_string()];
        assert!(matches!(
            sign_sdk_license(&bad_ent, dist.secret_bytes(), "hangalo-root").unwrap_err(),
            AcapError::LicenseInvalid(_)
        ));

        let mut bad_tier = sample_enterprise_license(t0);
        bad_tier.tier = "free_trial".to_string();
        assert!(matches!(
            sign_sdk_license(&bad_tier, dist.secret_bytes(), "hangalo-root").unwrap_err(),
            AcapError::LicenseInvalid(_)
        ));

        let good = sample_enterprise_license(t0);
        let mut cose = sign_sdk_license(&good, dist.secret_bytes(), "hangalo-root").unwrap();
        assert!(matches!(
            verify_sdk_license(&cose, &other.public_bytes()).unwrap_err(),
            AcapError::LicenseInvalid(_)
        ));

        let last = cose.len() - 1;
        cose[last] ^= 0x01;
        assert!(matches!(
            verify_sdk_license(&cose, &dist.public_bytes()).unwrap_err(),
            AcapError::LicenseInvalid(_)
        ));
    }

    #[test]
    fn signing_validation_enforces_window_org_features_and_30d_advisory() {
        let t0 = Utc.with_ymd_and_hms(2026, 11, 26, 0, 0, 0).unwrap();
        let lic = sample_enterprise_license(t0);

        // Healthy window (> 30d left): Ok(None)
        assert_eq!(
            validate_license_for_signing(&lic, "org_ao_5412093", t0 + Duration::days(10), &["pdf_sign"])
                .unwrap(),
            None
        );

        // Within ±300s clock drift before issued_at: allowed
        assert_eq!(
            validate_license_for_signing(
                &lic,
                "org_ao_5412093",
                t0 - Duration::seconds(240),
                &["pdf_sign"],
            )
            .unwrap(),
            None
        );

        // Beyond -300s before issued_at: LicenseNotYetValid
        assert!(matches!(
            validate_license_for_signing(
                &lic,
                "org_ao_5412093",
                t0 - Duration::seconds(301),
                &["pdf_sign"],
            )
            .unwrap_err(),
            AcapError::LicenseNotYetValid { .. }
        ));

        // <= 30d remaining: returns preventive Warning advisory
        let adv = validate_license_for_signing(
            &lic,
            "org_ao_5412093",
            lic.expires_at - Duration::days(15),
            &["pdf_sign"],
        )
        .unwrap()
        .expect("expected expiring-soon advisory");
        assert_eq!(adv.code, "SDK_LICENSE_EXPIRING_SOON");
        assert_eq!(adv.severity, AdvisorySeverity::Warning);

        // Expired: LicenseExpiredForSigning
        assert!(matches!(
            validate_license_for_signing(
                &lic,
                "org_ao_5412093",
                lic.expires_at + Duration::seconds(1),
                &["pdf_sign"],
            )
            .unwrap_err(),
            AcapError::LicenseExpiredForSigning { .. }
        ));

        // Unauthorized org_id: LicenseOrgNotAuthorized
        assert!(matches!(
            validate_license_for_signing(&lic, "org_other_999", t0 + Duration::days(1), &[])
                .unwrap_err(),
            AcapError::LicenseOrgNotAuthorized { .. }
        ));

        // Missing feature: LicenseFeatureNotEnabled
        assert!(matches!(
            validate_license_for_signing(
                &lic,
                "org_ao_5412093",
                t0 + Duration::days(1),
                &["pdf_sign", "service_mandates"],
            )
            .unwrap_err(),
            AcapError::LicenseFeatureNotEnabled { ref feature, .. } if feature == "service_mandates"
        ));
    }
}
