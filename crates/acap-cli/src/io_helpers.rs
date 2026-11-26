//! Secure filesystem, key-material, and CLI argument parsing helpers.
//!
//! Key file format:
//! - Secret key files (`*.sec`) are written as 64-character lowercase hex encodings of the
//!   32-byte Ed25519 seed (plus a trailing newline) with strict `0600` permissions on Unix.
//! - Public key files (`*.pub`) are written as 64-character lowercase hex encodings of the
//!   32-byte Ed25519 verifying key (plus a trailing newline).
//! - All key loaders accept either 64-character hex (with optional surrounding whitespace)
//!   or raw 32-byte binary files.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use zeroize::Zeroizing;

use acap_core::crypto::{parse_public_key_bytes, parse_secret_key_bytes};

/// Ensures the parent directory of `path` exists before creating a file.
pub fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create parent directory '{}'", parent.display())
            })?;
        }
    }
    Ok(())
}

/// Writes arbitrary bytes to `path`, creating parent directories as needed.
pub fn write_bytes(path: &Path, data: &[u8]) -> Result<()> {
    ensure_parent_dir(path)?;
    fs::write(path, data)
        .with_context(|| format!("failed to write file '{}'", path.display()))?;
    Ok(())
}

/// Writes an Ed25519 secret key as 64-char lowercase hex with restrictive `0600` permissions
/// on Unix platforms. Never prints or logs secret bytes.
pub fn write_secret_key_hex(path: &Path, secret_hex: &Zeroizing<String>) -> Result<()> {
    ensure_parent_dir(path)?;

    let payload = Zeroizing::new(format!("{}\n", secret_hex.as_str()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to open secret key file '{}'", path.display()))?;
        file.write_all(payload.as_bytes())
            .with_context(|| format!("failed to write secret key file '{}'", path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync secret key file '{}'", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).with_context(|| {
            format!(
                "failed to enforce 0600 permissions on secret key file '{}'",
                path.display()
            )
        })?;
    }

    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .with_context(|| format!("failed to open secret key file '{}'", path.display()))?;
        file.write_all(payload.as_bytes())
            .with_context(|| format!("failed to write secret key file '{}'", path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync secret key file '{}'", path.display()))?;
    }

    Ok(())
}

/// Writes an Ed25519 public key as 64-char lowercase hex plus trailing newline.
pub fn write_public_key_hex(path: &Path, public_hex: &str) -> Result<()> {
    write_bytes(path, format!("{public_hex}\n").as_bytes())
}

/// Loads a 32-byte Ed25519 secret key from `path` (64-char hex or raw 32 bytes) wrapped
/// in `Zeroizing` so raw file and decoded key buffers are wiped on drop.
pub fn load_secret_key(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let raw = Zeroizing::new(
        fs::read(path)
            .with_context(|| format!("failed to read secret key '{}'", path.display()))?,
    );
    parse_secret_key_bytes(&raw)
        .map_err(|e| anyhow!("invalid secret key '{}': {e}", path.display()))
}

/// Loads a 32-byte Ed25519 public verifying key from `path` (64-char hex or raw 32 bytes).
pub fn load_public_key(path: &Path) -> Result<[u8; 32]> {
    let raw = fs::read(path)
        .with_context(|| format!("failed to read public key '{}'", path.display()))?;
    parse_public_key_bytes(&raw)
        .map_err(|e| anyhow!("invalid public key '{}': {e}", path.display()))
}

/// Parses repeated `key=value` CLI options into a deterministic `BTreeMap<String, serde_json::Value>`.
pub fn parse_key_value_pairs(
    pairs: &[String],
    flag_name: &str,
) -> Result<BTreeMap<String, serde_json::Value>> {
    let mut map = BTreeMap::new();
    for raw in pairs {
        let Some((k, v)) = raw.split_once('=') else {
            bail!("invalid {flag_name} entry '{raw}': expected 'key=value' format");
        };
        let key = k.trim();
        if key.is_empty() {
            bail!("invalid {flag_name} entry '{raw}': key cannot be empty");
        }
        map.insert(key.to_string(), serde_json::Value::String(v.to_string()));
    }
    Ok(map)
}
