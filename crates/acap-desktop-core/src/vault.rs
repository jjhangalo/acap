//! Encrypted local Ed25519 key vault (v1.3 §5) and local Administrator Mode lock (v1.6 §8.1, §9.3).
//!
//! Security guarantees:
//! - Private keys are encrypted at rest with **Argon2id** (16-byte random salt, explicit strong
//!   parameters) + **ChaCha20-Poly1305** (12-byte random nonce + AAD binding `kid` and schema
//!   `"acap-vault-v1"`).
//! - All vault and admin auth files are written atomically (`create_new` temp file + `0600` Unix
//!   permissions + `sync_all` + `rename`).
//! - Decrypted 32-byte keys are held exclusively in `zeroize::Zeroizing<[u8; 32]>` during the
//!   [`LocalKeyVault::with_unlocked_key`] closure and zeroized immediately on drop, even on error.
//! - Admin mode uses Argon2id salted hashing + constant-time verification + short-lived random
//!   in-memory session tokens (cleared immediately on [`LocalKeyVault::lock_admin`]).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use acap_core::crypto::sha256;
use acap_core::Keypair;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use chrono::{DateTime, Duration, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{DesktopError, DesktopResult};

/// Vault file schema bound into ChaCha20-Poly1305 AAD.
pub const VAULT_SCHEMA_VERSION: &str = "acap-vault-v1";

/// Admin authentication file schema.
pub const ADMIN_AUTH_SCHEMA_VERSION: &str = "acap-admin-auth-v1";

/// Default strong Argon2id memory cost in KiB (64 MiB — OWASP recommended desktop floor).
pub const DEFAULT_ARGON2_M_COST_KIB: u32 = 65_536;

/// Default strong Argon2id iteration count.
pub const DEFAULT_ARGON2_T_COST: u32 = 3;

/// Default strong Argon2id parallelism degree.
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

/// Random salt length in bytes for Argon2id key derivation.
pub const VAULT_SALT_LEN: usize = 16;

/// Random nonce length in bytes for ChaCha20-Poly1305 AEAD.
pub const VAULT_NONCE_LEN: usize = 12;

/// Minimum passphrase length for sealing Ed25519 signing keys.
pub const MIN_VAULT_PASSPHRASE_LEN: usize = 6;

/// Minimum passphrase/PIN length for Administrator Mode.
pub const MIN_ADMIN_PASSPHRASE_LEN: usize = 4;

/// Default Administrator Mode in-memory session lifetime in minutes.
pub const ADMIN_SESSION_TTL_MINUTES: i64 = 30;

static VAULT_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Explicit Argon2id KDF parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::strong()
    }
}

impl Argon2Params {
    /// Production-grade strong Argon2id parameters (`64 MiB`, `t = 3`, `p = 1`).
    pub const fn strong() -> Self {
        Self {
            m_cost_kib: DEFAULT_ARGON2_M_COST_KIB,
            t_cost: DEFAULT_ARGON2_T_COST,
            p_cost: DEFAULT_ARGON2_P_COST,
        }
    }

    /// Lightweight Argon2id parameters intended strictly for fast unit/integration tests.
    pub const fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    fn to_argon2_params(self) -> DesktopResult<Params> {
        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(32))
            .map_err(|e| DesktopError::Vault(format!("invalid Argon2id parameters: {e}")))
    }
}

/// Public metadata for a sealed Ed25519 key in the local vault (NEVER contains secret bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultKeyEntry {
    pub kid: String,
    pub label: String,
    pub public_key_hex: String,
    pub created_at: DateTime<Utc>,
    pub kdf: String,
    pub cipher: String,
}

/// Active Administrator Mode session metadata returned upon successful unlock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSessionDto {
    pub admin_token: String,
    pub unlocked_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// On-disk encrypted `.acap-vault` JSON structure.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedVaultFile {
    schema: String,
    kid: String,
    label: String,
    public_key_hex: String,
    created_at: DateTime<Utc>,
    kdf: String,
    kdf_m_cost_kib: u32,
    kdf_t_cost: u32,
    kdf_p_cost: u32,
    salt_base64: String,
    cipher: String,
    nonce_base64: String,
    ciphertext_base64: String,
}

impl SealedVaultFile {
    fn to_entry(&self) -> VaultKeyEntry {
        VaultKeyEntry {
            kid: self.kid.clone(),
            label: self.label.clone(),
            public_key_hex: self.public_key_hex.clone(),
            created_at: self.created_at,
            kdf: self.kdf.clone(),
            cipher: self.cipher.clone(),
        }
    }
}

/// On-disk `admin_auth.json` structure (Argon2id verifier; never stores plaintext passphrase).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdminAuthFile {
    schema: String,
    kdf: String,
    kdf_m_cost_kib: u32,
    kdf_t_cost: u32,
    kdf_p_cost: u32,
    salt_base64: String,
    hash_base64: String,
    configured_at: DateTime<Utc>,
}

struct AdminSession {
    token: Zeroizing<String>,
    expires_at: DateTime<Utc>,
}

/// Encrypted local Ed25519 key vault and Administrator Mode lock manager.
pub struct LocalKeyVault {
    dir: PathBuf,
    kdf_params: Argon2Params,
    admin_session: Mutex<Option<AdminSession>>,
}

impl LocalKeyVault {
    /// Opens or initializes a local vault at `dir` with strong production Argon2id parameters.
    pub fn open(dir: impl AsRef<Path>) -> DesktopResult<Self> {
        Self::open_with_kdf_params(dir, Argon2Params::strong())
    }

    /// Opens or initializes a local vault at `dir` using explicit Argon2id parameters.
    pub fn open_with_kdf_params(
        dir: impl AsRef<Path>,
        kdf_params: Argon2Params,
    ) -> DesktopResult<Self> {
        let _ = kdf_params.to_argon2_params()?;
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        set_dir_owner_only_permissions(&dir)?;
        Ok(Self {
            dir,
            kdf_params,
            admin_session: Mutex::new(None),
        })
    }

    /// Returns the vault directory path.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns the path to `admin_auth.json`.
    pub fn admin_auth_path(&self) -> PathBuf {
        self.dir.join("admin_auth.json")
    }

    /// Generates a fresh Ed25519 author keypair via `OsRng`, seals the 32-byte private key
    /// into `<vault_dir>/<safe_kid>.acap-vault` with Argon2id + ChaCha20-Poly1305, and returns
    /// only public metadata (never secret bytes).
    pub fn generate_and_seal_key(
        &self,
        kid: &str,
        label: &str,
        passphrase: &str,
    ) -> DesktopResult<VaultKeyEntry> {
        let keypair = Keypair::generate();
        self.import_and_seal_key(kid, label, passphrase, keypair.secret_bytes())
    }

    /// Seals an existing 32-byte Ed25519 author private key into `<vault_dir>/<safe_kid>.acap-vault`
    /// with Argon2id + ChaCha20-Poly1305 (AAD binding `kid` and schema `"acap-vault-v1"`).
    pub fn import_and_seal_key(
        &self,
        kid: &str,
        label: &str,
        passphrase: &str,
        secret_bytes_32: &[u8; 32],
    ) -> DesktopResult<VaultKeyEntry> {
        let kid = validate_kid(kid)?;
        let label = validate_label(label)?;
        validate_vault_passphrase(passphrase)?;

        let secret = Zeroizing::new(*secret_bytes_32);
        let keypair = Keypair::from_secret_bytes(&*secret)?;
        let public_key_hex = keypair.public_hex();

        let dest = self.resolve_create_path(kid)?;

        let mut salt = [0u8; VAULT_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let mut nonce_bytes = [0u8; VAULT_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);

        let derived_key = derive_argon2id_key(passphrase.as_bytes(), &salt, self.kdf_params)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*derived_key));
        let aad = build_vault_aad(VAULT_SCHEMA_VERSION, kid);

        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &*secret,
                    aad: &aad,
                },
            )
            .map_err(|_| DesktopError::Vault("ChaCha20-Poly1305 key encryption failed".into()))?;

        let sealed = SealedVaultFile {
            schema: VAULT_SCHEMA_VERSION.to_string(),
            kid: kid.to_string(),
            label: label.to_string(),
            public_key_hex,
            created_at: Utc::now(),
            kdf: "argon2id".to_string(),
            kdf_m_cost_kib: self.kdf_params.m_cost_kib,
            kdf_t_cost: self.kdf_params.t_cost,
            kdf_p_cost: self.kdf_params.p_cost,
            salt_base64: BASE64_STANDARD.encode(salt),
            cipher: "chacha20-poly1305".to_string(),
            nonce_base64: BASE64_STANDARD.encode(nonce_bytes),
            ciphertext_base64: BASE64_STANDARD.encode(ciphertext),
        };

        let json = serde_json::to_vec_pretty(&sealed)
            .map_err(|e| DesktopError::Vault(format!("failed to serialize vault file: {e}")))?;
        atomic_write_secret_file(&dest, &json)?;

        Ok(sealed.to_entry())
    }

    /// Decrypts the sealed key for `kid` into a `Zeroizing<[u8; 32]>`, invokes `f(&secret)`,
    /// and zeroes the secret key immediately when the closure returns or errors.
    pub fn with_unlocked_key<F, R>(&self, kid: &str, passphrase: &str, f: F) -> DesktopResult<R>
    where
        F: FnOnce(&[u8; 32]) -> DesktopResult<R>,
    {
        let kid = validate_kid(kid)?;
        let path = self.locate_existing_key_path(kid)?;
        let raw = fs::read(&path)?;
        let sealed: SealedVaultFile = serde_json::from_slice(&raw).map_err(|e| {
            DesktopError::Vault(format!("corrupted vault file {}: {e}", path.display()))
        })?;

        if sealed.schema != VAULT_SCHEMA_VERSION {
            return Err(DesktopError::VaultDecryptFailed);
        }
        if sealed.kid != kid {
            return Err(DesktopError::VaultDecryptFailed);
        }
        if sealed.kdf != "argon2id" || sealed.cipher != "chacha20-poly1305" {
            return Err(DesktopError::Vault(format!(
                "unsupported vault kdf '{}' or cipher '{}'",
                sealed.kdf, sealed.cipher
            )));
        }

        let salt = BASE64_STANDARD
            .decode(sealed.salt_base64.trim())
            .map_err(|_| DesktopError::VaultDecryptFailed)?;
        if salt.len() != VAULT_SALT_LEN {
            return Err(DesktopError::VaultDecryptFailed);
        }

        let nonce_bytes = BASE64_STANDARD
            .decode(sealed.nonce_base64.trim())
            .map_err(|_| DesktopError::VaultDecryptFailed)?;
        if nonce_bytes.len() != VAULT_NONCE_LEN {
            return Err(DesktopError::VaultDecryptFailed);
        }

        let ciphertext = BASE64_STANDARD
            .decode(sealed.ciphertext_base64.trim())
            .map_err(|_| DesktopError::VaultDecryptFailed)?;

        let file_params = Argon2Params {
            m_cost_kib: sealed.kdf_m_cost_kib,
            t_cost: sealed.kdf_t_cost,
            p_cost: sealed.kdf_p_cost,
        };
        let derived_key = derive_argon2id_key(passphrase.as_bytes(), &salt, file_params)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*derived_key));
        let aad = build_vault_aad(&sealed.schema, kid);

        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| DesktopError::VaultDecryptFailed)?,
        );

        let secret_arr: [u8; 32] = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| DesktopError::VaultDecryptFailed)?;
        let secret = Zeroizing::new(secret_arr);

        // Cross-check derived public key against stored metadata to detect metadata substitution.
        let keypair = Keypair::from_secret_bytes(&*secret)?;
        if !keypair
            .public_hex()
            .eq_ignore_ascii_case(sealed.public_key_hex.trim())
        {
            return Err(DesktopError::VaultDecryptFailed);
        }

        // Invoke caller closure with reference to Zeroizing<[u8; 32]>; `secret`, `plaintext`,
        // and `derived_key` are wiped deterministically upon drop regardless of Ok/Err/panic.
        f(&secret)
    }

    /// Lists all sealed keys in the local vault sorted by `kid` (public metadata only).
    pub fn list_keys(&self) -> DesktopResult<Vec<VaultKeyEntry>> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        for dir_entry in fs::read_dir(&self.dir)? {
            let dir_entry = dir_entry?;
            let path = dir_entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !name.ends_with(".acap-vault") {
                continue;
            }
            let raw = fs::read(&path)?;
            let sealed: SealedVaultFile = serde_json::from_slice(&raw).map_err(|e| {
                DesktopError::Vault(format!("corrupted vault file {}: {e}", path.display()))
            })?;
            entries.push(sealed.to_entry());
        }
        entries.sort_by(|a, b| a.kid.cmp(&b.kid));
        Ok(entries)
    }

    /// Permanently deletes the sealed key file for `kid`.
    pub fn delete_key(&self, kid: &str) -> DesktopResult<()> {
        let kid = validate_kid(kid)?;
        let path = self.locate_existing_key_path(kid)?;
        fs::remove_file(&path)?;
        Ok(())
    }

    /// Returns `true` if Administrator Mode has been configured (`admin_auth.json` exists).
    pub fn is_admin_configured(&self) -> DesktopResult<bool> {
        Ok(self.admin_auth_path().exists())
    }

    /// Returns `true` if there is currently an active, non-expired Administrator Mode session.
    pub fn is_admin_unlocked(&self) -> bool {
        self.is_admin_unlocked_at(Utc::now())
    }

    /// Returns `true` if there is an active Administrator Mode session at `now`.
    pub fn is_admin_unlocked_at(&self, now: DateTime<Utc>) -> bool {
        let mut guard = self
            .admin_session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match guard.as_ref() {
            Some(session) if now <= session.expires_at => true,
            Some(_) => {
                *guard = None;
                false
            }
            None => false,
        }
    }

    /// Configures the initial Administrator Mode passphrase (stored as salted Argon2id hash in
    /// `admin_auth.json` with `0600` permissions). Rejects if already configured.
    pub fn configure_admin_passphrase(&self, passphrase: &str) -> DesktopResult<()> {
        if self.is_admin_configured()? {
            return Err(DesktopError::AdminAlreadyConfigured);
        }
        validate_admin_passphrase(passphrase)?;

        let mut salt = [0u8; VAULT_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let hash = derive_argon2id_key(passphrase.as_bytes(), &salt, self.kdf_params)?;

        let auth_file = AdminAuthFile {
            schema: ADMIN_AUTH_SCHEMA_VERSION.to_string(),
            kdf: "argon2id".to_string(),
            kdf_m_cost_kib: self.kdf_params.m_cost_kib,
            kdf_t_cost: self.kdf_params.t_cost,
            kdf_p_cost: self.kdf_params.p_cost,
            salt_base64: BASE64_STANDARD.encode(salt),
            hash_base64: BASE64_STANDARD.encode(&*hash),
            configured_at: Utc::now(),
        };

        let json = serde_json::to_vec_pretty(&auth_file)
            .map_err(|e| DesktopError::Vault(format!("failed to serialize admin_auth.json: {e}")))?;
        atomic_write_secret_file(&self.admin_auth_path(), &json)?;
        Ok(())
    }

    /// Verifies the Administrator passphrase against `admin_auth.json` and opens a short-lived
    /// in-memory session, returning the random session token.
    pub fn verify_admin_passphrase(&self, passphrase: &str) -> DesktopResult<String> {
        Ok(self
            .verify_admin_passphrase_at(passphrase, Utc::now())?
            .admin_token)
    }

    /// Verifies the Administrator passphrase at `now` and returns full session metadata.
    pub fn verify_admin_passphrase_at(
        &self,
        passphrase: &str,
        now: DateTime<Utc>,
    ) -> DesktopResult<AdminSessionDto> {
        let path = self.admin_auth_path();
        if !path.exists() {
            return Err(DesktopError::AdminNotConfigured);
        }

        let raw = fs::read(&path)?;
        let auth: AdminAuthFile = serde_json::from_slice(&raw).map_err(|e| {
            DesktopError::Vault(format!("corrupted admin_auth.json: {e}"))
        })?;
        if auth.schema != ADMIN_AUTH_SCHEMA_VERSION || auth.kdf != "argon2id" {
            return Err(DesktopError::Vault(
                "unsupported admin_auth.json schema or KDF".into(),
            ));
        }

        let salt = BASE64_STANDARD
            .decode(auth.salt_base64.trim())
            .map_err(|_| DesktopError::Vault("corrupted salt in admin_auth.json".into()))?;
        let expected_hash = BASE64_STANDARD
            .decode(auth.hash_base64.trim())
            .map_err(|_| DesktopError::Vault("corrupted hash in admin_auth.json".into()))?;

        let params = Argon2Params {
            m_cost_kib: auth.kdf_m_cost_kib,
            t_cost: auth.kdf_t_cost,
            p_cost: auth.kdf_p_cost,
        };
        let computed = derive_argon2id_key(passphrase.as_bytes(), &salt, params)?;
        if !constant_time_eq(&*computed, &expected_hash) {
            return Err(DesktopError::AdminInvalidPassphrase);
        }

        let mut token_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut token_bytes);
        let token = hex::encode(token_bytes);
        let expires_at = now + Duration::minutes(ADMIN_SESSION_TTL_MINUTES);

        let mut guard = self
            .admin_session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(AdminSession {
            token: Zeroizing::new(token.clone()),
            expires_at,
        });

        Ok(AdminSessionDto {
            admin_token: token,
            unlocked_at: now,
            expires_at,
        })
    }

    /// Validates an in-memory Administrator Mode session token (constant-time comparison).
    pub fn validate_admin_token(&self, token: &str) -> DesktopResult<()> {
        self.validate_admin_token_at(token, Utc::now())
    }

    /// Validates an in-memory Administrator Mode session token against `now`.
    pub fn validate_admin_token_at(&self, token: &str, now: DateTime<Utc>) -> DesktopResult<()> {
        if !self.is_admin_configured()? {
            return Err(DesktopError::AdminNotConfigured);
        }
        let mut guard = self
            .admin_session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(session) = guard.as_ref() else {
            return Err(DesktopError::AdminLocked);
        };
        if now > session.expires_at {
            *guard = None;
            return Err(DesktopError::AdminLocked);
        }
        if !constant_time_eq(session.token.as_bytes(), token.trim().as_bytes()) {
            return Err(DesktopError::AdminLocked);
        }
        Ok(())
    }

    /// Immediately locks Administrator Mode and zeroes the active in-memory session token.
    pub fn lock_admin(&self) {
        let mut guard = self
            .admin_session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = None;
    }

    /// Computes the canonical primary filename `<safe_kid>.acap-vault` for `kid`.
    pub fn primary_key_path(&self, kid: &str) -> PathBuf {
        let safe = sanitize_kid_filename(kid);
        self.dir.join(format!("{safe}.acap-vault"))
    }

    fn disambiguated_key_path(&self, kid: &str) -> PathBuf {
        let safe = sanitize_kid_filename(kid);
        let short_hash = &hex::encode(sha256(kid.as_bytes()))[..8];
        self.dir.join(format!("{safe}_{short_hash}.acap-vault"))
    }

    fn resolve_create_path(&self, kid: &str) -> DesktopResult<PathBuf> {
        let primary = self.primary_key_path(kid);
        if !primary.exists() {
            // Also make sure a disambiguated entry for the exact same kid does not already exist.
            let disambig = self.disambiguated_key_path(kid);
            if disambig.exists() && file_matches_kid(&disambig, kid)? {
                return Err(DesktopError::VaultKeyAlreadyExists(kid.to_string()));
            }
            return Ok(primary);
        }

        if file_matches_kid(&primary, kid)? {
            return Err(DesktopError::VaultKeyAlreadyExists(kid.to_string()));
        }

        // Different kid collided on sanitized filename: fall back to hash-suffixed filename.
        let disambig = self.disambiguated_key_path(kid);
        if disambig.exists() {
            return Err(DesktopError::VaultKeyAlreadyExists(kid.to_string()));
        }
        Ok(disambig)
    }

    fn locate_existing_key_path(&self, kid: &str) -> DesktopResult<PathBuf> {
        let primary = self.primary_key_path(kid);
        if primary.exists() {
            // Check exact kid match; if it's a sanitized collision, also check disambiguated path.
            if let Ok(raw) = fs::read(&primary) {
                if let Ok(sealed) = serde_json::from_slice::<SealedVaultFile>(&raw) {
                    if sealed.kid == kid {
                        return Ok(primary);
                    }
                } else {
                    // Corrupted primary file — surface to caller rather than silently hiding it.
                    return Ok(primary);
                }
            } else {
                return Ok(primary);
            }
        }

        let disambig = self.disambiguated_key_path(kid);
        if disambig.exists() {
            return Ok(disambig);
        }

        // Fallback: if primary existed with tampered `kid` inside JSON (AAD/kid tamper attack),
        // return `primary` so `with_unlocked_key` rejects it with `VaultDecryptFailed`.
        if primary.exists() {
            return Ok(primary);
        }

        Err(DesktopError::VaultKeyNotFound(kid.to_string()))
    }
}

fn file_matches_kid(path: &Path, kid: &str) -> DesktopResult<bool> {
    let raw = fs::read(path)?;
    let sealed: SealedVaultFile = serde_json::from_slice(&raw).map_err(|e| {
        DesktopError::Vault(format!("corrupted vault file {}: {e}", path.display()))
    })?;
    Ok(sealed.kid == kid)
}

fn validate_kid(kid: &str) -> DesktopResult<&str> {
    let trimmed = kid.trim();
    if trimmed.is_empty() {
        return Err(DesktopError::InvalidInput("key identifier (kid) cannot be empty".into()));
    }
    if trimmed.len() > 160 {
        return Err(DesktopError::InvalidInput(
            "key identifier (kid) exceeds maximum length of 160 characters".into(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c == '/' || c == '\\') {
        return Err(DesktopError::InvalidInput(
            "key identifier (kid) cannot contain path separators or control characters".into(),
        ));
    }
    if sanitize_kid_filename(trimmed).is_empty() {
        return Err(DesktopError::InvalidInput(
            "key identifier (kid) must contain at least one alphanumeric character".into(),
        ));
    }
    Ok(trimmed)
}

fn validate_label(label: &str) -> DesktopResult<&str> {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return Err(DesktopError::InvalidInput("key label cannot be empty".into()));
    }
    Ok(trimmed)
}

fn validate_vault_passphrase(passphrase: &str) -> DesktopResult<()> {
    if passphrase.chars().count() < MIN_VAULT_PASSPHRASE_LEN {
        return Err(DesktopError::InvalidInput(format!(
            "vault passphrase must be at least {MIN_VAULT_PASSPHRASE_LEN} characters long"
        )));
    }
    Ok(())
}

fn validate_admin_passphrase(passphrase: &str) -> DesktopResult<()> {
    if passphrase.chars().count() < MIN_ADMIN_PASSPHRASE_LEN {
        return Err(DesktopError::InvalidInput(format!(
            "administrator passphrase must be at least {MIN_ADMIN_PASSPHRASE_LEN} characters long"
        )));
    }
    Ok(())
}

/// Sanitizes a key identifier (`kid`) into a cross-platform safe filename stem.
pub fn sanitize_kid_filename(kid: &str) -> String {
    let mut out = String::with_capacity(kid.len() + 8);
    for c in kid.trim().chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            out.push(c);
        } else if c == ':' {
            out.push_str("__");
        } else {
            out.push('_');
        }
    }
    out.trim_matches('_').to_string()
}

fn build_vault_aad(schema: &str, kid: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(schema.len() + 1 + kid.len());
    aad.extend_from_slice(schema.as_bytes());
    aad.push(0x00);
    aad.extend_from_slice(kid.as_bytes());
    aad
}

fn derive_argon2id_key(
    passphrase: &[u8],
    salt: &[u8],
    params: Argon2Params,
) -> DesktopResult<Zeroizing<[u8; 32]>> {
    let argon_params = params.to_argon2_params()?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, &mut *out)
        .map_err(|e| DesktopError::Vault(format!("Argon2id key derivation failed: {e}")))?;
    Ok(out)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn set_dir_owner_only_permissions(dir: &Path) -> DesktopResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Atomically writes secret material with owner-only (`0600`) permissions on Unix.
pub(crate) fn atomic_write_secret_file(dest: &Path, data: &[u8]) -> DesktopResult<()> {
    let parent = dest.parent().ok_or_else(|| {
        DesktopError::Vault(format!("cannot determine parent dir for {}", dest.display()))
    })?;
    fs::create_dir_all(parent)?;

    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault");
    let seq = VAULT_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(data)?;
        f.sync_all()?;
    }

    fs::rename(&tmp_path, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        DesktopError::Io(e)
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault_dir(tag: &str) -> PathBuf {
        let seq = VAULT_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "acap_vault_test_{}_{}_{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn vault_seal_unlock_wrong_passphrase_and_aad_tamper_protection() {
        let dir = temp_vault_dir("seal_unlock");
        // Exercise default strong production Argon2id parameters directly!
        let vault = LocalKeyVault::open(&dir).unwrap();

        let kid = "org_ao_5412093:usr_joao:2026-11";
        let entry = vault
            .generate_and_seal_key(kid, "João Manuel (Direção)", "SenhaForte#2026")
            .unwrap();

        assert_eq!(entry.kid, kid);
        assert_eq!(entry.public_key_hex.len(), 64);
        assert_eq!(entry.kdf, "argon2id");
        assert_eq!(entry.cipher, "chacha20-poly1305");

        let vault_file = vault.primary_key_path(kid);
        assert!(vault_file.exists());

        // Verify 0600 permissions on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&vault_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "vault file must be 0600 on Unix");
        }

        // Verify correct unlock recovers matching Ed25519 keypair
        let unlocked_pub = vault
            .with_unlocked_key(kid, "SenhaForte#2026", |secret| {
                Ok(Keypair::from_secret_bytes(secret)?.public_hex())
            })
            .unwrap();
        assert_eq!(unlocked_pub, entry.public_key_hex);

        // Wrong passphrase must fail with VaultDecryptFailed
        let wrong_err = vault
            .with_unlocked_key(kid, "SenhaErrada#999", |_| Ok(()))
            .unwrap_err();
        assert!(matches!(wrong_err, DesktopError::VaultDecryptFailed));

        // Tampering with AAD-bound `kid` (even when moving file to new kid path!) MUST fail
        let raw_json = fs::read_to_string(&vault_file).unwrap();
        let mut tampered: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
        let forged_kid = "org_ao_5412093:usr_attacker:2026-11";
        tampered["kid"] = serde_json::Value::String(forged_kid.to_string());
        let forged_path = vault.primary_key_path(forged_kid);
        fs::write(&forged_path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();

        let aad_err = vault
            .with_unlocked_key(forged_kid, "SenhaForte#2026", |_| Ok(()))
            .unwrap_err();
        assert!(
            matches!(aad_err, DesktopError::VaultDecryptFailed),
            "tampering with kid must break ChaCha20-Poly1305 AAD verification"
        );

        // Tampering with a single ciphertext byte MUST fail
        let mut bad_ct: SealedVaultFile = serde_json::from_str(&raw_json).unwrap();
        let mut ct_bytes = BASE64_STANDARD.decode(&bad_ct.ciphertext_base64).unwrap();
        ct_bytes[0] ^= 0xFF;
        bad_ct.ciphertext_base64 = BASE64_STANDARD.encode(&ct_bytes);
        fs::write(&vault_file, serde_json::to_vec_pretty(&bad_ct).unwrap()).unwrap();

        let ct_err = vault
            .with_unlocked_key(kid, "SenhaForte#2026", |_| Ok(()))
            .unwrap_err();
        assert!(matches!(ct_err, DesktopError::VaultDecryptFailed));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_import_list_delete_and_zeroize_on_error() {
        let dir = temp_vault_dir("import_delete");
        let vault = LocalKeyVault::open_with_kdf_params(&dir, Argon2Params::fast_for_tests()).unwrap();

        let kp = Keypair::generate();
        let kid = "org_ao_5412093:svc_erp:2026-11";
        let entry = vault
            .import_and_seal_key(kid, "Chave ERP", "PassphraseImport#1", kp.secret_bytes())
            .unwrap();
        assert_eq!(entry.public_key_hex, kp.public_hex());

        // Duplicate kid rejected
        let dup = vault.import_and_seal_key(kid, "Dup", "PassphraseImport#1", kp.secret_bytes());
        assert!(matches!(dup, Err(DesktopError::VaultKeyAlreadyExists(_))));

        // List keys returns public metadata only
        let keys = vault.list_keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0], entry);

        // Closure returning Err still cleanly propagates error while dropping Zeroizing key
        let err = vault
            .with_unlocked_key(kid, "PassphraseImport#1", |secret| {
                assert_eq!(secret, kp.secret_bytes());
                Err::<(), DesktopError>(DesktopError::InvalidInput("simulated signing abort".into()))
            })
            .unwrap_err();
        assert!(matches!(err, DesktopError::InvalidInput(_)));

        // Delete removes file cleanly
        vault.delete_key(kid).unwrap();
        assert!(vault.list_keys().unwrap().is_empty());
        assert!(matches!(
            vault.delete_key(kid),
            Err(DesktopError::VaultKeyNotFound(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn admin_mode_configure_unlock_validate_expire_and_lock() {
        let dir = temp_vault_dir("admin_mode");
        let vault = LocalKeyVault::open_with_kdf_params(&dir, Argon2Params::fast_for_tests()).unwrap();

        assert!(!vault.is_admin_configured().unwrap());
        assert!(!vault.is_admin_unlocked());
        assert!(matches!(
            vault.validate_admin_token("fake"),
            Err(DesktopError::AdminNotConfigured)
        ));

        // Configure admin passphrase
        vault.configure_admin_passphrase("AdminPin#2026").unwrap();
        assert!(vault.is_admin_configured().unwrap());
        assert!(!vault.is_admin_unlocked());

        // Reconfiguring without authorization is rejected
        assert!(matches!(
            vault.configure_admin_passphrase("OtherPin#9999"),
            Err(DesktopError::AdminAlreadyConfigured)
        ));

        // Wrong passphrase rejected
        assert!(matches!(
            vault.verify_admin_passphrase("WrongPin"),
            Err(DesktopError::AdminInvalidPassphrase)
        ));

        // Correct passphrase opens time-bounded session
        let t0 = Utc::now();
        let session = vault
            .verify_admin_passphrase_at("AdminPin#2026", t0)
            .unwrap();
        assert!(vault.is_admin_unlocked_at(t0));
        vault
            .validate_admin_token_at(&session.admin_token, t0 + Duration::minutes(10))
            .unwrap();

        // Wrong token rejected
        assert!(matches!(
            vault.validate_admin_token_at("wrong-token", t0),
            Err(DesktopError::AdminLocked)
        ));

        // Expired session rejected
        assert!(matches!(
            vault.validate_admin_token_at(
                &session.admin_token,
                t0 + Duration::minutes(ADMIN_SESSION_TTL_MINUTES + 1)
            ),
            Err(DesktopError::AdminLocked)
        ));

        // Re-unlock then explicit lock
        let token2 = vault.verify_admin_passphrase("AdminPin#2026").unwrap();
        vault.validate_admin_token(&token2).unwrap();
        vault.lock_admin();
        assert!(!vault.is_admin_unlocked());
        assert!(matches!(
            vault.validate_admin_token(&token2),
            Err(DesktopError::AdminLocked)
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
