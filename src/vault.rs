use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 8] = b"4WAWPV1\0";
const SYNC_MAGIC: &[u8; 8] = b"4WAWSY1\0";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const MIN_CIPHERTEXT_LEN: usize = 16;
const MIN_PASSPHRASE_CHARS: usize = 12;

#[derive(Debug)]
pub enum VaultError {
    WeakPassphrase,
    InvalidOrigin,
    InvalidData,
    Encryption,
    Serialization,
    Io(std::io::Error),
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WeakPassphrase => {
                formatter.write_str("master passphrase must be at least 12 characters")
            }
            Self::InvalidOrigin => {
                formatter.write_str("credential origin must be an HTTP(S) origin")
            }
            Self::InvalidData => {
                formatter.write_str("vault data is invalid or cannot be authenticated")
            }
            Self::Encryption => formatter.write_str("vault encryption failed"),
            Self::Serialization => formatter.write_str("vault data could not be serialized"),
            Self::Io(error) => write!(formatter, "vault file operation failed: {error}"),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<std::io::Error> for VaultError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    origin: String,
    username: String,
    password: String,
}

impl Drop for Credential {
    fn drop(&mut self) {
        self.origin.zeroize();
        self.username.zeroize();
        self.password.zeroize();
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordVault {
    credentials: Vec<Credential>,
}

pub struct CredentialView<'a> {
    pub origin: &'a str,
    pub username: &'a str,
    pub password: &'a str,
}

impl PasswordVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, origin: &str, username: &str, password: &str) -> Result<(), VaultError> {
        let origin = normalize_origin(origin)?;
        if username.is_empty() || username.len() > 256 || password.len() > 4096 {
            return Err(VaultError::InvalidData);
        }
        if let Some(credential) = self
            .credentials
            .iter_mut()
            .find(|credential| credential.origin == origin && credential.username == username)
        {
            credential.password.zeroize();
            credential.password = password.to_owned();
        } else {
            self.credentials.push(Credential {
                origin,
                username: username.to_owned(),
                password: password.to_owned(),
            });
        }
        Ok(())
    }

    pub fn remove(&mut self, origin: &str, username: &str) -> Result<bool, VaultError> {
        let origin = normalize_origin(origin)?;
        let previous_len = self.credentials.len();
        self.credentials
            .retain(|credential| credential.origin != origin || credential.username != username);
        Ok(self.credentials.len() != previous_len)
    }

    pub fn credentials(&self) -> impl Iterator<Item = CredentialView<'_>> {
        self.credentials.iter().map(|credential| CredentialView {
            origin: &credential.origin,
            username: &credential.username,
            password: &credential.password,
        })
    }

    pub fn encrypt(&self, passphrase: &str) -> Result<Vec<u8>, VaultError> {
        let plaintext =
            Zeroizing::new(serde_json::to_vec(self).map_err(|_| VaultError::Serialization)?);
        seal_payload(&plaintext, passphrase)
    }

    pub fn decrypt(blob: &[u8], passphrase: &str) -> Result<Self, VaultError> {
        let plaintext = open_payload(blob, passphrase)?;
        let mut vault: Self =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::InvalidData)?;
        for credential in &mut vault.credentials {
            credential.origin = normalize_origin(&credential.origin)?;
            if credential.username.is_empty()
                || credential.username.len() > 256
                || credential.password.len() > 4096
            {
                return Err(VaultError::InvalidData);
            }
        }
        Ok(vault)
    }

    pub fn load(path: &Path, passphrase: &str) -> Result<Self, VaultError> {
        let blob = fs::read(path)?;
        Self::decrypt(&blob, passphrase)
    }

    pub fn save(&self, path: &Path, passphrase: &str) -> Result<(), VaultError> {
        let blob = self.encrypt(passphrase)?;
        write_encrypted_file(path, &blob)
    }
}

fn normalize_origin(input: &str) -> Result<String, VaultError> {
    let url = Url::parse(input).map_err(|_| VaultError::InvalidOrigin)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || url.username() != ""
        || url.password().is_some()
    {
        return Err(VaultError::InvalidOrigin);
    }
    Ok(url.origin().ascii_serialization())
}

pub(crate) fn seal_payload(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, VaultError> {
    seal_payload_with_magic(plaintext, passphrase, MAGIC)
}

pub(crate) fn seal_sync_payload(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, VaultError> {
    seal_payload_with_magic(plaintext, passphrase, SYNC_MAGIC)
}

fn seal_payload_with_magic(
    plaintext: &[u8],
    passphrase: &str,
    magic: &[u8; 8],
) -> Result<Vec<u8>, VaultError> {
    validate_passphrase(passphrase)?;
    let mut salt = [0; SALT_LEN];
    let mut nonce = [0; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut salt)
        .and_then(|_| OsRng.try_fill_bytes(&mut nonce))
        .map_err(|_| VaultError::Encryption)?;
    let key = derive_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| VaultError::Encryption)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: magic,
            },
        )
        .map_err(|_| VaultError::Encryption)?;
    let mut blob = Vec::with_capacity(magic.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
    blob.extend_from_slice(magic);
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

pub(crate) fn open_payload(
    blob: &[u8],
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    open_payload_with_magic(blob, passphrase, MAGIC)
}

pub(crate) fn open_sync_payload(
    blob: &[u8],
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    open_payload_with_magic(blob, passphrase, SYNC_MAGIC)
}

fn open_payload_with_magic(
    blob: &[u8],
    passphrase: &str,
    magic: &[u8; 8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    validate_passphrase(passphrase)?;
    let header_len = magic.len() + SALT_LEN + NONCE_LEN;
    if blob.len() < header_len + MIN_CIPHERTEXT_LEN || !blob.starts_with(magic) {
        return Err(VaultError::InvalidData);
    }
    let salt_start = magic.len();
    let nonce_start = salt_start + SALT_LEN;
    let ciphertext_start = nonce_start + NONCE_LEN;
    let key = derive_key(passphrase, &blob[salt_start..nonce_start])?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| VaultError::InvalidData)?;
    cipher
        .decrypt(
            XNonce::from_slice(&blob[nonce_start..ciphertext_start]),
            Payload {
                msg: &blob[ciphertext_start..],
                aad: magic,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| VaultError::InvalidData)
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let params = Params::new(19 * 1024, 2, 1, Some(KEY_LEN)).map_err(|_| VaultError::Encryption)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0; KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|_| VaultError::Encryption)?;
    Ok(key)
}

fn validate_passphrase(passphrase: &str) -> Result<(), VaultError> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        Err(VaultError::WeakPassphrase)
    } else {
        Ok(())
    }
}

pub(crate) fn write_encrypted_file(path: &Path, blob: &[u8]) -> Result<(), VaultError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(VaultError::InvalidData)?;
    let mut random = [0; 8];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| VaultError::Encryption)?;
    let temporary = parent.join(format!(
        ".{file_name}-{:016x}.tmp",
        u64::from_le_bytes(random)
    ));
    let result = write_atomic(&temporary, path, blob);
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

fn write_atomic(temporary: &PathBuf, path: &Path, blob: &[u8]) -> Result<(), VaultError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(temporary)?;
    file.write_all(blob)?;
    file.sync_all()?;
    fs::rename(temporary, path)?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: &str = "correct horse battery staple";

    #[test]
    fn encrypted_round_trip_normalizes_site_origins() {
        let mut vault = PasswordVault::new();
        vault
            .add("https://example.test/login?next=1", "user", "secret")
            .unwrap();
        let encrypted = vault.encrypt(MASTER).unwrap();
        assert!(!String::from_utf8_lossy(&encrypted).contains("secret"));
        let restored = PasswordVault::decrypt(&encrypted, MASTER).unwrap();
        let credential = restored.credentials().next().unwrap();
        assert_eq!(credential.origin, "https://example.test");
        assert_eq!(credential.password, "secret");
    }

    #[test]
    fn wrong_passphrase_and_tampering_are_rejected() {
        let mut vault = PasswordVault::new();
        vault.add("https://example.test", "user", "secret").unwrap();
        let mut encrypted = vault.encrypt(MASTER).unwrap();
        assert!(PasswordVault::decrypt(&encrypted, "another master passphrase").is_err());
        let last = encrypted.len() - 1;
        encrypted[last] ^= 0x80;
        assert!(PasswordVault::decrypt(&encrypted, MASTER).is_err());
    }

    #[test]
    fn invalid_sites_and_weak_master_passphrases_are_rejected() {
        let mut vault = PasswordVault::new();
        assert!(matches!(
            vault.add("javascript:alert(1)", "user", "secret"),
            Err(VaultError::InvalidOrigin)
        ));
        assert!(matches!(
            vault.encrypt("short"),
            Err(VaultError::WeakPassphrase)
        ));
    }

    #[test]
    fn replacing_and_removing_a_credential_use_its_origin_and_username() {
        let mut vault = PasswordVault::new();
        vault
            .add("https://example.test/a", "user", "first")
            .unwrap();
        vault
            .add("https://example.test/b", "user", "second")
            .unwrap();
        assert_eq!(vault.credentials().count(), 1);
        assert_eq!(vault.credentials().next().unwrap().password, "second");
        assert!(vault.remove("https://example.test", "user").unwrap());
        assert_eq!(vault.credentials().count(), 0);
    }

    #[test]
    fn vault_file_round_trips_with_restrictive_unix_permissions() {
        let mut vault = PasswordVault::new();
        vault.add("https://example.test", "user", "secret").unwrap();
        let mut random = [0; 8];
        OsRng.try_fill_bytes(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!(
            "4waw-vault-test-{}-{:016x}.bin",
            std::process::id(),
            u64::from_le_bytes(random)
        ));
        vault.save(&path, MASTER).unwrap();
        let restored = PasswordVault::load(&path, MASTER).unwrap();
        assert_eq!(restored.credentials().next().unwrap().password, "secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::remove_file(path).unwrap();
    }
}
