use std::{collections::BTreeMap, fs, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::vault::{VaultError, open_sync_payload, seal_sync_payload, write_encrypted_file};

pub const SYNC_SCHEMA_VERSION: u16 = 1;
const MAX_SYNC_RECORDS: usize = 5_000;
const MAX_SYNC_BYTES: usize = 16 * 1024 * 1024;
const MAX_SYNC_RECORD_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncRecordKind {
    Bookmark,
    History,
    OpenTabs,
    Settings,
    PasswordVault,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncRecord {
    pub id: String,
    pub kind: SyncRecordKind,
    pub modified_unix_ms: u64,
    pub deleted: bool,
    pub value: Value,
}

impl Drop for SyncRecord {
    fn drop(&mut self) {
        self.id.zeroize();
        zeroize_json(&mut self.value);
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncBatch {
    pub schema_version: u16,
    pub device_id: String,
    pub records: Vec<SyncRecord>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncDevice {
    pub id: String,
    pub name: String,
    pub last_seen_unix_ms: u64,
    pub revoked_unix_ms: Option<u64>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRegistry {
    devices: BTreeMap<String, SyncDevice>,
}

impl Drop for SyncBatch {
    fn drop(&mut self) {
        self.device_id.zeroize();
    }
}

fn zeroize_json(value: &mut Value) {
    match value {
        Value::String(value) => value.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(zeroize_json),
        Value::Object(values) => values.values_mut().for_each(zeroize_json),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[derive(Debug)]
pub enum SyncError {
    InvalidBatch,
    UnsupportedVersion(u16),
    Encryption(VaultError),
    Io(std::io::Error),
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidBatch => formatter.write_str("sync batch is invalid"),
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported sync schema version: {version}")
            }
            Self::Encryption(error) => write!(formatter, "sync encryption failed: {error}"),
            Self::Io(error) => write!(formatter, "sync file operation failed: {error}"),
        }
    }
}

impl std::error::Error for SyncError {}

impl From<VaultError> for SyncError {
    fn from(error: VaultError) -> Self {
        Self::Encryption(error)
    }
}

impl SyncBatch {
    pub fn new(device_id: impl Into<String>, records: Vec<SyncRecord>) -> Result<Self, SyncError> {
        let batch = Self {
            schema_version: SYNC_SCHEMA_VERSION,
            device_id: device_id.into(),
            records,
        };
        batch.validate()?;
        Ok(batch)
    }

    pub fn seal(&self, sync_secret: &str) -> Result<Vec<u8>, SyncError> {
        self.validate()?;
        let plaintext =
            Zeroizing::new(serde_json::to_vec(self).map_err(|_| SyncError::InvalidBatch)?);
        if plaintext.len() > MAX_SYNC_BYTES {
            return Err(SyncError::InvalidBatch);
        }
        seal_sync_payload(&plaintext, sync_secret).map_err(Into::into)
    }

    pub fn open(envelope: &[u8], sync_secret: &str) -> Result<Self, SyncError> {
        if envelope.len() > MAX_SYNC_BYTES + 64 {
            return Err(SyncError::InvalidBatch);
        }
        let plaintext = open_sync_payload(envelope, sync_secret)?;
        if plaintext.len() > MAX_SYNC_BYTES {
            return Err(SyncError::InvalidBatch);
        }
        let batch: Self =
            serde_json::from_slice(&plaintext).map_err(|_| SyncError::InvalidBatch)?;
        batch.validate()?;
        Ok(batch)
    }

    pub fn export_to_file(&self, path: &Path, sync_secret: &str) -> Result<(), SyncError> {
        let envelope = self.seal(sync_secret)?;
        write_encrypted_file(path, &envelope).map_err(|error| match error {
            VaultError::Io(error) => SyncError::Io(error),
            error => SyncError::Encryption(error),
        })
    }

    pub fn import_from_file(path: &Path, sync_secret: &str) -> Result<Self, SyncError> {
        let envelope = fs::read(path).map_err(SyncError::Io)?;
        Self::open(&envelope, sync_secret)
    }

    fn validate(&self) -> Result<(), SyncError> {
        if self.schema_version != SYNC_SCHEMA_VERSION {
            return Err(SyncError::UnsupportedVersion(self.schema_version));
        }
        if self.device_id.is_empty()
            || self.device_id.len() > 128
            || self.records.len() > MAX_SYNC_RECORDS
        {
            return Err(SyncError::InvalidBatch);
        }
        let mut estimated_bytes = self.device_id.len();
        for record in &self.records {
            if record.id.is_empty() || record.id.len() > 512 {
                return Err(SyncError::InvalidBatch);
            }
            let value = serde_json::to_vec(&record.value).map_err(|_| SyncError::InvalidBatch)?;
            if value.len() > MAX_SYNC_RECORD_BYTES {
                return Err(SyncError::InvalidBatch);
            }
            estimated_bytes = estimated_bytes
                .checked_add(record.id.len())
                .and_then(|size| size.checked_add(value.len() + 128))
                .ok_or(SyncError::InvalidBatch)?;
            if estimated_bytes > MAX_SYNC_BYTES {
                return Err(SyncError::InvalidBatch);
            }
        }
        Ok(())
    }
}

impl DeviceRegistry {
    pub fn register(
        &mut self,
        id: &str,
        name: &str,
        last_seen_unix_ms: u64,
    ) -> Result<(), SyncError> {
        if id.is_empty()
            || id.len() > 128
            || name.trim().is_empty()
            || name.len() > 128
            || (self.devices.len() >= 1_000 && !self.devices.contains_key(id))
        {
            return Err(SyncError::InvalidBatch);
        }
        if self
            .devices
            .get(id)
            .is_some_and(|device| device.revoked_unix_ms.is_some())
        {
            return Err(SyncError::InvalidBatch);
        }
        self.devices.insert(
            id.to_owned(),
            SyncDevice {
                id: id.into(),
                name: name.trim().to_owned(),
                last_seen_unix_ms,
                revoked_unix_ms: None,
            },
        );
        Ok(())
    }

    pub fn revoke(&mut self, id: &str, revoked_unix_ms: u64) -> bool {
        let Some(device) = self.devices.get_mut(id) else {
            return false;
        };
        if device.revoked_unix_ms.is_some() {
            return false;
        }
        device.revoked_unix_ms = Some(revoked_unix_ms);
        true
    }

    pub fn active_devices(&self) -> impl Iterator<Item = &SyncDevice> {
        self.devices
            .values()
            .filter(|device| device.revoked_unix_ms.is_none())
    }
}

pub fn merge_records(left: &[SyncRecord], right: &[SyncRecord]) -> Vec<SyncRecord> {
    let mut merged = BTreeMap::<String, SyncRecord>::new();
    for candidate in left.iter().chain(right) {
        merged
            .entry(candidate.id.clone())
            .and_modify(|current| {
                if record_precedes(current, candidate) {
                    *current = candidate.clone();
                }
            })
            .or_insert_with(|| candidate.clone());
    }
    merged.into_values().collect()
}

fn record_precedes(current: &SyncRecord, candidate: &SyncRecord) -> bool {
    if candidate.modified_unix_ms != current.modified_unix_ms {
        return candidate.modified_unix_ms > current.modified_unix_ms;
    }
    if candidate.deleted != current.deleted {
        return candidate.deleted;
    }
    serde_json::to_vec(&candidate.value).expect("JSON values always serialize")
        > serde_json::to_vec(&current.value).expect("JSON values always serialize")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::PasswordVault;

    const SECRET: &str = "correct horse battery staple";

    fn record(id: &str, timestamp: u64, deleted: bool, value: &str) -> SyncRecord {
        SyncRecord {
            id: id.into(),
            kind: SyncRecordKind::Bookmark,
            modified_unix_ms: timestamp,
            deleted,
            value: Value::String(value.into()),
        }
    }

    #[test]
    fn encrypted_batch_round_trips_without_exposing_record_content() {
        let batch = SyncBatch::new(
            "device-1",
            vec![record(
                "password:example",
                100,
                false,
                "highly sensitive credential",
            )],
        )
        .unwrap();
        let sealed = batch.seal(SECRET).unwrap();
        assert!(!String::from_utf8_lossy(&sealed).contains("highly sensitive credential"));
        assert!(SyncBatch::open(&sealed, SECRET).unwrap() == batch);
        assert!(SyncBatch::open(&sealed, "wrong secret entirely").is_err());
        assert!(SyncBatch::open(&PasswordVault::new().encrypt(SECRET).unwrap(), SECRET).is_err());
    }

    #[test]
    fn merge_is_deterministic_and_deletions_win_timestamp_ties() {
        let older = record("bookmark-1", 10, false, "old");
        let deletion = record("bookmark-1", 11, true, "");
        assert!(
            merge_records(
                std::slice::from_ref(&older),
                std::slice::from_ref(&deletion)
            ) == vec![deletion.clone()]
        );
        let left = record("bookmark-2", 12, false, "alpha");
        let right = record("bookmark-2", 12, false, "zeta");
        assert!(
            merge_records(std::slice::from_ref(&left), std::slice::from_ref(&right))
                == vec![right.clone()]
        );
        assert!(
            merge_records(std::slice::from_ref(&right), std::slice::from_ref(&left)) == vec![right]
        );
    }

    #[test]
    fn invalid_or_future_schema_batches_are_rejected() {
        assert!(matches!(
            SyncBatch::new("", vec![]),
            Err(SyncError::InvalidBatch)
        ));
        let mut batch = SyncBatch::new("device", vec![]).unwrap();
        batch.schema_version += 1;
        assert!(matches!(
            batch.seal(SECRET),
            Err(SyncError::UnsupportedVersion(_))
        ));
    }

    #[test]
    fn encrypted_file_export_import_and_purpose_separation() {
        let batch =
            SyncBatch::new("device-1", vec![record("bookmark-1", 1, false, "example")]).unwrap();
        let mut random = [0; 8];
        rand::RngCore::try_fill_bytes(&mut rand::rngs::OsRng, &mut random).unwrap();
        let path = std::env::temp_dir().join(format!(
            "4waw-sync-test-{}-{:016x}.bin",
            std::process::id(),
            u64::from_le_bytes(random)
        ));
        batch.export_to_file(&path, SECRET).unwrap();
        let imported = SyncBatch::import_from_file(&path, SECRET).unwrap();
        assert!(imported == batch);
        assert!(SyncBatch::open(&PasswordVault::new().encrypt(SECRET).unwrap(), SECRET).is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn revoked_devices_cannot_be_reactivated() {
        let mut devices = DeviceRegistry::default();
        devices.register("phone-1", "Phone", 10).unwrap();
        assert_eq!(devices.active_devices().count(), 1);
        assert!(devices.revoke("phone-1", 20));
        assert_eq!(devices.active_devices().count(), 0);
        assert!(devices.register("phone-1", "Phone", 30).is_err());
        assert!(!devices.revoke("unknown", 30));
    }
}
