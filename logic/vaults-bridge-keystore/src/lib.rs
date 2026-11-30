// SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Encrypted-at-rest credential storage.
//!
//! Layout: a single JSON blob containing a vector of records, sealed with
//! AES-256-GCM under a key derived via HKDF-SHA256 from a master secret. On
//! Prime that master is `security.app_seed()`; in tests and the simulator it
//! is supplied directly.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use uuid::Uuid;
use vaults_bridge_core::{
    record::ReleaseEvent,
    store::{CredentialMatch, CredentialSummary, ExistingCredential, StoreError},
    CredentialRecord, CredentialStore,
};
use zeroize::Zeroize;

const KEY_INFO: &[u8] = b"vaults-bridge keystore v1";
const BACKUP_MAGIC: &str = "vaults-bridge-backup";
const BACKUP_VERSION: u8 = 1;
const BACKUP_KDF_ITERATIONS: u32 = 200_000;
const BACKUP_SALT_BYTES: usize = 16;
const FIRST_AUTOMATIC_COLOR: i32 = 5;
const CARD_COLOR_COUNT: i32 = 9;

type HmacSha256 = Hmac<Sha256>;

#[derive(Serialize, Deserialize)]
struct BackupFile {
    magic: String,
    version: u8,
    kdf: String,
    iterations: u32,
    salt_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
}

/// One credential coming in from a bulk-import parser. We avoid taking
/// `vaults_bridge_import::ImportedRecord` directly here so the keystore
/// crate doesn't depend on the import crate.
pub struct ImportItem {
    pub origin: String,
    pub username: String,
    pub password: String,
    pub label: String,
    pub notes: String,
}

/// What to do when an incoming record matches an existing one on
/// `(origin, username)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportPolicy {
    /// Default: leave the existing record alone, drop the import.
    Skip,
    /// Overwrite password, label, notes on the matching record. Restores
    /// archived records to the live list.
    Replace,
    /// Insert the import alongside the existing record. The label is
    /// suffixed with " (imported)" so the user can disambiguate.
    KeepBoth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportSummary {
    pub imported: usize,
    pub skipped: usize,
    pub replaced: usize,
}

#[derive(Debug, Error)]
pub enum KeystoreError {
    #[error("seal failed")]
    SealFailed,
    #[error("open failed (wrong master or corrupt blob)")]
    OpenFailed,
    #[error("not found")]
    NotFound,
    #[error("not archived (delete only allowed on archived)")]
    NotArchived,
    #[error("backup passphrase is required")]
    BackupPassphraseRequired,
    #[error("backup format is not supported")]
    BackupUnsupported,
    #[error("backup is malformed")]
    BackupMalformed,
    #[error("serde: {0}")]
    Serde(#[from] serde_json::Error),
}

pub struct Keystore {
    records: Vec<CredentialRecord>,
    key: [u8; 32],
}

impl Keystore {
    pub fn new(master: &[u8]) -> Self {
        Self {
            records: Vec::new(),
            key: derive_key(master),
        }
    }

    pub fn open(master: &[u8], sealed: &[u8]) -> Result<Self, KeystoreError> {
        let key = derive_key(master);
        let raw = unseal(&key, sealed)?;
        let records: Vec<CredentialRecord> = serde_json::from_slice(&raw)?;
        Ok(Self { records, key })
    }

    pub fn seal(&self) -> Result<Vec<u8>, KeystoreError> {
        let raw = serde_json::to_vec(&self.records)?;
        seal(&self.key, &raw)
    }

    /// Export a portable encrypted backup. The backup is encrypted with a
    /// passphrase-derived key, not the device seed, so it can be restored
    /// onto replacement hardware if the user kept the passphrase.
    pub fn export_backup(&self, passphrase: &[u8]) -> Result<Vec<u8>, KeystoreError> {
        if passphrase.is_empty() {
            return Err(KeystoreError::BackupPassphraseRequired);
        }
        let raw = serde_json::to_vec(&self.records)?;
        let mut salt = [0u8; BACKUP_SALT_BYTES];
        OsRng.fill_bytes(&mut salt);
        let key = derive_backup_key(passphrase, &salt, BACKUP_KDF_ITERATIONS)?;
        let sealed = seal(&key, &raw)?;
        let (nonce, ciphertext) = sealed.split_at(12);
        let backup = BackupFile {
            magic: BACKUP_MAGIC.to_string(),
            version: BACKUP_VERSION,
            kdf: "pbkdf2-hmac-sha256".to_string(),
            iterations: BACKUP_KDF_ITERATIONS,
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce),
            ciphertext_hex: hex::encode(ciphertext),
        };
        serde_json::to_vec(&backup).map_err(KeystoreError::from)
    }

    /// Restore a portable backup into a new keystore under this device's
    /// master secret.
    pub fn open_backup(
        master: &[u8],
        passphrase: &[u8],
        backup: &[u8],
    ) -> Result<Self, KeystoreError> {
        let records = Self::records_from_backup(passphrase, backup)?;
        Ok(Self {
            records,
            key: derive_key(master),
        })
    }

    /// Decrypt a portable backup into credential records. The caller can then
    /// either inspect the count before restore or install the records into an
    /// already-open keystore, preserving that keystore's current device key.
    pub fn records_from_backup(
        passphrase: &[u8],
        backup: &[u8],
    ) -> Result<Vec<CredentialRecord>, KeystoreError> {
        if passphrase.is_empty() {
            return Err(KeystoreError::BackupPassphraseRequired);
        }
        let file: BackupFile = serde_json::from_slice(backup)?;
        if file.magic != BACKUP_MAGIC
            || file.version != BACKUP_VERSION
            || file.kdf != "pbkdf2-hmac-sha256"
            || file.iterations != BACKUP_KDF_ITERATIONS
        {
            return Err(KeystoreError::BackupUnsupported);
        }
        let salt = hex::decode(file.salt_hex).map_err(|_| KeystoreError::BackupMalformed)?;
        if salt.len() != BACKUP_SALT_BYTES {
            return Err(KeystoreError::BackupMalformed);
        }
        let nonce = hex::decode(file.nonce_hex).map_err(|_| KeystoreError::BackupMalformed)?;
        if nonce.len() != 12 {
            return Err(KeystoreError::BackupMalformed);
        }
        let ciphertext =
            hex::decode(file.ciphertext_hex).map_err(|_| KeystoreError::BackupMalformed)?;
        let key = derive_backup_key(passphrase, &salt, file.iterations)?;
        let mut sealed = Vec::with_capacity(nonce.len() + ciphertext.len());
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ciphertext);
        let raw = unseal(&key, &sealed)?;
        let mut records: Vec<CredentialRecord> = serde_json::from_slice(&raw)?;
        // A backup file is not this device's own recorder: hold the release
        // history it carries to the same cap and text limits.
        for record in &mut records {
            record.sanitize_release_history();
        }
        Ok(records)
    }

    /// Replace all records in this open keystore. The encryption key stays the
    /// current device key, so the next `seal()` writes a device-bound vault.
    pub fn replace_records(&mut self, records: Vec<CredentialRecord>) {
        self.records = records;
    }

    /// Merge native backup records into this open keystore with the same
    /// conflict choices used by CSV import, but preserving native metadata
    /// (notes, colors, archive state, timestamps) from the backup records.
    pub fn restore_many(
        &mut self,
        records: Vec<CredentialRecord>,
        policy: ImportPolicy,
    ) -> ImportSummary {
        let mut imported = 0usize;
        let mut skipped = 0usize;
        let mut replaced = 0usize;

        for mut incoming in records {
            let pos = self
                .records
                .iter()
                .position(|r| r.origin == incoming.origin && r.username == incoming.username);
            match (pos, policy) {
                (Some(_), ImportPolicy::Skip) => {
                    skipped += 1;
                }
                (Some(idx), ImportPolicy::Replace) => {
                    // Keep the existing row id stable for the UI, but restore
                    // all user-facing/native fields from the backup.
                    incoming.id = self.records[idx].id;
                    self.records[idx] = incoming;
                    replaced += 1;
                }
                (Some(_), ImportPolicy::KeepBoth) => {
                    incoming.id = self.unique_record_id(incoming.id);
                    incoming.label = restored_label(&incoming.label);
                    self.records.push(incoming);
                    imported += 1;
                }
                (None, _) => {
                    incoming.id = self.unique_record_id(incoming.id);
                    self.records.push(incoming);
                    imported += 1;
                }
            }
        }

        ImportSummary {
            imported,
            skipped,
            replaced,
        }
    }

    pub fn records(&self) -> &[CredentialRecord] {
        &self.records
    }

    /// Clone the in-memory records so a caller can roll back a batch
    /// mutation if the subsequent encrypted persistence write fails.
    pub fn snapshot(&self) -> Vec<CredentialRecord> {
        self.records.clone()
    }

    pub fn restore_snapshot(&mut self, records: Vec<CredentialRecord>) {
        self.records = records;
    }

    /// Colour to preselect or assign for the next newly-created credential.
    pub fn next_automatic_color(&self) -> i32 {
        (FIRST_AUTOMATIC_COLOR + self.records.len() as i32) % CARD_COLOR_COUNT
    }

    pub fn add(&mut self, r: CredentialRecord) {
        self.records.push(r);
    }

    pub fn get(&self, id: Uuid) -> Option<&CredentialRecord> {
        self.records.iter().find(|r| r.id == id)
    }

    /// Update label, color, username, password (origin and id stay).
    pub fn edit(
        &mut self,
        id: Uuid,
        label: String,
        color: i32,
        username: String,
        password: String,
    ) -> Result<(), KeystoreError> {
        let rec = self
            .records
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or(KeystoreError::NotFound)?;
        rec.label = label;
        rec.color = color;
        rec.username = username;
        rec.password = password;
        Ok(())
    }

    pub fn set_archived(&mut self, id: Uuid, archived: bool) -> Result<(), KeystoreError> {
        let rec = self
            .records
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or(KeystoreError::NotFound)?;
        rec.archived = archived;
        Ok(())
    }

    pub fn set_color(&mut self, id: Uuid, color: i32) -> Result<(), KeystoreError> {
        let rec = self
            .records
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or(KeystoreError::NotFound)?;
        rec.color = color;
        Ok(())
    }

    /// Bulk-insert imported credentials with a user-selected conflict
    /// policy. Returns per-bucket counts. One persist call upstream
    /// covers the whole batch — callers must trigger their `on_write`
    /// after this returns.
    pub fn import_many(&mut self, items: Vec<ImportItem>, policy: ImportPolicy) -> ImportSummary {
        let mut imported = 0usize;
        let mut skipped = 0usize;
        let mut replaced = 0usize;
        for item in items {
            let pos = self
                .records
                .iter()
                .position(|r| r.origin == item.origin && r.username == item.username);
            match (pos, policy) {
                (Some(_), ImportPolicy::Skip) => {
                    skipped += 1;
                }
                (Some(idx), ImportPolicy::Replace) => {
                    let rec = &mut self.records[idx];
                    rec.password = item.password;
                    if !item.label.is_empty() {
                        rec.label = item.label;
                    }
                    if !item.notes.is_empty() {
                        rec.notes = Some(item.notes);
                    }
                    rec.archived = false;
                    replaced += 1;
                }
                (Some(_), ImportPolicy::KeepBoth) => {
                    let mut rec = CredentialRecord::new(item.origin, item.username, item.password);
                    rec.color = self.next_automatic_color();
                    rec.label = if item.label.is_empty() {
                        String::from("(imported)")
                    } else {
                        format!("{} (imported)", item.label)
                    };
                    if !item.notes.is_empty() {
                        rec.notes = Some(item.notes);
                    }
                    self.records.push(rec);
                    imported += 1;
                }
                (None, _) => {
                    let mut rec = CredentialRecord::new(item.origin, item.username, item.password);
                    rec.color = self.next_automatic_color();
                    rec.label = item.label;
                    if !item.notes.is_empty() {
                        rec.notes = Some(item.notes);
                    }
                    self.records.push(rec);
                    imported += 1;
                }
            }
        }
        ImportSummary {
            imported,
            skipped,
            replaced,
        }
    }

    /// Permanent delete; only allowed on archived records.
    pub fn delete_forever(&mut self, id: Uuid) -> Result<(), KeystoreError> {
        let pos = self
            .records
            .iter()
            .position(|r| r.id == id)
            .ok_or(KeystoreError::NotFound)?;
        if !self.records[pos].archived {
            return Err(KeystoreError::NotArchived);
        }
        self.records.remove(pos);
        Ok(())
    }

    pub fn live_count(&self) -> usize {
        self.records.iter().filter(|r| !r.archived).count()
    }

    pub fn archived_count(&self) -> usize {
        self.records.iter().filter(|r| r.archived).count()
    }

    /// Records by origin, including archived (for UI display).
    pub fn find_by_origin_records(&self, origin: &str) -> Vec<&CredentialRecord> {
        self.records.iter().filter(|r| r.origin == origin).collect()
    }

    fn unique_record_id(&self, preferred: Uuid) -> Uuid {
        if !self.records.iter().any(|r| r.id == preferred) {
            return preferred;
        }
        loop {
            let id = Uuid::new_v4();
            if !self.records.iter().any(|r| r.id == id) {
                return id;
            }
        }
    }
}

impl CredentialStore for Keystore {
    type Snapshot = Vec<CredentialRecord>;

    fn list_origins(&self) -> Vec<String> {
        // Engine path: only LIVE credentials are exposed to the host.
        let mut s: Vec<String> = self
            .records
            .iter()
            .filter(|r| !r.archived)
            .map(|r| r.origin.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        s.sort();
        s
    }

    fn list_credentials_for_origin(&self, origin: &str) -> Vec<CredentialSummary> {
        self.records
            .iter()
            .filter(|r| !r.archived && r.origin == origin)
            .map(|r| CredentialSummary {
                username: r.username.clone(),
                label: r.label.clone(),
                last_used_at: r.last_used_at,
            })
            .collect()
    }

    fn find_by_origin(&self, origin: &str) -> Vec<CredentialMatch> {
        // Fill path is exact-origin for public release: subdomains are
        // separate sites unless the user stores a credential for each one.
        self.records
            .iter()
            .filter(|r| !r.archived && r.origin == origin)
            .map(|r| CredentialMatch {
                username: r.username.clone(),
                password: r.password.clone(),
            })
            .collect()
    }

    fn snapshot(&self) -> Self::Snapshot {
        self.snapshot()
    }

    fn restore_snapshot(&mut self, snapshot: Self::Snapshot) {
        self.restore_snapshot(snapshot);
    }

    fn probe(&self, origin: &str, username: &str) -> ExistingCredential {
        match self
            .records
            .iter()
            .find(|r| r.origin == origin && r.username == username)
        {
            None => ExistingCredential::None,
            Some(r) if r.archived => ExistingCredential::Archived,
            Some(_) => ExistingCredential::Live,
        }
    }

    fn upsert(
        &mut self,
        origin: String,
        username: String,
        password: String,
        label: Option<String>,
    ) -> Result<(), StoreError> {
        // If a record matches (origin, username) regardless of archived state,
        // update it in place and clear archived. Otherwise add a new record.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Some(rec) = self
            .records
            .iter_mut()
            .find(|r| r.origin == origin && r.username == username)
        {
            rec.password = password;
            if let Some(l) = label {
                rec.label = l;
            }
            rec.archived = false;
            rec.last_used_at = now;
            return Ok(());
        }
        let mut rec = CredentialRecord::new(origin, username, password);
        rec.color = self.next_automatic_color();
        if let Some(l) = label {
            rec.label = l;
        }
        rec.last_used_at = now;
        self.records.push(rec);
        Ok(())
    }

    fn record_release(
        &mut self,
        origin: &str,
        username: &str,
        event: ReleaseEvent,
    ) -> Result<(), StoreError> {
        if let Some(rec) = self
            .records
            .iter_mut()
            .find(|r| !r.archived && r.origin == origin && r.username == username)
        {
            rec.push_release(event);
        }
        Ok(())
    }
}

impl Drop for Keystore {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

fn derive_key(master: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, master);
    let mut out = [0u8; 32];
    hk.expand(KEY_INFO, &mut out)
        .expect("32 bytes within HKDF output limit");
    out
}

fn derive_backup_key(
    passphrase: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<[u8; 32], KeystoreError> {
    if iterations == 0 {
        return Err(KeystoreError::BackupMalformed);
    }
    let mut u = hmac_sha256(passphrase, &[salt, &[0, 0, 0, 1]].concat())?;
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(passphrase, &u)?;
        for (dst, src) in out.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    Ok(out)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], KeystoreError> {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(key).map_err(|_| KeystoreError::BackupMalformed)?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn restored_label(label: &str) -> String {
    if label.is_empty() {
        String::from("(restored)")
    } else {
        format!("{label} (restored)")
    }
}

fn seal(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .map_err(|_| KeystoreError::SealFailed)?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn unseal(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    if blob.len() < 12 + 16 {
        return Err(KeystoreError::OpenFailed);
    }
    let (nonce, ct) = blob.split_at(12);
    let cipher = Aes256Gcm::new(key.into());
    cipher
        .decrypt(Nonce::from_slice(nonce), ct)
        .map_err(|_| KeystoreError::OpenFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaults_bridge_core::record::MAX_RELEASE_HISTORY;

    #[test]
    fn automatic_colors_start_at_teal_and_cycle_through_picker_order() {
        let mut ks = Keystore::new(b"test-master");
        let expected = [5, 6, 7, 8, 0, 1, 2, 3, 4, 5];

        for (index, expected_color) in expected.into_iter().enumerate() {
            assert_eq!(ks.next_automatic_color(), expected_color);
            let mut record = CredentialRecord::new(
                format!("https://{index}.example"),
                format!("user-{index}"),
                "password".into(),
            );
            record.color = ks.next_automatic_color();
            ks.add(record);
        }

        let colors: Vec<i32> = ks.records().iter().map(|record| record.color).collect();
        assert_eq!(colors, expected);
    }

    #[test]
    fn imported_and_browser_saved_records_advance_automatic_colors() {
        let mut ks = Keystore::new(b"test-master");
        let items = vec![
            ImportItem {
                origin: "https://first.example".into(),
                username: "first".into(),
                password: "password".into(),
                label: "First".into(),
                notes: String::new(),
            },
            ImportItem {
                origin: "https://second.example".into(),
                username: "second".into(),
                password: "password".into(),
                label: "Second".into(),
                notes: String::new(),
            },
        ];

        let summary = ks.import_many(items, ImportPolicy::Skip);
        assert_eq!(summary.imported, 2);
        assert_eq!(ks.records()[0].color, 5);
        assert_eq!(ks.records()[1].color, 6);

        CredentialStore::upsert(
            &mut ks,
            "https://third.example".into(),
            "third".into(),
            "password".into(),
            Some("Third".into()),
        )
        .unwrap();
        assert_eq!(ks.records()[2].color, 7);

        CredentialStore::upsert(
            &mut ks,
            "https://third.example".into(),
            "third".into(),
            "updated".into(),
            None,
        )
        .unwrap();
        assert_eq!(ks.records()[2].color, 7);
    }

    #[test]
    fn round_trip_records_through_seal_open() {
        let master = b"test-master-secret-32-bytes-long_";
        let mut ks = Keystore::new(master);
        ks.add(CredentialRecord::new(
            "https://github.com".into(),
            "qna".into(),
            "hunter2".into(),
        ));
        ks.add(CredentialRecord::new(
            "https://example.com".into(),
            "alice".into(),
            "p4ssw0rd".into(),
        ));
        let blob = ks.seal().unwrap();
        let ks2 = Keystore::open(master, &blob).unwrap();
        assert_eq!(ks2.records().len(), 2);
        assert_eq!(ks2.find_by_origin_records("https://github.com").len(), 1);
        let origins = ks2.list_origins();
        assert!(origins.contains(&"https://github.com".to_string()));
        assert_eq!(ks2.find_by_origin("https://github.com").len(), 1);
    }

    #[test]
    fn fill_matches_exact_origin_only() {
        let mut ks = Keystore::new(b"test-master-secret-32-bytes-long_");
        ks.add(CredentialRecord::new(
            "https://github.com".into(),
            "qna".into(),
            "hunter2".into(),
        ));

        assert_eq!(ks.find_by_origin("https://github.com").len(), 1);
        assert_eq!(ks.find_by_origin("https://gist.github.com").len(), 0);
        assert_eq!(
            ks.find_by_origin("https://api.deeply.nested.github.com")
                .len(),
            0
        );

        // Different registrable domain -> no match.
        assert_eq!(ks.find_by_origin("https://example.com").len(), 0);
        // Suffix-injection attack -> no match.
        assert_eq!(
            ks.find_by_origin("https://attacker.github.com.evil.com")
                .len(),
            0
        );
        // Scheme mismatch -> no match.
        assert_eq!(ks.find_by_origin("http://github.com").len(), 0);
    }

    #[test]
    fn fill_keeps_port_distinction_for_ip_and_localhost() {
        let mut ks = Keystore::new(b"test-master-secret-32-bytes-long_");
        ks.add(CredentialRecord::new(
            "http://127.0.0.1:8000".into(),
            "qna".into(),
            "p".into(),
        ));
        ks.add(CredentialRecord::new(
            "http://localhost:3000".into(),
            "qna".into(),
            "p".into(),
        ));

        assert_eq!(ks.find_by_origin("http://127.0.0.1:8000").len(), 1);
        assert_eq!(ks.find_by_origin("http://127.0.0.1:9000").len(), 0);
        assert_eq!(ks.find_by_origin("http://localhost:3000").len(), 1);
        assert_eq!(ks.find_by_origin("http://localhost:4000").len(), 0);
    }

    #[test]
    fn archived_credentials_are_hidden_from_engine_lookup() {
        let master = b"test-master-32-bytes-deterministic-";
        let mut ks = Keystore::new(master);
        let r = CredentialRecord::new("https://x".into(), "u".into(), "p".into());
        let id = r.id;
        ks.add(r);
        ks.set_archived(id, true).unwrap();

        // Engine path filters archived
        assert_eq!(ks.list_origins().len(), 0);
        assert_eq!(ks.find_by_origin("https://x").len(), 0);

        // UI path still sees them
        assert_eq!(ks.find_by_origin_records("https://x").len(), 1);
        assert_eq!(ks.archived_count(), 1);
        assert_eq!(ks.live_count(), 0);
    }

    #[test]
    fn delete_forever_only_works_on_archived() {
        let mut ks = Keystore::new(b"k");
        let r = CredentialRecord::new("https://x".into(), "u".into(), "p".into());
        let id = r.id;
        ks.add(r);
        assert!(matches!(
            ks.delete_forever(id),
            Err(KeystoreError::NotArchived)
        ));
        ks.set_archived(id, true).unwrap();
        ks.delete_forever(id).unwrap();
        assert!(ks.records().is_empty());
    }

    #[test]
    fn wrong_master_fails_to_open() {
        let mut ks = Keystore::new(b"correct-master");
        ks.add(CredentialRecord::new(
            "https://x".into(),
            "u".into(),
            "p".into(),
        ));
        let blob = ks.seal().unwrap();
        assert!(Keystore::open(b"wrong-master", &blob).is_err());
    }

    #[test]
    fn backup_round_trips_to_new_master() {
        let mut ks = Keystore::new(b"old-master");
        ks.add(CredentialRecord::new(
            "https://example.com".into(),
            "alice".into(),
            "p4ss".into(),
        ));

        let backup = ks.export_backup(b"correct horse battery staple").unwrap();
        let restored =
            Keystore::open_backup(b"new-master", b"correct horse battery staple", &backup).unwrap();

        assert_eq!(restored.records().len(), 1);
        assert_eq!(restored.find_by_origin("https://example.com").len(), 1);
        let resealed = restored.seal().unwrap();
        assert!(Keystore::open(b"new-master", &resealed).is_ok());
        assert!(Keystore::open(b"old-master", &resealed).is_err());
    }

    #[test]
    fn backup_rejects_wrong_passphrase() {
        let mut ks = Keystore::new(b"old-master");
        ks.add(CredentialRecord::new(
            "https://example.com".into(),
            "alice".into(),
            "p4ss".into(),
        ));

        let backup = ks.export_backup(b"right").unwrap();
        assert!(Keystore::open_backup(b"new-master", b"wrong", &backup).is_err());
    }

    #[test]
    fn backup_records_can_replace_existing_keystore() {
        let mut original = Keystore::new(b"old-master");
        original.add(CredentialRecord::new(
            "https://example.com".into(),
            "alice".into(),
            "p4ss".into(),
        ));
        let backup = original.export_backup(b"passphrase").unwrap();

        let mut current = Keystore::new(b"current-master");
        current.add(CredentialRecord::new(
            "https://old.example".into(),
            "bob".into(),
            "old".into(),
        ));
        let records = Keystore::records_from_backup(b"passphrase", &backup).unwrap();
        current.replace_records(records);

        assert_eq!(current.records().len(), 1);
        assert_eq!(current.find_by_origin("https://example.com").len(), 1);
        let resealed = current.seal().unwrap();
        assert!(Keystore::open(b"current-master", &resealed).is_ok());
        assert!(Keystore::open(b"old-master", &resealed).is_err());
    }

    #[test]
    fn restore_many_skips_replaces_or_keeps_conflicts() {
        let mut existing = CredentialRecord::new(
            "https://example.com".into(),
            "alice".into(),
            "old-password".into(),
        );
        existing.label = "Existing".into();
        let existing_id = existing.id;

        let mut restored = CredentialRecord::new(
            "https://example.com".into(),
            "alice".into(),
            "restored-password".into(),
        );
        restored.label = "Backup".into();
        restored.color = 4;
        restored.archived = true;
        restored.notes = Some("native metadata".into());
        restored.created_at = 123;
        restored.last_used_at = 456;

        let mut skipped = Keystore::new(b"current-master");
        skipped.add(existing.clone());
        let summary = skipped.restore_many(vec![restored.clone()], ImportPolicy::Skip);
        assert_eq!(summary.skipped, 1);
        assert_eq!(skipped.records().len(), 1);
        assert_eq!(skipped.records()[0].password, "old-password");

        let mut replaced = Keystore::new(b"current-master");
        replaced.add(existing.clone());
        let summary = replaced.restore_many(vec![restored.clone()], ImportPolicy::Replace);
        assert_eq!(summary.replaced, 1);
        assert_eq!(replaced.records().len(), 1);
        assert_eq!(replaced.records()[0].id, existing_id);
        assert_eq!(replaced.records()[0].password, "restored-password");
        assert_eq!(replaced.records()[0].label, "Backup");
        assert_eq!(replaced.records()[0].color, 4);
        assert!(replaced.records()[0].archived);
        assert_eq!(
            replaced.records()[0].notes.as_deref(),
            Some("native metadata")
        );
        assert_eq!(replaced.records()[0].created_at, 123);
        assert_eq!(replaced.records()[0].last_used_at, 456);

        let mut kept = Keystore::new(b"current-master");
        kept.add(existing);
        let summary = kept.restore_many(vec![restored], ImportPolicy::KeepBoth);
        assert_eq!(summary.imported, 1);
        assert_eq!(kept.records().len(), 2);
        assert_eq!(kept.records()[0].password, "old-password");
        assert_eq!(kept.records()[1].password, "restored-password");
        assert_eq!(kept.records()[1].label, "Backup (restored)");
        assert_ne!(kept.records()[0].id, kept.records()[1].id);
    }

    fn ev(surface: &str, peer: &str, at: u64) -> ReleaseEvent {
        ReleaseEvent {
            surface: surface.into(),
            peer_name: peer.into(),
            peer_qid: "abc".into(),
            released_at: at,
        }
    }

    fn keystore_with_one() -> Keystore {
        let mut ks = Keystore::new(b"test-master");
        ks.add(CredentialRecord::new(
            "https://example.com".into(),
            "alice".into(),
            "secret".into(),
        ));
        ks
    }

    #[test]
    fn record_release_appends_caps_and_survives_seal() {
        let mut ks = keystore_with_one();
        for i in 0..(MAX_RELEASE_HISTORY + 3) {
            ks.record_release(
                "https://example.com",
                "alice",
                ev("Chrome extension", "Grok Bot", 1_000 + i as u64),
            )
            .unwrap();
        }
        let rec = &ks.records()[0];
        assert_eq!(rec.release_history.len(), MAX_RELEASE_HISTORY);
        assert_eq!(rec.release_history[0].released_at, 1_003);
        assert_eq!(rec.last_used_at, 1_000 + (MAX_RELEASE_HISTORY + 2) as u64);
        let blob = ks.seal().unwrap();
        let opened = Keystore::open(b"test-master", &blob).unwrap();
        assert_eq!(
            opened.records()[0].release_history.len(),
            MAX_RELEASE_HISTORY
        );
        assert_eq!(opened.records()[0].release_history[0].peer_name, "Grok Bot");
        // password must still be present and is not part of history
        assert_eq!(opened.records()[0].password, "secret");
    }

    #[test]
    fn vault_sealed_before_release_history_existed_opens_and_then_records() {
        // The on-disk vault is a sealed JSON array of records. Build one the way
        // the build before release history wrote it: no release_history key.
        let mut old = CredentialRecord::new(
            "https://example.com".into(),
            "alice".into(),
            "secret".into(),
        );
        old.label = "Foogle demo".into();
        let mut value = serde_json::to_value(vec![old]).unwrap();
        value[0].as_object_mut().unwrap().remove("release_history");
        assert!(value[0].get("release_history").is_none());
        let key = derive_key(b"test-master");
        let sealed_old = seal(&key, &serde_json::to_vec(&value).unwrap()).unwrap();

        let mut ks = Keystore::open(b"test-master", &sealed_old).unwrap();
        assert_eq!(ks.records().len(), 1);
        assert!(ks.records()[0].release_history.is_empty());
        assert_eq!(ks.records()[0].label, "Foogle demo");
        assert_eq!(ks.records()[0].password, "secret");

        ks.record_release(
            "https://example.com",
            "alice",
            ev("Chrome extension", "Grok Bot", 1_795_828_320),
        )
        .unwrap();
        let reopened = Keystore::open(b"test-master", &ks.seal().unwrap()).unwrap();
        assert_eq!(reopened.records()[0].release_history.len(), 1);
    }

    #[test]
    fn existing_history_survives_edits_color_archive_and_password_updates() {
        let mut ks = keystore_with_one();
        ks.record_release(
            "https://example.com",
            "alice",
            ev("Chrome extension", "Grok Bot", 1_000),
        )
        .unwrap();
        let id = ks.records()[0].id;

        ks.edit(id, "Renamed".into(), 3, "alice".into(), "new-secret".into())
            .unwrap();
        ks.set_color(id, 4).unwrap();
        ks.set_archived(id, true).unwrap();
        ks.set_archived(id, false).unwrap();
        ks.upsert(
            "https://example.com".into(),
            "alice".into(),
            "newer-secret".into(),
            Some("Again".into()),
        )
        .unwrap();
        ks.import_many(
            vec![ImportItem {
                origin: "https://example.com".into(),
                username: "alice".into(),
                password: "imported".into(),
                label: String::new(),
                notes: String::new(),
            }],
            ImportPolicy::Replace,
        );

        let rec = &ks.records()[0];
        assert_eq!(rec.password, "imported");
        assert_eq!(rec.release_history.len(), 1);
        assert_eq!(rec.release_history[0].surface, "Chrome extension");
    }

    #[test]
    fn archived_or_unknown_credentials_record_nothing() {
        let mut ks = keystore_with_one();
        let id = ks.records()[0].id;
        ks.set_archived(id, true).unwrap();
        ks.record_release(
            "https://example.com",
            "alice",
            ev("Chrome extension", "Grok Bot", 1_000),
        )
        .unwrap();
        assert!(ks.records()[0].release_history.is_empty());
        ks.set_archived(id, false).unwrap();
        ks.record_release(
            "https://example.com",
            "bob",
            ev("Chrome extension", "Grok Bot", 1_000),
        )
        .unwrap();
        ks.record_release(
            "https://other.example",
            "alice",
            ev("Chrome extension", "Grok Bot", 1_000),
        )
        .unwrap();
        assert!(ks.records()[0].release_history.is_empty());
    }

    #[test]
    fn peer_rename_does_not_rewrite_older_entries() {
        let mut ks = keystore_with_one();
        ks.record_release(
            "https://example.com",
            "alice",
            ev("Chrome extension", "Forge box", 1_000),
        )
        .unwrap();
        ks.record_release(
            "https://example.com",
            "alice",
            ev("Chrome extension", "Grok Bot", 2_000),
        )
        .unwrap();
        let names: Vec<&str> = ks.records()[0]
            .release_history
            .iter()
            .map(|e| e.peer_name.as_str())
            .collect();
        assert_eq!(names, ["Forge box", "Grok Bot"]);
    }

    #[test]
    fn history_in_a_backup_is_capped_and_cleaned_on_the_way_in() {
        let mut ks = keystore_with_one();
        {
            let rec = &mut ks.records[0];
            for i in 0..120u64 {
                rec.release_history.push(ReleaseEvent {
                    surface: format!("\u{202E}app{i}"),
                    peer_name: "p".repeat(5_000),
                    peer_qid: "q".repeat(5_000),
                    released_at: 1_000 + i,
                });
            }
        }
        let backup = ks.export_backup(b"pass").unwrap();
        let records = Keystore::records_from_backup(b"pass", &backup).unwrap();
        let history = &records[0].release_history;
        assert_eq!(history.len(), MAX_RELEASE_HISTORY);
        assert_eq!(history[0].released_at, 1_070);
        assert!(history.iter().all(|e| !e.surface.contains('\u{202E}')));
        assert!(history
            .iter()
            .all(|e| e.peer_name.len() <= 128 && e.peer_qid.len() <= 64));
    }

    #[test]
    fn backup_replace_restores_the_backups_history_and_keep_both_keeps_each() {
        let mut backed_up = keystore_with_one();
        backed_up
            .record_release(
                "https://example.com",
                "alice",
                ev("Chrome extension", "Grok Bot", 1_000),
            )
            .unwrap();
        let records = backed_up.records().to_vec();

        let mut replaced = keystore_with_one();
        replaced
            .record_release(
                "https://example.com",
                "alice",
                ev("Chrome extension", "Forge box", 9_000),
            )
            .unwrap();
        replaced.restore_many(records.clone(), ImportPolicy::Replace);
        assert_eq!(replaced.records().len(), 1);
        assert_eq!(
            replaced.records()[0].release_history[0].peer_name,
            "Grok Bot"
        );

        let mut kept = keystore_with_one();
        kept.record_release(
            "https://example.com",
            "alice",
            ev("Chrome extension", "Forge box", 9_000),
        )
        .unwrap();
        kept.restore_many(records, ImportPolicy::KeepBoth);
        assert_eq!(kept.records().len(), 2);
        assert_eq!(kept.records()[0].release_history[0].peer_name, "Forge box");
        assert_eq!(kept.records()[1].release_history[0].peer_name, "Grok Bot");
    }
}
