//! Encryption of the redaction mapping (ADR 0009).
//!
//! Each project has one random 256-bit data key. The key never enters the
//! database: the caller keeps it (the CLI uses the system credential store)
//! and can export it as recovery text, so a backed-up project database plus
//! that text restores the mapping anywhere. The database keeps only a check
//! value derived from the key, which tells a wrong key from the right one.
//!
//! Original values are sealed with ChaCha20-Poly1305 under a random nonce;
//! the associated data binds each ciphertext to its project, placeholder and
//! kind, so rows cannot be swapped. Because ciphertexts differ every time,
//! "same value, same placeholder" looks rows up by an HMAC of the value.

use ring::aead::{self, Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hmac::{self, HMAC_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::OptionalExtension;
use serde_json::json;

use crate::audit::{self, Event};
use crate::error::{Error, Result};
use crate::model::Actor;
use crate::project::{Project, now_ms};
use crate::redact;

const KEY_LEN: usize = 32;

/// A project's redaction data key. `Debug` never shows the key.
pub struct RedactionKey([u8; KEY_LEN]);

impl RedactionKey {
    /// A new random key from the operating system's generator.
    pub fn generate() -> Result<Self> {
        let mut key = [0; KEY_LEN];
        SystemRandom::new()
            .fill(&mut key)
            .map_err(|_| Error::Crypto("the system random number generator failed"))?;
        Ok(Self(key))
    }

    /// Parses recovery text from [`RedactionKey::recovery`]; surrounding
    /// whitespace and upper case are accepted.
    pub fn from_recovery(text: &str) -> Result<Self> {
        let text = text.trim();
        let invalid = |reason| Error::InvalidValue {
            field: "redaction key",
            // The text may be a real key with a typo: never echo it.
            value: format!("{} characters", text.chars().count()),
            reason,
        };
        if text.len() != KEY_LEN * 2 {
            return Err(invalid("expected 64 hexadecimal digits"));
        }
        let mut key = [0; KEY_LEN];
        for (byte, pair) in key.iter_mut().zip(text.as_bytes().chunks(2)) {
            let pair = std::str::from_utf8(pair).map_err(|_| invalid("not hexadecimal"))?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| invalid("not hexadecimal"))?;
        }
        Ok(Self(key))
    }

    /// The key as 64 lowercase hexadecimal digits, for backups.
    pub fn recovery(&self) -> String {
        hex(&self.0)
    }
}

impl std::fmt::Debug for RedactionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RedactionKey(..)")
    }
}

/// Keys derived from a project's data key, bound to that project.
pub(crate) struct Sealer {
    project_id: String,
    aead: LessSafeKey,
    lookup: hmac::Key,
    check: hmac::Key,
}

impl Sealer {
    fn new(key: &RedactionKey, project_id: &str) -> Result<Self> {
        let root = hmac::Key::new(HMAC_SHA256, &key.0);
        let derive = |label: &str| hmac::sign(&root, label.as_bytes());
        let aead = UnboundKey::new(
            &CHACHA20_POLY1305,
            derive("tandemsec redaction aead v1").as_ref(),
        )
        .map_err(|_| Error::Crypto("could not derive the encryption key"))?;
        Ok(Self {
            project_id: project_id.to_owned(),
            aead: LessSafeKey::new(aead),
            lookup: hmac::Key::new(
                HMAC_SHA256,
                derive("tandemsec redaction lookup v1").as_ref(),
            ),
            check: hmac::Key::new(HMAC_SHA256, derive("tandemsec redaction check v1").as_ref()),
        })
    }

    fn check_value(&self) -> String {
        hex(hmac::sign(&self.check, self.project_id.as_bytes()).as_ref())
    }

    /// Constant-time comparison with a stored check value.
    fn verifies(&self, stored: &str) -> bool {
        unhex(stored)
            .is_some_and(|tag| hmac::verify(&self.check, self.project_id.as_bytes(), &tag).is_ok())
    }

    /// The lookup key standing in for `value` in equality searches.
    pub(crate) fn lookup(&self, kind: &str, value: &str) -> String {
        let mut ctx = hmac::Context::with_key(&self.lookup);
        ctx.update(kind.as_bytes());
        ctx.update(&[0]);
        ctx.update(value.as_bytes());
        hex(ctx.sign().as_ref())
    }

    pub(crate) fn seal(&self, placeholder: &str, kind: &str, value: &str) -> Result<Vec<u8>> {
        let mut nonce = [0; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Error::Crypto("the system random number generator failed"))?;
        let mut sealed = value.as_bytes().to_vec();
        self.aead
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(self.aad(placeholder, kind)),
                &mut sealed,
            )
            .map_err(|_| Error::Crypto("encryption failed"))?;
        let mut out = nonce.to_vec();
        out.append(&mut sealed);
        Ok(out)
    }

    pub(crate) fn open(&self, placeholder: &str, kind: &str, sealed: &[u8]) -> Result<String> {
        let corrupt = || Error::RedactionCorrupt(placeholder.to_owned());
        if sealed.len() < NONCE_LEN + aead::MAX_TAG_LEN {
            return Err(corrupt());
        }
        let (nonce, body) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| corrupt())?;
        let mut body = body.to_vec();
        let plain = self
            .aead
            .open_in_place(nonce, Aad::from(self.aad(placeholder, kind)), &mut body)
            .map_err(|_| corrupt())?;
        String::from_utf8(plain.to_vec()).map_err(|_| corrupt())
    }

    fn aad(&self, placeholder: &str, kind: &str) -> Vec<u8> {
        format!("{}\0{placeholder}\0{kind}", self.project_id).into_bytes()
    }
}

impl Project {
    /// Whether a redaction data key has been bound to this project.
    pub fn redaction_key_bound(&self) -> Result<bool> {
        Ok(self.redaction_check()?.is_some())
    }

    /// Supplies the redaction data key for this session. The first key given
    /// to a project is bound to it, and any plaintext entries left by schema
    /// v2 are encrypted in the same transaction. A key that does not belong
    /// to the project is refused and changes nothing.
    pub fn unlock_redaction(&mut self, key: RedactionKey) -> Result<()> {
        let sealer = Sealer::new(&key, self.id())?;
        match self.redaction_check()? {
            Some(stored) if sealer.verifies(&stored) => {}
            Some(_) => return Err(Error::RedactionKeyMismatch),
            None => {
                self.ensure_active()?;
                let now = now_ms();
                let tx = self.conn.transaction()?;
                tx.execute(
                    "INSERT INTO redaction_key (id, check_value, created_at) VALUES (1, ?1, ?2)",
                    (sealer.check_value(), now),
                )?;
                let sealed = redact::seal_plaintext(&tx, &sealer)?;
                audit::append(
                    &tx,
                    Event {
                        name: "redaction.key_bound",
                        actor: None,
                        data: json!({ "encrypted_entries": sealed }),
                    },
                    now,
                )?;
                tx.commit()?;
            }
        }
        self.sealer = Some(sealer);
        Ok(())
    }

    /// Deletes the whole mapping and binds `key` instead: the way out when the
    /// old key is lost. Placeholders in earlier replies can no longer be
    /// restored, and numbering starts again. Needs a reason, which is kept in
    /// the audit log. Returns how many entries were deleted.
    pub fn reset_redaction(&mut self, key: RedactionKey, reason: &str) -> Result<u64> {
        self.ensure_active()?;
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(Error::ConfirmationRequired);
        }
        let sealer = Sealer::new(&key, self.id())?;
        let now = now_ms();
        let tx = self.conn.transaction()?;
        let deleted = tx.execute("DELETE FROM redaction_entry", [])? as u64;
        tx.execute(
            "INSERT INTO redaction_key (id, check_value, created_at) VALUES (1, ?1, ?2)
             ON CONFLICT (id) DO UPDATE SET check_value = excluded.check_value,
                                            created_at = excluded.created_at",
            (sealer.check_value(), now),
        )?;
        audit::append(
            &tx,
            Event {
                name: "redaction.reset",
                actor: Some(Actor::Human),
                data: json!({ "deleted_entries": deleted, "reason": reason }),
            },
            now,
        )?;
        tx.commit()?;
        self.sealer = Some(sealer);
        Ok(deleted)
    }

    pub(crate) fn redaction_check(&self) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT check_value FROM redaction_key", [], |row| {
                row.get(0)
            })
            .optional()?)
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}
