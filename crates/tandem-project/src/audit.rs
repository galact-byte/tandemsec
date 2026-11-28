//! Append-only, hash-chained audit log `audit.jsonl` next to `project.db`
//! (design §8.4, ADR 0003).
//!
//! Each line is a JSON object whose `hash` is the SHA-256 of the same object
//! without `hash`; `prev` holds the previous line's hash. The database keeps an
//! anchor (last committed sequence number, hash and file length) updated in the
//! same transaction as the audited write, so a cut tail is detected too.

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use serde_json::{Map, Value};

use crate::error::{Error, Result};
use crate::model::Actor;
use crate::project::Project;
use crate::traffic::sha256_hex;

pub(crate) const AUDIT_FILE: &str = "audit.jsonl";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Result of [`Project::verify_audit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditStatus {
    /// Every committed entry is present and chained. `uncommitted` counts lines
    /// after the anchor: writes whose transaction rolled back, or text added by
    /// hand. The next audited write drops them.
    Intact { entries: u64, uncommitted: u64 },
    /// Entry `line` (1-based) was edited, removed, reordered or forged.
    Broken { line: u64, reason: String },
    /// The log ends before the last entry the database knows about.
    Truncated { anchored: u64, found: u64 },
}

/// One audit record; `data` is metadata only, never target content.
pub(crate) struct Event {
    pub name: &'static str,
    pub actor: Option<Actor>,
    pub data: Value,
}

struct Anchor {
    seq: u64,
    hash: String,
    file_len: u64,
}

fn read_anchor(conn: &Connection) -> Result<Anchor> {
    let (seq, hash, file_len): (i64, String, i64) = conn.query_row(
        "SELECT seq, hash, file_len FROM audit_anchor WHERE id = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    // The schema CHECKs keep both counters non-negative.
    Ok(Anchor {
        seq: seq as u64,
        hash,
        file_len: file_len as u64,
    })
}

/// The log lives beside the database the connection has open.
fn log_path(conn: &Connection) -> Result<PathBuf> {
    let dir = conn
        .path()
        .filter(|p| !p.is_empty())
        .and_then(|p| Path::new(p).parent());
    match dir {
        Some(dir) => Ok(dir.join(AUDIT_FILE)),
        None => Err(Error::Io {
            path: PathBuf::from(AUDIT_FILE),
            source: std::io::Error::other("project database has no directory"),
        }),
    }
}

/// Appends `event` and moves the anchor. Call inside the transaction of the
/// write being audited: if that transaction rolls back, so does the anchor,
/// and the line left behind is dropped by the next append.
pub(crate) fn append(conn: &Connection, event: Event, now: i64) -> Result<()> {
    // Take the write lock before reading the anchor so two writers cannot
    // both chain onto the same entry.
    conn.execute("UPDATE audit_anchor SET seq = seq WHERE id = 1", [])?;
    let anchor = read_anchor(conn)?;

    let mut body = Map::new();
    body.insert("seq".into(), (anchor.seq + 1).into());
    body.insert("at".into(), now.into());
    body.insert("event".into(), event.name.into());
    if let Some(actor) = event.actor {
        body.insert("actor".into(), actor.as_str().into());
    }
    body.insert("data".into(), event.data);
    body.insert("prev".into(), anchor.hash.into());
    let hash = sha256_hex(Value::Object(body.clone()).to_string().as_bytes());
    body.insert("hash".into(), hash.clone().into());
    let mut line = Value::Object(body).to_string();
    line.push('\n');

    let path = log_path(conn)?;
    let io = |source| Error::Io {
        path: path.clone(),
        source,
    };
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(io)?;
    if file.metadata().map_err(io)?.len() > anchor.file_len {
        file.set_len(anchor.file_len).map_err(io)?;
    }
    let start = file.seek(SeekFrom::End(0)).map_err(io)?;
    file.write_all(line.as_bytes()).map_err(io)?;
    file.sync_data().map_err(io)?;

    let file_len = start + line.len() as u64;
    conn.execute(
        "UPDATE audit_anchor SET seq = ?1, hash = ?2, file_len = ?3 WHERE id = 1",
        (
            i64::try_from(anchor.seq + 1).unwrap_or(i64::MAX),
            &hash,
            i64::try_from(file_len).unwrap_or(i64::MAX),
        ),
    )?;
    Ok(())
}

fn verify(conn: &Connection) -> Result<AuditStatus> {
    let anchor = read_anchor(conn)?;
    let path = log_path(conn)?;
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(source) => return Err(Error::Io { path, source }),
    };
    let cut = usize::try_from(anchor.file_len)
        .unwrap_or(usize::MAX)
        .min(bytes.len());
    let (committed, tail) = bytes.split_at(cut);

    let mut prev = GENESIS.to_owned();
    let mut found = 0u64;
    for (i, raw) in committed.split_inclusive(|b| *b == b'\n').enumerate() {
        let line = i as u64 + 1;
        if let Err(reason) = check_entry(raw, line, &prev) {
            return Ok(AuditStatus::Broken {
                line,
                reason: reason.to_owned(),
            });
        }
        prev = entry_hash(raw);
        found = line;
    }
    if found < anchor.seq {
        return Ok(AuditStatus::Truncated {
            anchored: anchor.seq,
            found,
        });
    }
    if found > anchor.seq || prev != anchor.hash {
        return Ok(AuditStatus::Broken {
            line: found,
            reason: "last entry does not match the database anchor".into(),
        });
    }
    Ok(AuditStatus::Intact {
        entries: found,
        uncommitted: tail.split_inclusive(|b| *b == b'\n').count() as u64,
    })
}

/// Checks one raw line (with its newline) against its position and predecessor.
fn check_entry(raw: &[u8], line: u64, prev: &str) -> std::result::Result<(), &'static str> {
    let raw = raw.strip_suffix(b"\n").ok_or("incomplete line")?;
    let mut value: Value = serde_json::from_slice(raw).map_err(|_| "not JSON")?;
    let entry = value.as_object_mut().ok_or("not a JSON object")?;
    let hash = match entry.remove("hash") {
        Some(Value::String(hash)) => hash,
        _ => return Err("missing hash"),
    };
    if entry.get("seq").and_then(Value::as_u64) != Some(line) {
        return Err("out of sequence");
    }
    if entry.get("prev").and_then(Value::as_str) != Some(prev) {
        return Err("does not link to the previous entry");
    }
    if sha256_hex(value.to_string().as_bytes()) != hash {
        return Err("content does not match its hash");
    }
    Ok(())
}

/// Hash recorded in a line that already passed [`check_entry`].
fn entry_hash(raw: &[u8]) -> String {
    serde_json::from_slice::<Value>(raw)
        .ok()
        .and_then(|v| v.get("hash").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_default()
}

impl Project {
    /// Checks `audit.jsonl` against its hash chain and the database anchor.
    /// Works on archived projects; changes nothing.
    pub fn verify_audit(&self) -> Result<AuditStatus> {
        verify(&self.conn)
    }
}
