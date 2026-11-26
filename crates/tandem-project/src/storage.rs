//! Disk space a project takes up.

use std::io::ErrorKind;
use std::path::Path;

use crate::audit::AUDIT_FILE;
use crate::error::{Error, Result};
use crate::project::Project;

/// Bytes on disk, by part. Sizes are file lengths, not allocated blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StorageUsage {
    /// `project.db`.
    pub database: u64,
    /// Stored request and response bodies (each distinct body once).
    pub bodies: u64,
    pub body_files: u64,
    /// `audit.jsonl`.
    pub audit_log: u64,
}

impl StorageUsage {
    pub fn total(&self) -> u64 {
        self.database + self.bodies + self.audit_log
    }
}

impl Project {
    pub fn storage_usage(&self) -> Result<StorageUsage> {
        let mut usage = StorageUsage {
            database: file_len(self.path())?,
            audit_log: file_len(&self.path().with_file_name(AUDIT_FILE))?,
            ..StorageUsage::default()
        };
        add_dir(&self.blobs_dir(), &mut usage)?;
        Ok(usage)
    }
}

fn file_len(path: &Path) -> Result<u64> {
    match std::fs::metadata(path) {
        Ok(meta) => Ok(meta.len()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(0),
        Err(source) => Err(io(path, source)),
    }
}

fn add_dir(dir: &Path, usage: &mut StorageUsage) -> Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(source) => return Err(io(dir, source)),
    };
    for entry in entries {
        let entry = entry.map_err(|source| io(dir, source))?;
        let path = entry.path();
        let meta = entry.metadata().map_err(|source| io(&path, source))?;
        if meta.is_dir() {
            add_dir(&path, usage)?;
        } else {
            usage.bodies += meta.len();
            usage.body_files += 1;
        }
    }
    Ok(())
}

fn io(path: &Path, source: std::io::Error) -> Error {
    Error::Io {
        path: path.to_path_buf(),
        source,
    }
}
