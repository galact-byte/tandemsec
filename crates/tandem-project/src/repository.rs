//! White-box source snapshots (design §9.1) and code locations (§9.3).
//!
//! A repository is copied once into `repos/<id>/` next to `project.db` and
//! marked read-only; tools and code locations only ever refer to that copy,
//! so later edits to the original tree cannot change what a finding points at.

use std::fs;
use std::path::{Component, Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, Row};
use serde_json::json;

use crate::audit::{self, Event};
use crate::error::{Error, Result, invalid};
use crate::model::{CodeLocation, CodeRepository, NewRepository, RepositoryImport};
use crate::project::{Project, new_id, now_ms};

const REPOS_DIR: &str = "repos";
/// Version-control metadata holds history, not the snapshot under review.
const SKIPPED_DIRS: [&str; 3] = [".git", ".hg", ".svn"];

const SELECT_REPOSITORY: &str = "SELECT id, asset_id, name, snapshot_path, commit_hash, origin,
       created_at FROM code_repository";

impl Project {
    /// Copies `new.source` into a read-only snapshot inside the project. The
    /// source is only read; symbolic links and other special entries are
    /// skipped rather than followed, so nothing outside the tree is copied.
    pub fn import_repository(&mut self, new: &NewRepository) -> Result<RepositoryImport> {
        self.ensure_active()?;
        let name = new.name.trim();
        if name.is_empty() {
            return Err(invalid("repository name", &new.name, "empty"));
        }
        let commit = new
            .commit_hash
            .as_deref()
            .map(normalize_commit)
            .transpose()?;
        let source_text = new.source.display().to_string();
        if !fs::metadata(&new.source).is_ok_and(|m| m.is_dir()) {
            return Err(invalid(
                "repository source",
                &source_text,
                "not a directory",
            ));
        }
        if let Some(asset) = &new.asset_id {
            crate::findings::ensure_exists(&self.conn, "asset", "asset", asset)?;
        }

        let id = new_id();
        let relative = format!("{REPOS_DIR}/{id}");
        let snapshot = self.project_dir().join(&relative);
        let result = self.store_snapshot(new, name, commit.as_deref(), &id, &relative, &snapshot);
        if result.is_err() {
            let _ = remove_snapshot(&snapshot);
        }
        result
    }

    fn store_snapshot(
        &mut self,
        new: &NewRepository,
        name: &str,
        commit: Option<&str>,
        id: &str,
        relative: &str,
        snapshot: &Path,
    ) -> Result<RepositoryImport> {
        let mut stats = CopyStats::default();
        fs::create_dir_all(snapshot).map_err(io(snapshot))?;
        copy_tree(&new.source, snapshot, &mut stats)?;
        mark_read_only(snapshot)?;

        let now = now_ms();
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO code_repository
               (id, asset_id, name, snapshot_path, commit_hash, origin, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
            rusqlite::params![
                id,
                &new.asset_id,
                name,
                relative,
                commit,
                new.origin.as_str(),
                now
            ],
        )?;
        audit::append(
            &tx,
            Event {
                name: "repository.imported",
                actor: Some(new.origin),
                data: json!({
                    "id": id,
                    "name": name,
                    "commit_hash": commit,
                    "files": stats.files,
                    "bytes": stats.bytes,
                    "skipped": stats.skipped,
                }),
            },
            now,
        )?;
        tx.commit()?;
        Ok(RepositoryImport {
            repository: self.repository(id)?,
            files: stats.files,
            bytes: stats.bytes,
            skipped: stats.skipped,
        })
    }

    pub fn repositories(&self) -> Result<Vec<CodeRepository>> {
        let mut stmt = self
            .conn
            .prepare(&format!("{SELECT_REPOSITORY} ORDER BY created_at, id"))?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(read_repository(row, &self.project_dir())?);
        }
        Ok(out)
    }

    pub fn repository(&self, id: &str) -> Result<CodeRepository> {
        let mut stmt = self
            .conn
            .prepare(&format!("{SELECT_REPOSITORY} WHERE id = ?1"))?;
        let mut rows = stmt.query([id])?;
        match rows.next()? {
            Some(row) => read_repository(row, &self.project_dir()),
            None => Err(Error::NotFound {
                kind: "repository",
                id: id.to_owned(),
            }),
        }
    }

    fn project_dir(&self) -> PathBuf {
        self.path()
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default()
    }
}

fn read_repository(row: &Row<'_>, project_dir: &Path) -> Result<CodeRepository> {
    Ok(CodeRepository {
        id: row.get(0)?,
        asset_id: row.get(1)?,
        name: row.get(2)?,
        snapshot_path: project_dir.join(row.get::<_, String>(3)?),
        commit_hash: row.get(4)?,
        origin: row.get::<_, String>(5)?.parse()?,
        created_at: row.get(6)?,
    })
}

/// Hex commit ids from 7 (abbreviated) to 64 (SHA-256 repositories) characters.
fn normalize_commit(input: &str) -> Result<String> {
    let hash = input.trim();
    if !(7..=64).contains(&hash.len()) || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid(
            "commit hash",
            input,
            "expected 7 to 64 hex characters",
        ));
    }
    Ok(hash.to_ascii_lowercase())
}

#[derive(Default)]
struct CopyStats {
    files: u64,
    bytes: u64,
    skipped: u64,
}

fn copy_tree(from: &Path, to: &Path, stats: &mut CopyStats) -> Result<()> {
    for entry in fs::read_dir(from).map_err(io(from))? {
        let entry = entry.map_err(io(from))?;
        // `file_type` does not follow links, so links and junctions stay links.
        let kind = entry.file_type().map_err(io(&entry.path()))?;
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            if SKIPPED_DIRS
                .iter()
                .any(|d| entry.file_name().eq_ignore_ascii_case(d))
            {
                continue;
            }
            fs::create_dir(&target).map_err(io(&target))?;
            copy_tree(&entry.path(), &target, stats)?;
        } else if kind.is_file() {
            stats.bytes += fs::copy(entry.path(), &target).map_err(io(&entry.path()))?;
            stats.files += 1;
        } else {
            stats.skipped += 1;
        }
    }
    Ok(())
}

fn mark_read_only(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir).map_err(io(dir))? {
        let path = entry.map_err(io(dir))?.path();
        if fs::symlink_metadata(&path).map_err(io(&path))?.is_dir() {
            mark_read_only(&path)?;
        } else {
            set_read_only(&path, true)?;
        }
    }
    Ok(())
}

fn set_read_only(path: &Path, read_only: bool) -> Result<()> {
    let mut perms = fs::metadata(path).map_err(io(path))?.permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(read_only);
    fs::set_permissions(path, perms).map_err(io(path))?;
    Ok(())
}

/// Windows refuses to delete read-only files, so clear the flag first.
fn remove_snapshot(dir: &Path) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    clear_read_only(dir)?;
    fs::remove_dir_all(dir).map_err(io(dir))?;
    Ok(())
}

fn clear_read_only(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir).map_err(io(dir))? {
        let path = entry.map_err(io(dir))?.path();
        let meta = fs::symlink_metadata(&path).map_err(io(&path))?;
        if meta.is_dir() {
            clear_read_only(&path)?;
        } else if meta.is_file() {
            set_read_only(&path, false)?;
        }
    }
    Ok(())
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Error + use<> {
    let path = path.to_owned();
    move |source| Error::Io { path, source }
}

/// A code location checked against its snapshot, ready to store.
pub(crate) struct PreparedCode {
    pub repository_id: String,
    pub commit_hash: Option<String>,
    pub file_path: String,
    pub start_line: Option<u32>,
    pub start_column: Option<u32>,
    pub end_line: Option<u32>,
    pub end_column: Option<u32>,
    pub key: String,
}

/// `project_dir` holds `project.db`. The path must name an existing regular
/// file inside the snapshot; columns do not take part in deduplication
/// because tools disagree on them for the same issue.
pub(crate) fn prepare_code_location(
    conn: &Connection,
    project_dir: &Path,
    location: &CodeLocation,
) -> Result<PreparedCode> {
    let file_path = normalize_file_path(&location.file_path)?;
    for (field, value) in [
        ("start line", location.start_line),
        ("start column", location.start_column),
        ("end line", location.end_line),
        ("end column", location.end_column),
    ] {
        if value == Some(0) {
            return Err(invalid(field, "0", "lines and columns start at 1"));
        }
    }
    match (location.start_line, location.end_line) {
        (None, Some(end)) => {
            return Err(invalid("end line", &end.to_string(), "needs a start line"));
        }
        (Some(start), Some(end)) if end < start => {
            return Err(invalid(
                "end line",
                &end.to_string(),
                "before the start line",
            ));
        }
        _ => {}
    }
    let (snapshot, commit_hash): (String, Option<String>) = conn
        .query_row(
            "SELECT snapshot_path, commit_hash FROM code_repository WHERE id = ?1",
            [&location.repository_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or_else(|| Error::NotFound {
            kind: "repository",
            id: location.repository_id.clone(),
        })?;
    let full = project_dir.join(snapshot).join(&file_path);
    if !fs::symlink_metadata(&full).is_ok_and(|m| m.is_file()) {
        return Err(invalid(
            "file path",
            &location.file_path,
            "not a file in the repository snapshot",
        ));
    }
    let key = json!([
        "code",
        location.repository_id,
        file_path,
        location.start_line
    ])
    .to_string();
    Ok(PreparedCode {
        repository_id: location.repository_id.clone(),
        commit_hash,
        file_path,
        start_line: location.start_line,
        start_column: location.start_column,
        end_line: location.end_line,
        end_column: location.end_column,
        key,
    })
}

/// Relative, `/`-separated, without `.` segments; anything that could leave
/// the snapshot (absolute paths, drive letters, `..`) is rejected.
pub(crate) fn normalize_file_path(input: &str) -> Result<String> {
    let unified = input.trim().replace('\\', "/");
    let bad = |reason| invalid("file path", input, reason);
    if unified.starts_with('/') || unified.as_bytes().get(1) == Some(&b':') {
        return Err(bad("must be relative to the repository root"));
    }
    let mut parts = Vec::new();
    for component in Path::new(&unified).components() {
        match component {
            Component::Normal(part) => {
                let part = part.to_str().ok_or_else(|| bad("not valid UTF-8"))?;
                parts.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir => return Err(bad("must not contain '..'")),
            Component::RootDir | Component::Prefix(_) => {
                return Err(bad("must be relative to the repository root"));
            }
        }
    }
    if parts.is_empty() {
        return Err(bad("empty"));
    }
    Ok(parts.join("/"))
}
