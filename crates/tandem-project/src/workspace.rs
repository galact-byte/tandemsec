//! The workspace root holds one directory per project:
//! `<root>/projects/<project-id>/project.db` (ADR 0001, decision 2).

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use serde_json::json;
use uuid::Uuid;

use crate::audit::{self, Event};
use crate::error::{Error, Result, invalid};
use crate::model::{AutonomyLevel, NewProject, ProjectInfo, ProjectStatus};
use crate::project::{DB_FILE, MIGRATIONS, Project, SCHEMA_SQL, now_ms};

const PROJECTS_DIR: &str = "projects";
/// The database is built under this name and renamed when complete, so a crash
/// during creation never leaves something that looks like a project.
const PARTIAL_DB_FILE: &str = "project.db.partial";

#[derive(Debug, Clone)]
pub struct Workspace {
    projects: PathBuf,
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Io {
        path: path.to_owned(),
        source,
    }
}

/// Project ids are used as directory names, so only the canonical lowercase
/// hyphenated UUID form is accepted; this rules out `..`, separators and aliases.
fn is_canonical_id(id: &str) -> bool {
    Uuid::try_parse(id).is_ok_and(|u| u.hyphenated().to_string() == id)
}

impl Workspace {
    /// Opens (and creates if needed) a workspace rooted at `root`.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let projects = root.as_ref().join(PROJECTS_DIR);
        std::fs::create_dir_all(&projects).map_err(io_err(&projects))?;
        Ok(Self { projects })
    }

    pub fn create_project(&self, new: &NewProject) -> Result<Project> {
        let name = new.name.trim();
        if name.is_empty() {
            return Err(invalid("project name", &new.name, "empty"));
        }
        let id = Uuid::now_v7().hyphenated().to_string();
        let dir = self.projects.join(&id);
        std::fs::create_dir(&dir).map_err(io_err(&dir))?;
        let now = now_ms();

        let info = ProjectInfo {
            id: id.clone(),
            name: name.to_owned(),
            scenario: new.scenario,
            autonomy_level: AutonomyLevel::Manual,
            outbound_level: new
                .outbound_level
                .unwrap_or_else(|| new.scenario.default_outbound_level()),
            status: ProjectStatus::Active,
            created_at: now,
            updated_at: now,
        };
        let built = build_database(&dir, &info);
        if let Err(e) = built {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
        self.open_project(&id)
    }

    pub fn open_project(&self, id: &str) -> Result<Project> {
        if !is_canonical_id(id) {
            return Err(Error::InvalidProjectId(id.to_owned()));
        }
        let path = self.projects.join(id).join(DB_FILE);
        if !path.is_file() {
            return Err(Error::ProjectNotFound(id.to_owned()));
        }
        Project::open(path, id)
    }

    /// Projects under this workspace, oldest first. Entries that are not
    /// project directories (other names, no database) are ignored.
    pub fn list_projects(&self) -> Result<Vec<ProjectInfo>> {
        let entries = std::fs::read_dir(&self.projects).map_err(io_err(&self.projects))?;
        let mut ids = Vec::new();
        for entry in entries {
            let entry = entry.map_err(io_err(&self.projects))?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if is_canonical_id(&name) && entry.path().join(DB_FILE).is_file() {
                ids.push(name);
            }
        }
        ids.sort();
        ids.iter()
            .map(|id| self.open_project(id).and_then(|p| p.info()))
            .collect()
    }
}

fn build_database(dir: &Path, info: &ProjectInfo) -> Result<()> {
    let partial = dir.join(PARTIAL_DB_FILE);
    {
        let mut conn = Connection::open(&partial)?;
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_SQL)?;
        for sql in MIGRATIONS {
            tx.execute_batch(sql)?;
        }
        tx.execute(
            "INSERT INTO project (id, name, scenario, autonomy_level, outbound_level, status, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            (
                &info.id,
                &info.name,
                info.scenario.as_str(),
                info.autonomy_level.as_str(),
                info.outbound_level.as_str(),
                info.status.as_str(),
                info.created_at,
                info.updated_at,
            ),
        )?;
        audit::append(
            &tx,
            Event {
                name: "project.created",
                actor: Some(crate::model::Actor::Human),
                data: json!({
                    "project_id": info.id,
                    "name": info.name,
                    "scenario": info.scenario.as_str(),
                    "autonomy_level": info.autonomy_level.as_str(),
                    "outbound_level": info.outbound_level.as_str(),
                }),
            },
            info.created_at,
        )?;
        tx.commit()?;
    }
    let final_path = dir.join(DB_FILE);
    std::fs::rename(&partial, &final_path).map_err(io_err(&final_path))
}
