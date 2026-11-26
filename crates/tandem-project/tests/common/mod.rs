#![allow(dead_code)]

use std::path::{Path, PathBuf};

use tandem_project::{NewProject, Project, Scenario, Workspace};

/// A workspace root under the system temp dir, removed on drop.
/// Declare it before any `Project` so the database closes first (Windows locks open files).
pub struct TempRoot(PathBuf);

impl TempRoot {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("tandem-project-test-{}", uuid_like()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn workspace(&self) -> Workspace {
        Workspace::open(&self.0).unwrap()
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn uuid_like() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{}-{}-{}",
        std::process::id(),
        nanos,
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

pub fn new_project(ws: &Workspace, scenario: Scenario) -> Project {
    ws.create_project(&NewProject {
        name: "test".into(),
        scenario,
        outbound_level: None,
    })
    .unwrap()
}
