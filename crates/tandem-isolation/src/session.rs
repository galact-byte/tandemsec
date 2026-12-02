use crate::{Driver, Process, config::Configuration};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    owner: u32,
    owner_created: u64,
    name: String,
    work: PathBuf,
    allowed: Vec<SocketAddr>,
}
#[derive(Serialize, Deserialize)]
struct State {
    ready: bool,
    restored: bool,
    error: Option<String>,
}
fn wrapped(start: &Path, name: &str, original: &Command) -> Command {
    let mut command = Command::new(start);
    command.args([
        format!("/box:{name}"),
        "/silent".into(),
        "/wait".into(),
        "/hide_window".into(),
    ]);
    command
        .arg(original.get_program())
        .args(original.get_args());
    if let Some(cwd) = original.get_current_dir() {
        command.current_dir(cwd);
    }
    for (key, value) in original.get_envs() {
        if let Some(value) = value {
            command.env(key, value);
        } else {
            command.env_remove(key);
        }
    }
    command.env("TANDEMSEC_ISOLATION_BOX", name);
    command
}

/// Owns a single exclusive configuration lease and an independent supervisor.
/// A failed rollback deliberately retains its backup and blocks later sessions.
pub struct Session {
    control: PathBuf,
    lease: PathBuf,
    name: String,
    home: PathBuf,
    supervisor: Option<Process>,
    finished: bool,
}
impl Session {
    pub fn start(data: &Path, work: &Path, allowed: &[SocketAddr]) -> io::Result<Self> {
        let driver = Driver::open()?;
        if driver.process_box(std::process::id())?.is_some() {
            return Err(io::Error::other("isolation host must be outside a sandbox"));
        }
        let home = crate::installation()?;
        let id = uuid::Uuid::now_v7().simple().to_string();
        let name = format!("Tandem_{}", &id[..16]);
        let base = std::path::absolute(data)?.join("isolation");
        fs::create_dir_all(&base)?;
        let lease = base.join("active.lock");
        let mut lock = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lease)
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "isolation lease unavailable; inspect {}: {e}",
                        lease.display()
                    ),
                )
            })?;
        lock.write_all(id.as_bytes())?;
        lock.sync_all()?;
        drop(lock);
        let control = base.join(&id).join("control");
        let mut session = Self {
            control,
            lease,
            name,
            home,
            supervisor: None,
            finished: false,
        };
        fs::create_dir_all(&session.control)?;
        let owner = Process::open(std::process::id())?;
        let request = Request {
            owner: std::process::id(),
            owner_created: owner.creation_time()?,
            name: session.name.clone(),
            work: canonical_local(work)?,
            allowed: allowed.to_vec(),
        };
        crate::policy(
            b"[GlobalSettings]\r\n",
            &request.name,
            &session.root(),
            &request.work,
            &session.control,
            &request.allowed,
        )?;
        let ticket = session.control.join("request.json");
        write_new(
            &ticket,
            &serde_json::to_vec(&request).map_err(io::Error::other)?,
        )?;
        session.supervisor = Some(crate::elevate(&std::env::current_exe()?, &ticket)?);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok(state) = session.state() {
                if let Some(error) = state.error {
                    return Err(io::Error::other(error));
                }
                if state.ready {
                    return Ok(session);
                }
            }
            if !session.healthy()? || Instant::now() >= deadline {
                return Err(io::Error::other(
                    "isolation supervisor did not become ready",
                ));
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
    fn root(&self) -> PathBuf {
        self.control
            .parent()
            .unwrap_or(&self.control)
            .join("sandbox")
    }
    fn state(&self) -> io::Result<State> {
        serde_json::from_slice(&fs::read(self.control.join("state.json"))?)
            .map_err(io::Error::other)
    }
    pub fn healthy(&self) -> io::Result<bool> {
        self.supervisor.as_ref().map_or(Ok(false), Process::running)
    }
    pub fn request_stop(&self) -> io::Result<()> {
        fs::write(self.control.join("stop"), b"stop")
    }
    pub fn wrap(&self, command: &Command) -> Command {
        wrapped(&self.home.join("Start.exe"), &self.name, command)
    }
    pub fn finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.request_stop()?;
        let deadline = Instant::now() + Duration::from_secs(35);
        while self.healthy()? {
            if Instant::now() >= deadline {
                return Err(io::Error::other(format!(
                    "isolation cleanup timed out; recovery files: {}",
                    self.control.display()
                )));
            }
            thread::sleep(Duration::from_millis(50));
        }
        let state = self.state()?;
        if !state.restored {
            return Err(io::Error::other(format!(
                "isolation rollback incomplete; recovery files: {}; {}",
                self.control.display(),
                state
                    .error
                    .as_deref()
                    .unwrap_or("supervisor exited unexpectedly")
            )));
        }
        self.finished = true;
        fs::remove_file(&self.lease)?;
        if let Some(error) = state.error {
            return Err(io::Error::other(format!(
                "{error}; evidence: {}",
                self.control.display()
            )));
        }
        fs::remove_dir_all(
            self.control
                .parent()
                .ok_or_else(|| io::Error::other("missing session directory"))?,
        )?;
        Ok(())
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if self.supervisor.is_some() {
            if let Err(error) = self.finish() {
                eprintln!("isolation cleanup failed: {error}");
            }
        } else if !self.control.join("baseline.ini").exists() {
            let _ = fs::remove_dir_all(self.control.parent().unwrap_or(&self.control));
            let _ = fs::remove_file(&self.lease);
        }
    }
}
fn canonical_local(path: &Path) -> io::Result<PathBuf> {
    let path = fs::canonicalize(path)?;
    let value = path
        .to_str()
        .ok_or_else(|| io::Error::other("non-Unicode isolation path"))?;
    let value = value.strip_prefix("\\\\?\\").unwrap_or(value);
    if value.starts_with("UNC\\") || value.starts_with("\\\\") {
        return Err(io::Error::other("isolation requires a local volume"));
    }
    Ok(PathBuf::from(value))
}
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}
fn publish(control: &Path, state: &State) -> io::Result<()> {
    let pending = control.join("state.pending");
    fs::write(
        &pending,
        serde_json::to_vec(state).map_err(io::Error::other)?,
    )?;
    fs::rename(pending, control.join("state.json"))
}
fn tool(home: &Path, name: &str, control: &Path, args: &[&str]) -> io::Result<String> {
    let log = control.join("tool.log");
    let mut child = Command::new(home.join("Start.exe"))
        .arg(format!("/box:{name}"))
        .arg("/silent")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(fs::File::create(&log)?)
        .stderr(std::process::Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(io::Error::other(format!(
                    "Sandboxie management command failed: {status}"
                )));
            }
            let bytes = fs::read(&log)?;
            if bytes.len() > 65536 {
                return Err(io::Error::other("oversized Sandboxie management output"));
            }
            return String::from_utf8(bytes).map_err(io::Error::other);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Sandboxie management command timed out",
            ));
        }
        thread::sleep(Duration::from_millis(50));
    }
}
fn pids(home: &Path, name: &str, control: &Path) -> io::Result<Vec<u32>> {
    let text = tool(home, name, control, &["/listpids"])?;
    let numbers = text
        .lines()
        .map(|l| l.trim().parse::<u32>().map_err(io::Error::other))
        .collect::<io::Result<Vec<_>>>()?;
    if numbers.first().copied() != Some(numbers.len().saturating_sub(1) as u32)
        || numbers.iter().skip(1).any(|p| *p == 0)
    {
        return Err(io::Error::other("invalid sandbox process list"));
    }
    Ok(numbers[1..].to_vec())
}
struct Guard<'a> {
    config: Configuration<'a>,
    home: PathBuf,
    control: PathBuf,
    name: String,
    closed: bool,
}
impl Guard<'_> {
    fn cleanup(&mut self) -> io::Result<()> {
        let stopped = (|| {
            tool(&self.home, &self.name, &self.control, &["/terminate"])?;
            let deadline = Instant::now() + Duration::from_secs(5);
            while !pids(&self.home, &self.name, &self.control)?.is_empty() {
                if Instant::now() >= deadline {
                    return Err(io::Error::other(
                        "dedicated sandbox still contains processes",
                    ));
                }
                thread::sleep(Duration::from_millis(50));
            }
            tool(
                &self.home,
                &self.name,
                &self.control,
                &["delete_sandbox_silent"],
            )?;
            if !pids(&self.home, &self.name, &self.control)?.is_empty() {
                return Err(io::Error::other(
                    "sandbox processes appeared during cleanup",
                ));
            }
            Ok(())
        })();
        if let Err(error) = stopped {
            // Never remove WFP rules while untrusted descendants might be alive.
            self.config.retain_applied();
            self.closed = true;
            return Err(error);
        }
        self.config.restore()?;
        self.closed = true;
        Ok(())
    }
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if !self.closed
            && let Err(error) = self.cleanup()
        {
            eprintln!("isolation supervisor emergency cleanup failed: {error}");
        }
    }
}

fn verify_process_identity(driver: &Driver, pid: u32, expected: &str) -> io::Result<()> {
    let actual = driver.process_box(pid)?;
    if actual.as_deref() != Some(expected) {
        let process = Process::open(pid)?;
        // The driver drops terminated identities before the OS process handle is
        // signaled. Keep WFP applied while waiting, and never accept a live process.
        if actual.is_none() {
            let deadline = Instant::now() + Duration::from_millis(500);
            loop {
                if !process.running()? {
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        let running = process.running()?;
        return Err(io::Error::other(format!(
            "kernel sandbox process identity mismatch: pid={pid}, expected={expected}, actual={actual:?}, running={running:?}"
        )));
    }
    Ok(())
}

fn release_orphaned_lease(run: &Path, owner_running: bool, restored: bool) -> io::Result<()> {
    if owner_running || !restored {
        return Ok(());
    }
    let id = run
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("invalid completed session path"))?;
    let lease = run
        .parent()
        .ok_or_else(|| io::Error::other("missing isolation directory"))?
        .join("active.lock");
    if fs::read(&lease)? != id.as_bytes() {
        return Err(io::Error::other("isolation lease changed during cleanup"));
    }
    fs::remove_file(lease)
}

/// Internal elevated entry point. The ticket contains no command or credentials.
pub fn supervise(ticket: &Path) -> io::Result<()> {
    let ticket = canonical_local(ticket)?;
    let control = ticket
        .parent()
        .ok_or_else(|| io::Error::other("invalid ticket path"))?;
    let run = control
        .parent()
        .ok_or_else(|| io::Error::other("invalid session path"))?;
    if ticket.file_name().and_then(|s| s.to_str()) != Some("request.json")
        || control.file_name().and_then(|s| s.to_str()) != Some("control")
    {
        return Err(io::Error::other("invalid supervisor ticket layout"));
    }
    let id = run
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
        .ok_or_else(|| io::Error::other("invalid session identity"))?
        .simple()
        .to_string();
    if fs::metadata(&ticket)?.len() > 65536 {
        return Err(io::Error::other("oversized supervisor ticket"));
    }
    let request: Request = serde_json::from_slice(&fs::read(&ticket)?).map_err(io::Error::other)?;
    if request.name != format!("Tandem_{}", &id[..16])
        || request.owner == 0
        || request.owner_created == 0
        || !request.work.is_absolute()
        || !request.work.is_dir()
        || request.work.starts_with(control)
        || control.starts_with(&request.work)
    {
        return Err(io::Error::other("invalid supervisor request"));
    }
    let outcome = (|| {
        let owner = Process::open(request.owner)?;
        if owner.creation_time()? != request.owner_created
            || !owner.running()?
            || control.join("stop").exists()
        {
            return Err(io::Error::other("isolation owner already stopped"));
        }
        let driver = Driver::open()?;
        if driver.process_box(std::process::id())?.is_some() {
            return Err(io::Error::other("supervisor is already sandboxed"));
        }
        let was_wfp = driver.wfp_enabled()?;
        let reload = || driver.reconfigure();
        let config = Configuration::open(&driver.configuration_path()?, &reload)?;
        let bytes = crate::policy(
            config.original(),
            &request.name,
            &run.join("sandbox"),
            &request.work,
            control,
            &request.allowed,
        )?;
        write_new(&control.join("baseline.ini"), config.original())?;
        let mut guard = Guard {
            config,
            home: crate::installation()?,
            control: control.into(),
            name: request.name.clone(),
            closed: false,
        };
        let ran = (|| {
            guard.config.apply(&bytes)?;
            if !driver.wfp_enabled()? {
                return Err(io::Error::other("kernel WFP filtering is not enabled"));
            }
            if !pids(&guard.home, &guard.name, control)?.is_empty() {
                return Err(io::Error::other(
                    "dedicated sandbox was not initially empty",
                ));
            }
            publish(
                control,
                &State {
                    ready: true,
                    restored: false,
                    error: None,
                },
            )?;
            let deadline = Instant::now() + Duration::from_secs(24 * 60 * 60);
            while owner.running()? && !control.join("stop").exists() {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "isolation maximum session duration reached",
                    ));
                }
                for pid in pids(&guard.home, &guard.name, control)? {
                    verify_process_identity(&driver, pid, &request.name)?;
                }
                thread::sleep(Duration::from_millis(150));
            }
            Ok(())
        })();
        let restored = guard.cleanup().and_then(|()| {
            if driver.wfp_enabled()? != was_wfp {
                return Err(io::Error::other(
                    "kernel WFP state did not return to its baseline",
                ));
            }
            if fs::read(driver.configuration_path()?)? != fs::read(control.join("baseline.ini"))? {
                return Err(io::Error::other("configuration rollback byte mismatch"));
            }
            Ok(())
        });
        let state = State {
            ready: false,
            restored: restored.is_ok(),
            error: restored.err().or_else(|| ran.err()).map(|e| e.to_string()),
        };
        publish(control, &state)?;
        // A terminated owner cannot run Session::finish. Release only this
        // session's lease after cleanup, while retaining recovery evidence.
        release_orphaned_lease(run, owner.running()?, state.restored)?;
        if state.restored {
            Ok(())
        } else {
            Err(io::Error::other(
                state
                    .error
                    .unwrap_or_else(|| "isolation cleanup failed".into()),
            ))
        }
    })();
    if let Err(error) = &outcome
        && !control.join("state.json").exists()
    {
        let _ = publish(
            control,
            &State {
                ready: false,
                restored: !control.join("baseline.ini").exists(),
                error: Some(error.to_string()),
            },
        );
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orphaned_lease_release_requires_restoration_and_dead_owner() {
        let base = std::env::temp_dir().join(format!("isolation-lease-{}", uuid::Uuid::now_v7()));
        let id = uuid::Uuid::now_v7().simple().to_string();
        let run = base.join(&id);
        fs::create_dir_all(&run).unwrap();
        let lease = base.join("active.lock");
        fs::write(&lease, &id).unwrap();
        release_orphaned_lease(&run, true, true).unwrap();
        assert!(lease.exists(), "live owner still owns the lease");
        release_orphaned_lease(&run, false, false).unwrap();
        assert!(lease.exists(), "failed rollback must retain the lease");
        release_orphaned_lease(&run, false, true).unwrap();
        let released = !lease.exists();
        fs::remove_dir_all(&base).unwrap();
        assert!(released, "completed orphan cleanup must release its lease");
    }

    #[test]
    fn orphaned_lease_release_preserves_another_sessions_lease() {
        let base = std::env::temp_dir().join(format!("isolation-lease-{}", uuid::Uuid::now_v7()));
        let run = base.join(uuid::Uuid::now_v7().simple().to_string());
        fs::create_dir_all(&run).unwrap();
        let lease = base.join("active.lock");
        fs::write(&lease, "another-session").unwrap();
        let result = release_orphaned_lease(&run, false, true);
        let retained = fs::read_to_string(&lease).unwrap();
        fs::remove_dir_all(&base).unwrap();
        assert!(result.is_err(), "a changed lease must fail closed");
        assert_eq!(retained, "another-session");
    }

    #[test]
    #[ignore = "requires installed Sandboxie; read-only driver query"]
    fn identity_check_accepts_a_process_that_exited_after_enumeration() {
        let driver = Driver::open().unwrap();
        let mut child = Command::new("cmd.exe")
            .args(["/d", "/c", "exit", "0"])
            .spawn()
            .unwrap();
        let pid = child.id();
        let process = Process::open(pid).unwrap();
        assert!(child.wait().unwrap().success());
        assert!(!process.running().unwrap());
        assert!(driver.process_box(pid).unwrap().is_none());
        verify_process_identity(&driver, pid, "Tandem_0000000000000000").unwrap();
    }

    #[test]
    #[ignore = "requires installed Sandboxie; read-only driver query"]
    fn identity_check_waits_for_a_vanished_identity_to_finish_exiting() {
        let driver = Driver::open().unwrap();
        let mut child = Command::new("cmd.exe")
            .args(["/d", "/c", "set /p value="])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let process = Process::open(pid).unwrap();
        assert!(process.running().unwrap());
        let input = child.stdin.take().unwrap();
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            drop(input);
        });
        let result = verify_process_identity(&driver, pid, "Tandem_0000000000000000");
        release.join().unwrap();
        child.wait().unwrap();
        assert!(result.is_ok(), "{result:?}");
        assert!(!process.running().unwrap());
    }

    #[test]
    #[ignore = "requires installed Sandboxie; read-only driver query"]
    fn identity_check_rejects_a_live_process_without_the_expected_box() {
        let driver = Driver::open().unwrap();
        let pid = std::process::id();
        assert!(Process::open(pid).unwrap().running().unwrap());
        assert!(verify_process_identity(&driver, pid, "Tandem_0000000000000000").is_err());
    }

    #[test]
    fn wrapper_preserves_argument_boundaries_cwd_and_environment_removals() {
        let mut original = Command::new("scanner with spaces.exe");
        original.args([
            "--template",
            "file with spaces.yaml",
            "& not a shell command",
        ]);
        original
            .current_dir("work with spaces")
            .env("TANDEMSEC_SCAN_TOKEN", "secret")
            .env_remove("HTTP_PROXY");
        let wrapped = wrapped(
            Path::new("external Start.exe"),
            "Tandem_1234567890abcdef",
            &original,
        );
        assert_eq!(
            wrapped.get_args().collect::<Vec<_>>(),
            [
                "/box:Tandem_1234567890abcdef",
                "/silent",
                "/wait",
                "/hide_window",
                "scanner with spaces.exe",
                "--template",
                "file with spaces.yaml",
                "& not a shell command"
            ]
        );
        assert_eq!(wrapped.get_current_dir(), original.get_current_dir());
        assert!(
            wrapped
                .get_envs()
                .any(|(k, v)| k == "TANDEMSEC_SCAN_TOKEN"
                    && v == Some(std::ffi::OsStr::new("secret")))
        );
        assert!(
            wrapped
                .get_envs()
                .any(|(k, v)| k == "HTTP_PROXY" && v.is_none())
        );
    }
}
