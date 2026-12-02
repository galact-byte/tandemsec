//! Fixed-argument raw SYN executor. No shell, target expansion or TCP fallback.
use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicU64, Ordering},
};

use serde_json::Value;
use tokio::{io::AsyncReadExt, net::lookup_host, process::Command};

const OUTPUT_LIMIT: usize = 524_288;
static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

pub(crate) struct SynProbe {
    pub(crate) ports: String,
    ranges: Vec<(u16, u16)>,
    pub(crate) rate: u32,
}

impl SynProbe {
    pub(crate) fn parse(value: &Value) -> Option<Self> {
        let ports = value["ports"].as_str()?;
        if ports.is_empty() || ports.len() > 3000 {
            return None;
        }
        let ranges = ports
            .split(',')
            .map(|part| {
                let (lo, hi) = part.split_once('-').unwrap_or((part, part));
                if !lo.bytes().all(|b| b.is_ascii_digit())
                    || !hi.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                let (lo, hi) = (lo.parse::<u16>().ok()?, hi.parse::<u16>().ok()?);
                (lo != 0 && lo <= hi).then_some((lo, hi))
            })
            .collect::<Option<Vec<_>>>()?;
        let rate = u32::try_from(value["rate"].as_u64()?)
            .ok()
            .filter(|rate| *rate > 0)?;
        Some(Self {
            ports: ports.into(),
            ranges,
            rate,
        })
    }

    pub(crate) async fn execute(&self, binary: &Path, host: &str) -> io::Result<Vec<u16>> {
        if !binary.is_file() {
            return Err(io::Error::other("raw executor unavailable"));
        }
        let binary = std::path::absolute(binary)?;
        // The helper never resolves or expands a target; only this authorized
        // host lookup may supply its single literal address.
        let ip = lookup_host((host, 0))
            .await?
            .next()
            .ok_or_else(|| io::Error::other("no address"))?
            .ip();
        let dir = ProbeDir::create()?;
        let mut child = Command::new(binary)
            .args([
                "probe-syn",
                "--host",
                &ip.to_string(),
                "--ports",
                &self.ports,
                "--rate",
                &self.rate.to_string(),
            ])
            .env_remove("TANDEMSEC_SCAN_GATE")
            .env_remove("TANDEMSEC_SCAN_TOKEN")
            .current_dir(&dir.0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing probe output"))?;
        let mut bytes = Vec::new();
        stdout
            .take(OUTPUT_LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() > OUTPUT_LIMIT {
            return Err(io::Error::other("oversized probe output"));
        }
        if !child.wait().await?.success() {
            return Err(io::Error::other("raw SYN unavailable or failed"));
        }
        let value: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let ports = value["ports"]
            .as_array()
            .ok_or_else(|| io::Error::other("invalid probe output"))?;
        let mut result = BTreeSet::new();
        for port in ports {
            let port = port
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| self.ranges.iter().any(|(lo, hi)| (*lo..=*hi).contains(p)))
                .ok_or_else(|| io::Error::other("probe returned an unauthorized port"))?;
            result.insert(port);
        }
        Ok(result.into_iter().collect())
    }
}

struct ProbeDir(PathBuf);
impl ProbeDir {
    fn create() -> io::Result<Self> {
        for _ in 0..100 {
            let path = std::env::temp_dir().join(format!(
                "tandem-raw-probe-{}-{}",
                std::process::id(),
                NEXT_DIR.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other("raw probe directory collision limit"))
    }
}
impl Drop for ProbeDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
