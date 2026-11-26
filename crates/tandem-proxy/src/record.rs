//! Exchange records: one JSON line per exchange plus raw body files.

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::ProxyError;

pub(crate) const INDEX_FILE: &str = "exchanges.jsonl";
const BODY_DIR: &str = "bodies";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExchangeRecord {
    pub id: u64,
    pub started_at_ms: u64,
    pub duration_ms: u64,
    pub client_addr: String,
    pub method: String,
    pub url: String,
    pub http_version: String,
    pub request_headers: Vec<[String; 2]>,
    pub request_body: Option<BodyRecord>,
    pub status: Option<u16>,
    pub response_headers: Vec<[String; 2]>,
    pub response_body: Option<BodyRecord>,
    /// Upstream failure; set instead of `status` when no response arrived.
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BodyRecord {
    /// Bytes that passed through the proxy.
    pub size: u64,
    /// Bytes kept on disk (capped by `max_body_bytes`).
    pub stored: u64,
    /// False when the stream was cut off or failed before its end.
    pub complete: bool,
    /// Path relative to the traffic directory; `None` when nothing was stored.
    pub file: Option<String>,
}

pub(crate) struct Finished {
    pub record: ExchangeRecord,
    pub request_bytes: Vec<u8>,
    pub response_bytes: Vec<u8>,
}

/// Reads all records; a trailing line without newline is an in-progress
/// write and is skipped rather than reported as corruption.
pub fn read_records(dir: &Path) -> Result<Vec<ExchangeRecord>, ProxyError> {
    let path = dir.join(INDEX_FILE);
    let file = match fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut records = Vec::new();
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let mut number = 0;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        number += 1;
        if !line.ends_with('\n') {
            break;
        }
        let record =
            serde_json::from_str(line.trim_end()).map_err(|source| ProxyError::Record {
                line: number,
                source,
            })?;
        records.push(record);
    }
    Ok(records)
}

/// Blocking writer loop; ends when every sender (handlers, exchanges) is gone.
pub(crate) fn write_loop(mut rx: UnboundedReceiver<Finished>, dir: PathBuf) {
    while let Some(finished) = rx.blocking_recv() {
        // A failed write must not take the proxy down; the traffic itself is
        // unaffected. M1 surfaces this through the audit log instead.
        if let Err(e) = write_one(&dir, finished) {
            eprintln!("tandem-proxy: failed to store exchange: {e}");
        }
    }
}

fn write_one(dir: &Path, mut finished: Finished) -> Result<(), ProxyError> {
    let id = finished.record.id;
    store_body(
        dir,
        &mut finished.record.request_body,
        &finished.request_bytes,
        id,
        "req",
    )?;
    store_body(
        dir,
        &mut finished.record.response_body,
        &finished.response_bytes,
        id,
        "res",
    )?;
    let mut line = serde_json::to_string(&finished.record)
        .map_err(|source| ProxyError::Record { line: 0, source })?;
    line.push('\n');
    let mut index = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(INDEX_FILE))?;
    index.write_all(line.as_bytes())?; // single write so readers see whole lines
    Ok(())
}

fn store_body(
    dir: &Path,
    body: &mut Option<BodyRecord>,
    bytes: &[u8],
    id: u64,
    side: &str,
) -> Result<(), ProxyError> {
    let Some(body) = body else { return Ok(()) };
    if bytes.is_empty() {
        return Ok(());
    }
    let relative = format!("{BODY_DIR}/{id}-{side}.bin");
    fs::create_dir_all(dir.join(BODY_DIR))?;
    fs::write(dir.join(&relative), bytes)?;
    body.file = Some(relative);
    Ok(())
}
