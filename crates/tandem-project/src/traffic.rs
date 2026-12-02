//! HTTP history: exchanges in `http_exchange`, bodies in the content-addressed
//! `blobs/` directory next to the database (ADR 0001, decision 4).

use std::path::{Path, PathBuf};

use rusqlite::types::Value;
use rusqlite::{Row, params_from_iter};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::audit::{self, Event};
use crate::error::{Error, Result, invalid};
use crate::model::{
    BodyRef, Exchange, ExchangeFilter, ExchangeSource, NewBody, NewExchange, Operation, Recorded,
};
use crate::project::{Project, new_id, now_ms};
use crate::rules::ScopeSnapshot;
use crate::target::Target;

const BLOBS_DIR: &str = "blobs";

const SELECT_EXCHANGE: &str = "
    SELECT e.id, e.source, e.started_at, e.duration_ms, e.client_addr, e.method, e.url,
           e.http_version, e.request_headers, e.request_body_sha256, e.request_body_size,
           rb.size, e.status, e.response_headers, e.response_body_sha256,
           e.response_body_size, sb.size, e.error, e.in_scope, e.origin, e.origin_detail,
           e.created_at
    FROM http_exchange e
    LEFT JOIN blob rb ON rb.sha256 = e.request_body_sha256
    LEFT JOIN blob sb ON sb.sha256 = e.response_body_sha256";

/// A body after the storage policy: what goes into the row and, if any, the blob.
struct PreparedBody<'a> {
    size: i64,
    blob: Option<(String, &'a [u8])>,
    media_type: Option<&'a str>,
}

impl Project {
    /// Stores one exchange and its bodies, marking it with the scope decision
    /// at `started_at` for the source's operation. Response bodies of static media are not kept
    /// (design §9.6); everything recorded is untrusted target content.
    pub fn record_exchange(&mut self, new: NewExchange) -> Result<Recorded> {
        let mut recorded = self.record_exchanges(std::slice::from_ref(&new), None)?;
        Ok(recorded.remove(0))
    }

    /// Records traffic under the operation selected by the trusted caller, rather
    /// than inferring it from the source (a native scanner may require exploit).
    pub fn record_exchange_for_operation(
        &mut self,
        new: NewExchange,
        operation: Operation,
    ) -> Result<Recorded> {
        let mut recorded = self.record_exchanges_with_operation(
            std::slice::from_ref(&new),
            None,
            Some(operation),
        )?;
        Ok(recorded.remove(0))
    }

    /// [`Project::record_exchange`] for a batch in one transaction: either
    /// every row lands or none does. Blob files may outlive a failed batch;
    /// they are content-addressed and unreferenced, so they are harmless.
    ///
    /// Replays are audited one by one with their scope decision; `batch` is an
    /// extra audit event for the whole call (a HAR import). Proxied traffic is
    /// not audited: it is passive and would swamp the log.
    pub(crate) fn record_exchanges(
        &mut self,
        list: &[NewExchange],
        batch: Option<Event>,
    ) -> Result<Vec<Recorded>> {
        self.record_exchanges_with_operation(list, batch, None)
    }

    fn record_exchanges_with_operation(
        &mut self,
        list: &[NewExchange],
        batch: Option<Event>,
        operation: Option<Operation>,
    ) -> Result<Vec<Recorded>> {
        self.ensure_active()?;
        // One rule snapshot for the batch: a large HAR should not reread the rules per entry.
        let scope = self.scope_snapshot()?;
        let staged = list
            .iter()
            .map(|new| {
                stage_exchange(
                    &scope,
                    new,
                    operation.unwrap_or(new.source.scope_operation()),
                )
            })
            .collect::<Result<Vec<_>>>()?;

        let dir = self.blobs_dir();
        for body in staged.iter().flat_map(Staged::bodies) {
            if let Some((sha, bytes)) = &body.blob {
                write_blob(&dir, sha, bytes)?;
            }
        }

        let now = now_ms();
        let tx = self.conn.transaction()?;
        let mut recorded = Vec::with_capacity(staged.len());
        for item in &staged {
            insert_exchange(&tx, item, now)?;
            if item.new.source == ExchangeSource::Replay {
                audit::append(&tx, replay_event(item), now)?;
            }
            recorded.push(Recorded {
                id: item.id.clone(),
                in_scope: item.in_scope,
            });
        }
        if let Some(event) = batch {
            audit::append(&tx, event, now)?;
        }
        tx.commit()?;
        Ok(recorded)
    }

    pub fn exchange(&self, id: &str) -> Result<Exchange> {
        let mut stmt = self
            .conn
            .prepare(&format!("{SELECT_EXCHANGE} WHERE e.id = ?1"))?;
        let mut rows = stmt.query([id])?;
        match rows.next()? {
            Some(row) => read_exchange(row),
            None => Err(Error::NotFound {
                kind: "exchange",
                id: id.to_owned(),
            }),
        }
    }

    /// History matching `filter`, oldest first.
    pub fn exchanges(&self, filter: &ExchangeFilter) -> Result<Vec<Exchange>> {
        let mut clauses = Vec::new();
        let mut params = Vec::new();
        let mut add = |clause: &str, value: Value| {
            params.push(value);
            clauses.push(clause.replace('?', &format!("?{}", params.len())));
        };
        if let Some(text) = &filter.url_contains {
            add(
                "instr(lower(e.url), lower(?)) > 0",
                Value::Text(text.clone()),
            );
        }
        if let Some(method) = &filter.method {
            add("upper(e.method) = upper(?)", Value::Text(method.clone()));
        }
        if let Some(min) = filter.status_min {
            add("e.status >= ?", Value::Integer(min.into()));
        }
        if let Some(max) = filter.status_max {
            add("e.status <= ?", Value::Integer(max.into()));
        }
        if let Some(in_scope) = filter.in_scope {
            add("e.in_scope = ?", Value::Integer(in_scope.into()));
        }
        if let Some(source) = filter.source {
            add("e.source = ?", Value::Text(source.as_str().to_owned()));
        }
        if let Some(from) = filter.started_from {
            add("e.started_at >= ?", Value::Integer(from));
        }
        if let Some(before) = filter.started_before {
            add("e.started_at < ?", Value::Integer(before));
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        let limit = filter.limit.map_or(-1, i64::from);
        let sql = format!(
            "{SELECT_EXCHANGE}{where_sql} ORDER BY e.started_at, e.rowid LIMIT {limit} OFFSET {}",
            filter.offset
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt.query(params_from_iter(params))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(read_exchange(row)?);
        }
        Ok(out)
    }

    /// Reads a stored body and checks it still matches its hash.
    pub fn read_blob(&self, sha256: &str) -> Result<Vec<u8>> {
        if !is_sha256_hex(sha256) {
            return Err(invalid(
                "blob hash",
                sha256,
                "not a lowercase SHA-256 hex digest",
            ));
        }
        let path = blob_path(&self.blobs_dir(), sha256);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::NotFound {
                    kind: "blob",
                    id: sha256.to_owned(),
                });
            }
            Err(source) => return Err(Error::Io { path, source }),
        };
        if sha256_hex(&bytes) != sha256 {
            return Err(Error::BlobCorrupt {
                sha256: sha256.to_owned(),
            });
        }
        Ok(bytes)
    }

    pub(crate) fn blobs_dir(&self) -> PathBuf {
        self.path().with_file_name(BLOBS_DIR)
    }
}

/// A replay is an active request the operator sent; its scope decision is
/// what the audit needs, not its bodies.
fn replay_event(item: &Staged<'_>) -> Event {
    Event {
        name: "replay.recorded",
        actor: Some(item.new.origin),
        data: json!({
            "exchange_id": item.id,
            "method": item.new.method,
            "url": item.new.url,
            "operation": item.new.source.scope_operation().as_str(),
            "in_scope": item.in_scope,
            "status": item.new.status,
            "error": item.new.error,
        }),
    }
}

fn stage_exchange<'a>(
    scope: &ScopeSnapshot,
    new: &'a NewExchange,
    operation: Operation,
) -> Result<Staged<'a>> {
    if new.method.trim().is_empty() {
        return Err(invalid("method", &new.method, "empty"));
    }
    let in_scope = match Target::url(&new.url) {
        Ok(target) => Some(
            scope
                .check(&target, operation, new.started_at)?
                .is_allowed(),
        ),
        Err(_) => None,
    };

    let request_type = content_type(&new.request_headers);
    let response_type = new.response_headers.as_deref().and_then(content_type);
    let skip_response = response_type.is_some_and(is_static_media);
    Ok(Staged {
        new,
        id: new_id(),
        in_scope,
        request: new
            .request_body
            .as_ref()
            .map(|b| prepare_body(b, request_type, true)),
        response: new
            .response_body
            .as_ref()
            .map(|b| prepare_body(b, response_type, !skip_response)),
    })
}

/// One exchange checked and prepared, waiting for its row.
struct Staged<'a> {
    new: &'a NewExchange,
    id: String,
    in_scope: Option<bool>,
    request: Option<PreparedBody<'a>>,
    response: Option<PreparedBody<'a>>,
}

impl<'a> Staged<'a> {
    fn bodies(&self) -> impl Iterator<Item = &PreparedBody<'a>> {
        self.request.iter().chain(self.response.iter())
    }
}

fn insert_exchange(tx: &rusqlite::Transaction<'_>, item: &Staged<'_>, now: i64) -> Result<()> {
    for body in item.bodies() {
        if let Some((sha, bytes)) = &body.blob {
            tx.execute(
                "INSERT INTO blob (sha256, size, media_type, created_at)
                 VALUES (?1, ?2, ?3, ?4) ON CONFLICT (sha256) DO NOTHING",
                (sha, len_i64(bytes.len()), body.media_type, now),
            )?;
        }
    }
    let sha_of = |b: &Option<PreparedBody<'_>>| {
        b.as_ref()
            .and_then(|b| b.blob.as_ref().map(|(s, _)| s.clone()))
    };
    let new = item.new;
    tx.execute(
        "INSERT INTO http_exchange
           (id, source, started_at, duration_ms, client_addr, method, url, http_version,
            request_headers, request_body_sha256, request_body_size, status,
            response_headers, response_body_sha256, response_body_size, error, in_scope,
            origin, origin_detail, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                 ?17, ?18, ?19, ?20, ?20)",
        rusqlite::params![
            &item.id,
            new.source.as_str(),
            new.started_at,
            new.duration_ms,
            &new.client_addr,
            &new.method,
            &new.url,
            &new.http_version,
            headers_to_json(&new.request_headers),
            sha_of(&item.request),
            item.request.as_ref().map(|b| b.size),
            new.status,
            new.response_headers.as_deref().map(headers_to_json),
            sha_of(&item.response),
            item.response.as_ref().map(|b| b.size),
            &new.error,
            item.in_scope,
            new.origin.as_str(),
            &new.origin_detail,
            now,
        ],
    )?;
    Ok(())
}

fn prepare_body<'a>(
    body: &'a NewBody,
    media_type: Option<&'a str>,
    keep: bool,
) -> PreparedBody<'a> {
    let size = body.original_size.max(body.bytes.len() as u64);
    let blob =
        (keep && !body.bytes.is_empty()).then(|| (sha256_hex(&body.bytes), body.bytes.as_slice()));
    PreparedBody {
        size: i64::try_from(size).unwrap_or(i64::MAX),
        blob,
        media_type,
    }
}

pub(crate) fn len_i64(len: usize) -> i64 {
    i64::try_from(len).unwrap_or(i64::MAX)
}

fn content_type(headers: &[(String, String)]) -> Option<&str> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.as_str())
}

/// Images, fonts, audio and video carry little test value and most of the
/// bytes. SVG is kept: it is markup and can carry script.
fn is_static_media(content_type: &str) -> bool {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let Some((top, sub)) = essence.split_once('/') else {
        return false;
    };
    matches!(top, "image" | "font" | "audio" | "video") && !sub.starts_with("svg")
}

fn headers_to_json(headers: &[(String, String)]) -> String {
    // Serializing strings into a JSON array cannot fail.
    serde_json::to_string(headers).unwrap_or_else(|_| "[]".to_owned())
}

fn headers_from_json(text: &str) -> Result<Vec<(String, String)>> {
    serde_json::from_str(text).map_err(|_| invalid("stored headers", text, "not a header list"))
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn blob_path(dir: &Path, sha256: &str) -> PathBuf {
    dir.join(&sha256[..2]).join(sha256)
}

/// Writes through a temporary name and renames, so a crash never leaves a
/// partial file under a hash name. An existing file is left alone; damage is
/// caught when it is read.
pub(crate) fn write_blob(dir: &Path, sha256: &str, bytes: &[u8]) -> Result<()> {
    let path = blob_path(dir, sha256);
    if path.is_file() {
        return Ok(());
    }
    let io = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::Io { path, source }
    };
    let parent = path.parent().unwrap_or(dir);
    std::fs::create_dir_all(parent).map_err(io(parent))?;
    let tmp = parent.join(format!("{sha256}.{}.tmp", new_id()));
    std::fs::write(&tmp, bytes).map_err(io(&tmp))?;
    if let Err(source) = std::fs::rename(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        // Another writer may have stored the same content first.
        if !path.is_file() {
            return Err(Error::Io { path, source });
        }
    }
    Ok(())
}

fn body_ref(sha256: Option<String>, size: Option<i64>, stored: Option<i64>) -> Option<BodyRef> {
    let to_u64 = |v: i64| u64::try_from(v).unwrap_or(0);
    size.map(|size| BodyRef {
        sha256,
        size: to_u64(size),
        stored: stored.map(to_u64),
    })
}

fn read_exchange(row: &Row<'_>) -> Result<Exchange> {
    let status: Option<i64> = row.get(12)?;
    let status = status
        .map(|s| {
            u16::try_from(s).map_err(|_| invalid("stored status", &s.to_string(), "out of range"))
        })
        .transpose()?;
    let response_headers: Option<String> = row.get(13)?;
    Ok(Exchange {
        id: row.get(0)?,
        source: row.get::<_, String>(1)?.parse()?,
        started_at: row.get(2)?,
        duration_ms: row.get(3)?,
        client_addr: row.get(4)?,
        method: row.get(5)?,
        url: row.get(6)?,
        http_version: row.get(7)?,
        request_headers: headers_from_json(&row.get::<_, String>(8)?)?,
        request_body: body_ref(row.get(9)?, row.get(10)?, row.get(11)?),
        status,
        response_headers: response_headers
            .as_deref()
            .map(headers_from_json)
            .transpose()?,
        response_body: body_ref(row.get(14)?, row.get(15)?, row.get(16)?),
        error: row.get(17)?,
        in_scope: row.get(18)?,
        origin: row.get::<_, String>(19)?.parse()?,
        origin_detail: row.get(20)?,
        created_at: row.get(21)?,
    })
}
