//! Observations, findings and their evidence (design §9.3–9.5, §10).
//!
//! Tools, AI and people all produce observations. Only a person turns one into
//! a finding; after that, observations with the same dedup key (asset + vuln
//! class + location, design §9.4) join the finding as further evidence.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Row};

use crate::error::{Error, Result, invalid};
use crate::model::{
    Actor, CodeLocation, Confidence, Evidence, EvidenceKind, FieldWrite, Finding, FindingField,
    FindingStatus, HttpLocation, Location, NewEvidence, NewObservation, Observation,
    ObservationAdded, ObservationStatus, Severity,
};
use crate::project::{Project, new_id, now_ms, record_change};
use crate::repository::{PreparedCode, prepare_code_location};
use crate::target::parse_web_url;
use crate::traffic::{len_i64, sha256_hex, write_blob};

const OBSERVATION_SELECT: &str = "SELECT o.id, o.title, o.asset_id, o.vuln_class, o.severity,
       o.confidence, o.detail, o.status, o.finding_id, o.origin, o.trust, o.created_at,
       o.updated_at, l.kind, l.url, l.method, l.parameter, l.http_exchange_id,
       l.repository_id, l.file_path, l.start_line, l.start_column, l.end_line, l.end_column,
       o.origin_detail
     FROM observation o LEFT JOIN location l ON l.id = o.location_id";

const FINDING_SELECT: &str = "SELECT f.id, f.asset_id, f.vuln_class, f.dedup_key, f.title,
       f.severity, f.description, f.remediation, f.status, f.origin, f.trust, f.created_at,
       f.updated_at, l.kind, l.url, l.method, l.parameter, l.http_exchange_id,
       l.repository_id, l.file_path, l.start_line, l.start_column, l.end_line, l.end_column,
       f.origin_detail
     FROM finding f LEFT JOIN location l ON l.id = f.location_id";

impl Project {
    /// Stores an observation with its evidence. When a finding with the same
    /// dedup key exists, the observation joins it instead of waiting for review.
    pub fn add_observation(&mut self, new: NewObservation) -> Result<ObservationAdded> {
        self.ensure_active()?;
        let dir = self.blobs_dir();
        let tx = self.conn.transaction()?;
        let added = insert_observation(&tx, &dir, &new)?;
        tx.commit()?;
        Ok(added)
    }

    pub fn observation(&self, id: &str) -> Result<Observation> {
        let mut stmt = self
            .conn
            .prepare(&format!("{OBSERVATION_SELECT} WHERE o.id = ?1"))?;
        let mut rows = stmt.query([id])?;
        match rows.next()? {
            Some(row) => read_observation(row),
            None => Err(Error::NotFound {
                kind: "observation",
                id: id.to_owned(),
            }),
        }
    }

    /// All observations, oldest first.
    pub fn observations(&self) -> Result<Vec<Observation>> {
        let mut stmt = self
            .conn
            .prepare(&format!("{OBSERVATION_SELECT} ORDER BY o.rowid"))?;
        let mut rows = stmt.query([])?;
        let mut list = Vec::new();
        while let Some(row) = rows.next()? {
            list.push(read_observation(row)?);
        }
        Ok(list)
    }

    /// A person confirms observations as findings, all or none. Each joins the
    /// finding with its dedup key, which is created in `triage` when missing.
    /// Returns the finding id for each observation, in order.
    pub fn promote_observations(&mut self, ids: &[&str], reason: &str) -> Result<Vec<String>> {
        self.ensure_active()?;
        let reason = required_text("reason", reason)?;
        let now = now_ms();
        let tx = self.conn.transaction()?;
        let mut findings = Vec::with_capacity(ids.len());
        for &obs_id in ids {
            let obs = tx
                .query_row(
                    "SELECT o.status, o.vuln_class, o.asset_id, o.location_id, o.title,
                            o.severity, o.detail, o.origin, o.origin_detail, o.trust, l.dedup_key
                     FROM observation o LEFT JOIN location l ON l.id = o.location_id
                     WHERE o.id = ?1",
                    [obs_id],
                    |row| {
                        Ok(Promotable {
                            status: row.get(0)?,
                            vuln_class: row.get(1)?,
                            asset_id: row.get(2)?,
                            location_id: row.get(3)?,
                            title: row.get(4)?,
                            severity: row.get(5)?,
                            detail: row.get(6)?,
                            origin: row.get(7)?,
                            origin_detail: row.get(8)?,
                            trust: row.get(9)?,
                            location_key: row.get(10)?,
                        })
                    },
                )
                .optional()?
                .ok_or_else(|| Error::NotFound {
                    kind: "observation",
                    id: obs_id.to_owned(),
                })?;
            if obs.status != ObservationStatus::New.as_str() {
                return Err(invalid(
                    "observation status",
                    &obs.status,
                    "only new observations can be promoted",
                ));
            }
            let Some(class) = obs.vuln_class else {
                return Err(invalid(
                    "vuln class",
                    "",
                    "an observation needs one to become a finding",
                ));
            };
            let key = key_of(obs.asset_id.as_deref(), &class, obs.location_key.as_deref());
            let finding = match finding_by_key(&tx, &key)? {
                Some(existing) => existing,
                None => {
                    let finding = new_id();
                    let severity: Severity = match obs.severity {
                        Some(s) => s.parse()?,
                        None => Severity::Info,
                    };
                    tx.execute(
                        "INSERT INTO finding
                           (id, asset_id, vuln_class, location_id, dedup_key, title, severity,
                            description, status, origin, origin_detail, trust, created_at,
                            updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)",
                        rusqlite::params![
                            &finding,
                            &obs.asset_id,
                            &class,
                            &obs.location_id,
                            &key,
                            &obs.title,
                            severity.as_str(),
                            &obs.detail,
                            FindingStatus::Triage.as_str(),
                            &obs.origin,
                            &obs.origin_detail,
                            &obs.trust,
                            now,
                        ],
                    )?;
                    record_change(
                        &tx,
                        "finding",
                        &finding,
                        "status",
                        None,
                        FindingStatus::Triage.as_str(),
                        Actor::Human,
                        Some(reason),
                        now,
                    )?;
                    finding
                }
            };
            let evidence = observation_evidence_ids(&tx, obs_id)?;
            attach_evidence(&tx, &finding, &evidence, now)?;
            tx.execute(
                "UPDATE observation SET status = ?1, finding_id = ?2, updated_at = ?3
                 WHERE id = ?4",
                (ObservationStatus::Merged.as_str(), &finding, now, obs_id),
            )?;
            record_change(
                &tx,
                "observation",
                obs_id,
                "status",
                Some(ObservationStatus::New.as_str()),
                ObservationStatus::Merged.as_str(),
                Actor::Human,
                Some(reason),
                now,
            )?;
            findings.push(finding);
        }
        tx.commit()?;
        Ok(findings)
    }

    /// A person sets a new observation aside; it keeps its evidence.
    pub fn dismiss_observation(&mut self, id: &str, reason: &str) -> Result<()> {
        self.ensure_active()?;
        let reason = required_text("reason", reason)?;
        let status: String = self
            .conn
            .query_row(
                "SELECT status FROM observation WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| Error::NotFound {
                kind: "observation",
                id: id.to_owned(),
            })?;
        if status != ObservationStatus::New.as_str() {
            return Err(invalid(
                "observation status",
                &status,
                "only new observations can be dismissed",
            ));
        }
        let now = now_ms();
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE observation SET status = ?1, updated_at = ?2 WHERE id = ?3",
            (ObservationStatus::Dismissed.as_str(), now, id),
        )?;
        record_change(
            &tx,
            "observation",
            id,
            "status",
            Some(&status),
            ObservationStatus::Dismissed.as_str(),
            Actor::Human,
            Some(reason),
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn finding(&self, id: &str) -> Result<Finding> {
        let mut stmt = self
            .conn
            .prepare(&format!("{FINDING_SELECT} WHERE f.id = ?1"))?;
        let mut rows = stmt.query([id])?;
        match rows.next()? {
            Some(row) => read_finding(row),
            None => Err(Error::NotFound {
                kind: "finding",
                id: id.to_owned(),
            }),
        }
    }

    /// All findings, oldest first.
    pub fn findings(&self) -> Result<Vec<Finding>> {
        let mut stmt = self
            .conn
            .prepare(&format!("{FINDING_SELECT} ORDER BY f.rowid"))?;
        let mut rows = stmt.query([])?;
        let mut list = Vec::new();
        while let Some(row) = rows.next()? {
            list.push(read_finding(row)?);
        }
        Ok(list)
    }

    /// Evidence of a finding in report order.
    pub fn finding_evidence(&self, finding_id: &str) -> Result<Vec<Evidence>> {
        ensure_exists(&self.conn, "finding", "finding", finding_id)?;
        let mut stmt = self.conn.prepare(
            "SELECT e.id, e.kind, e.http_exchange_id, e.blob_sha256, e.caption, e.origin,
                    e.created_at
             FROM finding_evidence fe JOIN evidence e ON e.id = fe.evidence_id
             WHERE fe.finding_id = ?1 ORDER BY fe.position, e.rowid",
        )?;
        let mut rows = stmt.query([finding_id])?;
        let mut list = Vec::new();
        while let Some(row) = rows.next()? {
            list.push(read_evidence(row)?);
        }
        Ok(list)
    }

    /// Evidence attached to an observation, oldest first.
    pub fn observation_evidence(&self, observation_id: &str) -> Result<Vec<Evidence>> {
        ensure_exists(&self.conn, "observation", "observation", observation_id)?;
        let mut stmt = self.conn.prepare(
            "SELECT e.id, e.kind, e.http_exchange_id, e.blob_sha256, e.caption, e.origin,
                    e.created_at
             FROM observation_evidence oe JOIN evidence e ON e.id = oe.evidence_id
             WHERE oe.observation_id = ?1 ORDER BY e.rowid",
        )?;
        let mut rows = stmt.query([observation_id])?;
        let mut list = Vec::new();
        while let Some(row) = rows.next()? {
            list.push(read_evidence(row)?);
        }
        Ok(list)
    }

    /// Moves a finding through its lifecycle (design §10.2). Tools and AI may only
    /// ask for review; a person's change locks the status against them.
    pub fn set_finding_status(
        &mut self,
        id: &str,
        status: FindingStatus,
        actor: Actor,
        reason: &str,
    ) -> Result<FieldWrite> {
        self.ensure_active()?;
        let reason = required_text("reason", reason)?;
        if actor != Actor::Human && status != FindingStatus::PendingReview {
            return Err(Error::NotPermitted {
                actor,
                action: "set a finding status other than pending_review",
            });
        }
        let current: FindingStatus = self
            .conn
            .query_row("SELECT status FROM finding WHERE id = ?1", [id], |row| {
                row.get::<_, String>(0)
            })
            .optional()?
            .ok_or_else(|| Error::NotFound {
                kind: "finding",
                id: id.to_owned(),
            })?
            .parse()?;
        self.write_finding_field(
            id,
            "status",
            Some(current.as_str()),
            Some(status.as_str()),
            actor,
            Some(reason),
        )
    }

    /// Edits a finding field. `value` is trimmed; an empty description or
    /// remediation clears it. A person's edit locks the field (design §6.7).
    pub fn update_finding(
        &mut self,
        id: &str,
        field: FindingField,
        value: &str,
        actor: Actor,
        reason: Option<&str>,
    ) -> Result<FieldWrite> {
        self.ensure_active()?;
        let value = match field {
            FindingField::Title => Some(required_text("finding title", value)?.to_owned()),
            FindingField::Severity => Some(value.trim().parse::<Severity>()?.as_str().to_owned()),
            FindingField::Description | FindingField::Remediation => {
                optional_text(Some(value)).map(str::to_owned)
            }
        };
        // Column names come from `FindingField::as_str`, never from input.
        let current: Option<String> = self
            .conn
            .query_row(
                &format!("SELECT {} FROM finding WHERE id = ?1", field.as_str()),
                [id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| Error::NotFound {
                kind: "finding",
                id: id.to_owned(),
            })?;
        let reason = reason.and_then(|r| optional_text(Some(r)));
        self.write_finding_field(
            id,
            field.as_str(),
            current.as_deref(),
            value.as_deref(),
            actor,
            reason,
        )
    }

    fn write_finding_field(
        &mut self,
        id: &str,
        column: &'static str,
        current: Option<&str>,
        value: Option<&str>,
        actor: Actor,
        reason: Option<&str>,
    ) -> Result<FieldWrite> {
        if actor != Actor::Human && self.is_locked("finding", id, column)? {
            return Ok(FieldWrite::SkippedLocked);
        }
        if current == value {
            return Ok(FieldWrite::Unchanged);
        }
        let now = now_ms();
        let tx = self.conn.transaction()?;
        tx.execute(
            &format!("UPDATE finding SET {column} = ?1, updated_at = ?2 WHERE id = ?3"),
            (value, now, id),
        )?;
        record_change(
            &tx,
            "finding",
            id,
            column,
            current,
            value.unwrap_or_default(),
            actor,
            reason,
            now,
        )?;
        if actor == Actor::Human {
            tx.execute(
                "INSERT OR IGNORE INTO field_lock (object_type, object_id, field, locked_at)
                 VALUES ('finding', ?1, ?2, ?3)",
                (id, column, now),
            )?;
        }
        tx.commit()?;
        Ok(FieldWrite::Applied)
    }

    /// Names of fields on `id` that a person has edited and locked.
    pub fn finding_locked_fields(&self, id: &str) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT field FROM field_lock
             WHERE object_type = 'finding' AND object_id = ?1
             ORDER BY field",
        )?;
        let rows = stmt.query_map([id], |row| row.get::<_, String>(0))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }
}

struct Promotable {
    status: String,
    vuln_class: Option<String>,
    asset_id: Option<String>,
    location_id: Option<String>,
    title: String,
    severity: Option<String>,
    detail: Option<String>,
    origin: String,
    origin_detail: Option<String>,
    trust: String,
    location_key: Option<String>,
}

enum PreparedLocation {
    Http(PreparedHttp),
    Code(PreparedCode),
}

impl PreparedLocation {
    /// The location part of the dedup key.
    fn key(&self) -> &str {
        match self {
            Self::Http(l) => &l.key,
            Self::Code(l) => &l.key,
        }
    }

    fn exchange(&self) -> Option<&str> {
        match self {
            Self::Http(l) => l.exchange.as_deref(),
            Self::Code(_) => None,
        }
    }
}

struct PreparedHttp {
    url: String,
    method: Option<String>,
    parameter: Option<String>,
    exchange: Option<String>,
    key: String,
}

/// `dir` is the blob directory; snapshots live next to it.
fn prepare_location(
    conn: &Connection,
    dir: &Path,
    location: &Location,
) -> Result<PreparedLocation> {
    match location {
        Location::Http(l) => prepare_http_location(l).map(PreparedLocation::Http),
        Location::Code(l) => {
            let project_dir = dir.parent().unwrap_or(dir);
            prepare_code_location(conn, project_dir, l).map(PreparedLocation::Code)
        }
    }
}

fn prepare_http_location(location: &HttpLocation) -> Result<PreparedHttp> {
    let mut url = parse_web_url("location url", &location.url)?;
    // The query varies between requests to one endpoint; `parameter` names the input.
    url.set_query(None);
    let method = match optional_text(location.method.as_deref()) {
        Some(m) if m.bytes().all(|b| b.is_ascii_alphabetic()) => Some(m.to_ascii_uppercase()),
        Some(m) => return Err(invalid("location method", m, "not an HTTP method")),
        None => None,
    };
    let parameter = optional_text(location.parameter.as_deref()).map(str::to_owned);
    let key = serde_json::json!([
        method.as_deref().unwrap_or_default(),
        url.as_str(),
        parameter.as_deref().unwrap_or_default(),
    ])
    .to_string();
    Ok(PreparedHttp {
        url: url.into(),
        method,
        parameter,
        exchange: optional_text(location.http_exchange_id.as_deref()).map(str::to_owned),
        key,
    })
}

/// Validates and stores one observation on `conn`; the caller owns the transaction.
pub(crate) fn insert_observation(
    conn: &Connection,
    dir: &Path,
    new: &NewObservation,
) -> Result<ObservationAdded> {
    let title = required_text("observation title", &new.title)?;
    let vuln_class = new
        .vuln_class
        .as_deref()
        .map(normalize_vuln_class)
        .transpose()?;
    let location = new
        .location
        .as_ref()
        .map(|l| prepare_location(conn, dir, l))
        .transpose()?;
    if let Some(asset) = &new.asset_id {
        ensure_exists(conn, "asset", "asset", asset)?;
    }
    if let Some(exchange) = location.as_ref().and_then(PreparedLocation::exchange) {
        ensure_exists(conn, "http_exchange", "http exchange", exchange)?;
    }
    let mut hashes = Vec::with_capacity(new.evidence.len());
    for evidence in &new.evidence {
        hashes.push(match evidence {
            NewEvidence::Exchange {
                http_exchange_id, ..
            } => {
                ensure_exists(conn, "http_exchange", "http exchange", http_exchange_id)?;
                None
            }
            NewEvidence::Content { kind, bytes, .. } => {
                if *kind == EvidenceKind::HttpExchange {
                    return Err(invalid(
                        "evidence kind",
                        kind.as_str(),
                        "use NewEvidence::Exchange for HTTP exchanges",
                    ));
                }
                if bytes.is_empty() {
                    return Err(invalid("evidence content", "", "empty"));
                }
                Some(sha256_hex(bytes))
            }
        });
    }

    let finding_id = match &vuln_class {
        Some(class) => {
            let key = dedup_key(new.asset_id.as_deref(), class, location.as_ref());
            finding_by_key(conn, &key)?
        }
        None => None,
    };

    // Blob files are content-addressed, so writing them before the
    // transaction can at worst leave an unreferenced file behind.
    for (evidence, hash) in new.evidence.iter().zip(&hashes) {
        if let (NewEvidence::Content { bytes, .. }, Some(hash)) = (evidence, hash) {
            write_blob(dir, hash, bytes)?;
        }
    }

    let id = new_id();
    let now = now_ms();
    let status = if finding_id.is_some() {
        ObservationStatus::Merged
    } else {
        ObservationStatus::New
    };
    let location_id = location
        .as_ref()
        .map(|l| insert_location(conn, l, new.asset_id.as_deref(), now))
        .transpose()?;
    conn.execute(
        "INSERT INTO observation
           (id, asset_id, vuln_class, location_id, title, severity, confidence, detail,
            status, finding_id, origin, origin_detail, trust, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)",
        rusqlite::params![
            &id,
            &new.asset_id,
            &vuln_class,
            &location_id,
            title,
            new.severity.map(Severity::as_str),
            new.confidence.map(Confidence::as_str),
            optional_text(new.detail.as_deref()),
            status.as_str(),
            &finding_id,
            new.origin.as_str(),
            &new.origin_detail,
            trust(new.origin),
            now,
        ],
    )?;
    let mut evidence_ids = Vec::with_capacity(new.evidence.len());
    for (evidence, hash) in new.evidence.iter().zip(&hashes) {
        let evidence_id = new_id();
        let (kind, exchange, caption) = match evidence {
            NewEvidence::Exchange {
                http_exchange_id,
                caption,
            } => (EvidenceKind::HttpExchange, Some(http_exchange_id), caption),
            NewEvidence::Content {
                kind,
                bytes,
                media_type,
                caption,
            } => {
                conn.execute(
                    "INSERT INTO blob (sha256, size, media_type, created_at)
                     VALUES (?1, ?2, ?3, ?4) ON CONFLICT (sha256) DO NOTHING",
                    (hash, len_i64(bytes.len()), media_type, now),
                )?;
                (*kind, None, caption)
            }
        };
        conn.execute(
            "INSERT INTO evidence
               (id, kind, http_exchange_id, blob_sha256, location_id, caption, origin,
                origin_detail, trust, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
            rusqlite::params![
                &evidence_id,
                kind.as_str(),
                exchange,
                hash,
                &location_id,
                optional_text(caption.as_deref()),
                new.origin.as_str(),
                &new.origin_detail,
                trust(new.origin),
                now,
            ],
        )?;
        conn.execute(
            "INSERT INTO observation_evidence (observation_id, evidence_id) VALUES (?1, ?2)",
            (&id, &evidence_id),
        )?;
        evidence_ids.push(evidence_id);
    }
    if let Some(finding) = &finding_id {
        attach_evidence(conn, finding, &evidence_ids, now)?;
    }
    Ok(ObservationAdded { id, finding_id })
}

fn insert_location(
    conn: &Connection,
    location: &PreparedLocation,
    asset_id: Option<&str>,
    now: i64,
) -> Result<String> {
    let id = new_id();
    match location {
        PreparedLocation::Http(l) => conn.execute(
            "INSERT INTO location
               (id, kind, asset_id, url, method, parameter, http_exchange_id, dedup_key,
                created_at)
             VALUES (?1, 'http', ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                &id,
                asset_id,
                &l.url,
                &l.method,
                &l.parameter,
                &l.exchange,
                &l.key,
                now,
            ],
        )?,
        PreparedLocation::Code(l) => conn.execute(
            "INSERT INTO location
               (id, kind, asset_id, repository_id, commit_hash, file_path, start_line,
                start_column, end_line, end_column, dedup_key, created_at)
             VALUES (?1, 'code', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            rusqlite::params![
                &id,
                asset_id,
                &l.repository_id,
                &l.commit_hash,
                &l.file_path,
                l.start_line,
                l.start_column,
                l.end_line,
                l.end_column,
                &l.key,
                now,
            ],
        )?,
    };
    Ok(id)
}

/// `CWE-<n>` in any case becomes upper case; other classes are kept as given.
fn normalize_vuln_class(input: &str) -> Result<String> {
    let class = input.trim();
    if class.is_empty() {
        return Err(invalid("vuln class", input, "empty"));
    }
    if class
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("cwe-"))
    {
        let number = &class[4..];
        if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid("vuln class", input, "CWE id must be numeric"));
        }
        return Ok(format!("CWE-{number}"));
    }
    Ok(class.to_owned())
}

fn dedup_key(asset: Option<&str>, class: &str, location: Option<&PreparedLocation>) -> String {
    key_of(asset, class, location.map(PreparedLocation::key))
}

fn key_of(asset: Option<&str>, class: &str, location_key: Option<&str>) -> String {
    serde_json::json!([
        asset.unwrap_or_default(),
        class,
        location_key.unwrap_or_default()
    ])
    .to_string()
}

fn finding_by_key(conn: &Connection, key: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT id FROM finding WHERE dedup_key = ?1",
            [key],
            |row| row.get(0),
        )
        .optional()?)
}

fn read_evidence(row: &rusqlite::Row<'_>) -> Result<Evidence> {
    Ok(Evidence {
        id: row.get(0)?,
        kind: row.get::<_, String>(1)?.parse()?,
        http_exchange_id: row.get(2)?,
        blob_sha256: row.get(3)?,
        caption: row.get(4)?,
        origin: row.get::<_, String>(5)?.parse()?,
        created_at: row.get(6)?,
    })
}

fn observation_evidence_ids(conn: &Connection, observation_id: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT oe.evidence_id FROM observation_evidence oe
         JOIN evidence e ON e.id = oe.evidence_id
         WHERE oe.observation_id = ?1 ORDER BY e.rowid",
    )?;
    let ids = stmt
        .query_map([observation_id], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    Ok(ids)
}

/// Appends evidence to a finding after what it already has.
fn attach_evidence(
    conn: &Connection,
    finding_id: &str,
    evidence: &[String],
    now: i64,
) -> Result<()> {
    let next: i64 = conn.query_row(
        "SELECT COALESCE(MAX(position) + 1, 0) FROM finding_evidence WHERE finding_id = ?1",
        [finding_id],
        |row| row.get(0),
    )?;
    for (offset, evidence_id) in (0_i64..).zip(evidence) {
        conn.execute(
            "INSERT OR IGNORE INTO finding_evidence (finding_id, evidence_id, position)
             VALUES (?1, ?2, ?3)",
            (finding_id, evidence_id, next + offset),
        )?;
    }
    conn.execute(
        "UPDATE finding SET updated_at = ?1 WHERE id = ?2",
        (now, finding_id),
    )?;
    Ok(())
}

/// `table` is always a literal from this module.
pub(crate) fn ensure_exists(
    conn: &Connection,
    table: &str,
    kind: &'static str,
    id: &str,
) -> Result<()> {
    conn.query_row(
        &format!("SELECT 1 FROM {table} WHERE id = ?1"),
        [id],
        |_| Ok(()),
    )
    .optional()?
    .ok_or_else(|| Error::NotFound {
        kind,
        id: id.to_owned(),
    })
}

fn required_text<'a>(field: &'static str, value: &'a str) -> Result<&'a str> {
    optional_text(Some(value)).ok_or_else(|| invalid(field, value, "empty"))
}

fn optional_text(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|v| !v.is_empty())
}

/// Only what a person entered is trusted (design §6.2).
fn trust(origin: Actor) -> &'static str {
    if origin == Actor::Human {
        "trusted"
    } else {
        "untrusted"
    }
}

/// Reads `l.kind` and the ten location columns that follow it.
fn read_location(row: &Row<'_>, first: usize) -> Result<Option<Location>> {
    let kind: Option<String> = row.get(first)?;
    Ok(match kind.as_deref() {
        Some("http") => Some(Location::Http(HttpLocation {
            url: row.get(first + 1)?,
            method: row.get(first + 2)?,
            parameter: row.get(first + 3)?,
            http_exchange_id: row.get(first + 4)?,
        })),
        Some("code") => Some(Location::Code(CodeLocation {
            repository_id: row.get(first + 5)?,
            file_path: row.get(first + 6)?,
            start_line: row.get(first + 7)?,
            start_column: row.get(first + 8)?,
            end_line: row.get(first + 9)?,
            end_column: row.get(first + 10)?,
        })),
        Some(other) => return Err(invalid("location kind", other, "unknown")),
        None => None,
    })
}

fn read_observation(row: &Row<'_>) -> Result<Observation> {
    Ok(Observation {
        id: row.get(0)?,
        title: row.get(1)?,
        asset_id: row.get(2)?,
        vuln_class: row.get(3)?,
        severity: row
            .get::<_, Option<String>>(4)?
            .map(|s| s.parse())
            .transpose()?,
        confidence: row
            .get::<_, Option<String>>(5)?
            .map(|s| s.parse())
            .transpose()?,
        detail: row.get(6)?,
        status: row.get::<_, String>(7)?.parse()?,
        finding_id: row.get(8)?,
        origin: row.get::<_, String>(9)?.parse()?,
        trusted: row.get::<_, String>(10)? == "trusted",
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
        location: read_location(row, 13)?,
        origin_detail: row.get(24)?,
    })
}

fn read_finding(row: &Row<'_>) -> Result<Finding> {
    Ok(Finding {
        id: row.get(0)?,
        asset_id: row.get(1)?,
        vuln_class: row.get(2)?,
        dedup_key: row.get(3)?,
        title: row.get(4)?,
        severity: row.get::<_, String>(5)?.parse()?,
        description: row.get(6)?,
        remediation: row.get(7)?,
        status: row.get::<_, String>(8)?.parse()?,
        origin: row.get::<_, String>(9)?.parse()?,
        trusted: row.get::<_, String>(10)? == "trusted",
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
        location: read_location(row, 13)?,
        origin_detail: row.get(24)?,
    })
}
