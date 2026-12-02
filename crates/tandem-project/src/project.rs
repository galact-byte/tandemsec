//! One open project database.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction};
use serde_json::json;
use uuid::Uuid;

use crate::audit::{self, Event};

use crate::error::{Error, Result};
use crate::model::{
    Actor, Asset, AssetAdded, AssetKind, AssetStatus, AutonomyLevel, FieldWrite, NewAsset, NewRule,
    Operation, OutboundLevel, ProjectInfo, ProjectStatus, Rule, RuleStatus, StateChange,
};
use crate::redaction::Sealer;
use crate::rules::{
    Decision, ScopeSnapshot, normalize_rule, operations_from_json, operations_to_json,
};
use crate::target::{Target, host_text, parse_domain, parse_repository, parse_web_url};

pub(crate) const DB_FILE: &str = "project.db";
pub(crate) const SCHEMA_SQL: &str = include_str!("../schema/project-v0.sql");
/// Applied in order after `SCHEMA_SQL`; entry `i` takes version `i` to `i + 1`.
pub(crate) const MIGRATIONS: &[&str] = &[
    include_str!("../schema/project-v1.sql"),
    include_str!("../schema/project-v2.sql"),
    include_str!("../schema/project-v3.sql"),
    include_str!("../schema/project-v4.sql"),
    include_str!("../schema/project-v5.sql"),
    include_str!("../schema/project-v6.sql"),
    include_str!("../schema/project-v7.sql"),
    include_str!("../schema/project-v8.sql"),
];
const SCHEMA_VERSION: &str = "8";

pub(crate) fn now_ms() -> i64 {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
}

pub(crate) fn new_id() -> String {
    Uuid::now_v7().hyphenated().to_string()
}

pub struct Project {
    pub(crate) conn: Connection,
    id: String,
    path: PathBuf,
    /// Present once the redaction data key has been supplied this session.
    pub(crate) sealer: Option<Sealer>,
}

impl std::fmt::Debug for Project {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Project")
            .field("id", &self.id)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Project {
    pub(crate) fn open(path: PathBuf, expected_id: &str) -> Result<Self> {
        // No CREATE flag: opening must never conjure an empty database.
        let mut conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.pragma_update(None, "foreign_keys", true)?;
        // Zero freed pages and cells, so plaintext replaced by ciphertext
        // (redaction entries sealed during migration) does not linger on disk.
        conn.pragma_update(None, "secure_delete", true)?;
        conn.busy_timeout(Duration::from_secs(5))?;

        let version: Option<String> = conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let version = version.unwrap_or_default();
        if version != SCHEMA_VERSION {
            migrate(&mut conn, &version)?;
        }

        let found: String = conn.query_row("SELECT id FROM project", [], |row| row.get(0))?;
        if found != expected_id {
            return Err(Error::ProjectMismatch {
                path,
                expected: expected_id.to_owned(),
                found,
            });
        }
        Ok(Self {
            conn,
            id: found,
            path,
            sealer: None,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// Path of the project database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn info(&self) -> Result<ProjectInfo> {
        let raw = self.conn.query_row(
            "SELECT id, name, scenario, autonomy_level, outbound_level, status, created_at, updated_at
             FROM project",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            },
        )?;
        Ok(ProjectInfo {
            id: raw.0,
            name: raw.1,
            scenario: raw.2.parse()?,
            autonomy_level: raw.3.parse()?,
            outbound_level: raw.4.parse()?,
            status: raw.5.parse()?,
            created_at: raw.6,
            updated_at: raw.7,
        })
    }

    pub(crate) fn status(&self) -> Result<ProjectStatus> {
        let s: String = self
            .conn
            .query_row("SELECT status FROM project", [], |row| row.get(0))?;
        s.parse()
    }

    /// `Err(Error::Archived)` once the project is archived (read-only).
    pub fn ensure_active(&self) -> Result<()> {
        match self.status()? {
            ProjectStatus::Active => Ok(()),
            ProjectStatus::Archived => Err(Error::Archived),
        }
    }

    /// Lowering takes effect at once; raising lets more data leave the machine,
    /// so it needs a non-empty reason that is kept in the history (design §5.3).
    pub fn set_outbound_level(&mut self, level: OutboundLevel, reason: Option<&str>) -> Result<()> {
        self.ensure_active()?;
        let reason = reason.map(str::trim).filter(|r| !r.is_empty());
        let current = self.info()?.outbound_level;
        if current == level {
            return Ok(());
        }
        if current.is_raise_to(level) && reason.is_none() {
            return Err(Error::ConfirmationRequired);
        }
        self.set_project_field("outbound_level", current.as_str(), level.as_str(), reason)
    }

    pub fn set_autonomy_level(&mut self, level: AutonomyLevel, reason: Option<&str>) -> Result<()> {
        self.ensure_active()?;
        let current = self.info()?.autonomy_level;
        if current == level {
            return Ok(());
        }
        let reason = reason.map(str::trim).filter(|r| !r.is_empty());
        // Letting the AI approve its own requests loosens a control (ADR 0015).
        if level == AutonomyLevel::Autonomous && reason.is_none() {
            return Err(Error::ConfirmationRequired);
        }
        self.set_project_field("autonomy_level", current.as_str(), level.as_str(), reason)
    }

    /// Archived projects are read-only and every scope check is denied.
    pub fn archive(&mut self, reason: &str) -> Result<()> {
        self.set_status(ProjectStatus::Archived, reason)
    }

    pub fn reactivate(&mut self, reason: &str) -> Result<()> {
        self.set_status(ProjectStatus::Active, reason)
    }

    fn set_status(&mut self, status: ProjectStatus, reason: &str) -> Result<()> {
        let current = self.status()?;
        if current == status {
            return Ok(());
        }
        let reason = Some(reason.trim()).filter(|r| !r.is_empty());
        self.set_project_field("status", current.as_str(), status.as_str(), reason)
    }

    /// `field` is one of a fixed set of column names, never user input.
    fn set_project_field(
        &mut self,
        field: &'static str,
        old: &str,
        new: &str,
        reason: Option<&str>,
    ) -> Result<()> {
        let now = now_ms();
        let id = self.id.clone();
        let tx = self.conn.transaction()?;
        tx.execute(
            &format!("UPDATE project SET {field} = ?1, updated_at = ?2"),
            (new, now),
        )?;
        record_change(
            &tx,
            "project",
            &id,
            field,
            Some(old),
            new,
            Actor::Human,
            reason,
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Adds a rule. Rules are always human-made (schema `origin = 'human'`).
    pub fn add_rule(&mut self, new: NewRule) -> Result<Rule> {
        self.ensure_active()?;
        let target = normalize_rule(&new)?;
        let now = now_ms();
        let rule = Rule {
            id: new_id(),
            effect: new.effect,
            target_kind: new.target_kind,
            target,
            operations: new.operations,
            window_start: new.window_start,
            window_end: new.window_end,
            rate_limit_rps: new.rate_limit_rps,
            status: RuleStatus::Active,
            created_at: now,
            updated_at: now,
        };
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO authorization_rule
               (id, effect, target_kind, target, operations, window_start, window_end,
                rate_limit_rps, origin, status, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'human', ?9, ?10, ?11)",
            (
                &rule.id,
                rule.effect.as_str(),
                rule.target_kind.as_str(),
                &rule.target,
                operations_to_json(&rule.operations),
                rule.window_start,
                rule.window_end,
                rule.rate_limit_rps,
                rule.status.as_str(),
                rule.created_at,
                rule.updated_at,
            ),
        )?;
        audit::append(
            &tx,
            Event {
                name: "rule.added",
                actor: Some(Actor::Human),
                data: json!({
                    "rule_id": rule.id,
                    "effect": rule.effect.as_str(),
                    "target_kind": rule.target_kind.as_str(),
                    "target": rule.target,
                    // Always a JSON array; written as one rather than as a string.
                    "operations": serde_json::from_str::<serde_json::Value>(
                        &operations_to_json(&rule.operations),
                    )
                    .unwrap_or_default(),
                    "window_start": rule.window_start,
                    "window_end": rule.window_end,
                    "rate_limit_rps": rule.rate_limit_rps,
                }),
            },
            now,
        )?;
        tx.commit()?;
        Ok(rule)
    }

    /// All rules, in creation order.
    pub fn rules(&self) -> Result<Vec<Rule>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, effect, target_kind, target, operations, window_start, window_end,
                    rate_limit_rps, status, created_at, updated_at
             FROM authorization_rule ORDER BY rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<i64>>(5)?,
                row.get::<_, Option<i64>>(6)?,
                row.get::<_, Option<f64>>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, i64>(10)?,
            ))
        })?;
        let mut rules = Vec::new();
        for raw in rows {
            let raw = raw?;
            rules.push(Rule {
                id: raw.0,
                effect: raw.1.parse()?,
                target_kind: raw.2.parse()?,
                target: raw.3,
                operations: operations_from_json(&raw.4)?,
                window_start: raw.5,
                window_end: raw.6,
                rate_limit_rps: raw.7,
                status: raw.8.parse()?,
                created_at: raw.9,
                updated_at: raw.10,
            });
        }
        Ok(rules)
    }

    pub fn set_rule_status(
        &mut self,
        rule_id: &str,
        status: RuleStatus,
        reason: &str,
    ) -> Result<()> {
        self.ensure_active()?;
        let current: Option<String> = self
            .conn
            .query_row(
                "SELECT status FROM authorization_rule WHERE id = ?1",
                [rule_id],
                |row| row.get(0),
            )
            .optional()?;
        let current: RuleStatus = current
            .ok_or_else(|| Error::NotFound {
                kind: "authorization rule",
                id: rule_id.to_owned(),
            })?
            .parse()?;
        if current == status {
            return Ok(());
        }
        let now = now_ms();
        let reason = Some(reason.trim()).filter(|r| !r.is_empty());
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE authorization_rule SET status = ?1, updated_at = ?2 WHERE id = ?3",
            (status.as_str(), now, rule_id),
        )?;
        record_change(
            &tx,
            "authorization_rule",
            rule_id,
            "status",
            Some(current.as_str()),
            status.as_str(),
            Actor::Human,
            reason,
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Decides whether `op` against `target` is authorized at `now_ms`
    /// (milliseconds since the Unix epoch). See ADR 0002.
    pub fn check_scope(&self, target: &Target, op: Operation, now_ms: i64) -> Result<Decision> {
        self.scope_snapshot()?.check(target, op, now_ms)
    }

    pub fn scope_snapshot(&self) -> Result<ScopeSnapshot> {
        Ok(ScopeSnapshot {
            rules: self.rules()?,
            archived: self.status()? == ProjectStatus::Archived,
        })
    }

    /// Adds an asset, or returns the existing one with the same kind and
    /// normalized value. Only human-entered assets are trusted (design §6.2).
    pub fn add_asset(&mut self, new: NewAsset) -> Result<AssetAdded> {
        self.ensure_active()?;
        upsert_asset(&self.conn, &new)
    }

    /// All assets, in creation order.
    pub fn assets(&self) -> Result<Vec<Asset>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, value, origin, trust, status, created_at, updated_at
             FROM asset ORDER BY rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })?;
        let mut assets = Vec::new();
        for raw in rows {
            let raw = raw?;
            assets.push(Asset {
                id: raw.0,
                kind: raw.1.parse()?,
                value: raw.2,
                origin: raw.3.parse()?,
                trusted: raw.4 == "trusted",
                status: raw.5.parse()?,
                created_at: raw.6,
                updated_at: raw.7,
            });
        }
        Ok(assets)
    }

    /// Changes an asset's status. A human change locks the field, after which
    /// tool and AI writes are skipped (design §6.7).
    pub fn set_asset_status(
        &mut self,
        asset_id: &str,
        status: AssetStatus,
        actor: Actor,
        reason: Option<&str>,
    ) -> Result<FieldWrite> {
        self.ensure_active()?;
        let current: Option<String> = self
            .conn
            .query_row(
                "SELECT status FROM asset WHERE id = ?1",
                [asset_id],
                |row| row.get(0),
            )
            .optional()?;
        let current: AssetStatus = current
            .ok_or_else(|| Error::NotFound {
                kind: "asset",
                id: asset_id.to_owned(),
            })?
            .parse()?;
        if actor != Actor::Human && self.is_locked("asset", asset_id, "status")? {
            return Ok(FieldWrite::SkippedLocked);
        }
        if current == status {
            return Ok(FieldWrite::Unchanged);
        }
        let now = now_ms();
        let reason = reason.map(str::trim).filter(|r| !r.is_empty());
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE asset SET status = ?1, updated_at = ?2 WHERE id = ?3",
            (status.as_str(), now, asset_id),
        )?;
        record_change(
            &tx,
            "asset",
            asset_id,
            "status",
            Some(current.as_str()),
            status.as_str(),
            actor,
            reason,
            now,
        )?;
        if actor == Actor::Human {
            tx.execute(
                "INSERT OR IGNORE INTO field_lock (object_type, object_id, field, locked_at)
                 VALUES ('asset', ?1, 'status', ?2)",
                (asset_id, now),
            )?;
        }
        tx.commit()?;
        Ok(FieldWrite::Applied)
    }

    pub(crate) fn is_locked(
        &self,
        object_type: &str,
        object_id: &str,
        field: &str,
    ) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM field_lock WHERE object_type = ?1 AND object_id = ?2 AND field = ?3",
                (object_type, object_id, field),
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// State changes of one object, oldest first.
    pub fn history(&self, object_type: &str, object_id: &str) -> Result<Vec<StateChange>> {
        let mut stmt = self.conn.prepare(
            "SELECT object_type, object_id, field, old_value, new_value, actor, reason, changed_at
             FROM state_change WHERE object_type = ?1 AND object_id = ?2 ORDER BY rowid",
        )?;
        let rows = stmt.query_map((object_type, object_id), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })?;
        let mut changes = Vec::new();
        for raw in rows {
            let raw = raw?;
            changes.push(StateChange {
                object_type: raw.0,
                object_id: raw.1,
                field: raw.2,
                old_value: raw.3,
                new_value: raw.4,
                actor: raw.5.parse()?,
                reason: raw.6,
                changed_at: raw.7,
            });
        }
        Ok(changes)
    }
}

/// Brings an older database up to `SCHEMA_VERSION` in one transaction;
/// unknown and newer versions are refused untouched.
fn migrate(conn: &mut Connection, version: &str) -> Result<()> {
    let from = version
        .parse::<usize>()
        .ok()
        .filter(|v| *v < MIGRATIONS.len())
        .ok_or_else(|| Error::UnsupportedSchema(version.to_owned()))?;
    let tx = conn.transaction()?;
    for sql in &MIGRATIONS[from..] {
        tx.execute_batch(sql)?;
    }
    tx.commit()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record_change(
    tx: &Transaction<'_>,
    object_type: &str,
    object_id: &str,
    field: &str,
    old: Option<&str>,
    new: &str,
    actor: Actor,
    reason: Option<&str>,
    now: i64,
) -> Result<()> {
    tx.execute(
        "INSERT INTO state_change
           (id, object_type, object_id, field, old_value, new_value, actor, reason, changed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        (
            new_id(),
            object_type,
            object_id,
            field,
            old,
            new,
            actor.as_str(),
            reason,
            now,
        ),
    )?;
    audit::append(
        tx,
        Event {
            name: "state.changed",
            actor: Some(actor),
            data: json!({
                "object_type": object_type,
                "object_id": object_id,
                "field": field,
                "old": old,
                "new": new,
                "reason": reason,
            }),
        },
        now,
    )
}

/// Inserts an asset unless one with the same kind and normalized value exists.
pub(crate) fn upsert_asset(conn: &Connection, new: &NewAsset) -> Result<AssetAdded> {
    const FIELD: &str = "asset value";
    let value = match new.kind {
        AssetKind::Host => host_text(FIELD, &new.value)?,
        AssetKind::Domain => parse_domain(FIELD, &new.value)?,
        AssetKind::Url => parse_web_url(FIELD, &new.value)?.into(),
        AssetKind::Repository => parse_repository(FIELD, &new.value)?,
    };
    let trust = if new.origin == Actor::Human {
        "trusted"
    } else {
        "untrusted"
    };
    let now = now_ms();
    let id = new_id();
    let inserted = conn.execute(
        "INSERT INTO asset (id, kind, value, origin, origin_detail, trust, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
         ON CONFLICT (kind, value) DO NOTHING",
        (
            &id,
            new.kind.as_str(),
            &value,
            new.origin.as_str(),
            &new.origin_detail,
            trust,
            now,
        ),
    )?;
    if inserted == 1 {
        return Ok(AssetAdded { id, created: true });
    }
    let id = conn.query_row(
        "SELECT id FROM asset WHERE kind = ?1 AND value = ?2",
        (new.kind.as_str(), &value),
        |row| row.get(0),
    )?;
    Ok(AssetAdded { id, created: false })
}
