//! Removing traffic bodies once an engagement is over (design §9.6): history
//! metadata, the audit log and the evidence of reported findings stay.

use serde_json::json;

use crate::audit::{self, Event};
use crate::error::{Error, Result, invalid};
use crate::model::{Actor, ProjectStatus};
use crate::project::{Project, now_ms};
use crate::traffic::blob_path;

/// What [`Project::purge_traffic_bodies`] removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BodyPurge {
    /// Exchanges whose request or response body reference was dropped.
    pub exchanges: u64,
    /// Blobs deleted because nothing referenced them any more.
    pub blobs: u64,
    /// Stored size of those blobs.
    pub bytes: u64,
}

/// Exchanges cited by findings that go into the report; their bodies are kept.
const KEPT: &str = "SELECT ev.http_exchange_id
     FROM finding_evidence fe
     JOIN evidence ev ON ev.id = fe.evidence_id
     JOIN finding f ON f.id = fe.finding_id
     WHERE ev.http_exchange_id IS NOT NULL
       AND f.status IN ('confirmed', 'fixed', 'pending_retest')";

/// Every column that points at a blob; a blob is deleted only when none does.
const UNREFERENCED: &str = "NOT EXISTS (SELECT 1 FROM http_exchange
                                       WHERE request_body_sha256 = blob.sha256
                                          OR response_body_sha256 = blob.sha256)
     AND NOT EXISTS (SELECT 1 FROM evidence WHERE blob_sha256 = blob.sha256)
     AND NOT EXISTS (SELECT 1 FROM session WHERE transcript_sha256 = blob.sha256)
     AND NOT EXISTS (SELECT 1 FROM report_template WHERE docx_sha256 = blob.sha256)
     AND NOT EXISTS (SELECT 1 FROM outbound_record WHERE content_sha256 = blob.sha256)";

impl Project {
    /// Drops the stored bodies of every exchange that is not evidence of a
    /// confirmed, fixed or pending-retest finding, then deletes blobs nothing
    /// references. Only archived projects qualify: the engagement is over and
    /// no writer can add a reference meanwhile. The purge is audited.
    pub fn purge_traffic_bodies(&mut self, reason: &str) -> Result<BodyPurge> {
        if self.status()? != ProjectStatus::Archived {
            return Err(Error::NotArchived);
        }
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(invalid("reason", reason, "empty"));
        }

        let now = now_ms();
        let tx = self.conn.transaction()?;
        tx.execute(
            "CREATE TEMP TABLE purge_candidate (sha256 TEXT PRIMARY KEY) WITHOUT ROWID",
            [],
        )?;
        tx.execute(
            &format!(
                "INSERT OR IGNORE INTO purge_candidate
                 SELECT sha FROM (
                     SELECT request_body_sha256 AS sha, id FROM http_exchange
                     UNION ALL
                     SELECT response_body_sha256, id FROM http_exchange)
                 WHERE sha IS NOT NULL AND id NOT IN ({KEPT})"
            ),
            [],
        )?;
        let exchanges = tx.execute(
            &format!(
                "UPDATE http_exchange
                 SET request_body_sha256 = NULL, response_body_sha256 = NULL, updated_at = ?1
                 WHERE (request_body_sha256 IS NOT NULL OR response_body_sha256 IS NOT NULL)
                   AND id NOT IN ({KEPT})"
            ),
            [now],
        )?;

        let removed = {
            let mut stmt = tx.prepare(&format!(
                "SELECT sha256, size FROM blob
                 WHERE sha256 IN (SELECT sha256 FROM purge_candidate) AND {UNREFERENCED}"
            ))?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for (sha, _) in &removed {
            tx.execute("DELETE FROM blob WHERE sha256 = ?1", [sha])?;
        }
        tx.execute("DROP TABLE purge_candidate", [])?;

        let purge = BodyPurge {
            exchanges: exchanges as u64,
            blobs: removed.len() as u64,
            bytes: removed.iter().map(|(_, size)| *size as u64).sum(),
        };
        if purge == BodyPurge::default() {
            // Nothing changed; leave the audit log alone.
            return Ok(purge);
        }
        audit::append(
            &tx,
            Event {
                name: "traffic.bodies_purged",
                actor: Some(Actor::Human),
                data: json!({
                    "reason": reason,
                    "exchanges": purge.exchanges,
                    "blobs": purge.blobs,
                    "bytes": purge.bytes,
                }),
            },
            now,
        )?;
        tx.commit()?;

        // Files go only after the rows are gone, so a failure here leaves an
        // unreferenced file behind, never a reference without its file.
        let dir = self.blobs_dir();
        for (sha, _) in &removed {
            let path = blob_path(&dir, sha);
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => return Err(Error::Io { path, source }),
            }
        }
        Ok(purge)
    }
}
