//! Durable human decisions for transient SDK requests. Raw requests stay in memory.
use crate::audit::{self, Event};
use crate::error::{Result, invalid};
use crate::outbound_http::PREVIEW_TTL_MS;
use crate::project::now_ms;
use crate::{Actor, Approval, HttpOutboundRequest, Project, Verdict};
use rusqlite::OptionalExtension;
use serde_json::{Value, json};

impl Project {
    pub fn queue_http_outbound(
        &mut self,
        run: &str,
        request: HttpOutboundRequest,
    ) -> Result<String> {
        self.ensure_active()?;
        if run.is_empty() || run.len() > 128 || run.chars().any(char::is_control) {
            return Err(invalid("run", "", "invalid outbound run identifier"));
        }
        let (id, preview) = self.prepare_http_outbound(request)?;
        if matches!(preview.verdict(), Verdict::Deny(_)) {
            self.conn
                .execute("DELETE FROM outbound_http_preview WHERE id = ?1", [&id])?;
            return Err(invalid("outbound", "", "request denied by outbound policy"));
        }
        let request = preview.request();
        let summary = json!({"id":id,"run":run,"expires_at":preview.expires_at(),
            "content_sha256":preview.content_sha256(),"raw_targets":preview.raw_targets(),"query":preview.query(),
            "request":{"method":request.method,"url":request.url,"headers":request.headers,"body":request.body,
                "credential":request.credential.as_ref().map(crate::HttpCredential::description)}});
        let now = now_ms();
        let tx = self.conn.transaction()?;
        let changed = tx.execute(
            "INSERT INTO outbound_http_pending (id, run_id, preview_json) SELECT ?1, ?2, ?3 WHERE (SELECT COUNT(*) FROM outbound_http_pending) < 32",
            (&id, run, summary.to_string()),
        )?;
        if changed != 1 {
            tx.execute("DELETE FROM outbound_http_preview WHERE id = ?1", [&id])?;
            tx.commit()?;
            return Err(invalid("outbound", "", "pending request limit reached"));
        }
        audit::append(
            &tx,
            Event {
                name: "outbound_http.pending",
                actor: Some(Actor::Tool),
                data: json!({"id":id,"run":run,"content_sha256":preview.content_sha256()}),
            },
            now,
        )?;
        tx.commit()?;
        Ok(id)
    }

    pub fn pending_http_outbound(&self) -> Result<Vec<Value>> {
        self.ensure_active()?;
        let now = now_ms();
        let mut stmt = self.conn.prepare("SELECT q.preview_json, q.decision FROM outbound_http_pending q JOIN outbound_http_preview p ON p.id = q.id WHERE p.created_at <= ?1 AND p.created_at > ?2 ORDER BY p.created_at, p.id")?;
        let rows = stmt.query_map((now, now.saturating_sub(PREVIEW_TTL_MS)), |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (preview, decision) = row?;
            let mut preview: Value = serde_json::from_str(&preview)
                .map_err(|_| invalid("approval", "", "invalid pending preview record"))?;
            preview["decision"] = decision.map_or(Value::Null, Value::String);
            out.push(preview);
        }
        Ok(out)
    }

    pub fn decide_http_outbound(&mut self, id: &str, approval: Approval) -> Result<()> {
        self.ensure_active()?;
        let (decision, reason) = match approval {
            Approval::Approve(reason) => ("approve", reason),
            Approval::Reject(reason) => ("reject", reason),
            Approval::Policy => {
                return Err(invalid("approval", "", "explicit human decision required"));
            }
        };
        let reason = reason.trim();
        if reason.is_empty() || reason.len() > 4096 {
            return Err(invalid(
                "approval",
                "",
                "nonempty reason up to 4096 bytes required",
            ));
        }
        let now = now_ms();
        let tx = self.conn.transaction()?;
        let changed = tx.execute("UPDATE outbound_http_pending SET decision = ?1, reason = ?2 WHERE id = ?3 AND decision IS NULL AND id IN (SELECT id FROM outbound_http_preview WHERE created_at <= ?4 AND created_at > ?5)", (decision, reason, id, now, now.saturating_sub(PREVIEW_TTL_MS)))?;
        if changed != 1 {
            return Err(invalid(
                "approval",
                "",
                "request missing, expired or already decided",
            ));
        }
        audit::append(
            &tx,
            Event {
                name: "outbound_http.decided",
                actor: Some(Actor::Human),
                data: json!({"id":id,"decision":decision,"reason":reason}),
            },
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn http_approval_decision(&self, id: &str) -> Result<Option<Approval>> {
        self.ensure_active()?;
        let now = now_ms();
        let row: Option<(Option<String>, Option<String>)> = self.conn.query_row("SELECT q.decision, q.reason FROM outbound_http_pending q JOIN outbound_http_preview p ON p.id = q.id WHERE q.id = ?1 AND p.created_at <= ?2 AND p.created_at > ?3", (id, now, now.saturating_sub(PREVIEW_TTL_MS)), |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        match row {
            Some((None, None)) => Ok(None),
            Some((Some(decision), Some(reason))) if decision == "approve" => {
                Ok(Some(Approval::Approve(reason)))
            }
            Some((Some(decision), Some(reason))) if decision == "reject" => {
                Ok(Some(Approval::Reject(reason)))
            }
            _ => Err(invalid(
                "approval",
                "",
                "pending request missing or expired",
            )),
        }
    }

    pub fn cancel_http_outbound_run(&mut self, run: &str) -> Result<usize> {
        let now = now_ms();
        let tx = self.conn.transaction()?;
        let deleted = tx.execute("DELETE FROM outbound_http_preview WHERE id IN (SELECT id FROM outbound_http_pending WHERE run_id = ?1)", [run])?;
        if deleted != 0 {
            audit::append(
                &tx,
                Event {
                    name: "outbound_http.cancelled",
                    actor: Some(Actor::Tool),
                    data: json!({"run":run,"count":deleted}),
                },
                now,
            )?;
        }
        tx.commit()?;
        Ok(deleted)
    }
}
