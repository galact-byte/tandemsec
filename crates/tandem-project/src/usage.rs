//! Model cost accounting and the project's cost budget (design §12 M2,
//! ADR 0011).
//!
//! Prices and the budget are set by a human. Usage is recorded after a
//! released request has been answered, priced from the model price at that
//! moment. Token counts are only known once the reply arrives, so the budget
//! is checked before release against what has been spent so far: one
//! request may overshoot the remainder, the next one is denied.

use rusqlite::OptionalExtension;
use serde_json::json;

use crate::audit::{self, Event};
use crate::error::{Error, Result, invalid};
use crate::model::{Actor, ServiceLocality};
use crate::outbound::OutboundService;
use crate::project::{Project, new_id, now_ms, record_change};

/// Amounts per million tokens, in millionths of the user's currency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelPrice {
    pub input_micros_per_mtok: u64,
    pub output_micros_per_mtok: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PricedModel {
    pub service: String,
    pub model: String,
    pub price: ModelPrice,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewUsage {
    pub outbound_record_id: String,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageRecord {
    pub id: String,
    pub outbound_record_id: String,
    pub service: String,
    pub model: String,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    /// `None` when the model has no price or the reply gave no token counts.
    pub cost_micros: Option<u64>,
    pub duration_ms: Option<u64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageSummary {
    pub budget_micros: Option<u64>,
    pub spent_micros: u64,
    pub rows: Vec<UsageRow>,
}

/// Totals for one service and model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageRow {
    pub service: String,
    pub model: String,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_micros: u64,
    /// Calls whose cost is unknown.
    pub unpriced_calls: u64,
}

const MICROS_PER_MTOK: u128 = 1_000_000;

fn to_i64(field: &'static str, v: u64) -> Result<i64> {
    i64::try_from(v).map_err(|_| invalid(field, &v.to_string(), "larger than i64::MAX"))
}

fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// Rounded up, so many tiny calls are never free.
fn cost(price: ModelPrice, input: u64, output: u64) -> u64 {
    let total = u128::from(input) * u128::from(price.input_micros_per_mtok)
        + u128::from(output) * u128::from(price.output_micros_per_mtok);
    u64::try_from(total.div_ceil(MICROS_PER_MTOK)).unwrap_or(u64::MAX)
}

fn show_price(p: Option<ModelPrice>) -> String {
    p.map_or_else(
        || "none".to_owned(),
        |p| format!("{}/{}", p.input_micros_per_mtok, p.output_micros_per_mtok),
    )
}

fn show_budget(b: Option<u64>) -> String {
    b.map_or_else(|| "none".to_owned(), |b| b.to_string())
}

impl Project {
    /// Lowering either price lets more calls through under a budget, so it
    /// needs a reason, like raising a limit.
    pub fn set_model_price(
        &mut self,
        service: &str,
        model: &str,
        price: ModelPrice,
        reason: Option<&str>,
    ) -> Result<()> {
        self.ensure_active()?;
        let model = model.trim();
        if model.is_empty() {
            return Err(invalid("model", model, "empty"));
        }
        let found = self
            .outbound_service(service.trim())?
            .ok_or_else(|| Error::NotFound {
                kind: "outbound service",
                id: service.trim().to_owned(),
            })?;
        let input = to_i64("input price", price.input_micros_per_mtok)?;
        let output = to_i64("output price", price.output_micros_per_mtok)?;
        let current = self.price_for(&found.id, model)?;
        if current == Some(price) {
            return Ok(());
        }
        let reason = reason.map(str::trim).filter(|r| !r.is_empty());
        let lowered = current.is_some_and(|c| {
            price.input_micros_per_mtok < c.input_micros_per_mtok
                || price.output_micros_per_mtok < c.output_micros_per_mtok
        });
        if lowered && reason.is_none() {
            return Err(Error::ConfirmationRequired);
        }
        let now = now_ms();
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO model_price
               (service_id, model, input_micros_per_mtok, output_micros_per_mtok, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)
             ON CONFLICT (service_id, model) DO UPDATE SET
               input_micros_per_mtok = excluded.input_micros_per_mtok,
               output_micros_per_mtok = excluded.output_micros_per_mtok,
               updated_at = excluded.updated_at",
            (&found.id, model, input, output, now),
        )?;
        record_change(
            &tx,
            "model_price",
            &format!("{}/{model}", found.id),
            "price",
            Some(&show_price(current)),
            &show_price(Some(price)),
            Actor::Human,
            reason,
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn model_prices(&self) -> Result<Vec<PricedModel>> {
        let mut stmt = self.conn.prepare(
            "SELECT s.name, p.model, p.input_micros_per_mtok, p.output_micros_per_mtok, p.updated_at
             FROM model_price p JOIN outbound_service s ON s.id = p.service_id
             ORDER BY s.rowid, p.model",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(PricedModel {
                service: row.get(0)?,
                model: row.get(1)?,
                price: ModelPrice {
                    input_micros_per_mtok: to_u64(row.get(2)?),
                    output_micros_per_mtok: to_u64(row.get(3)?),
                },
                updated_at: row.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// `None` means no budget is set.
    pub fn cost_budget(&self) -> Result<Option<u64>> {
        let total: Option<i64> = self.conn.query_row(
            "SELECT total_micros FROM cost_budget WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        Ok(total.map(to_u64))
    }

    /// Setting or lowering a budget takes effect at once; raising or
    /// removing it needs a reason.
    pub fn set_cost_budget(&mut self, budget: Option<u64>, reason: Option<&str>) -> Result<()> {
        self.ensure_active()?;
        let total = budget.map(|b| to_i64("cost budget", b)).transpose()?;
        let current = self.cost_budget()?;
        if current == budget {
            return Ok(());
        }
        let reason = reason.map(str::trim).filter(|r| !r.is_empty());
        let raised = match (current, budget) {
            (Some(c), Some(b)) => b > c,
            (Some(_), None) => true,
            (None, _) => false,
        };
        if raised && reason.is_none() {
            return Err(Error::ConfirmationRequired);
        }
        let now = now_ms();
        let id = self.id().to_owned();
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE cost_budget SET total_micros = ?1, updated_at = ?2 WHERE id = 1",
            (total, now),
        )?;
        record_change(
            &tx,
            "project",
            &id,
            "cost_budget",
            Some(&show_budget(current)),
            &show_budget(budget),
            Actor::Human,
            reason,
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Records what a released request used, priced from the current model
    /// price. Each released record takes at most one usage entry.
    pub fn record_usage(&mut self, new: NewUsage) -> Result<UsageRecord> {
        self.ensure_active()?;
        let record = new.outbound_record_id.trim().to_owned();
        let input = new
            .input_tokens
            .map(|v| to_i64("input tokens", v))
            .transpose()?;
        let output = new
            .output_tokens
            .map(|v| to_i64("output tokens", v))
            .transpose()?;
        let duration = new.duration_ms.map(|v| to_i64("duration", v)).transpose()?;
        let now = now_ms();
        let id = new_id();
        let tx = self.conn.transaction()?;
        let found: Option<(String, String, String)> = tx
            .query_row(
                "SELECT provider, model, decision FROM outbound_record WHERE id = ?1",
                [&record],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let (service, model, decision) = found.ok_or_else(|| Error::NotFound {
            kind: "outbound record",
            id: record.clone(),
        })?;
        if !matches!(decision.as_str(), "allowed" | "approved") {
            return Err(Error::NotReleased(record));
        }
        let used: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM usage_record WHERE outbound_record_id = ?1",
                [&record],
                |row| row.get(0),
            )
            .optional()?;
        if used.is_some() {
            return Err(invalid(
                "outbound record",
                &record,
                "usage already recorded",
            ));
        }
        let price: Option<(i64, i64)> = tx
            .query_row(
                "SELECT p.input_micros_per_mtok, p.output_micros_per_mtok
                 FROM model_price p JOIN outbound_service s ON s.id = p.service_id
                 WHERE s.name = ?1 AND p.model = ?2",
                [&service, &model],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let price = price.map(|(i, o)| ModelPrice {
            input_micros_per_mtok: to_u64(i),
            output_micros_per_mtok: to_u64(o),
        });
        let cost_micros = match (price, new.input_tokens, new.output_tokens) {
            (Some(p), Some(i), Some(o)) => Some(cost(p, i, o)),
            _ => None,
        };
        tx.execute(
            "INSERT INTO usage_record
               (id, provider, model, input_tokens, output_tokens, cost_micros, duration_ms,
                created_at, outbound_record_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            rusqlite::params![
                &id,
                &service,
                &model,
                input,
                output,
                cost_micros.map(|c| i64::try_from(c).unwrap_or(i64::MAX)),
                duration,
                now,
                &record,
            ],
        )?;
        audit::append(
            &tx,
            Event {
                name: "usage.recorded",
                actor: None,
                data: json!({
                    "id": id,
                    "record": record,
                    "service": service,
                    "model": model,
                    "input_tokens": new.input_tokens,
                    "output_tokens": new.output_tokens,
                    "cost_micros": cost_micros,
                }),
            },
            now,
        )?;
        tx.commit()?;
        Ok(UsageRecord {
            id,
            outbound_record_id: record,
            service,
            model,
            input_tokens: new.input_tokens,
            output_tokens: new.output_tokens,
            cost_micros,
            duration_ms: new.duration_ms,
            created_at: now,
        })
    }

    pub fn usage_summary(&self) -> Result<UsageSummary> {
        let mut stmt = self.conn.prepare(
            "SELECT provider, model, count(*), coalesce(sum(input_tokens), 0),
                    coalesce(sum(output_tokens), 0), coalesce(sum(cost_micros), 0),
                    sum(cost_micros IS NULL)
             FROM usage_record GROUP BY provider, model ORDER BY min(rowid)",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(UsageRow {
                service: row.get::<_, Option<String>>(0)?.unwrap_or_default(),
                model: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                calls: to_u64(row.get(2)?),
                input_tokens: to_u64(row.get(3)?),
                output_tokens: to_u64(row.get(4)?),
                cost_micros: to_u64(row.get(5)?),
                unpriced_calls: to_u64(row.get(6)?),
            })
        })?;
        Ok(UsageSummary {
            budget_micros: self.cost_budget()?,
            spent_micros: self.spent_micros()?,
            rows: rows.collect::<rusqlite::Result<_>>()?,
        })
    }

    fn spent_micros(&self) -> Result<u64> {
        let spent: i64 = self.conn.query_row(
            "SELECT coalesce(sum(cost_micros), 0) FROM usage_record",
            [],
            |row| row.get(0),
        )?;
        Ok(to_u64(spent))
    }

    fn price_for(&self, service_id: &str, model: &str) -> Result<Option<ModelPrice>> {
        let price: Option<(i64, i64)> = self
            .conn
            .query_row(
                "SELECT input_micros_per_mtok, output_micros_per_mtok FROM model_price
                 WHERE service_id = ?1 AND model = ?2",
                [service_id, model],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(price.map(|(i, o)| ModelPrice {
            input_micros_per_mtok: to_u64(i),
            output_micros_per_mtok: to_u64(o),
        }))
    }

    /// Why the budget refuses a request to `model` on `service`, if it does.
    /// Unpriced local models are free; unpriced external ones cannot be
    /// accounted for, so a budget refuses them.
    pub(crate) fn budget_denial(
        &self,
        service: &OutboundService,
        model: &str,
    ) -> Result<Option<&'static str>> {
        let Some(budget) = self.cost_budget()? else {
            return Ok(None);
        };
        Ok(match self.price_for(&service.id, model)? {
            None if service.locality == ServiceLocality::External => {
                Some("no price is set for this model, so the cost budget cannot be enforced")
            }
            None => None,
            Some(_) if self.spent_micros()? >= budget => Some("the cost budget is used up"),
            Some(_) => None,
        })
    }

    /// The budget-related part of a preview fingerprint.
    pub(crate) fn cost_fingerprint(
        &self,
        service: Option<&OutboundService>,
        model: &str,
    ) -> Result<String> {
        let price = match service {
            Some(s) => self.price_for(&s.id, model)?,
            None => None,
        };
        Ok(format!(
            "{}|{}|{}",
            show_budget(self.cost_budget()?),
            self.spent_micros()?,
            show_price(price),
        ))
    }
}
