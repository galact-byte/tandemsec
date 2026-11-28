//! Imports SARIF 2.1.0 results from static analysers as code observations on a
//! repository snapshot (design §9.3, M3). The document is untrusted target data:
//! everything is validated before anything is stored, and one bad result
//! rejects the whole import.
//!
//! Field use follows the SARIF 2.1.0 schema and Opengrep's writer
//! (`src/osemgrep/reporting/Sarif_output.ml`): rule tags carry `CWE-…` and
//! `<X> CONFIDENCE`, `properties.security-severity` carries a CVSS score, and
//! in-source suppressions (`nosemgrep`) appear under `suppressions`.

use std::collections::{BTreeSet, HashMap};

use rusqlite::Transaction;
use serde_json::{Value, json};

use crate::audit::{self, Event as AuditEvent};
use crate::error::{Error, Result};
use crate::findings::insert_observation;
use crate::model::{
    Actor, CodeLocation, Confidence, EvidenceKind, Location, NewEvidence, NewObservation,
    ObservationAdded, Severity,
};
use crate::project::{Project, now_ms};
use crate::redaction::Sealer;
use crate::traffic::sha256_hex;

const TOOL: &str = "sarif";

/// What a SARIF import stored.
#[derive(Debug)]
pub struct SarifImport {
    pub observations: Vec<ObservationAdded>,
    /// Suppressed or passing results that were not stored.
    pub skipped: usize,
    /// Problems the tool reported about its own run (e.g. files it could not
    /// parse), as `<id>: <message>`; they mean parts of the code went unscanned.
    pub tool_errors: Vec<String>,
}

impl Project {
    /// Imports a SARIF log whose artifact URIs are relative to the snapshot of
    /// `repository_id`, in one transaction. Results become untrusted tool
    /// observations with the raw result kept as evidence; suppressed and
    /// passing results are counted as skipped.
    pub fn import_sarif(&mut self, repository_id: &str, output: &[u8]) -> Result<SarifImport> {
        self.import_sarif_with(repository_id, output, |_, _, _| Ok(()))
    }

    /// [`Project::import_sarif`] with `prepare` run inside the import
    /// transaction before the document is validated; it may rewrite the
    /// document (e.g. seal secrets) and its writes commit or roll back with
    /// the import.
    pub(crate) fn import_sarif_with(
        &mut self,
        repository_id: &str,
        output: &[u8],
        prepare: impl FnOnce(&Transaction, Option<&Sealer>, &mut Value) -> Result<()>,
    ) -> Result<SarifImport> {
        self.ensure_active()?;
        let repository = self.repository(repository_id)?;
        let bad = |reason: String| Error::InvalidToolOutput { tool: TOOL, reason };
        let text = std::str::from_utf8(output).map_err(|e| bad(format!("not UTF-8 ({e})")))?;
        let mut doc: Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .map_err(|e| bad(format!("not JSON ({e})")))?;

        let dir = self.blobs_dir();
        let tx = self.conn.transaction()?;
        prepare(&tx, self.sealer.as_ref(), &mut doc)?;
        let parsed = parse(&doc).map_err(bad)?;
        let mut out = SarifImport {
            observations: Vec::new(),
            skipped: parsed.skipped,
            tool_errors: parsed.tool_errors,
        };
        let mut tools = BTreeSet::new();
        for result in parsed.results {
            tools.insert(result.tool.clone());
            let new = NewObservation {
                title: result.title,
                asset_id: repository.asset_id.clone(),
                vuln_class: Some(result.vuln_class),
                location: result.file.map(|(file_path, region)| {
                    Location::Code(CodeLocation {
                        repository_id: repository.id.clone(),
                        file_path,
                        start_line: region[0],
                        start_column: region[1],
                        end_line: region[2],
                        end_column: region[3],
                    })
                }),
                severity: Some(result.severity),
                confidence: result.confidence,
                detail: (!result.detail.is_empty()).then(|| result.detail.join("\n")),
                evidence: vec![NewEvidence::Content {
                    kind: EvidenceKind::ToolOutput,
                    bytes: result.raw,
                    media_type: Some("application/json".to_owned()),
                    caption: Some(format!("{} SARIF result", result.tool)),
                }],
                origin: Actor::Tool,
                origin_detail: Some(result.tool),
            };
            out.observations.push(insert_observation(&tx, &dir, &new)?);
        }
        let origin_detail = if tools.is_empty() {
            TOOL.to_owned()
        } else {
            tools.into_iter().collect::<Vec<_>>().join(", ")
        };
        let event = AuditEvent {
            name: "tool.imported",
            actor: None,
            data: json!({
                "tool": TOOL,
                "origin_detail": origin_detail,
                "repository_id": repository.id,
                "bytes": output.len(),
                "sha256": sha256_hex(output),
                "observations": out.observations.len(),
                "skipped": out.skipped,
                "tool_errors": out.tool_errors.len(),
            }),
        };
        audit::append(&tx, event, now_ms())?;
        tx.commit()?;
        Ok(out)
    }
}

type Parse<T> = std::result::Result<T, String>;

/// start line, start column, end line, end column
type Region = [Option<u32>; 4];

struct SarifResult {
    tool: String,
    title: String,
    vuln_class: String,
    file: Option<(String, Region)>,
    severity: Severity,
    confidence: Option<Confidence>,
    detail: Vec<String>,
    raw: Vec<u8>,
}

#[derive(Default)]
struct Parsed {
    results: Vec<SarifResult>,
    skipped: usize,
    tool_errors: Vec<String>,
}

fn parse(doc: &Value) -> Parse<Parsed> {
    if !doc.is_object() {
        return Err("not a SARIF log object".into());
    }
    match doc.get("version").and_then(Value::as_str) {
        Some("2.1.0") => {}
        other => return Err(format!("version {other:?} is not SARIF 2.1.0")),
    }
    let runs = doc
        .get("runs")
        .and_then(Value::as_array)
        .ok_or("missing runs array")?;
    let mut parsed = Parsed::default();
    for (i, run) in runs.iter().enumerate() {
        parse_run(run, &mut parsed).map_err(|e| format!("run {}: {e}", i + 1))?;
    }
    Ok(parsed)
}

fn parse_run(run: &Value, parsed: &mut Parsed) -> Parse<()> {
    let driver = run
        .pointer("/tool/driver")
        .filter(|d| d.is_object())
        .ok_or("missing tool.driver")?;
    let name = text(driver, "/name").ok_or("missing tool.driver.name")?;
    let tool = match text(driver, "/semanticVersion").or_else(|| text(driver, "/version")) {
        Some(v) => format!("{name} {v}"),
        None => name.to_owned(),
    };
    // A run that crashed part-way may have dropped results; importing it as
    // complete would hide that.
    let invocations = match run.get("invocations") {
        Some(list) => list
            .as_array()
            .ok_or("invocations is not an array")?
            .as_slice(),
        None => &[],
    };
    if invocations
        .iter()
        .any(|inv| inv.get("executionSuccessful") == Some(&Value::Bool(false)))
    {
        return Err(format!("{tool} did not finish successfully"));
    }
    for note in invocations
        .iter()
        .filter_map(|inv| inv.get("toolExecutionNotifications")?.as_array())
        .flatten()
    {
        let message = text(note, "/message/text").unwrap_or("(no message)");
        parsed.tool_errors.push(match text(note, "/descriptor/id") {
            Some(id) => format!("{id}: {message}"),
            None => message.to_owned(),
        });
    }
    let rules = rules_by_id(driver)?;
    let Some(results) = run.get("results") else {
        return Ok(());
    };
    let results = results.as_array().ok_or("results is not an array")?;
    for (i, result) in results.iter().enumerate() {
        parse_result(result, &tool, &rules, parsed)
            .map_err(|e| format!("result {}: {e}", i + 1))?;
    }
    Ok(())
}

fn rules_by_id(driver: &Value) -> Parse<HashMap<&str, &Value>> {
    let mut rules = HashMap::new();
    if let Some(list) = driver.get("rules") {
        for rule in list.as_array().ok_or("rules is not an array")? {
            let id = text(rule, "/id").ok_or("rule without id")?;
            rules.insert(id, rule);
        }
    }
    Ok(rules)
}

fn parse_result(
    result: &Value,
    tool: &str,
    rules: &HashMap<&str, &Value>,
    parsed: &mut Parsed,
) -> Parse<()> {
    if !result.is_object() {
        return Err("not an object".into());
    }
    let rule_id = text(result, "/ruleId")
        .or_else(|| text(result, "/rule/id"))
        .ok_or("missing ruleId")?;
    let title = text(result, "/message/text").ok_or("missing message.text")?;
    // Passing checks are not issues; suppressed ones were dismissed in source
    // (status absent or "accepted"; "underReview"/"rejected" still count).
    let kind = text(result, "/kind").unwrap_or("fail");
    let suppressed = result
        .get("suppressions")
        .and_then(Value::as_array)
        .is_some_and(|s| {
            s.iter()
                .any(|s| matches!(text(s, "/status"), None | Some("accepted")))
        });
    if matches!(kind, "pass" | "notApplicable") || suppressed {
        parsed.skipped += 1;
        return Ok(());
    }

    let rule = rules.get(rule_id).copied();
    let tags: Vec<&str> = rule
        .and_then(|r| r.pointer("/properties/tags"))
        .and_then(Value::as_array)
        .map(|t| t.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let vuln_class = tags
        .iter()
        .find_map(|t| cwe(t))
        .unwrap_or_else(|| rule_id.to_owned());
    let confidence = tags.iter().find_map(|t| match *t {
        "HIGH CONFIDENCE" => Some(Confidence::High),
        "MEDIUM CONFIDENCE" => Some(Confidence::Medium),
        "LOW CONFIDENCE" => Some(Confidence::Low),
        _ => None,
    });
    if result.get("level").is_some_and(|l| !l.is_string()) {
        return Err("level is not a string".into());
    }
    // SARIF's own default level is "warning".
    let level = text(result, "/level")
        .or_else(|| rule.and_then(|r| text(r, "/defaultConfiguration/level")))
        .unwrap_or("warning");
    let severity = match rule.and_then(|r| r.pointer("/properties/security-severity")) {
        Some(score) => security_severity(score)?,
        None => level_severity(level)?,
    };

    let file = match result.pointer("/locations/0/physicalLocation") {
        Some(physical) => Some(physical_location(physical)?),
        None => None,
    };

    let mut detail = vec![format!("Rule: {rule_id}")];
    detail.extend(
        rule.and_then(|r| text(r, "/fullDescription/text"))
            .map(str::to_owned),
    );
    if !tags.is_empty() {
        detail.push(format!("Tags: {}", tags.join(", ")));
    }
    detail.extend(code_flow(result));

    parsed.results.push(SarifResult {
        tool: tool.to_owned(),
        title: title.to_owned(),
        vuln_class,
        file,
        severity,
        confidence,
        detail,
        raw: serde_json::to_vec(result).map_err(|e| e.to_string())?,
    });
    Ok(())
}

/// `CWE-89: Improper Neutralization…` → `CWE-89`.
fn cwe(tag: &str) -> Option<String> {
    let rest = tag.strip_prefix("CWE-")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    (!digits.is_empty()).then(|| format!("CWE-{digits}"))
}

/// CVSS v3 qualitative bands, as GitHub code scanning reads the property.
fn security_severity(score: &Value) -> Parse<Severity> {
    let value = match score {
        Value::String(s) => s.trim().parse::<f64>().ok(),
        Value::Number(n) => n.as_f64(),
        _ => None,
    }
    .filter(|v| (0.0..=10.0).contains(v))
    .ok_or_else(|| format!("security-severity {score} is not a score from 0 to 10"))?;
    Ok(match value {
        v if v >= 9.0 => Severity::Critical,
        v if v >= 7.0 => Severity::High,
        v if v >= 4.0 => Severity::Medium,
        v if v > 0.0 => Severity::Low,
        _ => Severity::Info,
    })
}

/// Opengrep writes high/critical as `error`, medium as `warning`, low/info as `note`.
fn level_severity(level: &str) -> Parse<Severity> {
    Ok(match level {
        "error" => Severity::High,
        "warning" => Severity::Medium,
        "note" => Severity::Low,
        "none" => Severity::Info,
        other => return Err(format!("unknown level {other:?}")),
    })
}

fn physical_location(physical: &Value) -> Parse<(String, Region)> {
    let uri =
        text(physical, "/artifactLocation/uri").ok_or("location without artifactLocation.uri")?;
    let path = percent_decode(uri)?;
    let mut region = [None; 4];
    for (slot, field) in region
        .iter_mut()
        .zip(["startLine", "startColumn", "endLine", "endColumn"])
    {
        if let Some(v) = physical.pointer(&format!("/region/{field}")) {
            let n = v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| format!("region.{field} {v} is not a line or column number"))?;
            *slot = Some(n);
        }
    }
    // Path shape and existence are checked against the snapshot on insert.
    Ok((path, region))
}

/// SARIF URIs are URI references; tools percent-encode spaces and non-ASCII.
fn percent_decode(uri: &str) -> Parse<String> {
    let bytes = uri.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = uri
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| format!("uri {uri:?} has a bad percent escape"))?;
            out.push(hex);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| format!("uri {uri:?} is not UTF-8"))
}

/// The first thread flow as `Flow: <message> (<file>:<line>)` lines.
fn code_flow(result: &Value) -> Vec<String> {
    let Some(steps) = result
        .pointer("/codeFlows/0/threadFlows/0/locations")
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    steps
        .iter()
        .filter_map(|step| {
            let location = step.get("location")?;
            let message = text(location, "/message/text");
            let file = text(location, "/physicalLocation/artifactLocation/uri");
            let line = location
                .pointer("/physicalLocation/region/startLine")
                .and_then(Value::as_u64);
            let place = match (file, line) {
                (Some(f), Some(l)) => Some(format!("{f}:{l}")),
                (Some(f), None) => Some(f.to_owned()),
                _ => None,
            };
            match (message, place) {
                (Some(m), Some(p)) => Some(format!("Flow: {m} ({p})")),
                (Some(m), None) => Some(format!("Flow: {m}")),
                (None, Some(p)) => Some(format!("Flow: {p}")),
                (None, None) => None,
            }
        })
        .collect()
}

fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}
