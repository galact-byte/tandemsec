//! Report template tier 2 (design §12 M2): a model reads the outline of a sample
//! report and proposes edits that turn its values into tier-1 placeholders.
//!
//! The reply is untrusted. It can only name edits from a closed set, every
//! edit is checked against the sample's outline, and the result must render
//! against example data before it is written. The template is saved as a
//! draft that `report` refuses until a person has reviewed and accepted it.

use serde_json::{Map, Value, json};
use tandem_docx::{Block, Edit, Image, Images};
use tandem_project::{MessageRole, OutboundMessage};

use crate::{Error, Result};

/// Custom document property marking a template that has not been reviewed.
pub const STATUS_PROPERTY: &str = "tandemsec.template";
const DRAFT: &str = "draft";

/// Characters of outline sent to the model; a longer sample should be cut down
/// to one or two findings first rather than silently losing its tail.
const OUTLINE_LIMIT: usize = 60_000;
/// Characters of a single block shown to the model.
const BLOCK_LIMIT: usize = 400;
const EDIT_LIMIT: usize = 500;

const INSTRUCTIONS: &str = r#"You convert a filled-in security test report into a reusable Word template.
The user message lists the report's paragraphs and table rows, one per line, as `<id><TAB><text>`.
Ids look like `p3` (body paragraph), `t0.r2` (table 0, row 2) and `t0.r2.c1.p0` (a paragraph inside a cell).
A row's id is its cell paragraph id without the cell part: `t0.r2.c1.p0` lies in row `t0.r2`.

Replace values that belong to this project or to one finding with placeholders, and keep everything else as it is.
Placeholder syntax:
- `{{path}}` inserts a field value, for example `{{project.name}}`.
- `{{%image}}` inserts a screenshot; it must be the only text of its paragraph.
- `{{#each findings}}` ... `{{/each}}` repeats the enclosed rows or paragraphs for every finding; inside, write the item's fields directly, such as `{{title}}`. `{{#each evidence}}` works the same inside a finding.
- `{{#if path}}` ... `{{/if}}` keeps the enclosed content only when the value is not empty.

Available fields with example values (inside `findings` and `evidence` loops use the short names):
{FIELDS}

Reply with one JSON object and nothing else:
{"edits": [
  {"op": "replace", "at": "<paragraph id>", "find": "<exact text in that paragraph>", "with": "<text containing a placeholder>"},
  {"op": "wrap_rows", "first": "<row id>", "last": "<row id>", "open": "{{#each findings}}", "close": "{{/each}}"},
  {"op": "wrap_paragraphs", "first": "<paragraph id>", "last": "<paragraph id>", "open": "{{#if remediation}}", "close": "{{/if}}"},
  {"op": "remove", "first": "<id>", "last": "<id>"}
]}
Rules:
- `replace` targets paragraph ids only; `find` must be copied exactly from that paragraph.
- Keep the first finding's rows or paragraphs, turn their values into fields and wrap them in an `each` loop; `remove` the other findings.
- `wrap_*` and `remove` ranges are siblings in one table or one body; ranges may nest but must not overlap.
- Do not change wording, headings or boilerplate that is the same for every report.
- Pick a field only when it holds the same kind of value as the text; keep the text as it is when no field above holds it.
- Use only the fields listed above."#;

/// The messages asking a model to turn `sample` into a template.
pub fn learn_messages(sample: &[u8]) -> Result<Vec<OutboundMessage>> {
    let blocks = tandem_docx::outline(sample)?;
    let mut outline = String::new();
    for Block { id, text } in &blocks {
        let text: String = text
            .replace(['\r', '\n', '\t'], " ")
            .chars()
            .take(BLOCK_LIMIT)
            .collect();
        outline.push_str(id);
        outline.push('\t');
        outline.push_str(&text);
        outline.push('\n');
    }
    if outline.chars().count() > OUTLINE_LIMIT {
        return Err(Error::Learn(format!(
            "the sample report outline is longer than {OUTLINE_LIMIT} characters; \
             keep one or two findings in the sample and try again"
        )));
    }
    if blocks.iter().all(|b| b.text.trim().is_empty()) {
        return Err(Error::Learn("the sample report has no text".into()));
    }
    let mut fields = String::new();
    field_list(&example_report().data, "", &mut fields);
    Ok(vec![
        OutboundMessage {
            role: MessageRole::System,
            text: INSTRUCTIONS.replace("{FIELDS}", fields.trim_end()),
        },
        OutboundMessage {
            role: MessageRole::User,
            text: outline,
        },
    ])
}

fn field_list(v: &Value, prefix: &str, out: &mut String) {
    let Some(map) = v.as_object() else { return };
    for (k, v) in map {
        match v {
            Value::Object(_) => field_list(v, &format!("{prefix}{k}."), out),
            Value::Array(items) => {
                out.push_str(&format!("- `{prefix}{k}`: list; each item has:\n"));
                let mut inner = String::new();
                field_list(&items[0], "", &mut inner);
                for line in inner.lines() {
                    out.push_str("  ");
                    out.push_str(line);
                    out.push('\n');
                }
            }
            Value::Null => out.push_str(&format!("- `{prefix}{k}`\n")),
            Value::String(s) => out.push_str(&format!("- `{prefix}{k}`, e.g. `{s}`\n")),
            _ => out.push_str(&format!("- `{prefix}{k}`, e.g. `{v}`\n")),
        }
    }
}

/// Reads the model's edits; prose or a code fence around the JSON is ignored.
pub fn parse_edits(reply: &str) -> Result<Vec<Edit>> {
    let bad = |m: &str| Error::Learn(format!("the model reply is not usable: {m}"));
    let (Some(start), Some(end)) = (reply.find('{'), reply.rfind('}')) else {
        return Err(bad("no JSON object"));
    };
    let v: Value = serde_json::from_str(&reply[start..=end.max(start)])
        .map_err(|e| bad(&format!("invalid JSON ({e})")))?;
    let items = v
        .get("edits")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("missing \"edits\" list"))?;
    if items.is_empty() {
        return Err(bad("no edits proposed"));
    }
    if items.len() > EDIT_LIMIT {
        return Err(bad(&format!("more than {EDIT_LIMIT} edits")));
    }
    items
        .iter()
        .enumerate()
        .map(|(i, item)| edit_from(item).map_err(|m| bad(&format!("edit {}: {m}", i + 1))))
        .collect()
}

fn edit_from(item: &Value) -> std::result::Result<Edit, String> {
    let field = |name: &str| -> std::result::Result<String, String> {
        item.get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("missing text field \"{name}\""))
    };
    let op = field("op")?;
    let edit = match op.as_str() {
        "replace" => {
            let with = field("with")?;
            if !with.contains("{{") {
                return Err("a replacement must insert a placeholder".into());
            }
            Edit::Replace {
                at: field("at")?,
                find: field("find")?,
                with,
            }
        }
        "wrap_rows" | "wrap_paragraphs" => {
            let (open, close) = (field("open")?, field("close")?);
            check_block(&open, &close)?;
            let (first, last) = (field("first")?, field("last")?);
            if op == "wrap_rows" {
                Edit::WrapRows {
                    first,
                    last,
                    open,
                    close,
                }
            } else {
                Edit::WrapParagraphs {
                    first,
                    last,
                    open,
                    close,
                }
            }
        }
        "remove" => Edit::Remove {
            first: field("first")?,
            last: field("last")?,
        },
        other => return Err(format!("unknown op {other:?}")),
    };
    Ok(edit)
}

/// A wrap may only add one block tag pair, nothing else.
fn check_block(open: &str, close: &str) -> std::result::Result<(), String> {
    let tag = open
        .trim()
        .strip_prefix("{{#")
        .and_then(|s| s.strip_suffix("}}"))
        .and_then(|s| s.split_once(' '))
        .filter(|(_, path)| {
            !path.is_empty()
                && path
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        })
        .map(|(kind, _)| kind);
    match tag {
        Some(kind @ ("each" | "if")) if close.trim() == format!("{{{{/{kind}}}}}") => Ok(()),
        _ => Err(format!("{open:?} … {close:?} is not an each/if block")),
    }
}

/// Applies `edits` to `sample`, checks the result renders against example
/// data and marks it as a draft.
pub fn draft_template(sample: &[u8], edits: &[Edit]) -> Result<Vec<u8>> {
    let template = tandem_docx::edit(sample, edits)?;
    check_renders(&template)?;
    Ok(tandem_docx::set_custom_property(
        &template,
        STATUS_PROPERTY,
        Some(DRAFT),
    )?)
}

pub fn is_draft(template: &[u8]) -> Result<bool> {
    Ok(tandem_docx::custom_property(template, STATUS_PROPERTY)?.as_deref() == Some(DRAFT))
}

/// Clears the draft mark after a person reviewed the template; the template,
/// possibly edited by hand since, must still render.
pub fn accept_template(template: &[u8]) -> Result<Vec<u8>> {
    if !is_draft(template)? {
        return Err(Error::NotDraft);
    }
    check_renders(template)?;
    Ok(tandem_docx::set_custom_property(
        template,
        STATUS_PROPERTY,
        None,
    )?)
}

fn check_renders(template: &[u8]) -> Result<()> {
    let example = example_report();
    tandem_docx::render(template, &example.data, &example.images)?;
    Ok(())
}

/// Data with every documented field set, in the shape `report_data` produces.
pub fn example_report() -> crate::Report {
    let mut images = Images::default();
    let png = [
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0,
        0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0, 0, 0, 0, 0,
    ];
    if let Ok(img) = Image::from_bytes(png.to_vec()) {
        images.insert("evidence-example", img);
    }
    let evidence = |no: u64, kind: &str| {
        let mut e = Map::new();
        e.insert("no".into(), json!(no));
        e.insert("kind".into(), json!(kind));
        e.insert("caption".into(), json!("证据说明"));
        e.insert(
            "image".into(),
            json!((kind == "screenshot").then_some("evidence-example")),
        );
        e.insert("text".into(), json!("工具输出"));
        e.insert("request".into(), json!("GET /?q=1 HTTP/1.1"));
        e.insert("response".into(), json!("HTTP/1.1 200"));
        Value::Object(e)
    };
    let data = json!({
        "report_date": "2026-01-01",
        "project": {
            "id": "example",
            "name": "示例项目",
            "scenario": "pentest",
            "scenario_label": "渗透测试",
        },
        "summary": {
            "total": 1, "critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0,
        },
        "findings": [{
            "no": 1,
            "id": "example-finding",
            "title": "示例漏洞",
            "severity": "high",
            "severity_label": "高危",
            "status": "confirmed",
            "status_label": "已确认",
            "vuln_class": "CWE-79",
            "asset": "example.com",
            "url": "https://example.com/",
            "method": "GET",
            "parameter": "q",
            "description": "描述",
            "remediation": "修复建议",
            "evidence": [evidence(1, "http_exchange"), evidence(2, "screenshot")],
        }],
    });
    crate::Report { data, images }
}
