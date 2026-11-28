//! Imports the structured output of external scanners (nuclei, httpx, nmap,
//! dddd-next) as tool observations (design §9.3). The output is untrusted target
//! data: every record is validated before anything is stored, and one bad
//! record rejects the whole import so a half-imported scan never exists.
//!
//! Field names follow each tool's own encoder: nuclei `pkg/output/output.go`
//! `ResultEvent`, httpx `runner/types.go` `Result`, dddd-next
//! `internal/reporter/json.go`, afrog `pkg/report/json.go` `JsonResult`,
//! naabu `pkg/runner/output.go` `jsonResult`, masscan `src/out-json.c`,
//! subfinder `-oJ` ({host, input, source}), kscan `-oJ` ({IP, Port,
//! Service, URL, ...}), fscan `-f json` (one object with ports/services/vulns),
//! and nmap `-oX` (xmloutputversion 1.05).

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use rusqlite::Connection;
use serde_json::{Value, json};

use crate::audit::{self, Event as AuditEvent};
use crate::error::{Error, Result};
use crate::findings::insert_observation;
use crate::model::{
    Actor, AssetKind, Confidence, EvidenceKind, HttpLocation, Location, NewAsset, NewEvidence,
    NewObservation, ObservationAdded, Severity,
};
use crate::project::{Project, now_ms, upsert_asset};
use crate::target::{host_text, parse_web_url};
use crate::traffic::sha256_hex;

/// Structured scanner output that [`Project::import_tool_output`] understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolFormat {
    /// `nuclei -jsonl` lines or a `-json-export` array.
    Nuclei,
    /// `httpx -json` lines.
    Httpx,
    /// `nmap -oX` XML.
    Nmap,
    /// dddd-next JSON lines report.
    DdddNext,
    /// afrog `-json-all` report: a JSON array of results.
    Afrog,
    /// naabu `-json` lines: one open port each.
    Naabu,
    /// masscan `-oJ`: a JSON array of hosts, each with a `ports` list.
    Masscan,
    /// subfinder `-oJ` lines: one discovered subdomain each.
    Subfinder,
    /// kscan `-oJ`: a JSON array of fingerprinted services.
    Kscan,
    /// fscan `-f json`: one object with ports, services and vulns sections.
    Fscan,
}

impl ToolFormat {
    pub fn name(self) -> &'static str {
        match self {
            Self::Nuclei => "nuclei",
            Self::Httpx => "httpx",
            Self::Nmap => "nmap",
            Self::DdddNext => "dddd-next",
            Self::Afrog => "afrog",
            Self::Naabu => "naabu",
            Self::Masscan => "masscan",
            Self::Subfinder => "subfinder",
            Self::Kscan => "kscan",
            Self::Fscan => "fscan",
        }
    }
}

/// What one tool import stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolImport {
    pub observations: Vec<ObservationAdded>,
    pub assets_created: usize,
    /// Records that carry no result: failed probes, non-matches, closed ports,
    /// progress lines.
    pub skipped: usize,
}

impl Project {
    /// Imports scanner output in one transaction. Results become untrusted tool
    /// observations with the raw record kept as evidence; results that match a
    /// promoted finding's dedup key join it (design §9.4).
    pub fn import_tool_output(&mut self, format: ToolFormat, output: &[u8]) -> Result<ToolImport> {
        self.ensure_active()?;
        let bad = |reason: String| Error::InvalidToolOutput {
            tool: format.name(),
            reason,
        };
        let text = std::str::from_utf8(output).map_err(|e| bad(format!("not UTF-8 ({e})")))?;
        let parsed = match format {
            ToolFormat::Nuclei => parse_json(text, nuclei),
            ToolFormat::Httpx => parse_json(text, httpx),
            ToolFormat::DdddNext => parse_json(text, dddd_next),
            ToolFormat::Afrog => parse_json(text, afrog),
            ToolFormat::Naabu => parse_json(text, naabu),
            ToolFormat::Masscan => parse_json(text, masscan),
            ToolFormat::Subfinder => parse_json(text, subfinder),
            ToolFormat::Kscan => parse_json(text, kscan),
            ToolFormat::Fscan => parse_fscan(text),
            ToolFormat::Nmap => parse_nmap(text),
        }
        .map_err(bad)?;
        let origin_detail = parsed
            .origin_detail
            .unwrap_or_else(|| format.name().to_owned());
        let media_type = match format {
            ToolFormat::Nmap => "application/xml",
            _ => "application/json",
        };

        let dir = self.blobs_dir();
        let tx = self.conn.transaction()?;
        let mut out = ToolImport {
            observations: Vec::new(),
            assets_created: 0,
            skipped: parsed.skipped,
        };
        for asset in &parsed.assets {
            add_asset(&tx, asset, &origin_detail, &mut out.assets_created)?;
        }
        for record in parsed.records {
            let mut asset_id = None;
            for asset in &record.assets {
                let id = add_asset(&tx, asset, &origin_detail, &mut out.assets_created)?;
                asset_id.get_or_insert(id);
            }
            let new = NewObservation {
                title: record.title,
                asset_id,
                vuln_class: record.vuln_class,
                location: record.location.map(|url| {
                    Location::Http(HttpLocation {
                        url,
                        method: None,
                        parameter: None,
                        http_exchange_id: None,
                    })
                }),
                severity: record.severity,
                confidence: record.confidence,
                detail: (!record.detail.is_empty()).then(|| record.detail.join("\n")),
                evidence: vec![NewEvidence::Content {
                    kind: EvidenceKind::ToolOutput,
                    bytes: record.raw,
                    media_type: Some(media_type.to_owned()),
                    caption: Some(format!("{} output", format.name())),
                }],
                origin: Actor::Tool,
                origin_detail: Some(origin_detail.clone()),
            };
            out.observations.push(insert_observation(&tx, &dir, &new)?);
        }
        // The output itself stays out of the log; its evidence copies are in the
        // blob store, and the hash ties this entry to them.
        let event = AuditEvent {
            name: "tool.imported",
            actor: None,
            data: json!({
                "tool": format.name(),
                "origin_detail": origin_detail,
                "bytes": output.len(),
                "sha256": sha256_hex(output),
                "observations": out.observations.len(),
                "assets_created": out.assets_created,
                "skipped": out.skipped,
            }),
        };
        audit::append(&tx, event, now_ms())?;
        tx.commit()?;
        Ok(out)
    }
}

fn add_asset(
    conn: &Connection,
    (kind, value): &(AssetKind, String),
    origin_detail: &str,
    created: &mut usize,
) -> Result<String> {
    let added = upsert_asset(
        conn,
        &NewAsset {
            kind: *kind,
            value: value.clone(),
            origin: Actor::Tool,
            origin_detail: Some(origin_detail.to_owned()),
        },
    )?;
    if added.created {
        *created += 1;
    }
    Ok(added.id)
}

type Parse<T> = std::result::Result<T, String>;

/// One result, ready to store as an observation.
struct Record {
    /// Created or reused; the first one is what the observation is about.
    assets: Vec<(AssetKind, String)>,
    title: String,
    vuln_class: Option<String>,
    location: Option<String>,
    severity: Option<Severity>,
    confidence: Option<Confidence>,
    detail: Vec<String>,
    raw: Vec<u8>,
}

#[derive(Default)]
struct Parsed {
    records: Vec<Record>,
    /// Assets learned without a result of their own, such as an nmap host's names.
    assets: Vec<(AssetKind, String)>,
    skipped: usize,
    origin_detail: Option<String>,
}

type JsonRecord = fn(&Value, Vec<u8>, &mut Parsed) -> Parse<()>;

/// Accepts JSON lines or a single JSON array of records.
fn parse_json(text: &str, record: JsonRecord) -> Parse<Parsed> {
    let mut parsed = Parsed::default();
    let whole = text.trim_start_matches('\u{feff}').trim();
    if whole.starts_with('[') {
        let items: Vec<Value> =
            serde_json::from_str(whole).map_err(|e| format!("not a JSON array ({e})"))?;
        for (i, item) in items.iter().enumerate() {
            let raw = serde_json::to_vec(item).map_err(|e| e.to_string())?;
            record(item, raw, &mut parsed).map_err(|e| format!("record {}: {e}", i + 1))?;
        }
        return Ok(parsed);
    }
    for (i, line) in text.lines().enumerate() {
        let line = line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            continue;
        }
        let item: Value =
            serde_json::from_str(line).map_err(|e| format!("line {}: not JSON ({e})", i + 1))?;
        record(&item, line.as_bytes().to_vec(), &mut parsed)
            .map_err(|e| format!("line {}: {e}", i + 1))?;
    }
    Ok(parsed)
}

fn nuclei(item: &Value, raw: Vec<u8>, parsed: &mut Parsed) -> Parse<()> {
    object(item)?;
    let template = required(item, "/template-id")?;
    // `-matcher-status` also prints templates that did not match.
    if item.get("matcher-status").and_then(Value::as_bool) == Some(false) {
        parsed.skipped += 1;
        return Ok(());
    }
    let matched = text(item, "/matched-at");
    let host = ["/host", "/url", "/matched-at", "/ip"]
        .iter()
        .find_map(|p| text(item, p).and_then(target_host));
    let mut detail = Vec::new();
    detail.extend(text(item, "/info/description").map(str::to_owned));
    detail.extend(matched.map(|m| format!("Matched at: {m}")));
    let extracted = strings(item, "/extracted-results");
    if !extracted.is_empty() {
        detail.push(format!("Extracted: {}", extracted.join(", ")));
    }
    parsed.records.push(Record {
        assets: host.map(|h| (AssetKind::Host, h)).into_iter().collect(),
        title: text(item, "/info/name").unwrap_or(template).to_owned(),
        vuln_class: Some(template.to_owned()),
        location: matched.and_then(web_url),
        severity: severity(item, "/info/severity"),
        confidence: None,
        detail,
        raw,
    });
    Ok(())
}

fn httpx(item: &Value, raw: Vec<u8>, parsed: &mut Parsed) -> Parse<()> {
    object(item)?;
    if item.get("failed").and_then(Value::as_bool) == Some(true) {
        parsed.skipped += 1;
        return Ok(());
    }
    let url = parse_web_url("url", required(item, "/url")?).map_err(|e| e.to_string())?;
    let host = url
        .host_str()
        .map(|h| host_text("host", h))
        .transpose()
        .map_err(|e| e.to_string())?;
    let url = url.to_string();
    let title = match item.get("status_code").and_then(Value::as_u64) {
        Some(code) => format!("HTTP {code} {url}"),
        None => format!("HTTP service {url}"),
    };
    let mut detail = Vec::new();
    for (label, pointer) in [
        ("Title", "/title"),
        ("Server", "/webserver"),
        ("Content type", "/content_type"),
        ("IP", "/host_ip"),
    ] {
        detail.extend(text(item, pointer).map(|v| format!("{label}: {v}")));
    }
    let tech = strings(item, "/tech");
    if !tech.is_empty() {
        detail.push(format!("Technologies: {}", tech.join(", ")));
    }
    let mut assets = vec![(AssetKind::Url, url.clone())];
    assets.extend(host.map(|h| (AssetKind::Host, h)));
    parsed.records.push(Record {
        assets,
        title,
        // Recon output is never a vulnerability, so it never deduplicates into a finding.
        vuln_class: None,
        location: Some(url),
        severity: Some(Severity::Info),
        confidence: None,
        detail,
        raw,
    });
    Ok(())
}

fn dddd_next(item: &Value, raw: Vec<u8>, parsed: &mut Parsed) -> Parse<()> {
    object(item)?;
    match text(item, "/kind") {
        Some("fingerprint") => dddd_fingerprint(item, raw, parsed),
        Some("finding") => dddd_finding(item, raw, parsed),
        _ => {
            parsed.skipped += 1;
            Ok(())
        }
    }
}

fn dddd_fingerprint(item: &Value, raw: Vec<u8>, parsed: &mut Parsed) -> Parse<()> {
    let name = required(item, "/fingerprint/Name")?;
    let target = text(item, "/fingerprint/Target").or_else(|| text(item, "/target"));
    let url = target.and_then(web_url);
    let mut assets = Vec::new();
    assets.extend(url.clone().map(|u| (AssetKind::Url, u)));
    assets.extend(target.and_then(target_host).map(|h| (AssetKind::Host, h)));
    let mut detail = Vec::new();
    detail.extend(target.map(|t| format!("Target: {t}")));
    detail.extend(text(item, "/fingerprint/Source").map(|s| format!("Source: {s}")));
    detail.extend(text(item, "/fingerprint/Evidence").map(|e| format!("Evidence: {e}")));
    parsed.records.push(Record {
        assets,
        title: format!("Fingerprint: {name}"),
        vuln_class: None,
        location: url,
        severity: Some(Severity::Info),
        confidence: item
            .pointer("/fingerprint/Confidence")
            .and_then(Value::as_i64)
            .and_then(confidence_of),
        detail,
        raw,
    });
    Ok(())
}

/// dddd-next scores fingerprints 0-100: 90 for its own rules, 80 for CDN
/// detection, 75 for Wappalyzer matches (internal/app/pipeline.go).
fn confidence_of(score: i64) -> Option<Confidence> {
    match score {
        90.. => Some(Confidence::High),
        50..=89 => Some(Confidence::Medium),
        1..=49 => Some(Confidence::Low),
        _ => None,
    }
}

fn dddd_finding(item: &Value, raw: Vec<u8>, parsed: &mut Parsed) -> Parse<()> {
    let id = required(item, "/finding/ID")?;
    let target = text(item, "/finding/Target").or_else(|| text(item, "/target"));
    let mut detail = Vec::new();
    detail.extend(text(item, "/finding/Description").map(str::to_owned));
    detail.extend(text(item, "/finding/Detail").map(str::to_owned));
    detail.extend(target.map(|t| format!("Target: {t}")));
    let cvss = item.pointer("/finding/CVSS").and_then(Value::as_f64);
    detail.extend(cvss.filter(|c| *c > 0.0).map(|c| format!("CVSS: {c}")));
    let references = strings(item, "/finding/References");
    if !references.is_empty() {
        detail.push(format!("References: {}", references.join(", ")));
    }
    parsed.records.push(Record {
        assets: target
            .and_then(target_host)
            .map(|h| (AssetKind::Host, h))
            .into_iter()
            .collect(),
        title: text(item, "/finding/Name").unwrap_or(id).to_owned(),
        vuln_class: Some(id.to_owned()),
        location: target.and_then(web_url),
        severity: severity(item, "/finding/Severity"),
        confidence: None,
        detail,
        raw,
    });
    Ok(())
}

fn afrog(item: &Value, raw: Vec<u8>, parsed: &mut Parsed) -> Parse<()> {
    object(item)?;
    let id = required(item, "/pocinfo/id")?;
    // The scanned URL. `fulltarget` is the exact request path; `target` the base.
    let full = text(item, "/fulltarget").or_else(|| text(item, "/target"));
    let mut detail = Vec::new();
    detail.extend(text(item, "/pocinfo/infodescription").map(str::to_owned));
    detail.extend(full.map(|t| format!("Target: {t}")));
    let references = strings(item, "/pocinfo/inforeference");
    if !references.is_empty() {
        detail.push(format!("References: {}", references.join(", ")));
    }
    parsed.records.push(Record {
        assets: full
            .and_then(target_host)
            .map(|h| (AssetKind::Host, h))
            .into_iter()
            .collect(),
        title: text(item, "/pocinfo/infoname").unwrap_or(id).to_owned(),
        vuln_class: Some(id.to_owned()),
        location: full.and_then(web_url),
        severity: severity(item, "/pocinfo/infoseg"),
        confidence: None,
        detail,
        raw,
    });
    Ok(())
}

fn naabu(item: &Value, raw: Vec<u8>, parsed: &mut Parsed) -> Parse<()> {
    object(item)?;
    let ip = required(item, "/ip")?.to_owned();
    let port: u16 = item
        .pointer("/port")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or("missing or invalid port")?;
    let protocol = text(item, "/protocol").unwrap_or("tcp");
    let service = text(item, "/name");
    // A host name, when naabu resolved one, is where a web URL would point.
    let web_host = text(item, "/host").unwrap_or(&ip);
    let tls = item.pointer("/tls").and_then(Value::as_bool) == Some(true);
    let scheme = match service {
        Some("https") | Some("http-alt") if tls => Some("https"),
        Some("https") => Some("https"),
        Some("http") | Some("http-alt") | Some("http-proxy") => {
            Some(if tls { "https" } else { "http" })
        }
        _ if tls && protocol == "tcp" => Some("https"),
        _ => None,
    };
    let host_part = if web_host.contains(':') && !web_host.starts_with('[') {
        format!("[{web_host}]")
    } else {
        web_host.to_owned()
    };
    let location = scheme.and_then(|s| web_url(&format!("{s}://{host_part}:{port}/")));
    let mut assets = vec![(
        AssetKind::Host,
        host_text("host", &ip).map_err(|e| e.to_string())?,
    )];
    assets.extend(location.clone().map(|u| (AssetKind::Url, u)));
    let mut detail = Vec::new();
    for (label, pointer) in [
        ("Product", "/product"),
        ("Version", "/version"),
        ("Banner", "/banner"),
    ] {
        detail.extend(text(item, pointer).map(|v| format!("{label}: {v}")));
    }
    let title = match service {
        Some(name) => format!("{port}/{protocol} open {name}"),
        None => format!("{port}/{protocol} open"),
    };
    parsed.records.push(Record {
        assets,
        title,
        vuln_class: None,
        location,
        severity: Some(Severity::Info),
        confidence: None,
        detail,
        raw,
    });
    Ok(())
}

fn masscan(item: &Value, _raw: Vec<u8>, parsed: &mut Parsed) -> Parse<()> {
    object(item)?;
    let ip_text = required(item, "/ip")?.to_owned();
    let ip = host_text("address", &ip_text).map_err(|e| e.to_string())?;
    let ports = item
        .pointer("/ports")
        .and_then(Value::as_array)
        .ok_or("missing ports array")?;
    for port in ports {
        if text(port, "/status") != Some("open") {
            parsed.skipped += 1;
            continue;
        }
        let number: u16 = port
            .pointer("/port")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or("missing or invalid port")?;
        let protocol = text(port, "/proto").unwrap_or("tcp");
        let mut detail = Vec::new();
        detail.extend(text(port, "/reason").map(|r| format!("Reason: {r}")));
        detail.extend(text(port, "/service/name").map(|s| format!("Service: {s}")));
        detail.extend(text(port, "/service/banner").map(|b| format!("Banner: {b}")));
        // One record is kept per open port, so each gets its own raw copy.
        let raw =
            serde_json::to_vec(&json!({ "ip": ip, "port": port })).map_err(|e| e.to_string())?;
        parsed.records.push(Record {
            assets: vec![(AssetKind::Host, ip.clone())],
            title: format!("{number}/{protocol} open"),
            vuln_class: None,
            location: None,
            severity: Some(Severity::Info),
            confidence: None,
            detail,
            raw,
        });
    }
    Ok(())
}

fn subfinder(item: &Value, raw: Vec<u8>, parsed: &mut Parsed) -> Parse<()> {
    object(item)?;
    let host = required(item, "/host")?;
    let host = host_text("host", host).map_err(|e| e.to_string())?;
    let mut detail = Vec::new();
    detail.extend(text(item, "/source").map(|s| format!("Source: {s}")));
    detail.extend(text(item, "/input").map(|i| format!("Root domain: {i}")));
    parsed.records.push(Record {
        assets: vec![(AssetKind::Host, host.clone())],
        title: format!("Subdomain: {host}"),
        vuln_class: None,
        location: None,
        severity: Some(Severity::Info),
        confidence: None,
        detail,
        raw,
    });
    Ok(())
}

fn kscan(item: &Value, raw: Vec<u8>, parsed: &mut Parsed) -> Parse<()> {
    object(item)?;
    let ip_text = required(item, "/IP")?;
    let ip = host_text("address", ip_text).map_err(|e| e.to_string())?;
    // kscan writes the port as a string.
    let port = required(item, "/Port")?;
    let service = text(item, "/Service");
    // kscan's URL carries the scheme it probed; keep a web location for http(s).
    let location = text(item, "/URL")
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .and_then(web_url);
    let mut assets = vec![(AssetKind::Host, ip.clone())];
    assets.extend(location.clone().map(|u| (AssetKind::Url, u)));
    let mut detail = Vec::new();
    for (label, pointer) in [
        ("Product", "/ProductName"),
        ("Version", "/Version"),
        ("Fingerprint", "/Keyword"),
    ] {
        detail.extend(text(item, pointer).map(|v| format!("{label}: {v}")));
    }
    let title = match service {
        Some(name) => format!("{port}/tcp {name}"),
        None => format!("{port}/tcp open"),
    };
    parsed.records.push(Record {
        assets,
        title,
        vuln_class: None,
        location,
        severity: Some(Severity::Info),
        confidence: None,
        detail,
        raw,
    });
    Ok(())
}

/// fscan writes one object; its ports, services and vulns sections each hold
/// `ScanResult { target, status, details }` entries (common/output/types.go).
fn parse_fscan(text: &str) -> Parse<Parsed> {
    let whole = text.trim_start_matches('\u{feff}').trim();
    let root: Value = serde_json::from_str(whole).map_err(|e| format!("not JSON ({e})"))?;
    object(&root)?;
    let mut parsed = Parsed {
        origin_detail: Some("fscan".to_owned()),
        ..Parsed::default()
    };
    for item in array(&root, "/ports").to_vec() {
        fscan_port(&item, &mut parsed)?;
    }
    for item in array(&root, "/services").to_vec() {
        fscan_service(&item, &mut parsed)?;
    }
    for item in array(&root, "/vulns").to_vec() {
        fscan_vuln(&item, &mut parsed)?;
    }
    Ok(parsed)
}

fn array<'a>(root: &'a Value, pointer: &str) -> &'a [Value] {
    root.pointer(pointer)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn fscan_port(item: &Value, parsed: &mut Parsed) -> Parse<()> {
    object(item)?;
    let target = required(item, "/target")?;
    let host = target_host(target).ok_or("port target without a host")?;
    let port = item
        .pointer("/details/port")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok());
    let title = match port {
        Some(p) => format!("{p}/tcp open"),
        None => format!("{target} open"),
    };
    let raw = serde_json::to_vec(item).map_err(|e| e.to_string())?;
    parsed.records.push(Record {
        assets: vec![(AssetKind::Host, host)],
        title,
        vuln_class: None,
        location: None,
        severity: Some(Severity::Info),
        confidence: None,
        detail: Vec::new(),
        raw,
    });
    Ok(())
}

fn fscan_service(item: &Value, parsed: &mut Parsed) -> Parse<()> {
    object(item)?;
    let target = required(item, "/target")?;
    let host = target_host(target).ok_or("service target without a host")?;
    let service = text(item, "/details/service");
    let port = item.pointer("/details/port").and_then(Value::as_u64);
    let title = match (port, service) {
        (Some(p), Some(name)) => format!("{p}/tcp {name}"),
        (Some(p), None) => format!("{p}/tcp open"),
        (None, Some(name)) => format!("{target} {name}"),
        (None, None) => format!("{target} open"),
    };
    let mut detail = Vec::new();
    for (label, pointer) in [
        ("Product", "/details/product"),
        ("Banner", "/details/banner"),
        ("Plugin", "/details/plugin"),
    ] {
        detail.extend(text(item, pointer).map(|v| format!("{label}: {v}")));
    }
    let raw = serde_json::to_vec(item).map_err(|e| e.to_string())?;
    parsed.records.push(Record {
        assets: vec![(AssetKind::Host, host)],
        title,
        vuln_class: None,
        location: None,
        severity: Some(Severity::Info),
        confidence: None,
        detail,
        raw,
    });
    Ok(())
}

fn fscan_vuln(item: &Value, parsed: &mut Parsed) -> Parse<()> {
    object(item)?;
    let target = required(item, "/target")?;
    let name = [
        "/details/vulname",
        "/details/name",
        "/details/poc",
        "/status",
    ]
    .iter()
    .find_map(|p| text(item, p))
    .ok_or("vuln without a name")?;
    let mut detail = Vec::new();
    detail.extend(text(item, "/details/details").map(str::to_owned));
    detail.extend(text(item, "/details/description").map(str::to_owned));
    detail.push(format!("Target: {target}"));
    let location = web_url(target);
    let mut assets = Vec::new();
    assets.extend(target_host(target).map(|h| (AssetKind::Host, h)));
    assets.extend(location.clone().map(|u| (AssetKind::Url, u)));
    let raw = serde_json::to_vec(item).map_err(|e| e.to_string())?;
    parsed.records.push(Record {
        assets,
        title: name.to_owned(),
        vuln_class: Some(name.to_owned()),
        location,
        severity: Some(Severity::Medium),
        confidence: None,
        detail,
        raw,
    });
    Ok(())
}

fn object(item: &Value) -> Parse<()> {
    if item.is_object() {
        Ok(())
    } else {
        Err("not a JSON object".into())
    }
}

fn text<'a>(item: &'a Value, pointer: &str) -> Option<&'a str> {
    item.pointer(pointer)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn required<'a>(item: &'a Value, pointer: &str) -> Parse<&'a str> {
    text(item, pointer).ok_or_else(|| format!("missing {}", &pointer[1..]))
}

/// nuclei encodes some lists as a bare string when they hold one item.
fn strings(item: &Value, pointer: &str) -> Vec<String> {
    match item.pointer(pointer) {
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_owned()],
        Some(Value::Array(list)) => list
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// Unknown levels such as nuclei's `unknown` carry no severity.
fn severity(item: &Value, pointer: &str) -> Option<Severity> {
    text(item, pointer).and_then(|s| s.to_ascii_lowercase().parse().ok())
}

fn web_url(input: &str) -> Option<String> {
    parse_web_url("url", input).ok().map(|u| u.to_string())
}

/// Host of a URL, a bare host, or a `host:port` target.
fn target_host(target: &str) -> Option<String> {
    if let Ok(url) = parse_web_url("target", target) {
        return url.host_str().and_then(|h| host_text("host", h).ok());
    }
    host_text("host", target).ok().or_else(|| {
        let (host, port) = target.rsplit_once(':')?;
        port.parse::<u16>().ok()?;
        host_text("host", host).ok()
    })
}

#[derive(Default)]
struct NmapHost {
    up: bool,
    addresses: Vec<String>,
    names: Vec<String>,
    ports: Vec<NmapPort>,
}

#[derive(Default)]
struct NmapPort {
    protocol: String,
    port: String,
    state: String,
    service: String,
    software: Vec<String>,
    tunnel: String,
    raw: String,
}

fn parse_nmap(text: &str) -> Parse<Parsed> {
    let mut reader = Reader::from_str(text);
    let mut parsed = Parsed::default();
    let mut depth = 0usize;
    let mut seen_root = false;
    let mut host: Option<NmapHost> = None;
    let mut port: Option<(usize, NmapPort)> = None;
    loop {
        let start = position(&reader);
        let event = reader
            .read_event()
            .map_err(|e| format!("not well-formed XML near byte {start}: {e}"))?;
        let (el, empty) = match &event {
            Event::Start(el) => (el, false),
            Event::Empty(el) => (el, true),
            Event::End(end) => {
                depth = depth.saturating_sub(1);
                match end.name().0 {
                    "port" => {
                        if let (Some((from, mut p)), Some(h)) = (port.take(), host.as_mut()) {
                            p.raw = slice(text, from, position(&reader));
                            h.ports.push(p);
                        }
                    }
                    "host" => {
                        if let Some(h) = host.take() {
                            finish_host(h, &mut parsed)?;
                        }
                    }
                    _ => {}
                }
                continue;
            }
            Event::Eof => break,
            _ => continue,
        };
        let name = el.name().0;
        if !seen_root {
            if name != "nmaprun" {
                return Err(format!("root element is <{name}>, not <nmaprun>"));
            }
            seen_root = true;
            parsed.origin_detail = attr(el, "version")?.map(|v| format!("nmap {v}"));
        } else {
            match name {
                "host" if depth == 1 => host = Some(NmapHost::default()),
                "status" => {
                    if let Some(h) = host.as_mut() {
                        h.up = attr(el, "state")?.as_deref() == Some("up");
                    }
                }
                "address" => {
                    if let Some(h) = host.as_mut()
                        && matches!(attr(el, "addrtype")?.as_deref(), Some("ipv4" | "ipv6"))
                    {
                        h.addresses.extend(attr(el, "addr")?);
                    }
                }
                // PTR names come from reverse DNS, not from the scope the user scanned.
                "hostname" => {
                    if let Some(h) = host.as_mut()
                        && attr(el, "type")?.as_deref() == Some("user")
                    {
                        h.names.extend(attr(el, "name")?);
                    }
                }
                "port" => {
                    if let Some(h) = host.as_mut() {
                        let p = NmapPort {
                            protocol: attr(el, "protocol")?.unwrap_or_default(),
                            port: attr(el, "portid")?.unwrap_or_default(),
                            ..NmapPort::default()
                        };
                        if empty {
                            h.ports.push(NmapPort {
                                raw: slice(text, start, position(&reader)),
                                ..p
                            });
                        } else {
                            port = Some((start, p));
                        }
                    }
                }
                "state" => {
                    if let Some((_, p)) = port.as_mut() {
                        p.state = attr(el, "state")?.unwrap_or_default();
                    }
                }
                "service" => {
                    if let Some((_, p)) = port.as_mut() {
                        p.service = attr(el, "name")?.unwrap_or_default();
                        p.tunnel = attr(el, "tunnel")?.unwrap_or_default();
                        for key in ["product", "version", "extrainfo"] {
                            p.software.extend(attr(el, key)?);
                        }
                    }
                }
                _ => {}
            }
        }
        if !empty {
            depth += 1;
        }
    }
    if !seen_root {
        return Err("no <nmaprun> element".into());
    }
    if depth != 0 {
        return Err("document ends inside an element".into());
    }
    Ok(parsed)
}

fn position(reader: &Reader<&[u8]>) -> usize {
    usize::try_from(reader.buffer_position()).unwrap_or(usize::MAX)
}

fn slice(text: &str, from: usize, to: usize) -> String {
    text.get(from..to).unwrap_or_default().to_owned()
}

fn attr(el: &BytesStart<'_>, key: &str) -> Parse<Option<String>> {
    for a in el.attributes() {
        let a = a.map_err(|e| format!("bad attribute: {e}"))?;
        if a.key.0 == key {
            let value = a
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|e| format!("bad attribute {key}: {e}"))?;
            let value = value.trim();
            return Ok((!value.is_empty()).then(|| value.to_owned()));
        }
    }
    Ok(None)
}

fn finish_host(host: NmapHost, parsed: &mut Parsed) -> Parse<()> {
    if !host.up {
        return Ok(());
    }
    let address = host.addresses.first().ok_or("host without an IP address")?;
    let ip = host_text("address", address).map_err(|e| e.to_string())?;
    let names = host
        .names
        .iter()
        .map(|n| host_text("hostname", n))
        .collect::<Result<Vec<_>>>()
        .map_err(|e| e.to_string())?;
    parsed.assets.push((AssetKind::Host, ip.clone()));
    parsed
        .assets
        .extend(names.iter().map(|n| (AssetKind::Host, n.clone())));
    let web_host = match names.first() {
        Some(name) => name.clone(),
        None if ip.contains(':') => format!("[{ip}]"),
        None => ip.clone(),
    };
    let label = if names.is_empty() {
        ip.clone()
    } else {
        format!("{ip} ({})", names.join(", "))
    };

    for port in host.ports {
        if port.state != "open" {
            parsed.skipped += 1;
            continue;
        }
        let number: u16 = port
            .port
            .parse()
            .map_err(|_| format!("invalid portid {:?}", port.port))?;
        let location = web_scheme(&port)
            .and_then(|scheme| web_url(&format!("{scheme}://{web_host}:{number}/")));
        let mut assets = vec![(AssetKind::Host, ip.clone())];
        assets.extend(location.clone().map(|u| (AssetKind::Url, u)));
        let mut detail = vec![format!("Host: {label}")];
        if !port.service.is_empty() {
            detail.push(format!("Service: {}", port.service));
        }
        if !port.software.is_empty() {
            detail.push(format!("Software: {}", port.software.join(" ")));
        }
        if !port.tunnel.is_empty() {
            detail.push(format!("Tunnel: {}", port.tunnel));
        }
        let title = match port.service.as_str() {
            "" => format!("{number}/{} open", port.protocol),
            service => format!("{number}/{} open {service}", port.protocol),
        };
        parsed.records.push(Record {
            assets,
            title,
            vuln_class: None,
            location,
            severity: Some(Severity::Info),
            confidence: None,
            detail,
            raw: port.raw.into_bytes(),
        });
    }
    Ok(())
}

fn web_scheme(port: &NmapPort) -> Option<&'static str> {
    if port.protocol != "tcp" {
        return None;
    }
    let tls = port.tunnel == "ssl" || port.service.starts_with("https");
    match port.service.as_str() {
        "http" | "http-alt" | "http-proxy" | "https" | "https-alt" => {
            Some(if tls { "https" } else { "http" })
        }
        _ => None,
    }
}
