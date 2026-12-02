//! Reversible, consistent redaction for outbound content (design §5.2, ADR 0006).
//!
//! Sensitive values are replaced with placeholders such as `SECRET_001`. The
//! mapping lives in `redaction_entry` inside the project database, so the same
//! value always gets the same placeholder and model replies can be mapped back
//! locally. Detection is pattern based and errs towards replacing too much.
//! Original values are stored encrypted; see `redaction.rs` (ADR 0009).

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use regex::Regex;
use rusqlite::{Connection, OptionalExtension};

use crate::error::{Error, Result};
use crate::redaction::Sealer;

/// How much to replace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Secrets and personal data only (outbound level `open`).
    Protected,
    /// Also IP addresses and host names (outbound level `controlled`).
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Secret,
    Email,
    Ip,
    Host,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Email => "email",
            Self::Ip => "ip",
            Self::Host => "host",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [Self::Secret, Self::Email, Self::Ip, Self::Host]
            .into_iter()
            .find(|k| k.as_str() == s)
    }

    fn prefix(self) -> &'static str {
        match self {
            Self::Secret => "SECRET",
            Self::Email => "EMAIL",
            Self::Ip => "IP",
            Self::Host => "HOST",
        }
    }
}

/// Host names that belong to the project: exact names, and domains whose
/// subdomains count too. All lowercase.
#[derive(Debug, Default)]
pub(crate) struct ProjectHosts {
    pub names: HashSet<String>,
    pub domains: Vec<String>,
    /// Exact IP/host literals requested for one human-approved HTTP operation.
    /// This never exempts secret or personal-data spans.
    pub unredacted_targets: HashSet<String>,
}

impl ProjectHosts {
    fn contains(&self, host: &str) -> bool {
        self.names.contains(host)
            || self.domains.iter().any(|d| {
                host == d
                    || host
                        .strip_suffix(d.as_str())
                        .is_some_and(|rest| rest.ends_with('.'))
            })
    }
}

struct Span {
    start: usize,
    end: usize,
    kind: Kind,
}

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("built-in redaction pattern")
}

/// `Authorization: Bearer <secret>`; the scheme stays readable.
static AUTH_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?im)^[ \t]*(?:proxy-)?authorization[ \t]*:[ \t]*(?:(?:bearer|basic|token|digest|negotiate|ntlm)[ \t]+)?([^\r\n]*[^\s])",
    )
});
static COOKIE_HEADER: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?im)^[ \t]*(?:set-)?cookie[ \t]*:([^\r\n]*)"));
static COOKIE_PAIR: LazyLock<Regex> = LazyLock::new(|| re(r"([^=;\s]+)=([^;\r\n]*[^;\s])"));
/// `password=...`, `"api_key": "..."`, `X-Csrf-Token: ...` and the like.
static KEY_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r#"(?i)["']?[a-z0-9_.-]*(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|session(?:id)?|credential|signature)[a-z0-9_.-]*["']?"#,
        r#"[ \t]*[:=][ \t]*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s&"',;}<>\]]+))"#,
    ))
});
static URL_PASSWORD: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)[a-z][a-z0-9+.-]*://[^/\s:@]+:([^/\s@]+)@"));
/// Shapes of well-known credentials: JWTs, private keys, cloud and SaaS tokens.
static TOKEN_SHAPES: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*",
        r"|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
        r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        r"|\bgh[pousr]_[A-Za-z0-9]{30,}\b",
        r"|\bsk-[A-Za-z0-9_-]{20,}",
        r"|\bxox[abprs]-[A-Za-z0-9-]{10,}",
    ))
});
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b[a-z0-9._%+-]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\b",
    )
});
static IPV4: LazyLock<Regex> = LazyLock::new(|| re(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"));
static IPV6: LazyLock<Regex> = LazyLock::new(|| re(r"[0-9A-Fa-f]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*"));
static URL_HOST: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"(?i)\b[a-z][a-z0-9+.-]*://(?:[^/\s@]*@)?(?:\[([0-9a-f:.]+)\]|([^/\s:?#\[\]@"'<>]+))"#)
});
static HOST_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\b")
});
static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| re(r"\b(?:SECRET|EMAIL|IP|HOST)_\d{3,}\b"));

fn find_spans(text: &str, mode: Mode, hosts: &ProjectHosts, secrets: &[String]) -> Vec<Span> {
    let mut spans = Vec::new();
    let mut cookies = Vec::new();
    let mut push = |m: Option<regex::Match<'_>>, kind| {
        if let Some(m) = m.filter(|m| !m.is_empty()) {
            spans.push(Span {
                start: m.start(),
                end: m.end(),
                kind,
            });
        }
    };

    for c in AUTH_HEADER.captures_iter(text) {
        push(c.get(1), Kind::Secret);
    }
    for c in COOKIE_HEADER.captures_iter(text) {
        let Some(line) = c.get(1) else { continue };
        for pair in COOKIE_PAIR.captures_iter(line.as_str()) {
            if let Some(v) = pair.get(2) {
                cookies.push(Span {
                    start: line.start() + v.start(),
                    end: line.start() + v.end(),
                    kind: Kind::Secret,
                });
            }
        }
    }
    for c in KEY_VALUE.captures_iter(text) {
        push(c.get(1).or(c.get(2)).or(c.get(3)), Kind::Secret);
    }
    for c in URL_PASSWORD.captures_iter(text) {
        push(c.get(1), Kind::Secret);
    }
    for m in TOKEN_SHAPES.find_iter(text) {
        push(Some(m), Kind::Secret);
    }
    for m in EMAIL.find_iter(text) {
        push(Some(m), Kind::Email);
    }

    if mode == Mode::Full {
        for m in IPV4.find_iter(text) {
            if m.as_str().parse::<Ipv4Addr>().is_ok() {
                push(Some(m), Kind::Ip);
            }
        }
        for m in IPV6.find_iter(text) {
            // `std::io` must not read as the address `d::`.
            let standalone = !text[..m.start()].ends_with(is_word_char)
                && !text[m.end()..].starts_with(is_word_char);
            if standalone && m.as_str().parse::<Ipv6Addr>().is_ok() {
                push(Some(m), Kind::Ip);
            }
        }
        for c in URL_HOST.captures_iter(text) {
            if let Some(v6) = c.get(1) {
                push(Some(v6), Kind::Ip);
            } else if let Some(host) = c.get(2) {
                let kind = if host.as_str().parse::<Ipv4Addr>().is_ok() {
                    Kind::Ip
                } else {
                    Kind::Host
                };
                push(Some(host), kind);
            }
        }
        for m in HOST_TOKEN.find_iter(text) {
            if hosts.contains(&m.as_str().to_ascii_lowercase()) {
                push(Some(m), Kind::Host);
            }
        }
    }

    for secret in secrets {
        for (start, found) in text.match_indices(secret.as_str()) {
            spans.push(Span {
                start,
                end: start + found.len(),
                kind: Kind::Secret,
            });
        }
    }
    spans.append(&mut cookies);
    // Earliest first, the longest of those first; overlapping later spans lose.
    spans.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    let mut kept: Vec<Span> = Vec::with_capacity(spans.len());
    for span in spans {
        if kept.last().is_none_or(|last| span.start >= last.end) {
            kept.push(span);
        }
    }
    kept.retain(|span| {
        !matches!(span.kind, Kind::Ip | Kind::Host)
            || !hosts
                .unredacted_targets
                .contains(&text[span.start..span.end].to_ascii_lowercase())
    });
    kept
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn stored_value(kind: Kind, raw: &str) -> String {
    match kind {
        Kind::Host => raw.to_ascii_lowercase(),
        _ => raw.to_owned(),
    }
}

/// The placeholder for `value`, allocating the next number on first use.
fn placeholder(
    conn: &Connection,
    sealer: &Sealer,
    kind: Kind,
    value: &str,
    now: i64,
) -> Result<String> {
    let lookup = sealer.lookup(kind.as_str(), value);
    let existing: Option<String> = conn
        .query_row(
            "SELECT placeholder FROM redaction_entry WHERE kind = ?1 AND lookup = ?2",
            (kind.as_str(), &lookup),
            |row| row.get(0),
        )
        .optional()?;
    if let Some(p) = existing {
        return Ok(p);
    }
    // Entries are only deleted all at once (reset), so the count is the last number used.
    let used: i64 = conn.query_row(
        "SELECT count(*) FROM redaction_entry WHERE kind = ?1",
        [kind.as_str()],
        |row| row.get(0),
    )?;
    let p = format!("{}_{:03}", kind.prefix(), used + 1);
    conn.execute(
        "INSERT INTO redaction_entry (placeholder, kind, lookup, sealed, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        (
            &p,
            kind.as_str(),
            &lookup,
            sealer.seal(&p, kind.as_str(), value)?,
            now,
        ),
    )?;
    Ok(p)
}

/// Replaces sensitive values in `text`; returns the new text and how many
/// values were replaced. Call inside a transaction.
pub(crate) fn redact(
    conn: &Connection,
    sealer: &Sealer,
    text: &str,
    mode: Mode,
    hosts: &ProjectHosts,
    secrets: &[String],
    now: i64,
) -> Result<(String, u64)> {
    let spans = find_spans(text, mode, hosts, secrets);
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for span in &spans {
        out.push_str(&text[at..span.start]);
        let value = stored_value(span.kind, &text[span.start..span.end]);
        out.push_str(&placeholder(conn, sealer, span.kind, &value, now)?);
        at = span.end;
    }
    out.push_str(&text[at..]);
    Ok((out, spans.len() as u64))
}

/// Secrets shorter than this are only replaced where a pattern finds them:
/// matching a value like `1` or `abc` everywhere would wreck the text.
const KNOWN_SECRET_MIN_CHARS: usize = 8;

/// Records `value` as a secret found by a scanner, so later text gets it
/// replaced wherever it appears. Call inside a transaction.
pub(crate) fn register_secret(
    conn: &Connection,
    sealer: &Sealer,
    value: &str,
    now: i64,
) -> Result<String> {
    placeholder(conn, sealer, Kind::Secret, value, now)
}

/// Secrets already replaced once or registered by a scanner, long enough to
/// be replaced wherever they appear.
pub(crate) fn known_secrets(conn: &Connection, sealer: &Sealer) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare("SELECT placeholder, value, sealed FROM redaction_entry WHERE kind = 'secret'")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get(1)?, row.get(2)?))
    })?;
    let mut secrets = Vec::new();
    for row in rows {
        let (placeholder, value, sealed) = row?;
        let secret = reveal(Some(sealer), &placeholder, Kind::Secret, value, sealed)?;
        if secret.chars().count() >= KNOWN_SECRET_MIN_CHARS {
            secrets.push(secret);
        }
    }
    Ok(secrets)
}

/// Host names already replaced once; later bare mentions get the same placeholder.
pub(crate) fn known_hosts(conn: &Connection, sealer: &Sealer) -> Result<Vec<String>> {
    let mut stmt =
        conn.prepare("SELECT placeholder, value, sealed FROM redaction_entry WHERE kind = 'host'")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get(1)?, row.get(2)?))
    })?;
    rows.map(|row| {
        let (placeholder, value, sealed) = row?;
        reveal(Some(sealer), &placeholder, Kind::Host, value, sealed)
    })
    .collect()
}

/// The original value of one entry: legacy plaintext as is, sealed values
/// only with the key.
fn reveal(
    sealer: Option<&Sealer>,
    placeholder: &str,
    kind: Kind,
    value: Option<String>,
    sealed: Option<Vec<u8>>,
) -> Result<String> {
    match (value, sealed) {
        (Some(value), _) => Ok(value),
        (None, Some(sealed)) => {
            sealer
                .ok_or(Error::RedactionLocked)?
                .open(placeholder, kind.as_str(), &sealed)
        }
        (None, None) => Err(Error::RedactionCorrupt(placeholder.to_owned())),
    }
}

/// Encrypts the plaintext entries left by schema v2; returns how many.
pub(crate) fn seal_plaintext(conn: &Connection, sealer: &Sealer) -> Result<u64> {
    let rows: Vec<(String, String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT placeholder, kind, value FROM redaction_entry WHERE value IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    let mut update = conn.prepare(
        "UPDATE redaction_entry SET value = NULL, lookup = ?2, sealed = ?3 WHERE placeholder = ?1",
    )?;
    for (placeholder, kind, value) in &rows {
        update.execute((
            placeholder,
            sealer.lookup(kind, value),
            sealer.seal(placeholder, kind, value)?,
        ))?;
    }
    Ok(rows.len() as u64)
}

/// Maps placeholders back to their values; unknown placeholders stay as they are.
pub(crate) fn restore(conn: &Connection, sealer: Option<&Sealer>, text: &str) -> Result<String> {
    let mut stmt =
        conn.prepare("SELECT kind, value, sealed FROM redaction_entry WHERE placeholder = ?1")?;
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for m in PLACEHOLDER.find_iter(text) {
        let row: Option<(String, Option<String>, Option<Vec<u8>>)> = stmt
            .query_row([m.as_str()], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .optional()?;
        if let Some((kind, value, sealed)) = row {
            let kind =
                Kind::parse(&kind).ok_or_else(|| Error::RedactionCorrupt(m.as_str().to_owned()))?;
            let value = reveal(sealer, m.as_str(), kind, value, sealed)?;
            out.push_str(&text[at..m.start()]);
            out.push_str(&value);
            at = m.end();
        }
    }
    out.push_str(&text[at..]);
    Ok(out)
}
