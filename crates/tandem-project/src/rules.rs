//! Authorization rule validation and the scope decision (design §6.4, §7).
//!
//! Semantics, recorded in ADR 0002:
//! * default deny: a target is allowed only if an active allow rule matches;
//! * any matching active deny rule wins over every allow rule;
//! * a rule matches when it is active, `window_start <= now < window_end`,
//!   it covers the operation, and its target matches.

use crate::error::{Error, Result, invalid};
use crate::model::{NewRule, Operation, Operations, Rule, RuleEffect, RuleStatus, TargetKind};
use crate::target::{
    Cidr, HostName, Target, TargetInner, host_text, parse_domain, parse_host, parse_repository,
    parse_web_url, path_has_prefix,
};

/// Outcome of a scope check. Callers must treat an `Err` from the check as a denial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow { rule_id: String },
    Deny(Denial),
}

impl Decision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denial {
    /// Nothing explicitly authorizes the target (default deny).
    NoMatchingAllow,
    /// An explicit deny rule matched.
    Rule {
        rule_id: String,
    },
    ProjectArchived,
}

/// Validates a new rule and returns its normalized target text.
pub(crate) fn normalize_rule(rule: &NewRule) -> Result<String> {
    if let Operations::Only(ops) = &rule.operations
        && ops.is_empty()
    {
        return Err(invalid("operations", "[]", "no operations"));
    }
    if let (Some(start), Some(end)) = (rule.window_start, rule.window_end)
        && end <= start
    {
        return Err(invalid(
            "window",
            &format!("{start}..{end}"),
            "end must be after start",
        ));
    }
    if let Some(rps) = rule.rate_limit_rps
        && !(rps.is_finite() && rps > 0.0)
    {
        return Err(invalid(
            "rate_limit_rps",
            &rps.to_string(),
            "must be a positive number",
        ));
    }
    normalize_target(rule.target_kind, &rule.target)
}

fn normalize_target(kind: TargetKind, input: &str) -> Result<String> {
    const FIELD: &str = "rule target";
    match kind {
        TargetKind::Host => host_text(FIELD, input),
        TargetKind::Domain => parse_domain(FIELD, input),
        TargetKind::Cidr => Ok(Cidr::parse(FIELD, input)?.to_string()),
        TargetKind::Repository => parse_repository(FIELD, input),
        TargetKind::UrlPrefix => {
            let url = parse_web_url(FIELD, input)?;
            if url.query().is_some() {
                return Err(invalid(FIELD, input, "a URL prefix cannot contain a query"));
            }
            Ok(url.into())
        }
    }
}

pub(crate) fn operations_to_json(ops: &Operations) -> String {
    let list: Vec<&str> = match ops {
        Operations::All => vec!["*"],
        Operations::Only(ops) => {
            let mut list: Vec<&str> = Vec::new();
            for op in ops {
                if !list.contains(&op.as_str()) {
                    list.push(op.as_str());
                }
            }
            list
        }
    };
    serde_json::to_string(&list).expect("a list of strings always serializes")
}

/// Unknown operation names fail the parse instead of being skipped: skipping
/// one inside a deny rule would silently widen what is allowed.
pub(crate) fn operations_from_json(text: &str) -> Result<Operations> {
    let list: Vec<String> = serde_json::from_str(text)
        .map_err(|_| invalid("operations", text, "not a JSON array of strings"))?;
    if list.iter().any(|op| op == "*") {
        return Ok(Operations::All);
    }
    if list.is_empty() {
        return Err(invalid("operations", text, "no operations"));
    }
    let ops = list
        .iter()
        .map(|op| op.parse::<Operation>())
        .collect::<Result<Vec<_>>>()?;
    Ok(Operations::Only(ops))
}

enum Matcher {
    Host(HostName),
    Domain(String),
    Cidr(Cidr),
    UrlPrefix {
        scheme: String,
        host: HostName,
        port: Option<u16>,
        path: String,
    },
    Repository(String),
}

impl Matcher {
    fn compile(rule: &Rule) -> Result<Self> {
        const FIELD: &str = "stored rule target";
        let t = rule.target.as_str();
        Ok(match rule.target_kind {
            TargetKind::Host => Self::Host(parse_host(FIELD, t)?),
            TargetKind::Domain => Self::Domain(parse_domain(FIELD, t)?),
            TargetKind::Cidr => Self::Cidr(Cidr::parse(FIELD, t)?),
            TargetKind::Repository => Self::Repository(parse_repository(FIELD, t)?),
            TargetKind::UrlPrefix => {
                let Target(TargetInner::Web {
                    scheme,
                    host,
                    port,
                    path,
                }) = Target::url(t)?
                else {
                    unreachable!("Target::url always yields a web target");
                };
                Self::UrlPrefix {
                    scheme,
                    host,
                    port,
                    path,
                }
            }
        })
    }

    fn matches(&self, target: &Target) -> bool {
        match self {
            Self::Host(h) => target.host_name() == Some(h),
            Self::Domain(d) => match target.host_name() {
                Some(HostName::Domain(h)) => {
                    h == d
                        || h.strip_suffix(d.as_str())
                            .is_some_and(|rest| rest.ends_with('.'))
                }
                _ => false,
            },
            Self::Cidr(c) => match target.host_name() {
                Some(HostName::Ip(ip)) => c.contains(*ip),
                _ => false,
            },
            Self::UrlPrefix {
                scheme,
                host,
                port,
                path,
            } => match &target.0 {
                TargetInner::Web {
                    scheme: s,
                    host: h,
                    port: p,
                    path: tp,
                } => s == scheme && h == host && p == port && path_has_prefix(tp, path),
                _ => false,
            },
            Self::Repository(r) => matches!(&target.0, TargetInner::Repository(t) if t == r),
        }
    }
}

fn applies(rule: &Rule, op: Operation, now_ms: i64) -> bool {
    rule.status == RuleStatus::Active
        && rule.window_start.is_none_or(|start| now_ms >= start)
        && rule.window_end.is_none_or(|end| now_ms < end)
        && rule.operations.contains(op)
}

/// The rules and status of a project at one moment, detached from the
/// database so it can be shared across threads (e.g. by the proxy, which
/// checks every request). Take a new snapshot after changing rules.
#[derive(Debug, Clone)]
pub struct ScopeSnapshot {
    pub(crate) rules: Vec<Rule>,
    pub(crate) archived: bool,
}

impl ScopeSnapshot {
    /// Same decision as `Project::check_scope` at the time of the snapshot.
    pub fn check(&self, target: &Target, op: Operation, now_ms: i64) -> Result<Decision> {
        if self.archived {
            return Ok(Decision::Deny(Denial::ProjectArchived));
        }
        decide(&self.rules, target, op, now_ms)
    }
}

pub(crate) fn decide(
    rules: &[Rule],
    target: &Target,
    op: Operation,
    now_ms: i64,
) -> Result<Decision, Error> {
    let mut allow = None;
    for rule in rules.iter().filter(|r| applies(r, op, now_ms)) {
        if !Matcher::compile(rule)?.matches(target) {
            continue;
        }
        match rule.effect {
            RuleEffect::Deny => {
                return Ok(Decision::Deny(Denial::Rule {
                    rule_id: rule.id.clone(),
                }));
            }
            RuleEffect::Allow => {
                allow.get_or_insert_with(|| rule.id.clone());
            }
        }
    }
    Ok(match allow {
        Some(rule_id) => Decision::Allow { rule_id },
        None => Decision::Deny(Denial::NoMatchingAllow),
    })
}
