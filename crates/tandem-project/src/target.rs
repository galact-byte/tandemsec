//! Parsing and normalization of the things rules and assets talk about:
//! hosts, domains, URLs, CIDR ranges and repository identifiers.
//!
//! Hosts go through the WHATWG URL host parser (the `url` crate), the same
//! rules browsers and most HTTP clients apply, so a rule and the request it is
//! checked against cannot disagree on what host they mean.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::Url;

use crate::error::{Result, invalid};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HostName {
    /// Lowercase, IDNA-encoded, without a trailing dot.
    Domain(String),
    Ip(IpAddr),
}

impl HostName {
    fn as_string(&self) -> String {
        match self {
            Self::Domain(d) => d.clone(),
            Self::Ip(ip) => ip.to_string(),
        }
    }
}

/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) reach the IPv4 host, so they
/// are compared as IPv4; otherwise a deny rule on the IPv4 address could be bypassed.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn from_url_host(host: url::Host<&str>) -> Result<HostName> {
    Ok(match host {
        url::Host::Domain(d) => {
            let d = d.strip_suffix('.').unwrap_or(d);
            if d.is_empty() {
                return Err(invalid("host", d, "empty host"));
            }
            HostName::Domain(d.to_owned())
        }
        url::Host::Ipv4(v4) => HostName::Ip(IpAddr::V4(v4)),
        url::Host::Ipv6(v6) => HostName::Ip(canonical_ip(IpAddr::V6(v6))),
    })
}

/// Parses a bare host: a domain name, an IPv4 address, or an IPv6 address with
/// or without brackets. Ports, paths and whitespace are rejected.
pub(crate) fn parse_host(field: &'static str, input: &str) -> Result<HostName> {
    let s = input.trim();
    if s.is_empty() {
        return Err(invalid(field, input, "empty"));
    }
    let unbracketed = s
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(s);
    if let Ok(v6) = unbracketed.parse::<Ipv6Addr>() {
        return Ok(HostName::Ip(canonical_ip(IpAddr::V6(v6))));
    }
    if s.contains(['/', '\\', '@', '?', '#']) || s.chars().any(char::is_whitespace) {
        return Err(invalid(field, input, "not a host name"));
    }
    let host = url::Host::parse(s).map_err(|_| invalid(field, input, "not a host name"))?;
    match host {
        url::Host::Domain(d) => from_url_host(url::Host::Domain(&d)),
        url::Host::Ipv4(v4) => Ok(HostName::Ip(IpAddr::V4(v4))),
        url::Host::Ipv6(v6) => Ok(HostName::Ip(canonical_ip(IpAddr::V6(v6)))),
    }
}

/// Parses a domain suffix for a `domain` rule or asset. A leading `*.` is
/// accepted and dropped: a domain rule always covers its subdomains.
pub(crate) fn parse_domain(field: &'static str, input: &str) -> Result<String> {
    let s = input.trim();
    let s = s.strip_prefix("*.").unwrap_or(s);
    match parse_host(field, s)? {
        HostName::Domain(d) => Ok(d),
        HostName::Ip(_) => Err(invalid(field, input, "IP address; use a host or cidr rule")),
    }
}

pub(crate) fn parse_repository(field: &'static str, input: &str) -> Result<String> {
    let s = input.trim();
    if s.is_empty() {
        return Err(invalid(field, input, "empty"));
    }
    Ok(s.to_owned())
}

const WEB_SCHEMES: [&str; 4] = ["http", "https", "ws", "wss"];

/// Parses an absolute http(s)/ws(s) URL and drops the fragment. The `url`
/// crate lowercases scheme and host, removes default ports and resolves dot
/// segments (including `%2e%2e`), so the result is what will actually be requested.
pub(crate) fn parse_web_url(field: &'static str, input: &str) -> Result<Url> {
    let mut url =
        Url::parse(input.trim()).map_err(|_| invalid(field, input, "not an absolute URL"))?;
    if !WEB_SCHEMES.contains(&url.scheme()) {
        return Err(invalid(
            field,
            input,
            "scheme must be http, https, ws or wss",
        ));
    }
    if url.host().is_none() {
        return Err(invalid(field, input, "missing host"));
    }
    url.set_fragment(None);
    Ok(url)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub(crate) fn parse(field: &'static str, input: &str) -> Result<Self> {
        let s = input.trim();
        let (addr, prefix) = s
            .split_once('/')
            .ok_or_else(|| invalid(field, input, "expected address/prefix"))?;
        let addr: IpAddr = addr
            .parse()
            .map_err(|_| invalid(field, input, "not an IP address"))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| invalid(field, input, "bad prefix length"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(invalid(field, input, "prefix length too large"));
        }
        // Targets compare IPv4-mapped addresses as IPv4, so ranges must too.
        let (addr, prefix) = match addr {
            IpAddr::V6(v6) if prefix >= 96 => match v6.to_ipv4_mapped() {
                Some(v4) => (IpAddr::V4(v4), prefix - 96),
                None => (addr, prefix),
            },
            _ => (addr, prefix),
        };
        Ok(Self {
            network: mask(addr, prefix),
            prefix,
        })
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        self.network.is_ipv4() == ip.is_ipv4() && mask(ip, self.prefix) == self.network
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let m = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(bits & m))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let m = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(bits & m))
        }
    }
}

/// Something an outgoing action is aimed at, checked by `Project::check_scope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target(pub(crate) TargetInner);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TargetInner {
    Web {
        scheme: String,
        host: HostName,
        port: Option<u16>,
        path: String,
    },
    Host(HostName),
    Repository(String),
}

impl Target {
    /// A request URL (http, https, ws, wss).
    pub fn url(input: &str) -> Result<Self> {
        let url = parse_web_url("target url", input)?;
        let host = url
            .host()
            .ok_or_else(|| invalid("target url", input, "missing host"))?;
        Ok(Self(TargetInner::Web {
            scheme: url.scheme().to_owned(),
            host: from_url_host(host)?,
            port: url.port_or_known_default(),
            path: url.path().to_owned(),
        }))
    }

    /// A host without a URL, e.g. for a port scan.
    pub fn host(input: &str) -> Result<Self> {
        Ok(Self(TargetInner::Host(parse_host("target host", input)?)))
    }

    pub fn repository(input: &str) -> Result<Self> {
        Ok(Self(TargetInner::Repository(parse_repository(
            "target repository",
            input,
        )?)))
    }

    pub(crate) fn host_name(&self) -> Option<&HostName> {
        match &self.0 {
            TargetInner::Web { host, .. } | TargetInner::Host(host) => Some(host),
            TargetInner::Repository(_) => None,
        }
    }
}

/// Canonical text for a stored host value.
pub(crate) fn host_text(field: &'static str, input: &str) -> Result<String> {
    Ok(parse_host(field, input)?.as_string())
}

/// Path-segment-aware prefix check: `/app` covers `/app` and `/app/...` but not `/application`.
pub(crate) fn path_has_prefix(path: &str, prefix: &str) -> bool {
    if prefix.ends_with('/') {
        path.starts_with(prefix)
    } else {
        path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}
