//! Provider request shapes; no sockets, automatic pages or authorization changes.
//! Wire shapes follow dddd-next's Hunter/FOFA clients and uncover's Quake agent.
use serde_json::json;

use crate::error::{Result, invalid};
use crate::{HttpCredential, HttpOutboundRequest, HttpQueryEncoding, OutboundPurpose};

#[derive(Debug, Clone)]
pub struct AssetSearchRequest {
    pub service: String,
    pub provider: String,
    pub query: String,
    pub page: u32,
    pub page_size: u32,
    pub raw_targets: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct AssetSearchImport {
    pub targets: Vec<String>,
    pub assets_created: usize,
    pub denied: usize,
}

impl crate::Project {
    /// Imports one validated provider page. Discovered assets are untrusted;
    /// only independently authorized targets are returned for a subsequent scan.
    pub fn import_asset_search(
        &mut self,
        provider: &str,
        status: u16,
        body: &[u8],
        operation: crate::Operation,
    ) -> Result<AssetSearchImport> {
        use crate::audit::{self, Event};
        use crate::project::{now_ms, upsert_asset};
        use crate::{Actor, NewAsset, Operation, Target};
        self.ensure_active()?;
        let assets = response_assets(provider, status, body).map_err(|_| {
            invalid(
                "search response",
                "",
                "invalid provider response; no assets imported",
            )
        })?;
        let snapshot = self.scope_snapshot()?;
        let now = now_ms();
        let tx = self.conn.transaction()?;
        let mut out = AssetSearchImport::default();
        for (kind, value) in assets {
            let target = if kind == crate::AssetKind::Url {
                Target::url(&value)?
            } else {
                Target::host(&value)?
            };
            let allowed = snapshot
                .check(&target, Operation::ActiveScan, now)?
                .is_allowed()
                && snapshot.check(&target, operation, now)?.is_allowed();
            let added = upsert_asset(
                &tx,
                &NewAsset {
                    kind,
                    value: value.clone(),
                    origin: Actor::Tool,
                    origin_detail: Some(format!("asset_search:{provider}")),
                },
            )?;
            out.assets_created += usize::from(added.created);
            if allowed {
                out.targets.push(value);
            } else {
                out.denied += 1;
            }
        }
        audit::append(
            &tx,
            Event {
                name: "asset_search.imported",
                actor: Some(Actor::Tool),
                data: json!({"provider":provider,"bytes":body.len(),"assets_created":out.assets_created,
                "scan_targets":out.targets.len(),"denied":out.denied,"operation":operation.as_str()}),
            },
            now,
        )?;
        tx.commit()?;
        Ok(out)
    }
}

fn response_assets(
    provider: &str,
    status: u16,
    body: &[u8],
) -> Result<Vec<(crate::AssetKind, String)>> {
    use crate::AssetKind;
    use serde_json::Value;
    let bad = || invalid("search response", "", "invalid response");
    if status != 200 || body.len() > 1024 * 1024 {
        return Err(bad());
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| bad())?;
    let rows = match provider {
        "fofa" if value["error"] == false && value["size"].as_u64().is_some() => {
            value["results"].as_array()
        }
        "hunter" if value["code"] == 200 && value["data"]["total"].as_u64().is_some() => {
            value["data"]["arr"].as_array()
        }
        "quake" if value["code"] == 0 => value["data"].as_array(),
        _ => None,
    }
    .ok_or_else(bad)?;
    if rows.len() > 100 {
        return Err(bad());
    }
    let mut result = Vec::new();
    for row in rows {
        let (ip, port, host) = if provider == "fofa" {
            let row = row.as_array().filter(|r| r.len() == 3).ok_or_else(bad)?;
            (
                row[0].as_str().ok_or_else(bad)?,
                row[1]
                    .as_str()
                    .and_then(|s| s.parse::<u16>().ok())
                    .ok_or_else(bad)?,
                row[2].as_str().ok_or_else(bad)?,
            )
        } else {
            let host = if provider == "hunter" {
                row.get("url")
            } else {
                row.get("hostname")
            };
            (
                row["ip"].as_str().ok_or_else(bad)?,
                row["port"]
                    .as_u64()
                    .and_then(|p| u16::try_from(p).ok())
                    .ok_or_else(bad)?,
                host.map_or(Some(""), Value::as_str).ok_or_else(bad)?,
            )
        };
        if port == 0 {
            return Err(bad());
        }
        let ip = ip.parse::<std::net::IpAddr>().map_err(|_| bad())?;
        result.push((AssetKind::Host, ip.to_string()));
        if !host.is_empty() {
            if host.contains("://") {
                let url = crate::target::parse_web_url("search URL", host)?;
                if !matches!(url.scheme(), "http" | "https")
                    || !url.username().is_empty()
                    || url.password().is_some()
                {
                    return Err(bad());
                }
                result.push((AssetKind::Url, url.to_string()));
            } else {
                result.push((
                    AssetKind::Host,
                    crate::target::host_text("search host", host)?,
                ));
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    result.retain(|(kind, value)| seen.insert((kind.as_str(), value.clone())));
    Ok(result)
}

impl AssetSearchRequest {
    pub fn into_http(self) -> Result<HttpOutboundRequest> {
        if self.query.trim().is_empty()
            || self.query.len() > 16_384
            || self.page == 0
            || self.page > 10_000
            || !(1..=100).contains(&self.page_size)
        {
            return Err(invalid(
                "search",
                "",
                "nonempty query <=16 KiB, page 1..10000 and page_size 1..100 required",
            ));
        }
        let mut request = HttpOutboundRequest {
            service: self.service,
            purpose: OutboundPurpose::AssetSearch,
            method: "GET".into(),
            path: String::new(),
            query: vec![],
            query_encodings: vec![],
            headers: vec![("accept".into(), "application/json".into())],
            body: String::new(),
            raw_targets: self.raw_targets,
            credential: None,
        };
        match self.provider.as_str() {
            "hunter" => {
                request.path = "openApi/search".into();
                request.query = vec![
                    ("search".into(), self.query),
                    ("page".into(), self.page.to_string()),
                    ("page_size".into(), self.page_size.to_string()),
                    ("is_web".into(), "3".into()),
                ];
                request.query_encodings = vec![("search".into(), HttpQueryEncoding::Base64Url)];
                request.credential = Some(HttpCredential::Query("api-key".into()));
            }
            "fofa" => {
                request.path = "api/v1/search/all".into();
                request.query = vec![
                    ("qbase64".into(), self.query),
                    ("fields".into(), "ip,port,host".into()),
                    ("page".into(), self.page.to_string()),
                    ("size".into(), self.page_size.to_string()),
                    ("full".into(), "false".into()),
                ];
                request.query_encodings = vec![("qbase64".into(), HttpQueryEncoding::Base64)];
                request.credential = Some(HttpCredential::Query("key".into()));
            }
            "quake" => {
                request.path = "api/v3/search/quake_service".into();
                request.method = "POST".into();
                request
                    .headers
                    .push(("content-type".into(), "application/json".into()));
                request.body = json!({"query":self.query,"size":self.page_size,"start":(self.page - 1) * self.page_size,"ignore_cache":true,"include":["ip","port","hostname"]}).to_string();
                request.credential = Some(HttpCredential::Header("X-QuakeToken".into()));
            }
            _ => return Err(invalid("provider", "", "expected hunter, fofa or quake")),
        }
        Ok(request)
    }
}
