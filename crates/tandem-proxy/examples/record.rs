//! Manual check: run the proxy for a fixed time and print the recorded history.
//!
//! record <data-dir> [port] [seconds] [allow-hosts] [mark|block]
//!
//! The first run creates a project under `<data-dir>/ws` whose rules allow the
//! comma-separated `allow-hosts`; later runs reuse it (rules are not changed).
//! curl --proxy http://127.0.0.1:<port> --cacert <data-dir>/ca/tandemsec-ca.cer https://example.com/

use std::{net::TcpListener, path::PathBuf, time::Duration};

use tandem_project::{
    ExchangeFilter, NewProject, NewRule, Project, RuleEffect, Scenario, TargetKind, Workspace,
};
use tandem_proxy::{LocalCa, OutOfScope, ProxyConfig, UpstreamTls};

const USAGE: &str = "usage: record <data-dir> [port] [seconds] [allow-hosts] [mark|block]";

fn open_or_create(
    data_dir: &std::path::Path,
    allow_hosts: &str,
) -> Result<Project, Box<dyn std::error::Error>> {
    let ws = Workspace::open(data_dir.join("ws"))?;
    let id_file = data_dir.join("project-id.txt");
    if let Ok(id) = std::fs::read_to_string(&id_file) {
        return Ok(ws.open_project(id.trim())?);
    }
    let mut project = ws.create_project(&NewProject {
        name: "record example".into(),
        scenario: Scenario::Pentest,
        outbound_level: None,
    })?;
    for host in allow_hosts
        .split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty())
    {
        project.add_rule(NewRule::new(RuleEffect::Allow, TargetKind::Host, host))?;
    }
    std::fs::write(&id_file, project.id())?;
    Ok(project)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let data_dir = PathBuf::from(args.next().ok_or(USAGE)?);
    let port: u16 = args.next().map_or(Ok(8899), |s| s.parse())?;
    let seconds: u64 = args.next().map_or(Ok(60), |s| s.parse())?;
    let allow_hosts = args.next().unwrap_or_default();
    let out_of_scope = match args.next().as_deref() {
        None | Some("mark") => OutOfScope::Mark,
        Some("block") => OutOfScope::Block,
        Some(_) => return Err(USAGE.into()),
    };

    let ca = LocalCa::load_or_create(&data_dir.join("ca"))?;
    println!("CA certificate: {}", ca.cert_path().display());
    let project = open_or_create(&data_dir, &allow_hosts)?;
    let reader = Workspace::open(data_dir.join("ws"))?.open_project(project.id())?;
    println!("project {} ({:?})", project.id(), out_of_scope);

    let proxy = tandem_proxy::start(ProxyConfig {
        listener: TcpListener::bind(("127.0.0.1", port))?,
        project,
        ca,
        client: tandem_proxy::Client::Browser,
        out_of_scope,
        upstream_tls: UpstreamTls::Verify,
        max_body_bytes: 1 << 20,
    })
    .await?;
    println!("listening on {} for {seconds}s", proxy.addr());

    tokio::time::sleep(Duration::from_secs(seconds)).await;
    proxy.shutdown().await;

    for r in reader.exchanges(&ExchangeFilter::default())? {
        let res = r.response_body.as_ref().map_or(0, |b| b.size);
        let mark = match r.in_scope {
            Some(true) => "in-scope",
            Some(false) => "OUT-OF-SCOPE",
            None => "unparsable",
        };
        println!(
            "{} {mark} {} {} {} -> {:?} {res}B {}",
            r.id,
            r.http_version,
            r.method,
            r.url,
            r.status,
            r.error.as_deref().unwrap_or("")
        );
    }
    Ok(())
}
