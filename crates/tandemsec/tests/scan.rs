//! `tandemsec scan` against a stand-in nuclei: this test executable copied
//! as `nuclei[.exe]`. Started under that name it sends one request per `-u`
//! target, one to a host outside the scope and one to a host granted only for
//! passive work, all through the `-proxy` it was given, then logs the status
//! lines and prints a finding for each target. That exercises the real proxy
//! the command starts. Hence `harness = false`.

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;

use common::{TempData, serve_once};
use serde_json::{Value, json};
use tandem_project::{Actor, ExchangeFilter, ExchangeSource};

const OUTSIDE: &str = "http://127.0.0.2:9/outside";
const PASSIVE_ONLY: &str = "http://localhost:9/passive-only";

fn main() {
    let exe = std::env::current_exe().unwrap();
    if exe.file_stem().unwrap() == "nuclei" {
        fake_nuclei(&exe);
    }
    let tests: [(&str, fn()); 3] = [
        (
            "nuclei_traffic_goes_through_a_blocking_tool_proxy",
            nuclei_traffic_goes_through_a_blocking_tool_proxy,
        ),
        (
            "out_of_scope_targets_are_refused",
            out_of_scope_targets_are_refused,
        ),
        (
            "missing_scanners_are_reported",
            missing_scanners_are_reported,
        ),
    ];
    for (name, test) in tests {
        test();
        println!("test {name} ... ok");
    }
    println!("test result: ok. {} passed", tests.len());
}

fn fake_nuclei(exe: &Path) -> ! {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let value = |flag: &str| {
        args.iter()
            .enumerate()
            .filter(|(_, a)| *a == flag)
            .map(|(i, _)| args[i + 1].clone())
            .collect::<Vec<_>>()
    };
    let proxy = value("-proxy").pop().expect("no -proxy");
    let proxy = proxy.strip_prefix("http://").unwrap();
    let targets = value("-u");
    let mut statuses = Vec::new();
    for url in targets
        .iter()
        .map(String::as_str)
        .chain([OUTSIDE, PASSIVE_ONLY])
    {
        statuses.push(get_via(proxy, url));
    }
    let log = json!({ "args": args, "statuses": statuses });
    std::fs::write(exe.with_file_name("nuclei.log"), log.to_string()).unwrap();
    for url in &targets {
        println!(
            r#"{{"template-id":"exposed-panel","info":{{"name":"Exposed Admin Panel","severity":"medium"}},"type":"http","host":"127.0.0.1","matched-at":"{url}","timestamp":"2026-11-28T10:00:00+08:00","matcher-status":true}}"#
        );
    }
    std::process::exit(0);
}

/// Absolute-form GET through an HTTP proxy; returns the status code.
fn get_via(proxy: &str, url: &str) -> u16 {
    let host = url.split('/').nth(2).unwrap();
    let mut stream = TcpStream::connect(proxy).unwrap();
    write!(
        stream,
        "GET {url} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn install_nuclei(data: &TempData) -> String {
    let binary = data
        .path()
        .join("bin")
        .join("nuclei")
        .with_extension(std::env::consts::EXE_EXTENSION);
    std::fs::create_dir_all(binary.parent().unwrap()).unwrap();
    std::fs::copy(std::env::current_exe().unwrap(), &binary).unwrap();
    binary.display().to_string()
}

fn lab(data: &TempData) {
    data.ok(&["project", "new", "lab"]);
    let allow = ["rule", "add", "-p", "lab", "allow", "host"];
    data.ok(&[&allow[..], &["127.0.0.1", "--ops", "active_scan"]].concat());
    data.ok(&[&allow[..], &["localhost", "--ops", "passive"]].concat());
}

fn nuclei_traffic_goes_through_a_blocking_tool_proxy() {
    let data = TempData::new();
    lab(&data);
    let nuclei = install_nuclei(&data);
    let (addr, server) = serve_once("text/html", "<h1>admin</h1>".to_owned());
    let target = format!("http://{addr}/admin");

    let out = data.ok(&["scan", "nuclei", "-p", "lab", &target, "--bin", &nuclei]);
    assert!(out.contains("imported 1 observations"), "{out}");

    let log: Value = serde_json::from_slice(
        &std::fs::read(Path::new(&nuclei).with_file_name("nuclei.log")).unwrap(),
    )
    .unwrap();
    // In scope goes through; outside the scope and passive-only are blocked.
    assert_eq!(log["statuses"], json!([200, 403, 403]), "{log}");
    // Only after that: a blocked request would leave the server waiting.
    assert!(server.join().unwrap().starts_with("GET /admin "));

    let project = data.project();
    let traffic = project.exchanges(&ExchangeFilter::default()).unwrap();
    assert_eq!(traffic.len(), 3, "{traffic:?}");
    for e in &traffic {
        assert_eq!(e.source, ExchangeSource::Tool, "{e:?}");
        assert_eq!(e.origin, Actor::Tool, "{e:?}");
        assert_eq!(e.origin_detail.as_deref(), Some("nuclei"), "{e:?}");
        assert_eq!(e.in_scope, Some(e.url == target), "{e:?}");
    }
    let obs = project.observations().unwrap();
    assert_eq!(obs.len(), 1);
    assert_eq!(obs[0].origin_detail.as_deref(), Some("nuclei"));
}

fn out_of_scope_targets_are_refused() {
    let data = TempData::new();
    lab(&data);
    let nuclei = install_nuclei(&data);
    for target in [OUTSIDE, PASSIVE_ONLY] {
        let err = data
            .run(&["scan", "nuclei", "-p", "lab", target, "--bin", &nuclei])
            .unwrap_err();
        assert!(err.contains("out of scope"), "{err}");
    }
    assert!(!Path::new(&nuclei).with_file_name("nuclei.log").exists());
    assert!(
        data.project()
            .exchanges(&ExchangeFilter::default())
            .unwrap()
            .is_empty()
    );
}

fn missing_scanners_are_reported() {
    let data = TempData::new();
    lab(&data);
    let missing = data.path().join("no-nuclei").display().to_string();
    let err = data
        .run(&[
            "scan",
            "nuclei",
            "-p",
            "lab",
            "http://127.0.0.1/",
            "--bin",
            &missing,
        ])
        .unwrap_err();
    assert!(err.contains("scanner binary"), "{err}");
}
