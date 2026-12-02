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
use tandemsec::web::{WebServer, new_token};

const OUTSIDE: &str = "http://127.0.0.2:9/outside";
const PASSIVE_ONLY: &str = "http://localhost:9/passive-only";

fn main() {
    let exe = std::env::current_exe().unwrap();
    if matches!(
        exe.file_stem().unwrap().to_str(),
        Some("nuclei" | "dddd" | "dddd-next")
    ) {
        fake_scanner(&exe);
    }
    let tests: [(&str, fn()); 17] = [
        (
            "native_oob_remote_preview_unlocks_the_gate_project",
            native_oob_remote_preview_unlocks_the_gate_project,
        ),
        (
            "native_oob_requires_separate_approval_for_each_request",
            native_oob_requires_separate_approval_for_each_request,
        ),
        (
            "native_oob_pending_is_cancelled_on_stop_and_shutdown",
            native_oob_pending_is_cancelled_on_stop_and_shutdown,
        ),
        (
            "native_search_plan_is_approved_once_and_filters_discovered_targets",
            native_search_plan_is_approved_once_and_filters_discovered_targets,
        ),
        (
            "native_dddd_cli_uses_both_controlled_transports",
            native_dddd_cli_uses_both_controlled_transports,
        ),
        (
            "native_dddd_web_uses_both_controlled_transports",
            native_dddd_web_uses_both_controlled_transports,
        ),
        (
            "native_dddd_web_jobs_stop_and_shutdown",
            native_dddd_web_jobs_stop_and_shutdown,
        ),
        (
            "native_dddd_refuses_exploit_and_option_bypass",
            native_dddd_refuses_exploit_and_option_bypass,
        ),
        (
            "dddd_next_cli_imports_file_results_through_the_tool_proxy",
            dddd_next_cli_imports_file_results_through_the_tool_proxy,
        ),
        (
            "dddd_next_web_accepts_both_executable_names",
            dddd_next_web_accepts_both_executable_names,
        ),
        (
            "dddd_next_web_refuses_out_of_scope_and_non_http_targets",
            dddd_next_web_refuses_out_of_scope_and_non_http_targets,
        ),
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
        (
            "the_web_page_scans_through_the_same_proxy",
            the_web_page_scans_through_the_same_proxy,
        ),
        (
            "the_web_page_cannot_scan_outside_the_scope",
            the_web_page_cannot_scan_outside_the_scope,
        ),
        (
            "the_web_page_runs_only_the_named_scanner",
            the_web_page_runs_only_the_named_scanner,
        ),
    ];
    for (name, test) in tests {
        test();
        println!("test {name} ... ok");
    }
    println!("test result: ok. {} passed", tests.len());
}

fn fake_scanner(exe: &Path) -> ! {
    let stem = exe.file_stem().unwrap().to_str().unwrap();
    let dddd = stem != "nuclei";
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
    let targets = value(if dddd { "-t" } else { "-u" });
    let mut statuses = Vec::new();
    for url in targets
        .iter()
        .map(String::as_str)
        .chain([OUTSIDE, PASSIVE_ONLY])
    {
        statuses.push(get_via(proxy, url));
    }
    let cwd = std::env::current_dir().unwrap();
    let gate = std::env::var("TANDEMSEC_SCAN_GATE").ok();
    let native_statuses: Vec<u16> = if gate.is_some() {
        [
            targets[0].as_str(),
            OUTSIDE,
            PASSIVE_ONLY,
            "http://127.0.0.3:9/active-only",
        ]
        .into_iter()
        .map(get_native)
        .collect()
    } else {
        Vec::new()
    };
    let exploit_http = if gate.is_some() {
        Some(get_via(proxy, "http://127.0.0.3:9/active-only"))
    } else {
        None
    };
    let oob_gate = std::env::var("TANDEMSEC_OOB_GATE").ok();
    let mut oob_replies = Vec::new();
    if let Some(addr) = &oob_gate {
        assert!(!args.iter().any(|a| a == "-no-interactsh"));
        for _ in 0..2 {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(20)))
                .unwrap();
            let request = json!({"token":std::env::var("TANDEMSEC_OOB_TOKEN").unwrap(),"operation":"poll","correlation_id":"a123456789abcdefghij","secret":"unpredictable-session-secret"});
            writeln!(stream, "{request}").unwrap();
            let mut reply = String::new();
            stream.read_to_string(&mut reply).unwrap();
            oob_replies.push(serde_json::from_str::<Value>(&reply).unwrap());
        }
    }
    let log = json!({ "args": args, "statuses": statuses, "cwd": cwd, "gate": gate, "native_statuses": native_statuses, "exploit_http": exploit_http, "oob_gate":oob_gate,"oob_server":std::env::var("TANDEMSEC_OOB_SERVER").ok(),"oob_replies":oob_replies });
    std::fs::write(exe.with_file_name(format!("{stem}.log")), log.to_string()).unwrap();
    if exe.with_file_name("hang.flag").exists() {
        std::thread::sleep(std::time::Duration::from_secs(30));
    }
    if dddd {
        let dir = cwd.join("output").join("2026-12-01_120000");
        std::fs::create_dir_all(&dir).unwrap();
        let rows: Vec<String> = targets
            .iter()
            .map(|url| {
                json!({
            "kind": "fingerprint", "target": url,
            "fingerprint": { "Name": "nginx", "Target": url, "Source": "finger", "Confidence": 90, "Evidence": "Server: nginx" }
        }).to_string()
            })
            .collect();
        std::fs::write(dir.join(value("-o").pop().unwrap()), rows.join("\n")).unwrap();
        println!("scanner banner: not JSON");
        std::process::exit(0);
    }
    for url in &targets {
        println!(
            r#"{{"template-id":"exposed-panel","info":{{"name":"Exposed Admin Panel","severity":"medium"}},"type":"http","host":"127.0.0.1","matched-at":"{url}","timestamp":"2026-11-28T10:00:00+08:00","matcher-status":true}}"#
        );
    }
    std::process::exit(0);
}

fn get_native(url: &str) -> u16 {
    let host_port = url.split('/').nth(2).unwrap();
    let (host, port) = host_port.split_once(':').unwrap();
    let mut stream = TcpStream::connect(std::env::var("TANDEMSEC_SCAN_GATE").unwrap()).unwrap();
    let request = json!({"token": std::env::var("TANDEMSEC_SCAN_TOKEN").unwrap(), "network":"tcp", "host":host,"port":port.parse::<u16>().unwrap(),"operation":"active_scan"});
    writeln!(stream, "{request}").unwrap();
    let mut line = Vec::new();
    loop {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    if serde_json::from_slice::<Value>(&line).unwrap()["ok"] != true {
        return 403;
    }
    write!(
        stream,
        "GET /native HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    reply
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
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
    install_scanner(data, "nuclei")
}

fn install_scanner(data: &TempData, name: &str) -> String {
    let binary = data
        .path()
        .join("bin")
        .join(name)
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

fn full_lab(data: &TempData) {
    lab(data);
    data.ok(&[
        "rule",
        "add",
        "-p",
        "lab",
        "allow",
        "host",
        "127.0.0.1",
        "--ops",
        "exploit",
    ]);
    data.ok(&[
        "rule",
        "add",
        "-p",
        "lab",
        "allow",
        "host",
        "127.0.0.3",
        "--ops",
        "active_scan",
    ]);
}

fn native_server() -> (String, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 16 * 1024, "HTTP test request is too large");
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        }
    });
    (format!("http://{addr}/"), handle)
}

fn assert_native_log(binary: &str) {
    let log: Value =
        serde_json::from_slice(&std::fs::read(Path::new(binary).with_extension("log")).unwrap())
            .unwrap();
    assert_eq!(log["native_statuses"], json!([200, 403, 403, 403]), "{log}");
    assert_eq!(log["exploit_http"], 403, "{log}");
    assert!(!Path::new(log["cwd"].as_str().unwrap()).exists());
    assert!(
        TcpStream::connect(log["gate"].as_str().unwrap()).is_err(),
        "gate still listening"
    );
}

fn wait_oob_pending(project: &tandem_project::Project) -> String {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        if let Some(row) = project.pending_http_outbound().unwrap().first() {
            return row["id"].as_str().unwrap().into();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no OOB approval queued"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn add_oob_service(data: &TempData, addr: std::net::SocketAddr) {
    data.project()
        .add_http_service(tandem_project::NewHttpService {
            name: "oob".into(),
            endpoint: format!("http://{addr}/"),
            locality: tandem_project::ServiceLocality::Local,
            purpose: tandem_project::OutboundPurpose::Oob,
        })
        .unwrap();
}

fn native_oob_requires_separate_approval_for_each_request() {
    for use_web in [false, true] {
        let data = TempData::new();
        full_lab(&data);
        let binary = install_scanner(&data, "dddd");
        let (target, server) = native_server();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/", listener.local_addr().unwrap());
        add_oob_service(&data, listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let root = data.path().to_owned();
        let approver = std::thread::spawn(move || {
            let ws = tandem_project::Workspace::open(&root).unwrap();
            let mut project = ws.open_project(&ws.list_projects().unwrap()[0].id).unwrap();
            let id = wait_oob_pending(&project);
            assert!(
                listener.accept().is_err(),
                "unapproved request reached server"
            );
            project
                .decide_http_outbound(&id, tandem_project::Approval::Approve("reviewed".into()))
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut socket = loop {
                if let Ok((socket, _)) = listener.accept() {
                    break socket;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "approved OOB never sent"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                bytes.push(byte[0]);
            }
            assert!(String::from_utf8(bytes).unwrap().starts_with(
                "GET /poll?id=a123456789abcdefghij&secret=unpredictable-session-secret HTTP/1.1"
            ));
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"data\":[]}").unwrap();
            drop(socket);
            let next = wait_oob_pending(&project);
            assert_ne!(id, next, "approval reused");
            project
                .decide_http_outbound(&next, tandem_project::Approval::Reject("declined".into()))
                .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(
                listener.accept().is_err(),
                "rejected request reached server"
            );
        });
        if use_web {
            let web = web(&data, &binary);
            let reply = post(
                &web,
                &format!("/api/projects/{}/scan", data.project().id()),
                &json!({"tool":"dddd-next","targets":[target],"dddd":{"oob_service":"oob"}})
                    .to_string(),
            );
            assert_eq!(reply.0, 200, "{}", reply.1);
            web.shutdown();
        } else {
            data.ok(&[
                "scan",
                "dddd-next",
                "-p",
                "lab",
                &target,
                "--bin",
                &binary,
                "--dddd-native",
                "--oob-service",
                "oob",
            ]);
        }
        approver.join().unwrap();
        server.join().unwrap();
        let log: Value = serde_json::from_slice(
            &std::fs::read(Path::new(&binary).with_extension("log")).unwrap(),
        )
        .unwrap();
        assert_eq!(log["oob_server"], endpoint);
        assert_eq!(log["oob_replies"][0]["status"], 200);
        assert_eq!(
            log["oob_replies"][1]["error"],
            "OOB request denied or unavailable"
        );
        assert!(TcpStream::connect(log["oob_gate"].as_str().unwrap()).is_err());
        assert!(data.project().pending_http_outbound().unwrap().is_empty());
        data.project().verify_audit().unwrap();
    }
}

fn native_oob_remote_preview_unlocks_the_gate_project() {
    let data = TempData::new();
    full_lab(&data);
    let binary = install_scanner(&data, "dddd");
    let (target, server) = native_server();
    data.project()
        .add_http_service(tandem_project::NewHttpService {
            name: "oob".into(),
            endpoint: "https://oob.invalid/".into(),
            locality: tandem_project::ServiceLocality::External,
            purpose: tandem_project::OutboundPurpose::Oob,
        })
        .unwrap();
    let web = web(&data, &binary);
    let prefix = format!("/api/projects/{}/scans", data.project().id());
    let (status, reply) = post(
        &web,
        &prefix,
        &json!({"tool":"dddd-next","targets":[target],"dddd":{"oob_service":"oob"}}).to_string(),
    );
    assert_eq!(status, 202, "{reply}");
    server.join().unwrap();
    let id = wait_oob_pending(&data.project());
    let rows = data.project().pending_http_outbound().unwrap();
    assert_eq!(
        rows[0]["request"]["url"],
        "https://oob.invalid/poll?id=a123456789abcdefghij"
    );
    post(
        &web,
        &format!("{prefix}/{}/stop", reply["id"].as_str().unwrap()),
        "{}",
    );
    web.shutdown();
    assert!(data.project().pending_http_outbound().unwrap().is_empty());
    assert!(data.project().http_approval_decision(&id).is_err());
    data.project().verify_audit().unwrap();
}

fn native_oob_pending_is_cancelled_on_stop_and_shutdown() {
    for shutdown in [false, true] {
        let data = TempData::new();
        full_lab(&data);
        let binary = install_scanner(&data, "dddd");
        let (target, server) = native_server();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        add_oob_service(&data, listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let web = web(&data, &binary);
        let prefix = format!("/api/projects/{}/scans", data.project().id());
        let (status, reply) = post(
            &web,
            &prefix,
            &json!({"tool":"dddd-next","targets":[target],"dddd":{"oob_service":"oob"}})
                .to_string(),
        );
        assert_eq!(status, 202, "{reply}");
        server.join().unwrap();
        let id = wait_oob_pending(&data.project());
        if !shutdown {
            post(
                &web,
                &format!("{prefix}/{}/stop", reply["id"].as_str().unwrap()),
                "{}",
            );
        }
        web.shutdown();
        assert!(data.project().pending_http_outbound().unwrap().is_empty());
        assert!(
            data.project()
                .decide_http_outbound(&id, tandem_project::Approval::Approve("too late".into()))
                .is_err()
        );
        assert!(listener.accept().is_err());
    }
}

fn native_search_plan_is_approved_once_and_filters_discovered_targets() {
    use tandem_project::{NewHttpService, OutboundPurpose, ServiceLocality};
    for use_web in [false, true] {
        let data = TempData::new();
        full_lab(&data);
        let binary = install_scanner(&data, "dddd");
        let target_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = format!("http://{}/", target_listener.local_addr().unwrap());
        let found = format!("{target}found");
        let body =
            json!({"error":false,"size":1,"results":[["127.0.0.2","8080",found]]}).to_string();
        let search_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        data.project()
            .add_http_service(NewHttpService {
                name: "search".into(),
                endpoint: format!("http://{}/", search_listener.local_addr().unwrap()),
                locality: ServiceLocality::Local,
                purpose: OutboundPurpose::AssetSearch,
            })
            .unwrap();
        let input = json!({"service":"search","provider":"fofa","query":"port=8080","page_size":1});
        let pid = data.project().id().to_string();
        let web = web(&data, &binary);
        let prefix = format!("/api/projects/{pid}/outbound/http");
        let preview = if use_web {
            assert_eq!(
                post(
                    &web,
                    &format!("{prefix}/services/search/key"),
                    r#"{"api_key":"test-key"}"#
                )
                .0,
                200
            );
            let (status, reply) = post(
                &web,
                &format!("{prefix}/preview"),
                &json!({"request":input}).to_string(),
            );
            assert_eq!(status, 200, "{reply}");
            reply
        } else {
            data.ok_input(
                &["outbound", "service", "set-key", "-p", "lab", "search"],
                "test-key\n",
            );
            let file = data.write("search.json", input.to_string().as_bytes());
            serde_json::from_str(&data.ok(&["outbound", "http", "preview", "-p", "lab", &file]))
                .unwrap()
        };
        let id = preview["id"].as_str().unwrap();
        let plan = json!([{"preview":id,"approve":"reviewed page 1","request":input}]);
        // No confirmation means no third-party request and no scanner launch.
        let (status, reply) = post(&web,&format!("/api/projects/{pid}/scan"), &json!({"tool":"dddd-next","targets":[OUTSIDE],"dddd":{},"asset_search":[{"preview":id,"request":input}]}).to_string());
        assert_eq!(status, 400, "{reply}");
        assert!(!Path::new(&binary).with_extension("log").exists());
        let search = std::thread::spawn(move || {
            let (mut stream, _) = search_listener.accept().unwrap();
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                stream.read_exact(&mut b).unwrap();
                bytes.push(b[0]);
            }
            let text = String::from_utf8(bytes).unwrap();
            assert!(text.starts_with("GET /api/v1/search/all?"), "{text}");
            assert!(text.contains("key=test-key"), "{text}");
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        let target_server = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = target_listener.accept().unwrap();
                let mut bytes = Vec::new();
                while !bytes.ends_with(b"\r\n\r\n") {
                    let mut b = [0];
                    stream.read_exact(&mut b).unwrap();
                    bytes.push(b[0]);
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .unwrap();
            }
        });
        if use_web {
            let (status, reply) = post(
                &web,
                &format!("/api/projects/{pid}/scan"),
                &json!({"tool":"dddd-next","targets":[target],"dddd":{},"asset_search":plan})
                    .to_string(),
            );
            assert_eq!(status, 200, "{reply}");
            assert_eq!(reply["observations"], 2, "{reply}");
            assert_ne!(
                post(
                    &web,
                    &format!("/api/projects/{pid}/scan"),
                    &json!({"tool":"dddd-next","targets":[target],"dddd":{},"asset_search":plan})
                        .to_string()
                )
                .0,
                200
            );
        } else {
            let file = data.write("search-plan.json", plan.to_string().as_bytes());
            let args = [
                "scan",
                "dddd-next",
                "-p",
                "lab",
                &target,
                "--bin",
                &binary,
                "--dddd-native",
                "--asset-search-plan",
                &file,
            ];
            assert!(data.ok(&args).contains("imported 2 observations"));
            assert!(data.run(&args).is_err());
        }
        search.join().unwrap();
        target_server.join().unwrap();
        web.shutdown();
        let log: Value = serde_json::from_slice(
            &std::fs::read(Path::new(&binary).with_extension("log")).unwrap(),
        )
        .unwrap();
        let args = log["args"].as_array().unwrap();
        assert!(args.iter().any(|arg| arg == &found));
        assert!(!args.iter().any(|arg| arg == "127.0.0.2"));
        assert!(
            data.project()
                .assets()
                .unwrap()
                .iter()
                .any(|a| a.value == "127.0.0.2" && !a.trusted)
        );
        data.project().verify_audit().unwrap();
    }
}

fn native_dddd_cli_uses_both_controlled_transports() {
    let data = TempData::new();
    full_lab(&data);
    let binary = install_scanner(&data, "dddd");
    let (target, server) = native_server();
    let out = data.ok(&[
        "scan",
        "dddd-next",
        "-p",
        "lab",
        &target,
        "--bin",
        &binary,
        "--dddd-native",
    ]);
    assert!(out.contains("imported 1 observations"), "{out}");
    server.join().unwrap();
    assert_native_log(&binary);
    let traffic = data
        .project()
        .exchanges(&ExchangeFilter {
            url_contains: Some("active-only".into()),
            ..ExchangeFilter::default()
        })
        .unwrap();
    assert_eq!(traffic.len(), 1);
    assert_eq!(
        traffic[0].in_scope,
        Some(false),
        "exploit-denied traffic must not be marked in scope by active_scan authorization"
    );
}

fn native_dddd_web_uses_both_controlled_transports() {
    let data = TempData::new();
    full_lab(&data);
    let binary = install_scanner(&data, "dddd");
    let (target, server) = native_server();
    let web = web(&data, &binary);
    let (status, reply) = post(
        &web,
        &format!("/api/projects/{}/scan", data.project().id()),
        &json!({"tool":"dddd-next","targets":[target],"dddd":{}}).to_string(),
    );
    assert_eq!(status, 200, "{reply}");
    assert_eq!(reply["observations"], 1, "{reply}");
    web.shutdown();
    server.join().unwrap();
    assert_native_log(&binary);
}

fn native_dddd_web_jobs_stop_and_shutdown() {
    for shutdown in [false, true] {
        let data = TempData::new();
        full_lab(&data);
        let binary = install_scanner(&data, "dddd");
        std::fs::write(Path::new(&binary).with_file_name("hang.flag"), "").unwrap();
        let (target, server) = native_server();
        let web = web(&data, &binary);
        let prefix = format!("/api/projects/{}/scans", data.project().id());
        let (status, reply) = post(
            &web,
            &prefix,
            &json!({"tool":"dddd-next","targets":[target],"dddd":{}}).to_string(),
        );
        assert_eq!(status, 202, "{reply}");
        let id = reply["id"].as_str().unwrap();
        let started = std::time::Instant::now();
        while !Path::new(&binary).with_extension("log").exists() {
            assert!(started.elapsed() < std::time::Duration::from_secs(5));
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        server.join().unwrap();
        if !shutdown {
            assert_eq!(post(&web, &format!("{prefix}/{id}/stop"), "{}").0, 200);
            loop {
                let (status, state) = request(&web, "GET", &format!("{prefix}/{id}"), "");
                assert_eq!(status, 200, "{state}");
                if state["status"] == "stopped" {
                    break;
                }
                assert!(
                    started.elapsed() < std::time::Duration::from_secs(5),
                    "{state}"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        web.shutdown();
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert!(data.project().observations().unwrap().is_empty());
        assert_native_log(&binary);
    }
}

fn native_dddd_refuses_exploit_and_option_bypass() {
    let data = TempData::new();
    lab(&data);
    let binary = install_scanner(&data, "dddd");
    let web = web(&data, &binary);
    let path = format!("/api/projects/{}/scan", data.project().id());
    for (options, expected) in [
        (json!({}), 403),
        (json!({"args":["-proxy","outside"]}), 400),
        (json!({"scan_type":"invalid"}), 400),
    ] {
        let (status, reply) = post(
            &web,
            &path,
            &json!({"tool":"dddd-next","targets":["http://127.0.0.1:9/"],"dddd":options})
                .to_string(),
        );
        assert_eq!(status, expected, "{reply}");
    }
    web.shutdown();
    assert!(!Path::new(&binary).with_extension("log").exists());
}

fn dddd_next_cli_imports_file_results_through_the_tool_proxy() {
    let data = TempData::new();
    lab(&data);
    let binary = install_scanner(&data, "dddd");
    let (addr, server) = serve_once("text/html", "<h1>lab</h1>".to_owned());
    let target = format!("http://{addr}/admin");
    let out = data.ok(&["scan", "dddd-next", "-p", "lab", &target, "--bin", &binary]);
    assert!(out.contains("imported 1 observations"), "{out}");
    assert!(server.join().unwrap().starts_with("GET /admin "));
    assert_dddd_traffic(&data, &binary, &target);
}

fn assert_dddd_traffic(data: &TempData, binary: &str, target: &str) {
    let path = Path::new(binary);
    let log: Value =
        serde_json::from_slice(&std::fs::read(path.with_extension("log")).unwrap()).unwrap();
    assert_eq!(log["statuses"], json!([200, 403, 403]), "{log}");
    assert!(
        !Path::new(log["cwd"].as_str().unwrap()).exists(),
        "scratch directory must be removed"
    );
    assert!(!path.parent().unwrap().join("output").exists());
    let p = data.project();
    let traffic = p.exchanges(&ExchangeFilter::default()).unwrap();
    assert_eq!(traffic.len(), 3, "{traffic:?}");
    for e in traffic {
        assert_eq!(e.source, ExchangeSource::Tool);
        assert_eq!(e.origin_detail.as_deref(), Some("dddd-next"));
        assert_eq!(e.in_scope, Some(e.url == target));
    }
    let obs = p.observations().unwrap();
    assert_eq!(obs.len(), 1);
    assert_eq!(obs[0].origin_detail.as_deref(), Some("dddd-next"));
    assert!(!obs[0].trusted);
}

fn dddd_next_web_accepts_both_executable_names() {
    for name in ["dddd", "dddd-next"] {
        let data = TempData::new();
        lab(&data);
        let binary = install_scanner(&data, name);
        let (addr, server) = serve_once("text/html", "<h1>lab</h1>".to_owned());
        let target = format!("http://{addr}/admin");
        let web = web(&data, &binary);
        let pid = data.project().id().to_owned();
        let (status, reply) = post(
            &web,
            &format!("/api/projects/{pid}/scan"),
            &json!({"tool":"dddd-next", "targets":[target]}).to_string(),
        );
        web.shutdown();
        assert_eq!(status, 200, "{reply}");
        assert_eq!(reply["observations"], 1, "{reply}");
        assert!(server.join().unwrap().starts_with("GET /admin "));
        assert_dddd_traffic(&data, &binary, &target);
    }
}

fn dddd_next_web_refuses_out_of_scope_and_non_http_targets() {
    let data = TempData::new();
    lab(&data);
    let binary = install_scanner(&data, "dddd");
    let web = web(&data, &binary);
    let pid = data.project().id().to_owned();
    for (target, expected) in [
        (OUTSIDE, 403),
        (PASSIVE_ONLY, 403),
        ("127.0.0.1", 400),
        ("192.0.2.0/24", 400),
        ("fofa:title=lab", 400),
        ("targets.txt", 400),
    ] {
        let (status, reply) = post(
            &web,
            &format!("/api/projects/{pid}/scan"),
            &json!({"tool":"dddd-next", "targets":[target]}).to_string(),
        );
        assert_eq!(status, expected, "{target}: {reply}");
    }
    web.shutdown();
    assert!(!Path::new(&binary).with_extension("log").exists());
    assert!(data.project().observations().unwrap().is_empty());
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

/// The web interface with `nuclei` taken from the stand-in's directory.
fn web(data: &TempData, nuclei: &str) -> WebServer {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dir = Path::new(nuclei).parent().unwrap().to_owned();
    WebServer::start_with_memory_keys(listener, data.path().to_owned(), new_token(), Some(dir))
        .unwrap()
}

/// POSTs JSON as the page does; returns the status and the body.
fn post(server: &WebServer, path: &str, body: &str) -> (u16, Value) {
    request(server, "POST", path, body)
}

fn request(server: &WebServer, method: &str, path: &str, body: &str) -> (u16, Value) {
    let host = server.addr().to_string();
    let token = server.url().rsplit_once("token=").unwrap().1.to_owned();
    let mut stream = TcpStream::connect(server.addr()).unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nCookie: tandemsec={token}\r\nOrigin: http://{host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

fn the_web_page_scans_through_the_same_proxy() {
    let data = TempData::new();
    lab(&data);
    let nuclei = install_nuclei(&data);
    let (addr, server) = serve_once("text/html", "<h1>admin</h1>".to_owned());
    let target = format!("http://{addr}/admin");
    let web = web(&data, &nuclei);
    let pid = data.project().id().to_owned();

    let body = json!({ "tool": "nuclei", "targets": [target] }).to_string();
    let (status, reply) = post(&web, &format!("/api/projects/{pid}/scan"), &body);
    assert_eq!(status, 200, "{reply}");
    assert_eq!(reply["observations"], 1, "{reply}");

    let log: Value = serde_json::from_slice(
        &std::fs::read(Path::new(&nuclei).with_file_name("nuclei.log")).unwrap(),
    )
    .unwrap();
    assert_eq!(log["statuses"], json!([200, 403, 403]), "{log}");
    assert!(server.join().unwrap().starts_with("GET /admin "));
    web.shutdown();

    let traffic = data
        .project()
        .exchanges(&ExchangeFilter::default())
        .unwrap();
    assert_eq!(traffic.len(), 3, "{traffic:?}");
    for e in &traffic {
        assert_eq!(e.source, ExchangeSource::Tool, "{e:?}");
        assert_eq!(e.origin_detail.as_deref(), Some("nuclei"), "{e:?}");
    }
}

fn the_web_page_cannot_scan_outside_the_scope() {
    let data = TempData::new();
    lab(&data);
    let nuclei = install_nuclei(&data);
    let web = web(&data, &nuclei);
    let pid = data.project().id().to_owned();
    for target in [OUTSIDE, PASSIVE_ONLY] {
        let body = json!({ "tool": "nuclei", "targets": [target] }).to_string();
        let (status, reply) = post(&web, &format!("/api/projects/{pid}/scan"), &body);
        assert_eq!(status, 403, "{reply}");
        assert!(
            reply["error"].as_str().unwrap().contains("out of scope"),
            "{reply}"
        );
    }
    web.shutdown();
    assert!(!Path::new(&nuclei).with_file_name("nuclei.log").exists());
}

fn the_web_page_runs_only_the_named_scanner() {
    let data = TempData::new();
    lab(&data);
    let nuclei = install_nuclei(&data);
    let web = web(&data, &nuclei);
    let pid = data.project().id().to_owned();
    let body = json!({ "tool": "httpx", "targets": ["http://127.0.0.1:9/"] }).to_string();
    let (status, reply) = post(&web, &format!("/api/projects/{pid}/scan"), &body);
    web.shutdown();
    // Whatever `httpx` PATH holds (often Python's unrelated CLI of the same
    // name), it is never the nuclei sitting in the scanner directory.
    assert_ne!(status, 200, "{reply}");
    assert!(
        reply["error"].as_str().unwrap().contains("httpx"),
        "{reply}"
    );
    assert!(!Path::new(&nuclei).with_file_name("nuclei.log").exists());
}
