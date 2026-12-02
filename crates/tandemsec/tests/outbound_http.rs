mod common;

use common::TempData;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
    time::Duration,
};
use tandem_project::{OutboundPurpose, ServiceLocality};
use tandemsec::web::{WebServer, new_token};

fn fixture() -> (SocketAddr, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        loop {
            let mut b = [0];
            assert_eq!(stream.read(&mut b).unwrap(), 1);
            request.push(b[0]);
            if request.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nContent-Type: application/json\r\n\r\n{\"matches\":true}").unwrap();
        String::from_utf8(request).unwrap()
    });
    (addr, handle)
}

fn request() -> Value {
    json!({"service":"search", "purpose":"asset_search", "method":"GET", "path":"search", "query":[["q","example.test"],["page","1"]]})
}

fn setup(data: &TempData, addr: SocketAddr) {
    data.ok(&["project", "new", "t"]);
    data.project()
        .add_http_service(tandem_project::NewHttpService {
            name: "search".into(),
            endpoint: format!("http://{addr}/api/"),
            locality: ServiceLocality::Local,
            purpose: OutboundPurpose::AssetSearch,
        })
        .unwrap();
}

#[test]
fn cli_previews_approves_and_sends_once_without_enabling_ai() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    let (addr, fixture) = fixture();
    data.ok(&[
        "outbound",
        "http",
        "service",
        "add",
        "-p",
        "t",
        "search",
        &format!("http://{addr}/api/"),
        "--locality",
        "local",
        "--purpose",
        "asset_search",
    ]);
    let list = data.ok(&["outbound", "http", "service", "list", "-p", "t"]);
    assert!(
        list.contains("search") && list.contains("asset_search"),
        "{list}"
    );
    let file = data.write("request.json", request().to_string().as_bytes());
    let preview: Value =
        serde_json::from_str(&data.ok(&["outbound", "http", "preview", "-p", "t", &file])).unwrap();
    let id = preview["id"].as_str().unwrap();
    assert_eq!(preview["verdict"], "needs_approval");
    let error = data
        .run(&[
            "outbound",
            "http",
            "send",
            "-p",
            "t",
            "--preview",
            id,
            &file,
        ])
        .unwrap_err();
    assert!(error.contains("approval"), "{error}");
    let reply: Value = serde_json::from_str(&data.ok(&[
        "outbound",
        "http",
        "send",
        "-p",
        "t",
        "--preview",
        id,
        "--approve",
        "reviewed",
        &file,
    ]))
    .unwrap();
    assert_eq!(reply["status"], 200);
    assert_eq!(reply["body_text"], "{\"matches\":true}");
    assert!(
        data.run(&[
            "outbound",
            "http",
            "send",
            "-p",
            "t",
            "--preview",
            id,
            "--approve",
            "repeat",
            &file
        ])
        .is_err()
    );
    assert!(
        fixture
            .join()
            .unwrap()
            .starts_with("GET /api/search?q=example.test&page=1 HTTP/1.1\r\n")
    );
    let p = data.project();
    assert_eq!(p.info().unwrap().autonomy_level.as_str(), "manual");
    assert_eq!(p.outbound_records().unwrap().len(), 1);
    p.verify_audit().unwrap();
}

#[test]
fn cli_injects_only_the_bound_service_credential_after_approval() {
    for (credential, expected) in [
        (
            json!({"kind":"bearer"}),
            "authorization: Bearer key-for-search-only",
        ),
        (
            json!({"kind":"query","name":"api-key"}),
            "&api-key=key-for-search-only HTTP/1.1",
        ),
    ] {
        let data = TempData::new();
        let (addr, fixture) = fixture();
        setup(&data, addr);
        data.ok_input(
            &["outbound", "service", "set-key", "-p", "t", "search"],
            "key-for-search-only\n",
        );
        let mut input = request();
        input["credential"] = credential;
        let file = data.write("request.json", input.to_string().as_bytes());
        let preview_text = data.ok(&["outbound", "http", "preview", "-p", "t", &file]);
        assert!(!preview_text.contains("key-for-search-only"));
        let preview: Value = serde_json::from_str(&preview_text).unwrap();
        assert!(!preview["request"]["credential"].is_null(), "{preview}");
        let id = preview["id"].as_str().unwrap();
        assert!(
            data.run(&[
                "outbound",
                "http",
                "send",
                "-p",
                "t",
                "--preview",
                id,
                &file
            ])
            .is_err()
        );
        data.ok(&[
            "outbound",
            "http",
            "send",
            "-p",
            "t",
            "--preview",
            id,
            "--approve",
            "reviewed",
            &file,
        ]);
        let actual = fixture.join().unwrap();
        assert!(actual.contains(expected), "{actual}");
        assert!(
            !format!("{:?}", data.project().outbound_records().unwrap())
                .contains("key-for-search-only")
        );
        data.project().verify_audit().unwrap();
    }
}

struct Web {
    data: TempData,
    server: Option<WebServer>,
    token: String,
    pid: String,
}
impl Web {
    fn new(addr: SocketAddr) -> Self {
        let data = TempData::new();
        setup(&data, addr);
        let pid = data.project().id().to_owned();
        let token = new_token();
        let server = WebServer::start_with_memory_keys(
            TcpListener::bind("127.0.0.1:0").unwrap(),
            data.path().to_owned(),
            token.clone(),
            None,
        )
        .unwrap();
        Self {
            data,
            server: Some(server),
            token,
            pid,
        }
    }
    fn post(&self, tail: &str, value: Value) -> (u16, Value) {
        post(
            self.server.as_ref().unwrap().addr(),
            &self.token,
            &self.pid,
            tail,
            value,
        )
    }
}

fn post(addr: SocketAddr, token: &str, pid: &str, tail: &str, value: Value) -> (u16, Value) {
    let body = value.to_string();
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(stream, "POST /api/projects/{pid}/outbound/http/{tail} HTTP/1.1\r\nHost: {addr}\r\nCookie: tandemsec={token}\r\nOrigin: http://{addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    (
        head.split_whitespace().nth(1).unwrap().parse().unwrap(),
        serde_json::from_str(body).unwrap(),
    )
}

#[test]
fn pending_cli_and_web_decisions_are_project_bound_and_never_send_requests() {
    let web = Web::new("127.0.0.1:19000".parse().unwrap());
    let id = web
        .data
        .project()
        .queue_http_outbound(
            "scan-run",
            tandem_project::HttpOutboundRequest {
                service: "search".into(),
                purpose: OutboundPurpose::AssetSearch,
                method: "GET".into(),
                path: "search".into(),
                query: vec![("q".into(), "example.test".into())],
                query_encodings: vec![],
                headers: vec![],
                body: String::new(),
                raw_targets: vec![],
                credential: None,
            },
        )
        .unwrap();
    let list: Value =
        serde_json::from_str(&web.data.ok(&["outbound", "http", "pending", "-p", "t"])).unwrap();
    assert_eq!(list[0]["id"], id);
    assert_eq!(list[0]["run"], "scan-run");
    let (code, _) = web.post(
        &format!("pending/{id}/decide"),
        json!({"approve":"reviewed", "reject":"no"}),
    );
    assert_eq!(code, 400);
    let (code, _) = web.post(&format!("pending/{id}/decide"), json!({"approve":" "}));
    assert_eq!(code, 400);
    assert!(
        web.data
            .project()
            .http_approval_decision(&id)
            .unwrap()
            .is_none()
    );
    let (code, _) = web.post(
        &format!("pending/{id}/decide"),
        json!({"approve":"reviewed this request"}),
    );
    assert_eq!(code, 200);
    assert!(matches!(
        web.data.project().http_approval_decision(&id).unwrap(),
        Some(tandem_project::Approval::Approve(_))
    ));
    assert!(
        web.data
            .run(&[
                "outbound", "http", "decide", "-p", "t", &id, "--reject", "repeat"
            ])
            .is_err()
    );
    let second = web
        .data
        .project()
        .queue_http_outbound(
            "another-run",
            tandem_project::HttpOutboundRequest {
                service: "search".into(),
                purpose: OutboundPurpose::AssetSearch,
                method: "GET".into(),
                path: "search".into(),
                query: vec![],
                query_encodings: vec![],
                headers: vec![],
                body: String::new(),
                raw_targets: vec![],
                credential: None,
            },
        )
        .unwrap();
    assert!(
        web.data
            .run(&["outbound", "http", "decide", "-p", "t", &second])
            .is_err()
    );
    web.data.ok(&[
        "outbound", "http", "decide", "-p", "t", &second, "--reject", "declined",
    ]);
    assert!(matches!(
        web.data.project().http_approval_decision(&second).unwrap(),
        Some(tandem_project::Approval::Reject(_))
    ));
    assert!(web.data.project().outbound_records().unwrap().is_empty());
    web.data.project().verify_audit().unwrap();
}

#[test]
fn web_provider_queries_are_readable_and_each_page_needs_approval() {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE},
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let web = Web::new(listener.local_addr().unwrap());
    assert_eq!(
        web.post("services/search/key", json!({"api_key":"search-key"}))
            .0,
        200
    );
    for (provider, field) in [("hunter", "search"), ("fofa", "qbase64")] {
        let request = json!({"provider":provider,"service":"search", "query":"ip=10.20.30.40 OR ip=10.20.30.41", "page":1,"page_size":25,"raw_targets":["10.20.30.40"]});
        let (status, preview) = web.post("preview", json!({"request":request}));
        assert_eq!(status, 200, "{preview}");
        let encoded = if provider == "hunter" {
            URL_SAFE.encode("ip=10.20.30.40 OR ip=10.20.30.41")
        } else {
            STANDARD.encode("ip=10.20.30.40 OR ip=10.20.30.41")
        };
        assert!(
            preview["request"]["url"]
                .as_str()
                .unwrap()
                .contains(&format!("{field}={}", encoded.trim_end_matches('=')))
        );
        assert!(!preview.to_string().contains("search-key"));
        assert!(preview["query"].to_string().contains("10.20.30.40"));
        let mut next = request.clone();
        next["page"] = json!(2);
        let (status, second) = web.post("preview", json!({"request":next}));
        assert_eq!(status, 200, "{second}");
        assert_ne!(preview["content_sha256"], second["content_sha256"]);
        assert_eq!(
            web.post(
                "send",
                json!({"id":preview["id"],"request":next,"approve":"only page one approved"})
            )
            .0,
            409
        );
    }
    let request = json!({"provider":"quake","service":"search","query":"ip=10.20.30.40","page":3,"page_size":25,"raw_targets":["10.20.30.40"]});
    let (status, preview) = web.post("preview", json!({"request":request}));
    assert_eq!(status, 200, "{preview}");
    let body: Value = serde_json::from_str(preview["request"]["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["query"], "ip=10.20.30.40");
    assert_eq!(body["start"], 50);
    assert_eq!(body["size"], 25);
    for (field, value) in [
        ("page", json!(0)),
        ("page_size", json!(101)),
        ("provider", json!("unknown")),
        ("api_key", json!("inline-secret")),
    ] {
        let mut invalid = request.clone();
        invalid[field] = value;
        assert_eq!(web.post("preview", json!({"request":invalid})).0, 400);
    }
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn cli_and_web_interactsh_poll_uses_bound_raw_authorization_and_one_approval() {
    for use_web in [false, true] {
        let (addr, fixture) = fixture();
        let web = Web::new(addr);
        web.data
            .project()
            .add_http_service(tandem_project::NewHttpService {
                name: "oob".into(),
                endpoint: format!("http://{addr}/"),
                locality: ServiceLocality::Local,
                purpose: OutboundPurpose::Oob,
            })
            .unwrap();
        let input = json!({"protocol":"interactsh","service":"oob","operation":"poll",
            "correlation_id":"a123456789abcdefghij","secret":"local-session-secret","authenticated":true});
        if use_web {
            assert_eq!(
                web.post("services/oob/key", json!({"api_key":"bound-oob-token"}))
                    .0,
                200
            );
            let (status, preview) = web.post("preview", json!({"request":input}));
            assert_eq!(status, 200, "{preview}");
            assert!(!preview.to_string().contains("bound-oob-token"));
            assert!(!preview.to_string().contains("local-session-secret"));
            let send = json!({"id":preview["id"],"request":input,"approve":"reviewed one poll"});
            assert_eq!(web.post("send", send.clone()).0, 200);
            assert_eq!(web.post("send", send).0, 409);
        } else {
            web.data.ok_input(
                &["outbound", "service", "set-key", "-p", "t", "oob"],
                "bound-oob-token\n",
            );
            let file = web.data.write("oob.json", input.to_string().as_bytes());
            let preview_text = web
                .data
                .ok(&["outbound", "http", "preview", "-p", "t", &file]);
            assert!(!preview_text.contains("bound-oob-token"));
            assert!(!preview_text.contains("local-session-secret"));
            let preview: Value = serde_json::from_str(&preview_text).unwrap();
            let args = [
                "outbound",
                "http",
                "send",
                "-p",
                "t",
                "--preview",
                preview["id"].as_str().unwrap(),
                "--approve",
                "reviewed one poll",
                &file,
            ];
            web.data.ok(&args);
            assert!(web.data.run(&args).is_err());
        }
        let actual = fixture.join().unwrap();
        assert!(
            actual.starts_with(
                "GET /poll?id=a123456789abcdefghij&secret=local-session-secret HTTP/1.1\r\n"
            ),
            "{actual}"
        );
        assert!(
            actual
                .to_ascii_lowercase()
                .contains("authorization: bound-oob-token\r\n"),
            "{actual}"
        );
        assert!(!actual.contains("Bearer bound-oob-token"));
        web.data.project().verify_audit().unwrap();
    }
}

#[test]
fn cli_search_preview_does_not_send_or_require_a_key() {
    let data = TempData::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    setup(&data, listener.local_addr().unwrap());
    let value: Value = serde_json::from_str(&data.ok(&[
        "outbound",
        "http",
        "search",
        "--project",
        "t",
        "--provider",
        "hunter",
        "--service",
        "search",
        "--query",
        "ip=10.20.30.40",
        "--raw-target",
        "10.20.30.40",
    ]))
    .unwrap();
    assert_eq!(value["verdict"], "needs_approval");
    assert!(
        value["request"]["url"]
            .as_str()
            .unwrap()
            .contains("openApi/search")
    );
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn web_stores_http_credentials_separately_and_rejects_inline_secrets() {
    let (addr, fixture) = fixture();
    let web = Web::new(addr);
    assert_eq!(
        web.post(
            "services/search/key",
            json!({"api_key":"web-service-secret"})
        )
        .0,
        200
    );
    let mut request = request();
    request["credential"] = json!({"kind":"header","name":"X-API-Key"});
    let (status, preview) = web.post("preview", json!({"request":request}));
    assert_eq!(status, 200, "{preview}");
    assert!(!preview.to_string().contains("web-service-secret"));
    let mut invalid = request.clone();
    invalid["credential"]["value"] = json!("inline-secret");
    assert_eq!(web.post("preview", json!({"request":invalid})).0, 400);
    let id = preview["id"].as_str().unwrap();
    assert_eq!(
        web.post(
            "send",
            json!({"id":id,"request":request,"approve":"checked"})
        )
        .0,
        200
    );
    assert!(
        fixture
            .join()
            .unwrap()
            .contains("x-api-key: web-service-secret\r\n")
    );
    assert_eq!(
        web.post("services/search/key", json!({"clear":true})).0,
        200
    );
    let (status, preview) = web.post("preview", json!({"request":request}));
    assert_eq!(status, 200);
    assert_eq!(
        web.post(
            "send",
            json!({"id":preview["id"],"request":request,"approve":"no stored credential"})
        )
        .0,
        400
    );
    web.data.project().verify_audit().unwrap();
}

#[test]
fn web_previews_rejects_tampering_and_sends_only_the_approved_request_once() {
    let (addr, fixture) = fixture();
    let web = Web::new(addr);
    let (status, preview) = web.post("preview", json!({"request":request()}));
    assert_eq!(status, 200, "{preview}");
    let id = preview["id"].as_str().unwrap();
    let mut changed = request();
    changed["path"] = json!("other");
    assert_eq!(
        web.post(
            "send",
            json!({"id":id,"request":changed,"approve":"tampered"})
        )
        .0,
        409
    );
    assert_eq!(
        web.post("send", json!({"id":id,"request":request()})).0,
        400
    );
    let (status, reply) = web.post(
        "send",
        json!({"id":id,"request":request(),"approve":"reviewed"}),
    );
    assert_eq!(status, 200, "{reply}");
    assert_eq!(reply["status"], 200);
    assert_eq!(
        web.post(
            "send",
            json!({"id":id,"request":request(),"approve":"repeat"})
        )
        .0,
        409
    );
    assert!(
        fixture
            .join()
            .unwrap()
            .starts_with("GET /api/search?q=example.test&page=1 ")
    );
    assert_eq!(web.data.project().outbound_records().unwrap().len(), 1);
    web.data.project().verify_audit().unwrap();
}

#[test]
fn web_stop_and_shutdown_close_inflight_third_party_requests() {
    for stop in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut web = Web::new(listener.local_addr().unwrap());
        let (_, preview) = web.post("preview", json!({"request":request()}));
        let id = preview["id"].as_str().unwrap().to_owned();
        let addr = web.server.as_ref().unwrap().addr();
        let token = web.token.clone();
        let pid = web.pid.clone();
        let send_id = id.clone();
        let client = thread::spawn(move || {
            post(
                addr,
                &token,
                &pid,
                "send",
                json!({"id":send_id,"request":request(),"approve":"reviewed"}),
            )
        });
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "request did not start"
                    );
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("fixture: {e}"),
            }
        };
        // Windows accepts can inherit the listener's nonblocking mode.
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut head = Vec::new();
        loop {
            let mut byte = [0];
            assert_eq!(stream.read(&mut byte).unwrap(), 1);
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        if stop {
            assert_eq!(web.post(&format!("{id}/stop"), json!({})).0, 200);
            let (status, reply) = client.join().unwrap();
            assert_eq!(status, 502, "{reply}");
            assert!(reply["error"].as_str().unwrap().contains("cancelled"));
        } else {
            web.server.take().unwrap().shutdown();
            // Shutdown closes the HTTP client connection without a response.
            assert!(client.join().is_err());
        }
        let mut extra = Vec::new();
        assert_eq!(stream.read_to_end(&mut extra).unwrap(), 0);
    }
}
