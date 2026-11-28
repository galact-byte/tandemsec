mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};

use common::{HAR, NUCLEI_LOG4J, TempData};
use serde_json::{Value, json};
use tandem_project::{FindingStatus, ObservationStatus};
use tandemsec::web::{WebServer, new_token};

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.body))
    }
}

/// Sends one raw HTTP/1.1 request and reads the reply until the server closes.
fn raw(addr: SocketAddr, request: &str) -> Reply {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .map(|l| {
            let (n, v) = l.split_once(':').unwrap();
            (n.trim().to_owned(), v.trim().to_owned())
        })
        .collect();
    Reply {
        status,
        headers,
        body: body.to_owned(),
    }
}

struct Web {
    data: TempData,
    server: Option<WebServer>,
    token: String,
}

impl Web {
    /// A project with the sample HAR and one nuclei observation.
    fn new() -> Self {
        let data = TempData::new();
        data.ok(&["project", "new", "靶场"]);
        data.ok(&[
            "rule",
            "add",
            "-p",
            "靶场",
            "allow",
            "domain",
            "example.com",
        ]);
        let har = data.write("traffic.har", HAR.as_bytes());
        data.ok(&["import", "-p", "靶场", "har", &har]);
        let nuclei = data.write("nuclei.jsonl", NUCLEI_LOG4J.as_bytes());
        data.ok(&["import", "-p", "靶场", "nuclei", &nuclei]);
        Self::start(data)
    }

    fn start(data: TempData) -> Self {
        let token = new_token();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = WebServer::start(listener, data.path().to_owned(), token.clone()).unwrap();
        Self {
            data,
            server: Some(server),
            token,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.server.as_ref().unwrap().addr()
    }

    fn host(&self) -> String {
        self.addr().to_string()
    }

    fn cookie(&self) -> String {
        format!("tandemsec={}", self.token)
    }

    fn get_as(&self, path: &str, cookie: Option<&str>) -> Reply {
        let cookie = cookie
            .map(|c| format!("Cookie: {c}\r\n"))
            .unwrap_or_default();
        raw(
            self.addr(),
            &format!(
                "GET {path} HTTP/1.1\r\nHost: {}\r\n{cookie}Connection: close\r\n\r\n",
                self.host()
            ),
        )
    }

    fn get(&self, path: &str) -> Reply {
        self.get_as(path, Some(&self.cookie()))
    }

    fn post_with(&self, path: &str, extra: &str, body: &str) -> Reply {
        raw(
            self.addr(),
            &format!(
                "POST {path} HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                self.host(),
                self.cookie(),
                body.len()
            ),
        )
    }

    fn post(&self, path: &str, body: &str) -> Reply {
        let origin = format!("Origin: http://{}\r\n", self.host());
        self.post_with(
            path,
            &format!("{origin}Content-Type: application/json\r\n"),
            body,
        )
    }

    fn project_id(&self) -> String {
        self.data.project().id().to_owned()
    }

    fn observation_id(&self) -> String {
        self.data.project().observations().unwrap()[0].id.clone()
    }
}

impl Drop for Web {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown();
        }
    }
}

#[test]
fn refuses_to_listen_beyond_loopback() {
    let data = TempData::new();
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let err = WebServer::start(listener, data.path().to_owned(), new_token()).unwrap_err();
    assert!(err.to_string().contains("loopback"), "{err}");
}

#[test]
fn tokens_are_long_and_fresh() {
    let a = new_token();
    assert!(a.len() >= 32, "{a}");
    assert!(a.chars().all(|c| c.is_ascii_alphanumeric()), "{a}");
    assert_ne!(a, new_token());
}

#[test]
fn everything_needs_the_token() {
    let web = Web::new();
    for path in ["/", "/app.js", "/api/projects"] {
        let reply = web.get_as(path, None);
        assert_eq!(reply.status, 403, "{path}");
        assert!(!reply.body.contains("靶场"), "{path}");
    }
    let wrong = format!("tandemsec={}x", web.token);
    assert_eq!(web.get_as("/api/projects", Some(&wrong)).status, 403);

    let reply = web.get_as("/?token=nope", None);
    assert_eq!(reply.status, 403);
    assert!(reply.header("set-cookie").is_none());
}

#[test]
fn the_token_link_sets_a_strict_cookie_and_drops_the_token_from_the_address() {
    let web = Web::new();
    let reply = web.get_as(&format!("/?token={}", web.token), None);
    assert_eq!(reply.status, 303);
    assert_eq!(reply.header("location"), Some("/"));
    let cookie = reply.header("set-cookie").unwrap();
    assert!(cookie.starts_with(&web.cookie()), "{cookie}");
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(cookie.contains("SameSite=Strict"), "{cookie}");
    assert_eq!(reply.header("referrer-policy"), Some("no-referrer"));

    let url = web.server.as_ref().unwrap().url();
    assert_eq!(url, format!("http://{}/?token={}", web.host(), web.token));
}

#[test]
fn pages_carry_a_strict_content_security_policy() {
    let web = Web::new();
    let reply = web.get("/");
    assert_eq!(reply.status, 200);
    assert!(
        reply
            .header("content-type")
            .unwrap()
            .starts_with("text/html")
    );
    let csp = reply.header("content-security-policy").unwrap();
    assert!(csp.contains("default-src 'self'"), "{csp}");
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    assert_eq!(reply.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(reply.header("x-frame-options"), Some("DENY"));
    assert!(reply.body.contains("app.js"));

    let js = web.get("/app.js");
    assert_eq!(js.status, 200);
    assert!(
        js.header("content-type")
            .unwrap()
            .starts_with("text/javascript")
    );
    assert_eq!(web.get("/nope.js").status, 404);
}

#[test]
fn the_page_is_light_by_default_with_a_dark_switch() {
    let web = Web::new();
    assert!(web.get("/").body.contains("id=\"theme\""));
    let css = web.get("/app.css").body;
    assert!(css.contains("[data-theme=\"dark\"]"));
    // The system setting must not turn the page dark on its own.
    assert!(!css.contains("prefers-color-scheme"));
}

#[test]
fn the_page_names_the_origin_and_leaves_trust_to_the_reviewer() {
    let js = Web::new().get("/app.js").body;
    assert!(js.contains("originChip(r.origin, r.origin_detail)"));
    assert!(!js.contains("不可信"));
}

#[test]
fn rows_name_the_tool_that_produced_them() {
    let web = Web::new();
    let pid = web.project_id();
    let list = web.get(&format!("/api/projects/{pid}/observations")).json();
    assert_eq!(list[0]["origin"], "tool");
    assert_eq!(list[0]["origin_detail"], "nuclei");
    let oid = web.observation_id();
    let reply = web.post(
        &format!("/api/projects/{pid}/observations/promote"),
        &format!(r#"{{"ids":["{oid}"],"reason":"seen"}}"#),
    );
    assert_eq!(reply.status, 200, "{}", reply.body);
    let findings = web.get(&format!("/api/projects/{pid}/findings")).json();
    assert_eq!(findings[0]["origin_detail"], "nuclei", "{findings}");
}

#[test]
fn a_foreign_host_header_is_refused() {
    let web = Web::new();
    // DNS rebinding: a page on evil.example resolving to 127.0.0.1.
    let reply = raw(
        web.addr(),
        &format!(
            "GET /api/projects HTTP/1.1\r\nHost: evil.example:{}\r\nCookie: {}\r\nConnection: close\r\n\r\n",
            web.addr().port(),
            web.cookie()
        ),
    );
    assert_eq!(reply.status, 403);
    assert!(!reply.body.contains("靶场"));
    let localhost = raw(
        web.addr(),
        &format!(
            "GET /api/projects HTTP/1.1\r\nHost: localhost:{}\r\nCookie: {}\r\nConnection: close\r\n\r\n",
            web.addr().port(),
            web.cookie()
        ),
    );
    assert_eq!(localhost.status, 200);
}

#[test]
fn lists_projects() {
    let web = Web::new();
    let reply = web.get("/api/projects");
    assert_eq!(reply.status, 200);
    assert!(
        reply
            .header("content-type")
            .unwrap()
            .starts_with("application/json")
    );
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    let list = reply.json();
    assert_eq!(list[0]["name"], "靶场");
    assert_eq!(list[0]["id"], web.project_id());
    assert_eq!(list[0]["status"], "active");
    assert_eq!(list[0]["scenario"], "pentest");
    assert_eq!(list[0]["outbound_level"], "controlled");
}

#[test]
fn lists_and_shows_traffic_as_data() {
    let web = Web::new();
    let pid = web.project_id();
    let all = web.get(&format!("/api/projects/{pid}/exchanges")).json();
    assert_eq!(all.as_array().unwrap().len(), 2);

    let inside = web
        .get(&format!("/api/projects/{pid}/exchanges?in_scope=true"))
        .json();
    let inside = inside.as_array().unwrap();
    assert_eq!(inside.len(), 1);
    assert_eq!(inside[0]["url"], "https://app.example.com/login");
    assert_eq!(inside[0]["in_scope"], true);
    let outside = web
        .get(&format!(
            "/api/projects/{pid}/exchanges?in_scope=false&url=admin"
        ))
        .json();
    assert_eq!(outside[0]["url"], "https://other.test/admin");

    let id = inside[0]["id"].as_str().unwrap();
    let detail = web.get(&format!("/api/projects/{pid}/exchanges/{id}"));
    assert_eq!(detail.status, 200);
    let detail = detail.json();
    assert_eq!(detail["method"], "POST");
    assert_eq!(detail["request_body"]["text"], "user=a&pass=b");
    assert_eq!(detail["response_body"]["text"], "<html>ok</html>");
    assert_eq!(detail["response_headers"][0][0], "content-type");

    assert_eq!(
        web.get(&format!("/api/projects/{pid}/exchanges?in_scope=maybe"))
            .status,
        400
    );
    assert_eq!(
        web.get(&format!("/api/projects/{pid}/exchanges/missing"))
            .status,
        404
    );
}

#[test]
fn unknown_or_malformed_projects_are_errors() {
    let web = Web::new();
    let missing = web.get("/api/projects/01a00000-0000-7000-8000-000000000000/findings");
    assert_eq!(missing.status, 404);
    assert!(missing.json()["error"].is_string());
    assert_eq!(web.get("/api/projects/..%2F..%2Fx/findings").status, 400);
    assert_eq!(web.get("/api/nothing").status, 404);
}

#[test]
fn code_locations_come_with_their_source() {
    let data = TempData::new();
    common::whitebox(&data, "t");
    let sqli = common::observation_id(&data, "java.sqli");
    let stale = common::observation_id(&data, "java.stale");
    let web = Web::start(data);
    let pid = web.project_id();

    let obs = web
        .get(&format!("/api/projects/{pid}/observations/{sqli}"))
        .json();
    assert_eq!(obs["title"], "java.sqli");
    let source = &obs["source"];
    assert_eq!(source["start_line"], 2, "{obs}");
    assert_eq!(source["end_line"], 4, "{obs}");
    assert_eq!(source["symbol"], "method Login.q", "{obs}");
    assert!(
        source["text"].as_str().unwrap().contains("run(u);"),
        "{obs}"
    );
    let obs = web
        .get(&format!("/api/projects/{pid}/observations/{stale}"))
        .json();
    assert!(obs["source"]["error"].is_string(), "{obs}");
    assert_eq!(
        web.get(&format!("/api/projects/{pid}/observations/missing"))
            .status,
        404
    );

    let reply = web.post(
        &format!("/api/projects/{pid}/observations/promote"),
        &format!(r#"{{"ids":["{sqli}"],"reason":"read it"}}"#),
    );
    let fid = reply.json()["findings"][0].as_str().unwrap().to_owned();
    let finding = web
        .get(&format!("/api/projects/{pid}/findings/{fid}"))
        .json();
    assert_eq!(finding["source"]["symbol"], "method Login.q", "{finding}");
}

#[test]
fn promotes_an_observation_with_a_reason() {
    let web = Web::new();
    let pid = web.project_id();
    let obs = web.get(&format!("/api/projects/{pid}/observations")).json();
    assert_eq!(obs[0]["status"], "new");
    let oid = web.observation_id();

    let no_reason = web.post(
        &format!("/api/projects/{pid}/observations/promote"),
        &format!(r#"{{"ids":["{oid}"],"reason":"  "}}"#),
    );
    assert_eq!(no_reason.status, 400);
    assert_eq!(
        web.data.project().observations().unwrap()[0].status,
        ObservationStatus::New
    );

    let reply = web.post(
        &format!("/api/projects/{pid}/observations/promote"),
        &format!(r#"{{"ids":["{oid}"],"reason":"reproduced"}}"#),
    );
    assert_eq!(reply.status, 200, "{}", reply.body);
    let fid = reply.json()["findings"][0].as_str().unwrap().to_owned();
    let project = web.data.project();
    assert_eq!(
        project.observations().unwrap()[0].status,
        ObservationStatus::Merged
    );
    assert_eq!(project.findings().unwrap()[0].id, fid);

    let finding = web
        .get(&format!("/api/projects/{pid}/findings/{fid}"))
        .json();
    assert_eq!(finding["title"], "Apache Log4j2 RCE");
    assert_eq!(finding["severity"], "critical");
    assert!(finding["evidence"].is_array());
}

#[test]
fn dismisses_an_observation() {
    let web = Web::new();
    let pid = web.project_id();
    let oid = web.observation_id();
    let reply = web.post(
        &format!("/api/projects/{pid}/observations/{oid}/dismiss"),
        r#"{"reason":"scanner noise"}"#,
    );
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(
        web.data.project().observations().unwrap()[0].status,
        ObservationStatus::Dismissed
    );
    assert!(
        web.get(&format!("/api/projects/{pid}/observations"))
            .json()
            .as_array()
            .unwrap()
            .is_empty()
    );
    let all = web
        .get(&format!("/api/projects/{pid}/observations?all=true"))
        .json();
    assert_eq!(all[0]["status"], "dismissed");
}

#[test]
fn a_person_confirms_a_finding() {
    let web = Web::new();
    let pid = web.project_id();
    let oid = web.observation_id();
    let promoted = web
        .post(
            &format!("/api/projects/{pid}/observations/promote"),
            &format!(r#"{{"ids":["{oid}"],"reason":"reproduced"}}"#),
        )
        .json();
    let fid = promoted["findings"][0].as_str().unwrap();

    let bad = web.post(
        &format!("/api/projects/{pid}/findings/{fid}/status"),
        r#"{"status":"approved","reason":"x"}"#,
    );
    assert_eq!(bad.status, 400);

    let reply = web.post(
        &format!("/api/projects/{pid}/findings/{fid}/status"),
        r#"{"status":"confirmed","reason":"verified by hand"}"#,
    );
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(
        web.data.project().finding(fid).unwrap().status,
        FindingStatus::Confirmed
    );
    let list = web.get(&format!("/api/projects/{pid}/findings")).json();
    assert_eq!(list[0]["status"], "confirmed");

    let audit = web.get(&format!("/api/projects/{pid}/audit")).json();
    assert_eq!(audit["status"], "intact");
    assert!(audit["entries"].as_u64().unwrap() > 0);
}

#[test]
fn shows_rules_and_assets() {
    let web = Web::new();
    let pid = web.project_id();
    let rules = web.get(&format!("/api/projects/{pid}/rules")).json();
    assert_eq!(rules[0]["effect"], "allow");
    assert_eq!(rules[0]["target"], "example.com");
    let assets = web.get(&format!("/api/projects/{pid}/assets"));
    assert_eq!(assets.status, 200);
    assert!(assets.json().is_array());
}

#[test]
fn writes_need_json_from_the_page_itself() {
    let web = Web::new();
    let pid = web.project_id();
    let oid = web.observation_id();
    let path = format!("/api/projects/{pid}/observations/{oid}/dismiss");
    let body = r#"{"reason":"x"}"#;

    // A cross-site form post cannot set a JSON content type without a preflight.
    let form = web.post_with(
        &path,
        "Content-Type: application/x-www-form-urlencoded\r\n",
        body,
    );
    assert_eq!(form.status, 415);
    let foreign = web.post_with(
        &path,
        "Origin: http://evil.example\r\nContent-Type: application/json\r\n",
        body,
    );
    assert_eq!(foreign.status, 403);
    let broken = web.post(&path, "{not json");
    assert_eq!(broken.status, 400);
    let huge = web.post(&path, &format!(r#"{{"reason":"{}"}}"#, "x".repeat(70_000)));
    assert_eq!(huge.status, 413);
    assert_eq!(web.get(&path).status, 405);

    assert_eq!(
        web.data.project().observations().unwrap()[0].status,
        ObservationStatus::New
    );
}

#[test]
fn an_archived_project_refuses_writes() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    let nuclei = data.write("nuclei.jsonl", NUCLEI_LOG4J.as_bytes());
    data.ok(&["import", "-p", "t", "nuclei", &nuclei]);
    data.ok(&["project", "archive", "-p", "t", "--reason", "closed"]);
    let web = Web::start(data);
    let pid = web.project_id();
    let oid = web.observation_id();
    let reply = web.post(
        &format!("/api/projects/{pid}/observations/{oid}/dismiss"),
        r#"{"reason":"x"}"#,
    );
    assert_eq!(reply.status, 409, "{}", reply.body);
    assert_eq!(
        web.get(&format!("/api/projects/{pid}/observations")).status,
        200
    );
}

#[test]
fn replay_outside_the_scope_is_refused_and_recorded() {
    let web = Web::new();
    let pid = web.project_id();
    let outside = web
        .get(&format!("/api/projects/{pid}/exchanges?in_scope=false"))
        .json();
    let id = outside[0]["id"].as_str().unwrap();
    let reply = web.post(&format!("/api/projects/{pid}/exchanges/{id}/replay"), "{}");
    assert_eq!(reply.status, 403, "{}", reply.body);
    let recorded = reply.json()["exchange_id"].as_str().unwrap().to_owned();
    let exchange = web.data.project().exchange(&recorded).unwrap();
    assert_eq!(exchange.url, "https://other.test/admin");
    assert!(exchange.error.is_some());
}

#[test]
fn replays_inside_the_scope() {
    let (addr, request) = common::serve_once("text/plain", "pong".to_owned());
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    data.ok(&["rule", "add", "-p", "t", "allow", "host", "127.0.0.1"]);
    let har = HAR.replace(
        "https://app.example.com/login",
        &format!("http://{addr}/login"),
    );
    let har = data.write("local.har", har.as_bytes());
    data.ok(&["import", "-p", "t", "har", &har]);
    let web = Web::start(data);
    let pid = web.project_id();
    let list = web
        .get(&format!("/api/projects/{pid}/exchanges?in_scope=true"))
        .json();
    let id = list[0]["id"].as_str().unwrap();

    let reply = web.post(&format!("/api/projects/{pid}/exchanges/{id}/replay"), "{}");
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(reply.json()["status"], 200);
    assert!(request.join().unwrap().contains("user=a&pass=b"));
    let new_id = reply.json()["exchange_id"].as_str().unwrap().to_owned();
    let detail = web
        .get(&format!("/api/projects/{pid}/exchanges/{new_id}"))
        .json();
    assert_eq!(detail["response_body"]["text"], "pong");
    assert_eq!(detail["source"], "replay");
}

#[test]
fn imports_tool_output_and_har_from_the_page() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    let web = Web::start(data);
    let pid = web.project_id();
    let path = format!("/api/projects/{pid}/import");

    let nuclei = json!({ "format": "nuclei", "content": NUCLEI_LOG4J }).to_string();
    let reply = web.post(&path, &nuclei);
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(reply.json()["observations"], 1, "{}", reply.body);
    let list = web.get(&format!("/api/projects/{pid}/observations")).json();
    assert_eq!(list[0]["origin_detail"], "nuclei", "{list}");

    // Scanner output is far larger than a command; it has its own limit.
    let padded = format!("{NUCLEI_LOG4J}\n{}", "\n".repeat(100_000));
    let har = json!({ "format": "har", "content": HAR }).to_string();
    let reply = web.post(&path, &har);
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(reply.json()["exchanges"], 2, "{}", reply.body);
    // No scope rules yet, so default-deny puts both outside.
    assert_eq!(reply.json()["outside_scope"], 2, "{}", reply.body);
    let big = json!({ "format": "nuclei", "content": padded }).to_string();
    assert!(big.len() > 64 * 1024);
    assert_eq!(web.post(&path, &big).status, 200);

    let unknown = json!({ "format": "burp", "content": "x" }).to_string();
    assert_eq!(web.post(&path, &unknown).status, 400);
    let broken = json!({ "format": "nuclei", "content": "{oops" }).to_string();
    assert_eq!(web.post(&path, &broken).status, 400);
    assert_eq!(web.get(&path).status, 405);
}

#[test]
fn imports_refuse_archived_projects() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    data.ok(&["project", "archive", "-p", "t", "--reason", "closed"]);
    let web = Web::start(data);
    let pid = web.project_id();
    let body = json!({ "format": "nuclei", "content": NUCLEI_LOG4J }).to_string();
    let reply = web.post(&format!("/api/projects/{pid}/import"), &body);
    assert_eq!(reply.status, 409, "{}", reply.body);
}

#[test]
fn scans_need_a_known_tool_and_targets() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    let web = Web::start(data);
    let path = format!("/api/projects/{}/scan", web.project_id());
    let unknown = json!({ "tool": "sqlmap", "targets": ["http://127.0.0.1/"] }).to_string();
    assert_eq!(web.post(&path, &unknown).status, 400);
    let empty = json!({ "tool": "nuclei", "targets": [] }).to_string();
    assert_eq!(web.post(&path, &empty).status, 400);
}

#[test]
fn the_web_command_prints_the_link() {
    let data = TempData::new();
    let out = data.ok(&["web", "--port", "0", "--seconds", "0", "--no-open"]);
    assert!(out.contains("http://127.0.0.1:"), "{out}");
    assert!(out.contains("/?token="), "{out}");
    assert!(out.contains("stopped"), "{out}");
}
