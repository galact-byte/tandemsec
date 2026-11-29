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
        Self::start_mem(data)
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

    fn start_mem(data: TempData) -> Self {
        let token = new_token();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = WebServer::start_with_memory_keys(
            listener,
            data.path().to_owned(),
            token.clone(),
            None,
        )
        .unwrap();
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
fn creates_projects_from_an_empty_workspace_with_defaults_and_audit() {
    let web = Web::start(TempData::new());
    assert_eq!(web.get("/api/projects").json(), json!([]));
    for (scenario, outbound) in [
        ("pentest", "controlled"),
        ("src", "controlled"),
        ("whitebox", "strict"),
        ("research", "open"),
    ] {
        let reply = web.post(
            "/api/projects",
            &json!({
                "name": "  客户端项目 <test>  ", "scenario": scenario,
                "autonomy_level": "autonomous", "outbound_level": "open"
            })
            .to_string(),
        );
        assert_eq!(reply.status, 201, "{}", reply.body);
        let p = reply.json();
        assert_eq!(p["name"], "客户端项目 <test>");
        assert_eq!(p["scenario"], scenario);
        assert_eq!(p["autonomy_level"], "manual");
        assert_eq!(p["outbound_level"], outbound);
        assert_eq!(p["status"], "active");
        let pid = p["id"].as_str().unwrap();
        let audit = web.get(&format!("/api/projects/{pid}/audit")).json();
        assert_eq!(audit["status"], "intact");
        assert_eq!(
            web.get(&format!("/api/projects/{pid}/rules")).json(),
            json!([])
        );
        let reopened = tandem_project::Workspace::open(web.data.path())
            .unwrap()
            .open_project(pid)
            .unwrap();
        assert_eq!(reopened.info().unwrap().name, "客户端项目 <test>");
    }
    assert_eq!(web.get("/api/projects").json().as_array().unwrap().len(), 4);
}

#[test]
fn invalid_or_cross_origin_project_creation_does_not_write() {
    let web = Web::start(TempData::new());
    for body in [
        "{}",
        "null",
        "{",
        r#"{"name":"   ","scenario":"pentest"}"#,
        r#"{"name":5,"scenario":"pentest"}"#,
        r#"{"name":"test","scenario":"unknown"}"#,
        r#"{"name":"test","scenario":null}"#,
    ] {
        assert_eq!(web.post("/api/projects", body).status, 400, "{body}");
    }
    let body = r#"{"name":"test","scenario":"pentest"}"#;
    for headers in [
        "Content-Type: application/json\r\n",
        "Origin: https://evil.example\r\nContent-Type: application/json\r\n",
    ] {
        assert_eq!(web.post_with("/api/projects", headers, body).status, 403);
    }
    assert_eq!(
        web.post_with(
            "/api/projects",
            &format!(
                "Origin: http://{}\r\nContent-Type: text/plain\r\n",
                web.host()
            ),
            body
        )
        .status,
        415
    );
    let unauthenticated = raw(
        web.addr(),
        &format!(
            "POST /api/projects HTTP/1.1\r\nHost: {}\r\nOrigin: http://{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            web.host(),
            web.host(),
            body.len()
        ),
    );
    assert_eq!(unauthenticated.status, 403);
    assert_eq!(web.get("/api/projects").json(), json!([]));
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

#[test]
fn manages_rules_assets_observations_findings_and_project_lifecycle() {
    let web = Web::new();
    let pid = web.project_id();

    // Add & disable rule (empty reason rejected)
    let rule = web.post(
        &format!("/api/projects/{pid}/rules"),
        &json!({
            "effect": "deny",
            "target_kind": "url_prefix",
            "target": "https://example.com/admin",
            "operations": ["active_scan", "exploit"],
        })
        .to_string(),
    );
    assert_eq!(rule.status, 201, "{}", rule.body);
    let rid = rule.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/rules/{rid}/status"),
            r#"{"status":"disabled","reason":"   "}"#,
        )
        .status,
        400
    );
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/rules/{rid}/status"),
            r#"{"status":"disabled","reason":"维护窗口结束"}"#,
        )
        .status,
        200
    );

    // Add asset & change status
    let asset = web.post(
        &format!("/api/projects/{pid}/assets"),
        r#"{"kind":"domain","value":"api.example.com"}"#,
    );
    assert_eq!(asset.status, 201, "{}", asset.body);
    let aid = asset.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/assets/{aid}/status"),
            r#"{"status":"out_of_scope","reason":"移出测试范围"}"#,
        )
        .status,
        200
    );

    // Add manual observation, promote it, and edit+lock finding title
    let obs = web.post(
        &format!("/api/projects/{pid}/observations"),
        &json!({
            "title": "越权访问测试接口",
            "severity": "high",
            "vuln_class": "IDOR",
            "url": "https://example.com/api/orders/2",
            "method": "GET",
            "detail": "更换订单号可直接读取他人订单",
        })
        .to_string(),
    );
    assert_eq!(obs.status, 201, "{}", obs.body);
    let oid = obs.json()["id"].as_str().unwrap().to_owned();
    let promoted = web.post(
        &format!("/api/projects/{pid}/observations/promote"),
        &json!({"ids": [oid], "reason": "人工复现确认"}).to_string(),
    );
    assert_eq!(promoted.status, 200, "{}", promoted.body);
    let fid = promoted.json()["findings"][0].as_str().unwrap().to_owned();
    let upd = web.post(
        &format!("/api/projects/{pid}/findings/{fid}/update"),
        &json!({
            "field": "title",
            "value": "订单详情接口存在水平越权",
            "reason": "按报告规范重写标题",
        })
        .to_string(),
    );
    assert_eq!(upd.status, 200, "{}", upd.body);
    assert_eq!(upd.json()["write"], "applied");
    let detail = web
        .get(&format!("/api/projects/{pid}/findings/{fid}"))
        .json();
    assert_eq!(detail["title"], "订单详情接口存在水平越权");

    // Purge bodies before archiving is refused (409 Conflict)
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/purge-bodies"),
            r#"{"reason":"提前清理"}"#,
        )
        .status,
        409
    );

    // Archive -> writes refused -> purge bodies succeeds -> reactivate -> writes work again
    let archived = web.post(
        &format!("/api/projects/{pid}/archive"),
        r#"{"reason":"项目交付归档"}"#,
    );
    assert_eq!(archived.status, 200, "{}", archived.body);
    assert_eq!(archived.json()["status"], "archived");
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/rules"),
            r#"{"effect":"allow","target_kind":"host","target":"127.0.0.1"}"#,
        )
        .status,
        409
    );
    let purged = web.post(
        &format!("/api/projects/{pid}/purge-bodies"),
        r#"{"reason":"归档后清理原始报文"}"#,
    );
    assert_eq!(purged.status, 200, "{}", purged.body);

    let reactivated = web.post(
        &format!("/api/projects/{pid}/reactivate"),
        r#"{"reason":"复测阶段重启"}"#,
    );
    assert_eq!(reactivated.status, 200, "{}", reactivated.body);
    assert_eq!(reactivated.json()["status"], "active");
    let audit = web.get(&format!("/api/projects/{pid}/audit")).json();
    assert_eq!(audit["status"], "intact");
}

#[test]
fn exports_report_summary_html_and_rejects_bad_docx() {
    let web = Web::new();
    let pid = web.project_id();
    let oid = web.observation_id();
    let fid = web
        .post(
            &format!("/api/projects/{pid}/observations/promote"),
            &json!({"ids": [oid], "reason": "人工复核"}).to_string(),
        )
        .json()["findings"][0]
        .as_str()
        .unwrap()
        .to_owned();

    // Triage finding is excluded from summary; confirmed finding is included
    assert_eq!(
        web.get(&format!("/api/projects/{pid}/report/summary"))
            .json()["total"],
        0
    );
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/findings/{fid}/status"),
            r#"{"status":"confirmed","reason":"确认漏洞存在"}"#,
        )
        .status,
        200
    );
    let summary = web.get(&format!("/api/projects/{pid}/report/summary"));
    assert_eq!(summary.status, 200);
    let sjson = summary.json();
    assert_eq!(sjson["total"], 1);
    assert_eq!(sjson["counts"]["critical"], 1);

    // Built-in HTML report download carries strict no-script CSP and attachment header
    let html = web.post(
        &format!("/api/projects/{pid}/report/html"),
        r#"{"report_date":"2026-11-29"}"#,
    );
    assert_eq!(html.status, 200);
    assert!(
        html.header("content-disposition")
            .unwrap()
            .contains(".html")
    );
    assert!(html.body.contains("2026-11-29"));
    assert!(html.body.contains("default-src 'none'"));

    // Invalid base64 or non-docx template rejected cleanly
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/report/docx"),
            r#"{"template_base64":"not-valid-b64!"}"#,
        )
        .status,
        400
    );
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/report/docx"),
            r#"{"template_base64":"aGVsbG8="}"#,
        )
        .status,
        400
    );
}

#[test]
fn controls_loopback_proxy_and_exports_ca_certificate() {
    let web = Web::new();
    let pid = web.project_id();

    let ca = web.get("/api/ca");
    assert_eq!(ca.status, 200);
    assert_eq!(ca.json()["exists"], true);
    let pem = web.get("/api/ca.pem");
    assert_eq!(pem.status, 200);
    assert!(pem.body.contains("BEGIN CERTIFICATE"));

    let st0 = web.get(&format!("/api/projects/{pid}/proxy/status")).json();
    assert_eq!(st0["running"], false);

    let started = web.post(
        &format!("/api/projects/{pid}/proxy/start"),
        r#"{"port":0,"block":false}"#,
    );
    assert_eq!(started.status, 200, "{}", started.body);
    let body = started.json();
    assert_eq!(body["running"], true);
    assert!(body["addr"].as_str().unwrap().starts_with("127.0.0.1:"));

    // Second start while running is refused with 409
    assert_eq!(
        web.post(&format!("/api/projects/{pid}/proxy/start"), r#"{"port":0}"#)
            .status,
        409
    );

    let stopped = web.post(&format!("/api/projects/{pid}/proxy/stop"), "{}");
    assert_eq!(stopped.status, 200);
    assert_eq!(stopped.json()["running"], false);
}

#[test]
fn imports_whitebox_repository_and_reads_outline() {
    let web = Web::new();
    let pid = web.project_id();
    let src_dir = web.data.path().join("sample-src");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(
        src_dir.join("auth.py"),
        "class Auth:\n    def verify_token(self, token):\n        return token == 'ok'\n",
    )
    .unwrap();

    let imported = web.post(
        &format!("/api/projects/{pid}/repos/import"),
        &json!({
            "source": src_dir.display().to_string(),
            "name": "auth-svc",
        })
        .to_string(),
    );
    assert_eq!(imported.status, 201, "{}", imported.body);
    let rid = imported.json()["repository"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(imported.json()["files"], 1);

    let list = web.get(&format!("/api/projects/{pid}/repos")).json();
    assert_eq!(list.as_array().unwrap().len(), 1);

    let outline = web
        .get(&format!("/api/projects/{pid}/repos/{rid}/outline"))
        .json();
    assert_eq!(outline["files"], 1);
    let names: Vec<&str> = outline["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert!(
        names.iter().any(|n| n.contains("verify_token")),
        "{names:?}"
    );
}

#[test]
fn manages_outbound_gateway_and_copilot_preview_release_approval() {
    let data = TempData::new();
    data.ok(&["project", "new", "协同测试"]);
    let web = Web::start_mem(data);
    let pid = web.project_id();

    // Copilot refused while project is in manual mode
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/agent/ask"),
            r#"{"service":"mock","model":"m1","question":"帮我分析"}"#,
        )
        .status,
        409
    );

    // Switch to copilot autonomy
    let auto = web.post(
        &format!("/api/projects/{pid}/autonomy"),
        r#"{"autonomy_level":"copilot"}"#,
    );
    assert_eq!(auto.status, 200, "{}", auto.body);

    // Raising outbound level without reason is refused; with reason succeeds
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/outbound/level"),
            r#"{"level":"open"}"#,
        )
        .status,
        400
    );
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/outbound/level"),
            r#"{"level":"open","reason":"本机 mock 联调"}"#,
        )
        .status,
        200
    );

    // Start a local mock OpenAI-compatible model endpoint
    let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_thread = std::thread::spawn(move || {
        let (mut stream, _) = mock_listener.accept().unwrap();
        let mut buf = [0u8; 8192];
        let _ = stream.read(&mut buf);
        let reply_json = json!({
            "id": "chatcmpl-1",
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "建议先验证未授权路径：\n```json\n{\"requests\":[{\"method\":\"GET\",\"url\":\"https://out-of-scope.example/secret\",\"rationale\":\"验证越权\"}],\"observations\":[]}\n```"
                }
            }],
            "usage": { "prompt_tokens": 120, "completion_tokens": 45 }
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_json}",
            reply_json.len()
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    // Reject invalid API key (control char)
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/outbound/services"),
            &json!({
                "name": "bad",
                "endpoint": format!("http://{mock_addr}"),
                "locality": "local",
                "protocol": "openai",
                "api_key": "sk-bad\r\ninject",
            })
            .to_string(),
        )
        .status,
        400
    );

    // Add local OpenAI service with valid API key; overview never leaks raw key
    let svc = web.post(
        &format!("/api/projects/{pid}/outbound/services"),
        &json!({
            "name": "local-mock",
            "endpoint": format!("http://{mock_addr}"),
            "locality": "local",
            "protocol": "openai",
            "api_key": "sk-secret-value-123",
        })
        .to_string(),
    );
    assert_eq!(svc.status, 201, "{}", svc.body);
    let overview = web.get(&format!("/api/projects/{pid}/outbound"));
    assert_eq!(overview.status, 200);
    assert!(!overview.body.contains("sk-secret-value-123"));
    assert_eq!(overview.json()["services"][0]["has_key"], true);

    // Preview ask does not hit mock server or write outbound records
    let preview = web.post(
        &format!("/api/projects/{pid}/agent/ask"),
        &json!({
            "service": "local-mock",
            "model": "gpt-test",
            "question": "帮我检查接口",
            "confirm": false,
        })
        .to_string(),
    );
    assert_eq!(preview.status, 200, "{}", preview.body);
    let pjson = preview.json();
    assert_eq!(pjson["preview"], true);
    let sha = pjson["content_sha256"].as_str().unwrap().to_owned();

    // Stale sha rejected
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/agent/ask"),
            &json!({
                "service": "local-mock",
                "model": "gpt-test",
                "question": "帮我检查接口",
                "confirm": true,
                "confirm_sha256": "0000",
            })
            .to_string(),
        )
        .status,
        409
    );

    // Confirmed ask releases through gateway, hits mock server, records session & proposal
    let asked = web.post(
        &format!("/api/projects/{pid}/agent/ask"),
        &json!({
            "service": "local-mock",
            "model": "gpt-test",
            "question": "帮我检查接口",
            "confirm": true,
            "confirm_sha256": sha,
        })
        .to_string(),
    );
    assert_eq!(asked.status, 200, "{}", asked.body);
    let ajson = asked.json();
    let prop_id = ajson["proposals"][0]["id"].as_str().unwrap().to_owned();
    mock_thread.join().unwrap();

    // Approving an out-of-scope proposal is still blocked by local scope guard (403)
    let approved = web.post(
        &format!("/api/projects/{pid}/agent/proposals/{prop_id}/approve"),
        r#"{"reason":"测试拦截"}"#,
    );
    assert_eq!(approved.status, 403, "{}", approved.body);
    assert_eq!(approved.json()["status"], "blocked");
}

#[test]
fn add_rule_rejects_empty_operations() {
    let web = Web::new();
    let pid = web.project_id();

    let empty_arr = web.post(
        &format!("/api/projects/{pid}/rules"),
        r#"{"effect":"allow","target_kind":"domain","target":"empty-arr.example","operations":[]}"#,
    );
    assert_eq!(empty_arr.status, 400, "{}", empty_arr.body);

    let empty_str = web.post(
        &format!("/api/projects/{pid}/rules"),
        r#"{"effect":"allow","target_kind":"domain","target":"empty-str.example","operations":""}"#,
    );
    assert_eq!(empty_str.status, 400, "{}", empty_str.body);

    let blank_csv = web.post(
        &format!("/api/projects/{pid}/rules"),
        r#"{"effect":"allow","target_kind":"domain","target":"blank-csv.example","operations":" , "}"#,
    );
    assert_eq!(blank_csv.status, 400, "{}", blank_csv.body);
}

#[test]
fn archive_stops_proxy_and_guards_cross_project_stop_and_report_accept() {
    let web = Web::new();
    let pid = web.project_id();

    // Create a second active project
    let other = web.post(
        "/api/projects",
        r#"{"name":"second-proj","scenario":"pentest"}"#,
    );
    assert_eq!(other.status, 201, "{}", other.body);
    let other_id = other.json()["id"].as_str().unwrap().to_owned();

    // Start proxy on project 1
    let started = web.post(&format!("/api/projects/{pid}/proxy/start"), r#"{"port":0}"#);
    assert_eq!(started.status, 200, "{}", started.body);

    // Non-existent project cannot stop proxy or call report/accept
    let missing = "00000000-0000-0000-0000-000000000000";
    assert_eq!(
        web.post(&format!("/api/projects/{missing}/proxy/stop"), "{}")
            .status,
        404
    );
    assert_eq!(
        web.post(
            &format!("/api/projects/{missing}/report/accept"),
            r#"{"draft_base64":""}"#
        )
        .status,
        404
    );

    // Stopping another project's proxy without force is rejected (409)
    let cross_stop = web.post(&format!("/api/projects/{other_id}/proxy/stop"), "{}");
    assert_eq!(cross_stop.status, 409, "{}", cross_stop.body);

    // Archiving project 1 stops its running proxy automatically
    let archived = web.post(
        &format!("/api/projects/{pid}/archive"),
        r#"{"reason":"测试结束"}"#,
    );
    assert_eq!(archived.status, 200, "{}", archived.body);
    let status = web.get(&format!("/api/projects/{pid}/proxy/status")).json();
    assert_eq!(status["running"], false);

    // Archived project refuses report/accept (409)
    let accept_archived = web.post(
        &format!("/api/projects/{pid}/report/accept"),
        r#"{"draft_base64":"AAAA"}"#,
    );
    assert_eq!(accept_archived.status, 409, "{}", accept_archived.body);

    // Cross-project stop with force:true stops a proxy belonging to another project
    let started2 = web.post(
        &format!("/api/projects/{other_id}/proxy/start"),
        r#"{"port":0}"#,
    );
    assert_eq!(started2.status, 200, "{}", started2.body);
    let reactivated = web.post(
        &format!("/api/projects/{pid}/reactivate"),
        r#"{"reason":"复测"}"#,
    );
    assert_eq!(reactivated.status, 200, "{}", reactivated.body);
    let force_stop = web.post(
        &format!("/api/projects/{pid}/proxy/stop"),
        r#"{"force":true}"#,
    );
    assert_eq!(force_stop.status, 200, "{}", force_stop.body);
    assert_eq!(force_stop.json()["running"], false);
}

#[test]
fn finding_detail_exposes_locked_fields_only_when_actually_changed() {
    let web = Web::new();
    let pid = web.project_id();
    let obs = web.get(&format!("/api/projects/{pid}/observations")).json();
    let oid = obs[0]["id"].as_str().unwrap();
    let promoted = web.post(
        &format!("/api/projects/{pid}/observations/promote"),
        &json!({ "ids": [oid], "reason": "人工复核" }).to_string(),
    );
    assert_eq!(promoted.status, 200, "{}", promoted.body);
    let fid = promoted.json()["findings"][0].as_str().unwrap().to_owned();
    let orig = web
        .get(&format!("/api/projects/{pid}/findings/{fid}"))
        .json();
    let orig_title = orig["title"].as_str().unwrap().to_owned();
    assert_eq!(orig["locked_fields"], json!([]));

    // Submitting unchanged value must return unchanged and NOT lock the field
    let same = web.post(
        &format!("/api/projects/{pid}/findings/{fid}/update"),
        &json!({ "field": "title", "value": orig_title }).to_string(),
    );
    assert_eq!(same.status, 200, "{}", same.body);
    assert_eq!(same.json()["write"], "unchanged");
    let after_same = web
        .get(&format!("/api/projects/{pid}/findings/{fid}"))
        .json();
    assert_eq!(after_same["locked_fields"], json!([]));

    // Changing value returns applied and records the locked field
    let edited = web.post(
        &format!("/api/projects/{pid}/findings/{fid}/update"),
        &json!({ "field": "title", "value": "人工修订后的标题", "reason": "准确描述" }).to_string(),
    );
    assert_eq!(edited.status, 200, "{}", edited.body);
    assert_eq!(edited.json()["write"], "applied");
    let after_edit = web
        .get(&format!("/api/projects/{pid}/findings/{fid}"))
        .json();
    assert_eq!(after_edit["locked_fields"], json!(["title"]));
}

#[test]
fn session_detail_returns_parsed_code_requests() {
    let web = Web::new();
    let pid = web.project_id();

    // Import a minimal source repository so code_requests resolve cleanly
    let repo_dir = web.data.0.join("sample-src");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::write(
        repo_dir.join("app.py"),
        "def login(user):\n    return user\n",
    )
    .unwrap();
    let imported = web.post(
        &format!("/api/projects/{pid}/repos/import"),
        &json!({ "source": repo_dir.to_string_lossy(), "name": "sample" }).to_string(),
    );
    assert_eq!(imported.status, 201, "{}", imported.body);
    let rid = imported.json()["repository"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/autonomy"),
            r#"{"autonomy_level":"copilot"}"#,
        )
        .status,
        200
    );

    let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let rid_for_mock = rid.clone();
    let mock_thread = std::thread::spawn(move || {
        let (mut stream, _) = mock_listener.accept().unwrap();
        let mut buf = [0u8; 8192];
        let _ = stream.read(&mut buf);
        let content = format!(
            "请附带登录函数源码：\n```json\n{{\"requests\":[],\"observations\":[],\"code\":[{{\"repository\":\"{rid_for_mock}\",\"file\":\"app.py\",\"line\":1,\"why\":\"检查认证逻辑\"}}]}}\n```"
        );
        let reply_json = json!({
            "id": "chatcmpl-code",
            "choices": [{ "message": { "role": "assistant", "content": content } }],
            "usage": { "prompt_tokens": 50, "completion_tokens": 30 }
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_json}",
            reply_json.len()
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/outbound/services"),
            &json!({
                "name": "local-code",
                "endpoint": format!("http://{mock_addr}"),
                "locality": "local",
                "protocol": "openai",
            })
            .to_string(),
        )
        .status,
        201
    );

    let prev = web
        .post(
            &format!("/api/projects/{pid}/agent/ask"),
            &json!({
                "service": "local-code",
                "model": "gpt-test",
                "question": "需要看哪些代码？",
                "confirm": false,
            })
            .to_string(),
        )
        .json();
    let sha = prev["content_sha256"].as_str().unwrap();
    let asked = web.post(
        &format!("/api/projects/{pid}/agent/ask"),
        &json!({
            "service": "local-code",
            "model": "gpt-test",
            "question": "需要看哪些代码？",
            "confirm": true,
            "confirm_sha256": sha,
        })
        .to_string(),
    );
    assert_eq!(asked.status, 200, "{}", asked.body);
    let sid = asked.json()["session_id"].as_str().unwrap().to_owned();
    mock_thread.join().unwrap();

    // Fetching session_detail later must still return code_requests
    let detail = web
        .get(&format!("/api/projects/{pid}/agent/sessions/{sid}"))
        .json();
    let code_reqs = detail["turns"][0]["code_requests"]
        .as_array()
        .expect("turn should expose code_requests");
    assert_eq!(code_reqs.len(), 1);
    assert_eq!(code_reqs[0]["spec"], format!("{rid}:app.py:1"));
    assert_eq!(code_reqs[0]["why"], "检查认证逻辑");
}

#[test]
fn autonomous_run_start_pause_on_out_of_scope_and_resume_to_completion() {
    let web = Web::new();
    let pid = web.project_id();

    let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_thread = std::thread::spawn(move || {
        // Turn 1: propose an out-of-scope request so scope guard pauses the run
        {
            let (mut stream, _) = mock_listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let _ = stream.read(&mut buf);
            let reply_json = json!({
                "id": "chatcmpl-r1",
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "尝试访问范围外目标：\n```json\n{\"requests\":[{\"method\":\"GET\",\"url\":\"https://out-of-scope.invalid/admin\",\"rationale\":\"越界探测\"}],\"observations\":[]}\n```"
                    }
                }],
                "usage": { "prompt_tokens": 40, "completion_tokens": 25 }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_json}",
                reply_json.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
        // Turn 2 (after resume): propose no further requests -> succeeded
        {
            let (mut stream, _) = mock_listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let _ = stream.read(&mut buf);
            let reply_json = json!({
                "id": "chatcmpl-r2",
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "已完成检查，无需更多请求。\n```json\n{\"requests\":[],\"observations\":[]}\n```"
                    }
                }],
                "usage": { "prompt_tokens": 60, "completion_tokens": 20 }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_json}",
                reply_json.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/outbound/services"),
            &json!({
                "name": "local-auto",
                "endpoint": format!("http://{mock_addr}"),
                "locality": "local",
                "protocol": "openai",
            })
            .to_string(),
        )
        .status,
        201
    );

    // Non-autonomous mode must reject starting a run (409)
    let refused = web.post(
        &format!("/api/projects/{pid}/agent/runs"),
        &json!({
            "service": "local-auto",
            "model": "gpt-test",
            "goal": "检查后台鉴权",
        })
        .to_string(),
    );
    assert_eq!(refused.status, 409, "{}", refused.body);

    // Switch to autonomous mode with audit reason
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/autonomy"),
            r#"{"autonomy_level":"autonomous","reason":"本地靶场自主测试"}"#,
        )
        .status,
        200
    );

    // Start autonomous run
    let started = web.post(
        &format!("/api/projects/{pid}/agent/runs"),
        &json!({
            "service": "local-auto",
            "model": "gpt-test",
            "goal": "检查后台鉴权",
            "max_turns": 5,
            "max_requests": 5,
            "max_minutes": 5,
        })
        .to_string(),
    );
    assert_eq!(started.status, 201, "{}", started.body);
    let run_id = started.json()["id"].as_str().unwrap().to_owned();

    // Poll until background driver pauses due to out-of-scope proposal
    let mut paused_run = Value::Null;
    for _ in 0..80 {
        let runs = web.get(&format!("/api/projects/{pid}/agent/runs")).json();
        if let Some(found) = runs
            .as_array()
            .and_then(|a| a.iter().find(|r| r["id"] == run_id))
            && found["status"] != "running"
        {
            paused_run = found.clone();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(paused_run["status"], "paused", "{paused_run}");
    assert!(
        paused_run["stop_reason"]
            .as_str()
            .unwrap_or("")
            .contains("blocked by the authorized scope"),
        "{paused_run}"
    );

    // Resume run and wait for completion
    let resumed = web.post(
        &format!("/api/projects/{pid}/agent/runs/{run_id}/resume"),
        "{}",
    );
    assert_eq!(resumed.status, 200, "{}", resumed.body);

    let mut done_run = Value::Null;
    for _ in 0..80 {
        let runs = web.get(&format!("/api/projects/{pid}/agent/runs")).json();
        if let Some(found) = runs
            .as_array()
            .and_then(|a| a.iter().find(|r| r["id"] == run_id))
            && found["status"] != "running"
        {
            done_run = found.clone();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(done_run["status"], "succeeded", "{done_run}");
    mock_thread.join().unwrap();
}

#[test]
fn autonomous_run_graceful_restart_pauses_without_silent_resend() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    let data = TempData::new();
    data.ok(&["project", "new", "重启测试"]);
    let keys = tandemsec::web::MemoryKeys::default();
    let listener1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let token1 = new_token();
    let server1 = WebServer::start_with_shared_memory_keys(
        listener1,
        data.path().to_owned(),
        token1.clone(),
        None,
        &keys,
    )
    .unwrap();
    let mut web = Web {
        data,
        server: Some(server1),
        token: token1,
    };
    let pid = web.project_id();

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_thread = std::thread::spawn(move || {
        // Call 1: hold open while the first WebServer is shut down gracefully.
        {
            let (mut stream, _) = mock_listener.accept().unwrap();
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 8192];
            let _ = stream.read(&mut buf);
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
            let reply_json = json!({
                "id": "chatcmpl-graceful-1",
                "choices": [{ "message": { "role": "assistant", "content": "```json\n{\"requests\":[],\"observations\":[]}\n```" } }],
                "usage": { "prompt_tokens": 10, "completion_tokens": 10 }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_json}",
                reply_json.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        // Call 2: only expected after human explicitly clicks resume on the restarted server.
        {
            let (mut stream, _) = mock_listener.accept().unwrap();
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 8192];
            let _ = stream.read(&mut buf);
            let reply_json = json!({
                "id": "chatcmpl-graceful-2",
                "choices": [{ "message": { "role": "assistant", "content": "恢复后完成。\n```json\n{\"requests\":[],\"observations\":[]}\n```" } }],
                "usage": { "prompt_tokens": 15, "completion_tokens": 10 }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_json}",
                reply_json.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/outbound/services"),
            &json!({
                "name": "local-restart",
                "endpoint": format!("http://{mock_addr}"),
                "locality": "local",
                "protocol": "openai",
            })
            .to_string(),
        )
        .status,
        201
    );
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/autonomy"),
            r#"{"autonomy_level":"autonomous","reason":"验证重启生命周期"}"#,
        )
        .status,
        200
    );

    let started = web.post(
        &format!("/api/projects/{pid}/agent/runs"),
        &json!({
            "service": "local-restart",
            "model": "gpt-test",
            "goal": "正常重启测试",
            "max_turns": 5,
            "max_requests": 5,
            "max_minutes": 5,
        })
        .to_string(),
    );
    assert_eq!(started.status, 201, "{}", started.body);
    let run_id = started.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(started.json()["driver_active"], true);

    entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("driver did not reach mock endpoint");

    // While running on server 1, API reports driver_active = true
    let before = web.get(&format!("/api/projects/{pid}/agent/runs")).json();
    let active_entry = before
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == run_id)
        .unwrap();
    assert_eq!(active_entry["status"], "running");
    assert_eq!(active_entry["driver_active"], true);
    assert_eq!(active_entry["interrupted"], false);

    // Graceful shutdown of server 1 while driver is in flight
    web.server.take().unwrap().shutdown();
    let _ = release_tx.send(());

    // Start server 2 on the same data directory and persisted credential store
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let token2 = new_token();
    let server2 = WebServer::start_with_shared_memory_keys(
        listener2,
        web.data.path().to_owned(),
        token2.clone(),
        None,
        &keys,
    )
    .unwrap();
    web.server = Some(server2);
    web.token = token2;

    std::thread::sleep(std::time::Duration::from_millis(150));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "restarting web server must not silently resend requests"
    );

    let after = web.get(&format!("/api/projects/{pid}/agent/runs")).json();
    let paused_entry = after
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == run_id)
        .unwrap();
    assert_eq!(paused_entry["status"], "paused", "{paused_entry}");
    assert_eq!(paused_entry["driver_active"], false, "{paused_entry}");
    assert!(
        paused_entry["stop_reason"]
            .as_str()
            .unwrap_or("")
            .contains("web server stopped"),
        "{paused_entry}"
    );

    // Explicit human resume finishes cleanly with exactly one additional call
    let resumed = web.post(
        &format!("/api/projects/{pid}/agent/runs/{run_id}/resume"),
        "{}",
    );
    assert_eq!(resumed.status, 200, "{}", resumed.body);
    assert_eq!(resumed.json()["driver_active"], true);

    let mut done_run = Value::Null;
    for _ in 0..80 {
        let runs = web.get(&format!("/api/projects/{pid}/agent/runs")).json();
        if let Some(found) = runs
            .as_array()
            .and_then(|a| a.iter().find(|r| r["id"] == run_id))
            && found["status"] != "running"
        {
            done_run = found.clone();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(done_run["status"], "succeeded", "{done_run}");
    assert_eq!(done_run["driver_active"], false, "{done_run}");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    mock_thread.join().unwrap();
}

#[test]
fn autonomous_run_orphaned_after_crash_reports_interrupted_and_requires_fresh_confirmation() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use tandem_project::{NewAgentRun, RunLimits, Workspace};

    let data = TempData::new();
    data.ok(&["project", "new", "崩溃恢复测试"]);
    let web = Web::start_mem(data);
    let pid = web.project_id();

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_thread = std::thread::spawn(move || {
        let (mut stream, _) = mock_listener.accept().unwrap();
        hits_srv.fetch_add(1, Ordering::SeqCst);
        let mut buf = [0u8; 8192];
        let _ = stream.read(&mut buf);
        let _ = entered_tx.send(());
        let _ = release_rx.recv();
        let reply_json = json!({
            "id": "chatcmpl-crash-1",
            "choices": [{ "message": { "role": "assistant", "content": "恢复完成。\n```json\n{\"requests\":[],\"observations\":[]}\n```" } }],
            "usage": { "prompt_tokens": 12, "completion_tokens": 8 }
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_json}",
            reply_json.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    });

    // Register local and external services + switch to autonomous
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/outbound/services"),
            &json!({
                "name": "local-crash",
                "endpoint": format!("http://{mock_addr}"),
                "locality": "local",
                "protocol": "openai",
            })
            .to_string(),
        )
        .status,
        201
    );
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/outbound/services"),
            &json!({
                "name": "ext-controlled",
                "endpoint": "https://model.example.invalid/v1",
                "locality": "external",
                "protocol": "openai",
            })
            .to_string(),
        )
        .status,
        201
    );
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/outbound/services/ext-controlled/key"),
            r#"{"api_key":"sk-test-controlled-only"}"#,
        )
        .status,
        200
    );
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/autonomy"),
            r#"{"autonomy_level":"autonomous","reason":"模拟异常重启恢复"}"#,
        )
        .status,
        200
    );

    // Simulate two orphaned DB rows left as `running` after an ungraceful process crash
    let (local_run_id, ext_run_id) = {
        let ws = Workspace::open(web.data.path()).unwrap();
        let mut p = ws.open_project(&pid).unwrap();
        let r_local = p
            .start_agent_run(NewAgentRun {
                goal: "遗留本地任务".to_owned(),
                service: "local-crash".to_owned(),
                model: "gpt-test".to_owned(),
                limits: RunLimits {
                    max_turns: 5,
                    max_requests: 5,
                    max_minutes: 5,
                },
            })
            .unwrap();
        let r_ext = p
            .start_agent_run(NewAgentRun {
                goal: "遗留受控远端任务".to_owned(),
                service: "ext-controlled".to_owned(),
                model: "gpt-test".to_owned(),
                limits: RunLimits {
                    max_turns: 5,
                    max_requests: 5,
                    max_minutes: 5,
                },
            })
            .unwrap();
        (r_local.id, r_ext.id)
    };

    // Server must NOT auto-spawn drivers or send requests for orphaned runs
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let runs = web.get(&format!("/api/projects/{pid}/agent/runs")).json();
    for id in [&local_run_id, &ext_run_id] {
        let entry = runs
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == *id)
            .unwrap();
        assert_eq!(entry["status"], "running", "{entry}");
        assert_eq!(entry["driver_active"], false, "{entry}");
        assert_eq!(entry["interrupted"], true, "{entry}");
    }

    // Lowering autonomy must block resuming an orphaned running task (409)
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/autonomy"),
            r#"{"autonomy_level":"copilot"}"#,
        )
        .status,
        200
    );
    let refused = web.post(
        &format!("/api/projects/{pid}/agent/runs/{local_run_id}/resume"),
        "{}",
    );
    assert_eq!(refused.status, 409, "{}", refused.body);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // Restore autonomous mode
    assert_eq!(
        web.post(
            &format!("/api/projects/{pid}/autonomy"),
            r#"{"autonomy_level":"autonomous","reason":"重新开启自主恢复"}"#,
        )
        .status,
        200
    );

    // Resuming the external controlled run without a fresh approval reason must pause without sending
    let ext_resumed = web.post(
        &format!("/api/projects/{pid}/agent/runs/{ext_run_id}/resume"),
        "{}",
    );
    assert_eq!(ext_resumed.status, 200, "{}", ext_resumed.body);
    let mut ext_after = Value::Null;
    for _ in 0..80 {
        let list = web.get(&format!("/api/projects/{pid}/agent/runs")).json();
        if let Some(found) = list
            .as_array()
            .and_then(|a| a.iter().find(|r| r["id"] == ext_run_id))
            && found["status"] != "running"
        {
            ext_after = found.clone();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(ext_after["status"], "paused", "{ext_after}");
    assert!(
        ext_after["stop_reason"]
            .as_str()
            .unwrap_or("")
            .contains("needs a person's approval"),
        "{ext_after}"
    );

    // Resuming the orphaned local run starts exactly one driver; duplicate resume while active is 409
    let local_resumed = web.post(
        &format!("/api/projects/{pid}/agent/runs/{local_run_id}/resume"),
        "{}",
    );
    assert_eq!(local_resumed.status, 200, "{}", local_resumed.body);
    assert_eq!(local_resumed.json()["driver_active"], true);

    entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("resumed driver did not reach mock endpoint");

    let dup = web.post(
        &format!("/api/projects/{pid}/agent/runs/{local_run_id}/resume"),
        "{}",
    );
    assert_eq!(
        dup.status, 409,
        "duplicate resume while active must be rejected: {}",
        dup.body
    );

    let _ = release_tx.send(());
    let mut local_done = Value::Null;
    for _ in 0..80 {
        let list = web.get(&format!("/api/projects/{pid}/agent/runs")).json();
        if let Some(found) = list
            .as_array()
            .and_then(|a| a.iter().find(|r| r["id"] == local_run_id))
            && found["status"] != "running"
        {
            local_done = found.clone();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(local_done["status"], "succeeded", "{local_done}");
    assert_eq!(local_done["driver_active"], false, "{local_done}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    mock_thread.join().unwrap();
}
