use std::{
    convert::Infallible,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hudsucker::{
    rcgen::{CertificateParams, KeyPair},
    rustls::{
        self, ClientConfig, RootCertStore, ServerConfig,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    },
};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tandem_project::{
    Actor, Exchange, ExchangeFilter, ExchangeSource, NewBody, NewExchange, NewProject, NewRule,
    Operation, Operations, Project, RuleEffect, Scenario, TargetKind, Workspace,
};
use tandem_proxy::{
    BLOCKED_PREFIX, Client, LocalCa, OutOfScope, ProxyConfig, ProxyError, ProxyHandle,
    ReplayOptions, ReplayRequest, UpstreamTls, replay,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn temp_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("tandem-proxy")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

async fn upstream_service(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path().to_owned();
    let sent = req.into_body().collect().await.unwrap().to_bytes();
    let body = match path.as_str() {
        "/big" => Bytes::from(vec![b'x'; 100]),
        _ => Bytes::from(format!("hello {}", sent.len())),
    };
    Ok(Response::builder()
        .header("x-upstream", "yes")
        .body(Full::new(body))
        .unwrap())
}

async fn serve<I>(io: I)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(io), service_fn(upstream_service))
        .await;
}

async fn plain_upstream() -> SocketAddr {
    counting_upstream().await.0
}

/// HTTPS upstream with a self-signed certificate no public root trusts.
async fn tls_upstream() -> SocketAddr {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    serve(tls).await;
                }
            });
        }
    });
    addr
}

/// Creates a project under `dir/ws` that allows `allow_hosts` for all operations.
fn new_project(dir: &Path, allow_hosts: &[&str]) -> Project {
    let ws = Workspace::open(dir.join("ws")).unwrap();
    let mut project = ws
        .create_project(&NewProject {
            name: "proxy test".into(),
            scenario: Scenario::Pentest,
            outbound_level: None,
        })
        .unwrap();
    for host in allow_hosts {
        project
            .add_rule(NewRule::new(RuleEffect::Allow, TargetKind::Host, *host))
            .unwrap();
    }
    project
}

/// A second handle on the same project, for assertions while the proxy owns the first.
fn reopen(dir: &Path, project: &Project) -> Project {
    Workspace::open(dir.join("ws"))
        .unwrap()
        .open_project(project.id())
        .unwrap()
}

async fn try_start(
    dir: &Path,
    project: Project,
    upstream_tls: UpstreamTls,
    max_body_bytes: usize,
    out_of_scope: OutOfScope,
) -> Result<ProxyHandle, ProxyError> {
    start_as(
        dir,
        project,
        Client::Browser,
        upstream_tls,
        max_body_bytes,
        out_of_scope,
    )
    .await
}

async fn start_as(
    dir: &Path,
    project: Project,
    client: Client,
    upstream_tls: UpstreamTls,
    max_body_bytes: usize,
    out_of_scope: OutOfScope,
) -> Result<ProxyHandle, ProxyError> {
    let ca = LocalCa::load_or_create(&dir.join("ca")).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    tandem_proxy::start(ProxyConfig {
        listener,
        project,
        ca,
        client,
        out_of_scope,
        upstream_tls,
        max_body_bytes,
    })
    .await
}

/// Starts a marking proxy on a fresh project without rules.
async fn start_proxy(
    dir: &Path,
    upstream_tls: UpstreamTls,
    max_body_bytes: usize,
) -> (ProxyHandle, Project) {
    let project = new_project(dir, &[]);
    let reader = reopen(dir, &project);
    let proxy = try_start(dir, project, upstream_tls, max_body_bytes, OutOfScope::Mark)
        .await
        .unwrap();
    (proxy, reader)
}

async fn wait_exchanges(reader: &Project, n: usize) -> Vec<Exchange> {
    for _ in 0..100 {
        let found = reader.exchanges(&ExchangeFilter::default()).unwrap();
        if found.len() >= n {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("expected {n} exchanges in project {}", reader.id());
}

fn http_get(target: &str) -> String {
    let host = target
        .split_once("://")
        .map_or(target, |(_, rest)| rest)
        .split('/')
        .next()
        .unwrap();
    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
}

/// Plain upstream that counts accepted connections.
async fn counting_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(serve(stream));
        }
    });
    (addr, accepted)
}

async fn raw_http(proxy: SocketAddr, request: String) -> String {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

/// Opens a CONNECT tunnel and an HTTP/2 connection that trusts only `ca`.
async fn h2_through_proxy(
    proxy: SocketAddr,
    target: SocketAddr,
    ca: &LocalCa,
) -> hyper::client::conn::http2::SendRequest<Empty<Bytes>> {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let host = format!("localhost:{}", target.port());
    stream
        .write_all(format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&head).contains(" 200"));

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.cert_der())).unwrap();
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .expect("client must trust the proxy's leaf certificate");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    sender
}

#[test]
fn ca_is_created_once_and_reused() {
    let dir = temp_dir("ca-reuse");
    let first = LocalCa::load_or_create(&dir).unwrap();
    assert!(first.cert_path().exists());
    assert!(first.cert_pem().starts_with("-----BEGIN CERTIFICATE-----"));
    let second = LocalCa::load_or_create(&dir).unwrap();
    assert_eq!(first.cert_pem(), second.cert_pem());
    assert_eq!(first.cert_der(), second.cert_der());
}

#[test]
fn ca_refuses_to_overwrite_half_present_files() {
    let dir = temp_dir("ca-partial");
    let ca = LocalCa::load_or_create(&dir).unwrap();
    std::fs::remove_file(ca.key_path()).unwrap();
    assert!(LocalCa::load_or_create(&dir).is_err());
    assert!(
        dir.join("tandemsec-ca.cer").exists(),
        "certificate must not be replaced"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn records_plain_http_exchange() {
    let dir = temp_dir("plain");
    let upstream = plain_upstream().await;
    let (proxy, reader) = start_proxy(&dir, UpstreamTls::Verify, 1 << 20).await;

    let response = raw_http(
        proxy.addr(),
        format!(
            "POST http://{upstream}/echo?x=1 HTTP/1.1\r\nHost: {upstream}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nping"
        ),
    )
    .await;
    assert!(response.ends_with("hello 4"), "{response}");

    let records = wait_exchanges(&reader, 1).await;
    let r = &records[0];
    assert_eq!(r.source, ExchangeSource::Proxy);
    assert_eq!(r.origin_detail.as_deref(), Some("tandem-proxy"));
    assert_eq!(r.method, "POST");
    assert_eq!(r.url, format!("http://{upstream}/echo?x=1"));
    assert_eq!(r.http_version, "HTTP/1.1");
    assert_eq!(r.status, Some(200));
    assert!(
        r.response_headers
            .as_ref()
            .unwrap()
            .iter()
            .any(|(k, v)| k == "x-upstream" && v == "yes")
    );
    assert!(r.error.is_none());
    // No rule authorizes the upstream: recorded and forwarded, marked out of scope.
    assert_eq!(r.in_scope, Some(false));
    let req_body = r.request_body.as_ref().unwrap();
    assert_eq!((req_body.size, req_body.stored), (4, Some(4)));
    assert_eq!(
        reader
            .read_blob(req_body.sha256.as_deref().unwrap())
            .unwrap(),
        b"ping"
    );
    let res_body = r.response_body.as_ref().unwrap();
    assert_eq!(
        reader
            .read_blob(res_body.sha256.as_deref().unwrap())
            .unwrap(),
        b"hello 4"
    );
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn body_beyond_limit_is_truncated_in_storage_only() {
    let dir = temp_dir("limit");
    let upstream = plain_upstream().await;
    let (proxy, reader) = start_proxy(&dir, UpstreamTls::Verify, 10).await;

    let response = raw_http(
        proxy.addr(),
        format!(
            "GET http://{upstream}/big HTTP/1.1\r\nHost: {upstream}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        response.ends_with(&"x".repeat(100)),
        "client gets the full body"
    );

    let records = wait_exchanges(&reader, 1).await;
    assert!(records[0].error.is_none(), "the stream itself completed");
    let body = records[0].response_body.as_ref().unwrap();
    assert_eq!((body.size, body.stored), (100, Some(10)));
    assert_eq!(
        reader
            .read_blob(body.sha256.as_deref().unwrap())
            .unwrap()
            .len(),
        10
    );
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn intercepts_https_over_http2() {
    let dir = temp_dir("h2");
    let upstream = tls_upstream().await;
    let (proxy, reader) = start_proxy(&dir, UpstreamTls::AcceptInvalid, 1 << 20).await;
    let ca = LocalCa::load_or_create(&dir.join("ca")).unwrap();

    let mut sender = h2_through_proxy(proxy.addr(), upstream, &ca).await;
    let url = format!("https://localhost:{}/h2?q=1", upstream.port());
    let res = sender
        .send_request(Request::get(&url).body(Empty::new()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"hello 0");

    let records = wait_exchanges(&reader, 1).await;
    let r = &records[0];
    assert_eq!(r.url, url);
    assert_eq!(r.http_version, "HTTP/2.0");
    assert_eq!(r.status, Some(200));
    assert!(r.error.is_none());
    drop(sender);
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_mode_rejects_untrusted_upstream_and_records_error() {
    let dir = temp_dir("verify");
    let upstream = tls_upstream().await;
    let (proxy, reader) = start_proxy(&dir, UpstreamTls::Verify, 1 << 20).await;
    let ca = LocalCa::load_or_create(&dir.join("ca")).unwrap();

    let mut sender = h2_through_proxy(proxy.addr(), upstream, &ca).await;
    let url = format!("https://localhost:{}/", upstream.port());
    let res = sender
        .send_request(Request::get(&url).body(Empty::new()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), 502);

    let records = wait_exchanges(&reader, 1).await;
    assert_eq!(records[0].status, None);
    assert!(records[0].error.is_some());
    // Open h2 streams keep the tunnel (and its handler clone) alive.
    drop((res, sender));
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn marks_exchanges_by_project_scope() {
    let dir = temp_dir("mark");
    let upstream = plain_upstream().await;
    let project = new_project(&dir, &["127.0.0.1"]);
    let reader = reopen(&dir, &project);
    let proxy = try_start(
        &dir,
        project,
        UpstreamTls::Verify,
        1 << 20,
        OutOfScope::Mark,
    )
    .await
    .unwrap();

    let inside = format!("http://127.0.0.1:{}/a", upstream.port());
    let outside = format!("http://localhost:{}/b", upstream.port());
    for target in [&inside, &outside] {
        let response = raw_http(proxy.addr(), http_get(target)).await;
        assert!(
            response.ends_with("hello 0"),
            "mark mode forwards: {response}"
        );
    }

    let records = wait_exchanges(&reader, 2).await;
    let mark = |url: &str| records.iter().find(|r| r.url == url).unwrap().in_scope;
    assert_eq!(mark(&inside), Some(true));
    assert_eq!(mark(&outside), Some(false));

    let out_of_scope = reader
        .exchanges(&ExchangeFilter {
            in_scope: Some(false),
            ..ExchangeFilter::default()
        })
        .unwrap();
    assert_eq!(out_of_scope.len(), 1);
    assert_eq!(out_of_scope[0].url, outside);
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn block_mode_refuses_out_of_scope_without_contacting_target() {
    let dir = temp_dir("block");
    let (upstream, accepted) = counting_upstream().await;
    let project = new_project(&dir, &["127.0.0.1"]);
    let reader = reopen(&dir, &project);
    let proxy = try_start(
        &dir,
        project,
        UpstreamTls::Verify,
        1 << 20,
        OutOfScope::Block,
    )
    .await
    .unwrap();

    let outside = format!("http://localhost:{}/secret", upstream.port());
    let response = raw_http(proxy.addr(), http_get(&outside)).await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert!(response.contains(BLOCKED_PREFIX), "{response}");
    assert_eq!(accepted.load(Ordering::SeqCst), 0, "target never contacted");

    let inside = format!("http://127.0.0.1:{}/ok", upstream.port());
    let response = raw_http(proxy.addr(), http_get(&inside)).await;
    assert!(response.ends_with("hello 0"), "{response}");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    let records = wait_exchanges(&reader, 2).await;
    let blocked = records.iter().find(|r| r.url == outside).unwrap();
    assert_eq!(blocked.in_scope, Some(false));
    assert_eq!(blocked.status, None);
    assert!(blocked.response_body.is_none());
    assert!(
        blocked
            .error
            .as_deref()
            .is_some_and(|e| e.starts_with(BLOCKED_PREFIX))
    );
    let passed = records.iter().find(|r| r.url == inside).unwrap();
    assert_eq!((passed.in_scope, passed.status), (Some(true), Some(200)));
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rule_changes_reach_a_running_proxy() {
    let dir = temp_dir("rescope");
    let upstream = plain_upstream().await;
    let project = new_project(&dir, &[]);
    let mut editor = reopen(&dir, &project);
    let proxy = try_start(
        &dir,
        project,
        UpstreamTls::Verify,
        1 << 20,
        OutOfScope::Block,
    )
    .await
    .unwrap();
    let target = format!("http://127.0.0.1:{}/", upstream.port());

    let response = raw_http(proxy.addr(), http_get(&target)).await;
    assert!(
        response.starts_with("HTTP/1.1 403"),
        "default deny: {response}"
    );
    // The mark is judged when the exchange is written; let that happen first.
    wait_exchanges(&editor, 1).await;

    editor
        .add_rule(NewRule::new(
            RuleEffect::Allow,
            TargetKind::Host,
            "127.0.0.1",
        ))
        .unwrap();
    proxy.set_scope(editor.scope_snapshot().unwrap());
    let response = raw_http(proxy.addr(), http_get(&target)).await;
    assert!(response.ends_with("hello 0"), "{response}");

    let records = wait_exchanges(&editor, 2).await;
    let marks: Vec<_> = records.iter().map(|r| r.in_scope).collect();
    assert_eq!(marks, [Some(false), Some(true)]);
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn archived_project_cannot_start_a_proxy() {
    let dir = temp_dir("archived");
    let mut project = new_project(&dir, &[]);
    project.archive("done").unwrap();
    let result = try_start(
        &dir,
        project,
        UpstreamTls::Verify,
        1 << 20,
        OutOfScope::Mark,
    )
    .await;
    assert!(matches!(
        result,
        Err(ProxyError::Project(tandem_project::Error::Archived))
    ));
}

fn replay_options() -> ReplayOptions {
    ReplayOptions {
        upstream_tls: UpstreamTls::AcceptInvalid,
        max_body_bytes: 1024,
        timeout: Duration::from_secs(10),
        origin: Actor::Human,
    }
}

fn history_entry(project: &mut Project, url: &str, body: &[u8], original_size: u64) -> String {
    project
        .record_exchange(NewExchange {
            source: ExchangeSource::Proxy,
            started_at: 1_700_000_000_000,
            duration_ms: Some(5),
            client_addr: Some("127.0.0.1:50000".into()),
            method: "POST".into(),
            url: url.into(),
            http_version: "HTTP/1.1".into(),
            request_headers: vec![
                ("host".into(), "ignored.example".into()),
                ("content-length".into(), original_size.to_string()),
                ("connection".into(), "keep-alive".into()),
                ("x-test".into(), "kept".into()),
            ],
            request_body: Some(NewBody {
                bytes: body.to_vec(),
                original_size,
            }),
            status: Some(200),
            response_headers: Some(Vec::new()),
            response_body: None,
            error: None,
            origin: Actor::Human,
            origin_detail: None,
        })
        .unwrap()
        .id
}

fn scan_project(dir: &Path, operations: Operations) -> Project {
    let mut project = new_project(dir, &[]);
    let mut rule = NewRule::new(RuleEffect::Allow, TargetKind::Host, "127.0.0.1");
    rule.operations = operations;
    project.add_rule(rule).unwrap();
    project
}

#[tokio::test(flavor = "multi_thread")]
async fn tool_traffic_needs_the_active_scan_grant_and_is_named_after_the_tool() {
    let dir = temp_dir("tool-client");
    let (upstream, accepted) = counting_upstream().await;
    let url = format!("http://127.0.0.1:{}/probe", upstream.port());

    // A passive grant covers a person browsing, not a scanner.
    let project = scan_project(
        &dir.join("passive"),
        Operations::Only(vec![Operation::Passive]),
    );
    let reader = reopen(&dir.join("passive"), &project);
    let proxy = start_as(
        &dir.join("passive"),
        project,
        Client::Tool("nuclei".into()),
        UpstreamTls::Verify,
        1 << 20,
        OutOfScope::Block,
    )
    .await
    .unwrap();
    let response = raw_http(proxy.addr(), http_get(&url)).await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert_eq!(accepted.load(Ordering::SeqCst), 0, "target never contacted");
    let blocked = &wait_exchanges(&reader, 1).await[0];
    assert_eq!(blocked.source, ExchangeSource::Tool);
    assert_eq!(blocked.in_scope, Some(false));
    proxy.shutdown().await;

    let project = scan_project(
        &dir.join("active"),
        Operations::Only(vec![Operation::ActiveScan]),
    );
    let reader = reopen(&dir.join("active"), &project);
    let proxy = start_as(
        &dir.join("active"),
        project,
        Client::Tool("nuclei".into()),
        UpstreamTls::Verify,
        1 << 20,
        OutOfScope::Block,
    )
    .await
    .unwrap();
    let response = raw_http(proxy.addr(), http_get(&url)).await;
    assert!(response.ends_with("hello 0"), "{response}");
    let passed = &wait_exchanges(&reader, 1).await[0];
    assert_eq!(passed.source, ExchangeSource::Tool);
    assert_eq!(passed.origin, Actor::Tool);
    assert_eq!(passed.origin_detail.as_deref(), Some("nuclei"));
    assert_eq!((passed.in_scope, passed.status), (Some(true), Some(200)));
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn replays_an_edited_request_and_records_it() {
    let dir = temp_dir("replay-edit");
    let upstream = plain_upstream().await;
    let mut project = scan_project(&dir, Operations::All);
    let url = format!("http://{upstream}/echo");
    let original = history_entry(&mut project, &url, b"abc", 3);

    let mut request = ReplayRequest::from_history(&project, &original).unwrap();
    assert_eq!(request.body, b"abc");
    request.body = b"abcdefgh".to_vec();
    let replayed = replay(&mut project, request, &replay_options())
        .await
        .unwrap();
    assert_eq!(replayed.status, Some(200), "{:?}", replayed.error);

    let stored = project.exchange(&replayed.exchange_id).unwrap();
    assert_eq!(stored.source, ExchangeSource::Replay);
    assert_eq!(stored.in_scope, Some(true));
    assert_eq!(stored.method, "POST");
    assert!(
        stored
            .request_headers
            .contains(&("x-test".into(), "kept".into()))
    );
    assert!(
        !stored
            .request_headers
            .iter()
            .any(|(n, _)| ["host", "connection", "content-length"].contains(&n.as_str())),
        "{:?}",
        stored.request_headers
    );
    let response = stored.response_body.unwrap();
    let body = project
        .read_blob(response.sha256.as_deref().unwrap())
        .unwrap();
    assert_eq!(body, b"hello 8");
    assert_eq!(
        project.exchanges(&ExchangeFilter::default()).unwrap().len(),
        2
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn replay_needs_the_active_scan_grant_and_never_reaches_a_denied_target() {
    let dir = temp_dir("replay-deny");
    let (upstream, accepted) = counting_upstream().await;
    let mut project = scan_project(&dir, Operations::Only(vec![Operation::Passive]));
    let url = format!("http://{upstream}/echo");
    let original = history_entry(&mut project, &url, b"abc", 3);
    assert_eq!(project.exchange(&original).unwrap().in_scope, Some(true));

    let request = ReplayRequest::from_history(&project, &original).unwrap();
    let err = replay(&mut project, request, &replay_options())
        .await
        .unwrap_err();
    let ProxyError::Denied { exchange_id, .. } = err else {
        panic!("expected Denied, got {err:?}");
    };
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    let stored = project.exchange(&exchange_id).unwrap();
    assert_eq!(stored.source, ExchangeSource::Replay);
    assert_eq!(stored.in_scope, Some(false));
    assert_eq!(stored.status, None);
    assert!(stored.error.unwrap().starts_with(BLOCKED_PREFIX));
}

#[tokio::test(flavor = "multi_thread")]
async fn replay_refuses_a_partly_stored_body_and_records_unreachable_targets() {
    let dir = temp_dir("replay-partial");
    let mut project = scan_project(&dir, Operations::All);
    let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed = unused.local_addr().unwrap();
    drop(unused);
    let url = format!("http://{closed}/echo");

    let partial = history_entry(&mut project, &url, b"abc", 10);
    let err = ReplayRequest::from_history(&project, &partial).unwrap_err();
    assert!(matches!(err, ProxyError::InvalidRequest(_)), "{err:?}");

    let whole = history_entry(&mut project, &url, b"abc", 3);
    let request = ReplayRequest::from_history(&project, &whole).unwrap();
    let replayed = replay(&mut project, request, &replay_options())
        .await
        .unwrap();
    assert_eq!(replayed.status, None);
    assert!(replayed.error.is_some());
    let stored = project.exchange(&replayed.exchange_id).unwrap();
    assert_eq!(stored.error, replayed.error);
    assert!(stored.response_body.is_none());
}
