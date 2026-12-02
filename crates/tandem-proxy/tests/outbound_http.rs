use std::{path::PathBuf, time::Duration};

use tandem_project::{
    Approval, HttpOutboundRequest, HttpRelease, NewHttpService, NewProject, OutboundLevel,
    OutboundPurpose, Project, ScanCancellation, Scenario, SendableHttp, ServiceLocality,
    ServiceStatus, Workspace,
};
use tandem_proxy::{HttpSendOptions, send_http_outbound};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Self(std::env::temp_dir().join(format!("http-outbound-{}-{nanos}", std::process::id())))
    }
    fn project(&self, addr: std::net::SocketAddr) -> Project {
        let mut project = Workspace::open(&self.0)
            .unwrap()
            .create_project(&NewProject {
                name: "HTTP sender".into(),
                scenario: Scenario::Pentest,
                outbound_level: Some(OutboundLevel::Strict),
            })
            .unwrap();
        project
            .add_http_service(NewHttpService {
                name: "search".into(),
                endpoint: format!("http://{addr}/api/"),
                locality: ServiceLocality::Local,
                purpose: OutboundPurpose::AssetSearch,
            })
            .unwrap();
        project
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn release(project: &mut Project) -> SendableHttp {
    let preview = project
        .preview_http_outbound(HttpOutboundRequest {
            service: "search".into(),
            purpose: OutboundPurpose::AssetSearch,
            method: "POST".into(),
            path: "search".into(),
            query: vec![("page".into(), "1".into())],
            query_encodings: vec![],
            headers: vec![("content-type".into(), "application/json".into())],
            body: r#"{"query":"测试 10.20.30.40"}"#.into(),
            raw_targets: vec![],
            credential: None,
        })
        .unwrap();
    match project
        .release_http_outbound(preview, Approval::Approve("reviewed exact request".into()))
        .unwrap()
    {
        HttpRelease::Sent(sendable) => sendable,
        HttpRelease::Denied { reason, .. } => panic!("unexpected denial: {reason}"),
    }
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let mut byte = [0];
        assert_ne!(stream.read(&mut byte).await.unwrap(), 0);
        bytes.push(byte[0]);
        if bytes.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8(bytes.clone()).unwrap();
    let length: usize = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap_or(0);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.unwrap();
    bytes.extend(body);
    bytes
}

#[tokio::test]
async fn sends_exactly_the_approved_request_once_and_returns_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = Root::new();
    let mut project = root.project(listener.local_addr().unwrap());
    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    let sendable = release(&mut project);
    let record = sendable.record_id().to_owned();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let wire = read_request(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Fixture: yes\r\n\r\nOK")
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
        wire
    });
    let response = send_http_outbound(
        &project,
        sendable,
        &HttpSendOptions::default(),
        &ScanCancellation::default(),
    )
    .await
    .unwrap();
    assert_eq!(response.record_id, record);
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"OK");
    assert!(
        response
            .headers
            .iter()
            .any(|(name, value)| name == "x-fixture" && value == "yes")
    );
    let wire = String::from_utf8(server.await.unwrap()).unwrap();
    assert!(
        wire.starts_with("POST /api/search?page=1 HTTP/1.1\r\n"),
        "{wire}"
    );
    assert!(
        wire.to_lowercase()
            .contains("content-type: application/json\r\n")
    );
    assert!(wire.ends_with(r#"{"query":"测试 10.20.30.40"}"#));
    assert_eq!(project.outbound_records().unwrap().len(), 1);
}

#[tokio::test]
async fn does_not_follow_redirects_or_retry_errors() {
    for status in [302, 503] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = Root::new();
        let mut project = root.project(listener.local_addr().unwrap());
        let sendable = release(&mut project);
        let location = other.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            stream.write_all(format!("HTTP/1.1 {status} Fixture\r\nLocation: http://{location}/other\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
            assert!(
                timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err()
            );
        });
        let response = send_http_outbound(
            &project,
            sendable,
            &HttpSendOptions::default(),
            &ScanCancellation::default(),
        )
        .await
        .unwrap();
        assert_eq!(response.status, status);
        server.await.unwrap();
        assert!(
            timeout(Duration::from_millis(50), other.accept())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn rejects_cancelled_stale_and_cross_project_capabilities_before_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = Root::new();
    let mut project = root.project(listener.local_addr().unwrap());
    let cancellation = ScanCancellation::default();
    cancellation.cancel();
    let sendable = release(&mut project);
    assert!(
        send_http_outbound(
            &project,
            sendable,
            &HttpSendOptions::default(),
            &cancellation
        )
        .await
        .is_err()
    );
    let sendable = release(&mut project);
    project
        .set_outbound_service_status("search", ServiceStatus::Disabled)
        .unwrap();
    assert!(
        send_http_outbound(
            &project,
            sendable,
            &HttpSendOptions::default(),
            &ScanCancellation::default()
        )
        .await
        .is_err()
    );
    project
        .set_outbound_service_status("search", ServiceStatus::Active)
        .unwrap();
    let sendable = release(&mut project);
    let other_root = Root::new();
    let other = other_root.project(listener.local_addr().unwrap());
    assert!(
        send_http_outbound(
            &other,
            sendable,
            &HttpSendOptions::default(),
            &ScanCancellation::default()
        )
        .await
        .is_err()
    );
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cancellation_and_timeout_close_inflight_connections() {
    for cancel in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = Root::new();
        let mut project = root.project(listener.local_addr().unwrap());
        let sendable = release(&mut project);
        let cancellation = ScanCancellation::default();
        let control = cancellation.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            if cancel {
                control.cancel();
            }
            let mut bytes = Vec::new();
            timeout(Duration::from_secs(2), stream.read_to_end(&mut bytes))
                .await
                .expect("sender left connection open")
                .unwrap();
        });
        let options = HttpSendOptions {
            timeout: Duration::from_millis(250),
            ..Default::default()
        };
        let error = send_http_outbound(&project, sendable, &options, &cancellation)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(if cancel { "cancelled" } else { "timeout" }),
            "{error}"
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn policy_revocation_interrupts_a_request_waiting_for_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = Root::new();
    let mut project = root.project(listener.local_addr().unwrap());
    let id = project.id().to_owned();
    let path = root.0.clone();
    let sendable = release(&mut project);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        Workspace::open(path)
            .unwrap()
            .open_project(&id)
            .unwrap()
            .set_outbound_service_status("search", ServiceStatus::Disabled)
            .unwrap();
        let mut bytes = Vec::new();
        timeout(Duration::from_secs(2), stream.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
    });
    assert!(
        send_http_outbound(
            &project,
            sendable,
            &HttpSendOptions::default(),
            &ScanCancellation::default()
        )
        .await
        .is_err()
    );
    server.await.unwrap();
}

#[tokio::test]
async fn rejects_untrusted_tls_without_sending_the_http_request() {
    use hudsucker::{
        rcgen::{CertificateParams, KeyPair},
        rustls::{
            ServerConfig,
            crypto::aws_lc_rs,
            pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
        },
    };
    use std::sync::Arc;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let root = Root::new();
    let mut project = root.project(addr);
    project
        .add_http_service(NewHttpService {
            name: "tls".into(),
            endpoint: format!("https://{addr}/"),
            locality: ServiceLocality::Local,
            purpose: OutboundPurpose::AssetSearch,
        })
        .unwrap();
    let preview = project
        .preview_http_outbound(HttpOutboundRequest {
            service: "tls".into(),
            purpose: OutboundPurpose::AssetSearch,
            method: "GET".into(),
            path: "search".into(),
            query: vec![],
            query_encodings: vec![],
            headers: vec![],
            body: String::new(),
            raw_targets: vec![],
            credential: None,
        })
        .unwrap();
    let HttpRelease::Sent(sendable) = project
        .release_http_outbound(preview, Approval::Approve("TLS fixture".into()))
        .unwrap()
    else {
        panic!("expected release")
    };
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        assert!(
            tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(stream)
                .await
                .is_err()
        );
    });
    assert!(
        send_http_outbound(
            &project,
            sendable,
            &HttpSendOptions::default(),
            &ScanCancellation::default()
        )
        .await
        .is_err()
    );
    server.await.unwrap();
}

#[tokio::test]
async fn interactsh_injects_original_session_only_on_the_approved_wire_request() {
    use tandem_project::{InteractshOperation, InteractshRequest};
    for operation in [
        InteractshOperation::Register,
        InteractshOperation::Poll,
        InteractshOperation::Deregister,
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = Root::new();
        let mut project = root.project(listener.local_addr().unwrap());
        project
            .add_http_service(NewHttpService {
                name: "oob".into(),
                endpoint: format!("http://{}/", listener.local_addr().unwrap()),
                locality: ServiceLocality::Local,
                purpose: OutboundPurpose::Oob,
            })
            .unwrap();
        let public_key = (operation == InteractshOperation::Register).then(||
            "LS0tLS1CRUdJTiBSU0EgUFVCTElDIEtFWS0tLS0tClptRnJaUzEwWlhOMExXdGxlUT09Ci0tLS0tRU5EIFJTQSBQVUJMSUMgS0VZLS0tLS0K".into()
        );
        let input = InteractshRequest {
            service: "oob".into(),
            operation,
            correlation_id: "a123456789abcdefghij".into(),
            secret: "original-unpredictable-session-secret".into(),
            public_key,
            authenticated: false,
        }
        .into_http()
        .unwrap();
        let (id, preview) = project.prepare_http_outbound(input.clone()).unwrap();
        assert!(!format!("{preview:?}").contains("original-unpredictable-session-secret"));
        let HttpRelease::Sent(sendable) = project
            .release_prepared_http_outbound(
                &id,
                input,
                Approval::Approve("reviewed operation".into()),
            )
            .unwrap()
        else {
            panic!("request denied")
        };
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let wire = String::from_utf8(read_request(&mut stream).await).unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await
                .unwrap();
            wire
        });
        send_http_outbound(
            &project,
            sendable,
            &HttpSendOptions::default(),
            &ScanCancellation::default(),
        )
        .await
        .unwrap();
        let wire = server.await.unwrap();
        assert!(!wire.to_ascii_lowercase().contains("authorization:"));
        assert!(!wire.contains("SECRET_"));
        match operation {
            InteractshOperation::Poll => assert!(wire.starts_with("GET /poll?id=a123456789abcdefghij&secret=original-unpredictable-session-secret HTTP/1.1\r\n")),
            _ => {
                let body: serde_json::Value = serde_json::from_str(wire.split_once("\r\n\r\n").unwrap().1).unwrap();
                assert_eq!(body["secret-key"], "original-unpredictable-session-secret");
                assert_eq!(body["correlation-id"], "a123456789abcdefghij");
            }
        }
        assert!(
            !format!("{:?}", project.outbound_records().unwrap())
                .contains("original-unpredictable-session-secret")
        );
        project.verify_audit().unwrap();
    }
}

#[tokio::test]
async fn rejects_oversized_content_length_and_chunked_bodies() {
    for response in [
        "HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = Root::new();
        let mut project = root.project(listener.local_addr().unwrap());
        let sendable = release(&mut project);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            stream.write_all(response.as_bytes()).await.unwrap();
            let mut bytes = Vec::new();
            let _ = timeout(Duration::from_secs(2), stream.read_to_end(&mut bytes)).await;
        });
        let options = HttpSendOptions {
            max_body_bytes: 4,
            ..Default::default()
        };
        let error = send_http_outbound(&project, sendable, &options, &ScanCancellation::default())
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("response body limit"), "{error}");
        server.await.unwrap();
    }
}
