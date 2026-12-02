use std::{net::SocketAddr, path::PathBuf, time::Duration};
use tandem_project::{
    NewProject, NewRule, Operation, Operations, Project, RuleEffect, Scenario, TargetKind,
    Workspace,
};
use tandem_proxy::{ScanGateConfig, ScanGateHandle, start_scan_gate};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn fixture(name: &str, kind: TargetKind, value: &str, operation: Operation) -> (PathBuf, Project) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("scan-gate")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = Workspace::open(&dir).unwrap();
    let mut p = ws
        .create_project(&NewProject {
            name: "scan gateway test".into(),
            scenario: Scenario::Pentest,
            outbound_level: None,
        })
        .unwrap();
    let mut rule = NewRule::new(RuleEffect::Allow, kind, value);
    rule.operations = Operations::Only(vec![operation]);
    p.add_rule(rule).unwrap();
    (dir, p)
}

async fn gate(project: Project) -> ScanGateHandle {
    start_scan_gate(ScanGateConfig {
        operation: Operation::ActiveScan,
        listener: std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        project,
        tool: "dddd-next".into(),
        token: TOKEN.into(),
        raw_probe_binary: None,
    })
    .await
    .unwrap()
}

async fn request(
    addr: SocketAddr,
    token: &str,
    op: &str,
    network: &str,
    port: u16,
) -> (BufReader<TcpStream>, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let header = format!(
        "{{\"token\":\"{token}\",\"operation\":\"{op}\",\"network\":\"{network}\",\"host\":\"127.0.0.1\",\"port\":{port}}}\n"
    );
    stream.write_all(header.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    timeout(Duration::from_secs(2), reader.read_line(&mut response))
        .await
        .unwrap()
        .unwrap();
    (reader, response)
}

#[tokio::test]
async fn executes_authorized_icmp_and_records_the_target() {
    let (dir, p) = fixture("icmp", TargetKind::Host, "127.0.0.1", Operation::ActiveScan);
    let id = p.id().to_owned();
    let handle = gate(p).await;
    let (_, response) = request(handle.addr(), TOKEN, "active_scan", "icmp", 0).await;
    let result: serde_json::Value = serde_json::from_str(&response).unwrap();
    assert_eq!(result["ok"], true, "{response}");
    assert_eq!(
        result["alive"], true,
        "loopback must answer a real ping: {response}"
    );
    handle.shutdown().await;
    let p = Workspace::open(&dir).unwrap().open_project(&id).unwrap();
    assert!(matches!(
        p.verify_audit().unwrap(),
        tandem_project::AuditStatus::Intact { .. }
    ));
    let audit = std::fs::read_to_string(p.path().parent().unwrap().join("audit.jsonl")).unwrap();
    assert!(audit.contains("\"network\":\"icmp\""), "{audit}");
    assert!(!audit.contains(TOKEN));
}

#[tokio::test]
async fn icmp_requires_host_scope_and_its_own_operation_grant() {
    for (name, kind, value, operation, requested) in [
        (
            "icmp-url",
            TargetKind::UrlPrefix,
            "http://127.0.0.1/allowed",
            Operation::ActiveScan,
            "active_scan",
        ),
        (
            "icmp-exploit",
            TargetKind::Host,
            "127.0.0.1",
            Operation::ActiveScan,
            "exploit",
        ),
        (
            "icmp-passive",
            TargetKind::Host,
            "127.0.0.1",
            Operation::Passive,
            "active_scan",
        ),
    ] {
        let (_, p) = fixture(name, kind, value, operation);
        let handle = gate(p).await;
        let (_, response) = request(handle.addr(), TOKEN, requested, "icmp", 0).await;
        assert!(response.contains("\"ok\":false"), "{name}: {response}");
        handle.shutdown().await;
    }
}

#[tokio::test]
async fn forwards_authorized_tcp_and_audits_without_credentials() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    let (dir, p) = fixture("tcp", TargetKind::Host, "127.0.0.1", Operation::ActiveScan);
    let id = p.id().to_owned();
    let handle = gate(p).await;
    let (mut client, response) = request(handle.addr(), TOKEN, "active_scan", "tcp", port).await;
    assert!(response.contains("\"ok\":true"), "{response}");
    let (mut server, _) = timeout(Duration::from_secs(1), upstream.accept())
        .await
        .unwrap()
        .unwrap();
    client.get_mut().write_all(b"hello").await.unwrap();
    let mut buf = [0; 5];
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");
    server.write_all(b"world").await.unwrap();
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"world");
    drop(client);
    handle.shutdown().await;
    let p = Workspace::open(&dir).unwrap().open_project(&id).unwrap();
    assert!(matches!(
        p.verify_audit().unwrap(),
        tandem_project::AuditStatus::Intact { .. }
    ));
    let audit = std::fs::read_to_string(p.path().parent().unwrap().join("audit.jsonl")).unwrap();
    assert!(audit.contains("tool.connection"));
    assert!(!audit.contains(TOKEN));
}

#[tokio::test]
async fn active_scan_grant_does_not_authorize_exploit_connections() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_, p) = fixture("op", TargetKind::Host, "127.0.0.1", Operation::ActiveScan);
    let h = gate(p).await;
    let (_, response) = request(
        h.addr(),
        TOKEN,
        "exploit",
        "tcp",
        upstream.local_addr().unwrap().port(),
    )
    .await;
    assert!(response.contains("\"ok\":false"), "{response}");
    assert!(
        timeout(Duration::from_millis(100), upstream.accept())
            .await
            .is_err()
    );
    h.shutdown().await;
}

#[tokio::test]
async fn wrong_token_cannot_open_a_target_connection() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_, p) = fixture(
        "token",
        TargetKind::Host,
        "127.0.0.1",
        Operation::ActiveScan,
    );
    let h = gate(p).await;
    let (_, response) = request(
        h.addr(),
        "invalid",
        "active_scan",
        "tcp",
        upstream.local_addr().unwrap().port(),
    )
    .await;
    assert!(response.contains("\"ok\":false"), "{response}");
    assert!(
        timeout(Duration::from_millis(100), upstream.accept())
            .await
            .is_err()
    );
    h.shutdown().await;
}

#[tokio::test]
async fn url_prefix_permission_does_not_authorize_a_raw_socket() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_, p) = fixture(
        "path",
        TargetKind::UrlPrefix,
        "http://127.0.0.1/app",
        Operation::ActiveScan,
    );
    let h = gate(p).await;
    let (_, response) = request(
        h.addr(),
        TOKEN,
        "active_scan",
        "tcp",
        upstream.local_addr().unwrap().port(),
    )
    .await;
    assert!(response.contains("\"ok\":false"), "{response}");
    assert!(
        timeout(Duration::from_millis(100), upstream.accept())
            .await
            .is_err()
    );
    h.shutdown().await;
}

#[tokio::test]
async fn forwards_udp_datagrams_without_losing_message_boundaries() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (_, p) = fixture("udp", TargetKind::Host, "127.0.0.1", Operation::Exploit);
    let h = gate(p).await;
    let (mut client, response) = request(
        h.addr(),
        TOKEN,
        "exploit",
        "udp",
        upstream.local_addr().unwrap().port(),
    )
    .await;
    assert!(response.contains("\"ok\":true"), "{response}");
    client
        .get_mut()
        .write_all(b"\x00\x03one\x00\x03two")
        .await
        .unwrap();
    let mut buf = [0; 100];
    let (len, peer) = timeout(Duration::from_secs(1), upstream.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..len], b"one");
    let (len, _) = timeout(Duration::from_secs(1), upstream.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..len], b"two");
    upstream.send_to(b"reply", peer).await.unwrap();
    assert_eq!(client.read_u16().await.unwrap(), 5);
    client.read_exact(&mut buf[..5]).await.unwrap();
    assert_eq!(&buf[..5], b"reply");
    h.shutdown().await;
}

#[tokio::test]
async fn archive_and_scope_changes_are_checked_for_each_new_connection() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (dir, p) = fixture(
        "archive",
        TargetKind::Host,
        "127.0.0.1",
        Operation::ActiveScan,
    );
    let id = p.id().to_owned();
    let h = gate(p).await;
    let mut p = Workspace::open(&dir).unwrap().open_project(&id).unwrap();
    p.archive("test archive while scanning").unwrap();
    let (_, response) = request(
        h.addr(),
        TOKEN,
        "active_scan",
        "tcp",
        upstream.local_addr().unwrap().port(),
    )
    .await;
    assert!(response.contains("\"ok\":false"), "{response}");
    assert!(
        timeout(Duration::from_millis(100), upstream.accept())
            .await
            .is_err()
    );
    h.shutdown().await;
}

#[tokio::test]
async fn shutdown_closes_established_tunnels_not_only_the_listener() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_, p) = fixture(
        "shutdown",
        TargetKind::Host,
        "127.0.0.1",
        Operation::ActiveScan,
    );
    let h = gate(p).await;
    let (mut client, response) = request(
        h.addr(),
        TOKEN,
        "active_scan",
        "tcp",
        upstream.local_addr().unwrap().port(),
    )
    .await;
    assert!(response.contains("\"ok\":true"), "{response}");
    let (mut server, _) = upstream.accept().await.unwrap();
    h.shutdown().await;
    let mut byte = [0];
    assert_eq!(
        timeout(Duration::from_secs(1), client.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(
        timeout(Duration::from_secs(1), server.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}
