use serde_json::{Value, json};
use std::{path::PathBuf, time::Duration};
use tandem_project::{
    Approval, NewHttpService, NewProject, OutboundPurpose, Project, ScanCancellation, Scenario,
    ServiceLocality, Workspace,
};
use tandem_proxy::{OobGateConfig, start_oob_gate};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

struct Root(PathBuf);
impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn setup(endpoint: std::net::SocketAddr) -> (Root, Project, Project) {
    let root = Root(std::env::temp_dir().join(format!(
            "oob-gate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
    let ws = Workspace::open(&root.0).unwrap();
    let mut project = ws
        .create_project(&NewProject {
            name: "oob".into(),
            scenario: Scenario::Pentest,
            outbound_level: None,
        })
        .unwrap();
    project
        .add_http_service(NewHttpService {
            name: "oob".into(),
            endpoint: format!("http://{endpoint}/"),
            locality: ServiceLocality::Local,
            purpose: OutboundPurpose::Oob,
        })
        .unwrap();
    let observer = ws.open_project(project.id()).unwrap();
    (root, project, observer)
}
async fn connect(addr: std::net::SocketAddr, token: &str) -> BufReader<TcpStream> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = json!({"token":token,"operation":"poll","correlation_id":"a123456789abcdefghij","secret":"unpredictable-session-secret"});
    stream
        .write_all(format!("{request}\n").as_bytes())
        .await
        .unwrap();
    BufReader::new(stream)
}
async fn pending(project: &Project) -> String {
    timeout(Duration::from_secs(5), async {
        loop {
            let rows = project.pending_http_outbound().unwrap();
            if let Some(row) = rows.first() {
                return row["id"].as_str().unwrap().into();
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap()
}
fn config(project: Project, stop: ScanCancellation) -> OobGateConfig {
    OobGateConfig {
        project,
        service: "oob".into(),
        run: "test-run".into(),
        token: "0123456789abcdef0123456789abcdef".into(),
        credential: None,
        cancellation: stop,
    }
}

#[tokio::test]
async fn sdk_request_waits_for_each_human_decision_before_any_connection() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_root, project, mut observer) = setup(target.local_addr().unwrap());
    let gate = start_oob_gate(config(project, ScanCancellation::default())).unwrap();
    let mut client = connect(gate.addr(), "0123456789abcdef0123456789abcdef").await;
    let id = pending(&observer).await;
    assert!(
        timeout(Duration::from_millis(80), target.accept())
            .await
            .is_err()
    );
    observer
        .decide_http_outbound(&id, Approval::Approve("reviewed".into()))
        .unwrap();
    let (mut socket, _) = timeout(Duration::from_secs(5), target.accept())
        .await
        .unwrap()
        .unwrap();
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        socket.read_exact(&mut b).await.unwrap();
        bytes.push(b[0]);
    }
    assert!(String::from_utf8(bytes).unwrap().starts_with(
        "GET /poll?id=a123456789abcdefghij&secret=unpredictable-session-secret HTTP/1.1"
    ));
    socket
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"data\":[]}",
        )
        .await
        .unwrap();
    let mut reply = String::new();
    timeout(Duration::from_secs(5), client.read_line(&mut reply))
        .await
        .unwrap()
        .unwrap();
    let reply: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(reply["status"], 200);
    assert_eq!(reply["body"], "{\"data\":[]}");
    assert_eq!(observer.outbound_records().unwrap().len(), 1);
    let mut again = connect(gate.addr(), "0123456789abcdef0123456789abcdef").await;
    let next = pending(&observer).await;
    assert_ne!(id, next);
    assert!(
        timeout(Duration::from_millis(80), target.accept())
            .await
            .is_err()
    );
    observer
        .decide_http_outbound(&next, Approval::Reject("declined".into()))
        .unwrap();
    let mut rejected = String::new();
    timeout(Duration::from_secs(5), again.read_line(&mut rejected))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&rejected).unwrap()["error"],
        "OOB request denied or unavailable"
    );
    assert!(
        timeout(Duration::from_millis(80), target.accept())
            .await
            .is_err()
    );
    gate.shutdown().await;
    assert!(observer.pending_http_outbound().unwrap().is_empty());
    observer.verify_audit().unwrap();
}

#[tokio::test]
async fn invalid_token_cancellation_and_client_disconnect_leave_no_live_approval() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_root, project, observer) = setup(target.local_addr().unwrap());
    let stop = ScanCancellation::default();
    let gate = start_oob_gate(config(project, stop.clone())).unwrap();
    let mut invalid = connect(gate.addr(), "wrong").await;
    let mut reply = String::new();
    timeout(Duration::from_secs(3), invalid.read_line(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(observer.pending_http_outbound().unwrap().is_empty());
    let client = connect(gate.addr(), "0123456789abcdef0123456789abcdef").await;
    pending(&observer).await;
    drop(client);
    timeout(Duration::from_secs(3), async {
        while !observer.pending_http_outbound().unwrap().is_empty() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let mut client = connect(gate.addr(), "0123456789abcdef0123456789abcdef").await;
    pending(&observer).await;
    stop.cancel();
    let mut reply = String::new();
    timeout(Duration::from_secs(3), client.read_line(&mut reply))
        .await
        .unwrap()
        .unwrap();
    gate.shutdown().await;
    assert!(observer.pending_http_outbound().unwrap().is_empty());
    assert!(observer.outbound_records().unwrap().is_empty());
    assert!(
        timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
}
