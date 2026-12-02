use std::{io::Write, net::SocketAddr, path::PathBuf, time::Duration};

use serde_json::{Value, json};
use tandem_project::{
    NewProject, NewRule, Operation, Operations, RuleEffect, Scenario, TargetKind, Workspace,
};
use tandem_proxy::{ScanGateConfig, start_scan_gate};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn pid_file(rate: &str) -> PathBuf {
    std::env::temp_dir().join(format!("tandem-syn-helper-{rate}.pid"))
}

fn helper(args: &[String]) {
    let value = |flag| {
        args.iter()
            .position(|arg| arg == flag)
            .map(|i| args[i + 1].as_str())
            .unwrap()
    };
    assert!(std::env::var_os("TANDEMSEC_SCAN_TOKEN").is_none());
    if value("--ports") == "18081" {
        std::fs::write(pid_file(value("--rate")), std::process::id().to_string()).unwrap();
        std::thread::sleep(Duration::from_secs(30));
    }
    println!("{}", json!({"ports": [18080]}));
}

async fn request(addr: SocketAddr, ports: &str, token: &str) -> BufReader<TcpStream> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let header = json!({"token":token,"operation":"active_scan","network":"syn","host":"127.0.0.1","port":0,"ports":ports,"rate":std::process::id()});
    stream
        .write_all(format!("{header}\n").as_bytes())
        .await
        .unwrap();
    BufReader::new(stream)
}

async fn run() {
    for (label, grant, ports, token, binary, expected) in [
        ("allowed", Operation::ActiveScan, "18080", TOKEN, true, true),
        ("passive", Operation::Passive, "18080", TOKEN, true, false),
        ("zero-port", Operation::ActiveScan, "0", TOKEN, true, false),
        (
            "reversed-range",
            Operation::ActiveScan,
            "90-80",
            TOKEN,
            true,
            false,
        ),
        (
            "injection",
            Operation::ActiveScan,
            "80;whoami",
            TOKEN,
            true,
            false,
        ),
        (
            "wrong-token",
            Operation::ActiveScan,
            "18080",
            "wrong",
            true,
            false,
        ),
        (
            "missing-executor",
            Operation::ActiveScan,
            "18080",
            TOKEN,
            false,
            false,
        ),
        (
            "unexpected-result",
            Operation::ActiveScan,
            "18082",
            TOKEN,
            true,
            false,
        ),
        ("stop", Operation::ActiveScan, "18081", TOKEN, true, true),
    ] {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("raw-gate-{label}-{}", std::process::id()));
        let workspace = Workspace::open(&dir).unwrap();
        let mut project = workspace
            .create_project(&NewProject {
                name: "raw probe".into(),
                scenario: Scenario::Pentest,
                outbound_level: None,
            })
            .unwrap();
        let mut rule = NewRule::new(RuleEffect::Allow, TargetKind::Host, "127.0.0.1");
        rule.operations = Operations::Only(vec![grant]);
        project.add_rule(rule).unwrap();
        let gate = start_scan_gate(ScanGateConfig {
            operation: tandem_project::Operation::ActiveScan,
            listener: std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
            project,
            tool: "dddd-next".into(),
            token: TOKEN.into(),
            raw_probe_binary: binary.then(|| std::env::current_exe().unwrap()),
        })
        .await
        .unwrap();
        let mut reader = request(gate.addr(), ports, token).await;
        if label == "stop" {
            let file = pid_file(&std::process::id().to_string());
            timeout(Duration::from_secs(5), async {
                while !file.exists() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("executor child did not start");
            let pid = std::fs::read_to_string(&file).unwrap();
            gate.shutdown().await;
            let mut bytes = Vec::new();
            timeout(Duration::from_secs(1), reader.read_to_end(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            timeout(Duration::from_secs(3), async {
                while process_exists(pid.trim()) {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("shutdown left the raw executor process alive");
            std::fs::remove_file(file).unwrap();
        } else {
            let mut line = String::new();
            timeout(Duration::from_secs(5), reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            let response: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(response["ok"], expected, "{label}: {response}");
            if expected {
                assert_eq!(response["ports"], json!([18080]));
            }
            gate.shutdown().await;
        }
        drop(reader);
        drop(workspace);
        std::fs::remove_dir_all(&dir).unwrap();
        println!("test raw_gate_{label} ... ok");
        std::io::stdout().flush().unwrap();
    }
    println!("test result: ok. 9 passed");
}

fn process_exists(pid: &str) -> bool {
    #[cfg(windows)]
    {
        let output = std::process::Command::new("tasklist.exe")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).contains(&format!("\"{pid}\""))
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("kill")
            .args(["-0", pid])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|arg| arg == "probe-syn") {
        helper(&args);
        return;
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(run());
}
