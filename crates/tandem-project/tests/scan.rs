//! Runs `Project::scan_tool` against stand-ins for nuclei, httpx and nmap:
//! this test executable copied under the tool's name. Started under such a
//! name it logs its arguments and the proxy-related environment it received
//! to `args.log`, prints `control.json`'s output and exits with its code.
//! That keeps the process boundary real on all three CI platforms without
//! shipping the scanners. Hence `harness = false`.

mod common;

use std::path::{Path, PathBuf};

use common::{TempRoot, new_project};
use serde_json::{Value, json};
use tandem_project::{
    Actor, ControlledScan, DdddScanOptions, Error, NewRule, Operation, Operations, Project,
    RuleEffect, ScanCancellation, ScanIsolation, ScanTool, Scenario, TargetKind, ToolScan,
};

const TOOLS: [&str; 10] = [
    "nuclei",
    "httpx",
    "nmap",
    "afrog",
    "naabu",
    "masscan",
    "subfinder",
    "kscan",
    "fscan",
    "dddd",
];
/// Variables that could route scanner traffic around the proxy or send
/// results elsewhere; the parent sets them so the test sees they are dropped.
const LEAKY_ENV: [&str; 4] = ["NO_PROXY", "HTTPS_PROXY", "ALL_PROXY", "PDCP_API_KEY"];
const REEXEC: &str = "TANDEM_SCAN_TEST_CHILD";
const PROXY: &str = "http://127.0.0.1:18898";

const NUCLEI_HIT: &str = r#"{"template-id":"exposed-panel","info":{"name":"Exposed Admin Panel","author":["pdteam"],"severity":"medium"},"type":"http","host":"127.0.0.1","port":"8080","scheme":"http","url":"http://127.0.0.1:8080","matched-at":"http://127.0.0.1:8080/admin","timestamp":"2026-11-28T10:00:00+08:00","matcher-status":true}"#;
const HTTPX_OK: &str = r#"{"timestamp":"2026-11-28T10:00:00+08:00","port":"8080","url":"http://127.0.0.1:8080","input":"http://127.0.0.1:8080","title":"Lab","scheme":"http","webserver":"nginx","method":"GET","host":"127.0.0.1","path":"/","status_code":200,"content_length":12,"failed":false}"#;
const AFROG_HIT: &str = r#"[{"isvul":true,"target":"http://127.0.0.1:8080","fulltarget":"http://127.0.0.1:8080/admin","pocinfo":{"id":"exposed-admin","infoname":"Exposed Admin Panel","infoauthor":"zan8in","infoseg":"medium","infodescription":"admin panel","inforeference":null},"pocresult":[]}]"#;
const NMAP_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap" xmloutputversion="1.05">
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="8080"><state state="open"/><service name="http" product="nginx"/></port></ports>
</host>
</nmaprun>
"#;

const FSCAN_HIT: &str = r#"{"scan_time":"2026-11-29T06:36:20Z","summary":{"total_hosts":1,"total_ports":1,"total_services":0,"total_vulns":0},"ports":[{"type":"PORT","target":"127.0.0.1","status":"open","details":{"port":8080}}]}"#;
const KSCAN_HIT: &str = r#"[{"IP":"127.0.0.1","Port":"8080","Service":"http","URL":"http://127.0.0.1:8080","ProductName":"nginx"}]"#;
const SUBFINDER_HIT: &str =
    r#"{"host":"api.shop.example.com","input":"shop.example.com","source":"crtsh"}"#;
const MASSCAN_HIT: &str = r#"[
{ "ip": "127.0.0.1", "timestamp": "1795687565", "ports": [ {"port": 8080, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 48} ] }
]"#;
const NAABU_HIT: &str = r#"{"ip":"127.0.0.1","timestamp":"2026-11-28T10:00:00Z","port":8080,"protocol":"tcp","tls":false,"name":"http","product":"nginx"}"#;

fn main() {
    let exe = std::env::current_exe().unwrap();
    let stem = exe.file_stem().unwrap().to_string_lossy().into_owned();
    if TOOLS.contains(&stem.as_str()) {
        fake_tool(&exe, &stem);
    }
    // The tests need these variables set in the process that runs the scans;
    // re-running under them avoids mutating this process's environment.
    if std::env::var_os(REEXEC).is_none() {
        let mut child = std::process::Command::new(&exe);
        child.env(REEXEC, "1");
        for key in LEAKY_ENV {
            child.env(key, "leak");
        }
        let status = child.status().unwrap();
        std::process::exit(status.code().unwrap_or(1));
    }
    let tests: [(&str, fn()); 26] = [
        (
            "controlled_dddd_uses_isolation_executor",
            controlled_dddd_uses_isolation_executor,
        ),
        (
            "controlled_dddd_never_falls_back_after_isolation_failure",
            controlled_dddd_never_falls_back_after_isolation_failure,
        ),
        (
            "controlled_dddd_isolated_options_require_poc",
            controlled_dddd_isolated_options_require_poc,
        ),
        (
            "controlled_dddd_requires_isolation_before_launch",
            controlled_dddd_requires_isolation_before_launch,
        ),
        (
            "controlled_dddd_enables_native_modules",
            controlled_dddd_enables_native_modules,
        ),
        (
            "controlled_dddd_requires_exploit_permission",
            controlled_dddd_requires_exploit_permission,
        ),
        (
            "controlled_dddd_cancels_and_cleans",
            controlled_dddd_cancels_and_cleans,
        ),
        (
            "controlled_dddd_refuses_invalid_configuration",
            controlled_dddd_refuses_invalid_configuration,
        ),
        (
            "controlled_dddd_precancel_never_launches",
            controlled_dddd_precancel_never_launches,
        ),
        (
            "dddd_next_reads_isolated_jsonl_and_cleans_workdir",
            dddd_next_reads_isolated_jsonl_and_cleans_workdir,
        ),
        (
            "dddd_next_refuses_unsafe_inputs_before_launch",
            dddd_next_refuses_unsafe_inputs_before_launch,
        ),
        (
            "dddd_next_failure_or_corrupt_output_never_partially_imports",
            dddd_next_failure_or_corrupt_output_never_partially_imports,
        ),
        (
            "dddd_next_scope_refusals_are_audited_without_launch",
            dddd_next_scope_refusals_are_audited_without_launch,
        ),
        (
            "nuclei_runs_through_the_proxy_and_imports_results",
            nuclei_runs_through_the_proxy_and_imports_results,
        ),
        ("httpx_runs_through_the_proxy", httpx_runs_through_the_proxy),
        (
            "nmap_scans_in_scope_addresses_only",
            nmap_scans_in_scope_addresses_only,
        ),
        (
            "out_of_scope_targets_never_start_the_tool",
            out_of_scope_targets_never_start_the_tool,
        ),
        (
            "passive_grants_do_not_cover_scanning",
            passive_grants_do_not_cover_scanning,
        ),
        (
            "bad_inputs_are_refused_before_running",
            bad_inputs_are_refused_before_running,
        ),
        ("failed_runs_store_nothing", failed_runs_store_nothing),
        (
            "afrog_runs_through_the_proxy_and_imports_results",
            afrog_runs_through_the_proxy_and_imports_results,
        ),
        (
            "naabu_scans_in_scope_addresses_only",
            naabu_scans_in_scope_addresses_only,
        ),
        (
            "masscan_scans_in_scope_addresses_only",
            masscan_scans_in_scope_addresses_only,
        ),
        (
            "subfinder_enumerates_in_scope_domains",
            subfinder_enumerates_in_scope_domains,
        ),
        (
            "kscan_fingerprints_in_scope_targets",
            kscan_fingerprints_in_scope_targets,
        ),
        ("fscan_scans_in_scope_targets", fscan_scans_in_scope_targets),
    ];
    for (name, test) in tests {
        test();
        println!("test {name} ... ok");
    }
    println!("test result: ok. {} passed", tests.len());
}

fn fake_tool(exe: &Path, stem: &str) -> ! {
    let dir = exe.parent().unwrap();
    let control: Value =
        serde_json::from_slice(&std::fs::read(dir.join("control.json")).unwrap()).unwrap();
    let env: Vec<&str> = LEAKY_ENV
        .into_iter()
        .filter(|key| std::env::var_os(key).is_some())
        .collect();
    let log = json!({
        "args": std::env::args().skip(1).collect::<Vec<_>>(),
        "env": env,
        "cwd": std::env::current_dir().unwrap(),
        "gate": std::env::var("TANDEMSEC_SCAN_GATE").ok(),
        "has_gate_token": std::env::var("TANDEMSEC_SCAN_TOKEN").is_ok(),
    });
    std::fs::write(dir.join("args.log"), log.to_string()).unwrap();
    if let Some(ms) = control["sleep_ms"].as_u64() {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
    // afrog writes results to the file after its -json flag, not to stdout, so
    // its output goes only there and tests see the file is what is read back.
    // (httpx also has a -json flag, but it is a boolean with no path.)
    if stem == "dddd" {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let dir = std::env::current_dir()
            .unwrap()
            .join("output")
            .join("2026-12-01_120000");
        std::fs::create_dir_all(&dir).unwrap();
        if !control["missing"].as_bool().unwrap_or(false) {
            std::fs::write(
                dir.join(flag(&args, "-o")),
                control["stdout"].as_str().unwrap_or(""),
            )
            .unwrap();
        }
        print!("dddd-next banner, not JSON");
    } else if stem == "afrog" || stem == "kscan" || stem == "fscan" {
        // These write JSON to the file after their output flag.
        let args: Vec<String> = std::env::args().collect();
        let flag = match stem {
            "afrog" => "-json",
            "fscan" => "-o",
            _ => "-oJ",
        };
        let at = args.iter().position(|a| a == flag).expect("output flag");
        std::fs::write(&args[at + 1], control["stdout"].as_str().unwrap_or("")).unwrap();
    } else {
        print!("{}", control["stdout"].as_str().unwrap_or(""));
    }
    eprint!("{}", control["stderr"].as_str().unwrap_or(""));
    std::process::exit(control["exit"].as_i64().unwrap_or(0) as i32);
}

/// Copies this executable to `<root>/<case>/<tool>[.exe]` with its canned output.
fn install(root: &TempRoot, case: &str, tool: &str, stdout: &str, exit: i32) -> PathBuf {
    let dir = root.path().join(case);
    std::fs::create_dir_all(&dir).unwrap();
    let binary = dir
        .join(tool)
        .with_extension(std::env::consts::EXE_EXTENSION);
    std::fs::copy(std::env::current_exe().unwrap(), &binary).unwrap();
    let control = json!({ "stdout": stdout, "stderr": "template error: boom", "exit": exit });
    std::fs::write(dir.join("control.json"), control.to_string()).unwrap();
    binary
}

fn ran(binary: &Path) -> Option<Value> {
    let log = std::fs::read(binary.with_file_name("args.log")).ok()?;
    Some(serde_json::from_slice(&log).unwrap())
}

fn args(log: &Value) -> Vec<String> {
    log["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap().to_owned())
        .collect()
}

/// The value after `flag`, asserting the flag is present.
fn flag(args: &[String], name: &str) -> String {
    let at = args
        .iter()
        .position(|a| a == name)
        .unwrap_or_else(|| panic!("{name} missing from {args:?}"));
    args[at + 1].clone()
}

fn events(p: &Project) -> Vec<Value> {
    std::fs::read_to_string(p.path().parent().unwrap().join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn project_domain(root: &TempRoot, domain: &str, operations: Operations) -> Project {
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let mut rule = NewRule::new(RuleEffect::Allow, TargetKind::Domain, domain);
    rule.operations = operations;
    p.add_rule(rule).unwrap();
    p
}

fn project(root: &TempRoot, operations: Operations) -> Project {
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let mut rule = NewRule::new(RuleEffect::Allow, TargetKind::Host, "127.0.0.1");
    rule.operations = operations;
    p.add_rule(rule).unwrap();
    p
}

fn scan(tool: ScanTool, binary: PathBuf, targets: &[&str]) -> ToolScan {
    ToolScan {
        tool,
        binary,
        targets: targets.iter().map(|t| (*t).to_owned()).collect(),
        proxy: Some(PROXY.to_owned()),
        templates: Vec::new(),
        ports: None,
    }
}

const GATE_TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn controlled(options: DdddScanOptions, cancel: ScanCancellation) -> ControlledScan {
    ControlledScan::new(
        "127.0.0.1:18897".parse().unwrap(),
        GATE_TOKEN.into(),
        options,
        cancel,
    )
    .unwrap()
}

fn controlled_dddd_enables_native_modules() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::All);
    let binary = install(&root, "controlled dddd", "dddd", DDDD_FP, 0);
    let mut job = scan(ScanTool::DdddNext, binary.clone(), &["127.0.0.1"]);
    job.ports = Some("8080,8443-8444".into());
    job.templates = vec![binary.parent().unwrap().to_owned()];
    let control = controlled(DdddScanOptions::default(), ScanCancellation::default());
    assert_eq!(
        p.scan_tool_controlled(&job, &control)
            .unwrap()
            .observations
            .len(),
        1
    );
    let log = ran(&binary).unwrap();
    let args = args(&log);
    for forbidden in ["-no-poc", "-no-brute", "-no-host-bind"] {
        assert!(!args.iter().any(|a| a == forbidden), "{args:?}");
    }
    assert_eq!(flag(&args, "-st"), "tcp");
    assert_eq!(flag(&args, "-p"), "8080,8443-8444");
    assert!(args.contains(&"-nuclei-template".into()));
    assert!(
        args.contains(&"-full".into()),
        "explicit template selection must not be silently filtered by fingerprint mappings"
    );
    assert_eq!(log["gate"], "127.0.0.1:18897");
    assert_eq!(log["has_gate_token"], true);
    assert_eq!(log["env"], json!([]));
    assert!(!Path::new(log["cwd"].as_str().unwrap()).exists());
    assert!(
        !std::fs::read_to_string(p.path().parent().unwrap().join("audit.jsonl"))
            .unwrap()
            .contains(GATE_TOKEN)
    );
}

fn controlled_dddd_requires_exploit_permission() {
    // Turning off web POCs must leave weak credential checks available.
    let root = TempRoot::new();
    let mut p = project(&root, Operations::All);
    let binary = install(&root, "brute without web pocs", "dddd", DDDD_FP, 0);
    let job = scan(ScanTool::DdddNext, binary.clone(), &["127.0.0.1"]);
    let control = controlled(
        DdddScanOptions {
            poc: false,
            ..DdddScanOptions::default()
        },
        ScanCancellation::default(),
    );
    p.scan_tool_controlled(&job, &control).unwrap();
    let arguments = args(&ran(&binary).unwrap());
    assert!(arguments.contains(&"-no-web-poc".into()), "{arguments:?}");
    assert!(!arguments.contains(&"-no-poc".into()), "{arguments:?}");
    assert!(!arguments.contains(&"-no-brute".into()), "{arguments:?}");
    let root = TempRoot::new();
    let mut p = project(&root, Operations::Only(vec![Operation::ActiveScan]));
    let binary = install(&root, "requires exploit", "dddd", DDDD_FP, 0);
    let job = scan(ScanTool::DdddNext, binary.clone(), &["127.0.0.1"]);
    let control = controlled(DdddScanOptions::default(), ScanCancellation::default());
    assert!(matches!(
        p.scan_tool_controlled(&job, &control),
        Err(Error::OutOfScope { .. })
    ));
    assert!(ran(&binary).is_none());
    assert!(
        events(&p)
            .iter()
            .any(|e| e["event"] == "tool.denied" && e["data"]["operation"] == "exploit")
    );
}

fn controlled_dddd_cancels_and_cleans() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::All);
    let binary = install(&root, "cancel controlled", "dddd", DDDD_FP, 0);
    let mut value: Value =
        serde_json::from_slice(&std::fs::read(binary.with_file_name("control.json")).unwrap())
            .unwrap();
    value["sleep_ms"] = json!(30000);
    std::fs::write(binary.with_file_name("control.json"), value.to_string()).unwrap();
    let cancel = ScanCancellation::default();
    let signal = cancel.clone();
    let log = binary.with_file_name("args.log");
    let stopper = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !log.exists() && start.elapsed() < std::time::Duration::from_secs(3) {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(log.exists(), "scanner did not start");
        signal.cancel();
    });
    let start = std::time::Instant::now();
    let control = controlled(DdddScanOptions::default(), cancel);
    let job = scan(ScanTool::DdddNext, binary.clone(), &["127.0.0.1"]);
    assert!(p.scan_tool_controlled(&job, &control).is_err());
    stopper.join().unwrap();
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
    assert!(p.observations().unwrap().is_empty());
    assert!(!Path::new(ran(&binary).unwrap()["cwd"].as_str().unwrap()).exists());
    assert!(events(&p).iter().any(|e| e["event"] == "tool.stopped"));
}

fn controlled_dddd_refuses_invalid_configuration() {
    for value in [
        json!({"args":["-proxy", "outside"]}),
        json!({"scan_type":"connect;bad"}),
        json!({"poc":"true"}),
        json!({"concurrency":0}),
        json!({"oob_service":""}),
        json!({"oob_service":"fixture", "poc":false}),
        json!({"oob_service":true}),
    ] {
        assert!(DdddScanOptions::from_json(&value).is_err(), "{value}");
    }
    assert!(
        ControlledScan::new(
            "192.0.2.1:18897".parse().unwrap(),
            GATE_TOKEN.into(),
            DdddScanOptions::default(),
            ScanCancellation::default()
        )
        .is_err()
    );
    assert!(
        ControlledScan::new(
            "127.0.0.1:18897".parse().unwrap(),
            "short".into(),
            DdddScanOptions::default(),
            ScanCancellation::default()
        )
        .is_err()
    );
    let root = TempRoot::new();
    let mut p = project(&root, Operations::All);
    let binary = install(&root, "invalid controlled", "dddd", "", 0);
    let oob = controlled(
        DdddScanOptions::from_json(&json!({"oob_service":"fixture"})).unwrap(),
        ScanCancellation::default(),
    );
    assert!(
        p.scan_tool_controlled(
            &scan(ScanTool::DdddNext, binary.clone(), &["127.0.0.1"]),
            &oob
        )
        .is_err(),
        "OOB configuration without a runtime approval gate must not launch"
    );
    for ports in ["0", "8443-80", "80;bad"] {
        let mut job = scan(ScanTool::DdddNext, binary.clone(), &["127.0.0.1"]);
        job.ports = Some(ports.into());
        assert!(
            p.scan_tool_controlled(
                &job,
                &controlled(DdddScanOptions::default(), ScanCancellation::default())
            )
            .is_err()
        );
    }
    assert!(ran(&binary).is_none());
}

struct TestIsolation {
    calls: std::sync::atomic::AtomicUsize,
    reject: bool,
}

impl ScanIsolation for TestIsolation {
    fn output(
        &self,
        command: &mut std::process::Command,
        _: &ScanCancellation,
    ) -> std::io::Result<std::process::Output> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.reject {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "isolation unavailable",
            ));
        }
        command.output()
    }
}

fn controlled_dddd_uses_isolation_executor() {
    for key in ["headless", "code"] {
        let root = TempRoot::new();
        let mut p = project(&root, Operations::All);
        let binary = install(&root, "isolated dddd", "dddd", DDDD_FP, 0);
        let job = scan(ScanTool::DdddNext, binary.clone(), &["127.0.0.1"]);
        let executor = std::sync::Arc::new(TestIsolation {
            calls: 0.into(),
            reject: false,
        });
        let options = DdddScanOptions::from_json(&json!({key:true})).unwrap();
        let control =
            controlled(options, ScanCancellation::default()).with_isolation(executor.clone());
        assert_eq!(
            p.scan_tool_controlled(&job, &control)
                .unwrap()
                .observations
                .len(),
            1
        );
        assert_eq!(executor.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let arguments = args(&ran(&binary).unwrap());
        assert!(arguments.contains(&format!("-{key}")), "{arguments:?}");
        assert!(
            events(&p)
                .iter()
                .any(|e| e["event"] == "tool.ran" && e["data"]["options"][key] == true)
        );
        assert!(!Path::new(ran(&binary).unwrap()["cwd"].as_str().unwrap()).exists());
    }
}

fn controlled_dddd_never_falls_back_after_isolation_failure() {
    for (permission, precancel, expected_calls) in [
        (Operations::All, false, 1),
        (Operations::Only(vec![Operation::ActiveScan]), false, 0),
        (Operations::All, true, 0),
    ] {
        let root = TempRoot::new();
        let mut p = project(&root, permission);
        let binary = install(&root, "denied isolated dddd", "dddd", DDDD_FP, 0);
        let job = scan(ScanTool::DdddNext, binary.clone(), &["127.0.0.1"]);
        let executor = std::sync::Arc::new(TestIsolation {
            calls: 0.into(),
            reject: true,
        });
        let cancel = ScanCancellation::default();
        if precancel {
            cancel.cancel();
        }
        let options = DdddScanOptions::from_json(&json!({"code":true})).unwrap();
        let control = controlled(options, cancel).with_isolation(executor.clone());
        assert!(p.scan_tool_controlled(&job, &control).is_err());
        assert_eq!(
            executor.calls.load(std::sync::atomic::Ordering::SeqCst),
            expected_calls
        );
        assert!(ran(&binary).is_none());
        assert!(p.observations().unwrap().is_empty());
    }
}

fn controlled_dddd_isolated_options_require_poc() {
    for key in ["headless", "code"] {
        let options = DdddScanOptions::from_json(&json!({key:true, "brute":false})).unwrap();
        assert_eq!(options.operation(), Operation::Exploit);
        for value in [json!({key:true, "poc":false}), json!({key:"true"})] {
            assert!(DdddScanOptions::from_json(&value).is_err(), "{value}");
        }
    }
    DdddScanOptions::from_json(&json!({"headless":false,"code":false,"poc":false})).unwrap();
}

fn controlled_dddd_requires_isolation_before_launch() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::All);
    let binary = install(&root, "requires isolation", "dddd", DDDD_FP, 0);
    let job = scan(ScanTool::DdddNext, binary.clone(), &["127.0.0.1"]);
    for key in ["headless", "code"] {
        let options = DdddScanOptions::from_json(&json!({key:true})).unwrap();
        let err = p
            .scan_tool_controlled(&job, &controlled(options, ScanCancellation::default()))
            .unwrap_err();
        assert!(err.to_string().contains("isolation"), "{err}");
        assert!(
            ran(&binary).is_none(),
            "uncontained scanner must never launch"
        );
        assert!(p.observations().unwrap().is_empty());
    }
}

fn controlled_dddd_precancel_never_launches() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::All);
    let binary = install(&root, "precancel controlled", "dddd", DDDD_FP, 0);
    let cancel = ScanCancellation::default();
    cancel.cancel();
    let job = scan(ScanTool::DdddNext, binary.clone(), &["127.0.0.1"]);
    assert!(
        p.scan_tool_controlled(&job, &controlled(DdddScanOptions::default(), cancel))
            .is_err()
    );
    assert!(ran(&binary).is_none());
}

const DDDD_FP: &str = r#"{"kind":"fingerprint","timestamp":"2026-11-30T12:00:00Z","target":"http://127.0.0.1:8080/","fingerprint":{"Name":"nginx","Target":"http://127.0.0.1:8080/","Source":"finger","Confidence":90,"Evidence":"Server: nginx"}}"#;

fn dddd_next_reads_isolated_jsonl_and_cleans_workdir() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::All);
    let binary = install(&root, "dddd with spaces", "dddd", DDDD_FP, 0);
    let job = scan(
        ScanTool::DdddNext,
        binary.clone(),
        &["http://127.0.0.1:8080/", "https://127.0.0.1:8443/app"],
    );
    let imported = p.scan_tool(&job).unwrap();
    assert_eq!(imported.observations.len(), 1);
    let observations = p.observations().unwrap();
    assert_eq!(observations[0].origin, Actor::Tool);
    assert_eq!(observations[0].origin_detail.as_deref(), Some("dddd-next"));
    assert!(!observations[0].trusted);
    let log = ran(&binary).unwrap();
    let args = args(&log);
    for required in [
        "-no-poc",
        "-no-brute",
        "-no-interactsh",
        "-no-host-bind",
        "-no-subfinder",
        "-no-subdomain-brute",
        "-no-fallback-scheme",
    ] {
        assert!(args.iter().any(|a| a == required), "{required}: {args:?}");
    }
    assert_eq!(flag(&args, "-ot"), "json");
    assert_eq!(flag(&args, "-o"), "result.jsonl");
    assert_eq!(flag(&args, "-ho"), "");
    assert_eq!(flag(&args, "-proxy"), PROXY);
    assert_eq!(args.iter().filter(|a| a.as_str() == "-t").count(), 2);
    assert!(args.contains(&"https://127.0.0.1:8443/app".to_owned()));
    assert!(
        !args
            .iter()
            .any(|a| matches!(a.as_str(), "-config" | "-full" | "-sd" | "-a" | "-pt")),
        "{args:?}"
    );
    assert_eq!(log["env"], json!([]));
    assert!(!Path::new(log["cwd"].as_str().unwrap()).exists());
    assert!(!binary.parent().unwrap().join("output").exists());
    let event = events(&p)
        .into_iter()
        .find(|e| e["event"] == "tool.ran")
        .unwrap();
    assert_eq!(event["data"]["tool"], "dddd-next");
    assert_eq!(event["data"]["proxy"], PROXY);
}

fn dddd_next_refuses_unsafe_inputs_before_launch() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::All);
    let binary = install(&root, "dddd", "dddd", "", 0);
    for target in [
        "127.0.0.1",
        "127.0.0.1:8080",
        "192.0.2.0/24",
        "example.com",
        "fofa:title=lab",
        "targets.txt",
        "-full",
        "file:///etc/passwd",
        "http://127.0.0.1/,http://outside.test/",
        "http://127.0.0.1/ -full",
    ] {
        let err = p
            .scan_tool(&scan(ScanTool::DdddNext, binary.clone(), &[target]))
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidValue { .. }),
            "{target}: {err:?}"
        );
    }
    let base = scan(ScanTool::DdddNext, binary.clone(), &["http://127.0.0.1/"]);
    for proxy in [
        None,
        Some("http://outside.test:8080"),
        Some("socks5://127.0.0.1:8080"),
    ] {
        let mut job = base.clone();
        job.proxy = proxy.map(str::to_owned);
        assert!(matches!(p.scan_tool(&job), Err(Error::InvalidValue { .. })));
    }
    let mut templates = base.clone();
    templates.templates = vec![binary.clone()];
    assert!(matches!(
        p.scan_tool(&templates),
        Err(Error::InvalidValue { .. })
    ));
    let mut ports = base;
    ports.ports = Some("80".to_owned());
    assert!(matches!(
        p.scan_tool(&ports),
        Err(Error::InvalidValue { .. })
    ));
    assert!(ran(&binary).is_none());
}

fn dddd_next_failure_or_corrupt_output_never_partially_imports() {
    for (case, output, exit) in [
        ("failed", DDDD_FP.to_owned(), 2),
        ("corrupt", format!("{DDDD_FP}\nnot json"), 0),
        ("missing", String::new(), 0),
        ("empty", String::new(), 0),
    ] {
        let root = TempRoot::new();
        let mut p = project(&root, Operations::All);
        let binary = install(&root, case, "dddd", &output, exit);
        if case == "missing" {
            let control = binary.with_file_name("control.json");
            let mut value: Value =
                serde_json::from_slice(&std::fs::read(&control).unwrap()).unwrap();
            value["missing"] = json!(true);
            std::fs::write(control, value.to_string()).unwrap();
        }
        let result = p.scan_tool(&scan(
            ScanTool::DdddNext,
            binary.clone(),
            &["http://127.0.0.1:8080/"],
        ));
        if case == "empty" {
            assert!(result.unwrap().observations.is_empty());
        } else {
            let err = result.unwrap_err();
            if exit != 0 {
                assert!(
                    matches!(
                        err,
                        Error::ToolFailed {
                            tool: "dddd-next",
                            ..
                        }
                    ),
                    "{err:?}"
                );
            }
        }
        assert!(p.observations().unwrap().is_empty());
        let log = ran(&binary).unwrap();
        assert!(!Path::new(log["cwd"].as_str().unwrap()).exists(), "{case}");
        assert!(events(&p).iter().any(|e| e["event"] == "tool.ran"));
    }
}

fn dddd_next_scope_refusals_are_audited_without_launch() {
    for operations in [Operations::All, Operations::Only(vec![Operation::Passive])] {
        let root = TempRoot::new();
        let mut p = project(&root, operations.clone());
        let binary = install(&root, "dddd", "dddd", "", 0);
        let targets = if operations == Operations::All {
            vec!["http://127.0.0.1/", "http://127.0.0.2/"]
        } else {
            vec!["http://127.0.0.1/"]
        };
        assert!(matches!(
            p.scan_tool(&scan(ScanTool::DdddNext, binary.clone(), &targets)),
            Err(Error::OutOfScope { .. })
        ));
        assert!(ran(&binary).is_none());
        assert!(events(&p).iter().any(|e| e["event"] == "tool.denied"));
        assert!(events(&p).iter().all(|e| e["event"] != "tool.ran"));
    }
}

fn nuclei_runs_through_the_proxy_and_imports_results() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::All);
    let templates = root.path().join("templates");
    std::fs::create_dir_all(&templates).unwrap();
    let binary = install(&root, "nuclei", "nuclei", &format!("{NUCLEI_HIT}\n"), 0);
    let mut job = scan(
        ScanTool::Nuclei,
        binary.clone(),
        &["http://127.0.0.1:8080/"],
    );
    job.templates = vec![templates.clone()];

    let imported = p.scan_tool(&job).unwrap();
    assert_eq!(imported.observations.len(), 1);
    let obs = &p.observations().unwrap()[0];
    assert_eq!(obs.origin, Actor::Tool);
    assert_eq!(obs.origin_detail.as_deref(), Some("nuclei"));
    assert!(!obs.trusted);

    let log = ran(&binary).expect("nuclei ran");
    let args = args(&log);
    assert_eq!(flag(&args, "-u"), "http://127.0.0.1:8080/");
    assert_eq!(flag(&args, "-proxy"), PROXY);
    // HTTP templates only: other protocols would not go through the proxy.
    assert_eq!(flag(&args, "-type"), "http");
    assert_eq!(
        PathBuf::from(flag(&args, "-t")),
        std::path::absolute(&templates).unwrap()
    );
    for required in [
        "-jsonl",
        "-no-interactsh",
        "-disable-update-check",
        "-no-color",
    ] {
        assert!(args.iter().any(|a| a == required), "{required} in {args:?}");
    }
    // A user config could re-enable what the arguments turn off.
    let config = PathBuf::from(flag(&args, "-config"));
    assert!(!config.exists(), "the empty config is cleaned up");
    assert_eq!(log["env"], json!([]), "proxy bypass variables are dropped");

    let ran = events(&p)
        .into_iter()
        .find(|e| e["event"] == "tool.ran")
        .expect("tool.ran audited");
    assert_eq!(ran["data"]["tool"], "nuclei");
    assert_eq!(ran["data"]["targets"], json!(["http://127.0.0.1:8080/"]));
    assert_eq!(ran["data"]["proxy"], PROXY);
    assert_eq!(ran["data"]["exit_code"], 0);
}

fn httpx_runs_through_the_proxy() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::Only(vec![Operation::ActiveScan]));
    let binary = install(&root, "httpx", "httpx", &format!("{HTTPX_OK}\n"), 0);
    let job = scan(
        ScanTool::Httpx,
        binary.clone(),
        &["http://127.0.0.1:8080", "https://127.0.0.1:8443/app"],
    );

    let imported = p.scan_tool(&job).unwrap();
    assert_eq!(imported.observations.len(), 1);
    assert_eq!(
        p.observations().unwrap()[0].origin_detail.as_deref(),
        Some("httpx")
    );
    let log = ran(&binary).expect("httpx ran");
    let args = args(&log);
    assert_eq!(flag(&args, "-proxy"), PROXY);
    let targets: Vec<&str> = args
        .iter()
        .enumerate()
        .filter(|(i, _)| *i > 0 && args[i - 1] == "-u")
        .map(|(_, a)| a.as_str())
        .collect();
    assert_eq!(
        targets,
        vec!["http://127.0.0.1:8080", "https://127.0.0.1:8443/app"]
    );
    for required in [
        "-json",
        "-disable-update-check",
        "-no-color",
        "-no-fallback-scheme",
    ] {
        assert!(args.iter().any(|a| a == required), "{required} in {args:?}");
    }
    assert!(flag(&args, "-config").ends_with(".yaml"));
    assert_eq!(log["env"], json!([]));
}

fn nmap_scans_in_scope_addresses_only() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::Only(vec![Operation::ActiveScan]));
    let binary = install(&root, "nmap", "nmap", NMAP_XML, 0);
    let mut job = scan(ScanTool::Nmap, binary.clone(), &["127.0.0.1"]);
    // nmap does not speak HTTP proxies; the address check is its whole guard.
    job.proxy = None;
    job.ports = Some("80,443,8000-8100".into());

    let imported = p.scan_tool(&job).unwrap();
    assert_eq!(imported.observations.len(), 1);
    let args = args(&ran(&binary).expect("nmap ran"));
    assert_eq!(flag(&args, "-p"), "80,443,8000-8100");
    assert_eq!(flag(&args, "-oX"), "-");
    // -n: no DNS lookups, so nothing leaves for a resolver either.
    assert!(args.iter().any(|a| a == "-n"), "{args:?}");
    assert_eq!(args.last().unwrap(), "127.0.0.1");

    // A host name would be resolved by nmap itself, to addresses never checked.
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.add_rule(NewRule::new(
        RuleEffect::Allow,
        TargetKind::Domain,
        "shop.example.com",
    ))
    .unwrap();
    let binary = install(&root, "nmap", "nmap", NMAP_XML, 0);
    let mut job = scan(ScanTool::Nmap, binary.clone(), &["shop.example.com"]);
    job.proxy = None;
    let err = p.scan_tool(&job).unwrap_err();
    assert!(
        matches!(
            &err,
            Error::InvalidValue {
                field: "nmap target",
                ..
            }
        ),
        "{err:?}"
    );
    assert!(ran(&binary).is_none());
}

fn afrog_runs_through_the_proxy_and_imports_results() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::All);
    // afrog writes JSON to a file; the stand-in reads -json and writes there.
    let binary = install(&root, "afrog", "afrog", AFROG_HIT, 0);
    let job = scan(ScanTool::Afrog, binary.clone(), &["http://127.0.0.1:8080/"]);

    let imported = p.scan_tool(&job).unwrap();
    assert_eq!(imported.observations.len(), 1);
    let obs = &p.observations().unwrap()[0];
    assert_eq!(obs.origin, Actor::Tool);
    assert_eq!(obs.origin_detail.as_deref(), Some("afrog"));
    assert!(!obs.trusted);
    assert_eq!(obs.title, "Exposed Admin Panel");

    let log = ran(&binary).expect("afrog ran");
    let args = args(&log);
    // afrog takes its target with -t, not -u.
    assert_eq!(flag(&args, "-t"), "http://127.0.0.1:8080/");
    assert_eq!(flag(&args, "-proxy"), PROXY);
    // -json <file>: results go to a file we read back.
    let out = PathBuf::from(flag(&args, "-json"));
    assert!(!out.exists(), "the output file is cleaned up");
    for required in ["-silent", "-doh", "-disable-update-check"] {
        assert!(args.iter().any(|a| a == required), "{required} in {args:?}");
    }
    // afrog has no -no-color flag and would reject it.
    assert!(!args.iter().any(|a| a == "-no-color"), "{args:?}");
    // A user config could re-enable OOB callbacks or another proxy.
    let config = PathBuf::from(flag(&args, "-config"));
    assert!(!config.exists(), "the empty config is cleaned up");
    assert_eq!(log["env"], json!([]), "proxy bypass variables are dropped");

    let ran = events(&p)
        .into_iter()
        .find(|e| e["event"] == "tool.ran")
        .expect("tool.ran audited");
    assert_eq!(ran["data"]["tool"], "afrog");
    assert_eq!(ran["data"]["proxy"], PROXY);
}

fn naabu_scans_in_scope_addresses_only() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::Only(vec![Operation::ActiveScan]));
    let binary = install(&root, "naabu", "naabu", &format!("{NAABU_HIT}\n"), 0);
    let mut job = scan(ScanTool::Naabu, binary.clone(), &["127.0.0.1"]);
    // naabu is a port scanner; like nmap it does not use our HTTP proxy.
    job.proxy = None;
    job.ports = Some("80,443,8000-8100".into());

    let imported = p.scan_tool(&job).unwrap();
    assert_eq!(imported.observations.len(), 1);
    assert_eq!(
        p.observations().unwrap()[0].origin_detail.as_deref(),
        Some("naabu")
    );
    let args = args(&ran(&binary).expect("naabu ran"));
    // naabu takes its targets with -host and ports with -p, output as JSON lines.
    assert_eq!(flag(&args, "-host"), "127.0.0.1");
    assert_eq!(flag(&args, "-p"), "80,443,8000-8100");
    for required in ["-json", "-silent", "-disable-update-check"] {
        assert!(args.iter().any(|a| a == required), "{required} in {args:?}");
    }
    assert!(!args.iter().any(|a| a == "-proxy"), "no proxy for naabu");

    // A host name would be resolved by naabu itself, to addresses never checked.
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.add_rule(NewRule::new(
        RuleEffect::Allow,
        TargetKind::Domain,
        "shop.example.com",
    ))
    .unwrap();
    let binary = install(&root, "naabu", "naabu", NAABU_HIT, 0);
    let mut job = scan(ScanTool::Naabu, binary.clone(), &["shop.example.com"]);
    job.proxy = None;
    let err = p.scan_tool(&job).unwrap_err();
    assert!(
        matches!(&err, Error::InvalidValue { field, .. } if field.contains("target")),
        "{err:?}"
    );
    assert!(ran(&binary).is_none());
}

fn masscan_scans_in_scope_addresses_only() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::Only(vec![Operation::ActiveScan]));
    let binary = install(&root, "masscan", "masscan", MASSCAN_HIT, 0);
    let mut job = scan(ScanTool::Masscan, binary.clone(), &["127.0.0.1"]);
    job.proxy = None;
    job.ports = Some("80,443,8000-8100".into());

    let imported = p.scan_tool(&job).unwrap();
    assert_eq!(imported.observations.len(), 1);
    assert_eq!(
        p.observations().unwrap()[0].origin_detail.as_deref(),
        Some("masscan")
    );
    let args = args(&ran(&binary).expect("masscan ran"));
    // masscan writes JSON to stdout with -oJ -, takes ports with -p and a rate.
    assert_eq!(flag(&args, "-oJ"), "-");
    assert_eq!(flag(&args, "-p"), "80,443,8000-8100");
    assert!(args.iter().any(|a| a == "--rate"), "{args:?}");
    assert!(!args.iter().any(|a| a == "-proxy"), "no proxy for masscan");
    assert_eq!(args.last().unwrap(), "127.0.0.1");

    // masscan has no default ports, so a run without them is refused.
    let root = TempRoot::new();
    let mut p = project(&root, Operations::All);
    let binary = install(&root, "masscan", "masscan", MASSCAN_HIT, 0);
    let mut job = scan(ScanTool::Masscan, binary.clone(), &["127.0.0.1"]);
    job.proxy = None;
    let err = p.scan_tool(&job).unwrap_err();
    assert!(
        matches!(&err, Error::InvalidValue { field, .. } if field.contains("port")),
        "{err:?}"
    );
    assert!(ran(&binary).is_none());
}

fn subfinder_enumerates_in_scope_domains() {
    let root = TempRoot::new();
    // subfinder only queries passive sources, so a passive grant is enough.
    let mut p = project_domain(
        &root,
        "shop.example.com",
        Operations::Only(vec![Operation::Passive]),
    );
    let binary = install(
        &root,
        "subfinder",
        "subfinder",
        &format!("{SUBFINDER_HIT}\n"),
        0,
    );
    let mut job = scan(ScanTool::Subfinder, binary.clone(), &["shop.example.com"]);
    job.proxy = None;

    let imported = p.scan_tool(&job).unwrap();
    assert_eq!(imported.observations.len(), 1);
    assert_eq!(
        p.observations().unwrap()[0].origin_detail.as_deref(),
        Some("subfinder")
    );
    let args = args(&ran(&binary).expect("subfinder ran"));
    assert_eq!(flag(&args, "-d"), "shop.example.com");
    for required in ["-oJ", "-silent", "-disable-update-check"] {
        assert!(args.iter().any(|a| a == required), "{required} in {args:?}");
    }
    assert!(
        !args.iter().any(|a| a == "-proxy"),
        "no proxy for subfinder"
    );

    // An out-of-scope domain is refused before the tool starts.
    let root = TempRoot::new();
    let mut p = project_domain(&root, "shop.example.com", Operations::All);
    let binary = install(&root, "subfinder", "subfinder", SUBFINDER_HIT, 0);
    let mut job = scan(ScanTool::Subfinder, binary.clone(), &["other.example.net"]);
    job.proxy = None;
    let err = p.scan_tool(&job).unwrap_err();
    assert!(matches!(err, Error::OutOfScope { .. }), "{err:?}");
    assert!(ran(&binary).is_none());
}

fn kscan_fingerprints_in_scope_targets() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::Only(vec![Operation::ActiveScan]));
    // kscan writes JSON to a file, read back like afrog.
    let binary = install(&root, "kscan", "kscan", KSCAN_HIT, 0);
    let mut job = scan(ScanTool::Kscan, binary.clone(), &["127.0.0.1"]);
    // kscan does its own TCP probing; like nmap it does not use our proxy.
    job.proxy = None;

    let imported = p.scan_tool(&job).unwrap();
    assert_eq!(imported.observations.len(), 1);
    assert_eq!(
        p.observations().unwrap()[0].origin_detail.as_deref(),
        Some("kscan")
    );
    let args = args(&ran(&binary).expect("kscan ran"));
    assert_eq!(flag(&args, "-t"), "127.0.0.1");
    // -oJ <file>: results go to a file we read back.
    let out = PathBuf::from(flag(&args, "-oJ"));
    assert!(!out.exists(), "the output file is cleaned up");
    assert!(!args.iter().any(|a| a == "-proxy"), "no proxy for kscan");
}

fn fscan_scans_in_scope_targets() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::Only(vec![Operation::ActiveScan]));
    let binary = install(&root, "fscan", "fscan", FSCAN_HIT, 0);
    let mut job = scan(ScanTool::Fscan, binary.clone(), &["127.0.0.1"]);
    // fscan does its own TCP scanning; like nmap it does not use our proxy.
    job.proxy = None;

    let imported = p.scan_tool(&job).unwrap();
    assert_eq!(imported.observations.len(), 1);
    assert_eq!(
        p.observations().unwrap()[0].origin_detail.as_deref(),
        Some("fscan")
    );
    let args = args(&ran(&binary).expect("fscan ran"));
    assert_eq!(flag(&args, "-h"), "127.0.0.1");
    assert_eq!(flag(&args, "-f"), "json");
    // -o <file>: results go to a file we read back.
    let out = PathBuf::from(flag(&args, "-o"));
    assert!(!out.exists(), "the output file is cleaned up");
    // Brute force and POC are off: their probes would escape the proxy.
    for required in ["-nobr", "-nopoc"] {
        assert!(args.iter().any(|a| a == required), "{required} in {args:?}");
    }
    assert!(!args.iter().any(|a| a == "-proxy"), "no proxy for fscan");
}

fn out_of_scope_targets_never_start_the_tool() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::All);
    p.add_rule(NewRule::new(
        RuleEffect::Deny,
        TargetKind::Host,
        "127.0.0.2",
    ))
    .unwrap();
    for (tool, kind, targets) in [
        (
            "nuclei",
            ScanTool::Nuclei,
            vec!["http://127.0.0.1:8080/", "http://10.9.9.9/"],
        ),
        ("httpx", ScanTool::Httpx, vec!["http://127.0.0.2/"]),
        ("nmap", ScanTool::Nmap, vec!["127.0.0.1", "10.9.9.9"]),
    ] {
        let binary = install(&root, tool, tool, "", 0);
        let mut job = scan(kind, binary.clone(), &targets);
        if kind == ScanTool::Nmap {
            job.proxy = None;
        }
        let err = p.scan_tool(&job).unwrap_err();
        let Error::OutOfScope { target, .. } = &err else {
            panic!("{tool}: {err:?}");
        };
        assert_eq!(target, targets.last().unwrap(), "{tool}");
        assert!(ran(&binary).is_none(), "{tool} must not start");
    }
    let denied: Vec<Value> = events(&p)
        .into_iter()
        .filter(|e| e["event"] == "tool.denied")
        .collect();
    assert_eq!(denied.len(), 3, "every refusal is audited");
    assert_eq!(denied[0]["data"]["target"], "http://10.9.9.9/");
    assert!(events(&p).iter().all(|e| e["event"] != "tool.ran"));
    assert!(p.observations().unwrap().is_empty());
}

fn passive_grants_do_not_cover_scanning() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::Only(vec![Operation::Passive]));
    let binary = install(&root, "nuclei", "nuclei", "", 0);
    let err = p
        .scan_tool(&scan(
            ScanTool::Nuclei,
            binary.clone(),
            &["http://127.0.0.1/"],
        ))
        .unwrap_err();
    assert!(matches!(err, Error::OutOfScope { .. }), "{err:?}");
    assert!(ran(&binary).is_none());
}

fn bad_inputs_are_refused_before_running() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::All);
    let binary = install(&root, "nuclei", "nuclei", "", 0);
    let missing = root.path().join("no-such-templates");
    let cases: Vec<(&str, ToolScan)> = vec![
        ("no targets", scan(ScanTool::Nuclei, binary.clone(), &[])),
        ("no proxy", {
            let mut job = scan(ScanTool::Nuclei, binary.clone(), &["http://127.0.0.1/"]);
            job.proxy = None;
            job
        }),
        ("remote proxy", {
            let mut job = scan(ScanTool::Httpx, binary.clone(), &["http://127.0.0.1/"]);
            job.proxy = Some("http://203.0.113.5:8080".into());
            job
        }),
        (
            "comma splits into a second target",
            scan(
                ScanTool::Nuclei,
                binary.clone(),
                &["http://127.0.0.1/a,http://evil.test/"],
            ),
        ),
        (
            "option-like target",
            scan(ScanTool::Httpx, binary.clone(), &["-proxy"]),
        ),
        (
            "not http",
            scan(ScanTool::Nuclei, binary.clone(), &["ws://127.0.0.1/"]),
        ),
        ("remote template", {
            let mut job = scan(ScanTool::Nuclei, binary.clone(), &["http://127.0.0.1/"]);
            job.templates = vec![PathBuf::from("https://example.com/t.yaml")];
            job
        }),
        ("missing template", {
            let mut job = scan(ScanTool::Nuclei, binary.clone(), &["http://127.0.0.1/"]);
            job.templates = vec![missing];
            job
        }),
        ("nmap port injection", {
            let mut job = scan(ScanTool::Nmap, binary.clone(), &["127.0.0.1"]);
            job.proxy = None;
            job.ports = Some("80 --script=evil".into());
            job
        }),
        ("ports for an http tool", {
            let mut job = scan(ScanTool::Httpx, binary.clone(), &["http://127.0.0.1/"]);
            job.ports = Some("80".into());
            job
        }),
    ];
    for (case, job) in cases {
        let err = p.scan_tool(&job).unwrap_err();
        assert!(matches!(err, Error::InvalidValue { .. }), "{case}: {err:?}");
        assert!(ran(&binary).is_none(), "{case}: tool must not start");
    }
}

fn failed_runs_store_nothing() {
    let root = TempRoot::new();
    let mut p = project(&root, Operations::All);
    let binary = install(&root, "nuclei", "nuclei", &format!("{NUCLEI_HIT}\n"), 2);
    let err = p
        .scan_tool(&scan(ScanTool::Nuclei, binary, &["http://127.0.0.1/"]))
        .unwrap_err();
    let Error::ToolFailed { tool, reason } = &err else {
        panic!("{err:?}");
    };
    assert_eq!(*tool, "nuclei");
    assert!(
        reason.contains("exit code 2") && reason.contains("boom"),
        "{reason}"
    );
    assert!(p.observations().unwrap().is_empty());
    let ran = events(&p)
        .into_iter()
        .find(|e| e["event"] == "tool.ran")
        .expect("failed runs are audited too");
    assert_eq!(ran["data"]["exit_code"], 2);
}
