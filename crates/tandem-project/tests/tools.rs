mod common;

use common::{TempRoot, new_project};
use tandem_project::{
    Actor, AssetKind, Confidence, Error, EvidenceKind, Observation, ObservationStatus, Project,
    Scenario, Severity, ToolFormat,
};

// Field names follow the tools' own JSON/XML encoders:
// nuclei pkg/output/output.go ResultEvent, httpx runner/types.go Result,
// dddd-next internal/reporter/json.go jsonRecord, nmap -oX (xmloutputversion 1.05).
const NUCLEI_LOG4J: &str = r#"{"template-id":"CVE-2021-44228","template-path":"http/cves/2021/CVE-2021-44228.yaml","info":{"name":"Apache Log4j2 RCE","author":["pdteam"],"tags":["cve","rce"],"description":"Log4j JNDI lookup","severity":"critical","classification":{"cve-id":["cve-2021-44228"],"cwe-id":["cwe-502"]}},"type":"http","host":"shop.example.com","port":"443","scheme":"https","url":"https://shop.example.com","matched-at":"https://shop.example.com/api/login?u=x","extracted-results":["jndi-callback"],"request":"GET /api/login?u=x HTTP/1.1\r\nHost: shop.example.com\r\n\r\n","response":"HTTP/1.1 200 OK\r\n\r\n","ip":"203.0.113.10","timestamp":"2026-11-26T10:00:00.123+08:00","matcher-status":true}"#;
const NUCLEI_REDIS: &str = r#"{"template-id":"redis-default-logins","info":{"name":"Redis Unauthorized Access","author":["pdteam"],"severity":"high"},"type":"tcp","host":"203.0.113.10","port":"6379","matched-at":"203.0.113.10:6379","ip":"203.0.113.10","timestamp":"2026-11-26T10:00:01+08:00","matcher-status":true}"#;
const NUCLEI_MISS: &str = r#"{"template-id":"tech-detect","info":{"name":"Wappalyzer Technology Detection","author":["hakluke"],"severity":"info"},"type":"http","host":"shop.example.com","matched-at":"https://shop.example.com","timestamp":"2026-11-26T10:00:02+08:00","matcher-status":false}"#;

const HTTPX_OK: &str = r#"{"timestamp":"2026-11-26T10:00:00.5+08:00","port":"8443","url":"https://shop.example.com:8443","input":"shop.example.com:8443","title":"Shop Admin","scheme":"https","webserver":"nginx/1.25","content_type":"text/html","method":"GET","host":"shop.example.com","host_ip":"203.0.113.10","path":"/","a":["203.0.113.10"],"tech":["Nginx:1.25","Vue.js"],"words":10,"lines":5,"status_code":200,"content_length":1234,"failed":false,"knowledgebase":{"PageType":"other","pHash":0}}"#;
const HTTPX_FAILED: &str = r#"{"timestamp":"2026-11-26T10:00:01+08:00","input":"down.example.com","status_code":0,"content_length":0,"failed":true,"error":"cause=\"no address found for host\""}"#;

const DDDD: &str = concat!(
    r#"{"kind":"fingerprint","timestamp":"2026-11-26T02:00:00Z","target":"https://shop.example.com:8443","fingerprint":{"Name":"Spring Boot","Target":"https://shop.example.com:8443","Source":"wappalyzer","Confidence":75,"Evidence":""}}"#,
    "\n",
    r#"{"kind":"finding","timestamp":"2026-11-26T02:00:01Z","target":"203.0.113.10:445","finding":{"ID":"ms17-010","Name":"MS17-010 EternalBlue","Severity":"critical","Target":"203.0.113.10:445","Template":"","Description":"SMBv1 remote code execution","Detail":"Windows Server 2008 R2","References":["https://learn.microsoft.com/security-updates/securitybulletins/2017/ms17-010"],"Request":"","Response":"","CVSS":9.8,"Tags":["smb"],"DiscoveredAt":"2026-11-26T02:00:01Z"}}"#,
    "\n",
    r#"{"kind":"finding","timestamp":"2026-11-26T02:00:02Z","target":"https://shop.example.com:8443/app?class=x","finding":{"ID":"CVE-2022-22965","Name":"Spring4Shell","Severity":"critical","Target":"https://shop.example.com:8443/app?class=x","Template":"CVE-2022-22965","Description":"Spring Framework RCE","Detail":"","References":null,"Request":"POST /app HTTP/1.1\r\n\r\n","Response":"HTTP/1.1 200 OK\r\n\r\n","CVSS":0,"Tags":null,"DiscoveredAt":"2026-11-26T02:00:02Z"}}"#,
    "\n",
    r#"{"kind":"progress","timestamp":"2026-11-26T02:00:03Z"}"#,
    "\n",
);

// afrog pkg/report/json.go JsonResult: an array; severity is `infoseg`,
// the vuln name `infoname`, and `pocresult` carries the raw request/response.
const AFROG: &str = r#"[{"isvul":true,"target":"https://shop.example.com:8443","fulltarget":"https://shop.example.com:8443/seeyon/thirdpartyController.do","pocinfo":{"id":"seeyon-thirdpartyController-rce","infoname":"Seeyon OA thirdpartyController RCE","infoauthor":"zan8in","infoseg":"high","infodescription":"Seeyon OA remote code execution","inforeference":["https://example.com/seeyon"]},"pocresult":[{"request":"POST /seeyon/thirdpartyController.do HTTP/1.1\r\nHost: shop.example.com:8443\r\n\r\n","response":"HTTP/1.1 200 OK\r\n\r\n"}]},{"isvul":true,"target":"https://shop.example.com:8443","fulltarget":"https://shop.example.com:8443/","pocinfo":{"id":"tomcat-detect","infoname":"Apache Tomcat Detected","infoauthor":"zan8in","infoseg":"info","infodescription":"","inforeference":null},"pocresult":[]}]"#;

const NMAP: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///E:/CTF/Nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.95 scan initiated as: nmap -sT -sV -Pn -oX out.xml shop.example.com 203.0.113.11 -->
<nmaprun scanner="nmap" args="nmap -sT -sV -Pn -oX out.xml shop.example.com 203.0.113.11" start="1795687565" startstr="Thu Nov 26 18:06:05 2026" version="7.95" xmloutputversion="1.05">
<scaninfo type="connect" protocol="tcp" numservices="1000" services="1-1000"/>
<verbose level="0"/>
<debugging level="0"/>
<host starttime="1795687567" endtime="1795687574"><status state="up" reason="user-set" reason_ttl="0"/>
<address addr="203.0.113.10" addrtype="ipv4"/>
<hostnames>
<hostname name="shop.example.com" type="user"/>
<hostname name="ptr.example.net" type="PTR"/>
</hostnames>
<ports><extraports state="closed" count="995"><extrareasons reason="conn-refused" count="995"/></extraports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="ssh" product="OpenSSH" version="9.6p1" method="probed" conf="10"><cpe>cpe:/a:openbsd:openssh:9.6p1</cpe></service></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="http" product="nginx" version="1.25" method="probed" conf="10"/></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="http" product="nginx" tunnel="ssl" method="probed" conf="10"/></port>
<port protocol="tcp" portid="445"><state state="filtered" reason="no-response" reason_ttl="0"/><service name="microsoft-ds" method="table" conf="3"/></port>
</ports>
<times srtt="1000" rttvar="5000" to="100000"/>
</host>
<host><status state="down" reason="no-response" reason_ttl="0"/>
<address addr="203.0.113.11" addrtype="ipv4"/>
</host>
<runstats><finished time="1795687574" timestr="Thu Nov 26 18:06:14 2026" elapsed="9.04" exit="success"/><hosts up="1" down="1" total="2"/>
</runstats>
</nmaprun>
"#;

// naabu pkg/runner/output.go jsonResult: host, ip, port, protocol, tls and
// service fields (name, product, version, banner) when -sV is used.
const NAABU_HTTP: &str = r#"{"ip":"203.0.113.10","host":"shop.example.com","timestamp":"2026-11-26T10:00:00Z","port":443,"protocol":"tcp","tls":true,"name":"https","product":"nginx","version":"1.25"}"#;
const NAABU_SSH: &str = r#"{"ip":"203.0.113.10","timestamp":"2026-11-26T10:00:01Z","port":22,"protocol":"tcp","tls":false,"name":"ssh","product":"OpenSSH","version":"9.6","banner":"SSH-2.0-OpenSSH_9.6"}"#;
const NAABU_BARE: &str = r#"{"ip":"203.0.113.11","timestamp":"2026-11-26T10:00:02Z","port":3306,"protocol":"tcp","tls":false}"#;

// masscan src/out-json.c: a JSON array of { ip, timestamp, ports: [ {port,
// proto, status, reason, ttl} ] }. Only open ports are reported.
const MASSCAN: &str = r#"[
{ "ip": "203.0.113.10", "timestamp": "1795687565", "ports": [ {"port": 443, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 48} ] },
{ "ip": "203.0.113.10", "timestamp": "1795687566", "ports": [ {"port": 22, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 48} ] }
]"#;

// subfinder -oJ lines: {host, input, source}. Each is a discovered subdomain.
const SUBFINDER_A: &str = r#"{"host":"api.example.com","input":"example.com","source":"crtsh"}"#;
const SUBFINDER_B: &str = r#"{"host":"mail.example.com","input":"example.com","source":"anubis"}"#;

// kscan -oJ: a JSON array of services. Port is a string; a URL carries the
// scheme kscan probed. Fields: IP, Port, Service, URL, ProductName, Version.
const KSCAN: &str = r#"[
{"IP":"203.0.113.10","Port":"22","Service":"ssh","URL":"ssh://203.0.113.10:22","ProductName":"OpenSSH","Version":"7.4","Keyword":"ssh"},
{"IP":"203.0.113.10","Port":"443","Service":"https","URL":"https://203.0.113.10:443","ProductName":"nginx","Version":"1.25","Keyword":"nginx"}
]"#;

// fscan 2.0.1 common/output/writers.go JSONOutput: one object with summary,
// ports, services and vulns, each a ScanResult { type, target, status, details }.
const FSCAN: &str = r#"{
  "scan_time": "2026-11-29T06:36:20Z",
  "summary": {"total_hosts": 1, "total_ports": 2, "total_services": 1, "total_vulns": 1},
  "ports": [
    {"type": "PORT", "target": "203.0.113.10", "status": "open", "details": {"port": 22}}
  ],
  "services": [
    {"type": "SERVICE", "target": "203.0.113.10:3306", "status": "identified", "details": {"port": 3306, "service": "mysql", "product": "MySQL", "banner": "8.0.39"}}
  ],
  "vulns": [
    {"type": "VULN", "target": "http://203.0.113.10:8080", "status": "vulnerable", "details": {"vulname": "tomcat-cve-2020-1938", "port": 8080, "details": "Ghostcat file read"}}
  ]
}"#;

fn lines(records: &[&str]) -> Vec<u8> {
    records.join("\n").into_bytes()
}

fn asset_value(p: &Project, id: &str) -> (AssetKind, String) {
    let asset = p
        .assets()
        .unwrap()
        .into_iter()
        .find(|a| a.id == id)
        .unwrap();
    (asset.kind, asset.value)
}

fn has_asset(p: &Project, kind: AssetKind, value: &str) -> bool {
    p.assets()
        .unwrap()
        .iter()
        .any(|a| a.kind == kind && a.value == value)
}

fn imported(p: &Project, ids: &[String]) -> Vec<Observation> {
    ids.iter().map(|id| p.observation(id).unwrap()).collect()
}

fn raw_evidence(p: &Project, observation_id: &str) -> Vec<u8> {
    let evidence = p.observation_evidence(observation_id).unwrap();
    assert_eq!(evidence.len(), 1, "{evidence:?}");
    assert_eq!(evidence[0].kind, EvidenceKind::ToolOutput);
    assert_eq!(evidence[0].origin, Actor::Tool);
    p.read_blob(evidence[0].blob_sha256.as_deref().unwrap())
        .unwrap()
}

#[test]
fn nuclei_jsonl_results_become_tool_observations() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let out = p
        .import_tool_output(
            ToolFormat::Nuclei,
            &lines(&[NUCLEI_LOG4J, NUCLEI_MISS, NUCLEI_REDIS]),
        )
        .unwrap();
    assert_eq!(out.skipped, 1, "matcher-status false is not a result");
    assert_eq!(out.assets_created, 2);
    let ids: Vec<String> = out.observations.iter().map(|o| o.id.clone()).collect();
    let obs = imported(&p, &ids);
    assert_eq!(obs.len(), 2);

    let log4j = &obs[0];
    assert_eq!(log4j.title, "Apache Log4j2 RCE");
    assert_eq!(log4j.vuln_class.as_deref(), Some("CVE-2021-44228"));
    assert_eq!(log4j.severity, Some(Severity::Critical));
    assert_eq!(log4j.origin, Actor::Tool);
    assert!(!log4j.trusted);
    assert_eq!(log4j.status, ObservationStatus::New);
    let loc = log4j.location.as_ref().unwrap().as_http().unwrap();
    assert_eq!(loc.url, "https://shop.example.com/api/login");
    let detail = log4j.detail.as_deref().unwrap();
    assert!(detail.contains("Log4j JNDI lookup"), "{detail}");
    assert!(detail.contains("jndi-callback"), "{detail}");
    assert_eq!(
        asset_value(&p, log4j.asset_id.as_deref().unwrap()),
        (AssetKind::Host, "shop.example.com".into())
    );
    assert_eq!(raw_evidence(&p, &log4j.id), NUCLEI_LOG4J.as_bytes());

    let redis = &obs[1];
    assert_eq!(redis.severity, Some(Severity::High));
    assert!(redis.location.is_none(), "host:port is not a web location");
    assert!(
        redis
            .detail
            .as_deref()
            .unwrap()
            .contains("203.0.113.10:6379")
    );
    assert_eq!(
        asset_value(&p, redis.asset_id.as_deref().unwrap()),
        (AssetKind::Host, "203.0.113.10".into())
    );
}

#[test]
fn nuclei_json_export_arrays_and_unknown_severity_are_accepted() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let unknown = NUCLEI_REDIS.replace(r#""severity":"high""#, r#""severity":"unknown""#);
    let doc = format!("[\n{NUCLEI_LOG4J},\n{unknown}\n]\n");
    let out = p
        .import_tool_output(ToolFormat::Nuclei, doc.as_bytes())
        .unwrap();
    assert_eq!(out.observations.len(), 2);
    let redis = p.observation(&out.observations[1].id).unwrap();
    assert_eq!(redis.severity, None);
}

#[test]
fn reimported_results_join_the_promoted_finding() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let first = p
        .import_tool_output(ToolFormat::Nuclei, NUCLEI_LOG4J.as_bytes())
        .unwrap();
    let finding = p
        .promote_observations(&[first.observations[0].id.as_str()], "confirmed")
        .unwrap()
        .remove(0);

    let again = p
        .import_tool_output(ToolFormat::Nuclei, NUCLEI_LOG4J.as_bytes())
        .unwrap();
    assert_eq!(again.assets_created, 0);
    assert_eq!(
        again.observations[0].finding_id.as_deref(),
        Some(finding.as_str())
    );
    let merged = p.observation(&again.observations[0].id).unwrap();
    assert_eq!(merged.status, ObservationStatus::Merged);
    assert_eq!(p.findings().unwrap().len(), 1);
}

#[test]
fn a_bad_record_rejects_the_whole_import() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let doc = lines(&[NUCLEI_LOG4J, "{not json"]);
    let err = p.import_tool_output(ToolFormat::Nuclei, &doc).unwrap_err();
    match &err {
        Error::InvalidToolOutput { tool, reason } => {
            assert_eq!(*tool, "nuclei");
            assert!(reason.contains("line 2"), "{reason}");
        }
        other => panic!("{other}"),
    }

    let missing = NUCLEI_REDIS.replace(r#""template-id":"redis-default-logins","#, "");
    let err = p
        .import_tool_output(ToolFormat::Nuclei, missing.as_bytes())
        .unwrap_err();
    assert!(matches!(err, Error::InvalidToolOutput { .. }), "{err}");

    assert!(p.observations().unwrap().is_empty());
    assert!(p.assets().unwrap().is_empty());
}

#[test]
fn httpx_records_add_web_assets_and_an_info_observation() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let out = p
        .import_tool_output(ToolFormat::Httpx, &lines(&[HTTPX_OK, HTTPX_FAILED]))
        .unwrap();
    assert_eq!(out.skipped, 1, "failed probes carry nothing to import");
    assert!(has_asset(
        &p,
        AssetKind::Url,
        "https://shop.example.com:8443/"
    ));
    assert!(has_asset(&p, AssetKind::Host, "shop.example.com"));
    assert!(!has_asset(&p, AssetKind::Host, "down.example.com"));

    assert_eq!(out.observations.len(), 1);
    let obs = p.observation(&out.observations[0].id).unwrap();
    assert_eq!(obs.severity, Some(Severity::Info));
    assert_eq!(obs.vuln_class, None, "recon output is never deduplicated");
    assert!(obs.title.contains("200"), "{}", obs.title);
    assert_eq!(
        obs.location.as_ref().unwrap().as_http().unwrap().url,
        "https://shop.example.com:8443/"
    );
    let detail = obs.detail.as_deref().unwrap();
    for part in ["Shop Admin", "nginx/1.25", "Vue.js"] {
        assert!(detail.contains(part), "{detail}");
    }
    assert_eq!(raw_evidence(&p, &obs.id), HTTPX_OK.as_bytes());
}

#[test]
fn nmap_xml_open_ports_become_observations() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let out = p
        .import_tool_output(ToolFormat::Nmap, NMAP.as_bytes())
        .unwrap();
    assert_eq!(out.skipped, 1, "the filtered port");
    assert!(has_asset(&p, AssetKind::Host, "203.0.113.10"));
    assert!(has_asset(&p, AssetKind::Host, "shop.example.com"));
    assert!(
        !has_asset(&p, AssetKind::Host, "ptr.example.net"),
        "PTR names are not targets"
    );
    assert!(
        !has_asset(&p, AssetKind::Host, "203.0.113.11"),
        "down hosts"
    );
    assert!(has_asset(&p, AssetKind::Url, "http://shop.example.com/"));
    assert!(has_asset(&p, AssetKind::Url, "https://shop.example.com/"));

    let obs = imported(
        &p,
        &out.observations
            .iter()
            .map(|o| o.id.clone())
            .collect::<Vec<_>>(),
    );
    assert_eq!(obs.len(), 3);
    assert!(
        obs.iter()
            .all(|o| o.severity == Some(Severity::Info) && o.vuln_class.is_none())
    );
    let ssh = &obs[0];
    assert!(ssh.title.contains("22/tcp"), "{}", ssh.title);
    assert!(ssh.detail.as_deref().unwrap().contains("OpenSSH 9.6p1"));
    assert!(ssh.location.is_none());
    assert_eq!(
        asset_value(&p, ssh.asset_id.as_deref().unwrap()),
        (AssetKind::Host, "203.0.113.10".into())
    );
    assert_eq!(
        obs[2].location.as_ref().unwrap().as_http().unwrap().url,
        "https://shop.example.com/"
    );
    let raw = String::from_utf8(raw_evidence(&p, &ssh.id)).unwrap();
    assert!(
        raw.starts_with(r#"<port protocol="tcp" portid="22">"#),
        "{raw}"
    );
    assert!(raw.ends_with("</port>"), "{raw}");
}

#[test]
fn nmap_rejects_documents_that_are_not_scan_results() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    for doc in ["<html><body/></html>", "<nmaprun><host>", "not xml at all"] {
        let err = p
            .import_tool_output(ToolFormat::Nmap, doc.as_bytes())
            .unwrap_err();
        assert!(
            matches!(&err, Error::InvalidToolOutput { tool: "nmap", .. }),
            "{doc}: {err}"
        );
    }
}

#[test]
fn dddd_next_reports_cover_fingerprints_and_findings() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let out = p
        .import_tool_output(ToolFormat::DdddNext, DDDD.as_bytes())
        .unwrap();
    assert_eq!(out.skipped, 1, "unknown record kinds are skipped");
    let obs = imported(
        &p,
        &out.observations
            .iter()
            .map(|o| o.id.clone())
            .collect::<Vec<_>>(),
    );
    assert_eq!(obs.len(), 3);

    let fp = &obs[0];
    assert!(fp.title.contains("Spring Boot"), "{}", fp.title);
    assert_eq!(fp.severity, Some(Severity::Info));
    assert_eq!(fp.confidence, Some(Confidence::Medium));
    assert_eq!(fp.vuln_class, None);

    let smb = &obs[1];
    assert_eq!(smb.vuln_class.as_deref(), Some("ms17-010"));
    assert_eq!(smb.severity, Some(Severity::Critical));
    assert!(smb.location.is_none());
    assert!(
        smb.detail
            .as_deref()
            .unwrap()
            .contains("Windows Server 2008 R2")
    );
    assert_eq!(
        asset_value(&p, smb.asset_id.as_deref().unwrap()),
        (AssetKind::Host, "203.0.113.10".into())
    );

    let spring = &obs[2];
    assert_eq!(spring.vuln_class.as_deref(), Some("CVE-2022-22965"));
    assert_eq!(
        spring.location.as_ref().unwrap().as_http().unwrap().url,
        "https://shop.example.com:8443/app"
    );
}

#[test]
fn afrog_results_become_tool_observations() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let out = p
        .import_tool_output(ToolFormat::Afrog, AFROG.as_bytes())
        .unwrap();
    assert_eq!(out.observations.len(), 2);
    let obs = imported(
        &p,
        &out.observations
            .iter()
            .map(|o| o.id.clone())
            .collect::<Vec<_>>(),
    );

    let rce = &obs[0];
    assert_eq!(rce.title, "Seeyon OA thirdpartyController RCE");
    assert_eq!(
        rce.vuln_class.as_deref(),
        Some("seeyon-thirdpartyController-rce")
    );
    assert_eq!(rce.severity, Some(Severity::High));
    assert_eq!(rce.origin, Actor::Tool);
    assert!(!rce.trusted);
    assert_eq!(
        rce.location.as_ref().unwrap().as_http().unwrap().url,
        "https://shop.example.com:8443/seeyon/thirdpartyController.do"
    );
    let detail = rce.detail.as_deref().unwrap();
    assert!(
        detail.contains("Seeyon OA remote code execution"),
        "{detail}"
    );
    assert_eq!(
        asset_value(&p, rce.asset_id.as_deref().unwrap()),
        (AssetKind::Host, "shop.example.com".into())
    );

    let tomcat = &obs[1];
    assert_eq!(tomcat.title, "Apache Tomcat Detected");
    assert_eq!(tomcat.severity, Some(Severity::Info));
}

#[test]
fn naabu_open_ports_become_observations() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let out = p
        .import_tool_output(
            ToolFormat::Naabu,
            &lines(&[NAABU_HTTP, NAABU_SSH, NAABU_BARE]),
        )
        .unwrap();
    assert_eq!(out.observations.len(), 3);
    let obs = imported(
        &p,
        &out.observations
            .iter()
            .map(|o| o.id.clone())
            .collect::<Vec<_>>(),
    );

    let https = &obs[0];
    assert_eq!(https.title, "443/tcp open https");
    assert_eq!(https.severity, Some(Severity::Info));
    assert_eq!(https.origin, Actor::Tool);
    assert!(!https.trusted);
    // A host name and an https service give a web location.
    assert_eq!(
        https.location.as_ref().unwrap().as_http().unwrap().url,
        "https://shop.example.com/"
    );
    let detail = https.detail.as_deref().unwrap();
    assert!(detail.contains("nginx"), "{detail}");
    assert_eq!(
        asset_value(&p, https.asset_id.as_deref().unwrap()),
        (AssetKind::Host, "203.0.113.10".into())
    );

    let ssh = &obs[1];
    assert_eq!(ssh.title, "22/tcp open ssh");
    assert!(ssh.location.is_none(), "ssh is not a web location");
    assert!(ssh.detail.as_deref().unwrap().contains("OpenSSH"));

    let bare = &obs[2];
    assert_eq!(bare.title, "3306/tcp open");
    assert_eq!(
        asset_value(&p, bare.asset_id.as_deref().unwrap()),
        (AssetKind::Host, "203.0.113.11".into())
    );
}

#[test]
fn masscan_open_ports_become_observations() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let out = p
        .import_tool_output(ToolFormat::Masscan, MASSCAN.as_bytes())
        .unwrap();
    assert_eq!(out.observations.len(), 2);
    let obs = imported(
        &p,
        &out.observations
            .iter()
            .map(|o| o.id.clone())
            .collect::<Vec<_>>(),
    );

    let https = &obs[0];
    assert_eq!(https.title, "443/tcp open");
    assert_eq!(https.severity, Some(Severity::Info));
    assert_eq!(https.origin, Actor::Tool);
    assert!(!https.trusted);
    assert_eq!(
        asset_value(&p, https.asset_id.as_deref().unwrap()),
        (AssetKind::Host, "203.0.113.10".into())
    );
    assert!(
        https.detail.as_deref().unwrap().contains("syn-ack"),
        "{:?}",
        https.detail
    );

    let ssh = &obs[1];
    assert_eq!(ssh.title, "22/tcp open");
}

#[test]
fn subfinder_subdomains_become_host_assets() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let out = p
        .import_tool_output(ToolFormat::Subfinder, &lines(&[SUBFINDER_A, SUBFINDER_B]))
        .unwrap();
    assert_eq!(out.observations.len(), 2);
    let obs = imported(
        &p,
        &out.observations
            .iter()
            .map(|o| o.id.clone())
            .collect::<Vec<_>>(),
    );
    let api = &obs[0];
    assert!(api.title.contains("api.example.com"), "{}", api.title);
    assert_eq!(api.severity, Some(Severity::Info));
    assert_eq!(api.origin, Actor::Tool);
    assert!(!api.trusted);
    assert_eq!(api.vuln_class, None, "recon is not a vulnerability");
    assert_eq!(
        asset_value(&p, api.asset_id.as_deref().unwrap()),
        (AssetKind::Host, "api.example.com".into())
    );
    assert!(
        api.detail.as_deref().unwrap().contains("crtsh"),
        "{:?}",
        api.detail
    );
    assert!(has_asset(&p, AssetKind::Host, "mail.example.com"));
}

#[test]
fn kscan_services_become_observations() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let out = p
        .import_tool_output(ToolFormat::Kscan, KSCAN.as_bytes())
        .unwrap();
    assert_eq!(out.observations.len(), 2);
    let obs = imported(
        &p,
        &out.observations
            .iter()
            .map(|o| o.id.clone())
            .collect::<Vec<_>>(),
    );

    let ssh = &obs[0];
    assert_eq!(ssh.title, "22/tcp ssh");
    assert_eq!(ssh.severity, Some(Severity::Info));
    assert_eq!(ssh.origin, Actor::Tool);
    assert!(!ssh.trusted);
    assert!(ssh.location.is_none(), "ssh is not a web location");
    assert!(
        ssh.detail.as_deref().unwrap().contains("OpenSSH"),
        "{:?}",
        ssh.detail
    );
    assert_eq!(
        asset_value(&p, ssh.asset_id.as_deref().unwrap()),
        (AssetKind::Host, "203.0.113.10".into())
    );

    let https = &obs[1];
    assert_eq!(https.title, "443/tcp https");
    assert_eq!(
        https.location.as_ref().unwrap().as_http().unwrap().url,
        "https://203.0.113.10/"
    );
}

#[test]
fn fscan_ports_services_and_vulns_become_observations() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let out = p
        .import_tool_output(ToolFormat::Fscan, FSCAN.as_bytes())
        .unwrap();
    assert_eq!(out.observations.len(), 3);
    let obs = imported(
        &p,
        &out.observations
            .iter()
            .map(|o| o.id.clone())
            .collect::<Vec<_>>(),
    );

    // Port first, then service, then vuln (sections in that order).
    let port = &obs[0];
    assert_eq!(port.title, "22/tcp open");
    assert_eq!(port.severity, Some(Severity::Info));
    assert_eq!(port.vuln_class, None);
    assert_eq!(
        asset_value(&p, port.asset_id.as_deref().unwrap()),
        (AssetKind::Host, "203.0.113.10".into())
    );

    let service = &obs[1];
    assert!(service.title.contains("mysql"), "{}", service.title);
    assert!(
        service.detail.as_deref().unwrap().contains("MySQL"),
        "{:?}",
        service.detail
    );
    assert_eq!(
        asset_value(&p, service.asset_id.as_deref().unwrap()),
        (AssetKind::Host, "203.0.113.10".into())
    );

    let vuln = &obs[2];
    assert_eq!(vuln.origin, Actor::Tool);
    assert!(!vuln.trusted);
    assert_eq!(vuln.vuln_class.as_deref(), Some("tomcat-cve-2020-1938"));
    assert_eq!(
        vuln.severity,
        Some(Severity::Medium),
        "a reported vuln is not info"
    );
    assert_eq!(
        vuln.location.as_ref().unwrap().as_http().unwrap().url,
        "http://203.0.113.10:8080/"
    );
    assert!(
        vuln.detail.as_deref().unwrap().contains("Ghostcat"),
        "{:?}",
        vuln.detail
    );
}

#[test]
fn archived_projects_refuse_tool_imports() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.archive("done").unwrap();
    let err = p
        .import_tool_output(ToolFormat::Nuclei, NUCLEI_LOG4J.as_bytes())
        .unwrap_err();
    assert!(matches!(err, Error::Archived), "{err}");
}
