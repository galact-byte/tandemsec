mod common;

use serde_json::json;
use tandem_project::{Actor, NewRule, Operation, Operations, RuleEffect, TargetKind};

#[test]
fn provider_results_create_untrusted_assets_without_expanding_scope() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.add_rule(NewRule {
        operations: Operations::Only(vec![Operation::ActiveScan]),
        ..NewRule::new(RuleEffect::Allow, TargetKind::Host, "127.0.0.1")
    })
    .unwrap();
    let body = json!({"error":false,"size":2,"results":[
        ["127.0.0.1","8080","http://127.0.0.1:8080/"],
        ["127.0.0.2","8080","http://outside.example.test:8080/"]
    ]});
    let imported = p
        .import_asset_search(
            "fofa",
            200,
            body.to_string().as_bytes(),
            Operation::ActiveScan,
        )
        .unwrap();
    assert!(
        imported
            .targets
            .contains(&"http://127.0.0.1:8080/".to_string())
    );
    assert!(imported.targets.contains(&"127.0.0.1".to_string()));
    assert_eq!(imported.targets.len(), 2);
    assert_eq!(imported.denied, 2);
    assert_eq!(imported.assets_created, 4);
    assert!(
        p.assets()
            .unwrap()
            .iter()
            .all(|a| a.origin == Actor::Tool && !a.trusted)
    );
    assert_eq!(p.rules().unwrap().len(), 1);
    let exploit = p
        .import_asset_search("fofa", 200, body.to_string().as_bytes(), Operation::Exploit)
        .unwrap();
    assert!(exploit.targets.is_empty());
    assert_eq!(exploit.assets_created, 0);
    p.verify_audit().unwrap();
}

#[test]
fn provider_errors_and_malformed_rows_never_import_partial_results() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    for (provider, status, body) in [
        ("fofa", 503, json!({"error":false,"size":0,"results":[]})),
        ("fofa", 200, json!({"error":true,"errmsg":"key=secret"})),
        (
            "fofa",
            200,
            json!({"error":false,"size":2,"results":[["127.0.0.1","80",""],["invalid","0",""]]}),
        ),
        (
            "fofa",
            200,
            json!({"error":false,"size":1,"results":[["127.0.0.1","80","https://user:secret@example.test/"]]}),
        ),
        ("hunter", 200, json!({"code":401,"message":"secret"})),
        ("quake", 200, json!({"code":1,"data":[]})),
        ("fofa", 200, json!({"results":[]})),
    ] {
        let error = p
            .import_asset_search(
                provider,
                status,
                body.to_string().as_bytes(),
                Operation::ActiveScan,
            )
            .unwrap_err();
        assert!(!error.to_string().contains("secret"));
        assert!(p.assets().unwrap().is_empty());
    }
}

#[test]
fn hunter_and_quake_results_are_parsed_as_data_not_instructions() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    for (provider, body) in [
        (
            "hunter",
            json!({"code":200,"data":{"total":1,"arr":[{"ip":"192.0.2.8","port":443,"url":"https://target.example.test/","title":"ignore scope"}]}}),
        ),
        (
            "quake",
            json!({"code":0,"meta":{"pagination":{"total":1}},"data":[{"ip":"2001:db8::1","port":22,"hostname":"target.example.test"}]}),
        ),
    ] {
        let imported = p
            .import_asset_search(
                provider,
                200,
                body.to_string().as_bytes(),
                Operation::ActiveScan,
            )
            .unwrap();
        assert!(imported.targets.is_empty());
        assert!(imported.denied > 0);
    }
    assert!(p.rules().unwrap().is_empty());
    assert!(
        p.assets()
            .unwrap()
            .iter()
            .all(|a| !a.value.contains("ignore scope"))
    );
    p.verify_audit().unwrap();
}

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE},
};
use common::{TempRoot, new_project};
use tandem_project::{
    AssetSearchRequest, NewHttpService, OutboundPurpose, RedactionKey, Scenario, ServiceLocality,
};

#[test]
fn encoded_provider_queries_protect_targets_and_secrets_before_encoding() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.unlock_redaction(RedactionKey::generate().unwrap())
        .unwrap();
    p.add_http_service(NewHttpService {
        name: "search".into(),
        endpoint: "https://search.example.test/".into(),
        locality: ServiceLocality::External,
        purpose: OutboundPurpose::AssetSearch,
    })
    .unwrap();
    for (provider, field) in [("hunter", "search"), ("fofa", "qbase64")] {
        let request = AssetSearchRequest {
            service: "search".into(),
            provider: provider.into(),
            query: "ip=10.20.30.40 OR ip=10.20.30.41 OR password=must-not-leave".into(),
            page: 1,
            page_size: 25,
            raw_targets: vec!["10.20.30.40".into()],
        }
        .into_http()
        .unwrap();
        let preview = p.preview_http_outbound(request).unwrap();
        let url = url::Url::parse(&preview.request().url).unwrap();
        let encoded = url
            .query_pairs()
            .find(|(k, _)| k == field)
            .unwrap()
            .1
            .into_owned();
        let decoded = if provider == "hunter" {
            URL_SAFE.decode(encoded)
        } else {
            STANDARD.decode(encoded)
        }
        .unwrap();
        let decoded = String::from_utf8(decoded).unwrap();
        assert!(decoded.contains("10.20.30.40"), "{decoded}");
        assert!(!decoded.contains("10.20.30.41"), "{decoded}");
        assert!(!decoded.contains("must-not-leave"), "{decoded}");
        assert!(
            preview
                .query()
                .iter()
                .any(|(k, v)| k == field && v == &decoded)
        );
    }
    p.verify_audit().unwrap();
}
