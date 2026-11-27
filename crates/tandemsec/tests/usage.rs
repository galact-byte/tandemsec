mod common;

use common::{TempData, serve_once};
use tandem_project::OutboundDecision;

/// A copilot project with a local Ollama service `lab` at `endpoint`.
fn copilot(data: &TempData, endpoint: &str) {
    data.ok(&["project", "new", "t"]);
    data.ok(&["project", "autonomy", "-p", "t", "copilot"]);
    data.ok(&[
        "outbound",
        "service",
        "add",
        "-p",
        "t",
        "lab",
        endpoint,
        "--locality",
        "local",
        "--protocol",
        "ollama",
    ]);
}

/// An Ollama reply that reports `input` prompt and `output` reply tokens.
fn ollama_reply(input: u64, output: u64) -> String {
    serde_json::json!({
        "model": "m-1",
        "message": {"role": "assistant", "content": "ok"},
        "done": true,
        "done_reason": "stop",
        "prompt_eval_count": input,
        "eval_count": output,
    })
    .to_string()
}

fn send(data: &TempData) -> Result<String, String> {
    let user = data.write("user.txt", b"hello");
    data.run(&[
        "outbound",
        "send",
        "-p",
        "t",
        "--service",
        "lab",
        "--model",
        "m-1",
        &user,
    ])
}

#[test]
fn prices_are_set_in_currency_units_and_listed() {
    let data = TempData::new();
    copilot(&data, "http://127.0.0.1:9/");
    data.ok(&[
        "outbound",
        "price",
        "set",
        "-p",
        "t",
        "--service",
        "lab",
        "--model",
        "m-1",
        "--input",
        "1.5",
        "--output",
        "6",
    ]);
    let list = data.ok(&["outbound", "price", "list", "-p", "t"]);
    assert!(list.contains("lab"), "{list}");
    assert!(list.contains("m-1"), "{list}");
    assert!(list.contains("1.50"), "{list}");
    assert!(list.contains("6.00"), "{list}");
    let prices = data.project().model_prices().unwrap();
    assert_eq!(prices[0].price.input_micros_per_mtok, 1_500_000);
    assert_eq!(prices[0].price.output_micros_per_mtok, 6_000_000);

    // Lowering a price needs a reason.
    let err = data
        .run(&[
            "outbound",
            "price",
            "set",
            "-p",
            "t",
            "--service",
            "lab",
            "--model",
            "m-1",
            "--input",
            "1",
            "--output",
            "6",
        ])
        .unwrap_err();
    assert!(err.contains("confirmation reason"), "{err}");

    for bad in ["-1", "1.0000001", "abc", ""] {
        let err = data
            .run(&[
                "outbound",
                "price",
                "set",
                "-p",
                "t",
                "--service",
                "lab",
                "--model",
                "m-1",
                "--input",
                bad,
                "--output",
                "6",
            ])
            .unwrap_err();
        assert!(!err.is_empty(), "{bad}");
    }
    assert_eq!(
        data.project().model_prices().unwrap()[0]
            .price
            .input_micros_per_mtok,
        1_500_000
    );
}

#[test]
fn raising_or_removing_the_budget_needs_a_reason_and_status_shows_it() {
    let data = TempData::new();
    copilot(&data, "http://127.0.0.1:9/");
    data.ok(&["outbound", "budget", "-p", "t", "10"]);
    assert_eq!(data.project().cost_budget().unwrap(), Some(10_000_000));
    data.ok(&["outbound", "budget", "-p", "t", "2.5"]);
    for args in [
        ["outbound", "budget", "-p", "t", "20"],
        ["outbound", "budget", "-p", "t", "none"],
    ] {
        let err = data.run(&args).unwrap_err();
        assert!(err.contains("confirmation reason"), "{err}");
    }
    assert_eq!(data.project().cost_budget().unwrap(), Some(2_500_000));
    let status = data.ok(&["outbound", "status", "-p", "t"]);
    assert!(status.contains("budget"), "{status}");
    assert!(status.contains("2.50"), "{status}");
    data.ok(&["outbound", "budget", "-p", "t", "none", "--reason", "lab"]);
    assert_eq!(data.project().cost_budget().unwrap(), None);
}

#[test]
fn a_sent_request_records_its_tokens_and_cost() {
    let data = TempData::new();
    let (addr, server) = serve_once("application/json", ollama_reply(1_000, 500));
    copilot(&data, &format!("http://{addr}/"));
    data.ok(&[
        "outbound",
        "price",
        "set",
        "-p",
        "t",
        "--service",
        "lab",
        "--model",
        "m-1",
        "--input",
        "2",
        "--output",
        "8",
    ]);
    let out = send(&data).unwrap();
    server.join().unwrap();
    // 1000 * 2 / 1e6 + 500 * 8 / 1e6 = 0.006
    assert!(out.contains("1000 in, 500 out"), "{out}");
    assert!(out.contains("0.006"), "{out}");

    let summary = data.project().usage_summary().unwrap();
    assert_eq!(summary.spent_micros, 6_000);
    let usage = data.ok(&["outbound", "usage", "-p", "t"]);
    for expected in ["lab", "m-1", "1000", "500", "0.006"] {
        assert!(usage.contains(expected), "{expected} missing: {usage}");
    }
}

#[test]
fn a_used_up_budget_denies_and_records_the_next_request() {
    let data = TempData::new();
    let (addr, server) = serve_once("application/json", ollama_reply(1_000, 500));
    copilot(&data, &format!("http://{addr}/"));
    data.ok(&[
        "outbound",
        "price",
        "set",
        "-p",
        "t",
        "--service",
        "lab",
        "--model",
        "m-1",
        "--input",
        "2",
        "--output",
        "8",
    ]);
    data.ok(&["outbound", "budget", "-p", "t", "0.001"]);
    send(&data).unwrap();
    server.join().unwrap();

    let err = send(&data).unwrap_err();
    assert!(err.contains("budget"), "{err}");
    let records = data.project().outbound_records().unwrap();
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!(records[1].decision, OutboundDecision::Denied);
    let usage = data.ok(&["outbound", "usage", "-p", "t"]);
    assert!(usage.contains("0.006 of 0.001"), "{usage}");
}
