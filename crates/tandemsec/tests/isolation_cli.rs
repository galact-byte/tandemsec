#[test]
fn isolated_cli_switches_are_documented_and_require_native_mode() {
    let mut out = Vec::new();
    tandemsec::run(["tandemsec", "scan", "--help"], &mut out).unwrap();
    let help = String::from_utf8(out.clone()).unwrap();
    for flag in ["--dddd-headless", "--dddd-code"] {
        assert!(
            help.contains(flag),
            "missing isolated switch {flag}: {help}"
        );
        let error = tandemsec::run(
            [
                "tandemsec",
                "scan",
                "dddd-next",
                "-p",
                "missing",
                "http://127.0.0.1",
                flag,
            ],
            &mut out,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("--dddd-native"),
            "missing native prerequisite: {error}"
        );
    }
}

#[test]
fn isolated_cli_switches_cannot_disable_poc() {
    for flag in ["--dddd-headless", "--dddd-code"] {
        let error = tandemsec::run(
            [
                "tandemsec",
                "scan",
                "dddd-next",
                "-p",
                "missing",
                "http://127.0.0.1",
                "--dddd-native",
                flag,
                "--no-poc",
            ],
            &mut Vec::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("poc"), "missing POC prerequisite: {error}");
    }
}
