use std::{net::SocketAddr, path::Path};
use tandem_isolation::policy;

fn render(original: &[u8], allowed: &[SocketAddr]) -> std::io::Result<Vec<u8>> {
    policy(
        original,
        "Tandem_0123456789abcdef",
        Path::new("sandbox"),
        Path::new("work"),
        Path::new("control"),
        allowed,
    )
}

#[test]
fn wfp_policy_preserves_other_boxes_and_only_allows_explicit_gate_ports() {
    let input = b"[GlobalSettings]\r\nNetworkEnableWFP=n\r\n\r\n[DefaultBox]\r\nEnabled=y\r\n";
    let text =
        String::from_utf8(render(input, &["127.0.0.1:4567".parse().unwrap()]).unwrap()).unwrap();
    assert!(text.starts_with(
        "[GlobalSettings]\r\nNetworkEnableWFP=y\r\n\r\n[DefaultBox]\r\nEnabled=y\r\n"
    ));
    assert!(text.contains("NetworkAccess=*,Block\r\nNetworkAccess=*,Allow;Port=4567;Address=127.0.0.1;Protocol=TCP\r\n"));
    assert!(text.contains("ClosedFilePath=control\\*\r\n"));
    assert!(!text.contains("Protocol=UDP"));
}

#[test]
fn policy_refuses_unconfined_and_injected_endpoints() {
    for addresses in [
        vec![],
        vec!["192.0.2.1:80".parse().unwrap()],
        vec!["127.0.0.1:0".parse().unwrap()],
        vec!["[::1]:80".parse().unwrap()],
    ] {
        assert!(render(b"[GlobalSettings]\r\n", &addresses).is_err());
    }
    assert!(
        policy(
            b"[GlobalSettings]\r\n",
            "DefaultBox\r\nNetworkAccess=*,Allow",
            Path::new("root"),
            Path::new("work"),
            Path::new("control"),
            &["127.0.0.1:4567".parse().unwrap()]
        )
        .is_err()
    );
}

#[test]
fn duplicate_box_and_ambiguous_global_section_are_refused() {
    for text in [
        "[GlobalSettings]\r\n[GlobalSettings]\r\n",
        "[GlobalSettings]\r\n[Tandem_0123456789abcdef]\r\n",
        "[GlobalSettings]\r\nNetworkEnableWFP=n\r\nNetworkEnableWFP=y\r\n",
    ] {
        assert!(render(text.as_bytes(), &["127.0.0.1:4567".parse().unwrap()]).is_err());
    }
}

#[test]
fn utf16_configuration_keeps_encoding_and_existing_non_ascii_content() {
    let original = "\u{feff}[GlobalSettings]\r\n\r\n[DefaultBox]\r\nTitle=测试\r\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let result = render(&original, &["127.0.0.1:4567".parse().unwrap()]).unwrap();
    assert_eq!(&result[..2], &[255, 254]);
    let decoded = String::from_utf16(
        &result
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&v| u16::from_le_bytes(v))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(decoded.contains("Title=测试\r\n"));
    assert!(decoded.contains("NetworkEnableWFP=y\r\n"));
}
