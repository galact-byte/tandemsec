#![cfg(windows)]
use tandem_isolation::Driver;

#[test]
#[ignore = "requires the operator's installed Sandboxie driver; read-only"]
fn installed_driver_is_queried_without_loading_a_sandboxie_dll() {
    let driver = Driver::open().unwrap();
    let version = driver.version().unwrap();
    assert!(!version.is_empty());
    assert!(version.chars().next().unwrap().is_ascii_digit());
    let wfp = driver.wfp_enabled().unwrap();
    assert_eq!(driver.process_box(std::process::id()).unwrap(), None);
    assert!(driver.process_box(0).is_err());
    println!("driver_version={version}, wfp_enabled={wfp}, host_is_unsandboxed=true");
}
