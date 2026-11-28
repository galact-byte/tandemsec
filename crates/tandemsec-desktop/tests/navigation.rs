use tandemsec_desktop::stays_inside;
use url::Url;

fn start() -> Url {
    Url::parse("http://127.0.0.1:41234/?token=abc").unwrap()
}

fn inside(target: &str) -> bool {
    stays_inside(&start(), &Url::parse(target).unwrap())
}

#[test]
fn pages_of_the_local_server_stay_in_the_window() {
    assert!(inside("http://127.0.0.1:41234/"));
    assert!(inside("http://127.0.0.1:41234/#findings"));
    assert!(inside("http://127.0.0.1:41234/api/projects"));
}

#[test]
fn everything_else_is_refused() {
    assert!(!inside("http://127.0.0.1:41235/"), "other port");
    assert!(!inside("http://localhost:41234/"), "other host name");
    assert!(!inside("https://127.0.0.1:41234/"), "other scheme");
    assert!(!inside("http://example.com/"));
    assert!(!inside("file:///C:/Windows/win.ini"));
    assert!(!inside("javascript:alert(1)"));
}

#[test]
fn webview_files_stay_in_the_data_directory() {
    let data = std::path::Path::new("portable").join("tandemsec-data");
    assert_eq!(tandemsec_desktop::webview_dir(&data), data.join("webview"));
}
