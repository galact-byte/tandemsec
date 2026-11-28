mod common;

use common::{HAR, NUCLEI_LOG4J, TempData};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use tandem_project::{ExchangeFilter, FindingStatus, ObservationStatus};
use tandemsec::tui::App;

/// Renders the app and returns the screen as text, wide characters once.
fn screen(app: &mut App) -> String {
    let mut terminal = Terminal::new(TestBackend::new(140, 32)).unwrap();
    terminal.draw(|f| app.draw(f)).unwrap();
    let buf = terminal.backend().buffer();
    let mut lines = Vec::new();
    for y in 0..buf.area.height {
        let mut line = String::new();
        let mut skip = 0usize;
        for x in 0..buf.area.width {
            let symbol = buf[(x, y)].symbol();
            if skip > 0 {
                skip -= 1;
                continue;
            }
            line.push_str(symbol);
            skip = unicode_width(symbol).saturating_sub(1);
        }
        lines.push(line.trim_end().to_owned());
    }
    lines.join("\n")
}

/// Display width; the samples only use CJK as wide characters.
fn unicode_width(s: &str) -> usize {
    s.chars()
        .map(|c| match c as u32 {
            0x2E80..=0xA4CF | 0xAC00..=0xD7A3 | 0xF900..=0xFAFF | 0xFF00..=0xFF60 => 2,
            _ => 1,
        })
        .sum::<usize>()
        .max(1)
}

fn keys(app: &mut App, codes: &[KeyCode]) {
    for code in codes {
        app.handle(KeyEvent::from(*code));
    }
}

fn type_text(app: &mut App, text: &str) {
    for c in text.chars() {
        app.handle(KeyEvent::from(KeyCode::Char(c)));
    }
}

/// Data directory with one project holding the sample HAR and nuclei result.
fn sample() -> TempData {
    let data = TempData::new();
    data.ok(&["project", "new", "靶场"]);
    data.ok(&[
        "rule",
        "add",
        "-p",
        "靶场",
        "allow",
        "domain",
        "example.com",
    ]);
    let har = data.write("traffic.har", HAR.as_bytes());
    data.ok(&["import", "-p", "靶场", "har", &har]);
    let nuclei = data.write("nuclei.jsonl", NUCLEI_LOG4J.as_bytes());
    data.ok(&["import", "-p", "靶场", "nuclei", &nuclei]);
    data
}

fn open_first_project(data: &TempData) -> App {
    let mut app = App::new(data.path()).unwrap();
    let s = screen(&mut app);
    assert!(s.contains("靶场"), "{s}");
    keys(&mut app, &[KeyCode::Enter]);
    app
}

fn open_first_project_named(data: &TempData, name: &str) -> App {
    let mut app = App::new(data.path()).unwrap();
    let s = screen(&mut app);
    assert!(s.contains(name), "{s}");
    keys(&mut app, &[KeyCode::Enter]);
    app
}

#[test]
fn project_picker_lists_projects_and_opens_the_selected_one() {
    let data = sample();
    data.ok(&["project", "new", "第二个"]);
    let mut app = App::new(data.path()).unwrap();
    let s = screen(&mut app);
    assert!(s.contains("靶场") && s.contains("第二个"), "{s}");

    keys(&mut app, &[KeyCode::Down, KeyCode::Up, KeyCode::Enter]);
    let s = screen(&mut app);
    assert!(s.contains("https://app.example.com/login"), "{s}");
    assert!(s.contains("OUT") && s.contains("other.test"), "{s}");

    keys(&mut app, &[KeyCode::Esc]);
    assert!(screen(&mut app).contains("第二个"));
    keys(&mut app, &[KeyCode::Char('q')]);
    assert!(app.should_quit());
}

#[test]
fn traffic_is_filtered_and_shown_in_full() {
    let data = sample();
    let mut app = open_first_project(&data);
    keys(&mut app, &[KeyCode::Char('/')]);
    type_text(&mut app, "OTHER");
    keys(&mut app, &[KeyCode::Enter]);
    let s = screen(&mut app);
    assert!(
        s.contains("other.test") && !s.contains("app.example.com/login"),
        "{s}"
    );

    keys(&mut app, &[KeyCode::Char('/'), KeyCode::Backspace]);
    for _ in 0.."OTHER".len() {
        keys(&mut app, &[KeyCode::Backspace]);
    }
    type_text(&mut app, "login");
    keys(&mut app, &[KeyCode::Enter, KeyCode::Enter]);
    let s = screen(&mut app);
    for needle in [
        "POST https://app.example.com/login",
        "user=a&pass=b",
        "<html>ok</html>",
    ] {
        assert!(s.contains(needle), "missing {needle} in {s}");
    }
    keys(&mut app, &[KeyCode::Esc]);
    assert!(!screen(&mut app).contains("user=a&pass=b"));
}

#[test]
fn replay_from_the_traffic_view_is_checked_against_scope() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    data.ok(&[
        "rule",
        "add",
        "-p",
        "t",
        "allow",
        "domain",
        "example.com",
        "--ops",
        "passive",
    ]);
    let har = data.write("traffic.har", HAR.as_bytes());
    data.ok(&["import", "-p", "t", "har", &har]);
    let mut app = App::new(data.path()).unwrap();
    keys(&mut app, &[KeyCode::Enter, KeyCode::Char('r')]);
    let s = screen(&mut app);
    assert!(s.contains("outside authorized scope"), "{s}");
    let history = data
        .project()
        .exchanges(&ExchangeFilter::default())
        .unwrap();
    assert_eq!(history.len(), 3, "the refused replay is recorded");
    assert_eq!(screen(&mut app).matches("example.com/login").count(), 2);
}

#[test]
fn observations_are_promoted_and_findings_confirmed_with_a_reason() {
    let data = sample();
    let mut app = open_first_project(&data);
    keys(&mut app, &[KeyCode::Tab]);
    let s = screen(&mut app);
    assert!(
        s.contains("Apache Log4j2 RCE") && s.contains("critical"),
        "{s}"
    );

    keys(&mut app, &[KeyCode::Char('p'), KeyCode::Enter]);
    assert!(
        screen(&mut app).contains("reason"),
        "an empty reason is refused"
    );
    assert!(data.project().findings().unwrap().is_empty());

    keys(&mut app, &[KeyCode::Char('p')]);
    type_text(&mut app, "复现成功");
    keys(&mut app, &[KeyCode::Enter]);
    let obs = data.project().observations().unwrap().remove(0);
    assert_eq!(obs.status, ObservationStatus::Merged);

    keys(&mut app, &[KeyCode::Tab]);
    let s = screen(&mut app);
    assert!(
        s.contains("Apache Log4j2 RCE") && s.contains("triage"),
        "{s}"
    );
    keys(&mut app, &[KeyCode::Char('c')]);
    type_text(&mut app, "人工确认");
    keys(&mut app, &[KeyCode::Enter]);
    let finding = data.project().findings().unwrap().remove(0);
    assert_eq!(finding.status, FindingStatus::Confirmed);
    assert!(screen(&mut app).contains("confirmed"));

    keys(&mut app, &[KeyCode::Enter]);
    let s = screen(&mut app);
    assert!(s.contains("evidence:") && s.contains(&finding.id), "{s}");
}

#[test]
fn dismissing_an_observation_needs_a_reason_and_can_be_cancelled() {
    let data = sample();
    let mut app = open_first_project(&data);
    keys(&mut app, &[KeyCode::Tab, KeyCode::Char('d')]);
    type_text(&mut app, "误报");
    assert!(screen(&mut app).contains("Why dismiss it: 误报"));
    keys(&mut app, &[KeyCode::Esc]);
    assert!(!screen(&mut app).contains("Why dismiss it"));
    assert_eq!(
        data.project().observations().unwrap()[0].status,
        ObservationStatus::New
    );
    keys(&mut app, &[KeyCode::Char('d')]);
    type_text(&mut app, "误报");
    keys(&mut app, &[KeyCode::Enter]);
    assert_eq!(
        data.project().observations().unwrap()[0].status,
        ObservationStatus::Dismissed
    );
}

#[test]
fn code_observations_show_their_source() {
    let data = TempData::new();
    common::whitebox(&data, "白盒");
    let mut app = open_first_project_named(&data, "白盒");
    keys(&mut app, &[KeyCode::Tab]);
    let s = screen(&mut app);
    assert!(s.contains("java.sqli") && s.contains("java.stale"), "{s}");
    let titles: Vec<String> = data
        .project()
        .observations()
        .unwrap()
        .into_iter()
        .map(|o| o.title)
        .collect();
    for title in &titles {
        keys(&mut app, &[KeyCode::Enter]);
        let s = screen(&mut app);
        if title == "java.sqli" {
            assert!(s.contains("source:"), "{s}");
            assert!(s.contains("3 |         run(u);"), "{s}");
        } else {
            assert!(s.contains("source unavailable"), "{s}");
        }
        keys(&mut app, &[KeyCode::Esc, KeyCode::Down]);
    }
}

#[test]
fn rules_and_audit_status_are_shown() {
    let data = sample();
    let mut app = open_first_project(&data);
    keys(&mut app, &[KeyCode::Tab, KeyCode::Tab, KeyCode::Tab]);
    let s = screen(&mut app);
    assert!(s.contains("allow") && s.contains("example.com"), "{s}");
    assert!(s.contains("audit log intact"), "{s}");
}

#[test]
fn control_characters_from_targets_are_shown_escaped() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    let line = NUCLEI_LOG4J.replace("Apache Log4j2 RCE", "evil\\u001b[2Jtitle");
    let nuclei = data.write("nuclei.jsonl", line.as_bytes());
    data.ok(&["import", "-p", "t", "nuclei", &nuclei]);
    let mut app = App::new(data.path()).unwrap();
    keys(&mut app, &[KeyCode::Enter, KeyCode::Tab]);
    let s = screen(&mut app);
    assert!(s.contains("evil\\u{1b}[2Jtitle"), "{s}");
}
