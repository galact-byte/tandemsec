//! Terminal workbench: pick a project, browse traffic, triage observations
//! and findings, check scope and the audit log.
//!
//! State changes go through the same `Project` methods as the command line,
//! so authorization, reasons and the audit log apply unchanged.

use std::path::{Path, PathBuf};

use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::Line;
use ratatui::widgets::{Block, Paragraph, Row, Table, TableState, Wrap};
use tandem_project::{
    Actor, Asset, Exchange, ExchangeFilter, Finding, FindingStatus, Location, Observation,
    ObservationStatus, Project, ProjectInfo, Rule, Workspace,
};
use tandem_proxy::ReplayRequest;

use crate::{
    Result, audit_text, clean, exchange_text, finding_text, format_ms, open, replay_request,
    scope_mark, source_text, status_text,
};

/// Traffic list size; older exchanges are reached with the URL filter.
const TRAFFIC_LIMIT: u32 = 2000;
const REPLAY_TIMEOUT_SECS: u64 = 30;

/// Runs the terminal UI until the user quits.
pub fn run(data: &Path) -> Result<()> {
    let mut app = App::new(data)?;
    let mut terminal = ratatui::try_init()?;
    let result = (|| -> Result<()> {
        while !app.should_quit() {
            terminal.draw(|f| app.draw(f))?;
            // Windows also reports key releases; act on presses only.
            if let Event::Key(key) = event::read()?
                && key.kind != KeyEventKind::Release
            {
                app.handle(key);
            }
        }
        Ok(())
    })();
    ratatui::restore();
    result
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Traffic,
    Observations,
    Findings,
    Scope,
}

const TABS: [(Tab, &str); 4] = [
    (Tab::Traffic, "Traffic"),
    (Tab::Observations, "Observations"),
    (Tab::Findings, "Findings"),
    (Tab::Scope, "Scope & audit"),
];

enum Action {
    Filter,
    Promote(String),
    Dismiss(String),
    SetStatus(String, FindingStatus),
}

struct Prompt {
    action: Action,
    label: String,
    input: String,
}

struct Detail {
    title: String,
    text: String,
    scroll: u16,
}

struct Opened {
    project: Project,
    name: String,
    tab: Tab,
    filter: String,
    all_observations: bool,
    exchanges: Vec<Exchange>,
    observations: Vec<Observation>,
    findings: Vec<Finding>,
    rules: Vec<Rule>,
    assets: Vec<Asset>,
    audit: std::result::Result<String, String>,
    /// Selection per list tab: traffic, observations, findings.
    selected: [TableState; 3],
    detail: Option<Detail>,
}

pub struct App {
    data: PathBuf,
    projects: Vec<ProjectInfo>,
    picker: TableState,
    opened: Option<Opened>,
    prompt: Option<Prompt>,
    message: Option<(bool, String)>,
    quit: bool,
}

impl App {
    pub fn new(data: &Path) -> Result<Self> {
        let projects = list_projects(data)?;
        Ok(Self {
            data: data.to_owned(),
            picker: TableState::default().with_selected((!projects.is_empty()).then_some(0)),
            projects,
            opened: None,
            prompt: None,
            message: None,
            quit: false,
        })
    }

    pub fn should_quit(&self) -> bool {
        self.quit
    }

    /// Applies one key press. Failures are shown on the status line.
    pub fn handle(&mut self, key: KeyEvent) {
        if self.prompt.is_some() {
            self.handle_prompt(key.code);
            return;
        }
        self.message = None;
        let result = if self.opened.is_some() {
            self.handle_project(key.code)
        } else {
            self.handle_picker(key.code)
        };
        if let Err(e) = result {
            self.message = Some((true, clean(&e.to_string())));
        }
    }

    fn handle_picker(&mut self, code: KeyCode) -> Result<()> {
        match code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Up | KeyCode::Char('k') => self.picker.select_previous(),
            KeyCode::Down | KeyCode::Char('j') => move_down(&mut self.picker, self.projects.len()),
            KeyCode::F(5) => {
                self.projects = list_projects(&self.data)?;
                clamp(&mut self.picker, self.projects.len());
            }
            KeyCode::Enter => {
                if let Some(info) = self.picker.selected().and_then(|i| self.projects.get(i)) {
                    let mut opened = Opened::new(open(&self.data, &info.id)?, info.name.clone());
                    opened.refresh()?;
                    self.opened = Some(opened);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_project(&mut self, code: KeyCode) -> Result<()> {
        let Some(o) = self.opened.as_mut() else {
            return Ok(());
        };
        if let Some(d) = o.detail.as_mut() {
            match code {
                KeyCode::Esc | KeyCode::Enter => o.detail = None,
                KeyCode::Char('q') => self.quit = true,
                KeyCode::Up | KeyCode::Char('k') => d.scroll = d.scroll.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => d.scroll = d.scroll.saturating_add(1),
                KeyCode::PageUp => d.scroll = d.scroll.saturating_sub(20),
                KeyCode::PageDown => d.scroll = d.scroll.saturating_add(20),
                KeyCode::Home => d.scroll = 0,
                _ => {}
            }
            return Ok(());
        }
        match code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Esc => {
                self.opened = None;
                return Ok(());
            }
            KeyCode::Tab => o.switch_tab(1)?,
            KeyCode::BackTab => o.switch_tab(TABS.len() - 1)?,
            KeyCode::F(5) => o.refresh()?,
            KeyCode::Up | KeyCode::Char('k') => {
                if let Some(s) = o.state_mut() {
                    s.select_previous();
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                let len = o.list_len();
                if let Some(s) = o.state_mut() {
                    move_down(s, len);
                }
            }
            KeyCode::PageUp => {
                if let Some(s) = o.state_mut() {
                    s.scroll_up_by(20);
                }
            }
            KeyCode::PageDown => {
                let len = o.list_len();
                if let Some(s) = o.state_mut() {
                    s.scroll_down_by(20);
                    clamp(s, len);
                }
            }
            KeyCode::Enter => o.open_detail()?,
            KeyCode::Char(c) => self.prompt = o.command(c, &mut self.message)?,
            _ => {}
        }
        Ok(())
    }

    fn handle_prompt(&mut self, code: KeyCode) {
        let Some(prompt) = self.prompt.as_mut() else {
            return;
        };
        match code {
            KeyCode::Esc => self.prompt = None,
            KeyCode::Backspace => {
                prompt.input.pop();
            }
            KeyCode::Char(c) if !c.is_control() => prompt.input.push(c),
            KeyCode::Enter => {
                if let (Some(prompt), Some(o)) = (self.prompt.take(), self.opened.as_mut()) {
                    self.message = match o.submit(prompt.action, &prompt.input) {
                        Ok(done) => done.map(|m| (false, m)),
                        Err(e) => Some((true, clean(&e.to_string()))),
                    };
                }
            }
            _ => {}
        }
    }

    pub fn draw(&mut self, frame: &mut Frame) {
        let [body, status, help] = Layout::vertical([
            Constraint::Fill(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .areas(frame.area());
        let keys = match &mut self.opened {
            None => {
                draw_picker(frame, body, &self.projects, &mut self.picker);
                "Enter open  F5 reload  q quit"
            }
            Some(o) => o.draw(frame, body),
        };
        let status_line = match (&self.prompt, &self.message) {
            (Some(p), _) => Line::from(format!("{}: {}_", p.label, clean(&p.input))).bold(),
            (None, Some((true, m))) => Line::from(first_line(m)).red(),
            (None, Some((false, m))) => Line::from(first_line(m)).green(),
            (None, None) => Line::default(),
        };
        frame.render_widget(Paragraph::new(status_line), status);
        let keys = if self.prompt.is_some() {
            "Enter confirm  Esc cancel"
        } else {
            keys
        };
        frame.render_widget(Paragraph::new(keys).dim(), help);
    }
}

/// Oldest first, so the list order is stable while projects are added.
fn list_projects(data: &Path) -> Result<Vec<ProjectInfo>> {
    let mut projects = Workspace::open(data)?.list_projects()?;
    projects.sort_by(|a, b| (a.created_at, &a.name).cmp(&(b.created_at, &b.name)));
    Ok(projects)
}

fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or("").to_owned()
}

fn move_down(state: &mut TableState, len: usize) {
    if len == 0 {
        state.select(None);
    } else {
        let next = state.selected().map_or(0, |i| (i + 1).min(len - 1));
        state.select(Some(next));
    }
}

fn clamp(state: &mut TableState, len: usize) {
    match (len, state.selected()) {
        (0, _) => state.select(None),
        (_, None) => state.select(Some(0)),
        (_, Some(i)) if i >= len => state.select(Some(len - 1)),
        _ => {}
    }
}

fn highlight(table: Table<'_>) -> Table<'_> {
    table
        .row_highlight_style(Style::new().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ")
}

fn draw_picker(frame: &mut Frame, area: Rect, projects: &[ProjectInfo], state: &mut TableState) {
    let block = Block::bordered().title(" tandemsec · projects ");
    if projects.is_empty() {
        let text = "No projects yet. Create one with: tandemsec project new <name>";
        frame.render_widget(Paragraph::new(text).block(block), area);
        return;
    }
    let rows = projects.iter().map(|p| {
        Row::new([
            clean(&p.name),
            p.scenario.to_string(),
            p.status.to_string(),
            p.id.clone(),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Fill(1),
            Constraint::Length(10),
            Constraint::Length(9),
            Constraint::Length(36),
        ],
    )
    .header(Row::new(["Name", "Scenario", "Status", "Id"]).bold())
    .block(block);
    frame.render_stateful_widget(highlight(table), area, state);
}

impl Opened {
    fn new(project: Project, name: String) -> Self {
        Self {
            project,
            name,
            tab: Tab::Traffic,
            filter: String::new(),
            all_observations: false,
            exchanges: Vec::new(),
            observations: Vec::new(),
            findings: Vec::new(),
            rules: Vec::new(),
            assets: Vec::new(),
            audit: Ok(String::new()),
            selected: Default::default(),
            detail: None,
        }
    }

    /// Reloads every list from the database; other processes (the proxy,
    /// imports) may have written since.
    fn refresh(&mut self) -> Result<()> {
        let filter = ExchangeFilter {
            url_contains: (!self.filter.is_empty()).then(|| self.filter.clone()),
            limit: Some(TRAFFIC_LIMIT),
            ..ExchangeFilter::default()
        };
        self.exchanges = self.project.exchanges(&filter)?;
        let all = self.all_observations;
        self.observations = self.project.observations()?;
        self.observations
            .retain(|o| all || o.status == ObservationStatus::New);
        self.findings = self.project.findings()?;
        self.rules = self.project.rules()?;
        self.assets = self.project.assets()?;
        self.audit = audit_text(&self.project).map_err(|e| e.to_string());
        let lens = [
            self.exchanges.len(),
            self.observations.len(),
            self.findings.len(),
        ];
        for (state, len) in self.selected.iter_mut().zip(lens) {
            clamp(state, len);
        }
        Ok(())
    }

    fn switch_tab(&mut self, step: usize) -> Result<()> {
        let i = TABS.iter().position(|(t, _)| *t == self.tab).unwrap_or(0);
        self.tab = TABS[(i + step) % TABS.len()].0;
        self.refresh()
    }

    fn list_index(&self) -> Option<usize> {
        match self.tab {
            Tab::Traffic => Some(0),
            Tab::Observations => Some(1),
            Tab::Findings => Some(2),
            Tab::Scope => None,
        }
    }

    fn state_mut(&mut self) -> Option<&mut TableState> {
        self.list_index().map(|i| &mut self.selected[i])
    }

    fn list_len(&self) -> usize {
        match self.tab {
            Tab::Traffic => self.exchanges.len(),
            Tab::Observations => self.observations.len(),
            Tab::Findings => self.findings.len(),
            Tab::Scope => 0,
        }
    }

    fn selected<'a, T>(&self, items: &'a [T], list: usize) -> Option<&'a T> {
        self.selected[list].selected().and_then(|i| items.get(i))
    }

    fn open_detail(&mut self) -> Result<()> {
        let detail = match self.tab {
            Tab::Traffic => match self.selected(&self.exchanges, 0) {
                Some(e) => Some(Detail {
                    title: format!(" exchange {} ", e.id),
                    text: exchange_text(&self.project, e)?,
                    scroll: 0,
                }),
                None => None,
            },
            Tab::Observations => self
                .selected(&self.observations, 1)
                .map(|o| observation_text(&self.project, o)),
            Tab::Findings => match self.selected(&self.findings, 2) {
                Some(f) => Some(Detail {
                    title: format!(" finding {} ", f.id),
                    text: finding_text(&self.project, &f.id)?,
                    scroll: 0,
                }),
                None => None,
            },
            Tab::Scope => None,
        };
        self.detail = detail;
        Ok(())
    }

    /// Single-letter commands; those that change state ask for input first.
    fn command(&mut self, c: char, message: &mut Option<(bool, String)>) -> Result<Option<Prompt>> {
        let prompt = |action, label: &str, input: String| {
            Some(Prompt {
                action,
                label: label.to_owned(),
                input,
            })
        };
        Ok(match (self.tab, c) {
            (Tab::Traffic, '/') => prompt(Action::Filter, "URL contains", self.filter.clone()),
            (Tab::Traffic, 'r') => {
                if let Some(e) = self.selected(&self.exchanges, 0) {
                    let id = e.id.clone();
                    let request = ReplayRequest::from_history(&self.project, &id)?;
                    let result =
                        replay_request(&mut self.project, request, false, REPLAY_TIMEOUT_SECS);
                    self.refresh()?;
                    let replayed = result?;
                    *message = Some((
                        false,
                        match replayed.status {
                            Some(s) => format!("replayed {id}: {s}"),
                            None => format!(
                                "replayed {id}: no response ({})",
                                clean(replayed.error.as_deref().unwrap_or("unknown error"))
                            ),
                        },
                    ));
                }
                None
            }
            (Tab::Observations, 'a') => {
                self.all_observations = !self.all_observations;
                self.refresh()?;
                None
            }
            (Tab::Observations, 'p' | 'd') => match self.selected(&self.observations, 1) {
                Some(o) if c == 'p' => prompt(
                    Action::Promote(o.id.clone()),
                    "Why is this a finding",
                    String::new(),
                ),
                Some(o) => prompt(
                    Action::Dismiss(o.id.clone()),
                    "Why dismiss it",
                    String::new(),
                ),
                None => None,
            },
            (Tab::Findings, _) => {
                let status = match c {
                    'c' => FindingStatus::Confirmed,
                    'f' => FindingStatus::FalsePositive,
                    'n' => FindingStatus::NotApplicable,
                    'i' => FindingStatus::InsufficientEvidence,
                    'x' => FindingStatus::Fixed,
                    't' => FindingStatus::PendingRetest,
                    _ => return Ok(None),
                };
                self.selected(&self.findings, 2).and_then(|f| {
                    prompt(
                        Action::SetStatus(f.id.clone(), status),
                        &format!("Why mark it {status}"),
                        String::new(),
                    )
                })
            }
            _ => None,
        })
    }

    fn submit(&mut self, action: Action, input: &str) -> Result<Option<String>> {
        let done = match action {
            Action::Filter => {
                self.filter = input.trim().to_owned();
                self.selected[0].select(Some(0));
                None
            }
            Action::Promote(id) => {
                let ids = self.project.promote_observations(&[id.as_str()], input)?;
                Some(format!("{id} -> finding {}", ids.join(", ")))
            }
            Action::Dismiss(id) => {
                self.project.dismiss_observation(&id, input)?;
                Some(format!("dismissed {id}"))
            }
            Action::SetStatus(id, status) => {
                self.project
                    .set_finding_status(&id, status, Actor::Human, input)?;
                Some(format!("{id}: {status}"))
            }
        };
        self.refresh()?;
        Ok(done)
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect) -> &'static str {
        let tabs: Vec<String> = TABS
            .iter()
            .map(|(t, name)| {
                if *t == self.tab {
                    format!("[{name}]")
                } else {
                    format!(" {name} ")
                }
            })
            .collect();
        let title = format!(" {} · {} ", clean(&self.name), tabs.join(" "));
        let block = Block::bordered().title(title);
        if let Some(d) = &self.detail {
            let text = Paragraph::new(d.text.as_str())
                .wrap(Wrap { trim: false })
                .scroll((d.scroll, 0))
                .block(block.title_bottom(d.title.as_str()));
            frame.render_widget(text, area);
            return "↑↓ PgUp PgDn scroll  Esc back  q quit";
        }
        let offset = time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC);
        match self.tab {
            Tab::Traffic => {
                let rows = self.exchanges.iter().map(|e| {
                    Row::new([
                        format_ms(e.started_at, offset),
                        clean(&e.method),
                        status_text(e),
                        scope_mark(e.in_scope).to_owned(),
                        clean(&e.url),
                    ])
                });
                let filter = if self.filter.is_empty() {
                    String::new()
                } else {
                    format!(" filter: {} ", clean(&self.filter))
                };
                let table = Table::new(
                    rows,
                    [
                        Constraint::Length(19),
                        Constraint::Length(7),
                        Constraint::Length(3),
                        Constraint::Length(3),
                        Constraint::Fill(1),
                    ],
                )
                .header(Row::new(["Time", "Method", "St", "Sc", "URL"]).bold())
                .block(block.title_bottom(filter));
                frame.render_stateful_widget(highlight(table), area, &mut self.selected[0]);
                "Enter view  / filter URL  r replay  Tab next tab  F5 reload  Esc projects  q quit"
            }
            Tab::Observations => {
                let rows = self.observations.iter().map(|o| {
                    Row::new([
                        o.status.to_string(),
                        o.severity.map_or("-".to_owned(), |s| s.to_string()),
                        o.origin.to_string(),
                        clean(&o.title),
                        o.location
                            .as_ref()
                            .map_or(String::new(), |l| clean(&l.label())),
                    ])
                });
                let shown = if self.all_observations {
                    " all "
                } else {
                    " new only "
                };
                let table = Table::new(
                    rows,
                    [
                        Constraint::Length(9),
                        Constraint::Length(8),
                        Constraint::Length(5),
                        Constraint::Fill(2),
                        Constraint::Fill(1),
                    ],
                )
                .header(Row::new(["Status", "Severity", "From", "Title", "URL"]).bold())
                .block(block.title_bottom(shown));
                frame.render_stateful_widget(highlight(table), area, &mut self.selected[1]);
                "Enter view  p promote  d dismiss  a new/all  Tab next tab  Esc projects  q quit"
            }
            Tab::Findings => {
                let rows = self.findings.iter().map(|f| {
                    Row::new([
                        f.status.to_string(),
                        f.severity.to_string(),
                        clean(&f.title),
                        f.location
                            .as_ref()
                            .map_or(String::new(), |l| clean(&l.label())),
                    ])
                });
                let table = Table::new(
                    rows,
                    [
                        Constraint::Length(21),
                        Constraint::Length(8),
                        Constraint::Fill(2),
                        Constraint::Fill(1),
                    ],
                )
                .header(Row::new(["Status", "Severity", "Title", "URL"]).bold())
                .block(block);
                frame.render_stateful_widget(highlight(table), area, &mut self.selected[2]);
                "Enter view  c confirmed  f false positive  n n/a  i insufficient  x fixed  t retest  q quit"
            }
            Tab::Scope => {
                frame.render_widget(Paragraph::new(self.scope_text()).block(block), area);
                "Edit rules and assets with `tandemsec rule add` / `asset add`  Tab next tab  q quit"
            }
        }
    }

    fn scope_text(&self) -> String {
        let mut s = String::from("Rules\n");
        for r in &self.rules {
            s.push_str(&format!(
                "  {:<8} {:<5} {:<10} {:<24} {}\n",
                r.status,
                r.effect,
                r.target_kind,
                crate::operations(&r.operations),
                clean(&r.target)
            ));
        }
        s.push_str("\nAssets\n");
        for a in &self.assets {
            s.push_str(&format!(
                "  {:<12} {:<6} {:<5} {}\n",
                a.status,
                a.kind,
                a.origin,
                clean(&a.value)
            ));
        }
        s.push('\n');
        match &self.audit {
            Ok(text) => s.push_str(text),
            Err(e) => s.push_str(&format!("WARNING: {}", clean(e))),
        }
        s
    }
}

fn observation_text(project: &Project, o: &Observation) -> Detail {
    let mut s = format!(
        "title:    {}\nstatus:   {}\nseverity: {}\nclass:    {}\norigin:   {}\n",
        clean(&o.title),
        o.status,
        o.severity.map_or("-", |s| s.as_str()),
        clean(o.vuln_class.as_deref().unwrap_or("-")),
        o.origin
    );
    match &o.location {
        Some(Location::Http(l)) => s.push_str(&format!(
            "location: {} {}\n",
            clean(l.method.as_deref().unwrap_or("")),
            clean(&l.url)
        )),
        Some(l) => s.push_str(&format!("location: {}\n", clean(&l.label()))),
        None => {}
    }
    s.push_str(&source_text(project, o.location.as_ref()));
    if let Some(f) = &o.finding_id {
        s.push_str(&format!("finding:  {f}\n"));
    }
    s.push_str(&format!("\n{}", clean(o.detail.as_deref().unwrap_or(""))));
    Detail {
        title: format!(" observation {} ", o.id),
        text: s,
        scroll: 0,
    }
}
