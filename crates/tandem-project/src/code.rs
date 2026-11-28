//! Code structure (design §9.1) and snippets for context minimization
//! (whitebox-data-protection §8).
//!
//! Everything here reads the read-only repository snapshot locally and
//! writes nothing. A snippet is the smallest useful unit to show a model:
//! the innermost function around a line, or a few lines around it, never a
//! whole file. Sending one still goes through the outbound gateway.

use std::fmt;
use std::fs;
use std::path::Path;

use tree_sitter::{Language, Node, Parser};

use crate::error::{Error, Result, invalid};
use crate::project::Project;
use crate::repository::normalize_file_path;

/// Files above this size are not parsed (typically minified or generated).
pub const MAX_PARSE_BYTES: u64 = 1024 * 1024;

/// Lines shown before and after a line that is in no function.
pub const SNIPPET_CONTEXT_LINES: u32 = 20;

/// A function longer than this is cut to a window around the line.
pub const MAX_SNIPPET_LINES: u32 = 80;

/// Characters kept per snippet line; longer lines end in [`LINE_CUT`].
pub const MAX_SNIPPET_LINE_CHARS: usize = 400;

const LINE_CUT: &str = " [line cut]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeLanguage {
    Java,
    Python,
    JavaScript,
}

impl CodeLanguage {
    /// By file extension; `None` for files without a parser.
    pub fn from_path(path: &str) -> Option<Self> {
        let ext = path.rsplit_once('.')?.1.to_ascii_lowercase();
        match ext.as_str() {
            "java" => Some(Self::Java),
            "py" | "pyw" => Some(Self::Python),
            "js" | "mjs" | "cjs" | "jsx" => Some(Self::JavaScript),
            _ => None,
        }
    }

    fn grammar(self) -> Language {
        match self {
            Self::Java => tree_sitter_java::LANGUAGE.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        }
    }
}

impl fmt::Display for CodeLanguage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Java => "java",
            Self::Python => "python",
            Self::JavaScript => "javascript",
        })
    }
}

/// Classes include interfaces, enums and records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    Class,
    Method,
    Function,
}

impl fmt::Display for SymbolKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Class => "class",
            Self::Method => "method",
            Self::Function => "function",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSymbol {
    pub file_path: String,
    pub language: CodeLanguage,
    pub kind: SymbolKind,
    pub name: String,
    /// Name of the enclosing class or function, if any.
    pub container: Option<String>,
    /// 1-based, inclusive.
    pub start_line: u32,
    pub end_line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedFile {
    pub file_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeOutline {
    /// Files that were parsed.
    pub files: u32,
    /// Ordered by file path, then by position in the file.
    pub symbols: Vec<CodeSymbol>,
    pub skipped: Vec<SkippedFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSnippet {
    pub repository_id: String,
    pub file_path: String,
    /// 1-based, inclusive.
    pub start_line: u32,
    pub end_line: u32,
    /// The lines joined with `\n`, without a final line break.
    pub text: String,
    /// The innermost function or method holding the requested line.
    pub symbol: Option<CodeSymbol>,
    /// Lines of the function or characters of a line were left out.
    pub truncated: bool,
}

impl Project {
    /// Classes, methods and functions of one file or, with `file` `None`,
    /// of every Java, Python and JavaScript file in the snapshot.
    pub fn code_outline(&self, repository_id: &str, file: Option<&str>) -> Result<CodeOutline> {
        let snapshot = self.repository(repository_id)?.snapshot_path;
        let files = match file {
            Some(file) => vec![snapshot_file(&snapshot, file)?],
            None => {
                let mut all = Vec::new();
                list_files(&snapshot, "", &mut all)?;
                all.sort();
                all.retain(|f| CodeLanguage::from_path(f).is_some());
                all
            }
        };
        let mut outline = CodeOutline {
            files: 0,
            symbols: Vec::new(),
            skipped: Vec::new(),
        };
        for file_path in files {
            let skip = |reason: String| SkippedFile {
                file_path: file_path.clone(),
                reason,
            };
            let Some(language) = CodeLanguage::from_path(&file_path) else {
                outline
                    .skipped
                    .push(skip("no parser for this file type".into()));
                continue;
            };
            let full = snapshot.join(&file_path);
            let size = fs::metadata(&full).map_err(|e| io(&full, e))?.len();
            if size > MAX_PARSE_BYTES {
                outline
                    .skipped
                    .push(skip(format!("larger than {} KiB", MAX_PARSE_BYTES / 1024)));
                continue;
            }
            let text = read_text(&full)?;
            outline
                .symbols
                .extend(symbols(&file_path, language, &text)?);
            outline.files += 1;
        }
        Ok(outline)
    }

    /// The innermost function or method holding `line`, cut to
    /// [`MAX_SNIPPET_LINES`] around it; outside functions, or in a file
    /// that is not parsed, [`SNIPPET_CONTEXT_LINES`] before and after it.
    pub fn code_snippet(&self, repository_id: &str, file: &str, line: u32) -> Result<CodeSnippet> {
        let snapshot = self.repository(repository_id)?.snapshot_path;
        let file_path = snapshot_file(&snapshot, file)?;
        let full = snapshot.join(&file_path);
        let size = fs::metadata(&full).map_err(|e| io(&full, e))?.len();
        let text = read_text(&full)?;
        let lines: Vec<&str> = text.lines().collect();
        let count = u32::try_from(lines.len()).unwrap_or(u32::MAX);
        if line == 0 || line > count {
            return Err(invalid("line", &line.to_string(), "not a line of the file"));
        }
        let symbol = match CodeLanguage::from_path(&file_path) {
            Some(language) if size <= MAX_PARSE_BYTES => {
                innermost_function(symbols(&file_path, language, &text)?, line)
            }
            _ => None,
        };
        let (start, end, mut truncated) = match &symbol {
            Some(s) if s.end_line - s.start_line + 1 > MAX_SNIPPET_LINES => {
                let half = MAX_SNIPPET_LINES / 2;
                let start = line.saturating_sub(half).max(s.start_line);
                let start = start.min(s.end_line + 1 - MAX_SNIPPET_LINES);
                (start, start + MAX_SNIPPET_LINES - 1, true)
            }
            Some(s) => (s.start_line, s.end_line, false),
            None => (
                line.saturating_sub(SNIPPET_CONTEXT_LINES).max(1),
                line.saturating_add(SNIPPET_CONTEXT_LINES).min(count),
                false,
            ),
        };
        let mut shown = Vec::new();
        for l in &lines[start as usize - 1..end as usize] {
            match l.char_indices().nth(MAX_SNIPPET_LINE_CHARS) {
                Some((at, _)) => {
                    shown.push(format!("{}{LINE_CUT}", &l[..at]));
                    truncated = true;
                }
                None => shown.push((*l).to_owned()),
            }
        }
        Ok(CodeSnippet {
            repository_id: repository_id.to_owned(),
            file_path,
            start_line: start,
            end_line: end,
            text: shown.join("\n"),
            symbol,
            truncated,
        })
    }
}

/// Normalized path of an existing regular file in the snapshot.
fn snapshot_file(snapshot: &Path, input: &str) -> Result<String> {
    let file_path = normalize_file_path(input)?;
    if !fs::symlink_metadata(snapshot.join(&file_path)).is_ok_and(|m| m.is_file()) {
        return Err(invalid(
            "file path",
            input,
            "not a file in the repository snapshot",
        ));
    }
    Ok(file_path)
}

/// Relative `/`-separated paths of the regular files below `dir`; links
/// are not followed.
fn list_files(dir: &Path, prefix: &str, out: &mut Vec<String>) -> Result<()> {
    for entry in fs::read_dir(dir).map_err(|e| io(dir, e))? {
        let entry = entry.map_err(|e| io(dir, e))?;
        let kind = entry.file_type().map_err(|e| io(&entry.path(), e))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if kind.is_dir() {
            list_files(&entry.path(), &rel, out)?;
        } else if kind.is_file() {
            out.push(rel);
        }
    }
    Ok(())
}

/// Source files are not always UTF-8 (GBK comments are common); invalid
/// bytes become U+FFFD so line numbers stay right.
fn read_text(path: &Path) -> Result<String> {
    let bytes = fs::read(path).map_err(|e| io(path, e))?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(text.strip_prefix('\u{feff}').unwrap_or(&text).to_owned())
}

fn io(path: &Path, source: std::io::Error) -> Error {
    Error::Io {
        path: path.to_owned(),
        source,
    }
}

fn innermost_function(symbols: Vec<CodeSymbol>, line: u32) -> Option<CodeSymbol> {
    symbols
        .into_iter()
        .filter(|s| s.kind != SymbolKind::Class && s.start_line <= line && line <= s.end_line)
        .max_by_key(|s| (s.start_line, u32::MAX - s.end_line))
}

fn symbols(file_path: &str, language: CodeLanguage, text: &str) -> Result<Vec<CodeSymbol>> {
    let mut parser = Parser::new();
    parser
        .set_language(&language.grammar())
        .map_err(|e| Error::Io {
            path: file_path.into(),
            source: std::io::Error::other(format!("{language} parser: {e}")),
        })?;
    let Some(tree) = parser.parse(text, None) else {
        return Ok(Vec::new());
    };
    let source = text.as_bytes();
    let mut found: Vec<CodeSymbol> = Vec::new();
    // Symbols whose node is still open, with the node's end byte.
    let mut open: Vec<(usize, usize)> = Vec::new();
    let mut cursor = tree.walk();
    loop {
        let node = cursor.node();
        while open
            .last()
            .is_some_and(|&(_, end)| end <= node.start_byte())
        {
            open.pop();
        }
        let parent = open.last().map(|&(i, _)| &found[i]);
        if let Some((kind, name)) = classify(language, node, source, parent.map(|p| p.kind)) {
            let symbol = CodeSymbol {
                file_path: file_path.to_owned(),
                language,
                kind,
                name,
                container: parent.map(|p| p.name.clone()),
                start_line: line_of(node.start_position().row),
                end_line: line_of(node.end_position().row),
            };
            open.push((found.len(), node.end_byte()));
            found.push(symbol);
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return Ok(found);
            }
        }
    }
}

fn classify(
    language: CodeLanguage,
    node: Node<'_>,
    source: &[u8],
    parent: Option<SymbolKind>,
) -> Option<(SymbolKind, String)> {
    let kind = match (language, node.kind()) {
        (
            CodeLanguage::Java,
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration",
        )
        | (CodeLanguage::Python, "class_definition")
        | (CodeLanguage::JavaScript, "class_declaration") => SymbolKind::Class,
        (
            CodeLanguage::Java,
            "method_declaration" | "constructor_declaration" | "compact_constructor_declaration",
        )
        | (CodeLanguage::JavaScript, "method_definition") => SymbolKind::Method,
        (CodeLanguage::Python, "function_definition") if parent == Some(SymbolKind::Class) => {
            SymbolKind::Method
        }
        (CodeLanguage::Python, "function_definition")
        | (CodeLanguage::JavaScript, "function_declaration" | "generator_function_declaration") => {
            SymbolKind::Function
        }
        // `const handler = (req) => {...}` and `var f = function () {...}`
        (CodeLanguage::JavaScript, "variable_declarator")
            if node.child_by_field_name("value").is_some_and(|v| {
                matches!(
                    v.kind(),
                    "arrow_function" | "function_expression" | "generator_function"
                )
            }) =>
        {
            SymbolKind::Function
        }
        _ => return None,
    };
    let name = node.child_by_field_name("name")?.utf8_text(source).ok()?;
    Some((kind, name.to_owned()))
}

fn line_of(row: usize) -> u32 {
    u32::try_from(row + 1).unwrap_or(u32::MAX)
}
