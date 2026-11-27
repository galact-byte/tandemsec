//! Addressed edits that turn a sample report into a template.
//!
//! Body paragraphs are numbered `p0`, `p1`, … in document order and tables
//! `t0`, `t1`, …; rows are `t0.r1` and paragraphs in a cell `t0.r1.c0.p0`.
//! Content controls are transparent. Paragraphs in nested tables, text boxes,
//! headers and footers get no address and cannot be edited here.

use std::collections::HashMap;

use crate::template::{collect_t, para_text, set_text};
use crate::xml::{self, Element, Node};
use crate::{Media, RenderError, open, read_part, write_package};

/// Temporary attributes: an element's address, and a mark for deletion.
const OID: &str = "tandem-oid";
const DEL: &str = "tandem-del";
const DOCUMENT: &str = "word/document.xml";

/// An addressed paragraph and its visible text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub id: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edit {
    /// Replaces the first occurrence of `find` in paragraph `at`; the text may
    /// span several runs, the replacement takes the formatting of the first.
    Replace {
        at: String,
        find: String,
        with: String,
    },
    /// Puts `open` before the first cell's text of row `first` and `close`
    /// after the last cell's text of row `last`, in the same table.
    WrapRows {
        first: String,
        last: String,
        open: String,
        close: String,
    },
    /// Inserts paragraphs holding `open` before `first` and `close` after
    /// `last`; both must be in the same container.
    WrapParagraphs {
        first: String,
        last: String,
        open: String,
        close: String,
    },
    /// Deletes paragraphs `first..=last` or rows `first..=last` of one
    /// container, such as the extra findings of a sample report. Nothing
    /// else may be edited inside them.
    Remove { first: String, last: String },
}

#[derive(Debug, thiserror::Error)]
pub enum EditError {
    #[error(transparent)]
    Document(#[from] RenderError),
    #[error("unknown target {0}")]
    UnknownTarget(String),
    #[error("{at}: text {find:?} not found")]
    TextNotFound { at: String, find: String },
    #[error("{0}")]
    Invalid(String),
}

/// Addressed paragraphs of the document body, empty ones included.
pub fn outline(docx: &[u8]) -> Result<Vec<Block>, RenderError> {
    let (mut archive, _) = open(docx)?;
    let mut doc = xml::parse(&read_part(&mut archive, DOCUMENT)?)?;
    let body = body_mut(&mut doc.root)?;
    number_container(body, &mut Counters::default());
    let mut out = Vec::new();
    collect_blocks(body, &mut out);
    Ok(out)
}

/// Applies all edits or none. Blocks over the same range nest in list
/// order: the one listed first ends up innermost.
pub fn edit(docx: &[u8], edits: &[Edit]) -> Result<Vec<u8>, EditError> {
    let (mut archive, names) = open(docx)?;
    let mut doc = xml::parse(&read_part(&mut archive, DOCUMENT)?)?;
    let body = body_mut(&mut doc.root)?;
    number_container(body, &mut Counters::default());

    let mut places = HashMap::new();
    index_places(body, &mut Vec::new(), &mut places);
    let mut rows = Vec::new();
    let mut paras = Vec::new();
    let mut removed = Vec::new();
    let mut anchors = Vec::new();
    for (i, e) in edits.iter().enumerate() {
        match e {
            Edit::Replace { at, find, .. } => {
                anchors.push((at, place(&places, at, "w:p")?));
                if find.is_empty() {
                    return Err(EditError::Invalid(format!("{at}: empty text to replace")));
                }
            }
            Edit::WrapRows { first, last, .. } => {
                rows.push((i, span(&places, first, last, "w:tr")?));
                anchors.push((first, &places[first]));
                anchors.push((last, &places[last]));
            }
            Edit::WrapParagraphs { first, last, .. } => {
                paras.push((i, span(&places, first, last, "w:p")?));
                anchors.push((first, &places[first]));
                anchors.push((last, &places[last]));
            }
            Edit::Remove { first, last } => {
                let name = places.get(first).map_or("", |p| p.name.as_str());
                if name != "w:p" && name != "w:tr" {
                    return Err(EditError::UnknownTarget(first.clone()));
                }
                removed.push(span(&places, first, last, name)?);
            }
        }
    }
    check_nesting(&rows)?;
    check_nesting(&paras)?;
    for (id, a) in anchors {
        if removed.iter().any(|s| s.covers(a)) {
            return Err(EditError::Invalid(format!(
                "{id} is inside a removed range"
            )));
        }
    }
    for s in &removed {
        let parent = element_at(body, s.parent);
        for node in &mut parent.children[s.start..=s.end] {
            if let Node::Element(e) = node {
                e.set_attr(DEL, "");
            }
        }
    }

    for e in edits {
        if let Edit::Replace { at, find, with } = e {
            let p = find_mut(body, at).ok_or_else(|| EditError::UnknownTarget(at.clone()))?;
            if !replace_text(p, find, with) {
                return Err(EditError::TextNotFound {
                    at: at.clone(),
                    find: find.clone(),
                });
            }
        }
    }
    // Text added at a row's start goes in front of earlier additions, so the
    // innermost block is applied first; inserted paragraphs sit right next
    // to their anchor, so there the outermost block goes first.
    rows.sort_by_key(|(i, s)| (s.len, *i));
    for (i, _) in rows {
        if let Edit::WrapRows {
            first,
            last,
            open,
            close,
        } = &edits[i]
        {
            wrap_rows(body, first, last, open, close)?;
        }
    }
    paras.sort_by_key(|(i, s)| (std::cmp::Reverse(s.len), std::cmp::Reverse(*i)));
    for (i, _) in paras {
        if let Edit::WrapParagraphs {
            first,
            last,
            open,
            close,
        } = &edits[i]
        {
            insert_paragraph(body, first, open, 0)?;
            insert_paragraph(body, last, close, 1)?;
        }
    }

    drop_marked(&mut doc.root);
    strip_ids(&mut doc.root);
    let replaced = HashMap::from([(DOCUMENT.to_owned(), xml::write(&doc))]);
    Ok(write_package(
        &mut archive,
        &names,
        replaced,
        &Media::new(&names),
    )?)
}

fn body_mut(root: &mut Element) -> Result<&mut Element, RenderError> {
    root.child_elements_mut()
        .find(|e| e.name == "w:body")
        .ok_or_else(|| RenderError::Xml("w:body not found".into()))
}

// ------------------------------------------------------------- addressing

#[derive(Default)]
struct Counters {
    paragraphs: usize,
    tables: usize,
}

/// Numbers paragraphs and tables of the body, looking through content controls.
fn number_container(el: &mut Element, n: &mut Counters) {
    for child in el.child_elements_mut() {
        match child.name.as_str() {
            "w:p" => {
                child.set_attr(OID, &format!("p{}", n.paragraphs));
                n.paragraphs += 1;
            }
            "w:tbl" => {
                number_table(child, &format!("t{}", n.tables));
                n.tables += 1;
            }
            "w:sdt" => {
                for content in sdt_contents(child) {
                    number_container(content, n);
                }
            }
            _ => {}
        }
    }
}

fn number_table(tbl: &mut Element, id: &str) {
    for (r, row) in tbl
        .child_elements_mut()
        .filter(|e| e.name == "w:tr")
        .enumerate()
    {
        let row_id = format!("{id}.r{r}");
        row.set_attr(OID, &row_id);
        for (c, cell) in row
            .child_elements_mut()
            .filter(|e| e.name == "w:tc")
            .enumerate()
        {
            number_cell(cell, &format!("{row_id}.c{c}"), &mut 0);
        }
    }
}

fn number_cell(el: &mut Element, cell_id: &str, k: &mut usize) {
    for child in el.child_elements_mut() {
        match child.name.as_str() {
            "w:p" => {
                child.set_attr(OID, &format!("{cell_id}.p{k}"));
                *k += 1;
            }
            "w:sdt" => {
                for content in sdt_contents(child) {
                    number_cell(content, cell_id, k);
                }
            }
            _ => {}
        }
    }
}

fn sdt_contents(sdt: &mut Element) -> impl Iterator<Item = &mut Element> {
    sdt.child_elements_mut()
        .filter(|e| e.name == "w:sdtContent")
}

fn collect_blocks(el: &Element, out: &mut Vec<Block>) {
    for child in el.child_elements() {
        match (child.name.as_str(), child.attr(OID)) {
            ("w:p", Some(id)) => out.push(Block {
                id: id.to_owned(),
                text: para_text(child),
            }),
            _ => collect_blocks(child, out),
        }
    }
}

/// Where an addressed element sits: its parent's path and its index there.
struct Place {
    name: String,
    parent: Vec<usize>,
    index: usize,
}

fn index_places(el: &Element, path: &mut Vec<usize>, out: &mut HashMap<String, Place>) {
    for (i, child) in el.children.iter().enumerate() {
        let Node::Element(child) = child else {
            continue;
        };
        if let Some(id) = child.attr(OID) {
            out.insert(
                id.to_owned(),
                Place {
                    name: child.name.clone(),
                    parent: path.clone(),
                    index: i,
                },
            );
        }
        path.push(i);
        index_places(child, path, out);
        path.pop();
    }
}

fn place<'p>(
    places: &'p HashMap<String, Place>,
    id: &str,
    name: &str,
) -> Result<&'p Place, EditError> {
    places
        .get(id)
        .filter(|p| p.name == name)
        .ok_or_else(|| EditError::UnknownTarget(id.to_owned()))
}

#[derive(Clone, Copy)]
struct Span<'p> {
    parent: &'p [usize],
    start: usize,
    end: usize,
    len: usize,
}

impl Span<'_> {
    /// Whether the element at `p` is one of the span's elements or inside one.
    fn covers(&self, p: &Place) -> bool {
        let n = self.parent.len();
        let index = match p.parent.len() {
            len if len == n => p.index,
            len if len > n => p.parent[n],
            _ => return false,
        };
        p.parent[..n] == *self.parent && (self.start..=self.end).contains(&index)
    }
}

fn element_at<'a>(mut el: &'a mut Element, path: &[usize]) -> &'a mut Element {
    for &i in path {
        el = match &mut el.children[i] {
            Node::Element(child) => child,
            _ => unreachable!("paths only point at elements"),
        };
    }
    el
}

fn drop_marked(el: &mut Element) {
    el.children
        .retain(|n| !matches!(n, Node::Element(e) if e.attr(DEL).is_some()));
    for child in el.child_elements_mut() {
        drop_marked(child);
    }
}

fn span<'p>(
    places: &'p HashMap<String, Place>,
    first: &str,
    last: &str,
    name: &str,
) -> Result<Span<'p>, EditError> {
    let a = place(places, first, name)?;
    let b = place(places, last, name)?;
    if a.parent != b.parent {
        return Err(EditError::Invalid(format!(
            "{first} and {last} are not in the same container"
        )));
    }
    if a.index > b.index {
        return Err(EditError::Invalid(format!("{first} comes after {last}")));
    }
    Ok(Span {
        parent: &a.parent,
        start: a.index,
        end: b.index,
        len: b.index - a.index,
    })
}

/// Blocks in one container must nest or be disjoint.
fn check_nesting(spans: &[(usize, Span<'_>)]) -> Result<(), EditError> {
    for (i, (_, a)) in spans.iter().enumerate() {
        for (_, b) in &spans[i + 1..] {
            let crossing = a.parent == b.parent
                && ((a.start < b.start && b.start <= a.end && a.end < b.end)
                    || (b.start < a.start && a.start <= b.end && b.end < a.end));
            if crossing {
                return Err(EditError::Invalid("blocks overlap without nesting".into()));
            }
        }
    }
    Ok(())
}

fn find_mut<'a>(el: &'a mut Element, id: &str) -> Option<&'a mut Element> {
    if el.attr(OID) == Some(id) {
        return Some(el);
    }
    el.child_elements_mut().find_map(|c| find_mut(c, id))
}

fn parent_of_mut<'a>(el: &'a mut Element, id: &str) -> Option<(&'a mut Element, usize)> {
    let pos = el
        .children
        .iter()
        .position(|n| matches!(n, Node::Element(e) if e.attr(OID) == Some(id)));
    match pos {
        Some(i) => Some((el, i)),
        None => el.child_elements_mut().find_map(|c| parent_of_mut(c, id)),
    }
}

fn strip_ids(el: &mut Element) {
    el.attrs.retain(|(k, _)| k != OID);
    for child in el.child_elements_mut() {
        strip_ids(child);
    }
}

// ----------------------------------------------------------------- edits

fn replace_text(p: &mut Element, find: &str, with: &str) -> bool {
    let mut ts = Vec::new();
    collect_t(p, &mut ts);
    let texts: Vec<String> = ts.iter().map(|t| t.text()).collect();
    let full = texts.concat();
    let Some(start) = full.find(find) else {
        return false;
    };
    let end = start + find.len();
    let mut owner = Vec::with_capacity(full.len());
    for (i, t) in texts.iter().enumerate() {
        owner.extend(std::iter::repeat_n(i, t.len()));
    }
    let mut new_texts = vec![String::new(); ts.len()];
    for (b, ch) in full.char_indices() {
        if b == start {
            new_texts[owner[start]].push_str(with);
        }
        if !(start..end).contains(&b) {
            new_texts[owner[b]].push(ch);
        }
    }
    for (t, s) in ts.into_iter().zip(new_texts) {
        set_text(t, s);
    }
    true
}

fn wrap_rows(
    body: &mut Element,
    first: &str,
    last: &str,
    open: &str,
    close: &str,
) -> Result<(), EditError> {
    let row = find_mut(body, first).ok_or_else(|| EditError::UnknownTarget(first.into()))?;
    let p = row_paragraph(row, false).ok_or_else(|| no_cell_text(first))?;
    let at = p
        .children
        .iter()
        .take_while(|n| matches!(n, Node::Element(e) if e.name == "w:pPr"))
        .count();
    p.children.insert(at, Node::Element(text_run(open)));

    let row = find_mut(body, last).ok_or_else(|| EditError::UnknownTarget(last.into()))?;
    let p = row_paragraph(row, true).ok_or_else(|| no_cell_text(last))?;
    p.children.push(Node::Element(text_run(close)));
    Ok(())
}

fn no_cell_text(row: &str) -> EditError {
    EditError::Invalid(format!("{row} has no cell paragraph"))
}

/// First paragraph of the first cell, or last paragraph of the last cell.
fn row_paragraph(row: &mut Element, last: bool) -> Option<&mut Element> {
    let mut cells: Vec<&mut Element> = row
        .child_elements_mut()
        .filter(|e| e.name == "w:tc")
        .collect();
    let cell = if last {
        cells.pop()?
    } else {
        cells.into_iter().next()?
    };
    let mut ps = Vec::new();
    cell_paragraphs(cell, &mut ps);
    if last {
        ps.pop()
    } else {
        ps.into_iter().next()
    }
}

fn cell_paragraphs<'a>(el: &'a mut Element, out: &mut Vec<&'a mut Element>) {
    for child in el.child_elements_mut() {
        match child.name.as_str() {
            "w:p" => out.push(child),
            "w:sdt" => {
                for content in sdt_contents(child) {
                    cell_paragraphs(content, out);
                }
            }
            _ => {}
        }
    }
}

/// Inserts a paragraph holding `text` next to `anchor` (offset 0: before, 1: after).
fn insert_paragraph(
    body: &mut Element,
    anchor: &str,
    text: &str,
    offset: usize,
) -> Result<(), EditError> {
    let (parent, i) =
        parent_of_mut(body, anchor).ok_or_else(|| EditError::UnknownTarget(anchor.into()))?;
    let p = Element::new("w:p").with_child(text_run(text));
    parent.children.insert(i + offset, Node::Element(p));
    Ok(())
}

fn text_run(text: &str) -> Element {
    let mut t = Element::new("w:t").with_attr("xml:space", "preserve");
    t.children.push(Node::Text(text.to_owned()));
    Element::new("w:r").with_child(t)
}
