//! Tag syntax and tree expansion.
//!
//! Supported tags:
//! - `{{path}}` value, `{{%path}}` image (alone in its paragraph)
//! - `{{#each path}}` … `{{/each}}`, `{{#if path}}` … `{{/if}}`
//!
//! A block either occupies whole paragraphs (paragraph loop) or starts and
//! ends in different table cells (row loop, repeats every row it spans).

use std::collections::HashSet;
use std::mem::take;

use serde_json::Value;

use crate::Issue;
use crate::image::{Image, Images};
use crate::xml::{Element, Node};

/// Widest an image is placed when the page size is unknown: 15 cm in EMU.
const DEFAULT_TEXT_WIDTH_EMU: u64 = 15 * 360_000;
const EMU_PER_TWIP: u64 = 635;
/// Word's default left + right cell padding (108 twips each, "Normal Table").
const DEFAULT_CELL_PADDING_TWIPS: u64 = 216;
/// EMU per pixel at 96 DPI.
const EMU_PER_PX: u64 = 9_525;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockKind {
    Each,
    If,
}

impl BlockKind {
    fn name(self) -> &'static str {
        match self {
            Self::Each => "each",
            Self::If => "if",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Tag {
    Value(String),
    Image(String),
    Open(BlockKind, String),
    Close(BlockKind),
}

enum Piece<'a> {
    Lit(&'a str),
    Tag(Tag, &'a str),
}

fn parse_tags(s: &str) -> Result<Vec<Piece<'_>>, String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(start) = rest.find("{{") {
        if start > 0 {
            out.push(Piece::Lit(&rest[..start]));
        }
        let after = &rest[start + 2..];
        let end = after
            .find("}}")
            .ok_or_else(|| format!("unterminated tag in {s:?}"))?;
        let raw = &rest[start..start + 2 + end + 2];
        out.push(Piece::Tag(classify(after[..end].trim())?, raw));
        rest = &after[end + 2..];
    }
    if !rest.is_empty() {
        out.push(Piece::Lit(rest));
    }
    Ok(out)
}

fn classify(inner: &str) -> Result<Tag, String> {
    let tag = if let Some(p) = inner.strip_prefix("#each") {
        Tag::Open(BlockKind::Each, block_path(p, inner)?)
    } else if let Some(p) = inner.strip_prefix("#if") {
        Tag::Open(BlockKind::If, block_path(p, inner)?)
    } else if inner == "/each" {
        Tag::Close(BlockKind::Each)
    } else if inner == "/if" {
        Tag::Close(BlockKind::If)
    } else if let Some(p) = inner.strip_prefix('%') {
        Tag::Image(path(p.trim(), inner)?)
    } else {
        Tag::Value(path(inner, inner)?)
    };
    Ok(tag)
}

fn block_path(rest: &str, inner: &str) -> Result<String, String> {
    if !rest.starts_with(char::is_whitespace) {
        return Err(format!("invalid block tag {{{{{inner}}}}}"));
    }
    path(rest.trim(), inner)
}

fn path(p: &str, inner: &str) -> Result<String, String> {
    let valid = !p.is_empty()
        && p.split('.').all(|seg| !seg.is_empty())
        && !p.contains(|c: char| c.is_whitespace() || "{}#/%".contains(c));
    if valid {
        Ok(p.to_owned())
    } else {
        Err(format!("invalid tag {{{{{inner}}}}}"))
    }
}

/// State shared while rendering one package.
pub(crate) struct Ctx<'i> {
    images: &'i Images,
    pub issues: Vec<Issue>,
    next_docpr_id: u32,
    /// Images placed in the current part: (image key, relationship id).
    pub part_images: Vec<(String, String)>,
    part_rel_ids: HashSet<String>,
    /// Width available for an image at the current position, innermost last.
    widths: Vec<u64>,
}

impl<'i> Ctx<'i> {
    pub fn new(images: &'i Images) -> Self {
        Self {
            images,
            issues: Vec::new(),
            next_docpr_id: 1,
            part_images: Vec::new(),
            part_rel_ids: HashSet::new(),
            widths: vec![DEFAULT_TEXT_WIDTH_EMU],
        }
    }

    /// Sets the page text width used outside tables.
    pub fn set_text_width(&mut self, emu: u64) {
        self.widths = vec![emu];
    }

    fn max_image_width(&self) -> u64 {
        self.widths
            .last()
            .copied()
            .unwrap_or(DEFAULT_TEXT_WIDTH_EMU)
    }

    pub fn begin_part(&mut self, existing_rel_ids: HashSet<String>) {
        self.part_images.clear();
        self.part_rel_ids = existing_rel_ids;
    }

    pub fn image(&self, key: &str) -> Option<&'i Image> {
        self.images.get(key)
    }

    fn image_rel(&mut self, key: &str) -> String {
        if let Some((_, id)) = self.part_images.iter().find(|(k, _)| k == key) {
            return id.clone();
        }
        let mut n = self.part_images.len() + 1;
        let id = loop {
            let candidate = format!("rIdTdImg{n}");
            if !self.part_rel_ids.contains(&candidate) {
                break candidate;
            }
            n += 1;
        };
        self.part_rel_ids.insert(id.clone());
        self.part_images.push((key.to_owned(), id.clone()));
        id
    }
}

// ---------------------------------------------------------------- normalise

/// Word splits typed text over several runs; move every `{{…}}` into the
/// run where it starts so later stages can treat a tag as one string.
pub(crate) fn normalize_tags(el: &mut Element) {
    if el.name == "w:p" {
        merge_paragraph(el);
    }
    for child in el.child_elements_mut() {
        normalize_tags(child);
    }
}

fn merge_paragraph(p: &mut Element) {
    let mut ts = Vec::new();
    collect_t(p, &mut ts);
    let texts: Vec<String> = ts.iter().map(|t| t.text()).collect();
    let full = texts.concat();
    if !full.contains("{{") {
        return;
    }
    let mut owner: Vec<usize> = Vec::with_capacity(full.len());
    for (i, t) in texts.iter().enumerate() {
        owner.extend(std::iter::repeat_n(i, t.len()));
    }
    let mut changed = false;
    let mut pos = 0;
    while let Some(s) = full[pos..].find("{{") {
        let start = pos + s;
        let Some(e) = full[start + 2..].find("}}") else {
            break;
        };
        let end = start + 2 + e + 2;
        let o = owner[start];
        if owner[start..end].iter().any(|&x| x != o) {
            owner[start..end].fill(o);
            changed = true;
        }
        pos = end;
    }
    if !changed {
        return;
    }
    let mut new_texts = vec![String::new(); ts.len()];
    for (i, ch) in full.char_indices() {
        new_texts[owner[i]].push(ch);
    }
    for (t, s) in ts.into_iter().zip(new_texts) {
        set_text(t, s);
    }
}

pub(crate) fn set_text(t: &mut Element, s: String) {
    t.children = if s.is_empty() {
        Vec::new()
    } else {
        vec![Node::Text(s)]
    };
    t.set_attr("xml:space", "preserve");
}

/// `w:t` elements of a paragraph, excluding nested paragraphs (text boxes).
pub(crate) fn collect_t<'a>(el: &'a mut Element, out: &mut Vec<&'a mut Element>) {
    for child in el.child_elements_mut() {
        if child.name == "w:t" {
            out.push(child);
        } else if child.name != "w:p" && child.name != "w:txbxContent" {
            collect_t(child, out);
        }
    }
}

pub(crate) fn para_text(el: &Element) -> String {
    let mut out = String::new();
    para_text_into(el, &mut out);
    out
}

fn para_text_into(el: &Element, out: &mut String) {
    for child in el.child_elements() {
        if child.name == "w:t" {
            out.push_str(&child.text());
        } else if child.name != "w:p" && child.name != "w:txbxContent" {
            para_text_into(child, out);
        }
    }
}

// ------------------------------------------------------------------ values

fn lookup<'d>(scope: &[&'d Value], path: &str) -> Option<&'d Value> {
    let mut segs = path.split('.');
    let first = segs.next()?;
    let mut cur = if first == "this" {
        *scope.last()?
    } else {
        scope.iter().rev().find_map(|v| get(v, first))?
    };
    for seg in segs {
        cur = get(cur, seg)?;
    }
    Some(cur)
}

fn get<'d>(v: &'d Value, key: &str) -> Option<&'d Value> {
    match v {
        Value::Object(m) => m.get(key),
        Value::Array(a) => key.parse::<usize>().ok().and_then(|i| a.get(i)),
        _ => None,
    }
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "是" } else { "否" }.to_owned()),
        Value::Null => Some(String::new()),
        Value::Array(_) | Value::Object(_) => None,
    }
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn iterations<'d>(
    ctx: &mut Ctx<'_>,
    kind: BlockKind,
    path: &str,
    scope: &[&'d Value],
) -> Vec<Vec<&'d Value>> {
    let value = lookup(scope, path);
    match kind {
        BlockKind::If if value.is_some_and(truthy) => vec![scope.to_vec()],
        BlockKind::If => Vec::new(),
        BlockKind::Each => match value {
            None => {
                ctx.issues.push(Issue::MissingValue(path.to_owned()));
                Vec::new()
            }
            Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| {
                    let mut s = scope.to_vec();
                    s.push(item);
                    s
                })
                .collect(),
            Some(_) => {
                ctx.issues.push(Issue::NotAList(path.to_owned()));
                Vec::new()
            }
        },
    }
}

// ------------------------------------------------------------------ render

/// Renders one node; containers may expand to zero or more nodes.
pub(crate) fn render_node(ctx: &mut Ctx<'_>, node: Node, scope: &[&Value]) -> Vec<Node> {
    let Node::Element(mut el) = node else {
        return vec![node];
    };
    match el.name.as_str() {
        "w:p" => vec![Node::Element(render_paragraph(ctx, el, scope))],
        "w:tbl" => {
            let children = take(&mut el.children);
            el.children = process_rows(ctx, children, scope);
            // Word rejects a table without rows.
            if el.child_elements().any(|e| e.name == "w:tr") {
                vec![Node::Element(el)]
            } else {
                Vec::new()
            }
        }
        _ => {
            let cell_width = (el.name == "w:tc").then(|| cell_width_emu(&el)).flatten();
            if let Some(w) = cell_width {
                ctx.widths.push(w);
            }
            let children = take(&mut el.children);
            el.children = process_container(ctx, children, scope);
            if cell_width.is_some() {
                ctx.widths.pop();
            }
            // Word rejects a cell without a paragraph.
            if el.name == "w:tc" && !el.child_elements().any(|e| e.name == "w:p") {
                el.children.push(Node::Element(Element::new("w:p")));
            }
            vec![Node::Element(el)]
        }
    }
}

#[derive(Clone)]
enum Seg {
    Node(Node),
    Block {
        kind: BlockKind,
        path: String,
        body: Vec<Seg>,
    },
}

fn process_container(ctx: &mut Ctx<'_>, children: Vec<Node>, scope: &[&Value]) -> Vec<Node> {
    let segs = build_segments(ctx, children);
    render_segments(ctx, segs, scope)
}

fn marker(node: &Node) -> Option<Tag> {
    match node {
        Node::Element(el) => paragraph_marker(el),
        _ => None,
    }
}

/// The block tag a paragraph consists of, if it holds nothing else.
fn paragraph_marker(el: &Element) -> Option<Tag> {
    if el.name != "w:p" {
        return None;
    }
    let text = para_text(el);
    match parse_tags(text.trim()).ok()?.as_slice() {
        [Piece::Tag(tag @ (Tag::Open(..) | Tag::Close(_)), _)] => Some(tag.clone()),
        _ => None,
    }
}

fn build_segments(ctx: &mut Ctx<'_>, children: Vec<Node>) -> Vec<Seg> {
    let mut stack: Vec<(BlockKind, String, Vec<Seg>)> = Vec::new();
    let mut out = Vec::new();
    let push = |stack: &mut Vec<(BlockKind, String, Vec<Seg>)>, out: &mut Vec<Seg>, seg| match stack
        .last_mut()
    {
        Some((_, _, body)) => body.push(seg),
        None => out.push(seg),
    };
    for node in children {
        match marker(&node) {
            Some(Tag::Open(kind, path)) => stack.push((kind, path, Vec::new())),
            Some(Tag::Close(kind)) => match stack.pop() {
                Some((open, path, body)) if open == kind => {
                    push(&mut stack, &mut out, Seg::Block { kind, path, body });
                }
                frame => {
                    ctx.issues
                        .push(Issue::UnexpectedClose(format!("/{}", kind.name())));
                    stack.extend(frame);
                }
            },
            _ => push(&mut stack, &mut out, Seg::Node(node)),
        }
    }
    while let Some((kind, path, body)) = stack.pop() {
        ctx.issues
            .push(Issue::UnclosedBlock(format!("#{} {path}", kind.name())));
        for seg in body {
            push(&mut stack, &mut out, seg);
        }
    }
    out
}

fn render_segments(ctx: &mut Ctx<'_>, segs: Vec<Seg>, scope: &[&Value]) -> Vec<Node> {
    let mut out = Vec::new();
    for seg in segs {
        match seg {
            Seg::Node(n) => out.extend(render_node(ctx, n, scope)),
            Seg::Block { kind, path, body } => {
                for child_scope in iterations(ctx, kind, &path, scope) {
                    out.extend(render_segments(ctx, body.clone(), &child_scope));
                }
            }
        }
    }
    out
}

fn render_paragraph(ctx: &mut Ctx<'_>, mut p: Element, scope: &[&Value]) -> Element {
    let text = para_text(&p);
    if let Ok(pieces) = parse_tags(text.trim())
        && let [Piece::Tag(Tag::Image(path), _)] = pieces.as_slice()
    {
        return image_paragraph(ctx, p, path, scope);
    }
    render_runs(ctx, &mut p, scope);
    p
}

fn render_runs(ctx: &mut Ctx<'_>, el: &mut Element, scope: &[&Value]) {
    let children = take(&mut el.children);
    let mut out = Vec::with_capacity(children.len());
    for child in children {
        match child {
            Node::Element(c) if c.name == "w:t" => out.extend(render_text(ctx, c, scope)),
            Node::Element(c) if c.name == "w:p" => {
                out.push(Node::Element(render_paragraph(ctx, c, scope)));
            }
            Node::Element(mut c) if c.name == "w:txbxContent" => {
                let inner = take(&mut c.children);
                c.children = process_container(ctx, inner, scope);
                out.push(Node::Element(c));
            }
            Node::Element(mut c) => {
                render_runs(ctx, &mut c, scope);
                out.push(Node::Element(c));
            }
            other => out.push(other),
        }
    }
    el.children = out;
}

fn render_text(ctx: &mut Ctx<'_>, t: Element, scope: &[&Value]) -> Vec<Node> {
    let text = t.text();
    if !text.contains("{{") {
        return vec![Node::Element(t)];
    }
    let pieces = match parse_tags(&text) {
        Ok(p) => p,
        Err(msg) => {
            ctx.issues.push(Issue::Syntax(msg));
            return vec![Node::Element(t)];
        }
    };
    let mut s = String::new();
    for piece in pieces {
        match piece {
            Piece::Lit(l) => s.push_str(l),
            Piece::Tag(Tag::Value(path), _) => match lookup(scope, &path).map(scalar) {
                Some(Some(v)) => s.push_str(&v),
                Some(None) => ctx.issues.push(Issue::NotAScalar(path)),
                None => ctx.issues.push(Issue::MissingValue(path)),
            },
            Piece::Tag(Tag::Image(path), _) => ctx.issues.push(Issue::ImageNotAlone(path)),
            Piece::Tag(_, raw) => ctx.issues.push(Issue::Syntax(format!(
                "{raw} must be alone in its paragraph or start and end in different table cells"
            ))),
        }
    }
    let s = s.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = Vec::new();
    for (i, line) in s.split('\n').enumerate() {
        if i > 0 {
            out.push(Node::Element(Element::new("w:br")));
        }
        let mut nt = Element {
            name: t.name.clone(),
            attrs: t.attrs.clone(),
            children: Vec::new(),
        };
        set_text(&mut nt, line.to_owned());
        out.push(Node::Element(nt));
    }
    out
}

/// Text width of a page from a `w:sectPr`, in EMU.
pub(crate) fn section_text_width_emu(sect: &Element) -> Option<u64> {
    let twips = |el: &Element, key: &str| el.attr(key)?.parse::<u64>().ok();
    let pg_sz = sect.child_elements().find(|e| e.name == "w:pgSz")?;
    let pg_mar = sect.child_elements().find(|e| e.name == "w:pgMar")?;
    let width =
        twips(pg_sz, "w:w")?.checked_sub(twips(pg_mar, "w:left")? + twips(pg_mar, "w:right")?)?;
    (width > 0).then_some(width * EMU_PER_TWIP)
}

/// Content width of a cell with a fixed `w:tcW`; other width types fall back
/// to the enclosing width.
fn cell_width_emu(tc: &Element) -> Option<u64> {
    let tc_w = tc
        .child_elements()
        .find(|e| e.name == "w:tcPr")?
        .child_elements()
        .find(|e| e.name == "w:tcW")?;
    if tc_w.attr("w:type") != Some("dxa") {
        return None;
    }
    let width = tc_w
        .attr("w:w")?
        .parse::<u64>()
        .ok()?
        .checked_sub(DEFAULT_CELL_PADDING_TWIPS)?;
    (width > 0).then_some(width * EMU_PER_TWIP)
}

fn image_paragraph(ctx: &mut Ctx<'_>, mut p: Element, path: &str, scope: &[&Value]) -> Element {
    let key = match lookup(scope, path) {
        Some(Value::String(k)) => k.clone(),
        Some(_) => {
            ctx.issues.push(Issue::NotAScalar(path.to_owned()));
            return p;
        }
        None => {
            ctx.issues.push(Issue::MissingValue(path.to_owned()));
            return p;
        }
    };
    let Some(image) = ctx.image(&key) else {
        ctx.issues.push(Issue::ImageNotFound(key));
        return p;
    };
    let rel_id = ctx.image_rel(&key);
    let max_width = ctx.max_image_width();
    p.children
        .retain(|n| matches!(n, Node::Element(e) if e.name == "w:pPr"));
    p.children
        .push(Node::Element(drawing_run(&rel_id, &key, image, max_width)));
    p
}

fn drawing_run(rel_id: &str, name: &str, image: &Image, max_width: u64) -> Element {
    let mut cx = u64::from(image.width_px) * EMU_PER_PX;
    let mut cy = u64::from(image.height_px) * EMU_PER_PX;
    if cx > max_width {
        cy = cy * max_width / cx;
        cx = max_width;
    }
    let (cx, cy) = (cx.to_string(), cy.to_string());
    const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
    const PIC: &str = "http://schemas.openxmlformats.org/drawingml/2006/picture";

    let pic = Element::new("pic:pic")
        .with_attr("xmlns:pic", PIC)
        .with_child(
            Element::new("pic:nvPicPr")
                .with_child(
                    Element::new("pic:cNvPr")
                        .with_attr("id", "0")
                        .with_attr("name", name),
                )
                .with_child(Element::new("pic:cNvPicPr")),
        )
        .with_child(
            Element::new("pic:blipFill")
                .with_child(Element::new("a:blip").with_attr("r:embed", rel_id))
                .with_child(Element::new("a:stretch").with_child(Element::new("a:fillRect"))),
        )
        .with_child(
            Element::new("pic:spPr")
                .with_child(
                    Element::new("a:xfrm")
                        .with_child(
                            Element::new("a:off")
                                .with_attr("x", "0")
                                .with_attr("y", "0"),
                        )
                        .with_child(
                            Element::new("a:ext")
                                .with_attr("cx", &cx)
                                .with_attr("cy", &cy),
                        ),
                )
                .with_child(
                    Element::new("a:prstGeom")
                        .with_attr("prst", "rect")
                        .with_child(Element::new("a:avLst")),
                ),
        );

    let inline = Element::new("wp:inline")
        .with_attr("distT", "0")
        .with_attr("distB", "0")
        .with_attr("distL", "0")
        .with_attr("distR", "0")
        .with_child(
            Element::new("wp:extent")
                .with_attr("cx", &cx)
                .with_attr("cy", &cy),
        )
        .with_child(
            Element::new("wp:effectExtent")
                .with_attr("l", "0")
                .with_attr("t", "0")
                .with_attr("r", "0")
                .with_attr("b", "0"),
        )
        // id is assigned in `finalize_ids` so it is unique across the package.
        .with_child(
            Element::new("wp:docPr")
                .with_attr("id", "0")
                .with_attr("name", name),
        )
        .with_child(
            Element::new("wp:cNvGraphicFramePr").with_child(
                Element::new("a:graphicFrameLocks")
                    .with_attr("xmlns:a", A)
                    .with_attr("noChangeAspect", "1"),
            ),
        )
        .with_child(
            Element::new("a:graphic")
                .with_attr("xmlns:a", A)
                .with_child(
                    Element::new("a:graphicData")
                        .with_attr("uri", PIC)
                        .with_child(pic),
                ),
        );

    Element::new("w:r").with_child(Element::new("w:drawing").with_child(inline))
}

// -------------------------------------------------------------- table rows

struct RowPair {
    open: (usize, usize),
    close: (usize, usize),
    kind: BlockKind,
    path: String,
}

/// Block tags of a row in document order: (cell index, alone in its paragraph, tag).
fn row_block_tags(row: &Element) -> Vec<(usize, bool, Tag)> {
    let mut out = Vec::new();
    for (ci, tc) in row
        .child_elements()
        .filter(|e| e.name == "w:tc")
        .enumerate()
    {
        for p in tc.child_elements().filter(|e| e.name == "w:p") {
            let text = para_text(p);
            let Ok(pieces) = parse_tags(&text) else {
                continue;
            };
            let alone = paragraph_marker(p).is_some();
            for piece in pieces {
                if let Piece::Tag(tag @ (Tag::Open(..) | Tag::Close(_)), _) = piece {
                    out.push((ci, alone, tag));
                }
            }
        }
    }
    out
}

/// Outermost blocks handled at row level. A block whose tags each sit alone
/// in a paragraph of the same cell is a paragraph loop and left to the cell.
fn row_pairs(rows: &[Node]) -> Vec<RowPair> {
    struct Open {
        at: (usize, usize),
        cell: usize,
        alone: bool,
        kind: BlockKind,
        path: String,
    }
    let mut stack: Vec<Open> = Vec::new();
    let mut pairs = Vec::new();
    for (ri, node) in rows.iter().enumerate() {
        let Node::Element(row) = node else { continue };
        if row.name != "w:tr" {
            continue;
        }
        for (ti, (cell, alone, tag)) in row_block_tags(row).into_iter().enumerate() {
            match tag {
                Tag::Open(kind, path) => stack.push(Open {
                    at: (ri, ti),
                    cell,
                    alone,
                    kind,
                    path,
                }),
                Tag::Close(kind) if stack.last().is_some_and(|top| top.kind == kind) => {
                    let Some(open) = stack.pop() else { continue };
                    let same_cell = open.at.0 == ri && open.cell == cell;
                    if !(same_cell && open.alone && alone) {
                        pairs.push(RowPair {
                            open: open.at,
                            close: (ri, ti),
                            kind,
                            path: open.path,
                        });
                    }
                }
                _ => {}
            }
        }
    }
    pairs.sort_by_key(|p| p.open);
    let mut outer: Vec<RowPair> = Vec::new();
    for pair in pairs {
        if outer.last().is_none_or(|o| pair.open > o.close) {
            outer.push(pair);
        }
    }
    outer
}

fn process_rows(ctx: &mut Ctx<'_>, nodes: Vec<Node>, scope: &[&Value]) -> Vec<Node> {
    let pairs = row_pairs(&nodes);
    let mut nodes: Vec<Option<Node>> = nodes.into_iter().map(Some).collect();
    let mut out = Vec::new();
    let mut pairs = pairs.into_iter().peekable();
    let mut i = 0;
    while i < nodes.len() {
        if let Some(pair) = pairs.next_if(|p| p.open.0 == i) {
            let mut body: Vec<Node> = (pair.open.0..=pair.close.0)
                .filter_map(|k| nodes[k].take())
                .collect();
            // Close first: when both are in one row, removing it keeps the open index valid.
            if let Some(Node::Element(last)) = body.last_mut() {
                strip_row_tag(last, pair.close.1);
            }
            if let Some(Node::Element(first)) = body.first_mut() {
                strip_row_tag(first, pair.open.1);
            }
            for child_scope in iterations(ctx, pair.kind, &pair.path, scope) {
                out.extend(process_rows(ctx, body.clone(), &child_scope));
            }
            i = pair.close.0 + 1;
        } else {
            if let Some(node) = nodes[i].take() {
                out.extend(render_node(ctx, node, scope));
            }
            i += 1;
        }
    }
    out
}

/// Removes the `n`-th block tag (as counted by `row_block_tags`) from a row.
fn strip_row_tag(row: &mut Element, n: usize) {
    let mut count = 0;
    for tc in row.child_elements_mut().filter(|e| e.name == "w:tc") {
        let paras = tc.children.iter().filter(|c| is_paragraph(c)).count();
        for idx in 0..tc.children.len() {
            let Node::Element(p) = &mut tc.children[idx] else {
                continue;
            };
            if p.name != "w:p" || !strip_nth_tag(p, n, &mut count) {
                continue;
            }
            // A tag typed on its own line would otherwise leave an empty line
            // in every repetition; a cell must keep at least one paragraph.
            if paras > 1 && is_blank_paragraph(p) {
                tc.children.remove(idx);
            }
            return;
        }
    }
}

fn is_paragraph(node: &Node) -> bool {
    matches!(node, Node::Element(e) if e.name == "w:p")
}

/// Removes the `n`-th block tag (counted across calls via `count`).
fn strip_nth_tag(p: &mut Element, n: usize, count: &mut usize) -> bool {
    let mut ts = Vec::new();
    collect_t(p, &mut ts);
    for t in ts {
        let text = t.text();
        let Ok(pieces) = parse_tags(&text) else {
            continue;
        };
        let mut kept = String::new();
        let mut hit = false;
        for piece in pieces {
            match piece {
                Piece::Tag(Tag::Open(..) | Tag::Close(_), raw) => {
                    if *count == n {
                        hit = true;
                    } else {
                        kept.push_str(raw);
                    }
                    *count += 1;
                }
                Piece::Tag(_, raw) | Piece::Lit(raw) => kept.push_str(raw),
            }
        }
        if hit {
            set_text(t, kept);
            return true;
        }
    }
    false
}

/// True when the paragraph shows nothing: no text and only plain runs.
fn is_blank_paragraph(p: &Element) -> bool {
    fn only_plain(el: &Element) -> bool {
        el.child_elements().all(|c| match c.name.as_str() {
            "w:pPr" | "w:rPr" | "w:proofErr" | "w:bookmarkStart" | "w:bookmarkEnd" => true,
            "w:t" => c.text().is_empty(),
            "w:r" => only_plain(c),
            _ => false,
        })
    }
    only_plain(p)
}

// ---------------------------------------------------------------- finalise

/// Gives every drawing a package-unique id and drops duplicated paragraph
/// ids that cloning produced; Word repairs files with either duplicated.
pub(crate) fn finalize_ids(root: &mut Element, ctx: &mut Ctx<'_>) {
    let mut para_ids = HashSet::new();
    finalize_into(root, ctx, &mut para_ids);
}

fn finalize_into(el: &mut Element, ctx: &mut Ctx<'_>, para_ids: &mut HashSet<String>) {
    if el.name == "wp:docPr" {
        el.set_attr("id", &ctx.next_docpr_id.to_string());
        ctx.next_docpr_id += 1;
    }
    if let Some(id) = el.attr("w14:paraId")
        && !para_ids.insert(id.to_owned())
    {
        el.attrs
            .retain(|(k, _)| k != "w14:paraId" && k != "w14:textId");
    }
    for child in el.child_elements_mut() {
        finalize_into(child, ctx, para_ids);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_tags() {
        assert_eq!(classify("a.b").unwrap(), Tag::Value("a.b".into()));
        assert_eq!(classify("% shot").unwrap(), Tag::Image("shot".into()));
        assert_eq!(
            classify("#each  items").unwrap(),
            Tag::Open(BlockKind::Each, "items".into())
        );
        assert!(classify("#eachitems").is_err());
        assert!(classify("a b").is_err());
        assert!(classify("").is_err());
        assert!(classify("a..b").is_err());
    }

    #[test]
    fn unterminated_tag_is_error() {
        assert!(parse_tags("x {{a").is_err());
    }

    #[test]
    fn lookup_falls_back_to_outer_scope() {
        let root = serde_json::json!({"a": 1, "items": [{"b": 2}]});
        let item = &root["items"][0];
        let scope = [&root, item];
        assert_eq!(lookup(&scope, "b"), Some(&serde_json::json!(2)));
        assert_eq!(lookup(&scope, "a"), Some(&serde_json::json!(1)));
        assert_eq!(lookup(&scope, "this.b"), Some(&serde_json::json!(2)));
        assert_eq!(lookup(&scope, "items.0.b"), Some(&serde_json::json!(2)));
        assert_eq!(lookup(&scope, "nope"), None);
    }
}
