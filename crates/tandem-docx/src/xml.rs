//! Minimal mutable XML tree for OOXML parts.
//!
//! quick-xml is used only for parsing; serialisation is done here so that
//! qualified names and namespace declarations are written back exactly as
//! Word wrote them.

use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};

use crate::RenderError as Error;

#[derive(Clone, Debug, PartialEq)]
pub enum Node {
    Element(Element),
    Text(String),
    /// Comments and processing instructions, written back verbatim.
    Raw(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Element {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Node>,
}

#[derive(Clone, Debug)]
pub struct Document {
    pub prolog: Vec<String>,
    pub root: Element,
}

impl Element {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            attrs: Vec::new(),
            children: Vec::new(),
        }
    }

    pub fn with_attr(mut self, key: &str, value: &str) -> Self {
        self.set_attr(key, value);
        self
    }

    pub fn with_child(mut self, child: Element) -> Self {
        self.children.push(Node::Element(child));
        self
    }

    pub fn attr(&self, key: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub fn set_attr(&mut self, key: &str, value: &str) {
        match self.attrs.iter_mut().find(|(k, _)| k == key) {
            Some((_, v)) => value.clone_into(v),
            None => self.attrs.push((key.to_owned(), value.to_owned())),
        }
    }

    pub fn child_elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            _ => None,
        })
    }

    pub fn child_elements_mut(&mut self) -> impl Iterator<Item = &mut Element> {
        self.children.iter_mut().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            _ => None,
        })
    }

    /// Concatenated text of all descendant text nodes.
    pub fn text(&self) -> String {
        let mut out = String::new();
        collect_text(self, &mut out);
        out
    }
}

fn collect_text(el: &Element, out: &mut String) {
    for child in &el.children {
        match child {
            Node::Element(e) => collect_text(e, out),
            Node::Text(t) => out.push_str(t),
            Node::Raw(_) => {}
        }
    }
}

pub fn parse(bytes: &[u8]) -> Result<Document, Error> {
    let text = std::str::from_utf8(bytes).map_err(|e| Error::Xml(e.to_string()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut reader = Reader::from_str(text);
    let mut prolog = Vec::new();
    let mut stack: Vec<Element> = Vec::new();
    let mut root: Option<Element> = None;

    loop {
        let event = reader.read_event().map_err(|e| Error::Xml(e.to_string()))?;
        match event {
            Event::Start(start) => stack.push(start_element(&start)?),
            Event::Empty(start) => {
                let el = start_element(&start)?;
                attach(&mut stack, &mut root, Node::Element(el))?;
            }
            Event::End(_) => {
                let el = stack
                    .pop()
                    .ok_or_else(|| Error::Xml("unbalanced end tag".into()))?;
                attach(&mut stack, &mut root, Node::Element(el))?;
            }
            Event::Text(t) => push_text(&mut stack, &t.xml10_content()),
            Event::CData(c) => {
                push_text(&mut stack, &c);
            }
            Event::GeneralRef(r) => {
                let resolved = if r.is_char_ref() {
                    r.resolve_char_ref()
                        .map_err(|e| Error::Xml(e.to_string()))?
                        .map(String::from)
                } else {
                    resolve_predefined_entity(&r).map(str::to_owned)
                };
                let value = resolved.ok_or_else(|| Error::Xml("unknown entity".into()))?;
                push_text(&mut stack, &value);
            }
            Event::Decl(d) => prolog.push(format!("<?{}?>", &*d)),
            Event::PI(p) => raw(&mut stack, &mut prolog, format!("<?{}?>", &*p)),
            Event::Comment(c) => raw(&mut stack, &mut prolog, format!("<!--{}-->", &*c)),
            Event::DocType(_) => return Err(Error::Xml("DOCTYPE is not allowed".into())),
            Event::Eof => break,
        }
    }

    if !stack.is_empty() {
        return Err(Error::Xml("unclosed element".into()));
    }
    let root = root.ok_or_else(|| Error::Xml("missing root element".into()))?;
    Ok(Document { prolog, root })
}

fn start_element(start: &quick_xml::events::BytesStart<'_>) -> Result<Element, Error> {
    let name = start.name().0.to_owned();
    let mut attrs = Vec::new();
    for attr in start.attributes() {
        let attr = attr.map_err(|e| Error::Xml(e.to_string()))?;
        let key = attr.key.0.to_owned();
        let value = attr
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|e| Error::Xml(e.to_string()))?
            .into_owned();
        attrs.push((key, value));
    }
    Ok(Element {
        name,
        attrs,
        children: Vec::new(),
    })
}

fn attach(stack: &mut [Element], root: &mut Option<Element>, node: Node) -> Result<(), Error> {
    match stack.last_mut() {
        Some(parent) => parent.children.push(node),
        None => match node {
            Node::Element(el) if root.is_none() => *root = Some(el),
            _ => return Err(Error::Xml("content outside root element".into())),
        },
    }
    Ok(())
}

fn push_text(stack: &mut [Element], text: &str) {
    // Whitespace between top-level declarations has no parent and is dropped.
    if let Some(parent) = stack.last_mut() {
        if let Some(Node::Text(prev)) = parent.children.last_mut() {
            prev.push_str(text);
        } else {
            parent.children.push(Node::Text(text.to_owned()));
        }
    }
}

fn raw(stack: &mut [Element], prolog: &mut Vec<String>, s: String) {
    match stack.last_mut() {
        Some(parent) => parent.children.push(Node::Raw(s)),
        None => prolog.push(s),
    }
}

pub fn write(doc: &Document) -> Vec<u8> {
    let mut out = String::new();
    for p in &doc.prolog {
        out.push_str(p);
        if p.starts_with("<?xml") {
            out.push_str("\r\n");
        }
    }
    write_element(&doc.root, &mut out);
    out.into_bytes()
}

fn write_element(el: &Element, out: &mut String) {
    out.push('<');
    out.push_str(&el.name);
    for (k, v) in &el.attrs {
        out.push(' ');
        out.push_str(k);
        out.push_str("=\"");
        escape_into(v, out, true);
        out.push('"');
    }
    if el.children.is_empty() {
        out.push_str("/>");
        return;
    }
    out.push('>');
    for child in &el.children {
        match child {
            Node::Element(e) => write_element(e, out),
            Node::Text(t) => escape_into(t, out, false),
            Node::Raw(r) => out.push_str(r),
        }
    }
    out.push_str("</");
    out.push_str(&el.name);
    out.push('>');
}

fn escape_into(s: &str, out: &mut String, attr: bool) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attr => out.push_str("&quot;"),
            '\n' if attr => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            '\t' if attr => out.push_str("&#9;"),
            // Characters XML 1.0 forbids would make Word refuse the file.
            c if (c as u32) < 0x20 && !matches!(c, '\n' | '\t') => {}
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_keeps_prefixes_entities_and_comments() {
        let src = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="urn:w" w:a="x&amp;y"><!--c--><w:t xml:space="preserve"> a &lt; b &#x4E2D; </w:t><w:br/></w:document>"#;
        let doc = parse(src.as_bytes()).unwrap();
        let out = String::from_utf8(write(&doc)).unwrap();
        assert!(out.starts_with(r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#));
        assert!(out.contains(r#"<w:document xmlns:w="urn:w" w:a="x&amp;y">"#));
        assert!(out.contains("<!--c-->"));
        assert!(out.contains(r#"<w:t xml:space="preserve"> a &lt; b 中 </w:t><w:br/>"#));
    }

    #[test]
    fn rejects_doctype() {
        let src = r#"<!DOCTYPE x [<!ENTITY a "b">]><x/>"#;
        assert!(parse(src.as_bytes()).is_err());
    }

    #[test]
    fn drops_forbidden_control_chars() {
        let mut out = String::new();
        escape_into("a\u{1}b\tc", &mut out, false);
        assert_eq!(out, "ab\tc");
    }
}
