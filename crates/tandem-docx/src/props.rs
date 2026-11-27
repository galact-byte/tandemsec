//! Custom document properties (`docProps/custom.xml`).
//!
//! Word shows them under File > Properties and keeps them when the document
//! is edited and saved, which makes them a durable place for markers such as
//! "this template is still a draft".

use std::collections::HashMap;

use crate::xml::{self, Document, Element, Node};
use crate::{CONTENT_TYPES, Media, NS_RELS, RenderError, open, read_part, write_package};

const PART: &str = "docProps/custom.xml";
const PACKAGE_RELS: &str = "_rels/.rels";
const NS_CUSTOM: &str = "http://schemas.openxmlformats.org/officeDocument/2006/custom-properties";
const NS_VT: &str = "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes";
const REL_CUSTOM: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/custom-properties";
const TYPE_CUSTOM: &str = "application/vnd.openxmlformats-officedocument.custom-properties+xml";
/// The format id Office uses for user-defined properties.
const FMTID_USER: &str = "{D5CDD505-2E9C-101B-9397-08002B2CF9AE}";
const PROLOG: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#;

/// Text value of a custom property, `None` when it is not set.
pub fn custom_property(docx: &[u8], name: &str) -> Result<Option<String>, RenderError> {
    let (mut archive, names) = open(docx)?;
    if !names.iter().any(|n| n == PART) {
        return Ok(None);
    }
    let doc = xml::parse(&read_part(&mut archive, PART)?)?;
    Ok(doc
        .root
        .child_elements()
        .find(|p| is_property(p, name))
        .map(|p| p.child_elements().map(Element::text).collect()))
}

/// Sets a text property, or removes it with `None`.
pub fn set_custom_property(
    docx: &[u8],
    name: &str,
    value: Option<&str>,
) -> Result<Vec<u8>, RenderError> {
    let (mut archive, names) = open(docx)?;
    let exists = names.iter().any(|n| n == PART);
    if !exists && value.is_none() {
        return Ok(docx.to_vec());
    }
    let mut doc = match exists {
        true => xml::parse(&read_part(&mut archive, PART)?)?,
        false => Document {
            prolog: vec![PROLOG.into()],
            root: Element::new("Properties")
                .with_attr("xmlns", NS_CUSTOM)
                .with_attr("xmlns:vt", NS_VT),
        },
    };
    let props = &mut doc.root;
    props
        .children
        .retain(|n| !matches!(n, Node::Element(p) if is_property(p, name)));
    if let Some(value) = value {
        // pid 0 and 1 are reserved; user properties start at 2.
        let pid = props
            .child_elements()
            .filter_map(|p| p.attr("pid")?.parse::<u32>().ok())
            .max()
            .unwrap_or(1)
            + 1;
        let mut text = Element::new("vt:lpwstr");
        text.children.push(Node::Text(value.to_owned()));
        props.children.push(Node::Element(
            Element::new("property")
                .with_attr("fmtid", FMTID_USER)
                .with_attr("pid", &pid.to_string())
                .with_attr("name", name)
                .with_child(text),
        ));
    }

    let mut replaced = HashMap::from([(PART.to_owned(), xml::write(&doc))]);
    if !exists {
        let mut types = xml::parse(&read_part(&mut archive, CONTENT_TYPES)?)?;
        types.root.children.push(Node::Element(
            Element::new("Override")
                .with_attr("PartName", &format!("/{PART}"))
                .with_attr("ContentType", TYPE_CUSTOM),
        ));
        replaced.insert(CONTENT_TYPES.into(), xml::write(&types));

        let mut rels = match names.iter().any(|n| n == PACKAGE_RELS) {
            true => xml::parse(&read_part(&mut archive, PACKAGE_RELS)?)?,
            false => Document {
                prolog: vec![PROLOG.into()],
                root: Element::new("Relationships").with_attr("xmlns", NS_RELS),
            },
        };
        let id = free_rel_id(&rels.root);
        rels.root.children.push(Node::Element(
            Element::new("Relationship")
                .with_attr("Id", &id)
                .with_attr("Type", REL_CUSTOM)
                .with_attr("Target", PART),
        ));
        replaced.insert(PACKAGE_RELS.into(), xml::write(&rels));
    }
    write_package(&mut archive, &names, replaced, &Media::new(&names))
}

fn is_property(el: &Element, name: &str) -> bool {
    el.name == "property" && el.attr("name") == Some(name)
}

fn free_rel_id(rels: &Element) -> String {
    let taken: Vec<&str> = rels.child_elements().filter_map(|e| e.attr("Id")).collect();
    (1..)
        .map(|n| format!("rId{n}"))
        .find(|id| !taken.contains(&id.as_str()))
        .expect("an unused id exists")
}
