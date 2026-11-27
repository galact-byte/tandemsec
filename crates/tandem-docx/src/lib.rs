//! DOCX report template engine.
//!
//! Fills a Word template with JSON data: `{{path}}` values, `{{%path}}`
//! images, and `{{#each}}` / `{{#if}}` blocks over paragraphs or table rows.
//! Parts other than the document body, headers and footers are copied as-is.
//!
//! [`outline`] and [`edit`] turn a finished sample report into a template by
//! inserting tags at addressed paragraphs and rows; [`custom_property`]
//! reads and writes document properties such as a draft marker.

mod edit;
mod image;
mod props;
mod template;
mod xml;

use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read, Write};

use serde_json::Value;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

pub use edit::{Block, Edit, EditError, edit, outline};
pub use image::{Image, Images};
pub use props::{custom_property, set_custom_property};
use template::Ctx;
use xml::{Document, Element, Node};

#[derive(Debug, thiserror::Error)]
pub enum RenderError {
    #[error("template has problems: {0:?}")]
    Template(Vec<Issue>),
    #[error("invalid DOCX package: {0}")]
    Package(String),
    #[error("invalid XML: {0}")]
    Xml(String),
    #[error("unsupported image: {0}")]
    Image(String),
}

/// A problem found while rendering; all of them are collected before failing.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Issue {
    MissingValue(String),
    NotAScalar(String),
    UnclosedBlock(String),
    UnexpectedClose(String),
    NotAList(String),
    ImageNotFound(String),
    ImageNotAlone(String),
    Syntax(String),
}

/// Largest single part read from a template, guarding against zip bombs.
const MAX_PART_BYTES: u64 = 256 * 1024 * 1024;

const CONTENT_TYPES: &str = "[Content_Types].xml";
const REL_IMAGE: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image";
const NS_R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const NS_WP: &str = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing";
const NS_RELS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";

type Archive<'a> = ZipArchive<Cursor<&'a [u8]>>;

/// Opens a package and lists its entries; the main document must exist.
fn open(docx: &[u8]) -> Result<(Archive<'_>, Vec<String>), RenderError> {
    let archive =
        ZipArchive::new(Cursor::new(docx)).map_err(|e| RenderError::Package(e.to_string()))?;
    let names: Vec<String> = (0..archive.len())
        .map(|i| match archive.name_for_index(i) {
            Some(Ok(n)) => Ok(n.into_owned()),
            Some(Err(e)) => Err(RenderError::Package(e.to_string())),
            None => Err(RenderError::Package(format!("entry {i} has no name"))),
        })
        .collect::<Result<_, _>>()?;
    if !names.iter().any(|n| n == "word/document.xml") {
        return Err(RenderError::Package("word/document.xml not found".into()));
    }
    Ok((archive, names))
}

pub fn render(template: &[u8], data: &Value, images: &Images) -> Result<Vec<u8>, RenderError> {
    let (mut archive, names) = open(template)?;

    let mut ctx = Ctx::new(images);
    let document = xml::parse(&read_part(&mut archive, "word/document.xml")?)?;
    if let Some(width) = body_text_width_emu(&document.root) {
        ctx.set_text_width(width);
    }
    let mut media = Media::new(&names);
    let mut replaced: HashMap<String, Vec<u8>> = HashMap::new();

    for name in names.iter().filter(|n| is_story_part(n)) {
        let rels_name = rels_path(name);
        let mut rels = match names.contains(&rels_name) {
            true => Some(xml::parse(&read_part(&mut archive, &rels_name)?)?),
            false => None,
        };
        ctx.begin_part(rels.as_ref().map(rel_ids).unwrap_or_default());

        let mut doc = xml::parse(&read_part(&mut archive, name)?)?;
        template::normalize_tags(&mut doc.root);
        let root = std::mem::replace(&mut doc.root, Element::new(""));
        let mut rendered = template::render_node(&mut ctx, Node::Element(root), &[data]);
        doc.root = match rendered.pop() {
            Some(Node::Element(el)) if rendered.is_empty() => el,
            _ => return Err(RenderError::Xml(format!("{name}: root element vanished"))),
        };
        template::finalize_ids(&mut doc.root, &mut ctx);

        if !ctx.part_images.is_empty() {
            declare_ns(&mut doc.root, "xmlns:r", NS_R);
            declare_ns(&mut doc.root, "xmlns:wp", NS_WP);
            let rels = rels.get_or_insert_with(|| Document {
                prolog: vec![r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#.into()],
                root: Element::new("Relationships").with_attr("xmlns", NS_RELS),
            });
            for (key, id) in ctx.part_images.clone() {
                let file = media.file_for(&key, &ctx)?;
                rels.root.children.push(Node::Element(
                    Element::new("Relationship")
                        .with_attr("Id", &id)
                        .with_attr("Type", REL_IMAGE)
                        .with_attr("Target", &format!("media/{file}")),
                ));
            }
            replaced.insert(rels_name, xml::write(rels));
        }
        replaced.insert(name.clone(), xml::write(&doc));
    }

    if !ctx.issues.is_empty() {
        let mut seen = HashSet::new();
        let issues = ctx
            .issues
            .into_iter()
            .filter(|i| seen.insert(i.clone()))
            .collect();
        return Err(RenderError::Template(issues));
    }

    if !media.files.is_empty() {
        let mut types = xml::parse(&read_part(&mut archive, CONTENT_TYPES)?)?;
        for (ext, content_type) in media.extensions() {
            add_default_type(&mut types.root, ext, content_type);
        }
        replaced.insert(CONTENT_TYPES.into(), xml::write(&types));
    }

    write_package(&mut archive, &names, replaced, &media)
}

/// Text width from the body's final section, which also governs headers.
/// Documents with several page layouts use the last one throughout.
fn body_text_width_emu(root: &Element) -> Option<u64> {
    let body = root.child_elements().find(|e| e.name == "w:body")?;
    let sect = body
        .child_elements()
        .filter(|e| e.name == "w:sectPr")
        .last()?;
    template::section_text_width_emu(sect)
}

fn is_story_part(name: &str) -> bool {
    let Some(file) = name.strip_prefix("word/") else {
        return false;
    };
    let Some(stem) = file.strip_suffix(".xml") else {
        return false;
    };
    stem == "document"
        || ["header", "footer"].iter().any(|p| {
            stem.strip_prefix(p)
                .is_some_and(|n| n.chars().all(|c| c.is_ascii_digit()))
        })
}

fn rels_path(part: &str) -> String {
    match part.rsplit_once('/') {
        Some((dir, file)) => format!("{dir}/_rels/{file}.rels"),
        None => format!("_rels/{part}.rels"),
    }
}

fn read_part<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    name: &str,
) -> Result<Vec<u8>, RenderError> {
    let file = archive
        .by_name(name)
        .map_err(|e| RenderError::Package(format!("{name}: {e}")))?;
    let mut buf = Vec::new();
    file.take(MAX_PART_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| RenderError::Package(format!("{name}: {e}")))?;
    if buf.len() as u64 > MAX_PART_BYTES {
        return Err(RenderError::Package(format!("{name} is too large")));
    }
    Ok(buf)
}

fn rel_ids(rels: &Document) -> HashSet<String> {
    rels.root
        .child_elements()
        .filter_map(|e| e.attr("Id").map(str::to_owned))
        .collect()
}

fn declare_ns(root: &mut Element, attr: &str, uri: &str) {
    if root.attr(attr).is_none() {
        root.set_attr(attr, uri);
    }
}

fn add_default_type(types: &mut Element, ext: &str, content_type: &str) {
    let exists = types.child_elements().any(|e| {
        e.name == "Default"
            && e.attr("Extension")
                .is_some_and(|x| x.eq_ignore_ascii_case(ext))
    });
    if !exists {
        types.children.push(Node::Element(
            Element::new("Default")
                .with_attr("Extension", ext)
                .with_attr("ContentType", content_type),
        ));
    }
}

/// Media files added to the package, one per distinct image key.
struct Media {
    taken: HashSet<String>,
    by_key: HashMap<String, String>,
    /// (zip path, image) in insertion order.
    files: Vec<(String, Image)>,
}

impl Media {
    fn new(existing: &[String]) -> Self {
        Self {
            taken: existing.iter().cloned().collect(),
            by_key: HashMap::new(),
            files: Vec::new(),
        }
    }

    /// File name under `word/media/` for an image key.
    fn file_for(&mut self, key: &str, ctx: &Ctx<'_>) -> Result<String, RenderError> {
        if let Some(f) = self.by_key.get(key) {
            return Ok(f.clone());
        }
        let image = ctx
            .image(key)
            .ok_or_else(|| RenderError::Image(format!("image {key} disappeared")))?;
        let ext = image.format.extension();
        let mut n = self.files.len() + 1;
        let file = loop {
            let candidate = format!("image{n}.{ext}");
            if !self.taken.contains(&format!("word/media/{candidate}")) {
                break candidate;
            }
            n += 1;
        };
        let path = format!("word/media/{file}");
        self.taken.insert(path.clone());
        self.files.push((path, image.clone()));
        self.by_key.insert(key.to_owned(), file.clone());
        Ok(file)
    }

    fn extensions(&self) -> Vec<(&'static str, &'static str)> {
        let mut out: Vec<(&str, &str)> = Vec::new();
        for (_, image) in &self.files {
            let pair = (image.format.extension(), image.format.content_type());
            if !out.contains(&pair) {
                out.push(pair);
            }
        }
        out
    }
}

fn write_package(
    archive: &mut Archive<'_>,
    names: &[String],
    mut replaced: HashMap<String, Vec<u8>>,
    media: &Media,
) -> Result<Vec<u8>, RenderError> {
    let pkg = |e: zip::result::ZipError| RenderError::Package(e.to_string());
    let io = |e: std::io::Error| RenderError::Package(e.to_string());
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));

    for (i, name) in names.iter().enumerate() {
        match replaced.remove(name) {
            Some(bytes) => {
                zip.start_file(name.as_str(), opts).map_err(pkg)?;
                zip.write_all(&bytes).map_err(io)?;
            }
            None => zip
                .raw_copy_file(archive.by_index_raw(i).map_err(pkg)?)
                .map_err(pkg)?,
        }
    }
    // New parts: relationship files created for parts that had none.
    let mut new_parts: Vec<_> = replaced.into_iter().collect();
    new_parts.sort();
    for (name, bytes) in new_parts {
        zip.start_file(name, opts).map_err(pkg)?;
        zip.write_all(&bytes).map_err(io)?;
    }
    // PNG and JPEG are already compressed.
    for (path, image) in &media.files {
        zip.start_file(path.as_str(), stored).map_err(pkg)?;
        zip.write_all(&image.bytes).map_err(io)?;
    }
    Ok(zip.finish().map_err(pkg)?.into_inner())
}
