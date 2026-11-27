#![allow(dead_code)]

use std::io::{Cursor, Read, Write};

use zip::write::SimpleFileOptions;

const W_NS: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const R_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

/// Builds a minimal but valid DOCX package around the given `<w:body>` content.
pub fn docx(body: &str) -> Vec<u8> {
    docx_with_header(body, None)
}

pub fn docx_with_header(body: &str, header: Option<&str>) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default();

    let mut types = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>"#,
    );
    if header.is_some() {
        types.push_str(r#"<Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>"#);
    }
    types.push_str("</Types>");
    add(&mut zip, "[Content_Types].xml", &types, opts);

    add(
        &mut zip,
        "_rels/.rels",
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
        opts,
    );

    let mut rels = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
    );
    let mut sect = String::new();
    if let Some(h) = header {
        rels.push_str(r#"<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header1.xml"/>"#);
        add(
            &mut zip,
            "word/header1.xml",
            &format!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:hdr xmlns:w="{W_NS}">{h}</w:hdr>"#
            ),
            opts,
        );
        sect = r#"<w:sectPr><w:headerReference w:type="default" r:id="rId1"/></w:sectPr>"#.into();
    }
    rels.push_str("</Relationships>");
    add(&mut zip, "word/_rels/document.xml.rels", &rels, opts);

    add(
        &mut zip,
        "word/document.xml",
        &format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="{W_NS}" xmlns:r="{R_NS}"><w:body>{body}{sect}</w:body></w:document>"#
        ),
        opts,
    );
    zip.finish().unwrap().into_inner()
}

fn add(
    zip: &mut zip::ZipWriter<Cursor<Vec<u8>>>,
    name: &str,
    content: &str,
    opts: SimpleFileOptions,
) {
    zip.start_file(name, opts).unwrap();
    zip.write_all(content.as_bytes()).unwrap();
}

pub fn part(docx: &[u8], name: &str) -> Option<String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(docx)).unwrap();
    let mut file = archive.by_name(name).ok()?;
    let mut s = String::new();
    file.read_to_string(&mut s).unwrap();
    Some(s)
}

pub fn part_names(docx: &[u8]) -> Vec<String> {
    let archive = zip::ZipArchive::new(Cursor::new(docx)).unwrap();
    archive
        .file_names()
        .map(|n| n.unwrap().into_owned())
        .collect()
}

/// Visible text of every `<w:p>` in a part, in document order.
pub fn paragraphs(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = find_tag(rest, "<w:p") {
        let after = &rest[start..];
        let end = after.find("</w:p>").map(|i| i + 6);
        let (para, next) = match end {
            // Self-closing <w:p/> has no text.
            _ if after.starts_with("<w:p/>") => ("", &after[6..]),
            Some(e) => (&after[..e], &after[e..]),
            None => break,
        };
        out.push(texts(para));
        rest = next;
    }
    out
}

/// Finds `<w:p>` / `<w:p ...>` but not `<w:pPr>` and similar.
fn find_tag(s: &str, tag: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(i) = s[from..].find(tag) {
        let at = from + i;
        match s.as_bytes().get(at + tag.len()) {
            Some(b'>' | b' ' | b'/') => return Some(at),
            _ => from = at + tag.len(),
        }
    }
    None
}

fn texts(para: &str) -> String {
    let mut out = String::new();
    let mut rest = para;
    while let Some(i) = find_tag(rest, "<w:t") {
        let after = &rest[i..];
        let open_end = after.find('>').unwrap() + 1;
        if after[..open_end].ends_with("/>") {
            rest = &after[open_end..];
            continue;
        }
        let close = after.find("</w:t>").unwrap();
        out.push_str(&unescape(&after[open_end..close]));
        rest = &after[close..];
    }
    out
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&amp;", "&")
}

pub fn p(text: &str) -> String {
    format!(r#"<w:p><w:r><w:t xml:space="preserve">{text}</w:t></w:r></w:p>"#)
}

/// Paragraph whose text is split over several runs, like Word does.
pub fn p_runs(parts: &[&str]) -> String {
    let runs: String = parts
        .iter()
        .map(|t| format!(r#"<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">{t}</w:t></w:r>"#))
        .collect();
    format!("<w:p>{runs}</w:p>")
}

pub fn row(cells: &[&str]) -> String {
    let tcs: String = cells
        .iter()
        .map(|c| format!("<w:tc><w:tcPr/>{}</w:tc>", p(c)))
        .collect();
    format!("<w:tr>{tcs}</w:tr>")
}

pub fn table(rows: &[String]) -> String {
    format!("<w:tbl><w:tblPr/><w:tblGrid/>{}</w:tbl>", rows.concat())
}

/// PNG header with the given size; enough for dimension detection.
pub fn fake_png(width: u32, height: u32) -> Vec<u8> {
    let mut v = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13];
    v.extend_from_slice(b"IHDR");
    v.extend_from_slice(&width.to_be_bytes());
    v.extend_from_slice(&height.to_be_bytes());
    v.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
    v
}
