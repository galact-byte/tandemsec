mod common;

use common::*;
use serde_json::json;
use tandem_docx::{
    Block, Edit, EditError, Images, custom_property, edit, outline, render, set_custom_property,
};

fn texts(blocks: &[Block]) -> Vec<(&str, &str)> {
    blocks
        .iter()
        .map(|b| (b.id.as_str(), b.text.as_str()))
        .collect()
}

fn body(out: &[u8]) -> Vec<String> {
    paragraphs(&part(out, "word/document.xml").unwrap())
}

fn replace(at: &str, find: &str, with: &str) -> Edit {
    Edit::Replace {
        at: at.into(),
        find: find.into(),
        with: with.into(),
    }
}

fn wrap_rows(first: &str, last: &str, open: &str, close: &str) -> Edit {
    Edit::WrapRows {
        first: first.into(),
        last: last.into(),
        open: open.into(),
        close: close.into(),
    }
}

fn wrap_paragraphs(first: &str, last: &str, open: &str, close: &str) -> Edit {
    Edit::WrapParagraphs {
        first: first.into(),
        last: last.into(),
        open: open.into(),
        close: close.into(),
    }
}

fn sample() -> Vec<u8> {
    let tbl = table(&[row(&["编号", "名称"]), row(&["1", "SQL 注入"])]);
    docx(&[p("封面"), tbl, p("结尾")].concat())
}

#[test]
fn outline_lists_body_paragraphs_and_table_cells_in_order() {
    let blocks = outline(&sample()).unwrap();
    assert_eq!(
        texts(&blocks),
        [
            ("p0", "封面"),
            ("t0.r0.c0.p0", "编号"),
            ("t0.r0.c1.p0", "名称"),
            ("t0.r1.c0.p0", "1"),
            ("t0.r1.c1.p0", "SQL 注入"),
            ("p1", "结尾"),
        ]
    );
}

#[test]
fn outline_sees_paragraphs_inside_content_controls() {
    let sdt = format!(
        "<w:sdt><w:sdtPr/><w:sdtContent>{}</w:sdtContent></w:sdt>",
        p("目录")
    );
    let blocks = outline(&docx(&[p("封面"), sdt, p("正文")].concat())).unwrap();
    assert_eq!(
        texts(&blocks),
        [("p0", "封面"), ("p1", "目录"), ("p2", "正文")]
    );
}

#[test]
fn replace_spanning_runs_becomes_a_working_placeholder() {
    let tpl = docx(&p_runs(&["项目：", "某某", "系统", " 报告"]));
    let out = edit(&tpl, &[replace("p0", "某某系统", "{{project.name}}")]).unwrap();
    let rendered = render(
        &out,
        &json!({"project": {"name": "靶场"}}),
        &Images::default(),
    )
    .unwrap();
    assert_eq!(body(&rendered), ["项目：靶场 报告"]);
}

#[test]
fn replace_changes_only_the_first_occurrence() {
    let tpl = docx(&p("甲乙甲"));
    let out = edit(&tpl, &[replace("p0", "甲", "{{a}}")]).unwrap();
    assert_eq!(body(&out), ["{{a}}乙甲"]);
}

#[test]
fn wrapped_sample_row_repeats_for_each_item() {
    let out = edit(
        &sample(),
        &[
            replace("t0.r1.c0.p0", "1", "{{no}}"),
            replace("t0.r1.c1.p0", "SQL 注入", "{{title}}"),
            wrap_rows("t0.r1", "t0.r1", "{{#each findings}}", "{{/each}}"),
        ],
    )
    .unwrap();
    let data = json!({"findings": [{"no": 1, "title": "甲"}, {"no": 2, "title": "乙"}]});
    let rendered = render(&out, &data, &Images::default()).unwrap();
    assert_eq!(
        body(&rendered),
        ["封面", "编号", "名称", "1", "甲", "2", "乙", "结尾"]
    );
}

#[test]
fn nested_paragraph_blocks_render_in_order() {
    let tpl = docx(&[p("标题"), p("详情"), p("结尾")].concat());
    let out = edit(
        &tpl,
        &[
            replace("p0", "标题", "{{title}}"),
            replace("p1", "详情", "{{detail}}"),
            // Inner block listed first: the order of edits must not matter.
            wrap_paragraphs("p1", "p1", "{{#if detail}}", "{{/if}}"),
            wrap_paragraphs("p0", "p1", "{{#each findings}}", "{{/each}}"),
        ],
    )
    .unwrap();
    let data = json!({"findings": [{"title": "甲", "detail": "说明"}, {"title": "乙"}]});
    let rendered = render(&out, &data, &Images::default()).unwrap();
    assert_eq!(body(&rendered), ["甲", "说明", "乙", "结尾"]);
}

#[test]
fn nested_row_blocks_render_in_order() {
    let tbl = table(&[row(&["标题", "等级"])]);
    let out = edit(
        &docx(&tbl),
        &[
            replace("t0.r0.c0.p0", "标题", "{{title}}"),
            wrap_rows("t0.r0", "t0.r0", "{{#if title}}", "{{/if}}"),
            wrap_rows("t0.r0", "t0.r0", "{{#each findings}}", "{{/each}}"),
        ],
    )
    .unwrap();
    let data = json!({"findings": [{"title": "甲"}, {"title": "乙"}]});
    let rendered = render(&out, &data, &Images::default()).unwrap();
    assert_eq!(body(&rendered), ["甲", "等级", "乙", "等级"]);
}

#[test]
fn edited_document_carries_no_internal_markers() {
    let out = edit(&sample(), &[replace("p0", "封面", "{{title}}")]).unwrap();
    let xml = part(&out, "word/document.xml").unwrap();
    assert!(!xml.contains("tandem-"), "{xml}");
}

#[test]
fn rejects_unknown_target() {
    let err = edit(&sample(), &[replace("p9", "x", "{{a}}")]).unwrap_err();
    assert!(matches!(err, EditError::UnknownTarget(id) if id == "p9"));
}

#[test]
fn rejects_text_not_in_paragraph() {
    let err = edit(&sample(), &[replace("p0", "封底", "{{a}}")]).unwrap_err();
    assert!(matches!(err, EditError::TextNotFound { .. }), "{err:?}");
}

#[test]
fn rejects_empty_find() {
    let err = edit(&sample(), &[replace("p0", "", "{{a}}")]).unwrap_err();
    assert!(matches!(err, EditError::Invalid(_)), "{err:?}");
}

#[test]
fn rejects_paragraph_wrap_across_containers() {
    let err = edit(
        &sample(),
        &[wrap_paragraphs("p0", "t0.r1.c1.p0", "{{#if a}}", "{{/if}}")],
    )
    .unwrap_err();
    assert!(matches!(err, EditError::Invalid(_)), "{err:?}");
}

#[test]
fn rejects_reversed_range() {
    let tpl = docx(&[p("a"), p("b")].concat());
    let err = edit(&tpl, &[wrap_paragraphs("p1", "p0", "{{#if a}}", "{{/if}}")]).unwrap_err();
    assert!(matches!(err, EditError::Invalid(_)), "{err:?}");
}

#[test]
fn rejects_crossing_paragraph_blocks() {
    let tpl = docx(&[p("a"), p("b"), p("c")].concat());
    let err = edit(
        &tpl,
        &[
            wrap_paragraphs("p0", "p1", "{{#if a}}", "{{/if}}"),
            wrap_paragraphs("p1", "p2", "{{#if b}}", "{{/if}}"),
        ],
    )
    .unwrap_err();
    assert!(matches!(err, EditError::Invalid(_)), "{err:?}");
}

#[test]
fn rejects_row_wrap_across_tables_or_with_paragraph_ids() {
    let two = docx(&[table(&[row(&["a"])]), table(&[row(&["b"])])].concat());
    let err = edit(&two, &[wrap_rows("t0.r0", "t1.r0", "{{#if a}}", "{{/if}}")]).unwrap_err();
    assert!(matches!(err, EditError::Invalid(_)), "{err:?}");
    let err = edit(&sample(), &[wrap_rows("p0", "p1", "{{#if a}}", "{{/if}}")]).unwrap_err();
    assert!(matches!(err, EditError::UnknownTarget(_)), "{err:?}");
}

#[test]
fn custom_property_round_trip_keeps_other_properties() {
    let doc = sample();
    assert_eq!(custom_property(&doc, "status").unwrap(), None);
    let doc = set_custom_property(&doc, "status", Some("draft")).unwrap();
    let doc = set_custom_property(&doc, "owner", Some("甲")).unwrap();
    let doc = set_custom_property(&doc, "status", Some("draft")).unwrap();
    assert_eq!(
        custom_property(&doc, "status").unwrap().as_deref(),
        Some("draft")
    );
    let xml = part(&doc, "docProps/custom.xml").unwrap();
    assert_eq!(xml.matches("name=\"status\"").count(), 1, "{xml}");

    let doc = set_custom_property(&doc, "status", None).unwrap();
    assert_eq!(custom_property(&doc, "status").unwrap(), None);
    assert_eq!(
        custom_property(&doc, "owner").unwrap().as_deref(),
        Some("甲")
    );
    // The package stays a valid template.
    render(&doc, &json!({}), &Images::default()).unwrap();
}

#[test]
fn custom_property_part_is_registered_in_the_package() {
    let doc = set_custom_property(&sample(), "status", Some("draft")).unwrap();
    let types = part(&doc, "[Content_Types].xml").unwrap();
    assert!(types.contains("/docProps/custom.xml"), "{types}");
    assert!(types.contains("custom-properties+xml"), "{types}");
    let rels = part(&doc, "_rels/.rels").unwrap();
    assert!(rels.contains("relationships/custom-properties"), "{rels}");
    assert!(rels.contains("docProps/custom.xml"), "{rels}");
}

#[test]
fn removing_absent_property_leaves_package_alone() {
    let doc = sample();
    let out = set_custom_property(&doc, "status", None).unwrap();
    assert!(!part_names(&out).iter().any(|n| n == "docProps/custom.xml"));
}

fn remove(first: &str, last: &str) -> Edit {
    Edit::Remove {
        first: first.into(),
        last: last.into(),
    }
}

#[test]
fn remove_drops_paragraph_and_row_ranges() {
    let tbl = table(&[row(&["编号"]), row(&["1"]), row(&["2"]), row(&["3"])]);
    let tpl = docx(&[p("a"), p("b"), p("c"), tbl, p("d")].concat());
    let out = edit(&tpl, &[remove("p1", "p2"), remove("t0.r2", "t0.r3")]).unwrap();
    assert_eq!(body(&out), ["a", "编号", "1", "d"]);
}

#[test]
fn rejects_edits_inside_removed_range() {
    let err = edit(
        &sample(),
        &[
            remove("t0.r1", "t0.r1"),
            replace("t0.r1.c0.p0", "1", "{{no}}"),
        ],
    )
    .unwrap_err();
    assert!(matches!(err, EditError::Invalid(_)), "{err:?}");
    let tpl = docx(&[p("a"), p("b")].concat());
    let err = edit(
        &tpl,
        &[
            remove("p0", "p1"),
            wrap_paragraphs("p1", "p1", "{{#if a}}", "{{/if}}"),
        ],
    )
    .unwrap_err();
    assert!(matches!(err, EditError::Invalid(_)), "{err:?}");
}

#[test]
fn rejects_remove_mixing_rows_and_paragraphs() {
    let err = edit(&sample(), &[remove("p0", "t0.r1")]).unwrap_err();
    assert!(
        matches!(err, EditError::Invalid(_) | EditError::UnknownTarget(_)),
        "{err:?}"
    );
}
