mod common;

use common::*;
use serde_json::json;
use tandem_docx::{Image, Images, Issue, RenderError, render};

fn body_paragraphs(out: &[u8]) -> Vec<String> {
    paragraphs(&part(out, "word/document.xml").unwrap())
}

fn issues(err: RenderError) -> Vec<Issue> {
    match err {
        RenderError::Template(issues) => issues,
        other => panic!("expected template issues, got {other:?}"),
    }
}

#[test]
fn replaces_placeholder_and_escapes_xml() {
    let tpl = docx(&p("项目：{{ project.name }}"));
    let out = render(
        &tpl,
        &json!({"project": {"name": "A&B <测试>"}}),
        &Images::default(),
    )
    .unwrap();
    assert_eq!(body_paragraphs(&out), ["项目：A&B <测试>"]);
}

#[test]
fn placeholder_split_across_runs_is_merged() {
    let tpl = docx(&p_runs(&["标题：{", "{ti", "tle}", "} 结束"]));
    let out = render(&tpl, &json!({"title": "SQL 注入"}), &Images::default()).unwrap();
    assert_eq!(body_paragraphs(&out), ["标题：SQL 注入 结束"]);
}

#[test]
fn numbers_and_booleans_are_formatted() {
    let tpl = docx(&p("{{n}}/{{b}}"));
    let out = render(&tpl, &json!({"n": 3, "b": true}), &Images::default()).unwrap();
    assert_eq!(body_paragraphs(&out), ["3/是"]);
}

#[test]
fn newline_in_value_becomes_line_break() {
    let tpl = docx(&p("{{desc}}"));
    let out = render(&tpl, &json!({"desc": "第一行\n第二行"}), &Images::default()).unwrap();
    let xml = part(&out, "word/document.xml").unwrap();
    assert!(
        xml.contains("第一行</w:t><w:br/><w:t xml:space=\"preserve\">第二行"),
        "{xml}"
    );
}

#[test]
fn missing_values_are_all_reported() {
    let tpl = docx(&[p("{{a}}"), p("{{b.c}}")].concat());
    let err = render(&tpl, &json!({"b": {}}), &Images::default()).unwrap_err();
    assert_eq!(
        issues(err),
        [
            Issue::MissingValue("a".into()),
            Issue::MissingValue("b.c".into())
        ]
    );
}

#[test]
fn paragraph_loop_repeats_body_with_item_scope() {
    let body = [
        p("开始"),
        p("{{#each findings}}"),
        p("{{title}} @ {{project}}"),
        p("{{/each}}"),
        p("结束"),
    ]
    .concat();
    let data = json!({"project": "P1", "findings": [{"title": "XSS"}, {"title": "SSRF"}]});
    let out = render(&docx(&body), &data, &Images::default()).unwrap();
    assert_eq!(
        body_paragraphs(&out),
        ["开始", "XSS @ P1", "SSRF @ P1", "结束"]
    );
}

#[test]
fn loop_over_scalars_uses_this() {
    let body = [p("{{#each tags}}"), p("- {{this}}"), p("{{/each}}")].concat();
    let out = render(
        &docx(&body),
        &json!({"tags": ["a", "b"]}),
        &Images::default(),
    )
    .unwrap();
    assert_eq!(body_paragraphs(&out), ["- a", "- b"]);
}

#[test]
fn nested_loops() {
    let body = [
        p("{{#each findings}}"),
        p("{{title}}"),
        p("{{#each evidence}}"),
        p("* {{this}}"),
        p("{{/each}}"),
        p("{{/each}}"),
    ]
    .concat();
    let data = json!({"findings": [{"title": "A", "evidence": ["e1", "e2"]}, {"title": "B", "evidence": []}]});
    let out = render(&docx(&body), &data, &Images::default()).unwrap();
    assert_eq!(body_paragraphs(&out), ["A", "* e1", "* e2", "B"]);
}

#[test]
fn table_row_loop_repeats_rows() {
    let tbl = table(&[
        row(&["名称", "等级"]),
        row(&["{{#each findings}}{{title}}", "{{severity}}{{/each}}"]),
        row(&["合计", "{{count}}"]),
    ]);
    let data = json!({"count": 2, "findings": [
        {"title": "XSS", "severity": "中"},
        {"title": "RCE", "severity": "高"}
    ]});
    let out = render(&docx(&tbl), &data, &Images::default()).unwrap();
    let xml = part(&out, "word/document.xml").unwrap();
    assert_eq!(xml.matches("<w:tr>").count(), 4, "{xml}");
    assert_eq!(
        paragraphs(&xml),
        ["名称", "等级", "XSS", "中", "RCE", "高", "合计", "2"]
    );
}

#[test]
fn table_loop_spanning_two_rows() {
    let tbl = table(&[
        row(&["{{#each findings}}标题", "{{title}}"]),
        row(&["描述", "{{desc}}{{/each}}"]),
    ]);
    let data = json!({"findings": [{"title": "A", "desc": "a"}, {"title": "B", "desc": "b"}]});
    let out = render(&docx(&tbl), &data, &Images::default()).unwrap();
    assert_eq!(
        body_paragraphs(&out),
        ["标题", "A", "描述", "a", "标题", "B", "描述", "b"]
    );
}

#[test]
fn row_tag_alone_in_its_paragraph_leaves_no_empty_line() {
    let cell = format!("<w:tc><w:tcPr/>{}{}</w:tc>", p("{{this}}"), p("{{/each}}"));
    let open = format!("<w:tc><w:tcPr/>{}</w:tc>", p("{{#each items}}项"));
    let tbl = table(&[format!("<w:tr>{open}{cell}</w:tr>")]);
    let out = render(
        &docx(&tbl),
        &json!({"items": ["a", "b"]}),
        &Images::default(),
    )
    .unwrap();
    let xml = part(&out, "word/document.xml").unwrap();
    assert_eq!(xml.matches("<w:p>").count(), 4, "{xml}");
    assert_eq!(body_paragraphs(&out), ["项", "a", "项", "b"]);
}

#[test]
fn empty_table_loop_removes_rows() {
    let tbl = table(&[row(&["表头"]), row(&["{{#each items}}{{this}}{{/each}}"])]);
    let out = render(&docx(&tbl), &json!({"items": []}), &Images::default()).unwrap();
    let xml = part(&out, "word/document.xml").unwrap();
    assert_eq!(xml.matches("<w:tr>").count(), 1);
}

#[test]
fn if_block_keeps_or_drops_content() {
    let body = [
        p("{{#if fixed}}"),
        p("已修复"),
        p("{{/if}}"),
        p("{{#if note}}"),
        p("备注：{{note}}"),
        p("{{/if}}"),
    ]
    .concat();
    let out = render(
        &docx(&body),
        &json!({"fixed": true, "note": ""}),
        &Images::default(),
    )
    .unwrap();
    assert_eq!(body_paragraphs(&out), ["已修复"]);
}

#[test]
fn if_on_missing_value_is_false_not_error() {
    let body = [p("{{#if poc}}"), p("{{poc}}"), p("{{/if}}"), p("x")].concat();
    let out = render(&docx(&body), &json!({}), &Images::default()).unwrap();
    assert_eq!(body_paragraphs(&out), ["x"]);
}

#[test]
fn unclosed_and_stray_blocks_are_errors() {
    let err = render(
        &docx(&p("{{#each a}}")),
        &json!({"a": []}),
        &Images::default(),
    )
    .unwrap_err();
    assert_eq!(issues(err), [Issue::UnclosedBlock("#each a".into())]);
    let err = render(&docx(&p("{{/if}}")), &json!({}), &Images::default()).unwrap_err();
    assert_eq!(issues(err), [Issue::UnexpectedClose("/if".into())]);
}

#[test]
fn each_over_non_list_is_error() {
    let body = [p("{{#each a}}"), p("x"), p("{{/each}}")].concat();
    let err = render(&docx(&body), &json!({"a": "s"}), &Images::default()).unwrap_err();
    assert_eq!(issues(err), [Issue::NotAList("a".into())]);
}

#[test]
fn image_is_embedded_with_relationship_and_content_type() {
    let body = [p("截图："), p("{{%shot}}")].concat();
    let mut images = Images::default();
    images.insert("s1", Image::from_bytes(fake_png(800, 400)).unwrap());
    let out = render(&docx(&body), &json!({"shot": "s1"}), &images).unwrap();

    assert!(part_names(&out).contains(&"word/media/image1.png".to_string()));
    let rels = part(&out, "word/_rels/document.xml.rels").unwrap();
    assert!(rels.contains(r#"Target="media/image1.png""#), "{rels}");
    let types = part(&out, "[Content_Types].xml").unwrap();
    assert!(types.contains(r#"Extension="png""#), "{types}");
    let xml = part(&out, "word/document.xml").unwrap();
    assert!(xml.contains("<wp:inline"), "{xml}");
    assert!(xml.contains("xmlns:wp="), "{xml}");
    assert!(!xml.contains("{{%shot}}"));
    // 800x400 px scaled down to the default 15 cm max width, aspect ratio kept.
    assert!(xml.contains(r#"cx="5400000" cy="2700000""#), "{xml}");
}

#[test]
fn image_is_fitted_to_page_text_width() {
    // A4 with 1800-twip side margins: 8306 twips = 5_274_310 EMU of text width.
    let sect = r#"<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1800" w:bottom="1440" w:left="1800"/></w:sectPr>"#;
    let body = [p("{{%shot}}"), sect.to_string()].concat();
    let mut images = Images::default();
    images.insert("s1", Image::from_bytes(fake_png(1600, 800)).unwrap());
    let out = render(&docx(&body), &json!({"shot": "s1"}), &images).unwrap();
    let xml = part(&out, "word/document.xml").unwrap();
    assert!(xml.contains(r#"cx="5274310" cy="2637155""#), "{xml}");
}

#[test]
fn image_in_table_cell_is_fitted_to_cell_width() {
    // 2076-twip cell minus Word's default 108-twip left and right padding.
    let tbl = r#"<w:tbl><w:tblPr/><w:tblGrid/><w:tr><w:tc><w:tcPr><w:tcW w:w="2076" w:type="dxa"/></w:tcPr><w:p><w:r><w:t>{{%shot}}</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"#;
    let mut images = Images::default();
    images.insert("s1", Image::from_bytes(fake_png(800, 400)).unwrap());
    let out = render(&docx(tbl), &json!({"shot": "s1"}), &images).unwrap();
    let xml = part(&out, "word/document.xml").unwrap();
    assert!(xml.contains(r#"cx="1181100" cy="590550""#), "{xml}");
}

#[test]
fn small_image_keeps_its_size() {
    let tbl = r#"<w:tbl><w:tblPr/><w:tblGrid/><w:tr><w:tc><w:tcPr><w:tcW w:w="2076" w:type="dxa"/></w:tcPr><w:p><w:r><w:t>{{%shot}}</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"#;
    let mut images = Images::default();
    images.insert("s1", Image::from_bytes(fake_png(100, 50)).unwrap());
    let out = render(&docx(tbl), &json!({"shot": "s1"}), &images).unwrap();
    let xml = part(&out, "word/document.xml").unwrap();
    assert!(xml.contains(r#"cx="952500" cy="476250""#), "{xml}");
}

#[test]
fn images_inside_row_loop_get_distinct_ids() {
    let tbl = table(&[row(&["{{#each items}}{{%img}}{{/each}}"])]);
    let mut images = Images::default();
    images.insert("a", Image::from_bytes(fake_png(10, 10)).unwrap());
    images.insert("b", Image::from_bytes(fake_png(10, 10)).unwrap());
    let data = json!({"items": [{"img": "a"}, {"img": "b"}]});
    let out = render(&docx(&tbl), &data, &images).unwrap();
    let names = part_names(&out);
    assert!(names.contains(&"word/media/image1.png".to_string()));
    assert!(names.contains(&"word/media/image2.png".to_string()));
    let xml = part(&out, "word/document.xml").unwrap();
    assert!(
        xml.contains(r#"<wp:docPr id="1""#) && xml.contains(r#"<wp:docPr id="2""#),
        "{xml}"
    );
}

#[test]
fn unknown_image_key_is_error() {
    let err = render(
        &docx(&p("{{%shot}}")),
        &json!({"shot": "nope"}),
        &Images::default(),
    )
    .unwrap_err();
    assert_eq!(issues(err), [Issue::ImageNotFound("nope".into())]);
}

#[test]
fn image_tag_must_be_alone_in_paragraph() {
    let err = render(
        &docx(&p("前缀 {{%shot}}")),
        &json!({"shot": "s"}),
        &Images::default(),
    )
    .unwrap_err();
    assert_eq!(issues(err), [Issue::ImageNotAlone("shot".into())]);
}

#[test]
fn header_placeholders_are_replaced() {
    let tpl = docx_with_header(&p("正文"), Some(&p("{{client}} 渗透测试报告")));
    let out = render(&tpl, &json!({"client": "某公司"}), &Images::default()).unwrap();
    assert_eq!(
        paragraphs(&part(&out, "word/header1.xml").unwrap()),
        ["某公司 渗透测试报告"]
    );
}

#[test]
fn other_parts_are_copied_unchanged() {
    let tpl = docx(&p("x"));
    let out = render(&tpl, &json!({}), &Images::default()).unwrap();
    assert_eq!(part(&tpl, "_rels/.rels"), part(&out, "_rels/.rels"));
}

#[test]
fn not_a_zip_is_error() {
    assert!(matches!(
        render(b"nope", &json!({}), &Images::default()),
        Err(RenderError::Package(_))
    ));
}
