mod common;

use common::{document_xml, docx, p, row, table};
use tandem_docx::Edit;
use tandem_project::MessageRole;
use tandem_report::{
    Error, accept_template, draft_template, example_report, is_draft, learn_messages, parse_edits,
};

/// A filled-in sample: a title, one finding table with two findings.
fn sample() -> Vec<u8> {
    let body = [
        p("靶场演练 渗透测试报告"),
        p("报告日期：2026-11-20"),
        table(&[
            row(&["编号", "漏洞名称", "等级"]),
            row(&["1", "反射型 XSS", "中危"]),
            row(&["2", "SQL 注入", "高危"]),
        ]),
        p("结论：请尽快修复。"),
    ]
    .concat();
    docx(&body)
}

fn replace(at: &str, find: &str, with: &str) -> Edit {
    Edit::Replace {
        at: at.into(),
        find: find.into(),
        with: with.into(),
    }
}

fn good_edits() -> Vec<Edit> {
    vec![
        replace("p0", "靶场演练", "{{project.name}}"),
        replace("p1", "2026-11-20", "{{report_date}}"),
        replace("t0.r1.c0.p0", "1", "{{no}}"),
        replace("t0.r1.c1.p0", "反射型 XSS", "{{title}}"),
        replace("t0.r1.c2.p0", "中危", "{{severity_label}}"),
        Edit::WrapRows {
            first: "t0.r1".into(),
            last: "t0.r1".into(),
            open: "{{#each findings}}".into(),
            close: "{{/each}}".into(),
        },
        Edit::Remove {
            first: "t0.r2".into(),
            last: "t0.r2".into(),
        },
    ]
}

#[test]
fn the_prompt_lists_the_outline_and_the_documented_fields() {
    let messages = learn_messages(&sample()).unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].role, MessageRole::System);
    assert_eq!(messages[1].role, MessageRole::User);
    let system = &messages[0].text;
    for field in [
        "`project.name`",
        "`findings`",
        "`severity_label`",
        "`report_date`",
    ] {
        assert!(system.contains(field), "{field} missing from\n{system}");
    }
    assert!(!system.contains("{FIELDS}"));
    // Example values tell the model what a field holds.
    assert!(
        system.contains("- `project.scenario_label`, e.g. `渗透测试`"),
        "{system}"
    );
    assert!(system.contains("when no field above holds it"), "{system}");
    let user = &messages[1].text;
    assert!(user.contains("p0\t靶场演练 渗透测试报告\n"), "{user}");
    assert!(user.contains("t0.r2.c1.p0\tSQL 注入\n"), "{user}");
}

#[test]
fn an_oversized_or_empty_sample_is_refused_before_anything_is_sent() {
    let long = "很长的段落".repeat(100);
    let body: String = (0..200).map(|_| p(&long)).collect();
    let err = learn_messages(&docx(&body)).unwrap_err();
    assert!(matches!(err, Error::Learn(_)), "{err:?}");
    assert!(err.to_string().contains("one or two findings"), "{err}");

    let err = learn_messages(&docx(&p(""))).unwrap_err();
    assert!(matches!(err, Error::Learn(_)), "{err:?}");
}

#[test]
fn edits_are_read_from_json_wrapped_in_prose_or_a_code_fence() {
    let reply = r#"Here is the result:
```json
{"edits": [
  {"op": "replace", "at": "p0", "find": "靶场演练", "with": "{{project.name}}"},
  {"op": "wrap_rows", "first": "t0.r1", "last": "t0.r1", "open": "{{#each findings}}", "close": "{{/each}}"},
  {"op": "wrap_paragraphs", "first": "p2", "last": "p2", "open": " {{#if summary.total}} ", "close": "{{/if}}"},
  {"op": "remove", "first": "t0.r2", "last": "t0.r2"}
]}
```"#;
    let edits = parse_edits(reply).unwrap();
    assert_eq!(edits.len(), 4);
    assert_eq!(edits[0], replace("p0", "靶场演练", "{{project.name}}"));
    assert!(matches!(&edits[1], Edit::WrapRows { open, .. } if open == "{{#each findings}}"));
    assert!(matches!(&edits[2], Edit::WrapParagraphs { close, .. } if close == "{{/if}}"));
    assert!(matches!(&edits[3], Edit::Remove { first, .. } if first == "t0.r2"));
}

#[test]
fn replies_outside_the_closed_edit_set_are_refused() {
    let bad = [
        ("no json here", "no JSON object"),
        ("{\"edits\": []}", "no edits"),
        ("{\"changes\": []}", "\"edits\""),
        ("{\"edits\": [{\"op\": \"delete_file\"}]}", "unknown op"),
        (
            r#"{"edits": [{"op": "replace", "at": "p0", "find": "x", "with": "plain text"}]}"#,
            "placeholder",
        ),
        (
            r#"{"edits": [{"op": "replace", "at": "p0", "with": "{{title}}"}]}"#,
            "\"find\"",
        ),
        (
            r#"{"edits": [{"op": "wrap_rows", "first": "t0.r1", "last": "t0.r1", "open": "{{#each findings}} extra", "close": "{{/each}}"}]}"#,
            "not an each/if block",
        ),
        (
            r#"{"edits": [{"op": "wrap_rows", "first": "t0.r1", "last": "t0.r1", "open": "{{#each findings}}", "close": "{{/if}}"}]}"#,
            "not an each/if block",
        ),
        (
            r#"{"edits": [{"op": "wrap_paragraphs", "first": "p0", "last": "p0", "open": "{{#unless x}}", "close": "{{/unless}}"}]}"#,
            "not an each/if block",
        ),
    ];
    for (reply, expected) in bad {
        let err = parse_edits(reply).unwrap_err();
        assert!(matches!(err, Error::Learn(_)), "{reply}: {err:?}");
        assert!(err.to_string().contains(expected), "{reply}: {err}");
    }
    let many = format!(
        "{{\"edits\": [{}]}}",
        vec![r#"{"op": "remove", "first": "p0", "last": "p0"}"#; 501].join(",")
    );
    assert!(parse_edits(&many).unwrap_err().to_string().contains("500"));
}

#[test]
fn a_draft_is_marked_and_renders_the_example_data() {
    let draft = draft_template(&sample(), &good_edits()).unwrap();
    assert!(is_draft(&draft).unwrap());
    assert!(!is_draft(&sample()).unwrap());

    let example = example_report();
    let out = tandem_docx::render(&draft, &example.data, &example.images).unwrap();
    let xml = document_xml(&out);
    assert!(xml.contains("示例项目 渗透测试报告"), "{xml}");
    assert!(xml.contains("示例漏洞"), "{xml}");
    assert!(!xml.contains("SQL 注入"), "{xml}");
    assert!(!xml.contains("{{"), "{xml}");
}

#[test]
fn edits_naming_unknown_fields_or_targets_are_refused() {
    let mut edits = good_edits();
    edits.push(replace("p2", "请尽快修复", "{{project.owner}}"));
    let err = draft_template(&sample(), &edits).unwrap_err();
    assert!(matches!(err, Error::Render(_)), "{err:?}");
    assert!(err.to_string().contains("project.owner"), "{err}");

    let err = draft_template(&sample(), &[replace("p9", "x", "{{title}}")]).unwrap_err();
    assert!(matches!(err, Error::Edit(_)), "{err:?}");
    assert!(err.to_string().contains("p9"), "{err}");

    // An unclosed loop does not render either.
    let err = draft_template(
        &sample(),
        &[replace("p0", "靶场演练", "{{#each findings}}")],
    )
    .unwrap_err();
    assert!(matches!(err, Error::Render(_)), "{err:?}");
}

#[test]
fn accepting_clears_the_mark_only_on_a_draft_that_still_renders() {
    let draft = draft_template(&sample(), &good_edits()).unwrap();
    let accepted = accept_template(&draft).unwrap();
    assert!(!is_draft(&accepted).unwrap());
    assert_eq!(
        document_xml(&accepted),
        document_xml(&draft),
        "accepting must not change the body"
    );

    let err = accept_template(&accepted).unwrap_err();
    assert!(matches!(err, Error::NotDraft), "{err:?}");

    // Hand-edited after drafting into something that no longer renders.
    let broken = tandem_docx::set_custom_property(
        &docx(&p("{{project.owner}}")),
        tandem_report::STATUS_PROPERTY,
        Some("draft"),
    )
    .unwrap();
    let err = accept_template(&broken).unwrap_err();
    assert!(matches!(err, Error::Render(_)), "{err:?}");
}
