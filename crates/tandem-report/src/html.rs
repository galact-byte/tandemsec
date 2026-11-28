//! Built-in HTML report: the same data as a Word template gets, laid out as
//! one self-contained file. Screenshots are embedded as data URLs; every
//! string from the project (target responses included) is escaped, and the
//! page carries a CSP without script sources so nothing in it can execute.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use tandem_docx::Images;
use tandem_project::Project;

use crate::{Result, report_data};

const STYLE: &str = include_str!("report.css");

const SEVERITIES: [(&str, &str); 5] = [
    ("critical", "严重"),
    ("high", "高危"),
    ("medium", "中危"),
    ("low", "低危"),
    ("info", "信息"),
];

pub fn render_html(project: &Project, report_date: &str) -> Result<String> {
    let report = report_data(project, report_date)?;
    Ok(page(&report.data, &report.images))
}

fn page(data: &Value, images: &Images) -> String {
    let project = &data["project"];
    let title = format!("{} 安全测试报告", text(&project["name"]));
    let mut h = String::with_capacity(16 * 1024);
    h.push_str("<!doctype html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n");
    h.push_str(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; img-src data:; style-src 'unsafe-inline'\">\n",
    );
    h.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = writeln!(h, "<title>{}</title>", esc(&title));
    let _ = writeln!(h, "<style>{STYLE}</style>\n</head>\n<body>\n<main>");

    let _ = writeln!(
        h,
        "<header class=\"cover\">\n<h1>{}</h1>\n<dl class=\"meta\">\
         <div><dt>项目</dt><dd>{}</dd></div>\
         <div><dt>类型</dt><dd>{}</dd></div>\
         <div><dt>报告日期</dt><dd>{}</dd></div></dl>\n</header>",
        esc(&title),
        esc(text(&project["name"])),
        esc(text(&project["scenario_label"])),
        esc(text(&data["report_date"])),
    );

    summary(&mut h, data);
    let findings = data["findings"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if findings.is_empty() {
        h.push_str("<p class=\"empty\">没有已确认的问题。</p>\n");
    } else {
        index(&mut h, findings);
        for f in findings {
            finding(&mut h, f, images);
        }
    }
    h.push_str("</main>\n</body>\n</html>\n");
    h
}

fn summary(h: &mut String, data: &Value) {
    let s = &data["summary"];
    h.push_str("<section>\n<h2>概览</h2>\n<div class=\"scroll\"><table class=\"summary\"><thead><tr><th>合计</th>");
    for (_, label) in SEVERITIES {
        let _ = write!(h, "<th>{label}</th>");
    }
    let _ = write!(
        h,
        "</tr></thead><tbody><tr><td>{}</td>",
        s["total"].as_u64().unwrap_or(0)
    );
    for (key, _) in SEVERITIES {
        let n = s[key].as_u64().unwrap_or(0);
        // Only non-zero counts get the severity colour so the eye lands on them.
        let class = if n > 0 {
            format!(" class=\"sev-{key}\"")
        } else {
            String::new()
        };
        let _ = write!(h, "<td{class}>{n}</td>");
    }
    h.push_str("</tr></tbody></table></div>\n</section>\n");
}

fn index(h: &mut String, findings: &[Value]) {
    h.push_str(
        "<section>\n<h2>问题列表</h2>\n<div class=\"scroll\"><table class=\"index\"><thead><tr>\
         <th>编号</th><th>问题</th><th>等级</th><th>状态</th><th>位置</th></tr></thead><tbody>\n",
    );
    for f in findings {
        let no = f["no"].as_u64().unwrap_or(0);
        let _ = writeln!(
            h,
            "<tr><td class=\"num\">{no}</td><td><a href=\"#f{no}\">{}</a></td>\
             <td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
            esc(text(&f["title"])),
            badge(f),
            esc(text(&f["status_label"])),
            esc(&location(f)),
        );
    }
    h.push_str("</tbody></table></div>\n</section>\n");
}

fn finding(h: &mut String, f: &Value, images: &Images) {
    let no = f["no"].as_u64().unwrap_or(0);
    let _ = writeln!(
        h,
        "<section class=\"finding\" id=\"f{no}\">\n<h2><span class=\"no\">{no}</span>{}</h2>\n{}",
        esc(text(&f["title"])),
        badge(f),
    );
    h.push_str("<dl class=\"fields\">");
    let loc = location(f);
    for (label, value) in [
        ("状态", text(&f["status_label"])),
        ("类型", text(&f["vuln_class"])),
        ("资产", text(&f["asset"])),
        ("位置", loc.as_str()),
        ("参数", text(&f["parameter"])),
    ] {
        if !value.is_empty() {
            let _ = write!(h, "<div><dt>{label}</dt><dd>{}</dd></div>", esc(value));
        }
    }
    h.push_str("</dl>\n");
    for (label, key) in [("问题描述", "description"), ("修复建议", "remediation")] {
        let value = text(&f[key]);
        if !value.is_empty() {
            let _ = writeln!(h, "<h3>{label}</h3>\n<p class=\"prose\">{}</p>", esc(value));
        }
    }
    let evidence = f["evidence"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    if !evidence.is_empty() {
        h.push_str("<h3>证据</h3>\n");
        for e in evidence {
            evidence_item(h, e, images);
        }
    }
    h.push_str("</section>\n");
}

fn evidence_item(h: &mut String, e: &Value, images: &Images) {
    h.push_str("<figure class=\"evidence\">\n");
    if let Some(img) = e["image"].as_str().and_then(|k| images.get(k)) {
        let _ = writeln!(
            h,
            "<img alt=\"{}\" src=\"data:{};base64,{}\">",
            esc(text(&e["caption"])),
            img.content_type(),
            STANDARD.encode(img.bytes()),
        );
    }
    for (label, key) in [("请求", "request"), ("响应", "response"), ("", "text")] {
        let value = text(&e[key]);
        if value.is_empty() {
            continue;
        }
        if !label.is_empty() {
            let _ = writeln!(h, "<div class=\"label\">{label}</div>");
        }
        let _ = writeln!(h, "<pre>{}</pre>", esc(value));
    }
    let caption = text(&e["caption"]);
    let _ = writeln!(
        h,
        "<figcaption>证据 {}{}{}</figcaption>\n</figure>",
        e["no"].as_u64().unwrap_or(0),
        if caption.is_empty() { "" } else { "：" },
        esc(caption),
    );
}

fn badge(f: &Value) -> String {
    format!(
        "<span class=\"badge sev-{}\">{}</span>",
        esc(text(&f["severity"])),
        esc(text(&f["severity_label"])),
    )
}

fn location(f: &Value) -> String {
    match (text(&f["method"]), text(&f["url"])) {
        (_, "") => String::new(),
        ("", url) => url.to_owned(),
        (method, url) => format!("{method} {url}"),
    }
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}
