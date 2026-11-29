"use strict";

// All traffic, scanner output and model output are external data.
// The page builds the DOM with textContent only and never assigns HTML strings.

const FINDING_STATUSES = [
  "triage", "pending_review", "confirmed", "false_positive", "not_applicable",
  "insufficient_evidence", "fixed", "pending_retest",
];

// Display names for the enum values the API returns; unknown values fall back to the raw text.
const LABELS = {
  critical: "严重", high: "高", medium: "中", low: "低", info: "信息",
  triage: "待分析", pending_review: "待复核", confirmed: "已确认", false_positive: "误报",
  not_applicable: "不适用", insufficient_evidence: "证据不足", fixed: "已修复", pending_retest: "待复测",
  new: "新", merged: "已合并", dismissed: "已忽略",
  active: "生效", disabled: "停用", out_of_scope: "范围外", retired: "已退役", archived: "已归档",
  allow: "允许", deny: "拒绝",
  host: "主机", domain: "域名", url: "URL", url_prefix: "URL 前缀", cidr: "网段", repository: "代码仓库",
  passive: "被动", active_scan: "主动扫描", exploit: "利用验证", all: "全部",
  tool: "工具", ai: "AI", human: "人工",
  proxy: "代理", replay: "重放", har_import: "HAR 导入",
  http_exchange: "HTTP 流量", screenshot: "截图", code_snippet: "代码片段", tool_output: "工具输出", file: "文件",
  pentest: "渗透测试", src: "SRC", whitebox: "白盒审计", research: "研究",
  strict: "严格", controlled: "受控", open: "开放",
};

const ORIGINS = ["human", "tool", "ai"];
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
// Matches crates/tandem-report/src/lib.rs REPORTED.
const REPORTABLE_FINDING = new Set(["confirmed", "fixed", "pending_retest"]);
// Unresolved findings counted as active risk; excludes false positives, rejected, and fixed items.
const ACTIVE_RISK_FINDING = new Set(["triage", "pending_review", "confirmed", "pending_retest"]);
const OPEN_FINDING = ["triage", "pending_review", "pending_retest"];
const PORT_TOOLS = new Set(["nmap", "naabu", "masscan"]);
const SPLIT_KEY = "tandemsec-split";
const THEME_KEY = "tandemsec-theme";
const SIDE_KEY = "tandemsec-side";
const SVG_NS = "http://www.w3.org/2000/svg";

function label(value) {
  if (value === null || value === undefined) return "";
  return LABELS[value] || String(value).replaceAll("_", " ");
}

const state = { projects: [], pid: null, view: "overview", pending: null, renderSeq: 0, countsSeq: 0 };

function go(viewName, preset = null) {
  state.pending = preset;
  if (location.hash === `#${viewName}`) {
    state.view = viewName;
    render();
  } else {
    location.hash = `#${viewName}`;
  }
}

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function svgEl(tag, attrs, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "text") node.textContent = value;
    else node.setAttribute(key, String(value));
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function icon(id) {
  return svgEl("svg", { class: "icon", "aria-hidden": "true" }, svgEl("use", { href: `#${id}` }));
}

function show(message, isError) {
  const box = document.getElementById("status");
  box.textContent = message || "";
  box.classList.toggle("error", Boolean(isError));
}

async function api(path, body) {
  const init = body === undefined
    ? { credentials: "same-origin" }
    : {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      };
  const response = await fetch(path, init);
  let data = null;
  try { data = await response.json(); } catch (_) { data = null; }
  if (!response.ok) {
    const message = data && data.error ? data.error : `HTTP ${response.status}`;
    const error = new Error(message);
    error.data = data;
    throw error;
  }
  return data;
}

function projectPath(rest, pid = state.pid) {
  return `/api/projects/${encodeURIComponent(pid)}/${rest}`;
}

async function fetchResource(rest, pid = state.pid) {
  try {
    return { ok: true, data: await api(projectPath(rest, pid)), error: null };
  } catch (err) {
    return { ok: false, data: null, error: err && err.message ? err.message : "请求失败" };
  }
}

function setStatusBarItem(node, tone, ...children) {
  if (!node) return;
  node.classList.toggle("sb-warn", tone === "warn");
  node.classList.toggle("sb-muted", tone === "muted");
  node.replaceChildren(...children);
}

function time(ms) {
  if (ms === null || ms === undefined) return "";
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? String(ms) : d.toLocaleString();
}

function pad2(n) { return String(n).padStart(2, "0"); }

function shortTime(ms) {
  if (ms === null || ms === undefined) return "";
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return String(ms);
  const now = new Date();
  const today = d.toDateString() === now.toDateString();
  const text = today
    ? `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`
    : `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  return el("span", { title: d.toLocaleString(), text });
}

function formatBytes(n) {
  if (n === null || n === undefined) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function copyButton(getText, caption = "复制") {
  const btn = el("button", { type: "button", class: "subtle sm" }, icon("i-copy"), el("span", { text: caption }));
  let timer = null;
  btn.addEventListener("click", async () => {
    const text = typeof getText === "function" ? getText() : getText;
    if (text === null || text === undefined) return;
    try {
      await navigator.clipboard.writeText(String(text));
      btn.lastChild.textContent = "已复制";
      clearTimeout(timer);
      timer = setTimeout(() => { if (btn.isConnected) btn.lastChild.textContent = caption; }, 1400);
    } catch (_) {
      show("当前环境不允许写入剪贴板。", true);
    }
  });
  return btn;
}

function scopeTag(inScope) {
  if (inScope === true) return el("span", { class: "tag in quiet", text: "范围内" });
  if (inScope === false) return el("span", { class: "tag out", text: "范围外" });
  return el("span", { class: "tag", text: "未判定" });
}

function severityTag(severity) {
  return severity ? el("span", { class: `tag ${severity}`, text: label(severity) }) : "";
}

function statusTag(status) {
  return status ? el("span", { class: "tag plain", text: label(status) }) : "";
}

function methodText(method) {
  return el("span", { class: `method ${String(method || "").toLowerCase()}`, text: method || "" });
}

function statusCode(code) {
  if (code === null || code === undefined) return "";
  const band = Math.floor(Number(code) / 100);
  return el("span", { class: `code s${band}`, text: String(code) });
}

function urlLine(url) {
  try {
    const u = new URL(url);
    return el("span", { class: "url-line", title: url },
      el("span", { class: "host", text: u.host }), `${u.pathname}${u.search}`);
  } catch (_) {
    return el("span", { class: "url-line", title: url, text: url });
  }
}

function locationBrief(loc, vulnClass) {
  const parts = [];
  if (loc) {
    if (loc.kind === "code" && loc.file_path) {
      const file = loc.file_path.split(/[\\/]/).pop();
      parts.push(loc.start_line ? `${file}:${loc.start_line}` : file);
    } else if (loc.kind === "http") {
      let target = loc.url || "";
      try {
        const u = new URL(target);
        target = `${u.pathname}${u.search}`;
      } catch (_) { /* keep raw */ }
      const method = loc.method ? `${loc.method} ` : "";
      if (target) parts.push(`${method}${target}`);
      if (loc.parameter) parts.push(`param:${loc.parameter}`);
    }
  }
  if (vulnClass) parts.push(vulnClass);
  return parts.join(" · ");
}

function titleCell(title, loc, vulnClass) {
  const sub = locationBrief(loc, vulnClass);
  return el("div", {},
    el("span", { class: "cell-main", title, text: title }),
    sub ? el("span", { class: "cell-sub", title: sub, text: sub }) : null);
}

function heading(title, subtitle, ...tools) {
  return el("div", { class: "head" },
    el("div", { class: "head-title" },
      el("h1", { text: title }),
      subtitle ? el("p", { class: "head-sub", title: subtitle, text: subtitle }) : null),
    tools.length ? el("div", { class: "toolbar" }, tools) : null);
}

function chipBtn({ text, count, tone, active, onclick }) {
  const zero = count === 0;
  return el("button", {
    type: "button",
    class: `chip-btn${tone ? ` tone-${tone}` : ""}${zero ? " is-zero" : ""}`,
    "aria-pressed": String(Boolean(active)),
    onclick,
  },
  tone ? el("span", { class: "dot", "aria-hidden": "true" }) : null,
  el("span", { text }),
  count === undefined ? null : el("span", { class: "n", text: String(count) }));
}

function chipStatic(text, value, tone) {
  return el("span", { class: `chip-static${tone ? ` tone-${tone}` : ""}` },
    tone ? el("span", { class: "dot", "aria-hidden": "true" }) : null,
    text, " ", el("b", { text: String(value) }));
}

// Who produced a row is the main provenance cue: people, tools and the model
// each have their own badge. Review decisions stay with the operator.
function originChip(origin, detail) {
  if (!origin) return "";
  const kind = ORIGINS.includes(origin) ? origin : "tool";
  const text = detail ? `${label(origin)} · ${detail}` : label(origin);
  return el("span", { class: `origin ${kind}`, title: detail || label(origin) }, icon(`i-${kind}`), el("span", { class: "origin-text", text }));
}

function compactOrigin(origin, detail) {
  if (!origin) return "";
  const kind = ORIGINS.includes(origin) ? origin : "tool";
  return el("span", { class: `origin ${kind}`, title: detail ? `${label(origin)} · ${detail}` : label(origin) }, el("span", { text: label(origin) }));
}

// =========================================================================
// Burp-style Raw HTTP & Numbered Code Rendering (DOM-only, zero innerHTML)
// =========================================================================

function tryFormatJson(raw) {
  const trimmed = raw.trim();
  if (!trimmed || (trimmed[0] !== "{" && trimmed[0] !== "[")) return null;
  try { return JSON.stringify(JSON.parse(trimmed), null, 2); } catch (_) { return null; }
}

function rawRow(lineNo, ...content) {
  return el("div", { class: "raw-line" },
    el("span", { class: "raw-ln", text: String(lineNo) }),
    el("span", { class: "raw-code" }, ...content));
}

function buildRawHttp(startLine, headers, body, prettyJson) {
  const nodes = [];
  const plainLines = [];
  let ln = 1;

  nodes.push(rawRow(ln++, el("span", { class: "raw-start", text: startLine })));
  plainLines.push(startLine);

  for (const [k, v] of (headers || [])) {
    nodes.push(rawRow(ln++,
      el("span", { class: "raw-hk", text: k }),
      el("span", { class: "raw-sep", text: ": " }),
      v));
    plainLines.push(`${k}: ${v}`);
  }

  nodes.push(rawRow(ln++, ""));
  plainLines.push("");

  if (!body || body.size === 0) {
    nodes.push(rawRow(ln++, el("span", { class: "raw-note", text: "/* empty body */" })));
  } else if (body.missing) {
    nodes.push(rawRow(ln++, el("span", { class: "raw-note", text: `/* body of ${formatBytes(body.size)} not stored */` })));
  } else if (body.binary || body.text === null) {
    nodes.push(rawRow(ln++, el("span", { class: "raw-note", text: `/* binary body (${formatBytes(body.size)}) */` })));
  } else {
    const formatted = prettyJson ? tryFormatJson(body.text) : null;
    const text = formatted || body.text;
    for (const line of text.split(/\r?\n/)) {
      nodes.push(rawRow(ln++, line));
      plainLines.push(line);
    }
  }

  return { nodes, plain: plainLines.join("\n") };
}

function sourceBlock(source) {
  if (!source) return [];
  if (source.error) return [el("h2", { text: "源码" }), el("p", { class: "muted", text: `无法读取源码：${source.error}` })];
  const headTitle = `${source.file_path}:${source.start_line}-${source.end_line}`
    + (source.symbol ? ` (${source.symbol})` : "") + (source.truncated ? " [truncated]" : "");
  const codeLines = source.text.split("\n");
  const container = el("div", { class: "code-lines" },
    codeLines.map((t, i) => rawRow(source.start_line + i, t)));
  return [
    el("h2", { text: "源码" }),
    el("div", { class: "code-block" },
      el("div", { class: "code-head" },
        el("span", { class: "code-head-title", title: headTitle, text: headTitle }),
        el("span", { class: "code-head-actions" }, copyButton(source.text))),
      container),
  ];
}

// =========================================================================
// Shared Workbench Helpers
// =========================================================================

function detailPane(iconId, hint) {
  const pane = el("div", { class: "pane detail-pane" });
  pane.reset = () => pane.replaceChildren(
    el("div", { class: "detail-empty" },
      el("span", { class: "empty-icon" }, icon(iconId)),
      el("p", { text: hint }),
      el("p", { class: "hint-kbd" }, "支持 ", el("kbd", { text: "↑" }), " ", el("kbd", { text: "↓" }), " 键切换行")));
  pane.reset();
  return pane;
}

function detailBox(pane, cls = "detail") {
  const box = el("div", { class: cls });
  pane.replaceChildren(box);
  return box;
}

function splitLayout(listHolder, detail) {
  const split = el("div", { class: "split" });
  try {
    const saved = Number(localStorage.getItem(SPLIT_KEY));
    if (saved >= 32 && saved <= 72) split.style.setProperty("--list-w", `${saved}%`);
  } catch (_) { /* ignore storage errors */ }

  const handle = el("div", {
    class: "splitter",
    role: "separator",
    "aria-orientation": "vertical",
    "aria-label": "拖动调整列表与详情宽度",
    title: "拖动调整宽度，双击还原",
  });
  handle.addEventListener("dblclick", () => {
    split.style.setProperty("--list-w", "52%");
    try { localStorage.removeItem(SPLIT_KEY); } catch (_) { /* ignore */ }
  });
  handle.addEventListener("pointerdown", (e) => {
    e.preventDefault();
    handle.setPointerCapture(e.pointerId);
    handle.classList.add("dragging");
    const rect = split.getBoundingClientRect();
    const move = (ev) => {
      const pct = Math.min(72, Math.max(32, ((ev.clientX - rect.left) / rect.width) * 100));
      split.style.setProperty("--list-w", `${pct.toFixed(1)}%`);
    };
    const up = () => {
      handle.classList.remove("dragging");
      handle.removeEventListener("pointermove", move);
      handle.removeEventListener("pointerup", up);
      handle.removeEventListener("pointercancel", up);
      const val = parseFloat(split.style.getPropertyValue("--list-w"));
      if (Number.isFinite(val)) {
        try { localStorage.setItem(SPLIT_KEY, String(Math.round(val))); } catch (_) { /* ignore */ }
      }
    };
    handle.addEventListener("pointermove", move);
    handle.addEventListener("pointerup", up);
    handle.addEventListener("pointercancel", up);
  });

  split.append(listHolder, handle, detail);
  return split;
}

function table(columns, rows, onSelect, paneClass = "pane list", emptyText = "暂无数据。") {
  if (rows.length === 0) return el("div", { class: paneClass }, el("div", { class: "empty", text: emptyText }));
  const head = el("tr", {}, columns.map((c) => {
    const thCls = c.thCls || (c.cls ? c.cls.split(" ").filter((k) => k.startsWith("hide")).join(" ") : "");
    return el("th", { scope: "col", class: thCls || null }, c.head ? c.head() : c.label);
  }));
  const body = el("tbody");
  const pickRow = (tr, row) => {
    for (const other of body.children) other.removeAttribute("aria-selected");
    tr.setAttribute("aria-selected", "true");
    onSelect(row);
  };
  rows.forEach((row, index) => {
    const tr = el("tr", { class: onSelect ? null : "static" },
      columns.map((c) => el("td", { class: c.cls || null }, c.cell(row))));
    if (onSelect) {
      tr.tabIndex = 0;
      tr.addEventListener("click", (e) => { if (!e.target.closest("input,button")) pickRow(tr, row); });
      tr.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          pickRow(tr, row);
        } else if (e.key === "ArrowDown" && index + 1 < rows.length) {
          e.preventDefault();
          const next = body.children[index + 1];
          next.focus();
          pickRow(next, rows[index + 1]);
        } else if (e.key === "ArrowUp" && index > 0) {
          e.preventDefault();
          const prev = body.children[index - 1];
          prev.focus();
          pickRow(prev, rows[index - 1]);
        }
      });
    }
    body.append(tr);
  });
  return el("div", { class: paneClass }, el("table", {}, el("thead", {}, head), body));
}

function reselect(list, rows, id, fallbackFirst = false) {
  let i = id ? rows.findIndex((r) => r.id === id) : -1;
  if (i < 0 && fallbackFirst && rows.length > 0) i = 0;
  if (i >= 0) {
    const tr = list.querySelectorAll("tbody tr")[i];
    if (tr) tr.click();
  }
}

function kv(pairs) {
  return el("dl", { class: "kv" }, pairs.filter(([, v]) => v !== null && v !== undefined && v !== "")
    .map(([k, v]) => [el("dt", { text: k }), el("dd", {}, v)]));
}

function ask({ title, text, choices, initial }) {
  const dialog = document.getElementById("ask");
  const reason = document.getElementById("ask-reason");
  const choiceLabel = document.getElementById("ask-choice-label");
  const choice = document.getElementById("ask-choice");
  document.getElementById("ask-title").textContent = title;
  document.getElementById("ask-text").textContent = text || "";
  reason.value = "";
  choiceLabel.hidden = !choices;
  choice.replaceChildren(...(choices || []).map((c) => el("option", { value: c, text: label(c) })));
  if (initial) choice.value = initial;
  return new Promise((resolve) => {
    const form = document.getElementById("ask-form");
    const cancel = document.getElementById("ask-cancel");
    const done = (value) => {
      form.removeEventListener("submit", onSubmit);
      cancel.removeEventListener("click", onCancel);
      dialog.removeEventListener("cancel", onCancel);
      if (dialog.open) dialog.close();
      resolve(value);
    };
    const onSubmit = (e) => {
      e.preventDefault();
      const r = reason.value.trim();
      if (!r) { reason.focus(); return; }
      done({ reason: r, choice: choice.value });
    };
    const onCancel = (e) => { e.preventDefault(); done(null); };
    form.addEventListener("submit", onSubmit);
    cancel.addEventListener("click", onCancel);
    dialog.addEventListener("cancel", onCancel);
    dialog.showModal();
    reason.focus();
  });
}

function formDialog({ title, text, fields, okText, wide }) {
  const dialog = el("dialog", { class: wide ? "wide" : null });
  const ok = el("button", { type: "submit", class: "primary", text: okText });
  const form = el("form", { method: "dialog" },
    el("h2", { text: title }),
    text ? el("p", { class: "muted", text }) : null,
    fields,
    el("div", { class: "actions" },
      el("button", { type: "button", class: "secondary", text: "取消", onclick: () => dialog.close() }),
      ok));
  dialog.append(form);
  document.body.append(dialog);
  return new Promise((resolve) => {
    form.addEventListener("submit", (e) => { e.preventDefault(); resolve(true); dialog.close(); });
    dialog.addEventListener("close", () => { dialog.remove(); resolve(false); });
    dialog.showModal();
  });
}

function field(text, control) {
  return el("label", { class: "field" }, el("span", { text }), control);
}

function lines(text) {
  return text.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
}

function toolImportText(r) {
  const parts = [`新增 ${r.observations} 条观察结果`];
  if (r.attached) parts.push(`其中 ${r.attached} 条并入已有发现`);
  if (r.assets_created) parts.push(`新建资产 ${r.assets_created} 个`);
  if (r.skipped) parts.push(`跳过 ${r.skipped} 条无法识别的记录`);
  return parts.join("，") + "。";
}

const IMPORT_FORMATS = [
  ["nuclei", "nuclei（JSONL）"],
  ["httpx", "httpx（JSONL）"],
  ["nmap", "nmap（XML）"],
  ["dddd-next", "dddd-next（JSONL）"],
  ["afrog", "afrog（JSON）"],
  ["naabu", "naabu（JSONL）"],
  ["masscan", "masscan（JSON）"],
  ["subfinder", "subfinder（JSONL）"],
  ["kscan", "kscan（JSON）"],
  ["fscan", "fscan（JSON）"],
  ["har", "HAR（浏览器导出的流量）"],
];

async function importDialog() {
  const format = el("select", {}, IMPORT_FORMATS.map(([v, t]) => el("option", { value: v, text: t })));
  const file = el("input", { type: "file" });
  const paste = el("textarea", { rows: 6, placeholder: "或直接粘贴工具输出", spellcheck: "false" });
  const ok = await formDialog({
    title: "导入工具结果",
    text: "与命令行 tandemsec import 相同：范围外的目标照样记录，但会标为范围外。",
    fields: [field("格式", format), field("文件", file), field("内容", paste)],
    okText: "导入",
    wide: true,
  });
  if (!ok) return false;
  const content = file.files[0] ? await file.files[0].text() : paste.value;
  if (!content.trim()) { show("没有选择文件，也没有粘贴内容。", true); return false; }
  show("正在导入…");
  const r = await api(projectPath("import"), { format: format.value, content });
  show(format.value === "har"
    ? `已导入 ${r.exchanges} 条流量${r.outside_scope ? `，其中 ${r.outside_scope} 条在范围外` : ""}。`
    : toolImportText(r));
  return true;
}

async function scanDialog() {
  const tool = el("select", {},
    el("option", { value: "nuclei", text: "nuclei（漏洞模板）" }),
    el("option", { value: "httpx", text: "httpx（站点探测）" }),
    el("option", { value: "nmap", text: "nmap（端口扫描）" }),
    el("option", { value: "afrog", text: "afrog（漏洞 POC）" }),
    el("option", { value: "naabu", text: "naabu（端口扫描）" }),
    el("option", { value: "masscan", text: "masscan（端口扫描）" }),
    el("option", { value: "subfinder", text: "subfinder（子域收集）" }),
    el("option", { value: "kscan", text: "kscan（端口指纹）" }),
    el("option", { value: "fscan", text: "fscan（综合扫描）" }));
  const targets = el("textarea", { rows: 4, placeholder: "每行一个；nuclei、httpx、afrog 填 http(s) 网址，nmap、naabu、masscan 填 IP，subfinder 填域名，kscan、fscan 填网址或 IP", spellcheck: "false" });
  const templates = el("textarea", { rows: 2, placeholder: "本机模板文件或目录，每行一个；留空用 nuclei 默认模板", spellcheck: "false" });
  const ports = el("input", { type: "text", placeholder: "例如 80,443,8000-8100；nmap、naabu 留空用默认端口，masscan 必填" });
  const insecure = el("input", { type: "checkbox" });
  const templatesField = field("模板", templates);
  const portsField = field("端口", ports);
  const sync = () => {
    templatesField.hidden = tool.value !== "nuclei";
    portsField.hidden = !PORT_TOOLS.has(tool.value);
  };
  tool.addEventListener("change", sync);
  sync();
  const ok = await formDialog({
    title: "运行扫描",
    text: "开始前逐个检查目标是否在授权范围内；nuclei 与 httpx 的请求经拦截代理发出，范围外的请求会被拦下。",
    fields: [field("工具", tool), field("目标", targets), templatesField, portsField,
      el("label", { class: "field check" }, insecure, el("span", { text: "接受无效的上游证书" }))],
    okText: "开始扫描",
    wide: true,
  });
  if (!ok) return false;
  const list = lines(targets.value);
  if (!list.length) { show("请至少填写一个目标。", true); return false; }
  if (tool.value === "masscan" && !ports.value.trim()) {
    show("masscan 扫描必须填写端口范围（例如 80,443 或 1-65535）。", true);
    return false;
  }
  const body = { tool: tool.value, targets: list, insecure: insecure.checked };
  if (tool.value === "nuclei" && lines(templates.value).length) body.templates = lines(templates.value);
  if (PORT_TOOLS.has(tool.value) && ports.value.trim()) body.ports = ports.value.trim();
  show(`正在用 ${tool.value} 扫描 ${list.length} 个目标，完成前请不要关闭页面…`);
  const r = await api(projectPath("scan"), body);
  show(`扫描完成：${toolImportText(r)}`);
  return true;
}

function matchText(haystack, needle) {
  if (!needle) return true;
  return haystack.toLowerCase().includes(needle);
}

// =========================================================================
// Detail Renderers (Burp Raw HTTP, Observation, Finding)
// =========================================================================

async function exchangeDetail(box, id, reload) {
  const pid = state.pid;
  box.className = "detail raw-shell";
  box.replaceChildren(el("div", { class: "detail-empty" }, el("p", { text: "加载报文中…" })));
  try {
    const e = await api(projectPath(`exchanges/${encodeURIComponent(id)}`, pid));
    if (!box.isConnected || state.pid !== pid) return;
    let pathAndQuery = e.url || "/";
    try {
      const u = new URL(e.url);
      pathAndQuery = `${u.pathname}${u.search}`;
    } catch (_) { /* keep raw */ }
    const httpVer = e.http_version || "HTTP/1.1";
    const reqStart = `${e.method || "GET"} ${pathAndQuery} ${httpVer}`;
    const resStart = e.error ? `${httpVer} ERROR (${e.error})` : `${httpVer} ${e.status ?? ""}`;

    let mode = "req";
    let pretty = false;
    let currentPlain = "";

    const viewport = el("div", { class: "raw-viewport" });
    const reqTab = el("button", { type: "button", role: "tab", text: "Request Raw" });
    const resTab = el("button", { type: "button", role: "tab", text: "Response Raw" });
    const fmtBtn = el("button", { type: "button", class: "subtle sm", text: "格式化 JSON", hidden: true });
    const copyBtn = copyButton(() => currentPlain, "复制 Raw");
    const replayBtn = el("button", { type: "button", class: "primary sm", title: "仅在授权范围允许时才会重新发送" },
      icon("i-replay"), el("span", { text: "重放" }));

    replayBtn.addEventListener("click", async () => {
      replayBtn.disabled = true;
      try {
        const r = await api(projectPath(`exchanges/${encodeURIComponent(id)}/replay`), {});
        if (!replayBtn.isConnected) return;
        show(r.error ? `重放失败：${r.error}` : `已重放，状态码 ${r.status}。`, Boolean(r.error));
        await reload(r.exchange_id);
      } catch (err) {
        if (replayBtn.isConnected) show(err.message, true);
      } finally {
        replayBtn.disabled = false;
      }
    });

    const paint = () => {
      reqTab.setAttribute("aria-selected", String(mode === "req"));
      resTab.setAttribute("aria-selected", String(mode === "res"));
      const bodyObj = mode === "req" ? e.request_body : e.response_body;
      const canFormat = Boolean(bodyObj && bodyObj.text && tryFormatJson(bodyObj.text));
      fmtBtn.hidden = !canFormat;
      fmtBtn.textContent = pretty ? "原始正文" : "格式化 JSON";
      const built = mode === "req"
        ? buildRawHttp(reqStart, e.request_headers, e.request_body, pretty)
        : buildRawHttp(resStart, e.response_headers, e.response_body, pretty);
      currentPlain = built.plain;
      viewport.replaceChildren(...built.nodes);
    };

    reqTab.addEventListener("click", () => { mode = "req"; pretty = false; paint(); });
    resTab.addEventListener("click", () => { mode = "res"; pretty = false; paint(); });
    fmtBtn.addEventListener("click", () => { pretty = !pretty; paint(); });

    box.replaceChildren(
      el("div", { class: "raw-tabs" },
        el("div", { class: "raw-tab-list", role: "tablist" }, reqTab, resTab),
        el("div", { class: "detail-actions" }, fmtBtn, copyBtn, replayBtn)),
      el("div", { class: "raw-addr" },
        el("div", { class: "raw-addr-l" }, methodText(e.method), el("span", { class: "raw-addr-url", title: e.url, text: e.url })),
        el("div", { class: "raw-addr-r" },
          e.error ? el("span", { class: "tag warn", text: "出错" }) : statusCode(e.status),
          e.duration_ms === null || e.duration_ms === undefined ? null : el("span", { class: "fact", text: `${e.duration_ms}ms` }),
          scopeTag(e.in_scope))),
      viewport,
      el("div", { class: "raw-meta" },
        el("span", { class: "chips" }, originChip(e.origin, e.origin_detail), el("span", { class: "muted", text: label(e.source) })),
        el("span", { class: "mono muted", text: time(e.started_at) })));
    paint();
  } catch (err) {
    if (box.isConnected && state.pid === pid) {
      box.replaceChildren(el("div", { class: "detail-empty" }, el("p", { text: err.message })));
    }
  }
}

function locationPairs(l) {
  if (!l) return [];
  if (l.kind === "code") {
    const line = l.start_line ? `:${l.start_line}` : "";
    return [["文件", `${l.file_path}${line}`], ["代码仓库", l.repository_id]];
  }
  return [["URL", l.url], ["方法", l.method], ["参数", l.parameter]];
}

function observationDetail(box, o, reload) {
  const actions = [];
  if (o.status === "new") {
    const dismiss = el("button", { type: "button", class: "sm", text: "忽略" });
    dismiss.addEventListener("click", async () => {
      const answer = await ask({ title: "忽略观察结果", text: o.title });
      if (!answer) return;
      try {
        await api(projectPath(`observations/${encodeURIComponent(o.id)}/dismiss`), { reason: answer.reason });
        show("已忽略。");
        await reload();
        refreshCounts();
      } catch (e) { show(e.message, true); }
    });
    const promoteOne = el("button", { type: "button", class: "primary sm", text: "转为发现" });
    promoteOne.addEventListener("click", async () => {
      const answer = await ask({ title: "转为发现", text: o.title });
      if (!answer) return;
      try {
        await api(projectPath("observations/promote"), { ids: [o.id], reason: answer.reason });
        show("已转为发现，可在「发现」中查看。");
        await reload();
        refreshCounts();
      } catch (e) { show(e.message, true); }
    });
    actions.push(dismiss, promoteOne);
  }
  box.replaceChildren(
    el("div", { class: "detail-head" },
      el("div", { class: "detail-bar" },
        el("div", { class: "chips" }, severityTag(o.severity), statusTag(o.status), originChip(o.origin, o.origin_detail)),
        actions.length ? el("div", { class: "detail-actions" }, actions) : null),
      el("div", { class: "detail-title", text: o.title })),
    kv([
      ["漏洞类型", o.vuln_class],
      ["可信度", label(o.confidence)],
      ...locationPairs(o.location),
      ["创建时间", time(o.created_at)],
    ]),
    ...(o.detail ? [el("h2", { text: "详情" }), el("div", { class: "prose-block", text: o.detail })] : []));
  if (o.location && o.location.kind === "code") {
    const pid = state.pid;
    const shown = box.firstChild;
    const append = (source) => {
      if (box.isConnected && state.pid === pid && box.firstChild === shown) box.append(...sourceBlock(source));
    };
    api(projectPath(`observations/${encodeURIComponent(o.id)}`, pid))
      .then((full) => append(full.source))
      .catch((err) => append({ error: err.message }));
  }
}

async function findingDetail(box, id, reload) {
  const pid = state.pid;
  box.replaceChildren(el("p", { class: "muted", text: "加载中…" }));
  try {
    const f = await api(projectPath(`findings/${encodeURIComponent(id)}`, pid));
    if (!box.isConnected || state.pid !== pid) return;
    const change = el("button", { type: "button", class: "primary sm", text: "修改状态" });
    change.addEventListener("click", async () => {
      const answer = await ask({ title: "修改发现状态", text: f.title, choices: FINDING_STATUSES, initial: f.status });
      if (!answer) return;
      try {
        await api(projectPath(`findings/${encodeURIComponent(id)}/status`), { status: answer.choice, reason: answer.reason });
        show(`状态已改为「${label(answer.choice)}」。`);
        await reload(id);
      } catch (e) { show(e.message, true); }
    });
    box.replaceChildren(
      el("div", { class: "detail-head" },
        el("div", { class: "detail-bar" },
          el("div", { class: "chips" }, severityTag(f.severity), statusTag(f.status), originChip(f.origin, f.origin_detail)),
          el("div", { class: "detail-actions" }, change)),
        el("div", { class: "detail-title", text: f.title })),
      kv([
        ["漏洞类型", f.vuln_class],
        ...locationPairs(f.location),
        ["更新时间", time(f.updated_at)],
      ]),
      ...sourceBlock(f.source),
      ...(f.description ? [el("h2", { text: "问题描述" }), el("div", { class: "prose-block", text: f.description })] : []),
      ...(f.remediation ? [el("h2", { text: "修复建议" }), el("div", { class: "prose-block", text: f.remediation })] : []),
      el("h2", { text: `证据（${f.evidence.length}）` }),
      f.evidence.length === 0 ? el("p", { class: "muted", text: "暂无证据。" })
        : el("ul", { class: "evidence" }, f.evidence.map((ev) => el("li", {},
          el("span", { class: "tag plain", text: label(ev.kind) }),
          el("span", { class: "mono", text: ev.caption || ev.http_exchange_id || ev.id })))));
  } catch (err) {
    if (box.isConnected && state.pid === pid) {
      box.replaceChildren(el("p", { class: "muted", text: err.message }));
    }
  }
}

// =========================================================================
// Views
// =========================================================================

const views = {
  // Mission Control home (Prototype E): numbered telemetry strip + live triage workbench + persistent intel rail.
  async overview(root, ctx) {
    const pid = ctx.pid;
    const RESOURCE_LABELS = {
      exchanges: "流量",
      observations: "观察结果",
      findings: "发现",
      rules: "授权规则",
      audit: "审计日志",
    };

    const [exchanges, observations, findings, rules, audit] = await Promise.all([
      fetchResource("exchanges", pid),
      fetchResource("observations", pid),
      fetchResource("findings", pid),
      fetchResource("rules", pid),
      fetchResource("audit", pid),
    ]);
    if (ctx.isStale()) return;

    const resources = { exchanges, observations, findings, rules, audit };
    const retrySeq = { exchanges: 0, observations: 0, findings: 0, rules: 0, audit: 0 };
    const retrying = new Set();

    const reportableFindings = () =>
      resources.findings.ok ? resources.findings.data.filter((r) => REPORTABLE_FINDING.has(r.status)) : [];
    const activeRiskFindings = () =>
      resources.findings.ok ? resources.findings.data.filter((r) => ACTIVE_RISK_FINDING.has(r.status)) : [];

    const syncStatusBanner = () => {
      const failed = Object.keys(RESOURCE_LABELS)
        .filter((k) => !resources[k].ok)
        .map((k) => RESOURCE_LABELS[k]);
      if (failed.length) {
        show(`部分数据读取失败（${failed.join("、")}），可点击对应区域重试。`, true);
      } else {
        show("");
      }
    };

    const retryResources = async (keys) => {
      const unique = [...new Set(keys)];
      const tokens = new Map();
      for (const k of unique) {
        retrying.add(k);
        tokens.set(k, ++retrySeq[k]);
      }
      drawTelemetry();
      drawSheet();
      drawIntel();

      await Promise.all(unique.map(async (k) => {
        const res = await fetchResource(k, pid);
        if (ctx.isStale() || retrySeq[k] !== tokens.get(k)) return;
        resources[k] = res;
        retrying.delete(k);
      }));
      if (ctx.isStale()) return;

      syncStatusBanner();
      drawTelemetry();
      drawSheet();
      drawIntel();
      refreshCounts();
    };

    const tmCell = (code, val, sub, valCls, onclick, title) =>
      el("div", {
        class: "tm",
        role: "button",
        tabIndex: 0,
        title: title || null,
        onclick,
        onkeydown: (e) => { if (e.key === "Enter") onclick(); },
      },
      el("span", { class: "tm-k", text: code }),
      el("span", { class: `tm-v${valCls ? ` ${valCls}` : ""}`, text: String(val) }),
      el("span", { class: "tm-s", text: sub }));

    const errorPane = (title, message, keys) => {
      const busy = keys.some((k) => retrying.has(k));
      return el("div", { class: "pane list" },
        el("div", { class: "load-error" },
          el("strong", { text: title }),
          el("p", { text: message || "接口读取失败，未显示替代数值。" }),
          el("button", {
            type: "button",
            class: "subtle sm",
            disabled: busy,
            text: busy ? "重试中…" : "重试",
            onclick: () => retryResources(keys),
          })));
    };

    const errorInline = (message, keys) => {
      const busy = keys.some((k) => retrying.has(k));
      return el("div", { class: "icard-error" },
        el("span", { title: message, text: message }),
        el("button", {
          type: "button",
          class: "subtle sm",
          disabled: busy,
          text: busy ? "重试中…" : "重试",
          onclick: () => retryResources(keys),
        }));
    };

    let telem = el("div", { class: "telem" });
    const drawTelemetry = () => {
      const ex = resources.exchanges;
      const obs = resources.observations;
      const fin = resources.findings;
      const aud = resources.audit;

      let trafficCell;
      if (ex.ok) {
        const inScope = ex.data.filter((r) => r.in_scope === true).length;
        const errReq = ex.data.filter((r) => r.error).length;
        const inPct = ex.data.length ? `${Math.round((inScope / ex.data.length) * 100)}%` : "—";
        trafficCell = tmCell(
          "01 // TRAFFIC",
          ex.data.length >= 500 ? "500+" : ex.data.length,
          `范围内 ${inPct} · ${errReq} 条出错`,
          "",
          () => go("traffic"),
        );
      } else {
        trafficCell = tmCell(
          "01 // TRAFFIC",
          retrying.has("exchanges") ? "…" : "ERR",
          `读取失败：${ex.error}（点击重试）`,
          "bad",
          () => retryResources(["exchanges"]),
          ex.error,
        );
      }

      let queueCell;
      if (obs.ok) {
        const highObs = obs.data.filter((r) => r.severity === "critical" || r.severity === "high").length;
        const medObs = obs.data.filter((r) => r.severity === "medium").length;
        queueCell = tmCell(
          "02 // QUEUE",
          obs.data.length,
          `待分诊（${highObs} 高 / ${medObs} 中）`,
          highObs ? "hi" : "",
          () => go("observations"),
        );
      } else {
        queueCell = tmCell(
          "02 // QUEUE",
          retrying.has("observations") ? "…" : "ERR",
          `读取失败：${obs.error}（点击重试）`,
          "bad",
          () => retryResources(["observations"]),
          obs.error,
        );
      }

      let findingsCell;
      if (fin.ok) {
        const reportable = reportableFindings();
        findingsCell = tmCell(
          "03 // FINDINGS",
          reportable.length,
          `写入报告 · 共 ${fin.data.length} 条记录`,
          "",
          () => go("findings"),
        );
      } else {
        findingsCell = tmCell(
          "03 // FINDINGS",
          retrying.has("findings") ? "…" : "ERR",
          `读取失败：${fin.error}（点击重试）`,
          "bad",
          () => retryResources(["findings"]),
          fin.error,
        );
      }

      let auditCell;
      if (aud.ok) {
        const intact = aud.data.status === "intact";
        auditCell = tmCell(
          "04 // INTEGRITY",
          intact ? "INTACT" : "BROKEN",
          intact ? `哈希链 ${aud.data.entries} 条校验通过` : "审计日志校验异常，点击查看详情",
          intact ? "ok" : "bad",
          () => go("audit"),
        );
      } else {
        auditCell = tmCell(
          "04 // INTEGRITY",
          retrying.has("audit") ? "…" : "ERR",
          `校验失败：${aud.error}（点击重试）`,
          "bad",
          () => retryResources(["audit"]),
          aud.error,
        );
      }

      telem.replaceWith(telem = el("div", { class: "telem" }, trafficCell, queueCell, findingsCell, auditCell));
    };

    // Live triage sheet inside Overview
    let activeTab = !resources.observations.ok || resources.observations.data.length > 0 ? "obs" : "traffic";
    const search = el("input", { type: "search", placeholder: "筛选文件、CWE 或 URL…", "aria-label": "快速筛选" });
    const importBtn = el("button", { type: "button", class: "sm", text: "导入" });
    const scanBtn = el("button", { type: "button", class: "primary sm", text: "运行扫描" });
    let list = el("div", { class: "pane list" });
    const detail = detailPane("i-observations", "选择左侧条目立即查看并处理。");

    const reloadAll = async () => { await render(); refreshCounts(); };
    for (const [btn, run] of [[importBtn, importDialog], [scanBtn, scanDialog]]) {
      btn.addEventListener("click", async () => {
        importBtn.disabled = scanBtn.disabled = true;
        try { if (await run()) await reloadAll(); }
        catch (e) { show(e.message, true); }
        finally { importBtn.disabled = scanBtn.disabled = false; }
      });
    }

    const tabBtn = (key, title, badge) => el("button", {
      type: "button",
      role: "tab",
      "aria-selected": String(activeTab === key),
      onclick: () => { activeTab = key; drawSheet(); },
    }, title, " ", el("span", { class: "seg-n", text: String(badge) }));

    let seg = el("div", { class: "seg", role: "tablist" });
    const sheetBar = el("div", { class: "sheet-bar" },
      seg,
      el("div", { class: "toolbar" }, search, importBtn, scanBtn));

    const drawSheet = (keepId) => {
      const q = search.value.trim().toLowerCase();
      const obsBadge = resources.observations.ok ? resources.observations.data.length : "!";
      const exBadge = resources.exchanges.ok
        ? (resources.exchanges.data.length >= 500 ? "500+" : resources.exchanges.data.length)
        : "!";
      const repList = reportableFindings();
      const finBadge = resources.findings.ok ? repList.length : "!";

      seg.replaceWith(seg = el("div", { class: "seg", role: "tablist" },
        tabBtn("obs", "待分诊线索", obsBadge),
        tabBtn("traffic", "实时流量", exBadge),
        tabBtn("findings", "可出报发现", finBadge)));

      if (activeTab === "obs") {
        if (!resources.observations.ok) {
          list.replaceWith(list = errorPane("待分诊线索读取失败", resources.observations.error, ["observations"]));
          detail.reset();
          return;
        }
        const sorted = [...resources.observations.data].sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9));
        const visible = q ? sorted.filter((r) => matchText(`${r.title} ${r.vuln_class || ""} ${locationBrief(r.location, "")} ${r.origin_detail || ""}`, q)) : sorted;
        list.replaceWith(list = table([
          { label: "级别", cls: "tight", cell: (r) => severityTag(r.severity) },
          { label: "线索与位置", cls: "title", cell: (r) => titleCell(r.title, r.location, r.vuln_class) },
        ], visible, (r) => observationDetail(detailBox(detail), r, reloadAll), "pane list", "当前没有待分诊线索。"));
        detail.reset();
        reselect(list, visible, keepId, true);
      } else if (activeTab === "traffic") {
        if (!resources.exchanges.ok) {
          list.replaceWith(list = errorPane("流量列表读取失败", resources.exchanges.error, ["exchanges"]));
          detail.reset();
          return;
        }
        const visible = q ? resources.exchanges.data.filter((r) => matchText(`${r.method} ${r.url} ${r.status || ""} ${r.origin_detail || ""}`, q)) : resources.exchanges.data;
        list.replaceWith(list = table([
          { label: "METHOD", cls: "tight", cell: (r) => methodText(r.method) },
          { label: "ENDPOINT", cls: "url", cell: (r) => urlLine(r.url) },
          { label: "STATUS", cls: "num", cell: (r) => r.error ? el("span", { class: "tag warn", text: "ERR" }) : statusCode(r.status) },
        ], visible, (r) => exchangeDetail(detailBox(detail, "detail raw-shell"), r.id, reloadAll), "pane list", "没有匹配的流量记录。"));
        detail.reset();
        reselect(list, visible, keepId, true);
      } else {
        if (!resources.findings.ok) {
          list.replaceWith(list = errorPane("发现列表读取失败", resources.findings.error, ["findings"]));
          detail.reset();
          return;
        }
        const visible = q ? repList.filter((r) => matchText(`${r.title} ${r.vuln_class || ""} ${locationBrief(r.location, "")}`, q)) : repList;
        const emptyText = resources.findings.data.length > 0 && !q
          ? `暂无可出报发现（另有 ${resources.findings.data.length} 条其他状态记录，可在「发现」页查看）。`
          : "暂无可出报发现。";
        list.replaceWith(list = table([
          { label: "级别", cls: "tight", cell: (r) => severityTag(r.severity) },
          { label: "标题与位置", cls: "title", cell: (r) => titleCell(r.title, r.location, r.vuln_class) },
          { label: "状态", cls: "tight", cell: (r) => statusTag(r.status) },
        ], visible, (r) => findingDetail(detailBox(detail), r.id, reloadAll), "pane list", emptyText));
        detail.reset();
        reselect(list, visible, keepId, true);
      }
    };

    search.addEventListener("input", () => drawSheet());

    let intelCol = el("aside", { class: "intel-col", "aria-label": "项目情报" });
    const drawIntel = () => {
      const ex = resources.exchanges;
      const obs = resources.observations;
      const fin = resources.findings;
      const rul = resources.rules;

      const sevColors = {
        critical: "var(--sev-critical)",
        high: "var(--sev-high)",
        medium: "var(--sev-medium)",
        low: "var(--sev-low)",
        info: "var(--sev-info)",
      };

      // Risk Distribution: active unresolved items only (observations + triage/pending_review/confirmed/pending_retest).
      let riskCard;
      if (!obs.ok || !fin.ok) {
        const failedKeys = [!obs.ok ? "observations" : null, !fin.ok ? "findings" : null].filter(Boolean);
        const failedNames = failedKeys.map((k) => RESOURCE_LABELS[k]).join("、");
        riskCard = el("div", { class: "icard" },
          el("div", { class: "ih" }, el("span", { text: "RISK DISTRIBUTION" }), el("b", { class: "is-err", text: "不可用" })),
          errorInline(`${failedNames}读取失败，无法统计有效风险`, failedKeys));
      } else {
        const activeFindings = activeRiskFindings();
        const sevAll = [...obs.data, ...activeFindings];
        riskCard = el("div", { class: "icard" },
          el("div", {
            class: "ih",
            title: "统计待分诊线索与未关闭发现（含待分析、待复核、已确认、待复测），不含误报、不适用、证据不足与已修复",
          }, el("span", { text: "RISK DISTRIBUTION" }), el("b", { text: `有效 ${sevAll.length} 项` })),
          SEVERITIES.filter((s) => s !== "info" || sevAll.some((r) => r.severity === "info")).map((s) => {
            const n = sevAll.filter((r) => r.severity === s).length;
            const pct = sevAll.length ? Math.round((n / sevAll.length) * 100) : 0;
            const fill = el("div", { class: "meter-fill" });
            fill.style.width = `${pct}%`;
            fill.style.background = sevColors[s];
            const hasObsSev = obs.data.some((r) => r.severity === s);
            return el("div", {
              class: "meter-row",
              onclick: () => go(hasObsSev ? "observations" : "findings", { sevFilter: s }),
            },
            el("span", { class: "meter-lbl", text: label(s) }),
            el("div", { class: "meter-bar" }, fill),
            el("span", { class: "meter-num", text: String(n) }));
          }));
      }

      // Tandem Provenance
      let tandemCard;
      if (!ex.ok || !obs.ok) {
        const failedKeys = [!ex.ok ? "exchanges" : null, !obs.ok ? "observations" : null].filter(Boolean);
        const failedNames = failedKeys.map((k) => RESOURCE_LABELS[k]).join("、");
        tandemCard = el("div", { class: "icard" },
          el("div", { class: "ih" }, el("span", { text: "TANDEM PROVENANCE" }), el("b", { class: "is-err", text: "不可用" })),
          errorInline(`${failedNames}读取失败，暂无法统计来源`, failedKeys));
      } else {
        const allProvenance = [...ex.data, ...obs.data];
        const originCounts = ORIGINS.map((k) => [k, allProvenance.filter((r) => r.origin === k).length]);
        const segBar = el("div", { class: "seg-bar" });
        for (const [k, n] of originCounts) {
          if (!n) continue;
          const part = el("span", { class: `k-${k}`, title: `${label(k)} ${n}` });
          part.style.flexGrow = String(n);
          segBar.append(part);
        }
        const dotColor = { human: "var(--accent)", tool: "var(--info)", ai: "var(--violet)" };
        tandemCard = el("div", { class: "icard" },
          el("div", { class: "ih" }, el("span", { text: "TANDEM PROVENANCE" }), el("b", { text: "人机协同" })),
          segBar,
          el("div", { class: "origin-row" }, originCounts.map(([k, n]) => {
            const d = el("span", { class: "od" });
            d.style.background = dotColor[k];
            return el("span", {}, d, label(k), " ", el("b", { text: String(n) }));
          })));
      }

      // Hot endpoints
      let hotCard;
      if (!ex.ok) {
        hotCard = el("div", { class: "icard" },
          el("div", { class: "ih" }, el("span", { text: "HOT ENDPOINTS" }), el("b", { class: "is-err", text: "不可用" })),
          errorInline(`流量读取失败：${ex.error}`, ["exchanges"]));
      } else {
        const epMap = new Map();
        for (const r of ex.data) {
          let path = r.url || "/";
          try { path = new URL(r.url).pathname || "/"; } catch (_) { /* keep raw */ }
          const key = `${r.method || "GET"} ${path}`;
          const cur = epMap.get(key) || { method: r.method || "GET", path, count: 0, issues: 0 };
          cur.count += 1;
          if (r.error || (r.status && r.status >= 400)) cur.issues += 1;
          epMap.set(key, cur);
        }
        const hotEps = [...epMap.values()].sort((a, b) => b.count - a.count || b.issues - a.issues).slice(0, 4);
        const maxEp = Math.max(...hotEps.map((e) => e.count), 1);
        hotCard = el("div", { class: "icard" },
          el("div", { class: "ih" }, el("span", { text: "HOT ENDPOINTS" }), el("b", { text: `TOP ${hotEps.length}` })),
          hotEps.length === 0 ? el("p", { class: "muted", text: "暂无流量" }) : hotEps.map((ep) => {
            const fill = el("div", { class: "meter-fill" });
            fill.style.width = `${Math.max(10, Math.round((ep.count / maxEp) * 100))}%`;
            fill.style.background = ep.issues ? "var(--sev-high)" : "var(--accent)";
            return el("div", { class: "ep-row", onclick: () => go("traffic", { url: ep.path }) },
              el("div", { class: "ep-top" },
                el("span", { class: "ep-path", title: `${ep.method} ${ep.path}`, text: `${ep.method} ${ep.path}` }),
                ep.issues ? el("span", { class: "ep-err", text: `${ep.issues} 异常` }) : null,
                el("span", { class: "ep-cnt", text: `${ep.count} 次` })),
              el("div", { class: "meter-bar" }, fill));
          }));
      }

      // Active Scope Guard
      let scopeCard;
      if (!rul.ok) {
        scopeCard = el("div", { class: "icard" },
          el("div", { class: "ih" }, el("span", { text: "ACTIVE SCOPE GUARD" }), el("b", { class: "is-err", text: "读取失败" })),
          errorInline(`授权规则读取失败：${rul.error}`, ["rules"]));
      } else {
        const liveRules = rul.data.filter((r) => r.status === "active").slice(0, 5);
        scopeCard = el("div", { class: "icard" },
          el("div", { class: "ih", onclick: () => go("rules") }, el("span", { text: "ACTIVE SCOPE GUARD" }), el("b", { text: "默认拒绝" })),
          liveRules.length === 0
            ? el("p", { class: "muted", text: "尚未配置允许规则（所有主动请求默认拒绝）" })
            : liveRules.map((r) => el("div", { class: "rule-mini" },
              el("span", { class: r.effect === "deny" ? "r-deny" : "r-allow", text: r.effect === "deny" ? "DENY" : "ALLOW" }),
              el("span", { class: "r-target", title: r.target, text: r.target }),
              el("span", { class: "r-ops", text: String(r.operations || "").split(",").map(label).slice(0, 1).join("") }))));
      }

      intelCol.replaceWith(intelCol = el("aside", { class: "intel-col", "aria-label": "项目情报" }, riskCard, tandemCard, hotCard, scopeCard));
    };

    const sheet = el("div", { class: "sheet" }, sheetBar, splitLayout(list, detail));
    root.append(
      el("div", { class: "mission" },
        el("div", { class: "mission-main" }, telem, sheet),
        intelCol));
    syncStatusBanner();
    drawTelemetry();
    drawSheet();
    drawIntel();
  },

  // Burp / Caido style HTTP History + Raw Inspector
  async traffic(root, ctx) {
    const pid = ctx.pid;
    const preset = state.pending || {};
    state.pending = null;
    const search = el("input", { type: "search", placeholder: "按 URL 筛选", "aria-label": "按 URL 筛选" });
    if (preset.url) search.value = preset.url;
    const count = el("span", { class: "toolbar-count" });
    let strip = el("div", { class: "strip" });
    let list = el("div", { class: "pane list" });
    const detail = detailPane("i-traffic", "选择一条请求，查看 Raw HTTP 请求与响应报文。");
    const board = el("div", { class: "board" }, strip, splitLayout(list, detail));

    root.append(el("div", { class: "workbench" },
      heading("HTTP 流量", "高密度请求历史与 Raw 报文检视器（支持 ↑↓ 切行、复制报文与重放）", search, count),
      board));

    let rawRows = [];
    let filterMode = preset.filterMode || "all";
    let originFilter = "";

    const applyFilter = (keep) => {
      const visible = rawRows.filter((r) => {
        if (filterMode === "in" && r.in_scope !== true) return false;
        if (filterMode === "out" && r.in_scope !== false) return false;
        if (filterMode === "err" && !r.error) return false;
        if (originFilter && r.origin !== originFilter) return false;
        return true;
      });
      const inCount = rawRows.filter((r) => r.in_scope === true).length;
      const outCount = rawRows.filter((r) => r.in_scope === false).length;
      const errCount = rawRows.filter((r) => r.error).length;
      count.textContent = rawRows.length >= 500
        ? `显示 ${visible.length} / 最近 500 条`
        : `${visible.length} / ${rawRows.length} 条`;

      strip.replaceWith(strip = el("div", { class: "strip" },
        el("div", { class: "strip-group" },
          chipBtn({ text: "全部", count: rawRows.length >= 500 ? "500+" : rawRows.length, active: filterMode === "all", onclick: () => { filterMode = "all"; applyFilter(); } }),
          chipBtn({ text: "范围内", count: inCount, tone: "ok", active: filterMode === "in", onclick: () => { filterMode = filterMode === "in" ? "all" : "in"; applyFilter(); } }),
          chipBtn({ text: "范围外", count: outCount, tone: outCount ? "bad" : "gray", active: filterMode === "out", onclick: () => { filterMode = filterMode === "out" ? "all" : "out"; applyFilter(); } }),
          chipBtn({ text: "出错", count: errCount, tone: errCount ? "warn" : "gray", active: filterMode === "err", onclick: () => { filterMode = filterMode === "err" ? "all" : "err"; applyFilter(); } })),
        el("span", { class: "strip-sep", "aria-hidden": "true" }),
        el("div", { class: "strip-group" },
          ...ORIGINS.map((o) => {
            const n = rawRows.filter((r) => r.origin === o).length;
            const tone = o === "human" ? "accent" : o === "tool" ? "info" : "violet";
            return chipBtn({
              text: label(o),
              count: n,
              tone,
              active: originFilter === o,
              onclick: () => { originFilter = originFilter === o ? "" : o; applyFilter(); },
            });
          }))));

      list.replaceWith(list = table([
        { label: "METHOD", cls: "tight", cell: (r) => methodText(r.method) },
        { label: "ENDPOINT", cls: "url", cell: (r) => urlLine(r.url) },
        { label: "STATUS", cls: "num", cell: (r) => r.error ? el("span", { class: "tag warn", text: "ERR" }) : statusCode(r.status) },
        { label: "TIME", cls: "num muted-num hide-sm", cell: (r) => r.duration_ms === null || r.duration_ms === undefined ? "" : `${r.duration_ms}ms` },
        { label: "ORIGIN", cls: "tight hide-sm", cell: (r) => compactOrigin(r.origin, r.origin_detail) },
      ], visible, (r) => exchangeDetail(detailBox(detail, "detail raw-shell"), r.id, load), "pane list", "当前筛选条件下没有流量记录。"));
      detail.reset();
      reselect(list, visible, keep);
    };

    let loadSeq = 0;
    const load = async (keep) => {
      const seq = ++loadSeq;
      const query = new URLSearchParams();
      if (search.value) query.set("url", search.value);
      const rows = await api(projectPath(`exchanges?${query}`, pid));
      if (ctx.isStale() || loadSeq !== seq) return;
      rawRows = rows;
      applyFilter(keep);
    };

    let timer = null;
    search.addEventListener("input", () => {
      clearTimeout(timer);
      timer = setTimeout(() => load().catch((e) => { if (!ctx.isStale()) show(e.message, true); }), 220);
    });
    await load();
  },

  async observations(root, ctx) {
    const pid = ctx.pid;
    const preset = state.pending || {};
    state.pending = null;
    const search = el("input", { type: "search", placeholder: "搜索标题、文件、规则或来源", "aria-label": "筛选观察结果" });
    const all = el("input", { type: "checkbox", id: "obs-all" });
    const promote = el("button", { class: "primary", type: "button", disabled: true, text: "转为发现" });
    const importButton = el("button", { type: "button", text: "导入结果" });
    const scanButton = el("button", { type: "button", text: "运行扫描" });
    let strip = el("div", { class: "strip" });
    let list = el("div", { class: "pane list" });
    const detail = detailPane("i-observations", "选择一条观察结果查看详情与源码。");
    const picked = new Set();
    const board = el("div", { class: "board" }, strip, splitLayout(list, detail));

    root.append(el("div", { class: "workbench" },
      heading("观察结果", "工具与 AI 助手产出的线索，仅人工可转为发现",
        search, el("label", { class: "check-inline" }, all, "显示已处理"), importButton, scanButton, promote),
      board));

    let rawRows = [];
    let sevFilter = preset.sevFilter || "";
    let originFilter = "";

    const syncPromote = () => {
      promote.disabled = picked.size === 0;
      promote.textContent = picked.size ? `转为发现 (${picked.size})` : "转为发现";
    };

    const applyFilter = (keep) => {
      picked.clear();
      syncPromote();
      const q = search.value.trim().toLowerCase();
      const visible = rawRows.filter((r) => {
        if (sevFilter && r.severity !== sevFilter) return false;
        if (originFilter && r.origin !== originFilter) return false;
        if (q) {
          const hay = [r.title, r.vuln_class, r.origin_detail, locationBrief(r.location, "")].filter(Boolean).join(" ");
          if (!matchText(hay, q)) return false;
        }
        return true;
      });
      const selectableIds = visible.filter((r) => r.status === "new").map((r) => r.id);

      strip.replaceWith(strip = el("div", { class: "strip" },
        el("div", { class: "strip-group" },
          chipBtn({ text: "全部", count: rawRows.length, active: !sevFilter, onclick: () => { sevFilter = ""; applyFilter(); } }),
          ...SEVERITIES.map((s) => {
            const n = rawRows.filter((r) => r.severity === s).length;
            return chipBtn({
              text: label(s),
              count: n,
              tone: n ? s : "gray",
              active: sevFilter === s,
              onclick: () => { sevFilter = sevFilter === s ? "" : s; applyFilter(); },
            });
          })),
        el("span", { class: "strip-sep", "aria-hidden": "true" }),
        el("div", { class: "strip-group" },
          ...ORIGINS.map((o) => {
            const n = rawRows.filter((r) => r.origin === o).length;
            const tone = o === "human" ? "accent" : o === "tool" ? "info" : "violet";
            return chipBtn({
              text: label(o),
              count: n,
              tone,
              active: originFilter === o,
              onclick: () => { originFilter = originFilter === o ? "" : o; applyFilter(); },
            });
          })),
        el("span", { class: "strip-right strip-note", text: `显示 ${visible.length} 条` })));

      const rowBoxes = new Map();
      const checkAll = el("input", {
        type: "checkbox",
        "aria-label": "全选本页待处理项",
        disabled: selectableIds.length === 0,
        onchange: (e) => {
          const checked = e.target.checked;
          for (const id of selectableIds) {
            if (checked) picked.add(id); else picked.delete(id);
            const box = rowBoxes.get(id);
            if (box) box.checked = checked;
          }
          syncPromote();
        },
      });

      const obsColumns = [
        {
          label: "",
          cls: "pick",
          thCls: "pick",
          head: () => checkAll,
          cell: (r) => {
            if (r.status !== "new") return "";
            const box = el("input", {
              type: "checkbox",
              "aria-label": `选择：${r.title}`,
              onchange: (e) => {
                if (e.target.checked) picked.add(r.id); else picked.delete(r.id);
                checkAll.checked = selectableIds.length > 0 && selectableIds.every((id) => picked.has(id));
                checkAll.indeterminate = picked.size > 0 && !checkAll.checked;
                syncPromote();
              },
            });
            rowBoxes.set(r.id, box);
            return box;
          },
        },
        { label: "线索与位置", cls: "title", cell: (r) => titleCell(r.title, r.location, r.vuln_class) },
        { label: "级别", cls: "tight", cell: (r) => severityTag(r.severity) },
      ];
      if (all.checked) obsColumns.push({ label: "状态", cls: "tight", cell: (r) => statusTag(r.status) });
      obsColumns.push({ label: "来源", cls: "tight hide-sm", cell: (r) => originChip(r.origin, r.origin_detail) });

      list.replaceWith(list = table(obsColumns, visible, (r) => observationDetail(detailBox(detail), r, load), "pane list", "当前筛选条件下没有观察结果。"));
      detail.reset();
      reselect(list, visible, keep);
    };

    let loadSeq = 0;
    const load = async (keep) => {
      const seq = ++loadSeq;
      const rows = await api(projectPath(`observations${all.checked ? "?all=true" : ""}`, pid));
      if (ctx.isStale() || loadSeq !== seq) return;
      rawRows = rows;
      applyFilter(keep);
    };

    promote.addEventListener("click", async () => {
      const answer = await ask({ title: "转为发现", text: `${picked.size} 条观察结果将合并为一条发现。` });
      if (!answer) return;
      try {
        await api(projectPath("observations/promote", pid), { ids: [...picked], reason: answer.reason });
        show("已转为发现，可在「发现」中查看。");
        await load();
        refreshCounts();
      } catch (e) { show(e.message, true); }
    });
    for (const [button, run] of [[importButton, importDialog], [scanButton, scanDialog]]) {
      button.addEventListener("click", async () => {
        importButton.disabled = scanButton.disabled = true;
        try {
          if (await run()) { await load(); refreshCounts(); }
        } catch (e) { show(e.message, true); }
        finally { importButton.disabled = scanButton.disabled = false; }
      });
    }
    search.addEventListener("input", () => applyFilter());
    all.addEventListener("change", () => load().catch((e) => { if (!ctx.isStale()) show(e.message, true); }));
    await load(preset.selectId);
  },

  async findings(root, ctx) {
    const pid = ctx.pid;
    const preset = state.pending || {};
    state.pending = null;
    const search = el("input", { type: "search", placeholder: "搜索标题、位置或漏洞类型", "aria-label": "筛选发现" });
    let strip = el("div", { class: "strip" });
    let list = el("div", { class: "pane list" });
    const detail = detailPane("i-findings", "选择一条发现，查看证据、源码或修改状态。");
    const board = el("div", { class: "board" }, strip, splitLayout(list, detail));

    root.append(el("div", { class: "workbench" },
      heading("发现", "项目全部发现记录；仅已确认、已修复、待复测写入最终报告", search),
      board));

    let rawRows = [];
    let sevFilter = preset.sevFilter || "";
    let statusMode = preset.statusMode || "all";

    const applyFilter = (keep) => {
      const q = search.value.trim().toLowerCase();
      const visible = rawRows.filter((r) => {
        if (sevFilter && r.severity !== sevFilter) return false;
        if (statusMode === "reportable" && !REPORTABLE_FINDING.has(r.status)) return false;
        if (statusMode === "open" && !OPEN_FINDING.includes(r.status)) return false;
        if (q) {
          const hay = [r.title, r.vuln_class, locationBrief(r.location, "")].filter(Boolean).join(" ");
          if (!matchText(hay, q)) return false;
        }
        return true;
      });
      const reportableCount = rawRows.filter((r) => REPORTABLE_FINDING.has(r.status)).length;
      const openCount = rawRows.filter((r) => OPEN_FINDING.includes(r.status)).length;

      strip.replaceWith(strip = el("div", { class: "strip" },
        el("div", { class: "strip-group" },
          chipBtn({ text: "全部", count: rawRows.length, active: !sevFilter && statusMode === "all", onclick: () => { sevFilter = ""; statusMode = "all"; applyFilter(); } }),
          ...SEVERITIES.map((s) => {
            const n = rawRows.filter((r) => r.severity === s).length;
            return chipBtn({
              text: label(s),
              count: n,
              tone: n ? s : "gray",
              active: sevFilter === s,
              onclick: () => { sevFilter = sevFilter === s ? "" : s; applyFilter(); },
            });
          })),
        el("span", { class: "strip-sep", "aria-hidden": "true" }),
        el("div", { class: "strip-group" },
          chipBtn({
            text: "可出报",
            count: reportableCount,
            tone: reportableCount ? "ok" : "gray",
            active: statusMode === "reportable",
            onclick: () => { statusMode = statusMode === "reportable" ? "all" : "reportable"; applyFilter(); },
          }),
          chipBtn({
            text: "待处理",
            count: openCount,
            tone: openCount ? "violet" : "gray",
            active: statusMode === "open",
            onclick: () => { statusMode = statusMode === "open" ? "all" : "open"; applyFilter(); },
          })),
        el("span", { class: "strip-right strip-note", text: "可出报含已确认、已修复、待复测；待处理含待分析、待复核、待复测" })));

      list.replaceWith(list = table([
        { label: "标题与位置", cls: "title", cell: (r) => titleCell(r.title, r.location, r.vuln_class) },
        { label: "级别", cls: "tight", cell: (r) => severityTag(r.severity) },
        { label: "状态", cls: "tight", cell: (r) => statusTag(r.status) },
        { label: "更新时间", cls: "num hide-sm", cell: (r) => shortTime(r.updated_at) },
      ], visible, (r) => findingDetail(detailBox(detail), r.id, load), "pane list", "当前筛选条件下没有发现记录。"));
      detail.reset();
      reselect(list, visible, keep);
    };

    let loadSeq = 0;
    const load = async (keep) => {
      const seq = ++loadSeq;
      const rows = await api(projectPath("findings", pid));
      if (ctx.isStale() || loadSeq !== seq) return;
      rawRows = rows;
      applyFilter(keep);
    };
    search.addEventListener("input", () => applyFilter());
    await load();
  },

  async rules(root, ctx) {
    const search = el("input", { type: "search", placeholder: "按目标或类型筛选", "aria-label": "筛选规则" });
    const rows = await api(projectPath("rules", ctx.pid));
    if (ctx.isStale()) return;
    const live = rows.filter((r) => r.status === "active");
    const allow = live.filter((r) => r.effect === "allow").length;
    const deny = live.filter((r) => r.effect === "deny").length;
    const inactive = rows.length - live.length;

    let list = el("div", { class: "pane fill" });
    const board = el("div", { class: "board" },
      el("div", { class: "strip" },
        el("div", { class: "strip-group" },
          chipStatic("允许", allow, allow ? "ok" : "gray"),
          chipStatic("拒绝", deny, deny ? "bad" : "gray"),
          chipStatic("已停用/归档", inactive, "gray")),
        el("span", { class: "strip-right strip-note", text: "默认拒绝 · 拒绝规则优先于允许规则" })),
      list);

    root.append(el("div", { class: "workbench" },
      heading("授权范围", "主动发包均先按此处规则判定；此处只读，修改请用命令行 tandemsec rule", search),
      board));

    const draw = () => {
      const q = search.value.trim().toLowerCase();
      const visible = q ? rows.filter((r) => matchText(`${r.target} ${r.target_kind} ${r.operations || ""}`, q)) : rows;
      list.replaceWith(list = table([
        { label: "效果", cls: "tight", cell: (r) => el("span", { class: `tag ${r.effect === "deny" ? "out" : "in"}`, text: label(r.effect) }) },
        { label: "类型", cls: "tight", cell: (r) => label(r.target_kind) },
        { label: "目标", cls: "mono", cell: (r) => r.target },
        { label: "允许操作", cell: (r) => String(r.operations || "").split(",").map(label).join("、") },
        { label: "时间窗口", cls: "num", cell: (r) => r.window_start || r.window_end ? `${time(r.window_start)} – ${time(r.window_end)}` : "不限" },
        { label: "速率", cls: "num", cell: (r) => r.rate_limit_rps ? `${r.rate_limit_rps}/s` : "" },
        { label: "状态", cls: "tight", cell: (r) => statusTag(r.status) },
      ], visible, null, "pane fill", "没有匹配的授权规则。"));
    };
    search.addEventListener("input", draw);
    draw();
  },

  async assets(root, ctx) {
    const search = el("input", { type: "search", placeholder: "按资产值或类型筛选", "aria-label": "筛选资产" });
    const rows = await api(projectPath("assets", ctx.pid));
    if (ctx.isStale()) return;
    let strip = el("div", { class: "strip" });
    let list = el("div", { class: "pane fill" });
    const board = el("div", { class: "board" }, strip, list);
    root.append(el("div", { class: "workbench" },
      heading("资产", "本项目已知的主机、URL 与代码仓库", search),
      board));

    let originFilter = "";
    const draw = () => {
      const q = search.value.trim().toLowerCase();
      const visible = rows.filter((r) => {
        if (originFilter && r.origin !== originFilter) return false;
        if (q && !matchText(`${r.value} ${label(r.kind)} ${r.origin_detail || ""}`, q)) return false;
        return true;
      });
      strip.replaceWith(strip = el("div", { class: "strip" },
        el("div", { class: "strip-group" },
          chipBtn({ text: "全部", count: rows.length, active: !originFilter, onclick: () => { originFilter = ""; draw(); } }),
          ...ORIGINS.map((o) => {
            const n = rows.filter((r) => r.origin === o).length;
            const tone = o === "human" ? "accent" : o === "tool" ? "info" : "violet";
            return chipBtn({
              text: label(o),
              count: n,
              tone,
              active: originFilter === o,
              onclick: () => { originFilter = originFilter === o ? "" : o; draw(); },
            });
          })),
        el("span", { class: "strip-right strip-note", text: `显示 ${visible.length} 个` })));

      list.replaceWith(list = table([
        { label: "类型", cls: "tight", cell: (r) => label(r.kind) },
        { label: "值", cls: "mono", cell: (r) => r.value },
        { label: "状态", cls: "tight", cell: (r) => statusTag(r.status) },
        { label: "来源", cls: "tight", cell: (r) => originChip(r.origin, r.origin_detail) },
      ], visible, null, "pane fill", "没有匹配的资产记录。"));
    };
    search.addEventListener("input", draw);
    draw();
  },

  async audit(root, ctx) {
    const result = await api(projectPath("audit", ctx.pid));
    if (ctx.isStale()) return;
    const block = (tone, iconId, title, text) => el("div", { class: `audit-state ${tone}` },
      el("span", { class: "audit-badge" }, icon(iconId)),
      el("div", {}, el("strong", { text: title }), el("span", { class: "muted", text })));
    let summary;
    if (result.status === "intact") {
      summary = block("green", "i-check", "日志完整",
        `已校验 ${result.entries} 条${result.uncommitted ? `，另有 ${result.uncommitted} 条写于最后一个锚点之后` : ""}`);
    } else if (result.status === "broken") {
      summary = block("red", "i-alert", "日志已损坏", `第 ${result.line} 行：${result.reason}`);
    } else {
      summary = block("red", "i-alert", "日志被截断", `锚点记录 ${result.anchored} 字节，实际 ${result.found} 字节`);
    }
    const p = state.projects.find((x) => x.id === state.pid);
    const cliCmd = `tandemsec audit -p ${p ? p.name : "<project>"}`;
    root.append(el("div", { class: "workbench" },
      heading("审计日志", "状态变更、审批与外发均写入带哈希链校验的日志"),
      el("div", { class: "board" },
        el("div", { class: "pane fill" },
          el("div", { class: "panel" },
            el("div", { class: "audit-card" }, summary),
            el("p", { class: "muted", text: "可在命令行运行以下命令做同等校验：" }),
            el("div", { class: "cmd-row" }, el("code", { text: cliCmd }), copyButton(cliCmd)))))));
  },
};

// =========================================================================
// Sidebar Counters + Bottom IDE Status Bar Sync
// =========================================================================

async function refreshCounts() {
  const seq = ++state.countsSeq;
  const pid = state.pid;
  const isStale = () => state.pid !== pid || state.countsSeq !== seq;
  const set = (name, text) => {
    const node = document.querySelector(`[data-count="${name}"]`);
    if (node && !isStale()) node.textContent = text;
  };
  for (const node of document.querySelectorAll("[data-count]")) node.textContent = "";

  const policyEl = document.getElementById("sb-policy");
  const origEl = document.getElementById("sb-origins");
  const auditEl = document.getElementById("sb-audit");

  if (!pid) {
    setStatusBarItem(policyEl, "muted", "策略: 默认拒绝");
    setStatusBarItem(origEl, "muted", "人工 ", el("b", { text: "—" }), " · 工具 ", el("b", { text: "—" }), " · AI ", el("b", { text: "—" }));
    setStatusBarItem(auditEl, "muted", "审计链 ", el("b", { text: "—" }));
    return;
  }

  // Clear previous project/success status immediately before awaiting network responses.
  setStatusBarItem(policyEl, "muted", "策略: 默认拒绝 (", el("b", { text: "读取中…" }), ")");
  setStatusBarItem(origEl, "muted", "人工 ", el("b", { text: "—" }), " · 工具 ", el("b", { text: "—" }), " · AI ", el("b", { text: "—" }));
  setStatusBarItem(auditEl, "muted", "审计链 ", el("b", { text: "校验中…" }));

  const [exchanges, observations, findings, rules, assets, audit] = await Promise.all([
    api(projectPath("exchanges", pid)).catch(() => null),
    api(projectPath("observations", pid)).catch(() => null),
    api(projectPath("findings", pid)).catch(() => null),
    api(projectPath("rules", pid)).catch(() => null),
    api(projectPath("assets", pid)).catch(() => null),
    api(projectPath("audit", pid)).catch(() => null),
  ]);
  if (isStale()) return;

  if (exchanges) set("traffic", exchanges.length >= 500 ? "500+" : String(exchanges.length));
  if (observations) set("observations", String(observations.length));
  if (findings) set("findings", String(findings.length));
  if (rules) set("rules", String(rules.length));
  if (assets) set("assets", String(assets.length));

  if (rules) {
    const live = rules.filter((r) => r.status === "active");
    const allow = live.filter((r) => r.effect === "allow").length;
    const deny = live.filter((r) => r.effect === "deny").length;
    setStatusBarItem(policyEl, "ok", "策略: 默认拒绝 (", el("b", { text: `ALLOW ${allow}` }), " / ", el("b", { text: `DENY ${deny}` }), ")");
  } else {
    setStatusBarItem(policyEl, "warn", "策略: 默认拒绝 (", el("b", { text: "读取失败" }), ")");
  }

  if (exchanges && observations) {
    const all = [...exchanges, ...observations];
    const h = all.filter((r) => r.origin === "human").length;
    const t = all.filter((r) => r.origin === "tool").length;
    const a = all.filter((r) => r.origin === "ai").length;
    setStatusBarItem(origEl, "ok", "人工 ", el("b", { text: String(h) }), " · 工具 ", el("b", { text: String(t) }), " · AI ", el("b", { text: String(a) }));
  } else {
    setStatusBarItem(origEl, "warn", "来源 ", el("b", { text: "读取失败" }));
  }

  if (!audit) {
    setStatusBarItem(auditEl, "warn", "审计链 ", el("b", { text: "校验失败" }));
  } else if (audit.status === "intact") {
    setStatusBarItem(auditEl, "ok", "审计链 ", el("b", { text: `INTACT (${audit.entries})` }));
  } else {
    setStatusBarItem(auditEl, "warn", "审计链 ", el("b", { text: "异常" }));
  }
}

async function render() {
  const seq = ++state.renderSeq;
  const pid = state.pid;
  const ctx = { pid, isStale: () => state.pid !== pid || state.renderSeq !== seq };
  const root = document.getElementById("view");
  for (const link of document.querySelectorAll(".side a")) {
    if (link.dataset.view === state.view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  root.replaceChildren();
  show("");
  if (!pid) {
    root.append(el("div", { class: "empty", text: "还没有项目，请先用 tandemsec project new 创建。" }));
    return;
  }
  try {
    await views[state.view](root, ctx);
  } catch (e) {
    if (!ctx.isStale()) show(e.message, true);
  }
}

function updateMeta() {
  const p = state.projects.find((x) => x.id === state.pid);
  document.getElementById("project-meta").replaceChildren(...(p
    ? [
        el("span", { class: "meta-pill" }, "场景 ", el("b", { text: label(p.scenario) })),
        el("span", { class: "meta-pill" }, "外发 ", el("b", { text: label(p.outbound_level) })),
        p.status === "active" ? null : el("span", { class: "meta-pill warn", text: `${label(p.status)} · 只读` }),
      ]
    : []).filter(Boolean));
  const outEl = document.getElementById("sb-outbound");
  if (outEl) {
    outEl.replaceChildren("外发: ", el("b", { text: p ? label(p.outbound_level) : "—" }));
  }
}

function applyTheme(theme) {
  const dark = theme === "dark";
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  const button = document.getElementById("theme");
  const text = dark ? "切换到浅色主题" : "切换到深色主题";
  button.setAttribute("aria-pressed", String(dark));
  button.setAttribute("aria-label", text);
  button.title = text;
}

function setupTheme() {
  let saved = null;
  try { saved = localStorage.getItem(THEME_KEY); } catch (_) { saved = null; }
  applyTheme(saved);
  document.getElementById("theme").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    applyTheme(next);
    try { localStorage.setItem(THEME_KEY, next); } catch (_) { /* storage disabled */ }
  });
}

function applySide(collapsed) {
  document.documentElement.dataset.side = collapsed ? "collapsed" : "expanded";
  const btn = document.getElementById("side-toggle");
  if (!btn) return;
  btn.setAttribute("aria-expanded", String(!collapsed));
  btn.setAttribute("aria-label", collapsed ? "展开侧边栏" : "折叠侧边栏");
}

function setupSidebar() {
  let saved = null;
  try { saved = localStorage.getItem(SIDE_KEY); } catch (_) { saved = null; }
  applySide(saved === "collapsed");
  const btn = document.getElementById("side-toggle");
  if (!btn) return;
  btn.addEventListener("click", () => {
    const next = document.documentElement.dataset.side !== "collapsed";
    applySide(next);
    try { localStorage.setItem(SIDE_KEY, next ? "collapsed" : "expanded"); } catch (_) { /* ignore */ }
  });
}

async function start() {
  setupTheme();
  setupSidebar();
  const pick = document.getElementById("project");
  try {
    state.projects = await api("/api/projects");
  } catch (e) {
    show(e.message, true);
    return;
  }
  pick.replaceChildren(...state.projects.map((p) => el("option", { value: p.id, text: p.name })));
  state.pid = state.projects.length ? state.projects[0].id : null;
  pick.addEventListener("change", () => { state.pid = pick.value; updateMeta(); render(); refreshCounts(); });
  const fromHash = () => {
    const name = location.hash.slice(1);
    state.view = Object.hasOwn(views, name) ? name : "overview";
    render();
  };
  window.addEventListener("hashchange", fromHash);
  updateMeta();
  fromHash();
  refreshCounts();
}

start();
