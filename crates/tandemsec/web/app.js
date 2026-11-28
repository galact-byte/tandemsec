"use strict";

// Everything shown here comes from target traffic or tool output and is
// untrusted. The page therefore builds the DOM with textContent only and
// never assigns HTML strings.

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

function label(value) {
  if (value === null || value === undefined) return "";
  return LABELS[value] || String(value).replaceAll("_", " ");
}

const state = { projects: [], pid: null, view: "traffic" };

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

function projectPath(rest) {
  return `/api/projects/${encodeURIComponent(state.pid)}/${rest}`;
}

function time(ms) {
  if (ms === null || ms === undefined) return "";
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? String(ms) : d.toLocaleString();
}

function pad2(n) { return String(n).padStart(2, "0"); }

// Lists show HH:MM:SS for today and MM-DD HH:MM otherwise; the full value is in the tooltip.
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

// Host in muted text, path in full colour; falls back to the raw string.
function urlLine(url) {
  try {
    const u = new URL(url);
    return el("span", { class: "url-line", title: url },
      el("span", { class: "host", text: `${u.protocol}//${u.host}` }), `${u.pathname}${u.search}`);
  } catch (_) {
    return el("span", { class: "url-line", title: url, text: url });
  }
}

function heading(title, subtitle, ...tools) {
  return el("div", { class: "head" },
    el("div", {}, el("h1", { text: title }), subtitle ? el("p", { class: "muted", text: subtitle }) : null),
    tools.length ? el("div", { class: "toolbar" }, tools) : null);
}

function detailPane(hint) {
  const pane = el("div", { class: "pane" });
  pane.reset = () => pane.replaceChildren(el("div", { class: "detail-empty", text: hint }));
  pane.reset();
  return pane;
}

// Box inside a detail pane that the per-item renderers fill in.
function detailBox(pane) {
  const box = el("div", { class: "detail" });
  pane.replaceChildren(box);
  return box;
}

function tabs(entries) {
  const bar = el("div", { class: "tabs", role: "tablist" });
  const body = el("div");
  const pick = (index) => {
    [...bar.children].forEach((b, i) => b.setAttribute("aria-selected", String(i === index)));
    body.replaceChildren(...entries[index][1]());
  };
  entries.forEach(([label], i) => bar.append(el("button", { type: "button", role: "tab", text: label, onclick: () => pick(i) })));
  pick(0);
  return [bar, body];
}

const SVG_NS = "http://www.w3.org/2000/svg";

// Icons come from the sprite in index.html; SVG nodes need their own namespace.
function icon(id) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(SVG_NS, "use");
  use.setAttribute("href", `#${id}`);
  svg.append(use);
  return svg;
}

const ORIGINS = ["human", "tool", "ai"];

// Who produced a row is the main visual cue: people, tools and the model each
// have a colour. Whether a row can be trusted is the reviewer's call, so the
// page only says where it came from.
// The chip also names which tool or model it was, since that is what tells
// results of the same kind apart.
function originChip(origin, detail) {
  if (!origin) return "";
  const kind = ORIGINS.includes(origin) ? origin : "tool";
  const text = detail ? `${label(origin)} · ${detail}` : label(origin);
  return el("span", { class: `origin ${kind}`, title: detail || "" }, icon(`i-${kind}`), el("span", { class: "origin-text", text }));
}

// Summary card at the top of a view. `extra` holds a chart or a share bar.
function stat({ tone, iconId, title, value, note, extra, wide }) {
  return el("div", { class: `stat ${tone || ""}${wide ? " wide" : ""}` },
    el("span", { class: "stat-icon" }, icon(iconId)),
    el("div", { class: "stat-body" },
      el("div", { class: "stat-label", text: title }),
      value === undefined ? null : el("div", { class: "stat-value", text: String(value) }),
      note ? el("div", { class: "stat-note", text: note }) : null,
      extra || null));
}

function stats(...cards) {
  return el("div", { class: "stats" }, cards);
}

// Stacked bar plus legend; widths go through CSSOM because the CSP forbids inline style attributes.
function shareBar(rows, key, kinds) {
  const counts = kinds.map((k) => [k, rows.filter((r) => r[key] === k).length]);
  const bar = el("div", { class: "seg" });
  for (const [k, n] of counts) {
    if (!n) continue;
    const part = el("span", { class: `k-${k}`, title: `${label(k)} ${n}` });
    part.style.flexGrow = String(n);
    bar.append(part);
  }
  if (!bar.children.length) bar.append(el("span", { class: "none" }));
  return [bar, el("div", { class: "legend" }, counts.map(([k, n]) => el("span", { class: `k-${k}` }, label(k), " ", el("b", { text: String(n) }))))];
}

// Requests over time in 24 buckets between the first and the last row.
function timeBars(rows) {
  const times = rows.map((r) => Number(r.started_at)).filter(Number.isFinite);
  const bars = el("div", { class: "bars", "aria-hidden": "true" });
  if (!times.length) return [bars];
  const lo = Math.min(...times);
  const span = Math.max(...times) - lo || 1;
  const buckets = new Array(24).fill(0);
  for (const t of times) buckets[Math.min(23, Math.floor(((t - lo) / span) * 24))] += 1;
  const top = Math.max(...buckets);
  for (const n of buckets) {
    const bar = el("span", { class: n ? null : "none" });
    bar.style.height = `${n ? Math.max(8, (n / top) * 100) : 4}%`;
    bars.append(bar);
  }
  return [bars, el("div", { class: "axis" }, shortTime(lo), shortTime(lo + span))];
}

function table(columns, rows, onSelect, paneClass = "pane list") {
  if (rows.length === 0) return el("div", { class: paneClass }, el("div", { class: "empty", text: "暂无数据。" }));
  const head = el("tr", {}, columns.map((c) => el("th", { scope: "col", class: c.cls ? c.cls.split(" ").filter((k) => k.startsWith("hide")).join(" ") || null : null, text: c.label })));
  const body = el("tbody");
  for (const row of rows) {
    const classes = [onSelect ? null : "static", row.origin ? `from-${row.origin}` : null].filter(Boolean);
    const tr = el("tr", { class: classes.join(" ") || null },
      columns.map((c) => el("td", { class: c.cls || null }, c.cell(row))));
    if (onSelect) {
      tr.tabIndex = 0;
      const pick = () => {
        for (const other of body.children) other.removeAttribute("aria-selected");
        tr.setAttribute("aria-selected", "true");
        onSelect(row);
      };
      tr.addEventListener("click", (e) => { if (!e.target.closest("input,button")) pick(); });
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") pick(); });
    }
    body.append(tr);
  }
  return el("div", { class: paneClass }, el("table", {}, el("thead", {}, head), body));
}

// Re-open a row after the list was rebuilt, so an action does not lose the user's place.
function reselect(list, rows, id) {
  const i = id ? rows.findIndex((r) => r.id === id) : -1;
  if (i >= 0) list.querySelectorAll("tbody tr")[i].click();
}

function kv(pairs) {
  return el("dl", { class: "kv" }, pairs.filter(([, v]) => v !== null && v !== undefined && v !== "")
    .map(([k, v]) => [el("dt", { text: k }), el("dd", {}, v)]));
}

function headersBlock(headers) {
  if (!headers || headers.length === 0) return el("p", { class: "muted", text: "（无请求头）" });
  return el("pre", { text: headers.map(([name, value]) => `${name}: ${value}`).join("\n") });
}

function bodyBlock(body) {
  if (!body || body.size === 0) return el("p", { class: "muted", text: "（无正文）" });
  if (body.missing) return el("p", { class: "muted", text: `［正文 ${body.size} 字节，未保存］` });
  if (body.binary || body.text === null) return el("p", { class: "muted", text: `［二进制正文，${body.size} 字节］` });
  return el("pre", { text: body.text });
}

// Confirmation dialog that always asks for an audit reason.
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

// Modal form built on the fly. Resolves true on submit, false on cancel;
// the caller keeps references to its own fields and reads them afterwards.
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
    portsField.hidden = tool.value !== "nmap";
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
  const body = { tool: tool.value, targets: list, insecure: insecure.checked };
  if (tool.value === "nuclei" && lines(templates.value).length) body.templates = lines(templates.value);
  if (tool.value === "nmap" && ports.value.trim()) body.ports = ports.value.trim();
  show(`正在用 ${tool.value} 扫描 ${list.length} 个目标，完成前请不要关闭页面…`);
  const r = await api(projectPath("scan"), body);
  show(`扫描完成：${toolImportText(r)}`);
  return true;
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

const OPEN_FINDING = ["triage", "pending_review", "pending_retest"];

function findingStats(rows) {
  const open = rows.filter((r) => OPEN_FINDING.includes(r.status)).length;
  return stats(
    ...SEVERITIES.map((s) => {
      const n = rows.filter((r) => r.severity === s).length;
      return stat({ tone: n ? s : "gray", iconId: s === "info" ? "i-observations" : "i-findings", title: label(s), value: n });
    }),
    stat({ tone: open ? "violet" : "gray", iconId: "i-clock", title: "待处理", value: open, note: "待分析、待复核或待复测" }));
}

const views = {
  async traffic(root) {
    const search = el("input", { type: "search", placeholder: "按 URL 筛选", "aria-label": "按 URL 筛选" });
    const scope = el("select", { "aria-label": "范围筛选" },
      el("option", { value: "", text: "全部流量" }),
      el("option", { value: "true", text: "范围内" }),
      el("option", { value: "false", text: "范围外" }));
    const count = el("span", { class: "muted" });
    let list = el("div", { class: "pane list" });
    let cards = el("div");
    const detail = detailPane("选择一条请求，查看请求头与正文。");
    root.append(heading("流量", "代理抓到的请求、HAR 导入的记录，以及工具和 AI 助手发出的请求。", search, scope, count),
      cards, el("div", { class: "split" }, list, detail));

    const load = async (keep) => {
      const query = new URLSearchParams();
      if (search.value) query.set("url", search.value);
      if (scope.value) query.set("in_scope", scope.value);
      const rows = await api(projectPath(`exchanges?${query}`));
      count.textContent = rows.length >= 500 ? "仅显示最近 500 条" : `共 ${rows.length} 条`;
      const outside = rows.filter((r) => r.in_scope === false).length;
      const failed = rows.filter((r) => r.error).length;
      cards.replaceWith(cards = stats(
        stat({ tone: "teal", iconId: "i-traffic", title: "请求", value: rows.length >= 500 ? "500+" : rows.length, extra: timeBars(rows), wide: true }),
        stat({ tone: outside ? "red" : "gray", iconId: "i-alert", title: "范围外", value: outside, note: "主动请求会被拦下" }),
        stat({ tone: failed ? "amber" : "gray", iconId: "i-clock", title: "出错", value: failed, note: "连接失败或超时" }),
        stat({ tone: "violet", iconId: "i-ai", title: "谁发出的请求", extra: shareBar(rows, "origin", ORIGINS), wide: true })));
      list.replaceWith(list = table([
        { label: "时间", cls: "num hide-sm", cell: (r) => shortTime(r.started_at) },
        { label: "方法", cls: "tight", cell: (r) => methodText(r.method) },
        { label: "URL", cls: "url", cell: (r) => urlLine(r.url) },
        { label: "状态码", cls: "num", cell: (r) => r.error ? el("span", { class: "tag warn", text: "出错" }) : statusCode(r.status) },
        { label: "范围", cls: "tight hide-sm", cell: (r) => scopeTag(r.in_scope) },
      ], rows, (r) => exchangeDetail(detailBox(detail), r.id, load)));
      detail.reset();
      reselect(list, rows, keep);
    };
    let timer = null;
    search.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => load().catch((e) => show(e.message, true)), 250); });
    scope.addEventListener("change", () => load().catch((e) => show(e.message, true)));
    await load();
  },

  async observations(root) {
    const all = el("input", { type: "checkbox", id: "obs-all" });
    const promote = el("button", { class: "primary", type: "button", disabled: true, text: "把选中项转为发现" });
    const importButton = el("button", { class: "secondary", type: "button", text: "导入结果" });
    const scanButton = el("button", { class: "secondary", type: "button", text: "运行扫描" });
    let list = el("div", { class: "pane list" });
    let cards = el("div");
    const detail = detailPane("选择一条观察结果进行查看。");
    const picked = new Set();
    root.append(heading("观察结果", "来自工具和 AI 助手的线索，只有人工才能把它们转为发现。",
      el("label", {}, all, " 显示已处理的"), importButton, scanButton, promote),
    cards, el("div", { class: "split" }, list, detail));

    const load = async () => {
      picked.clear();
      promote.disabled = true;
      const rows = await api(projectPath(`observations${all.checked ? "?all=true" : ""}`));
      const fresh = rows.filter((r) => r.status === "new").length;
      cards.replaceWith(cards = stats(
        stat({ tone: fresh ? "blue" : "gray", iconId: "i-observations", title: "待处理", value: fresh, note: "可转为发现或忽略" }),
        stat({ tone: "violet", iconId: "i-ai", title: "来源", extra: shareBar(rows, "origin", ORIGINS), wide: true }),
        stat({ tone: "high", iconId: "i-findings", title: "严重程度", extra: shareBar(rows, "severity", SEVERITIES), wide: true })));
      list.replaceWith(list = table([
        { label: "", cls: "pick", cell: (r) => r.status !== "new" ? "" : el("input", {
          type: "checkbox", "aria-label": `选择：${r.title}`,
          onchange: (e) => { if (e.target.checked) picked.add(r.id); else picked.delete(r.id); promote.disabled = picked.size === 0; },
        }) },
        { label: "标题", cls: "title", cell: (r) => el("span", { class: "clamp", title: r.title, text: r.title }) },
        { label: "严重程度", cls: "tight", cell: (r) => severityTag(r.severity) },
        { label: "状态", cls: "tight", cell: (r) => statusTag(r.status) },
        { label: "来源", cls: "tight hide-sm", cell: (r) => originChip(r.origin, r.origin_detail) },
      ], rows, (r) => observationDetail(detailBox(detail), r, load)));
      detail.reset();
    };
    promote.addEventListener("click", async () => {
      const answer = await ask({ title: "转为发现", text: `${picked.size} 条观察结果将合并为一条发现。` });
      if (!answer) return;
      try {
        await api(projectPath("observations/promote"), { ids: [...picked], reason: answer.reason });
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
    all.addEventListener("change", () => load().catch((e) => show(e.message, true)));
    await load();
  },

  async findings(root) {
    let list = el("div", { class: "pane list" });
    let cards = el("div");
    const detail = detailPane("选择一条发现，查看证据或修改状态。");
    root.append(heading("发现", "经人工确认的问题，会写入报告。"), cards, el("div", { class: "split" }, list, detail));
    const load = async (keep) => {
      const rows = await api(projectPath("findings"));
      cards.replaceWith(cards = findingStats(rows));
      list.replaceWith(list = table([
        { label: "标题", cls: "title", cell: (r) => el("span", { class: "clamp", title: r.title, text: r.title }) },
        { label: "严重程度", cls: "tight", cell: (r) => severityTag(r.severity) },
        { label: "状态", cls: "tight", cell: (r) => statusTag(r.status) },
        { label: "更新时间", cls: "num hide-sm", cell: (r) => shortTime(r.updated_at) },
      ], rows, (r) => findingDetail(detailBox(detail), r.id, load)));
      detail.reset();
      reselect(list, rows, keep);
    };
    await load();
  },

  async rules(root) {
    const rows = await api(projectPath("rules"));
    const live = rows.filter((r) => r.status === "active");
    const allow = live.filter((r) => r.effect === "allow").length;
    const deny = live.filter((r) => r.effect === "deny").length;
    root.append(heading("授权范围", "每个主动请求都会先按这些规则判定。此处只读，修改请用命令行 tandemsec rule。"),
      stats(
        stat({ tone: allow ? "green" : "gray", iconId: "i-check", title: "生效的允许规则", value: allow, note: "未命中任何规则时一律拒绝" }),
        stat({ tone: deny ? "red" : "gray", iconId: "i-alert", title: "生效的拒绝规则", value: deny, note: "拒绝优先于允许" }),
        stat({ tone: "gray", iconId: "i-rules", title: "已停用或归档", value: rows.length - live.length })),
      table([
        { label: "效果", cls: "tight", cell: (r) => el("span", { class: `tag ${r.effect === "deny" ? "out" : "in"}`, text: label(r.effect) }) },
        { label: "类型", cls: "tight", cell: (r) => label(r.target_kind) },
        { label: "目标", cls: "mono", cell: (r) => r.target },
        { label: "允许操作", cell: (r) => String(r.operations || "").split(",").map(label).join("、") },
        { label: "时间窗口", cls: "num", cell: (r) => r.window_start || r.window_end ? `${time(r.window_start)} – ${time(r.window_end)}` : "不限" },
        { label: "速率", cls: "num", cell: (r) => r.rate_limit_rps ? `${r.rate_limit_rps}/s` : "" },
        { label: "状态", cls: "tight", cell: (r) => statusTag(r.status) },
      ], rows, null, "pane fill"));
  },

  async assets(root) {
    const rows = await api(projectPath("assets"));
    root.append(heading("资产", "本项目已知的主机、URL 和代码仓库。"),
      stats(
        stat({ tone: "teal", iconId: "i-assets", title: "资产", value: rows.length }),
        stat({ tone: "violet", iconId: "i-ai", title: "来源", extra: shareBar(rows, "origin", ORIGINS), wide: true })),
      table([
      { label: "类型", cls: "tight", cell: (r) => label(r.kind) },
      { label: "值", cls: "mono", cell: (r) => r.value },
      { label: "状态", cls: "tight", cell: (r) => statusTag(r.status) },
      { label: "来源", cls: "tight", cell: (r) => originChip(r.origin, r.origin_detail) },
    ], rows, null, "pane fill"));
  },

  async audit(root) {
    const result = await api(projectPath("audit"));
    const block = (tone, iconId, title, text) => el("div", { class: `audit-state ${tone}` },
      el("span", { class: "stat-icon" }, icon(iconId)), el("div", {}, el("strong", { text: title }), el("span", { class: "muted", text })));
    let summary;
    if (result.status === "intact") {
      summary = block("green", "i-check", "日志完整",
        `已校验 ${result.entries} 条${result.uncommitted ? `，另有 ${result.uncommitted} 条写于最后一个锚点之后` : ""}`);
    } else if (result.status === "broken") {
      summary = block("red", "i-alert", "日志已损坏", `第 ${result.line} 行：${result.reason}`);
    } else {
      summary = block("red", "i-alert", "日志被截断", `锚点记录 ${result.anchored} 字节，实际 ${result.found} 字节`);
    }
    root.append(heading("审计日志", "每次状态变更、审批和外发都会写入带哈希链校验的日志。"),
      el("div", { class: "pane panel" }, summary,
        el("p", { class: "muted" }, "命令行中运行 ", el("code", { text: "tandemsec audit -p <project>" }), " 可做同样的校验。")));
  },
};

async function exchangeDetail(box, id, reload) {
  box.replaceChildren(el("p", { class: "muted", text: "加载中…" }));
  try {
    const e = await api(projectPath(`exchanges/${encodeURIComponent(id)}`));
    const replay = el("button", { type: "button", class: "primary", text: "重放" });
    replay.addEventListener("click", async () => {
      replay.disabled = true;
      try {
        const r = await api(projectPath(`exchanges/${encodeURIComponent(id)}/replay`), {});
        // The user may have moved to another view while the request was in flight.
        if (!replay.isConnected) return;
        show(r.error ? `重放失败：${r.error}` : `已重放，状态码 ${r.status}。`, Boolean(r.error));
        await reload(r.exchange_id);
      } catch (err) {
        if (replay.isConnected) show(err.message, true);
      } finally {
        replay.disabled = false;
      }
    });
    box.replaceChildren(
      el("div", { class: "detail-head" },
        el("div", { class: "address" }, methodText(e.method), el("span", { class: "address-url", text: e.url }), replay),
        el("div", { class: "chips" }, e.error ? el("span", { class: "tag warn", text: "出错" }) : statusCode(e.status),
          e.duration_ms === null ? null : el("span", { class: "fact", text: `${e.duration_ms} ms` }),
          scopeTag(e.in_scope), el("span", { class: "muted hint", text: "仅在授权范围允许时才会重新发送。" }))),
      kv([
        ["错误", e.error],
        ["开始时间", time(e.started_at)],
        ["来源", el("span", { class: "chips" }, originChip(e.origin, e.origin_detail), el("span", { class: "muted", text: label(e.source) }))],
      ]),
      ...tabs([
        ["请求", () => [el("h2", { text: "请求头" }), headersBlock(e.request_headers),
          el("h2", { text: "请求正文" }), bodyBlock(e.request_body)]],
        ["响应", () => [el("h2", { text: "响应头" }), headersBlock(e.response_headers),
          el("h2", { text: "响应正文" }), bodyBlock(e.response_body)]],
      ]));
  } catch (err) {
    box.replaceChildren(el("p", { class: "muted", text: err.message }));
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

// Source lines of a code location, read from the local snapshot by the server.
function sourceBlock(source) {
  if (!source) return [];
  if (source.error) return [el("h2", { text: "源码" }), el("p", { class: "muted", text: `无法读取源码：${source.error}` })];
  const head = `${source.file_path}:${source.start_line}-${source.end_line}`
    + (source.symbol ? ` (${source.symbol})` : "") + (source.truncated ? " [truncated]" : "");
  const lines = source.text.split("\n").map((t, i) => `${String(source.start_line + i).padStart(4)} | ${t}`);
  return [el("h2", { text: "源码" }), el("p", { class: "mono", text: head }), el("pre", { text: lines.join("\n") })];
}

function observationDetail(box, o, reload) {
  const chips = el("div", { class: "chips" }, severityTag(o.severity), statusTag(o.status));
  if (o.status === "new") {
    const dismiss = el("button", { type: "button", text: "忽略" });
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
    chips.append(dismiss);
  }
  box.replaceChildren(el("div", { class: "detail-head" }, el("div", { class: "detail-title", text: o.title }), chips), kv([
    ["漏洞类型", o.vuln_class],
    ["可信度", label(o.confidence)],
    ["来源", originChip(o.origin, o.origin_detail)],
    ...locationPairs(o.location),
    ["创建时间", time(o.created_at)],
  ]), ...(o.detail ? [el("h2", { text: "详情" }), el("pre", { class: "prose", text: o.detail })] : []));
  if (o.location && o.location.kind === "code") {
    // Another row may be selected before the source arrives; drop stale replies.
    const shown = box.firstChild;
    const append = (source) => { if (box.firstChild === shown) box.append(...sourceBlock(source)); };
    api(projectPath(`observations/${encodeURIComponent(o.id)}`))
      .then((full) => append(full.source))
      .catch((err) => append({ error: err.message }));
  }
}

async function findingDetail(box, id, reload) {
  box.replaceChildren(el("p", { class: "muted", text: "加载中…" }));
  try {
    const f = await api(projectPath(`findings/${encodeURIComponent(id)}`));
    const change = el("button", { type: "button", class: "primary", text: "修改状态" });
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
      el("div", { class: "detail-head" }, el("div", { class: "detail-title", text: f.title }),
        el("div", { class: "chips" }, severityTag(f.severity), statusTag(f.status), change)),
      kv([
        ["漏洞类型", f.vuln_class],
        ["来源", originChip(f.origin, f.origin_detail)],
        ...locationPairs(f.location),
        ["更新时间", time(f.updated_at)],
      ]),
      ...sourceBlock(f.source),
      ...(f.description ? [el("h2", { text: "问题描述" }), el("pre", { class: "prose", text: f.description })] : []),
      ...(f.remediation ? [el("h2", { text: "修复建议" }), el("pre", { class: "prose", text: f.remediation })] : []),
      el("h2", { text: `证据（${f.evidence.length}）` }),
      f.evidence.length === 0 ? el("p", { class: "muted", text: "暂无证据。" })
        : el("ul", { class: "evidence" }, f.evidence.map((ev) => el("li", {}, `${label(ev.kind)}：${ev.caption || ev.http_exchange_id || ev.id}`))));
  } catch (err) {
    box.replaceChildren(el("p", { class: "muted", text: err.message }));
  }
}

// Sidebar counters. Failures only blank the number; the views report errors.
async function refreshCounts() {
  const pid = state.pid;
  const set = (name, text) => {
    const node = document.querySelector(`[data-count="${name}"]`);
    if (node && state.pid === pid) node.textContent = text;
  };
  for (const node of document.querySelectorAll("[data-count]")) node.textContent = "";
  if (!pid) return;
  const jobs = [
    ["traffic", "exchanges", (rows) => rows.length >= 500 ? "500+" : String(rows.length)],
    ["observations", "observations", (rows) => String(rows.length)],
    ["findings", "findings", (rows) => String(rows.length)],
    ["rules", "rules", (rows) => String(rows.length)],
    ["assets", "assets", (rows) => String(rows.length)],
  ];
  await Promise.all(jobs.map(([name, path, fmt]) => api(projectPath(path)).then((rows) => set(name, fmt(rows))).catch(() => set(name, ""))));
}

async function render() {
  const root = document.getElementById("view");
  for (const link of document.querySelectorAll(".side a")) {
    if (link.dataset.view === state.view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  root.replaceChildren();
  show("");
  if (!state.pid) {
    root.append(el("div", { class: "empty", text: "还没有项目，请先用 `tandemsec project new` 创建。" }));
    return;
  }
  try {
    await views[state.view](root);
  } catch (e) {
    show(e.message, true);
  }
}

function updateMeta() {
  const p = state.projects.find((x) => x.id === state.pid);
  const row = (name, value) => [el("span", { text: name }), el("b", { text: value })];
  // An active project is the normal case, so its status only shows up when it is not.
  document.getElementById("project-meta").replaceChildren(...(p
    ? [...row("场景", label(p.scenario)), ...row("外发", label(p.outbound_level)),
      p.status === "active" ? null : el("em", { text: `${label(p.status)} · 只读` })]
    : []).filter(Boolean));
}

const THEME_KEY = "tandemsec-theme";

// Light is the default; the choice is remembered per browser profile.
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
    try { localStorage.setItem(THEME_KEY, next); } catch (_) { /* storage disabled: keep for this page only */ }
  });
}

async function start() {
  setupTheme();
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
    state.view = Object.hasOwn(views, name) ? name : "traffic";
    render();
  };
  window.addEventListener("hashchange", fromHash);
  updateMeta();
  fromHash();
  refreshCounts();
}

start();
