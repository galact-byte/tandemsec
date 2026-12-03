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
  manual: "人工模式", copilot: "Copilot 协同", autonomous: "自主模式",
  local: "本地", external: "远端",
  openai: "OpenAI 兼容", anthropic: "Anthropic", ollama: "Ollama",
  pending: "待审批", approved: "已批准", rejected: "已驳回", executed: "已执行", sent: "已发送", failed: "已失败",
  running: "运行中", paused: "已暂停", stopped: "已停止", completed: "已完成",
  succeeded: "已完成", cancelled: "已取消", timed_out: "已超时",
  allowed: "允许", needs_approval: "需人工批准", denied: "已拒绝",
  policy: "策略", human_approved: "人工批准",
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
const LAST_PROJECT_KEY = "tandemsec-last-project";
const RECENT_PROJECTS_KEY = "tandemsec-recent-projects";
const SVG_NS = "http://www.w3.org/2000/svg";

const SCENARIOS = [
  { value: "pentest", outbound: "controlled", desc: "常规黑盒或灰盒测试，外发经脱敏与人工放行" },
  { value: "src", outbound: "controlled", desc: "漏洞赏金项目，聚焦高价值线索与复现证据" },
  { value: "whitebox", outbound: "strict", desc: "源码审计优先，默认严格限制数据离开本机" },
  { value: "research", outbound: "open", desc: "本地靶场与安全研究，默认开放外发限制" },
];

function label(value) {
  if (value === null || value === undefined) return "";
  return LABELS[value] || String(value).replaceAll("_", " ");
}

const state = {
  projects: [],
  pid: null,
  view: "overview",
  pending: null,
  renderSeq: 0,
  countsSeq: 0,
  viewCleanup: null,
  recent: {},
  switcherOpen: false,
  ignoreHash: null,
};

function setHashSilent(viewName) {
  const target = `#${viewName}`;
  if (location.hash === target) return;
  state.ignoreHash = target;
  location.hash = target;
}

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

function fetchWithSignal(path, init) {
  const signal = init && init.signal;
  if (!signal) return fetch(path, init);
  if (signal.aborted) {
    return Promise.reject(Object.assign(new Error("请求已取消"), { name: "AbortError" }));
  }
  const req = fetch(path, init);
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(Object.assign(new Error("请求已取消"), { name: "AbortError" }));
    signal.addEventListener("abort", onAbort, { once: true });
    req.then(
      (v) => { signal.removeEventListener("abort", onAbort); resolve(v); },
      (e) => { signal.removeEventListener("abort", onAbort); reject(e); },
    );
  });
}

async function api(path, body, opts = {}) {
  const init = body === undefined
    ? { credentials: "same-origin" }
    : {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      };
  if (opts && opts.signal) init.signal = opts.signal;
  const response = await fetchWithSignal(path, init);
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

async function apiBlob(path, body) {
  const init = body === undefined
    ? { credentials: "same-origin" }
    : {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      };
  const response = await fetch(path, init);
  if (!response.ok) {
    let data = null;
    try { data = await response.json(); } catch (_) { data = null; }
    throw new Error(data && data.error ? data.error : `HTTP ${response.status}`);
  }
  return response.blob();
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadBase64(b64, mime, filename) {
  const raw = atob(b64);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  downloadBlob(new Blob([bytes], { type: mime }), filename);
}

async function fileToBase64(file) {
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function filePicker({ accept, buttonText = "选择文件", emptyText = "未选择任何文件" } = {}) {
  const input = el("input", { type: "file", class: "visually-hidden", accept: accept || null });
  const nameEl = el("span", { class: "file-picker-name", text: emptyText });
  const wrap = el("label", { class: "file-picker" },
    input,
    el("span", { class: "file-picker-btn", text: buttonText }),
    nameEl);
  input.addEventListener("change", () => {
    const file = input.files && input.files[0];
    if (file) {
      wrap.classList.add("has-file");
      nameEl.textContent = `${file.name} (${formatBytes(file.size)})`;
      nameEl.title = file.name;
    } else {
      wrap.classList.remove("has-file");
      nameEl.textContent = emptyText;
      nameEl.removeAttribute("title");
    }
  });
  return {
    node: wrap,
    input,
    file: () => (input.files && input.files[0]) || null,
  };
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
    if (tr) {
      tr.click();
      return true;
    }
  }
  return false;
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

function formatUsd(display) {
  if (display === null || display === undefined || display === "") return "$0.00";
  const text = String(display).trim();
  if (!text) return "$0.00";
  return text.startsWith("$") ? text : `$${text}`;
}

function shellQuote(value) {
  const s = String(value ?? "");
  if (!s) return '""';
  if (/^[A-Za-z0-9._/@:+-]+$/.test(s)) return s;
  return `"${s.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`;
}

function formDialog({ title, text, fields, okText, wide, onSubmit, closeOnly = false }) {
  const dialog = el("dialog", { class: wide ? "wide" : null });
  const errorBox = el("div", { class: "dlg-error", role: "alert" });
  const ok = closeOnly ? null : el("button", { type: "submit", class: "primary", text: okText });
  let busy = false;
  const closeDialog = () => { if (!busy) dialog.close(); };
  const cancel = el("button", {
    type: "button",
    class: closeOnly ? "primary" : "secondary",
    text: closeOnly ? (okText || "关闭") : "取消",
    onclick: closeDialog,
  });
  const form = el("form", { method: "dialog" },
    el("h2", { text: title }),
    text ? el("p", { class: "muted", text }) : null,
    fields,
    errorBox,
    el("div", { class: "actions" }, cancel, ok));
  dialog.append(form);
  document.body.append(dialog);
  return new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    const setBusy = (next) => {
      busy = next;
      if (ok) {
        ok.disabled = next;
        ok.textContent = next ? "提交中…" : okText;
      }
      cancel.disabled = next;
    };
    const setError = (msg) => {
      errorBox.textContent = msg || "";
    };
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (closeOnly) {
        closeDialog();
        return;
      }
      if (busy) return;
      if (!onSubmit) {
        finish(true);
        dialog.close();
        return;
      }
      setBusy(true);
      setError("");
      try {
        const result = await onSubmit({ setError, dialog });
        if (result === false) {
          setBusy(false);
          return;
        }
        busy = false;
        finish(result === undefined ? true : result);
        dialog.close();
      } catch (err) {
        setError(err && err.message ? err.message : String(err));
        setBusy(false);
      }
    });
    dialog.addEventListener("cancel", (e) => {
      if (busy) e.preventDefault();
    });
    dialog.addEventListener("close", () => {
      dialog.remove();
      finish(false);
    });
    dialog.showModal();
  });
}

function shortId(id) {
  const raw = String(id || "");
  return raw.length > 8 ? raw.slice(-8) : raw;
}

function loadRecentProjects() {
  try {
    const raw = localStorage.getItem(RECENT_PROJECTS_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const out = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === "number" && Number.isFinite(v)) out[k] = v;
    }
    return out;
  } catch (_) {
    return {};
  }
}

function saveRecentProjects() {
  try {
    localStorage.setItem(RECENT_PROJECTS_KEY, JSON.stringify(state.recent));
  } catch (_) { /* storage disabled */ }
}

function loadLastProject() {
  try { return localStorage.getItem(LAST_PROJECT_KEY); } catch (_) { return null; }
}

function saveLastProject(pid) {
  try {
    if (pid) localStorage.setItem(LAST_PROJECT_KEY, pid);
    else localStorage.removeItem(LAST_PROJECT_KEY);
  } catch (_) { /* storage disabled */ }
}

function recordProjectVisit(pid) {
  if (!pid) return;
  state.recent[pid] = Date.now();
  saveRecentProjects();
  saveLastProject(pid);
}

function projectActivityTime(p) {
  return Math.max(
    Number(state.recent[p.id]) || 0,
    Number(p.updated_at) || 0,
    Number(p.created_at) || 0,
  );
}

function sortProjects(list, mode = "recent") {
  const items = [...list];
  if (mode === "name") {
    return items.sort((a, b) => String(a.name || "").localeCompare(String(b.name || ""), "zh-CN")
      || (Number(b.created_at) || 0) - (Number(a.created_at) || 0));
  }
  if (mode === "created") {
    return items.sort((a, b) => (Number(b.created_at) || 0) - (Number(a.created_at) || 0)
      || String(a.name || "").localeCompare(String(b.name || ""), "zh-CN"));
  }
  if (mode === "updated") {
    return items.sort((a, b) => (Number(b.updated_at) || Number(b.created_at) || 0) - (Number(a.updated_at) || Number(a.created_at) || 0)
      || String(a.name || "").localeCompare(String(b.name || ""), "zh-CN"));
  }
  return items.sort((a, b) => {
    const ra = Number(state.recent[a.id]) || 0;
    const rb = Number(state.recent[b.id]) || 0;
    if (ra !== rb) return rb - ra;
    const activeA = a.status === "active" ? 0 : 1;
    const activeB = b.status === "active" ? 0 : 1;
    if (activeA !== activeB) return activeA - activeB;
    const ta = projectActivityTime(a);
    const tb = projectActivityTime(b);
    if (ta !== tb) return tb - ta;
    return String(a.name || "").localeCompare(String(b.name || ""), "zh-CN");
  });
}

function chooseInitialProject(projects) {
  if (!projects.length) return null;
  const last = loadLastProject();
  if (last && projects.some((p) => p.id === last)) return last;
  return sortProjects(projects, "recent")[0].id;
}

function matchesProjectQuery(p, query) {
  if (!query) return true;
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return String(p.name || "").toLowerCase().includes(q)
    || String(p.id || "").toLowerCase().includes(q)
    || String(p.scenario || "").toLowerCase().includes(q)
    || label(p.scenario).toLowerCase().includes(q)
    || label(p.outbound_level).toLowerCase().includes(q);
}

function projectDotClass(p) {
  if (!p) return "proj-dot";
  return p.status === "active" ? "proj-dot is-active" : "proj-dot is-archived";
}

function updateProjectCountBadge() {
  const node = document.querySelector('[data-count="projects"]');
  if (node) node.textContent = state.projects.length ? String(state.projects.length) : "";
}

function updateProjectPicker() {
  updateProjectCountBadge();
  const trigger = document.getElementById("project-trigger");
  const dot = document.getElementById("project-dot");
  const nameEl = document.getElementById("project-trigger-name");
  const newBtn = document.getElementById("new-project");
  const current = state.projects.find((p) => p.id === state.pid) || null;
  if (trigger && nameEl) {
    if (current) {
      trigger.classList.remove("is-empty");
      trigger.title = `${current.name}（${label(current.scenario)} · ${label(current.status)}）`;
      nameEl.textContent = current.name;
    } else {
      trigger.classList.add("is-empty");
      trigger.title = "选择或新建项目";
      nameEl.textContent = state.projects.length ? "选择项目" : "暂无项目";
    }
  }
  if (dot) dot.className = projectDotClass(current);
  if (newBtn) {
    const isEmpty = state.projects.length === 0;
    newBtn.classList.toggle("primary", isEmpty);
    newBtn.classList.toggle("secondary", !isEmpty);
  }
  if (state.switcherOpen) renderProjectMenu();
}

function closeProjectMenu({ restoreFocus = false } = {}) {
  const menu = document.getElementById("project-menu");
  const trigger = document.getElementById("project-trigger");
  state.switcherOpen = false;
  if (menu) menu.hidden = true;
  if (trigger) {
    trigger.setAttribute("aria-expanded", "false");
    if (restoreFocus) trigger.focus();
  }
}

function selectProject(pid, { targetView = null } = {}) {
  if (!state.projects.some((p) => p.id === pid)) return;
  closeProjectMenu();
  const changed = state.pid !== pid;
  state.pid = pid;
  recordProjectVisit(pid);
  updateProjectPicker();
  updateMeta();
  if (targetView) {
    state.pending = null;
    state.view = targetView;
    setHashSilent(targetView);
  }
  render();
  if (changed) refreshCounts();
}

let projectMenuFilter = { q: "", status: "all" };

function renderProjectMenu() {
  const menu = document.getElementById("project-menu");
  if (!menu) return;
  const hasArchived = state.projects.some((p) => p.status !== "active");
  if (!hasArchived && projectMenuFilter.status !== "all") projectMenuFilter.status = "all";

  const search = el("input", {
    type: "search",
    class: "pm-search",
    placeholder: "搜索历史项目名称、场景或 ID…",
    "aria-label": "搜索历史项目",
  });
  search.value = projectMenuFilter.q;

  const listBox = el("div", { class: "pm-list" });
  const countEl = el("span", { class: "pm-count" });

  const drawList = () => {
    const filtered = sortProjects(state.projects, "recent").filter((p) => {
      if (projectMenuFilter.status === "active" && p.status !== "active") return false;
      if (projectMenuFilter.status === "archived" && p.status === "active") return false;
      return matchesProjectQuery(p, projectMenuFilter.q);
    });
    countEl.textContent = `${filtered.length} / ${state.projects.length}`;
    if (!state.projects.length) {
      listBox.replaceChildren(el("div", { class: "pm-empty", text: "还没有历史项目，点击下方「新建项目」开始。" }));
      return;
    }
    if (!filtered.length) {
      listBox.replaceChildren(el("div", { class: "pm-empty", text: "没有匹配的历史项目。" }));
      return;
    }

    const recentIds = new Set(Object.keys(state.recent));
    const recentItems = filtered.filter((p) => p.id === state.pid || recentIds.has(p.id));
    const otherItems = filtered.filter((p) => !recentItems.includes(p));
    const showGroups = !projectMenuFilter.q.trim() && recentItems.length > 0 && otherItems.length > 0;

    const makeRow = (p) => {
      const isCurrent = p.id === state.pid;
      const isArchived = p.status !== "active";
      const when = p.updated_at || p.created_at;
      const metaParts = [label(p.scenario), `外发 ${label(p.outbound_level)}`];
      if (when) {
        const d = new Date(when);
        if (!Number.isNaN(d.getTime())) {
          metaParts.push(`${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`);
        }
      }
      metaParts.push(`#${shortId(p.id)}`);
      const btn = el("button", {
        type: "button",
        class: `pm-item${isArchived ? " is-archived" : ""}`,
        "aria-current": isCurrent ? "true" : null,
        "data-project-id": p.id,
        title: `${p.name} (${p.id})`,
        onclick: () => {
          const target = state.view === "projects" ? "overview" : null;
          selectProject(p.id, { targetView: target });
        },
      },
      el("div", { class: "pm-item-top" },
        el("span", { class: projectDotClass(p), "aria-hidden": "true" }),
        el("span", { class: "pm-item-name", text: p.name }),
        isArchived ? el("span", { class: "tag warn", text: "已归档" }) : null,
        isCurrent ? el("span", { class: "pm-tick", "aria-hidden": "true" }, icon("i-tick")) : null),
      el("div", { class: "pm-item-sub", text: metaParts.join(" · ") }));
      return btn;
    };

    const nodes = [];
    if (showGroups) {
      nodes.push(el("div", { class: "pm-group-label", text: "最近打开" }));
      nodes.push(...recentItems.map(makeRow));
      nodes.push(el("div", { class: "pm-group-label", text: "历史项目" }));
      nodes.push(...otherItems.map(makeRow));
    } else {
      nodes.push(...filtered.map(makeRow));
    }
    listBox.replaceChildren(...nodes);
  };

  search.addEventListener("input", () => {
    projectMenuFilter.q = search.value;
    drawList();
  });

  const headChildren = [search];
  if (hasArchived) {
    const seg = el("div", { class: "seg", role: "group", "aria-label": "按状态筛选项目" });
    const drawSeg = () => {
      seg.replaceChildren(...[
        ["all", "全部"],
        ["active", "生效"],
        ["archived", "已归档"],
      ].map(([key, caption]) => el("button", {
        type: "button",
        class: projectMenuFilter.status === key ? "on" : null,
        "aria-pressed": String(projectMenuFilter.status === key),
        text: caption,
        onclick: () => {
          projectMenuFilter.status = key;
          drawSeg();
          drawList();
        },
      })));
    };
    drawSeg();
    headChildren.push(el("div", { class: "pm-filters" }, seg, countEl));
  }

  const allBtn = el("button", {
    type: "button",
    class: "subtle sm",
    text: `全部项目 (${state.projects.length})`,
    onclick: () => {
      closeProjectMenu();
      state.pending = null;
      state.view = "projects";
      setHashSilent("projects");
      render();
    },
  });
  const createBtn = el("button", {
    type: "button",
    class: "primary sm",
    onclick: () => {
      closeProjectMenu();
      createProject();
    },
  }, icon("i-plus"), el("span", { text: "新建项目" }));

  menu.replaceChildren(
    el("div", { class: "pm-head" }, ...headChildren),
    listBox,
    el("div", { class: "pm-foot" }, allBtn, createBtn),
  );
  drawList();
  search.focus();
}

function openProjectMenu() {
  const menu = document.getElementById("project-menu");
  const trigger = document.getElementById("project-trigger");
  if (!menu || !trigger) return;
  projectMenuFilter = { q: "", status: "all" };
  state.switcherOpen = true;
  menu.hidden = false;
  trigger.setAttribute("aria-expanded", "true");
  renderProjectMenu();
}

function setupProjectSwitcher() {
  const trigger = document.getElementById("project-trigger");
  const switcher = document.getElementById("project-switcher");
  const menu = document.getElementById("project-menu");
  if (!trigger || !menu) return;
  trigger.addEventListener("click", () => {
    if (state.switcherOpen) closeProjectMenu();
    else openProjectMenu();
  });
  menu.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      closeProjectMenu({ restoreFocus: true });
      return;
    }
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    const items = [...menu.querySelectorAll(".pm-item")];
    if (!items.length) return;
    e.preventDefault();
    const idx = items.indexOf(document.activeElement);
    const next = e.key === "ArrowDown"
      ? (idx < 0 ? 0 : (idx + 1) % items.length)
      : (idx <= 0 ? items.length - 1 : idx - 1);
    items[next].focus();
  });
  if (typeof document.addEventListener === "function") {
    document.addEventListener("click", (e) => {
      if (!state.switcherOpen) return;
      if (switcher && typeof switcher.contains === "function" && switcher.contains(e.target)) return;
      closeProjectMenu();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && state.switcherOpen) {
        closeProjectMenu({ restoreFocus: true });
      }
    });
  }
}

function createProject(initialScenario = "pentest") {
  closeProjectMenu();
  if (document.querySelector("#new-project-dialog")) return;
  const preferred = typeof initialScenario === "string" && SCENARIOS.some((s) => s.value === initialScenario)
    ? initialScenario
    : "pentest";
  let selectedScenario = preferred;

  const dialog = el("dialog", { id: "new-project-dialog", "aria-labelledby": "new-project-title" });
  const name = el("input", {
    type: "text",
    required: true,
    autocomplete: "off",
    autofocus: true,
    placeholder: "例如：acme-2026-q2 或 商城后台审计",
  });

  const policyText = el("span");
  const explain = () => {
    const current = SCENARIOS.find((s) => s.value === selectedScenario) || SCENARIOS[0];
    policyText.textContent = `初始为人工模式 · 外发级别「${label(current.outbound)}」· 授权策略默认拒绝，创建后可直接在「授权范围」页添加规则。`;
  };

  const radios = [];
  const cards = SCENARIOS.map((item) => {
    const radio = el("input", {
      type: "radio",
      name: "scenario",
      value: item.value,
      checked: item.value === selectedScenario,
    });
    radios.push(radio);
    const card = el("label", {
      class: `scenario-card${item.value === selectedScenario ? " is-selected" : ""}`,
      "data-scenario": item.value,
    },
    radio,
    el("div", { class: "scenario-card-head" },
      el("span", { class: "scenario-card-title", text: label(item.value) }),
      el("span", { class: "tag plain", text: `外发 ${label(item.outbound)}` })),
    el("span", { class: "scenario-card-desc", text: item.desc }));

    radio.addEventListener("change", () => {
      if (!radio.checked) return;
      selectedScenario = item.value;
      for (const c of cards) {
        c.classList.toggle("is-selected", c.getAttribute("data-scenario") === selectedScenario);
      }
      explain();
    });
    return card;
  });
  explain();

  const error = el("div", { class: "dlg-error", role: "alert" });
  const submit = el("button", { type: "submit", class: "primary", text: "创建并进入" });
  let busy = false;
  const closeDialog = () => { if (!busy) dialog.close(); };
  const cancel = el("button", { type: "button", class: "secondary", text: "取消", onclick: closeDialog });
  const closeBtn = el("button", {
    type: "button",
    class: "icon-btn dlg-close",
    "aria-label": "关闭弹窗",
    onclick: closeDialog,
  }, icon("i-close"));

  const form = el("form", {},
    el("div", { class: "dlg-head" },
      el("div", {},
        el("h2", { id: "new-project-title", text: "新建项目" }),
        el("p", { class: "dlg-sub", text: "项目按独立目录保存在本机，流量、线索与审计链互不混用。" })),
      closeBtn),
    field("项目名称（必填）", name),
    el("fieldset", { class: "scenario-fieldset" },
      el("legend", { text: "使用场景" }),
      el("div", { class: "scenario-grid" }, ...cards)),
    el("div", { class: "dlg-policy-note" }, icon("i-lock"), policyText),
    error,
    el("div", { class: "actions" }, cancel, submit));

  const setBusy = (next) => {
    busy = next;
    for (const control of [name, submit, cancel, closeBtn, ...radios]) control.disabled = next;
    submit.textContent = next ? "创建中…" : "创建并进入";
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;
    const trimmed = name.value.trim();
    if (!trimmed) {
      error.textContent = "请输入项目名称。";
      name.focus();
      return;
    }
    setBusy(true);
    error.textContent = "";
    let project;
    try {
      project = await api("/api/projects", { name: trimmed, scenario: selectedScenario });
    } catch (err) {
      error.textContent = `创建失败：${err.message}。请重试。`;
      setBusy(false);
      return;
    }
    state.projects.push(project);
    state.pid = project.id;
    recordProjectVisit(project.id);
    state.pending = null;
    state.view = "overview";
    setHashSilent("overview");
    updateProjectPicker();
    updateMeta();
    busy = false;
    dialog.close();
    await render();
    refreshCounts();
    show(`已创建并进入项目「${project.name}」。`);
  });
  dialog.addEventListener("cancel", (event) => { if (busy) event.preventDefault(); });
  dialog.addEventListener("close", () => dialog.remove());
  dialog.append(form);
  document.body.append(dialog);
  dialog.showModal();
  name.focus();
}

function renderEmptyWorkspace(root) {
  root.append(el("div", { class: "project-launch-wrap" },
    el("div", { class: "project-launch project-empty" },
      el("div", { class: "launch-hero" },
        el("div", { class: "launch-copy" },
          el("h1", { text: "还没有项目" }),
          el("p", { text: "创建一个本地项目，独立保存流量、观察结果、安全发现与审计日志。" })),
        el("button", { type: "button", class: "primary", onclick: () => createProject("pentest") },
          icon("i-plus"), el("span", { text: "新建项目" }))),
      el("p", { class: "launch-section-title", text: "或按场景快速新建" }),
      el("div", { class: "scenario-launch-grid" },
        SCENARIOS.map((item) => el("button", {
          type: "button",
          class: "scenario-launch-card",
          "data-launch-scenario": item.value,
          onclick: () => createProject(item.value),
        },
        el("div", { class: "scenario-card-head" },
          el("span", { class: "scenario-card-title", text: label(item.value) }),
          el("span", { class: "tag plain", text: `外发 ${label(item.outbound)}` })),
        el("span", { class: "scenario-card-desc", text: item.desc })))))));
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

async function importDialog(pid = state.pid) {
  const format = el("select", {}, IMPORT_FORMATS.map(([v, t]) => el("option", { value: v, text: t })));
  const picker = filePicker({ buttonText: "选择文件", emptyText: "支持 HAR 或扫描结果文件" });
  const paste = el("textarea", { rows: 6, placeholder: "或直接粘贴工具输出", spellcheck: "false" });
  const result = await formDialog({
    title: "导入工具结果",
    text: "与命令行 tandemsec import 相同：范围外的目标照样记录，但会标为范围外。",
    fields: [field("格式", format), field("文件", picker.node), field("内容", paste)],
    okText: "导入",
    wide: true,
    onSubmit: async () => {
      const pickedFile = picker.file();
      const content = pickedFile ? await pickedFile.text() : paste.value;
      if (!content.trim()) throw new Error("没有选择文件，也没有粘贴内容。");
      show("正在导入…");
      const r = await api(projectPath("import", pid), { format: format.value, content });
      if (state.pid === pid) {
        show(format.value === "har"
          ? `已导入 ${r.exchanges} 条流量${r.outside_scope ? `，其中 ${r.outside_scope} 条在范围外` : ""}。`
          : toolImportText(r));
      }
      return true;
    },
  });
  return Boolean(result);
}

async function scanDialog(pid = state.pid) {
  const tool = el("select", {},
    el("option", { value: "nuclei", text: "nuclei（漏洞模板）" }),
    el("option", { value: "httpx", text: "httpx（站点探测）" }),
    el("option", { value: "nmap", text: "nmap（端口扫描）" }),
    el("option", { value: "afrog", text: "afrog（漏洞 POC）" }),
    el("option", { value: "naabu", text: "naabu（端口扫描）" }),
    el("option", { value: "masscan", text: "masscan（端口扫描）" }),
    el("option", { value: "subfinder", text: "subfinder（子域收集）" }),
    el("option", { value: "kscan", text: "kscan（端口指纹）" }),
    el("option", { value: "fscan", text: "fscan（综合扫描）" }),
    el("option", { value: "dddd-next", text: "dddd-next（HTTP 指纹与路径探测）" }));
  const targetHint = "每行一个；nuclei、httpx、afrog 填 http(s) 网址，nmap、naabu、masscan 填 IP，subfinder 填域名，kscan、fscan 填网址或 IP";
  const targets = el("textarea", { rows: 4, placeholder: targetHint, spellcheck: "false", "aria-describedby": "scan-mode-help" });
  const modeHelp = el("p", { id: "scan-mode-help", class: "muted", role: "status", hidden: true });
  const templates = el("textarea", { rows: 2, placeholder: "本机模板文件或目录，每行一个；留空用 nuclei 默认模板", spellcheck: "false" });
  const ports = el("input", { type: "text", placeholder: "例如 80,443,8000-8100；nmap、naabu 留空用默认端口，masscan 必填" });
  const insecure = el("input", { type: "checkbox" });
  const templatesField = field("模板", templates);
  const portsField = field("端口", ports);
  const sync = () => {
    templatesField.hidden = tool.value !== "nuclei";
    portsField.hidden = !PORT_TOOLS.has(tool.value);
    const dddd = tool.value === "dddd-next";
    targets.setAttribute("placeholder", dddd ? "每行一个完整 HTTP / HTTPS 网址，例如 https://app.example.com/" : targetHint);
    modeHelp.hidden = !dddd;
    modeHelp.textContent = dddd
      ? "仅 HTTP 指纹与路径探测；不运行 POC、爆破或子域扩展。需预先配置支持 -no-fallback-scheme 的 dddd-next 构建；不会自动下载。"
      : "";
  };
  tool.addEventListener("change", sync);
  sync();
  const result = await formDialog({
    title: "运行扫描",
    text: "开始前逐个检查目标是否在授权范围内；nuclei、httpx、afrog 与 dddd-next 的 HTTP 请求经拦截代理发出，范围外的请求会被拦下。",
    fields: [field("工具", tool), field("目标", targets), modeHelp, templatesField, portsField,
      el("label", { class: "field check" }, insecure, el("span", { text: "接受无效的上游证书" }))],
    okText: "开始扫描",
    wide: true,
    onSubmit: async () => {
      const list = lines(targets.value);
      if (!list.length) throw new Error("请至少填写一个目标。");
      if (tool.value === "dddd-next") {
        for (const target of list) {
          let url;
          try { url = new URL(target); } catch (_) { /* reported below */ }
          if (!/^https?:\/\//i.test(target) || !url || !url.hostname || !["http:", "https:"].includes(url.protocol)) {
            throw new Error(`dddd-next 目标必须是完整的 HTTP / HTTPS 网址（例如 https://app.example.com/）：${target}`);
          }
        }
      }
      if (tool.value === "masscan" && !ports.value.trim()) {
        throw new Error("masscan 扫描必须填写端口范围（例如 80,443 或 1-65535）。");
      }
      const body = { tool: tool.value, targets: list, insecure: insecure.checked };
      if (tool.value === "nuclei" && lines(templates.value).length) body.templates = lines(templates.value);
      if (PORT_TOOLS.has(tool.value) && ports.value.trim()) body.ports = ports.value.trim();
      show(`正在用 ${tool.value} 扫描 ${list.length} 个目标，完成前请不要关闭页面…`);
      try {
        const r = await api(projectPath("scan", pid), body);
        if (state.pid === pid) show(`扫描完成：${toolImportText(r)}`);
        return true;
      } catch (e) {
        if (state.pid === pid) show(`扫描失败：${e.message}`, true);
        throw e;
      }
    },
  });
  return Boolean(result);
}

function matchText(haystack, needle) {
  if (!needle) return true;
  return haystack.toLowerCase().includes(needle);
}

// =========================================================================
// Detail Renderers (Burp Raw HTTP, Observation, Finding)
// =========================================================================

async function exchangeDetail(box, id, reload, pid = state.pid) {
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
    const copyIdBtn = copyButton(e.id, "复制 ID");
    const copyBtn = copyButton(() => currentPlain, "复制 Raw");
    const replayBtn = el("button", { type: "button", class: "primary sm", title: "仅在授权范围允许时才会重新发送" },
      icon("i-replay"), el("span", { text: "重放" }));

    replayBtn.addEventListener("click", async () => {
      replayBtn.disabled = true;
      try {
        const r = await api(projectPath(`exchanges/${encodeURIComponent(id)}/replay`, pid), {});
        if (!replayBtn.isConnected || state.pid !== pid) return;
        show(r.error ? `重放失败：${r.error}` : `已重放，状态码 ${r.status}。`, Boolean(r.error));
        await reload(r.exchange_id);
        refreshCounts();
      } catch (err) {
        if (!replayBtn.isConnected || state.pid !== pid) return;
        show(err.message, true);
        if (err.data && err.data.exchange_id) {
          await reload(err.data.exchange_id);
          refreshCounts();
        }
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
        el("div", { class: "detail-actions" }, fmtBtn, copyIdBtn, copyBtn, replayBtn)),
      el("div", { class: "raw-addr" },
        el("div", { class: "raw-addr-l" }, methodText(e.method), el("span", { class: "raw-addr-url", title: e.url, text: e.url })),
        el("div", { class: "raw-addr-r" },
          e.error ? el("span", { class: "tag warn", text: "出错" }) : statusCode(e.status),
          e.duration_ms === null || e.duration_ms === undefined ? null : el("span", { class: "fact", text: `${e.duration_ms}ms` }),
          scopeTag(e.in_scope))),
      viewport,
      el("div", { class: "raw-meta" },
        el("span", { class: "chips" },
          originChip(e.origin, e.origin_detail),
          el("span", { class: "muted", text: label(e.source) }),
          el("span", { class: "mono muted", title: e.id, text: `ID ${e.id}` })),
        el("span", { class: "mono muted", text: time(e.started_at) })));
    paint();
  } catch (err) {
    if (box.isConnected && state.pid === pid) {
      const msg = err && err.message ? err.message : "读取流量详情失败";
      box.replaceChildren(el("div", { class: "detail-empty" },
        el("div", { class: "inline-note bad", text: `无法加载流量 #${shortId(id)}：${msg}` })));
    }
  }
}

function locationPairs(l) {
  if (!l) return [];
  if (l.kind === "code") {
    const line = l.start_line ? `:${l.start_line}` : "";
    return [["文件", `${l.file_path}${line}`], ["代码仓库", l.repository_id]];
  }
  const pairs = [["URL", l.url], ["方法", l.method], ["参数", l.parameter]];
  if (l.http_exchange_id) {
    pairs.push(["关联流量", el("button", {
      type: "button",
      class: "subtle sm",
      text: `查看流量 #${shortId(l.http_exchange_id)}`,
      onclick: () => go("traffic", { selectId: l.http_exchange_id }),
    })]);
  }
  return pairs;
}

const FINDING_FIELD_LABELS = {
  title: "标题",
  severity: "严重度",
  description: "问题描述",
  remediation: "修复建议",
  status: "状态",
};

function observationDetail(box, o, reload, pid = state.pid) {
  const actions = [];
  if (o.status === "new") {
    const dismiss = el("button", { type: "button", class: "sm", text: "忽略" });
    dismiss.addEventListener("click", async () => {
      const answer = await ask({ title: "忽略观察结果", text: o.title });
      if (!answer) return;
      try {
        await api(projectPath(`observations/${encodeURIComponent(o.id)}/dismiss`, pid), { reason: answer.reason });
        if (state.pid !== pid) return;
        show("已忽略。");
        await reload();
        refreshCounts();
      } catch (e) { if (state.pid === pid) show(e.message, true); }
    });
    const promoteOne = el("button", { type: "button", class: "primary sm", text: "转为发现" });
    promoteOne.addEventListener("click", async () => {
      const answer = await ask({ title: "转为发现", text: o.title });
      if (!answer) return;
      try {
        await api(projectPath("observations/promote", pid), { ids: [o.id], reason: answer.reason });
        if (state.pid !== pid) return;
        show("已转为发现，可在「发现」中查看。");
        await reload();
        refreshCounts();
      } catch (e) { if (state.pid === pid) show(e.message, true); }
    });
    actions.push(dismiss, promoteOne);
  }
  const pairs = [
    ["观察 ID", el("span", { class: "chips" }, el("span", { class: "mono", text: o.id }), copyButton(o.id, "复制 ID"))],
    ["漏洞类型", o.vuln_class],
    ["可信度", label(o.confidence)],
    ...locationPairs(o.location),
    ["创建时间", time(o.created_at)],
  ];
  if (o.finding_id) {
    pairs.push(["所属发现", el("button", {
      type: "button",
      class: "subtle sm",
      text: `查看发现 #${shortId(o.finding_id)}`,
      onclick: () => go("findings", { selectId: o.finding_id }),
    })]);
  }
  box.replaceChildren(
    el("div", { class: "detail-head" },
      el("div", { class: "detail-bar" },
        el("div", { class: "chips" }, severityTag(o.severity), statusTag(o.status), originChip(o.origin, o.origin_detail)),
        actions.length ? el("div", { class: "detail-actions" }, actions) : null),
      el("div", { class: "detail-title", text: o.title })),
    kv(pairs),
    ...(o.detail ? [el("h2", { text: "详情" }), el("div", { class: "prose-block", text: o.detail })] : []));
  if (o.location && o.location.kind === "code") {
    const shown = box.firstChild;
    const append = (source) => {
      if (box.isConnected && state.pid === pid && box.firstChild === shown) box.append(...sourceBlock(source));
    };
    api(projectPath(`observations/${encodeURIComponent(o.id)}`, pid))
      .then((full) => append(full.source))
      .catch((err) => append({ error: err.message }));
  }
}

async function findingDetail(box, id, reload, pid = state.pid) {
  box.replaceChildren(el("p", { class: "muted", text: "加载中…" }));
  try {
    const f = await api(projectPath(`findings/${encodeURIComponent(id)}`, pid));
    if (!box.isConnected || state.pid !== pid) return;
    const editBtn = el("button", { type: "button", class: "secondary sm", text: "编辑字段" });
    editBtn.addEventListener("click", async () => {
      const fieldSel = el("select", {},
        [["title", "标题"], ["severity", "严重度"], ["description", "问题描述"], ["remediation", "修复建议"]]
          .map(([v, t]) => el("option", { value: v, text: t })));
      const sevSel = el("select", {}, SEVERITIES.map((s) => el("option", { value: s, text: label(s) })));
      sevSel.value = f.severity || "medium";
      const valInput = el("textarea", { rows: 4 });
      const reasonInput = el("input", { type: "text", placeholder: "可选：记录修改理由" });
      const sevWrap = field("新严重度", sevSel);
      const valWrap = field("新内容", valInput);
      const syncField = () => {
        const isSev = fieldSel.value === "severity";
        sevWrap.hidden = !isSev;
        valWrap.hidden = isSev;
        if (!isSev) {
          valInput.value = fieldSel.value === "title" ? (f.title || "")
            : fieldSel.value === "description" ? (f.description || "")
            : (f.remediation || "");
        }
      };
      fieldSel.addEventListener("change", syncField);
      syncField();
      const res = await formDialog({
        title: "编辑发现字段（人工锁定）",
        text: "人工修改后的字段会自动锁定，不再被重扫、导入或 AI 覆盖。",
        fields: [field("修改字段", fieldSel), sevWrap, valWrap, field("修改理由（写入审计日志）", reasonInput)],
        okText: "保存并锁定",
        wide: true,
        onSubmit: async () => {
          const value = fieldSel.value === "severity" ? sevSel.value : valInput.value;
          if (fieldSel.value === "title" && !value.trim()) {
            throw new Error("标题不能为空。");
          }
          return api(projectPath(`findings/${encodeURIComponent(id)}/update`, pid), {
            field: fieldSel.value,
            value,
            reason: reasonInput.value.trim() || null,
          });
        },
      });
      if (!res || state.pid !== pid) return;
      if (res.write === "unchanged") {
        show("字段内容未变化，未写入新修改。");
      } else if (res.write === "skipped_locked") {
        show("该字段已被人工锁定，未覆盖。", true);
      } else {
        show("字段已更新并人工锁定。");
      }
      await reload(id);
      refreshCounts();
    });
    const change = el("button", { type: "button", class: "primary sm", text: "修改状态" });
    change.addEventListener("click", async () => {
      const answer = await ask({ title: "修改发现状态", text: f.title, choices: FINDING_STATUSES, initial: f.status });
      if (!answer) return;
      try {
        await api(projectPath(`findings/${encodeURIComponent(id)}/status`, pid), { status: answer.choice, reason: answer.reason });
        if (state.pid !== pid) return;
        show(`状态已改为「${label(answer.choice)}」。`);
        await reload(id);
        refreshCounts();
      } catch (e) { if (state.pid === pid) show(e.message, true); }
    });
    const locked = Array.isArray(f.locked_fields) ? f.locked_fields : [];
    const lockedTag = locked.length
      ? el("span", {
          class: "tag in quiet",
          title: `已人工锁定字段：${locked.map((k) => FINDING_FIELD_LABELS[k] || k).join("、")}`,
          text: `已锁定：${locked.map((k) => FINDING_FIELD_LABELS[k] || k).join("、")}`,
        })
      : null;
    box.replaceChildren(
      el("div", { class: "detail-head" },
        el("div", { class: "detail-bar" },
          el("div", { class: "chips" }, severityTag(f.severity), statusTag(f.status), originChip(f.origin, f.origin_detail), lockedTag),
          el("div", { class: "detail-actions" }, editBtn, change)),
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
          el("span", { class: "mono", text: ev.caption || ev.http_exchange_id || ev.id }),
          ev.http_exchange_id ? el("button", {
            type: "button",
            class: "subtle sm",
            text: "查看流量",
            onclick: () => go("traffic", { selectId: ev.http_exchange_id }),
          }) : null))));
  } catch (err) {
    if (box.isConnected && state.pid === pid) {
      box.replaceChildren(el("p", { class: "muted", text: err.message }));
    }
  }
}

// =========================================================================
// Copilot & Outbound Gateway Panels
// =========================================================================

function formatProposalHeaders(headers) {
  if (!Array.isArray(headers) || !headers.length) return "";
  return headers.map((h) => {
    if (Array.isArray(h)) return `${h[0] ?? ""}: ${h[1] ?? ""}`;
    if (h && typeof h === "object") return `${h.name ?? ""}: ${h.value ?? ""}`;
    return String(h ?? "");
  }).join("\n");
}

function appendCsvToken(input, token) {
  const existing = input.value.split(",").map((s) => s.trim()).filter(Boolean);
  if (!existing.includes(token)) existing.push(token);
  input.value = existing.join(", ");
  input.dispatchEvent(typeof Event === "function" ? new Event("input") : "input");
}

function isInterruptedRun(r) {
  return Boolean(r && r.status === "running" && r.driver_active === false);
}

function hasActiveRun(runs) {
  return Array.isArray(runs) && runs.some((r) => r.status === "running" && r.driver_active !== false);
}

function sessionRunsDigest(runs, sessionId) {
  if (!sessionId || !Array.isArray(runs)) return "";
  return runs
    .filter((r) => r && r.session_id === sessionId)
    .map((r) => [
      r.id || "",
      r.status || "",
      r.driver_active === false ? "0" : "1",
      r.turns ?? "",
      r.requests ?? "",
      r.stop_reason || "",
    ].join("\0"))
    .sort()
    .join("\n");
}

function hasSessionRunChanged(prevRuns, nextRuns, sessionId) {
  if (!sessionId) return false;
  return sessionRunsDigest(prevRuns, sessionId) !== sessionRunsDigest(nextRuns, sessionId);
}

function createCopilotChat(
  container,
  ctx,
  pid,
  initial,
  { onSelectSession, onRefresh, isCurrent = () => !ctx.isStale() },
) {
  let outbound = initial.outbound;
  let sessions = initial.sessions || [];
  let runs = initial.runs || [];
  let selectedSession = initial.selectedSession || null;
  let showAllRuns = false;
  let feedSeq = 0;
  let lastFeedSession = null;
  let lastFeedDigest = null;
  let serviceKey = "";
  let pollError = null;
  let draftVersion = 0;
  let sessionNavSeq = 0;

  const getActiveSvcs = () => (outbound.services || []).filter((s) => s.status === "active");
  const getIsManual = () => outbound.autonomy_level === "manual";
  const getIsAutonomous = () => outbound.autonomy_level === "autonomous";

  const openStartRunDialog = async () => {
    const activeSvcs = getActiveSvcs();
    if (!activeSvcs.length) {
      show("请先在「外发网关与模型设置」中添加可用模型服务。", true);
      return;
    }
    const svcSel = el("select", {}, activeSvcs.map((s) => el("option", { value: s.name, text: `${s.name} (${label(s.locality)} · ${label(s.protocol)})` })));
    const modelIn = el("input", { type: "text", required: true, placeholder: "模型名，如 gpt-4o / qwen2.5:14b" });
    const goalIn = el("textarea", { rows: 3, required: true, placeholder: "输入本次自主任务的具体目标，例如：检查订单接口是否存在越权" });
    const turnsIn = el("input", { type: "text", value: "10" });
    const reqsIn = el("input", { type: "text", value: "20" });
    const minsIn = el("input", { type: "text", value: "30" });
    const approveIn = el("input", { type: "text", placeholder: "可选：外发级别为受控时填人工放行理由（留空则在需审批外发时自动暂停）" });
    const insecureBox = el("input", { type: "checkbox" });
    const created = await formDialog({
      title: "启动自主运行任务",
      text: "所有轮数、请求数、时间上限均在数据层强制执行；每次主动请求仍走本地授权范围判定，越界即自动暂停交还人工。",
      fields: [
        el("div", { class: "form-row" }, field("模型服务", svcSel), field("模型名（必填）", modelIn)),
        field("任务目标（必填）", goalIn),
        el("div", { class: "form-row" },
          field("最大轮数", turnsIn),
          field("最大请求数", reqsIn),
          field("最长分钟数", minsIn)),
        field("外发人工放行理由（可选）", approveIn),
        el("label", { class: "field check" }, insecureBox, el("span", { text: "接受无效的上游 TLS 证书（仅限内网靶场）" })),
      ],
      okText: "启动任务",
      wide: true,
      onSubmit: async () => {
        const goal = goalIn.value.trim();
        const model = modelIn.value.trim();
        if (!goal) throw new Error("请填写任务目标。");
        if (!model) throw new Error("请填写模型名。");
        const maxTurns = Number(turnsIn.value.trim());
        const maxRequests = Number(reqsIn.value.trim());
        const maxMinutes = Number(minsIn.value.trim());
        if (!Number.isInteger(maxTurns) || maxTurns <= 0
          || !Number.isInteger(maxRequests) || maxRequests <= 0
          || !Number.isInteger(maxMinutes) || maxMinutes <= 0) {
          throw new Error("轮数、请求数与分钟上限必须为正整数。");
        }
        return api(projectPath("agent/runs", pid), {
          service: svcSel.value,
          model,
          goal,
          max_turns: maxTurns,
          max_requests: maxRequests,
          max_minutes: maxMinutes,
          approve: approveIn.value.trim() || null,
          insecure: insecureBox.checked,
        });
      },
    });
    if (!created || !isCurrent()) return;
    show(`已启动自主任务「${created.goal}」（#${shortId(created.id)}）。`);
    onSelectSession(created.session_id, { isNew: false, refresh: true });
    refreshCounts();
  };

  const openResumeRunDialog = async (r) => {
    const approveIn = el("input", { type: "text", placeholder: "可选：若因需人工放行而暂停，请填写批准理由" });
    const insecureBox = el("input", { type: "checkbox" });
    const resumed = await formDialog({
      title: "恢复自主运行",
      text: `继续任务「${r.goal}」（#${shortId(r.id)}），时间上限将重新计时，不延续上次临时放行或 TLS 选项。`,
      fields: [
        field("外发人工放行理由（可选）", approveIn),
        el("label", { class: "field check" }, insecureBox, el("span", { text: "接受无效的上游 TLS 证书（仅限内网靶场）" })),
      ],
      okText: "恢复运行",
      onSubmit: async () => api(projectPath(`agent/runs/${encodeURIComponent(r.id)}/resume`, pid), {
        approve: approveIn.value.trim() || null,
        insecure: insecureBox.checked,
      }),
    });
    if (!resumed || !isCurrent()) return;
    show(`已恢复自主任务「${r.goal}」。`);
    onRefresh({ forceFeed: false });
    refreshCounts();
  };

  // Left sidebar: sessions + autonomous runs (updated incrementally without touching composer)
  const sessListWrap = el("div", { class: "copilot-side-sec" });
  const drawSessionsList = () => {
    const newSessBtn = el("button", {
      type: "button",
      class: "subtle sm",
      text: "新会话",
      onclick: () => onSelectSession(null, { isNew: true }),
    });
    const sessNodes = sessions.length
      ? sessions.map((s) => el("button", {
          type: "button",
          class: "session-item",
          "aria-current": s.id === selectedSession ? "true" : null,
          onclick: () => onSelectSession(s.id, { isNew: false }),
        },
        el("span", { class: "session-item-title", text: s.title || "未命名会话" }),
        el("span", { class: "session-item-sub", text: `${shortId(s.id)} · ${time(s.updated_at)}` })))
      : [el("div", { class: "pm-empty", text: "还没有对话会话" })];
    sessListWrap.replaceChildren(
      el("div", { class: "copilot-side-title" }, el("span", { text: `会话 (${sessions.length})` }), newSessBtn),
      ...sessNodes);
  };

  const runListWrap = el("div", { class: "copilot-side-sec" });
  const drawRunsList = () => {
    const activeSvcs = getActiveSvcs();
    const isAutonomous = getIsAutonomous();
    const startRunBtn = el("button", {
      type: "button",
      class: "subtle sm",
      text: "启动自主任务",
      disabled: !isAutonomous || !activeSvcs.length,
      title: !isAutonomous
        ? "需先在「外发网关与模型设置」中将协作模式切换为「自主模式」"
        : !activeSvcs.length
          ? "请先添加可用模型服务"
          : "按 ADR 0015 上限与授权范围启动自主任务",
      onclick: openStartRunDialog,
    });
    const visibleRuns = showAllRuns ? runs : runs.slice(0, 8);
    const runNodes = visibleRuns.length
      ? visibleRuns.map((r) => {
          const interrupted = isInterruptedRun(r);
          const canStop = r.status === "running" || r.status === "paused";
          const btns = [];
          if (r.status === "running" && !interrupted) {
            btns.push(el("button", {
              type: "button",
              class: "subtle sm",
              text: "接管暂停",
              onclick: async () => {
                const ans = await ask({ title: "接管自主运行", text: `暂停任务「${r.goal}」，后续提议等待人工审批。` });
                if (!ans) return;
                try {
                  await api(projectPath(`agent/runs/${encodeURIComponent(r.id)}/takeover`, pid), { reason: ans.reason });
                  if (!isCurrent()) return;
                  show("已接管并暂停该运行。");
                  onRefresh({ forceFeed: false });
                  refreshCounts();
                } catch (e) { if (isCurrent()) show(e.message, true); }
              },
            }));
          }
          if (r.status === "paused" || interrupted) {
            btns.push(el("button", {
              type: "button",
              class: "primary sm",
              text: "恢复运行",
              disabled: !isAutonomous,
              title: isAutonomous
                ? (interrupted ? "确认后重新启动该已中断的自主任务" : "继续该已暂停的自主任务")
                : "需处于自主模式才能恢复运行",
              onclick: () => openResumeRunDialog(r),
            }));
          }
          if (canStop) {
            btns.push(el("button", {
              type: "button",
              class: "danger sm",
              text: "紧急停止",
              onclick: async () => {
                const ans = await ask({ title: "紧急停止自主运行", text: `终止任务「${r.goal}」。` });
                if (!ans) return;
                try {
                  await api(projectPath(`agent/runs/${encodeURIComponent(r.id)}/stop`, pid), { reason: ans.reason });
                  if (!isCurrent()) return;
                  show("已停止该自主运行。");
                  onRefresh({ forceFeed: false });
                  refreshCounts();
                } catch (e) { if (isCurrent()) show(e.message, true); }
              },
            }));
          }
          const statusText = interrupted ? "中断待恢复" : label(r.status);
          const reasonNode = interrupted
            ? el("div", { class: "run-card-reason", text: "当前服务无执行器（服务已重启或中断），不会自动继续；请确认后恢复运行或紧急停止。" })
            : (r.stop_reason ? el("div", { class: "run-card-reason", text: `停止/暂停原因：${r.stop_reason}` }) : null);
          return el("div", { class: "run-card" },
            el("div", { class: "run-card-goal", text: r.goal }),
            el("div", { class: "run-card-meta", text: `${statusText} · ${r.turns}/${r.max_turns} 轮 · ${r.requests}/${r.max_requests} 请求` }),
            r.service || r.model ? el("div", { class: "run-card-meta", text: `${r.service || ""} · ${r.model || ""}` }) : null,
            reasonNode,
            el("div", { class: btns.length >= 2 ? "row-actions cols-2" : "row-actions" },
              ...btns,
              r.session_id ? el("button", {
                type: "button",
                class: "subtle sm",
                text: "查看会话",
                onclick: () => onSelectSession(r.session_id, { isNew: false }),
              }) : null));
        })
      : [el("div", { class: "pm-empty", text: isAutonomous ? "无自主运行记录，可点击上方「启动自主任务」" : "无自主运行记录（切换至自主模式后可启动）" })];

    const moreBtn = !showAllRuns && runs.length > 8
      ? el("button", {
          type: "button",
          class: "subtle sm",
          text: `展开全部 (${runs.length})`,
          onclick: () => { showAllRuns = true; drawRunsList(); },
        })
      : null;

    runListWrap.replaceChildren(...[
      el("div", { class: "copilot-side-title" }, el("span", { text: `自主运行 (${runs.length})` }), startRunBtn),
      pollError ? el("div", { class: "inline-note warn", text: pollError }) : null,
      ...runNodes,
      moreBtn,
    ].filter(Boolean));
  };

  const sideCol = el("aside", { class: "copilot-side" }, sessListWrap, runListWrap);

  // Composer inputs (persistent across polling updates)
  const svcSel = el("select", { "aria-label": "模型服务" });
  const modelIn = el("input", { type: "text", placeholder: "模型名，如 gpt-4o / qwen2.5:14b" });
  const exIn = el("input", { type: "text", placeholder: "可选：附带流量 ID（逗号分隔）" });
  const obsIn = el("input", { type: "text", placeholder: "可选：附带观察结果 ID（逗号分隔）" });
  const codeIn = el("input", { type: "text", placeholder: "可选：附带代码 REPO:FILE:LINE（逗号分隔）" });
  const promptIn = el("textarea", { rows: 3, placeholder: "向 Copilot 提问（目标流量与源码会被放进 <untrusted-data> 块并先做脱敏预览）…" });
  const previewWrap = el("div");

  let previewSeq = 0;
  const clearPreview = () => {
    previewSeq += 1;
    previewWrap.replaceChildren();
  };
  const onDraftEdit = () => {
    draftVersion += 1;
    clearPreview();
  };
  for (const ctrl of [svcSel, modelIn, exIn, obsIn, codeIn, promptIn]) {
    ctrl.addEventListener("input", onDraftEdit);
    ctrl.addEventListener("change", onDraftEdit);
  }

  const syncServices = () => {
    const activeSvcs = getActiveSvcs();
    const nextKey = activeSvcs.map((s) => `${s.name}\0${s.locality}\0${s.protocol}`).join("\n");
    if (nextKey === serviceKey && svcSel.children.length > 0) return;
    const prevVal = svcSel.value;
    const hadKey = serviceKey !== "";
    serviceKey = nextKey;
    svcSel.replaceChildren(...(activeSvcs.length
      ? activeSvcs.map((s) => el("option", { value: s.name, text: `${s.name} (${label(s.locality)} · ${label(s.protocol)})` }))
      : [el("option", { value: "", text: "请先在「外发网关与模型设置」中添加服务" })]));
    if (prevVal && activeSvcs.some((s) => s.name === prevVal)) {
      svcSel.value = prevVal;
    } else if (activeSvcs.length) {
      svcSel.value = activeSvcs[0].name;
      if (hadKey) clearPreview();
    } else {
      svcSel.value = "";
      if (hadKey) clearPreview();
    }
  };

  // Right pane: manual banner + feed + persistent composer
  const manualBannerWrap = el("div");
  const feed = el("div", { class: "copilot-feed" });

  const splitIds = (s) => s.split(",").map((x) => x.trim()).filter(Boolean);

  const previewBtn = el("button", {
    type: "button",
    class: "primary",
    text: "1. 预览外发（脱敏检查）",
    onclick: async () => {
      const q = promptIn.value.trim();
      const model = modelIn.value.trim();
      if (!q || !model) { show("请填写模型名和问题内容。", true); return; }
      const myPrevSeq = ++previewSeq;
      previewBtn.disabled = true;
      try {
        const basePayload = {
          session_id: selectedSession || null,
          service: svcSel.value,
          model,
          question: q,
          exchanges: splitIds(exIn.value),
          observations: splitIds(obsIn.value),
          code: splitIds(codeIn.value),
        };
        const prev = await api(projectPath("agent/ask", pid), { ...basePayload, confirm: false });
        if (!isCurrent() || previewSeq !== myPrevSeq) return;
        const approveIn = el("input", { type: "text", placeholder: "当前为受控外发，请填写人工放行理由" });
        const sendBtn = el("button", {
          type: "button",
          class: "primary sm",
          text: "2. 确认放行发送",
          disabled: prev.verdict === "deny",
          onclick: async () => {
            if (prev.verdict === "needs_approval" && !approveIn.value.trim()) {
              show("请填写人工放行理由。", true);
              approveIn.focus();
              return;
            }
            sendBtn.disabled = true;
            sendBtn.textContent = "发送中…";
            const sentSessionId = basePayload.session_id;
            const sentNavSeq = sessionNavSeq;
            const sentDraftVersion = draftVersion;
            const sentSnapshot = {
              prompt: promptIn.value,
              ex: exIn.value,
              obs: obsIn.value,
              code: codeIn.value,
            };
            try {
              const res = await api(projectPath("agent/ask", pid), {
                ...basePayload,
                confirm: true,
                confirm_sha256: prev.content_sha256,
                approve: prev.verdict === "needs_approval" ? approveIn.value.trim() : null,
              });
              if (!isCurrent()) return;
              const extra = [];
              if (res.proposals && res.proposals.length) extra.push(`新增 ${res.proposals.length} 条待审批提议`);
              if (res.observations && res.observations.length) extra.push(`新增 ${res.observations.length} 条 AI 观察`);
              if (res.code_requests && res.code_requests.length) extra.push(`模型请求附带 ${res.code_requests.length} 处代码`);
              const sameSessionContext = sessionNavSeq === sentNavSeq && selectedSession === sentSessionId;
              const sameDraft = draftVersion === sentDraftVersion
                && promptIn.value === sentSnapshot.prompt
                && exIn.value === sentSnapshot.ex
                && obsIn.value === sentSnapshot.obs
                && codeIn.value === sentSnapshot.code;
              const samePreview = previewSeq === myPrevSeq;
              const extraSuffix = extra.length ? `（${extra.join("，")}）` : "";
              show(sameSessionContext
                ? `已收到回复${extraSuffix}。`
                : `会话 #${shortId(res.session_id)} 已收到回复${extraSuffix}。`);
              if (sameSessionContext) {
                if (sameDraft && samePreview) {
                  promptIn.value = "";
                  exIn.value = "";
                  obsIn.value = "";
                  codeIn.value = "";
                  clearPreview();
                } else if (samePreview) {
                  clearPreview();
                }
                if (sentSessionId === null && res.session_id) {
                  onSelectSession(res.session_id, { isNew: false, refresh: true });
                } else {
                  onRefresh({ forceFeed: true, preserveSelection: true });
                }
              } else {
                onRefresh({ forceFeed: selectedSession === res.session_id, preserveSelection: true });
              }
              refreshCounts();
            } catch (e) {
              if (!isCurrent()) return;
              show(e.message, true);
              sendBtn.disabled = false;
              sendBtn.textContent = "2. 确认放行发送";
            }
          },
        });
        const cancelPrev = el("button", { type: "button", class: "subtle sm", text: "取消预览", onclick: clearPreview });
        const targetSummary = `${prev.service || basePayload.service} · ${basePayload.model} · ${basePayload.session_id ? `会话 #${shortId(basePayload.session_id)}` : "新会话"}`;
        previewWrap.replaceChildren(el("div", { class: "preview-box" },
          el("div", { class: "preview-meta" },
            el("span", { text: `目标：${targetSummary} · 判定：${label(prev.verdict)} · 脱敏 ${prev.redactions} 处 · ${formatBytes(prev.bytes)}` }),
            el("span", { class: "mono", text: `#${shortId(prev.content_sha256)}` })),
          prev.deny_reason ? el("div", { class: "inline-note bad", text: prev.deny_reason }) : null,
          el("div", { class: "preview-messages", text: prev.messages.map((m) => `[${m.role}]\n${m.text}`).join("\n\n---\n\n") }),
          prev.verdict === "needs_approval" ? field("人工放行理由（必填）", approveIn) : null,
          el("div", { class: "toolbar" }, sendBtn, cancelPrev)));
      } catch (e) { if (isCurrent()) show(e.message, true); }
      finally { previewBtn.disabled = getIsManual() || !getActiveSvcs().length; }
    },
  });

  const drawManualBanner = () => {
    const isManual = getIsManual();
    previewBtn.disabled = isManual || !getActiveSvcs().length;
    if (!isManual) {
      manualBannerWrap.replaceChildren();
      return;
    }
    const enableBtn = el("button", {
      type: "button",
      class: "primary sm",
      text: "切到 Copilot 协同模式",
      onclick: async () => {
        try {
          const updated = await api(projectPath("autonomy", pid), { autonomy_level: "copilot" });
          if (!isCurrent()) return;
          const idx = state.projects.findIndex((x) => x.id === pid);
          if (idx >= 0) state.projects[idx] = updated;
          updateProjectPicker();
          updateMeta();
          show("已切换为 Copilot 协同模式；所有外发仍需预览确认，所有主动请求仍需人工批准。");
          onRefresh({ refreshOutbound: true, forceFeed: false });
          refreshCounts();
        } catch (e) { if (isCurrent()) show(e.message, true); }
      },
    });
    manualBannerWrap.replaceChildren(el("div", { class: "inline-note warn" },
      el("div", { class: "toolbar" },
        el("span", { text: "当前项目处于「人工模式」，Copilot 提问已禁用。切换后不会放宽授权范围或外发级别。" }),
        enableBtn)));
  };

  const composer = el("div", { class: "copilot-composer" },
    el("div", { class: "form-row" }, field("模型服务", svcSel), field("模型名", modelIn)),
    el("div", { class: "form-row" },
      field("附带流量 ID（可选）", exIn),
      field("附带观察结果 ID（可选）", obsIn),
      field("附带代码片段（可选）", codeIn)),
    promptIn,
    el("div", { class: "toolbar" }, previewBtn),
    previewWrap);

  const loadFeed = async (targetSession, { showLoading = true, force = false, signal = undefined } = {}) => {
    const myFeedSeq = ++feedSeq;
    if (!targetSession) {
      lastFeedSession = null;
      lastFeedDigest = null;
      if (!getIsManual()) {
        feed.replaceChildren(el("div", { class: "empty", text: "新会话：在下方输入问题，先点击「预览外发」确认脱敏后的内容与网关判定，再放行发送。" }));
      } else {
        feed.replaceChildren();
      }
      return { ok: true };
    }
    const loadingPlaceholder = showLoading ? el("div", { class: "empty", text: "加载会话记录中…" }) : null;
    if (loadingPlaceholder) feed.replaceChildren(loadingPlaceholder);
    try {
      const detail = await api(projectPath(`agent/sessions/${encodeURIComponent(targetSession)}`, pid), undefined, { signal });
      if (!isCurrent() || myFeedSeq !== feedSeq || !feed.isConnected) return { ok: false, stale: true };
      const digest = JSON.stringify(detail);
      if (!force && lastFeedSession === targetSession && lastFeedDigest === digest) return { ok: true };
      lastFeedSession = targetSession;
      lastFeedDigest = digest;
      const turnNodes = (detail.turns || []).map((turn) => {
        const propCards = (turn.proposals || []).map((pr) => {
          const isPending = pr.status === "pending";
          const headersText = formatProposalHeaders(pr.headers);
          const bodyText = typeof pr.body === "string" ? pr.body : (pr.body ? String(pr.body) : "");
          const hasDetails = Boolean(headersText || bodyText);
          const actions = [];
          if (isPending) {
            actions.push(el("button", {
              type: "button",
              class: "primary sm",
              text: "批准重放",
              onclick: async () => {
                const detailHint = hasDetails
                  ? `（包含 ${headersText ? `${headersText.split("\n").length} 条请求头` : "0 条请求头"}${bodyText ? `、${formatBytes(bodyText.length)} 正文` : "、无正文"}，仍会重新做本地授权范围判定）`
                  : "（无自定义请求头与正文，仍会重新做本地授权范围判定）";
                const ans = await ask({
                  title: `批准并重放 AI 提议请求 #${shortId(pr.id)}`,
                  text: `${pr.method} ${pr.url}${detailHint}`,
                });
                if (!ans) return;
                try {
                  const r = await api(projectPath(`agent/proposals/${encodeURIComponent(pr.id)}/approve`, pid), { reason: ans.reason });
                  if (!isCurrent()) return;
                  show(`已执行提议：HTTP ${r.http_status}（流量 #${shortId(r.exchange_id)}）。`);
                  onRefresh({ forceFeed: true });
                  refreshCounts();
                } catch (e) {
                  if (!isCurrent()) return;
                  show(e.message, true);
                  onRefresh({ forceFeed: true });
                  refreshCounts();
                }
              },
            }));
            actions.push(el("button", {
              type: "button",
              class: "danger sm",
              text: "驳回提议",
              onclick: async () => {
                const ans = await ask({ title: `驳回 AI 提议请求 #${shortId(pr.id)}`, text: `${pr.method} ${pr.url}` });
                if (!ans) return;
                try {
                  await api(projectPath(`agent/proposals/${encodeURIComponent(pr.id)}/reject`, pid), { reason: ans.reason });
                  if (!isCurrent()) return;
                  show("已驳回该提议请求。");
                  onRefresh({ forceFeed: true });
                  refreshCounts();
                } catch (e) { if (isCurrent()) show(e.message, true); }
              },
            }));
          }

          const reqDetailLines = [];
          if (headersText) {
            reqDetailLines.push(el("div", { class: "proposal-detail-sec" },
              el("div", { class: "proposal-detail-label", text: "请求头" }),
              el("pre", { class: "proposal-pre", text: headersText })));
          }
          if (bodyText) {
            reqDetailLines.push(el("div", { class: "proposal-detail-sec" },
              el("div", { class: "proposal-detail-label", text: `请求正文（${formatBytes(bodyText.length)}）` }),
              el("pre", { class: "proposal-pre", text: bodyText })));
          } else {
            reqDetailLines.push(el("div", { class: "muted", text: "请求正文：无" }));
          }

          return el("div", { class: "proposal-card" },
            el("div", { class: "proposal-head" },
              el("div", { class: "chips" },
                methodText(pr.method),
                el("span", { class: `tag ${pr.status === "executed" || pr.status === "sent" ? "in" : pr.status === "failed" || pr.status === "rejected" ? "out" : "warn"}`, text: label(pr.status) }),
                el("span", { class: "mono muted", text: `#${shortId(pr.id)}` })),
              actions.length ? el("div", { class: "row-actions cols-2" }, ...actions) : null),
            el("div", { class: "proposal-url", text: pr.url }),
            pr.rationale ? el("div", { class: "muted", text: `理由：${pr.rationale}` }) : null,
            el("div", { class: "proposal-payload" }, ...reqDetailLines),
            pr.error ? el("div", { class: "inline-note bad", text: pr.error }) : null,
            pr.exchange_id ? el("div", { class: "chips" },
              el("span", { class: "muted", text: `已记录流量：#${shortId(pr.exchange_id)}` }),
              el("button", {
                type: "button",
                class: "subtle sm",
                text: "查看流量",
                onclick: () => go("traffic", { selectId: pr.exchange_id }),
              })) : null);
        });

        const codeReqNodes = (turn.code_requests || []).map((cr) => el("div", { class: "proposal-card" },
          el("div", { class: "proposal-head" },
            el("div", { class: "chips" },
              el("span", { class: "tag plain", text: "请求源码" }),
              el("span", { class: "mono", text: cr.spec }),
              cr.symbol ? el("span", { class: "muted", text: cr.symbol }) : null),
            el("button", {
              type: "button",
              class: "secondary sm",
              text: "填入代码附件",
              title: "仅填入下方输入框，不会自动读取或外发",
              onclick: () => {
                appendCsvToken(codeIn, cr.spec);
                show(`已将 ${cr.spec} 填入代码附件输入框，请重新预览确认后发送。`);
              },
            })),
          cr.why ? el("div", { class: "muted", text: `原因：${cr.why}` }) : null));

        return el("div", { class: "turn-card" },
          el("div", { class: "turn-prompt" },
            el("span", { text: turn.prompt }),
            el("span", { class: "muted", text: time(turn.created_at) })),
          el("div", { class: "turn-reply", text: turn.reply }),
          propCards.length ? el("div", { class: "proposal-list" }, ...propCards) : null,
          codeReqNodes.length ? el("div", { class: "proposal-list" }, ...codeReqNodes) : null);
      });
      feed.replaceChildren(...turnNodes);
      return { ok: true };
    } catch (e) {
      if (!isCurrent() || myFeedSeq !== feedSeq || !feed.isConnected) return { ok: false, stale: true };
      if (showLoading) feed.replaceChildren(el("div", { class: "inline-note bad", text: e.message }));
      return { ok: false, error: e };
    }
  };

  syncServices();
  drawManualBanner();
  drawSessionsList();
  drawRunsList();

  const layout = el("div", { class: "copilot-layout" }, sideCol, el("div", { class: "copilot-main" }, manualBannerWrap, feed, composer));
  if (isCurrent()) container.replaceChildren(layout);

  return {
    isConnected: () => layout.isConnected,
    loadFeed,
    setPollError(message) {
      const nextMsg = message || null;
      if (pollError === nextMsg) return;
      pollError = nextMsg;
      drawRunsList();
    },
    async sync(next) {
      const targetChanged = next.selectedSession !== undefined && next.selectedSession !== selectedSession;
      if (next.sessionChanged || targetChanged) {
        sessionNavSeq += 1;
        clearPreview();
      }
      if (next.pollError !== undefined) pollError = next.pollError;
      if (next.outbound !== undefined) {
        outbound = next.outbound;
        syncServices();
        drawManualBanner();
      }
      if (next.sessions !== undefined) sessions = next.sessions;
      if (next.runs !== undefined) runs = next.runs;
      if (next.selectedSession !== undefined) selectedSession = next.selectedSession;
      drawSessionsList();
      drawRunsList();
      if (next.shouldRefreshFeed) {
        return loadFeed(selectedSession, {
          showLoading: Boolean(next.showFeedLoading),
          force: Boolean(next.forceFeed),
          signal: next.signal,
        });
      }
      return { ok: true };
    },
  };
}

function renderOutboundSettings(container, pid, outbound, reloadAll) {
  const limits = outbound.limits || {};
  const usage = outbound.usage || {};
  const services = outbound.services || [];
  const prices = outbound.prices || [];
  const usageRows = usage.rows || [];

  const openPolicyDialog = async () => {
    const baseline = {
      level: outbound.outbound_level,
      autonomy: outbound.autonomy_level,
      perReq: limits.per_request_bytes || 0,
      total: limits.total_bytes || 0,
      hasBudget: usage.budget_micros !== null && usage.budget_micros !== undefined,
      budgetDisplay: usage.budget_display || "",
    };

    const levelSel = el("select", {}, ["strict", "controlled", "open"].map((v) => el("option", { value: v, text: label(v) })));
    levelSel.value = baseline.level;
    const autoSel = el("select", {}, ["manual", "copilot", "autonomous"].map((v) => el("option", { value: v, text: label(v) })));
    autoSel.value = baseline.autonomy;
    const perReqIn = el("input", { type: "text", value: String(baseline.perReq) });
    const totalIn = el("input", { type: "text", value: String(baseline.total) });
    const budgetIn = el("input", { type: "text", value: baseline.budgetDisplay, placeholder: "如 5.00 或 0.005（留空保持不变）" });
    const clearBudgetBox = el("input", { type: "checkbox" });
    const reasonIn = el("input", { type: "text", placeholder: "放宽级别 / 调高限额 / 调高或清除预算 / 启用自主模式时必填" });

    await formDialog({
      title: "配置外发策略与限额",
      text: "仅提交发生变更的配置项；任何放宽安全或成本控制的修改均须填写理由并写入审计日志。",
      fields: [
        el("div", { class: "form-row" }, field("外发级别", levelSel), field("AI 协作模式", autoSel)),
        el("div", { class: "form-row" }, field("单次上限（字节）", perReqIn), field("总上限（字节）", totalIn)),
        field("成本预算（美元，最多 6 位小数）", budgetIn),
        baseline.hasBudget
          ? el("label", { class: "field check" }, clearBudgetBox, el("span", { text: "清除当前成本预算限制（需填写理由）" }))
          : null,
        field("变更理由（放宽控制时必填）", reasonIn),
      ],
      okText: "保存配置",
      wide: true,
      onSubmit: async ({ setError }) => {
        const reason = reasonIn.value.trim() || null;
        const perReq = Number(perReqIn.value.trim());
        const total = Number(totalIn.value.trim());
        if (!Number.isInteger(perReq) || !Number.isInteger(total) || perReq < 0 || total < 0) {
          throw new Error("字节限额必须为非负整数。");
        }
        const budgetRaw = budgetIn.value.trim();

        const steps = [];
        if (levelSel.value !== baseline.level) {
          const targetLevel = levelSel.value;
          steps.push({
            name: "外发级别",
            run: async () => {
              await api(projectPath("outbound/level", pid), { level: targetLevel, reason });
              baseline.level = targetLevel;
              const idx = state.projects.findIndex((x) => x.id === pid);
              if (idx >= 0) state.projects[idx].outbound_level = targetLevel;
            },
          });
        }
        if (autoSel.value !== baseline.autonomy) {
          const targetAuto = autoSel.value;
          steps.push({
            name: "AI 协作模式",
            run: async () => {
              const updated = await api(projectPath("autonomy", pid), { autonomy_level: targetAuto, reason });
              baseline.autonomy = targetAuto;
              const idx = state.projects.findIndex((x) => x.id === pid);
              if (idx >= 0) state.projects[idx] = updated;
            },
          });
        }
        if (perReq !== baseline.perReq || total !== baseline.total) {
          steps.push({
            name: "字节限额",
            run: async () => {
              await api(projectPath("outbound/limits", pid), { per_request_bytes: perReq, total_bytes: total, reason });
              baseline.perReq = perReq;
              baseline.total = total;
            },
          });
        }
        if (clearBudgetBox.checked) {
          steps.push({
            name: "清除成本预算",
            run: async () => {
              await api(projectPath("outbound/budget", pid), { clear: true, reason });
              baseline.hasBudget = false;
              baseline.budgetDisplay = "";
              clearBudgetBox.checked = false;
              budgetIn.value = "";
            },
          });
        } else if (budgetRaw && budgetRaw !== baseline.budgetDisplay) {
          steps.push({
            name: "成本预算",
            run: async () => {
              const res = await api(projectPath("outbound/budget", pid), { budget: budgetRaw, reason });
              baseline.hasBudget = true;
              baseline.budgetDisplay = res.budget_display || budgetRaw;
            },
          });
        }

        if (!steps.length) {
          show("未检测到配置变更。");
          return true;
        }

        const saved = [];
        const failed = [];
        for (const step of steps) {
          try {
            await step.run();
            saved.push(step.name);
          } catch (err) {
            failed.push(`${step.name}：${err && err.message ? err.message : String(err)}`);
          }
        }

        if (saved.length > 0) {
          updateProjectPicker();
          updateMeta();
          reloadAll();
          refreshCounts();
        }

        if (failed.length > 0) {
          const prefix = saved.length > 0 ? `已保存：${saved.join("、")}。未生效：` : "保存失败：";
          const msg = `${prefix}${failed.join("；")}`;
          setError(msg);
          show(msg, true);
          return false;
        }

        show(`已更新 ${saved.length} 项网关策略配置。`);
        return true;
      },
    });
  };

  const policySummaryCard = el("div", { class: "card-box" },
    el("div", { class: "card-box-head" },
      el("h2", { text: "当前策略与用量概览" }),
      el("button", { type: "button", class: "primary sm card-head-btn", text: "配置策略与限额", onclick: openPolicyDialog })),
    el("div", { class: "stat-row" },
      el("div", { class: "stat-tile" }, el("span", { text: "外发级别" }), el("strong", { text: label(outbound.outbound_level) }), el("small", { text: "放宽须填写审计理由" })),
      el("div", { class: "stat-tile" }, el("span", { text: "协作模式" }), el("strong", { text: label(outbound.autonomy_level) }), el("small", { text: "人工 / Copilot / 自主" })),
      el("div", { class: "stat-tile" }, el("span", { text: "远端字节已用" }), el("strong", { text: formatBytes(limits.used_bytes || 0) }), el("small", { text: `上限 ${formatBytes(limits.total_bytes || 0)} · 单次 ${formatBytes(limits.per_request_bytes || 0)}` })),
      el("div", { class: "stat-tile" },
        el("span", { text: "累计成本 / 预算" }),
        el("strong", { text: formatUsd(usage.spent_display) }),
        el("small", { text: usage.budget_display ? `预算上限 ${formatUsd(usage.budget_display)}` : "未设成本预算" }))));

  // Services + System Credential Store Key Management
  const addSvcBtn = el("button", {
    type: "button",
    class: "secondary sm card-head-btn",
    text: "添加模型服务",
    onclick: async () => {
      const nameIn = el("input", { type: "text", required: true, placeholder: "例如：ollama-local 或 openai" });
      const epIn = el("input", { type: "text", required: true, placeholder: "例如：http://127.0.0.1:11434 或 https://api.openai.com/v1" });
      const locSel = el("select", {}, el("option", { value: "local", text: "本地（仅限回环地址）" }), el("option", { value: "external", text: "远端（经脱敏与外发控制）" }));
      const protoSel = el("select", {}, ["ollama", "openai", "anthropic"].map((v) => el("option", { value: v, text: label(v) })));
      const keyIn = el("input", { type: "password", autocomplete: "off", placeholder: "可选：API Key（存入系统凭据库，不落明文）" });
      epIn.addEventListener("input", () => {
        const v = epIn.value.trim();
        if (/^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])/i.test(v)) locSel.value = "local";
        else if (/^https?:\/\//i.test(v)) locSel.value = "external";
      });
      const added = await formDialog({
        title: "添加模型服务",
        text: "API Key 会写入操作系统凭据管理器，绝不保存在项目数据库或配置文件中。",
        fields: [
          field("服务名称（必填）", nameIn),
          field("接口地址（必填）", epIn),
          el("div", { class: "form-row" }, field("运行位置", locSel), field("协议", protoSel)),
          field("API Key（可选）", keyIn),
        ],
        okText: "添加服务",
        onSubmit: async () => {
          const name = nameIn.value.trim();
          const endpoint = epIn.value.trim();
          if (!name) throw new Error("请输入服务名称。");
          if (!endpoint) throw new Error("请输入接口地址。");
          await api(projectPath("outbound/services", pid), {
            name,
            endpoint,
            locality: locSel.value,
            protocol: protoSel.value,
            api_key: keyIn.value.trim() || null,
          });
          return name;
        },
      });
      if (!added) return;
      show(`已添加模型服务「${added}」。`);
      reloadAll();
      refreshCounts();
    },
  });

  const svcCard = el("div", { class: "card-box" },
    el("div", { class: "card-box-head" }, el("h2", { text: `模型服务（${services.length}）` }), addSvcBtn),
    el("div", { class: "table-wrap" }, table([
      { label: "名称", cls: "tight", cell: (s) => el("strong", { text: s.name }) },
      { label: "端点", cls: "mono", cell: (s) => s.endpoint },
      { label: "位置 / 协议", cls: "tight", cell: (s) => `${label(s.locality)} · ${label(s.protocol)}` },
      { label: "凭据", cls: "tight", cell: (s) => el("span", { class: `tag ${s.has_key ? "in" : "plain"}`, text: s.has_key ? "已存 Key" : "无 Key" }) },
      { label: "状态", cls: "tight", cell: (s) => statusTag(s.status) },
      {
        label: "操作",
        cls: "proj-actions-cell",
        thCls: "proj-actions-col",
        cell: (s) => el("div", { class: "row-actions cols-2" },
          el("button", {
            type: "button",
            class: "subtle sm",
            text: s.has_key ? "更新 Key" : "设置 Key",
            onclick: async () => {
              const keyIn = el("input", { type: "password", autocomplete: "off", placeholder: "输入新 API Key" });
              const delBox = el("input", { type: "checkbox" });
              const res = await formDialog({
                title: `管理服务「${s.name}」的 API Key`,
                text: "仅写入系统凭据库，不在界面回显。",
                fields: [
                  field("API Key", keyIn),
                  s.has_key ? el("label", { class: "field check" }, delBox, el("span", { text: "删除已存 API Key" })) : null,
                ],
                okText: "保存",
                onSubmit: async () => {
                  if (!delBox.checked && !keyIn.value.trim()) {
                    throw new Error("请输入新的 API Key，或勾选「删除已存 API Key」。");
                  }
                  await api(projectPath(`outbound/services/${encodeURIComponent(s.name)}/key`, pid),
                    delBox.checked ? { delete: true } : { api_key: keyIn.value.trim() });
                  return delBox.checked ? "deleted" : "updated";
                },
              });
              if (!res) return;
              show(res === "deleted" ? "已删除系统凭据库中的 Key。" : "已更新 API Key。");
              reloadAll();
              refreshCounts();
            },
          }),
          el("button", {
            type: "button",
            class: "subtle sm",
            text: s.status === "active" ? "停用" : "启用",
            onclick: async () => {
              try {
                await api(projectPath(`outbound/services/${encodeURIComponent(s.name)}/status`, pid), {
                  status: s.status === "active" ? "disabled" : "active",
                });
                reloadAll();
                refreshCounts();
              } catch (e) { show(e.message, true); }
            },
          })),
      },
    ], services, null, "", "尚未配置模型服务；点击右上角「添加模型服务」开始。")));

  const openPriceDialog = async (preset = null) => {
    if (!services.length) {
      show("请先添加模型服务后再配置单价。", true);
      return;
    }
    const svcSel = el("select", {}, services.map((s) => el("option", { value: s.name, text: s.name })));
    if (preset && preset.service && services.some((s) => s.name === preset.service)) {
      svcSel.value = preset.service;
    }
    const modIn = el("input", { type: "text", required: true, value: preset ? (preset.model || "") : "", placeholder: "模型名" });
    const inIn = el("input", { type: "text", required: true, value: preset ? (preset.input_display || "") : "", placeholder: "输入 $/1M tokens，如 2.50" });
    const outIn = el("input", { type: "text", required: true, value: preset ? (preset.output_display || "") : "", placeholder: "输出 $/1M tokens，如 10.00" });
    const rsnIn = el("input", { type: "text", placeholder: "下调已有单价时必填理由" });
    const saved = await formDialog({
      title: preset ? `编辑模型单价（${preset.service} / ${preset.model}）` : "设置模型单价（每百万 tokens）",
      text: "单价支持最多 6 位小数（微美元精度）；下调已有单价必须填写审计理由。",
      fields: [
        field("服务", svcSel),
        field("模型名（必填）", modIn),
        el("div", { class: "form-row" }, field("输入单价 ($/1M)", inIn), field("输出单价 ($/1M)", outIn)),
        field("修改理由（下调时必填）", rsnIn),
      ],
      okText: "保存单价",
      onSubmit: async () => {
        const model = modIn.value.trim();
        const input = inIn.value.trim();
        const output = outIn.value.trim();
        if (!model || !input || !output) throw new Error("请完整填写模型名与输入/输出单价。");
        await api(projectPath("outbound/prices", pid), {
          service: svcSel.value,
          model,
          input,
          output,
          reason: rsnIn.value.trim() || null,
        });
        return true;
      },
    });
    if (!saved) return;
    show("模型单价已更新。");
    reloadAll();
    refreshCounts();
  };

  const addPriceBtn = el("button", {
    type: "button",
    class: "secondary sm card-head-btn",
    text: "设置模型单价",
    disabled: !services.length,
    title: services.length ? "配置或更新模型每百万 token 单价" : "请先添加模型服务",
    onclick: () => openPriceDialog(null),
  });

  const priceCard = el("div", { class: "card-box" },
    el("div", { class: "card-box-head" }, el("h2", { text: `模型单价（${prices.length}）` }), addPriceBtn),
    el("div", { class: "table-wrap" }, table([
      { label: "服务", cls: "tight", cell: (p) => el("strong", { text: p.service }) },
      { label: "模型", cls: "mono", cell: (p) => p.model },
      { label: "输入单价 / 1M", cls: "num", cell: (p) => formatUsd(p.input_display) },
      { label: "输出单价 / 1M", cls: "num", cell: (p) => formatUsd(p.output_display) },
      { label: "更新时间", cls: "num hide-sm", cell: (p) => shortTime(p.updated_at) },
      {
        label: "操作",
        cls: "proj-actions-cell single",
        thCls: "proj-actions-col single",
        cell: (p) => el("button", {
          type: "button",
          class: "subtle sm",
          text: "编辑",
          onclick: () => openPriceDialog(p),
        }),
      },
    ], prices, null, "", "尚未配置模型单价；未配置单价的调用将记为未计价调用。")));

  const usageCard = el("div", { class: "card-box" },
    el("div", { class: "card-box-head" }, el("h2", { text: `分模型用量与成本（${usageRows.length}）` })),
    el("div", { class: "table-wrap" }, table([
      { label: "服务 / 模型", cls: "mono", cell: (r) => `${r.service} · ${r.model}` },
      { label: "调用次数", cls: "num", cell: (r) => String(r.calls ?? 0) },
      { label: "输入 / 输出 Tokens", cls: "num", cell: (r) => `${r.input_tokens ?? 0} / ${r.output_tokens ?? 0}` },
      {
        label: "累计费用",
        cls: "num",
        cell: (r) => el("span", { class: "chips" },
          el("span", { text: formatUsd(r.cost_display) }),
          r.unpriced_calls > 0 ? el("span", { class: "tag warn", text: `含 ${r.unpriced_calls} 次未计价` }) : null),
      },
    ], usageRows, null, "", "暂无模型用量记录。")));

  const logCard = el("div", { class: "card-box" },
    el("div", { class: "card-box-head" }, el("h2", { text: `外发决策日志（最近 ${(outbound.records || []).length} 条）` })),
    el("div", { class: "table-wrap" }, table([
      { label: "时间", cls: "num", cell: (r) => shortTime(r.created_at) },
      { label: "服务 / 模型", cls: "mono", cell: (r) => `${r.service} · ${r.model}` },
      { label: "判定", cls: "tight", cell: (r) => el("span", { class: `tag ${r.decision === "denied" ? "out" : "in"}`, text: label(r.decision) }) },
      { label: "字节", cls: "num", cell: (r) => formatBytes(r.bytes_sent) },
      { label: "理由", cell: (r) => r.reason || label(r.decided_by) },
    ], outbound.records || [], null, "", "暂无外发记录。")));

  container.replaceChildren(el("div", { class: "panel-scroll" }, policySummaryCard, svcCard, priceCard, usageCard, logCard));
}

// =========================================================================
// Views
// =========================================================================

const views = {
  // History project selector & manager view
  async projects(root) {
    if (!state.projects.length) {
      renderEmptyWorkspace(root);
      return;
    }
    const filter = { q: "", status: "all", scenario: "all", sort: "recent" };

    const search = el("input", {
      type: "search",
      placeholder: "搜索历史项目名称、场景或 ID…",
      "aria-label": "搜索历史项目",
    });
    const scenarioSel = el("select", { "aria-label": "按场景筛选" },
      el("option", { value: "all", text: "全部场景" }),
      ...SCENARIOS.map((s) => el("option", { value: s.value, text: label(s.value) })));
    const sortSel = el("select", { "aria-label": "排序方式" },
      el("option", { value: "recent", text: "按最近使用" }),
      el("option", { value: "updated", text: "按最近更新" }),
      el("option", { value: "created", text: "按创建时间" }),
      el("option", { value: "name", text: "按名称排序" }));
    const countLabel = el("span", { class: "toolbar-count" });

    const strip = el("div", { class: "strip" });
    const listPane = el("div", { class: "pane fill" });

    const drawStrip = () => {
      const total = state.projects.length;
      const active = state.projects.filter((p) => p.status === "active").length;
      const archived = total - active;
      const chip = (key, caption, count, tone) => el("button", {
        type: "button",
        class: `chip-btn${count === 0 ? " is-zero" : ""}${tone ? ` tone-${tone}` : ""}`,
        "aria-pressed": String(filter.status === key),
        onclick: () => {
          filter.status = key;
          drawStrip();
          drawList();
        },
      },
      tone ? el("span", { class: "dot", "aria-hidden": "true" }) : null,
      el("span", { text: caption }),
      el("span", { class: "n", text: String(count) }));

      strip.replaceChildren(
        el("div", { class: "strip-group" },
          chip("all", "全部", total, ""),
          chip("active", "生效", active, "ok"),
          chip("archived", "已归档", archived, "warn")),
        el("div", { class: "strip-right" }, countLabel));
    };

    const drawList = () => {
      const list = sortProjects(state.projects, filter.sort).filter((p) => {
        if (filter.status === "active" && p.status !== "active") return false;
        if (filter.status === "archived" && p.status === "active") return false;
        if (filter.scenario !== "all" && p.scenario !== filter.scenario) return false;
        return matchesProjectQuery(p, filter.q);
      });
      countLabel.textContent = `显示 ${list.length} / ${state.projects.length} 个项目`;
      if (!list.length) {
        listPane.replaceChildren(el("div", { class: "empty" },
          el("p", { text: "没有符合条件的历史项目。" }),
          el("button", {
            type: "button",
            class: "subtle sm",
            text: "清空筛选",
            onclick: () => {
              filter.q = "";
              filter.status = "all";
              filter.scenario = "all";
              search.value = "";
              scenarioSel.value = "all";
              drawStrip();
              drawList();
            },
          })));
        return;
      }

      const hasArchivedRow = list.some((x) => x.status !== "active");
      const body = el("tbody", {}, list.map((p) => {
        const isCurrent = p.id === state.pid;
        const isArchived = p.status !== "active";
        const lastVisit = Number(state.recent[p.id]) || 0;
        const openProject = () => selectProject(p.id, { targetView: "overview" });
        const lifecycleAction = async (kind) => {
          const cfg = kind === "archive"
            ? { title: "归档项目", text: `归档后「${p.name}」变为只读，所有主动范围判定均拒绝。`, endpoint: "archive", done: `已归档项目「${p.name}」。` }
            : kind === "reactivate"
              ? { title: "重新激活项目", text: `恢复「${p.name}」为可写入状态。`, endpoint: "reactivate", done: `已重新激活项目「${p.name}」。` }
              : { title: "清理归档流量正文", text: `删除「${p.name}」原始请求/响应正文以释放空间，保留流量元数据与已确认发现的证据。`, endpoint: "purge-bodies", done: `已清理「${p.name}」的流量正文。` };
          const answer = await ask({ title: cfg.title, text: cfg.text });
          if (!answer) return;
          try {
            const res = await api(projectPath(cfg.endpoint, p.id), { reason: answer.reason });
            if (kind !== "purge") {
              const idx = state.projects.findIndex((x) => x.id === p.id);
              if (idx >= 0) state.projects[idx] = res;
              updateProjectPicker();
              updateMeta();
            }
            show(kind === "purge"
              ? `已清理 ${res.exchanges} 条流量的正文（释放 ${formatBytes(res.bytes)}）。`
              : cfg.done);
            drawStrip();
            drawList();
            if (p.id === state.pid) refreshCounts();
          } catch (e) { show(e.message, true); }
        };
        const rowBtns = [
          el("button", {
            type: "button",
            class: `${isCurrent ? "subtle" : "secondary"} sm proj-action-btn`,
            text: isCurrent ? "继续查看" : "进入项目",
            onclick: (e) => {
              e.stopPropagation();
              openProject();
            },
          }),
          el("button", {
            type: "button",
            class: "subtle sm",
            text: isArchived ? "重新激活" : "归档",
            onclick: (e) => {
              e.stopPropagation();
              lifecycleAction(isArchived ? "reactivate" : "archive");
            },
          }),
        ];
        if (hasArchivedRow) {
          rowBtns.push(isArchived
            ? el("button", {
                type: "button",
                class: "danger sm",
                text: "清理正文",
                onclick: (e) => {
                  e.stopPropagation();
                  lifecycleAction("purge");
                },
              })
            : el("span", { class: "row-actions-placeholder", "aria-hidden": "true" }));
        }
        const tr = el("tr", {
          class: isArchived ? "proj-row-archived" : null,
          "aria-selected": isCurrent ? "true" : null,
          tabIndex: 0,
          onclick: openProject,
          onkeydown: (e) => { if (e.key === "Enter") openProject(); },
        },
        el("td", { class: "title" },
          el("div", { class: "proj-name-row" },
            el("span", { class: projectDotClass(p), "aria-hidden": "true" }),
            el("span", { class: "proj-name-text", text: p.name, title: p.name }),
            isCurrent ? el("span", { class: "tag current", text: "当前" }) : null,
            isArchived ? el("span", { class: "tag warn", text: "已归档 · 只读" }) : null),
          el("span", { class: "cell-sub", title: p.id, text: `ID ${shortId(p.id)}` })),
        el("td", { class: "tight" }, el("span", { class: "tag plain", text: label(p.scenario) })),
        el("td", { class: "tight" }, el("span", { class: "tag plain", text: label(p.outbound_level) })),
        el("td", { class: "num hide-sm" }, lastVisit ? shortTime(lastVisit) : (p.updated_at ? shortTime(p.updated_at) : "—")),
        el("td", { class: "num hide-sm" }, p.created_at ? shortTime(p.created_at) : "—"),
        el("td", { class: "proj-actions-cell" }, el("div", { class: `row-actions ${hasArchivedRow ? "cols-3" : "cols-2"}` }, ...rowBtns)));
        return tr;
      }));

      listPane.replaceChildren(el("table", {},
        el("thead", {}, el("tr", {},
          el("th", { text: "项目名称" }),
          el("th", { text: "场景" }),
          el("th", { text: "外发级别" }),
          el("th", { class: "hide-sm", text: "最近活动" }),
          el("th", { class: "hide-sm", text: "创建时间" }),
          el("th", { class: "proj-actions-col", text: "操作" }))),
        body));
    };

    search.addEventListener("input", () => { filter.q = search.value; drawList(); });
    scenarioSel.addEventListener("change", () => { filter.scenario = scenarioSel.value; drawList(); });
    sortSel.addEventListener("change", () => { filter.sort = sortSel.value; drawList(); });

    const newBtn = el("button", { type: "button", class: "primary", onclick: () => createProject("pentest") },
      icon("i-plus"), el("span", { text: "新建项目" }));

    root.append(el("div", { class: "workbench" },
      heading("项目", "选择历史项目继续分析，或新建一个本地隔离的工作项目",
        el("div", { class: "toolbar" }, search, scenarioSel, sortSel, newBtn)),
      el("div", { class: "board" }, strip, listPane)));

    drawStrip();
    drawList();
  },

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

    const reloadAll = async (keepId) => {
      const keys = Object.keys(RESOURCE_LABELS);
      const fetched = await Promise.all(keys.map((k) => fetchResource(k, pid)));
      if (ctx.isStale()) return;
      keys.forEach((k, i) => { resources[k] = fetched[i]; });
      drawTelemetry();
      drawSheet(keepId);
      drawIntel();
      refreshCounts();
    };
    for (const [btn, run] of [[importBtn, () => importDialog(pid)], [scanBtn, () => scanDialog(pid)]]) {
      btn.addEventListener("click", async () => {
        importBtn.disabled = scanBtn.disabled = true;
        try { if (await run() && !ctx.isStale()) await reloadAll(); }
        catch (e) { if (!ctx.isStale()) show(e.message, true); }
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
        ], visible, (r) => observationDetail(detailBox(detail), r, reloadAll, pid), "pane list", "当前没有待分诊线索。"));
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
        ], visible, (r) => exchangeDetail(detailBox(detail, "detail raw-shell"), r.id, reloadAll, pid), "pane list", "没有匹配的流量记录。"));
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
        ], visible, (r) => findingDetail(detailBox(detail), r.id, reloadAll, pid), "pane list", emptyText));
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
            : liveRules.map((r) => {
                const opsText = String(r.operations || "").split(",").map((s) => label(s.trim())).filter(Boolean).join("、");
                return el("div", { class: "rule-mini" },
                  el("span", { class: r.effect === "deny" ? "r-deny" : "r-allow", text: r.effect === "deny" ? "DENY" : "ALLOW" }),
                  el("span", { class: "r-target", title: r.target, text: r.target }),
                  el("span", { class: "r-ops", title: opsText, text: opsText }));
              }));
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

    const proxyBar = el("div", { class: "proxy-bar" });
    let selectedExchangeId = preset.selectId || null;
    let pinnedExchangeId = preset.selectId || null;
    let lastRefreshErr = null;
    const openCaDialog = async () => {
      try {
        const info = await api("/api/ca");
        const dlBtn = el("button", {
          type: "button",
          class: "primary sm",
          text: "下载 CA 证书 (.pem)",
          onclick: async () => {
            dlBtn.disabled = true;
            try {
              const blob = await apiBlob(info.download_url || "/api/ca.pem");
              downloadBlob(blob, "tandemsec-ca.pem");
            } catch (e) { show(e.message, true); }
            finally { dlBtn.disabled = false; }
          },
        });
        await formDialog({
          title: "本机代理 CA 证书",
          text: "仅用于抓取本机浏览器 HTTPS 流量；建议在独立浏览器 Profile 中临时信任，不建议随意修改系统全局信任库。",
          fields: [
            el("div", { class: "cmd-row" }, el("code", { text: info.cert_path || "" }), copyButton(info.cert_path || ""), dlBtn),
          ],
          okText: "关闭",
          closeOnly: true,
          wide: true,
        });
      } catch (e) { show(e.message, true); }
    };

    const drawProxyBar = async () => {
      let st;
      try {
        st = await api(projectPath("proxy/status", pid));
      } catch (_) {
        proxyBar.replaceChildren(el("div", { class: "proxy-info", text: "抓包代理状态暂不可用" }));
        return;
      }
      if (ctx.isStale()) return;
      const caBtn = el("button", { type: "button", class: "subtle sm", text: "CA 证书", onclick: openCaDialog });
      if (st.running) {
        const stopBtn = el("button", {
          type: "button",
          class: "danger sm",
          text: "停止代理",
          onclick: async () => {
            let force = false;
            if (!st.same_project) {
              const confirmed = await formDialog({
                title: "停止其他项目的抓包代理",
                text: `当前代理正在为项目 #${shortId(st.project_id)} 监听（http://${st.addr}），确认强制停止吗？`,
                fields: [],
                okText: "确认停止",
              });
              if (!confirmed) return;
              force = true;
            }
            stopBtn.disabled = true;
            try {
              await api(projectPath("proxy/stop", pid), force ? { force: true } : {});
              if (ctx.isStale()) return;
              show("已停止本机抓包代理。");
              await drawProxyBar();
            } catch (e) { if (!ctx.isStale()) show(e.message, true); stopBtn.disabled = false; }
          },
        });
        const refreshBtn = el("button", {
          type: "button",
          class: "subtle sm",
          text: "刷新流量",
          onclick: async () => {
            refreshBtn.disabled = true;
            refreshCounts();
            try {
              await load(selectedExchangeId);
              if (!ctx.isStale() && lastRefreshErr !== null) {
                const box = document.getElementById("status");
                if (box && box.textContent === lastRefreshErr) show("");
                lastRefreshErr = null;
              }
            } catch (e) {
              if (!ctx.isStale()) {
                const msg = e && e.message ? `刷新流量失败：${e.message}` : "刷新流量失败";
                lastRefreshErr = msg;
                show(msg, true);
              }
            } finally {
              if (refreshBtn.isConnected) refreshBtn.disabled = false;
            }
          },
        });
        const labelText = st.same_project
          ? "HTTPS 抓包代理运行中："
          : `代理正在为其他项目运行（${shortId(st.project_id)}）：`;
        proxyBar.replaceChildren(
          el("div", { class: "proxy-info" },
            el("span", { class: "proj-dot is-active", "aria-hidden": "true" }),
            el("span", { text: labelText }),
            el("b", { text: `http://${st.addr}` }),
            el("span", { class: "tag plain", text: st.block ? "范围外拦截" : "范围外仅标记" })),
          el("div", { class: "proxy-actions" }, copyButton(`http://${st.addr}`, "复制地址"), refreshBtn, caBtn, stopBtn));
      } else {
        const startBtn = el("button", {
          type: "button",
          class: "secondary sm",
          text: "启动抓包代理",
          onclick: async () => {
            const portInput = el("input", { type: "text", value: "8080", placeholder: "0 为自动端口" });
            const blockBox = el("input", { type: "checkbox" });
            const insecureBox = el("input", { type: "checkbox" });
            const started = await formDialog({
              title: "启动本机 HTTPS 抓包代理",
              text: "代理严格仅监听 127.0.0.1；规则变更会自动同步到运行中的代理。",
              fields: [
                field("监听端口（0 表示自动选择空闲端口）", portInput),
                el("label", { class: "field check" }, blockBox, el("span", { text: "直接拦截范围外请求（不勾选则仅标记为范围外）" })),
                el("label", { class: "field check" }, insecureBox, el("span", { text: "忽略目标站点自签名 TLS 证书校验（仅限内网靶场）" })),
              ],
              okText: "启动监听",
              onSubmit: async () => {
                const portNum = Number(portInput.value.trim() || "0");
                if (!Number.isInteger(portNum) || portNum < 0 || portNum > 65535) {
                  throw new Error("端口必须是 0 到 65535 之间的整数。");
                }
                return api(projectPath("proxy/start", pid), {
                  port: portNum,
                  block: blockBox.checked,
                  insecure: insecureBox.checked,
                });
              },
            });
            if (!started || ctx.isStale()) return;
            show(`抓包代理已启动：http://${started.addr}`);
            await drawProxyBar();
          },
        });
        proxyBar.replaceChildren(
          el("div", { class: "proxy-info" },
            el("span", { class: "proj-dot", "aria-hidden": "true" }),
            el("span", { text: "本机 HTTPS 抓包代理未启动（仅 127.0.0.1 回环监听）" })),
          el("div", { class: "proxy-actions" }, caBtn, startBtn));
      }
    };

    root.append(el("div", { class: "workbench" },
      heading("HTTP 流量", "高密度请求历史、本机抓包代理与 Raw 报文检视器（支持 ↑↓ 切行与重放）", search, count),
      proxyBar,
      board));
    drawProxyBar();

    let rawRows = [];
    let filterMode = preset.filterMode || "all";
    let originFilter = "";

    const setFilterMode = (next) => {
      const prevScope = filterMode === "in" || filterMode === "out" ? filterMode : "";
      const nextScope = next === "in" || next === "out" ? next : "";
      pinnedExchangeId = null;
      filterMode = next;
      if (prevScope !== nextScope) {
        load(selectedExchangeId).catch((e) => { if (!ctx.isStale()) show(e.message, true); });
      } else {
        applyFilter(selectedExchangeId);
      }
    };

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
          chipBtn({ text: "全部", count: filterMode === "in" || filterMode === "out" ? undefined : (rawRows.length >= 500 ? "500+" : rawRows.length), active: filterMode === "all", onclick: () => setFilterMode("all") }),
          chipBtn({ text: "范围内", count: filterMode === "out" ? undefined : inCount, tone: "ok", active: filterMode === "in", onclick: () => setFilterMode(filterMode === "in" ? "all" : "in") }),
          chipBtn({ text: "范围外", count: filterMode === "in" ? undefined : outCount, tone: outCount || filterMode === "out" ? "bad" : "gray", active: filterMode === "out", onclick: () => setFilterMode(filterMode === "out" ? "all" : "out") }),
          chipBtn({ text: "出错", count: errCount, tone: errCount ? "warn" : "gray", active: filterMode === "err", onclick: () => setFilterMode(filterMode === "err" ? "all" : "err") })),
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
              onclick: () => { pinnedExchangeId = null; originFilter = originFilter === o ? "" : o; applyFilter(selectedExchangeId); },
            });
          }))));

      list.replaceWith(list = table([
        { label: "METHOD", cls: "tight", cell: (r) => methodText(r.method) },
        { label: "ENDPOINT", cls: "url", cell: (r) => urlLine(r.url) },
        { label: "STATUS", cls: "num", cell: (r) => r.error ? el("span", { class: "tag warn", text: "ERR" }) : statusCode(r.status) },
        { label: "TIME", cls: "num muted-num hide-sm", cell: (r) => r.duration_ms === null || r.duration_ms === undefined ? "" : `${r.duration_ms}ms` },
        { label: "ORIGIN", cls: "tight hide-sm", cell: (r) => compactOrigin(r.origin, r.origin_detail) },
      ], visible, (r) => {
        selectedExchangeId = r.id;
        pinnedExchangeId = null;
        exchangeDetail(detailBox(detail, "detail raw-shell"), r.id, load, pid);
      }, "pane list", "当前筛选条件下没有流量记录。"));
      detail.reset();
      const matched = reselect(list, visible, keep);
      if (!matched && keep && keep === pinnedExchangeId) {
        selectedExchangeId = keep;
        exchangeDetail(detailBox(detail, "detail raw-shell"), keep, load, pid);
      }
    };

    let loadSeq = 0;
    const load = async (keep) => {
      const seq = ++loadSeq;
      const query = new URLSearchParams();
      if (search.value) query.set("url", search.value);
      if (filterMode === "in") query.set("in_scope", "true");
      else if (filterMode === "out") query.set("in_scope", "false");
      const rows = await api(projectPath(`exchanges?${query}`, pid));
      if (ctx.isStale() || loadSeq !== seq) return;
      rawRows = rows;
      applyFilter(keep);
    };

    let timer = null;
    if (typeof ctx.onCleanup === "function") {
      ctx.onCleanup(() => {
        clearTimeout(timer);
        timer = null;
      });
    }
    search.addEventListener("input", () => {
      pinnedExchangeId = null;
      clearTimeout(timer);
      timer = setTimeout(() => {
        timer = null;
        if (!ctx.isStale()) load(selectedExchangeId).catch((e) => { if (!ctx.isStale()) show(e.message, true); });
      }, 220);
    });
    await load(selectedExchangeId);
  },

  async observations(root, ctx) {
    const pid = ctx.pid;
    const preset = state.pending || {};
    state.pending = null;
    const search = el("input", { type: "search", placeholder: "搜索标题、文件、规则或来源", "aria-label": "筛选观察结果" });
    const all = el("input", { type: "checkbox", id: "obs-all" });
    const promote = el("button", { class: "primary", type: "button", disabled: true, text: "转为发现" });
    const manualBtn = el("button", { type: "button", text: "手动记录" });
    const importButton = el("button", { type: "button", text: "导入结果" });
    const scanButton = el("button", { type: "button", text: "运行扫描" });
    let strip = el("div", { class: "strip" });
    let list = el("div", { class: "pane list" });
    const detail = detailPane("i-observations", "选择一条观察结果查看详情与源码。");
    const picked = new Set();
    const board = el("div", { class: "board" }, strip, splitLayout(list, detail));

    root.append(el("div", { class: "workbench" },
      heading("观察结果", "工具、AI 助手与人工记录的线索，仅人工可转为发现",
        search, el("label", { class: "check-inline" }, all, "显示已处理"), manualBtn, importButton, scanButton, promote),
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

      list.replaceWith(list = table(obsColumns, visible, (r) => observationDetail(detailBox(detail), r, load, pid), "pane list", "当前筛选条件下没有观察结果。"));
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
    manualBtn.addEventListener("click", async () => {
      const titleInput = el("input", { type: "text", required: true, placeholder: "简述可疑点或测试现象" });
      const sevSel = el("select", {}, el("option", { value: "", text: "未分级" }),
        ...SEVERITIES.map((s) => el("option", { value: s, text: label(s) })));
      const classInput = el("input", { type: "text", placeholder: "例如：IDOR / CWE-89 / XSS（可选）" });
      const urlInput = el("input", { type: "text", placeholder: "例如：https://example.com/api/orders/2（可选）" });
      const methodSel = el("select", {}, ["", "GET", "POST", "PUT", "DELETE", "PATCH"].map((m) => el("option", { value: m, text: m || "不指定" })));
      const paramInput = el("input", { type: "text", placeholder: "可疑参数名（可选）" });
      const detailInput = el("textarea", { rows: 4, placeholder: "记录复现步骤、请求差异或初步判断…" });
      const saved = await formDialog({
        title: "手动记录观察结果",
        text: "录入后记为人工来源，可直接勾选转为发现。",
        fields: [
          field("标题（必填）", titleInput),
          el("div", { class: "form-row" }, field("严重度", sevSel), field("漏洞类型", classInput)),
          field("相关 URL（可选）", urlInput),
          el("div", { class: "form-row" }, field("HTTP 方法", methodSel), field("参数名", paramInput)),
          field("详情说明", detailInput),
        ],
        okText: "保存记录",
        wide: true,
        onSubmit: async () => {
          const title = titleInput.value.trim();
          if (!title) throw new Error("请输入标题。");
          return api(projectPath("observations", pid), {
            title,
            severity: sevSel.value || null,
            vuln_class: classInput.value.trim() || null,
            url: urlInput.value.trim() || null,
            method: methodSel.value || null,
            parameter: paramInput.value.trim() || null,
            detail: detailInput.value.trim() || null,
          });
        },
      });
      if (!saved || ctx.isStale()) return;
      show("已记录一条人工观察结果。");
      await load();
      refreshCounts();
    });
    for (const [button, run] of [[importButton, () => importDialog(pid)], [scanButton, () => scanDialog(pid)]]) {
      button.addEventListener("click", async () => {
        importButton.disabled = scanButton.disabled = true;
        try {
          if (await run() && !ctx.isStale()) { await load(); refreshCounts(); }
        } catch (e) { if (!ctx.isStale()) show(e.message, true); }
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
    const exportBtn = el("button", { type: "button", class: "secondary", text: "导出报告", onclick: () => go("report") });
    let strip = el("div", { class: "strip" });
    let list = el("div", { class: "pane list" });
    const detail = detailPane("i-findings", "选择一条发现，查看证据、源码、编辑字段或修改状态。");
    const board = el("div", { class: "board" }, strip, splitLayout(list, detail));

    root.append(el("div", { class: "workbench" },
      heading("发现", "项目全部发现记录；仅已确认、已修复、待复测写入最终报告", search, exportBtn),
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
      ], visible, (r) => findingDetail(detailBox(detail), r.id, load, pid), "pane list", "当前筛选条件下没有发现记录。"));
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
    await load(preset.selectId);
  },

  async rules(root, ctx) {
    const pid = ctx.pid;
    const search = el("input", { type: "search", placeholder: "按目标或类型筛选", "aria-label": "筛选规则" });
    const addBtn = el("button", { type: "button", class: "primary" }, icon("i-plus"), el("span", { text: "添加规则" }));
    let strip = el("div", { class: "strip" });
    let list = el("div", { class: "pane fill" });
    const board = el("div", { class: "board" }, strip, list);

    root.append(el("div", { class: "workbench" },
      heading("授权范围", "所有主动发包、扫描与重放均按此处规则本地判定；默认拒绝，拒绝优先", search, addBtn),
      board));

    let rows = [];
    const draw = () => {
      const live = rows.filter((r) => r.status === "active");
      const allow = live.filter((r) => r.effect === "allow").length;
      const deny = live.filter((r) => r.effect === "deny").length;
      const inactive = rows.length - live.length;
      strip.replaceWith(strip = el("div", { class: "strip" },
        el("div", { class: "strip-group" },
          chipStatic("允许", allow, allow ? "ok" : "gray"),
          chipStatic("拒绝", deny, deny ? "bad" : "gray"),
          chipStatic("已停用/归档", inactive, "gray")),
        el("span", { class: "strip-right strip-note", text: "默认拒绝 · 拒绝规则优先于允许规则 · 修改同步到运行中代理" })));

      const q = search.value.trim().toLowerCase();
      const visible = q
        ? rows.filter((r) => matchText(`${r.target} ${r.target_kind} ${label(r.target_kind)} ${label(r.effect)} ${r.operations || ""}`, q))
        : rows;
      list.replaceWith(list = table([
        { label: "效果", cls: "tight", cell: (r) => el("span", { class: `tag ${r.effect === "deny" ? "out" : "in"}`, text: label(r.effect) }) },
        { label: "类型", cls: "tight", cell: (r) => label(r.target_kind) },
        { label: "目标", cls: "mono", cell: (r) => r.target },
        { label: "允许操作", cell: (r) => String(r.operations || "").split(",").map(label).join("、") },
        { label: "时间窗口", cls: "num hide-sm", cell: (r) => r.window_start || r.window_end ? `${time(r.window_start)} – ${time(r.window_end)}` : "不限" },
        { label: "速率", cls: "num hide-sm", cell: (r) => r.rate_limit_rps ? `${r.rate_limit_rps}/s` : "" },
        { label: "状态", cls: "tight", cell: (r) => statusTag(r.status) },
        {
          label: "操作",
          cls: "proj-actions-cell single",
          thCls: "proj-actions-col single",
          cell: (r) => {
            const isActive = r.status === "active";
            const nextStatus = isActive ? "disabled" : "active";
            return el("button", {
              type: "button",
              class: "subtle sm",
              text: isActive ? "停用" : "启用",
              onclick: async () => {
                const answer = await ask({
                  title: isActive ? "停用授权规则" : "重新启用授权规则",
                  text: `${label(r.effect)} · ${label(r.target_kind)} · ${r.target}`,
                });
                if (!answer) return;
                try {
                  await api(projectPath(`rules/${encodeURIComponent(r.id)}/status`, pid), {
                    status: nextStatus,
                    reason: answer.reason,
                  });
                  show(isActive ? "已停用该授权规则。" : "已重新启用该授权规则。");
                  await load();
                  refreshCounts();
                } catch (e) { show(e.message, true); }
              },
            });
          },
        },
      ], visible, null, "pane fill", "还没有授权规则；点击右上角「添加规则」配置已获授权的目标。"));
    };

    let loadSeq = 0;
    const load = async () => {
      const seq = ++loadSeq;
      const fetched = await api(projectPath("rules", pid));
      if (ctx.isStale() || loadSeq !== seq) return;
      rows = fetched;
      draw();
    };

    addBtn.addEventListener("click", async () => {
      const effectSel = el("select", {},
        el("option", { value: "allow", text: "允许（allow）" }),
        el("option", { value: "deny", text: "拒绝（deny，优先于允许）" }));
      const kindSel = el("select", {},
        ["domain", "host", "url_prefix", "cidr", "repository"].map((k) => el("option", { value: k, text: label(k) })));
      const targetInput = el("input", { type: "text", required: true, placeholder: "例如：example.com / 127.0.0.1 / https://example.com/api" });
      const rpsInput = el("input", { type: "text", placeholder: "可选，如 5（次/秒）" });
      const opBoxes = ["passive", "active_scan", "exploit"].map((op) => ({
        op,
        box: el("input", { type: "checkbox", checked: true }),
      }));
      const opsRow = el("div", { class: "check-grid" },
        opBoxes.map(({ op, box }) => el("label", {}, box, el("span", { text: label(op) }))));
      const added = await formDialog({
        title: "添加授权规则",
        text: "规则写入审计日志并立即对重放、扫描器与运行中的抓包代理生效。",
        fields: [
          el("div", { class: "form-row" }, field("规则效果", effectSel), field("目标类型", kindSel)),
          field("目标值（必填）", targetInput),
          el("div", { class: "field" }, el("span", { text: "适用操作" }), opsRow),
          field("速率限制（可选，请求/秒）", rpsInput),
        ],
        okText: "添加规则",
        onSubmit: async () => {
          const target = targetInput.value.trim();
          if (!target) throw new Error("请输入目标值。");
          const chosenOps = opBoxes.filter((x) => x.box.checked).map((x) => x.op);
          if (!chosenOps.length) throw new Error("请至少勾选一种适用操作。");
          const payload = {
            effect: effectSel.value,
            target_kind: kindSel.value,
            target,
            operations: chosenOps.length === 3 ? "all" : chosenOps,
          };
          if (rpsInput.value.trim()) {
            const num = Number(rpsInput.value.trim());
            if (!Number.isFinite(num) || num <= 0) throw new Error("速率限制必须为正数。");
            payload.rate_limit_rps = num;
          }
          return api(projectPath("rules", pid), payload);
        },
      });
      if (!added || ctx.isStale()) return;
      show("已添加授权规则。");
      await load();
      refreshCounts();
    });

    search.addEventListener("input", draw);
    await load();
  },

  async assets(root, ctx) {
    const pid = ctx.pid;
    const search = el("input", { type: "search", placeholder: "按资产值或类型筛选", "aria-label": "筛选资产" });
    const addBtn = el("button", { type: "button", class: "primary" }, icon("i-plus"), el("span", { text: "添加资产" }));
    let strip = el("div", { class: "strip" });
    let list = el("div", { class: "pane fill" });
    const board = el("div", { class: "board" }, strip, list);
    root.append(el("div", { class: "workbench" },
      heading("资产", "本项目已知的主机、域名、URL 与代码仓库", search, addBtn),
      board));

    let rows = [];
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
        {
          label: "操作",
          cls: "proj-actions-cell single",
          thCls: "proj-actions-col single",
          cell: (r) => el("button", {
            type: "button",
            class: "subtle sm",
            text: "修改状态",
            onclick: async () => {
              const answer = await ask({
                title: "修改资产状态",
                text: `${label(r.kind)} · ${r.value}`,
                choices: ["active", "out_of_scope", "retired"],
                initial: r.status,
              });
              if (!answer) return;
              try {
                await api(projectPath(`assets/${encodeURIComponent(r.id)}/status`, pid), {
                  status: answer.choice,
                  reason: answer.reason,
                });
                show(`资产状态已更新为「${label(answer.choice)}」。`);
                await load();
                refreshCounts();
              } catch (e) { show(e.message, true); }
            },
          }),
        },
      ], visible, null, "pane fill", "没有匹配的资产记录。"));
    };

    let loadSeq = 0;
    const load = async () => {
      const seq = ++loadSeq;
      const fetched = await api(projectPath("assets", pid));
      if (ctx.isStale() || loadSeq !== seq) return;
      rows = fetched;
      draw();
    };

    addBtn.addEventListener("click", async () => {
      const kindSel = el("select", {},
        ["domain", "host", "url", "repository"].map((k) => el("option", { value: k, text: label(k) })));
      const valueInput = el("input", { type: "text", required: true, placeholder: "例如：api.example.com 或 https://example.com" });
      const res = await formDialog({
        title: "添加项目资产",
        fields: [field("资产类型", kindSel), field("资产值（必填）", valueInput)],
        okText: "添加",
        onSubmit: async () => {
          const value = valueInput.value.trim();
          if (!value) throw new Error("请输入资产值。");
          return api(projectPath("assets", pid), { kind: kindSel.value, value });
        },
      });
      if (!res || ctx.isStale()) return;
      show(res.created ? "已添加资产。" : "该资产已存在。");
      await load();
      refreshCounts();
    });

    search.addEventListener("input", draw);
    await load();
  },

  async repos(root, ctx) {
    const pid = ctx.pid;
    const importBtn = el("button", { type: "button", class: "primary" }, icon("i-plus"), el("span", { text: "导入源码快照" }));
    let list = el("div", { class: "pane list" });
    const detail = detailPane("i-code", "选择一个代码仓库快照，浏览符号大纲或运行 Opengrep / Gitleaks / SARIF 分析。");
    const board = el("div", { class: "board" }, splitLayout(list, detail));

    root.append(el("div", { class: "workbench" },
      heading("白盒代码", "将本机源码目录复制为只读快照，支持 Opengrep 规则扫描、Gitleaks 密钥检测与 SARIF 导入", importBtn),
      board));

    let rows = [];
    const showRepo = async (repo) => {
      const box = detailBox(detail);
      box.replaceChildren(el("p", { class: "muted", text: "加载符号大纲…" }));

      const runScan = async (kind, triggerBtn) => {
        const title = kind === "opengrep" ? "运行 Opengrep 源码扫描" : "运行 Gitleaks 密钥扫描";
        const extraInput = el("input", {
          type: "text",
          placeholder: kind === "opengrep" ? "可选：自定义规则路径（逗号分隔）" : "可选：gitleaks.toml 路径",
        });
        const res = await formDialog({
          title,
          text: kind === "gitleaks"
            ? "检出的凭据会自动登记到脱敏映射中，仅以占位符入库。"
            : "扫描结果会自动导入为观察结果并定位到快照源码行。",
          fields: [field(kind === "opengrep" ? "规则配置（可选）" : "配置文件（可选）", extraInput)],
          okText: "开始扫描",
          onSubmit: async () => {
            if (triggerBtn) triggerBtn.disabled = true;
            show(`正在运行 ${kind} 扫描…`);
            const payload = { kind };
            const raw = extraInput.value.trim();
            if (raw) {
              if (kind === "opengrep") payload.configs = raw.split(",").map((s) => s.trim()).filter(Boolean);
              else payload.config = raw;
            }
            try {
              return await api(projectPath(`repos/${encodeURIComponent(repo.id)}/scan`, pid), payload);
            } finally {
              if (triggerBtn) triggerBtn.disabled = false;
            }
          },
        });
        if (!res || ctx.isStale()) return;
        show(`${kind} 完成：新增 ${res.observations} 条观察结果（并入已有发现 ${res.attached} 条）。`);
        refreshCounts();
      };

      const importSarif = async (triggerBtn) => {
        const sarifPicker = filePicker({ accept: ".sarif,.json,application/json", buttonText: "选择 SARIF 文件", emptyText: "支持 .sarif / .json 文件" });
        const textIn = el("textarea", { rows: 5, placeholder: "或直接粘贴 SARIF 2.1.0 JSON 内容…" });
        const res = await formDialog({
          title: "导入 SARIF 静态分析结果",
          text: "路径相对于所选代码快照根目录。",
          fields: [field("选择 SARIF 文件", sarifPicker.node), field("或粘贴内容", textIn)],
          okText: "导入",
          wide: true,
          onSubmit: async () => {
            let content = textIn.value.trim();
            const pickedFile = sarifPicker.file();
            if (pickedFile) content = await pickedFile.text();
            if (!content.trim()) throw new Error("请提供 SARIF 文件或内容。");
            if (triggerBtn) triggerBtn.disabled = true;
            try {
              return await api(projectPath(`repos/${encodeURIComponent(repo.id)}/sarif`, pid), { content });
            } finally {
              if (triggerBtn) triggerBtn.disabled = false;
            }
          },
        });
        if (!res || ctx.isStale()) return;
        show(`SARIF 导入完成：新增 ${res.observations} 条观察结果，跳过 ${res.skipped} 条。`);
        refreshCounts();
      };

      try {
        const outline = await api(projectPath(`repos/${encodeURIComponent(repo.id)}/outline`, pid));
        if (!box.isConnected || ctx.isStale()) return;
        const symSearch = el("input", { type: "search", placeholder: "按类名、函数名或文件筛选…" });
        const symBox = el("div");
        const skippedList = Array.isArray(outline.skipped) ? outline.skipped : [];
        const drawSyms = () => {
          const q = symSearch.value.trim().toLowerCase();
          const vis = q
            ? outline.symbols.filter((s) => matchText(`${s.name} ${s.file_path} ${s.kind}`, q))
            : outline.symbols;
          const truncatedNote = vis.length > 300
            ? el("p", { class: "muted", text: `当前仅展示前 300 / 共 ${vis.length} 个符号，请使用上方搜索框缩小范围。` })
            : null;
          symBox.replaceChildren(...[
            truncatedNote,
            table([
              { label: "类型", cls: "tight", cell: (s) => el("span", { class: "tag plain", text: s.kind }) },
              { label: "符号", cls: "mono", cell: (s) => s.name },
              { label: "位置", cls: "mono", cell: (s) => `${s.file_path}:${s.start_line}-${s.end_line}` },
              {
                label: "Copilot 定位",
                cls: "proj-actions-cell single",
                thCls: "proj-actions-col single",
                cell: (s) => copyButton(`${repo.id}:${s.file_path}:${s.start_line}`, "复制定位"),
              },
            ], vis.slice(0, 300), null, "", "没有匹配的符号。"),
          ].filter(Boolean));
        };
        symSearch.addEventListener("input", drawSyms);
        drawSyms();

        const opengrepBtn = el("button", { type: "button", class: "secondary sm repo-action-btn", text: "Opengrep" });
        opengrepBtn.addEventListener("click", () => runScan("opengrep", opengrepBtn));
        const gitleaksBtn = el("button", { type: "button", class: "secondary sm repo-action-btn", text: "Gitleaks" });
        gitleaksBtn.addEventListener("click", () => runScan("gitleaks", gitleaksBtn));
        const sarifBtn = el("button", { type: "button", class: "subtle sm repo-action-btn", text: "导入 SARIF" });
        sarifBtn.addEventListener("click", () => importSarif(sarifBtn));

        const skippedNotice = skippedList.length
          ? el("div", { class: "inline-note warn", text: `有 ${skippedList.length} 个文件未解析（例如：${skippedList.slice(0, 3).map((s) => `${s.file_path}：${s.reason}`).join("；")}${skippedList.length > 3 ? " 等" : ""}）。` })
          : null;

        box.replaceChildren(...[
          el("div", { class: "detail-head" },
            el("div", { class: "detail-bar" },
              el("div", { class: "chips" },
                el("span", { class: "tag plain", text: `${outline.files} 个可解析文件` }),
                el("span", { class: "tag plain", text: `${outline.symbols.length} 个符号` }),
                skippedList.length ? el("span", { class: "tag warn", text: `跳过 ${skippedList.length} 个文件` }) : null),
              el("div", { class: "detail-actions" }, opengrepBtn, gitleaksBtn, sarifBtn)),
            el("div", { class: "detail-title", text: repo.name })),
          kv([
            ["快照 ID", el("span", { class: "chips" }, el("span", { class: "mono", text: repo.id }), copyButton(repo.id, "复制 ID"))],
            ["快照目录", repo.snapshot_path],
            ["Commit", repo.commit_hash || "—"],
            ["导入时间", time(repo.created_at)],
          ]),
          skippedNotice,
          el("div", { class: "section-bar" }, el("h2", { text: "代码符号大纲" }), symSearch),
          symBox,
        ].filter(Boolean));
      } catch (e) {
        if (box.isConnected) box.replaceChildren(el("p", { class: "muted", text: e.message }));
      }
    };

    let loadSeq = 0;
    const load = async (keep) => {
      const seq = ++loadSeq;
      const fetched = await api(projectPath("repos", pid));
      if (ctx.isStale() || loadSeq !== seq) return;
      rows = fetched;
      list.replaceWith(list = table([
        { label: "仓库名称", cls: "title", cell: (r) => el("div", {}, el("div", { class: "cell-main", text: r.name }), el("span", { class: "cell-sub", text: r.commit_hash ? `${r.commit_hash.slice(0, 10)} · #${shortId(r.id)}` : `#${shortId(r.id)}` })) },
        { label: "导入时间", cls: "num hide-sm", cell: (r) => shortTime(r.created_at) },
      ], rows, (r) => showRepo(r), "pane list", "尚未导入代码仓库快照；点击右上角「导入源码快照」添加本机源码目录。"));
      detail.reset();
      reselect(list, rows, keep);
    };

    importBtn.addEventListener("click", async () => {
      const srcInput = el("input", { type: "text", required: true, placeholder: "输入本机源码目录绝对路径，例如 /path/to/my-app" });
      const nameInput = el("input", { type: "text", placeholder: "留空则使用目录名" });
      const commitInput = el("input", { type: "text", placeholder: "可选：Git Commit 哈希（7-64 位十六进制）" });
      const res = await formDialog({
        title: "导入本机源码快照",
        text: "只读复制指定目录到项目内部，不会修改原代码目录，也不会跟随符号链接。",
        fields: [
          field("本机源码目录路径（必填）", srcInput),
          el("div", { class: "form-row" }, field("仓库名称（可选）", nameInput), field("Commit 哈希（可选）", commitInput)),
        ],
        okText: "复制导入",
        wide: true,
        onSubmit: async () => {
          const source = srcInput.value.trim();
          if (!source) throw new Error("请输入源码目录绝对路径。");
          show("正在复制源码快照…");
          return api(projectPath("repos/import", pid), {
            source,
            name: nameInput.value.trim() || null,
            commit_hash: commitInput.value.trim() || null,
          });
        },
      });
      if (!res || ctx.isStale()) return;
      show(`已导入快照「${res.repository.name}」：${res.files} 个文件（${formatBytes(res.bytes)}）。`);
      await load(res.repository.id);
      refreshCounts();
    });

    await load();
  },

  async report(root, ctx) {
    const pid = ctx.pid;
    const [summary, outboundRes] = await Promise.all([
      api(projectPath("report/summary", pid)),
      fetchResource("outbound", pid),
    ]);
    if (ctx.isStale()) return;
    const outbound = outboundRes.ok ? outboundRes.data : null;

    const counts = summary.counts || {};
    const statRow = el("div", { class: "stat-row" },
      el("div", { class: "stat-tile" }, el("span", { text: "可出报发现" }), el("strong", { text: String(summary.total || 0) }), el("small", { text: "已确认 / 已修复 / 待复测" })),
      el("div", { class: "stat-tile" }, el("span", { text: "严重 / 高危" }), el("strong", { text: `${counts.critical || 0} / ${counts.high || 0}` }), el("small", { text: "按严重度降序排列" })),
      el("div", { class: "stat-tile" }, el("span", { text: "中危 / 低危" }), el("strong", { text: `${counts.medium || 0} / ${counts.low || 0}` }), el("small", { text: `信息级 ${counts.info || 0} 项` })),
      el("div", { class: "stat-tile" }, el("span", { text: "默认报告日期" }), el("strong", { text: summary.report_date || "" }), el("small", { text: "误报与待分析不写入报告" })));

    // Card 1: Direct Export (Built-in HTML + Custom DOCX Template)
    const dateInput = el("input", { type: "text", value: summary.report_date || "", placeholder: "YYYY-MM-DD" });
    const htmlBtn = el("button", {
      type: "button",
      class: "primary card-action-btn",
      text: "导出内置 HTML 报告",
      onclick: async () => {
        htmlBtn.disabled = true;
        try {
          const blob = await apiBlob(projectPath("report/html", pid), { report_date: dateInput.value.trim() || null });
          if (ctx.isStale()) return;
          downloadBlob(blob, `tandemsec-report-${dateInput.value.trim() || "report"}.html`);
          show("已生成并下载单文件 HTML 报告（已转义且禁用脚本）。");
        } catch (e) { if (!ctx.isStale()) show(e.message, true); }
        finally { htmlBtn.disabled = false; }
      },
    });

    const tplPicker = filePicker({ accept: ".docx", buttonText: "选择模板", emptyText: "未选择 .docx 模板文件" });
    const docxBtn = el("button", {
      type: "button",
      class: "secondary card-action-btn",
      text: "用 Word 模板生成 .docx",
      onclick: async () => {
        const picked = tplPicker.file();
        if (!picked) { show("请先选择一个已转正的 .docx 模板文件。", true); return; }
        docxBtn.disabled = true;
        try {
          const template_base64 = await fileToBase64(picked);
          const blob = await apiBlob(projectPath("report/docx", pid), {
            template_base64,
            report_date: dateInput.value.trim() || null,
          });
          if (ctx.isStale()) return;
          downloadBlob(blob, `tandemsec-report-${dateInput.value.trim() || "report"}.docx`);
          show("已按模板生成并下载 Word 报告。");
        } catch (e) { if (!ctx.isStale()) show(e.message, true); }
        finally { docxBtn.disabled = false; }
      },
    });

    const exportCard = el("div", { class: "card-box" },
      el("div", { class: "card-box-head" }, el("h2", { text: "导出报告" }), el("span", { class: "tag plain", text: "HTML 开箱即用 · DOCX 支持自定义模板" })),
      el("p", { class: "muted", text: "内置 HTML 报告零模板依赖且全部字段转义；Word 报告使用标准占位符模板渲染，未转正草稿会被拒绝。" }),
      field("报告日期", dateInput),
      el("div", { class: "toolbar" }, htmlBtn),
      field("Word 模板文件（.docx）", tplPicker.node),
      el("div", { class: "toolbar" }, docxBtn));

    // Card 2: Tier-2 Template Learn (strict preview -> release) & Accept
    const activeSvcs = (outbound && outbound.services || []).filter((s) => s.status === "active");
    const samplePicker = filePicker({ accept: ".docx", buttonText: "选择样例", emptyText: "未选择历史报告样例（.docx）" });
    const svcSel = el("select", {},
      activeSvcs.length
        ? activeSvcs.map((s) => el("option", { value: s.name, text: `${s.name} (${label(s.locality)})` }))
        : [el("option", { value: "", text: outboundRes.ok ? "请先在 Copilot -> 外发设置中添加模型服务" : `外发配置读取失败：${outboundRes.error}` })]);
    const modelIn = el("input", { type: "text", placeholder: "模型名，例如 gpt-4o / qwen2.5" });
    const learnPreviewBox = el("div");
    let learnPreviewSeq = 0;

    const clearLearnPreview = () => {
      learnPreviewSeq += 1;
      learnPreviewBox.replaceChildren();
    };
    samplePicker.input.addEventListener("change", clearLearnPreview);
    svcSel.addEventListener("change", clearLearnPreview);
    modelIn.addEventListener("input", clearLearnPreview);

    const previewLearnBtn = el("button", {
      type: "button",
      class: "secondary card-action-btn",
      text: "1. 脱敏预览样本",
      disabled: !activeSvcs.length,
      onclick: async () => {
        const pickedSample = samplePicker.file();
        if (!pickedSample) { show("请先选择历史样本报告（.docx）。", true); return; }
        const model = modelIn.value.trim();
        if (!model) { show("请输入模型名称。", true); return; }
        const service = svcSel.value;
        const mySeq = ++learnPreviewSeq;
        previewLearnBtn.disabled = true;
        try {
          const sample_base64 = await fileToBase64(pickedSample);
          const prev = await api(projectPath("report/learn", pid), {
            sample_base64,
            service,
            model,
            confirm: false,
          });
          if (ctx.isStale() || learnPreviewSeq !== mySeq) return;
          const frozen = { sample_base64, service, model, fileName: pickedSample.name, sha: prev.content_sha256, verdict: prev.verdict };
          const approveReason = el("input", { type: "text", placeholder: "受控外发需填写人工批准理由" });
          const releaseBtn = el("button", {
            type: "button",
            class: "primary sm",
            text: "2. 确认放行并生成草稿",
            disabled: prev.verdict === "deny",
            onclick: async () => {
              if (prev.verdict === "needs_approval" && !approveReason.value.trim()) {
                show("当前外发判定为需人工批准，请填写批准理由。", true);
                approveReason.focus();
                return;
              }
              releaseBtn.disabled = true;
              releaseBtn.textContent = "生成中…";
              try {
                const res = await api(projectPath("report/learn", pid), {
                  sample_base64: frozen.sample_base64,
                  service: frozen.service,
                  model: frozen.model,
                  confirm: true,
                  confirm_sha256: frozen.sha,
                  approve: prev.verdict === "needs_approval" ? approveReason.value.trim() : null,
                });
                if (ctx.isStale()) return;
                downloadBase64(res.draft_base64, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "tandemsec-template-draft.docx");
                show(`已生成草稿模板（${res.edit_count} 处改写）并下载；请在 Word 核对后下方上传转正。`);
                clearLearnPreview();
                refreshCounts();
              } catch (e) {
                if (!ctx.isStale()) show(e.message, true);
                releaseBtn.disabled = false;
                releaseBtn.textContent = "2. 确认放行并生成草稿";
              }
            },
          });
          const cancelLearnBtn = el("button", { type: "button", class: "subtle sm", text: "取消预览", onclick: clearLearnPreview });
          learnPreviewBox.replaceChildren(el("div", { class: "preview-box" },
            el("div", { class: "preview-meta" },
              el("span", { text: `目标：${prev.service || frozen.service} · ${frozen.model} · ${frozen.fileName} · 判定：${label(prev.verdict)} · 脱敏 ${prev.redactions} 处 · ${formatBytes(prev.bytes)}` }),
              el("span", { class: "mono", text: `#${shortId(prev.content_sha256)}` })),
            prev.deny_reason ? el("div", { class: "inline-note bad", text: prev.deny_reason }) : null,
            el("div", { class: "preview-messages", text: prev.messages.map((m) => `[${m.role}]\n${m.text}`).join("\n\n---\n\n") }),
            prev.verdict === "needs_approval" ? field("人工批准理由（必填）", approveReason) : null,
            el("div", { class: "toolbar" }, releaseBtn, cancelLearnBtn)));
        } catch (e) { if (!ctx.isStale()) show(e.message, true); }
        finally { previewLearnBtn.disabled = !activeSvcs.length; }
      },
    });

    const draftPicker = filePicker({ accept: ".docx", buttonText: "选择草稿", emptyText: "未选择已审阅草稿（.docx）" });
    const acceptBtn = el("button", {
      type: "button",
      class: "secondary card-action-btn",
      text: "3. 校验草稿并转正下载",
      onclick: async () => {
        const pickedDraft = draftPicker.file();
        if (!pickedDraft) { show("请先选择人工审阅后的草稿模板（.docx）。", true); return; }
        acceptBtn.disabled = true;
        try {
          const draft_base64 = await fileToBase64(pickedDraft);
          const blob = await apiBlob(projectPath("report/accept", pid), { draft_base64 });
          if (ctx.isStale()) return;
          downloadBlob(blob, "tandemsec-template.docx");
          show("草稿已通过渲染校验并转正，可用于正式生成 Word 报告。");
        } catch (e) { if (!ctx.isStale()) show(e.message, true); }
        finally { acceptBtn.disabled = false; }
      },
    });

    const learnCard = el("div", { class: "card-box" },
      el("div", { class: "card-box-head" }, el("h2", { text: "模板学习与草稿转正" }), el("span", { class: "tag plain", text: "强制走外发网关" })),
      !outboundRes.ok ? el("div", { class: "inline-note bad", text: `无法读取外发模型配置：${outboundRes.error}` }) : null,
      el("p", { class: "muted", text: "上传一份成品报告样例，由模型改写为带草稿标记的模板；必须先看脱敏预览并人工放行，经核对转正后才可出报。" }),
      field("历史成品报告样例（.docx）", samplePicker.node),
      el("div", { class: "form-row" }, field("模型服务", svcSel), field("模型名", modelIn)),
      el("div", { class: "toolbar" }, previewLearnBtn),
      learnPreviewBox,
      field("已审阅草稿模板（.docx）", draftPicker.node),
      el("div", { class: "toolbar" }, acceptBtn));

    const previewList = el("div", { class: "card-box" },
      el("div", { class: "card-box-head" }, el("h2", { text: `将纳入报告的发现（${summary.total || 0}）` }),
        el("button", { type: "button", class: "secondary sm card-head-btn", text: "前往发现页", onclick: () => go("findings") })),
      el("div", { class: "table-wrap" }, table([
        { label: "标题", cls: "title", cell: (f) => el("span", { class: "cell-main", text: f.title }) },
        { label: "严重度", cls: "tight", cell: (f) => severityTag(f.severity) },
        { label: "状态", cls: "tight", cell: (f) => statusTag(f.status) },
        { label: "类型", cls: "mono hide-sm", cell: (f) => f.vuln_class || "—" },
      ], summary.findings || [], null, "", "当前没有可出报发现；请在「发现」页将复核通过的漏洞改为已确认、已修复或待复测。")));

    root.append(el("div", { class: "workbench" },
      heading("报告", "基于已人工确认发现导出单文件 HTML 或 Word 报告，并支持模板学习与转正"),
      el("div", { class: "panel-scroll" }, statRow, el("div", { class: "card-grid" }, exportCard, learnCard), previewList)));
  },

  async copilot(root, ctx) {
    const pid = ctx.pid;
    const POLL_BASE_MS = 2500;
    const POLL_RETRY_BASE_MS = 5000;
    const POLL_RETRY_MAX_MS = 30000;
    const nextRetryDelay = (failures) => Math.min(
      POLL_RETRY_BASE_MS * Math.pow(2, Math.max(0, failures - 1)),
      POLL_RETRY_MAX_MS,
    );

    let activeTab = (state.pending && state.pending.tab) || "chat";
    state.pending = null;
    let selectedSession = null;
    let composingNew = false;
    let bodySeq = 0;
    let pollSeq = 0;
    let pollTimer = null;
    let activePollController = null;
    let pollFailures = 0;
    let lastRuns = [];
    let pendingFeedSession = null;
    let lastPollStatusText = null;
    let chatCtrl = null;
    let lastSessionUpdated = new Map();

    const abortActivePoll = () => {
      if (activePollController) {
        try { activePollController.abort(); } catch (_) { /* ignore */ }
        activePollController = null;
      }
    };

    const clearPoll = () => {
      if (pollTimer !== null) {
        clearTimeout(pollTimer);
        pollTimer = null;
      }
    };

    const clearPollStatusNotice = () => {
      if (lastPollStatusText === null) return;
      const box = document.getElementById("status");
      if (box && box.textContent === lastPollStatusText) show("");
      lastPollStatusText = null;
    };

    const needsPollTracking = (runs) => hasActiveRun(runs)
      || Boolean(pendingFeedSession && selectedSession === pendingFeedSession);

    if (typeof ctx.onCleanup === "function") {
      ctx.onCleanup(() => {
        clearPoll();
        abortActivePoll();
        pollSeq += 1;
      });
    }

    const recordSessionTimestamps = (sessions) => {
      lastSessionUpdated = new Map((sessions || []).map((s) => [s.id, s.updated_at]));
    };

    const tabBar = el("div", { class: "seg", role: "tablist" });
    const bodyBox = el("div", { class: "board" });

    const drawTabs = () => {
      tabBar.replaceChildren(...[
        ["chat", "Copilot 对话与审批"],
        ["outbound", "外发网关与模型设置"],
      ].map(([key, caption]) => el("button", {
        type: "button",
        class: activeTab === key ? "on" : null,
        "aria-selected": String(activeTab === key),
        text: caption,
        onclick: () => {
          activeTab = key;
          drawTabs();
          drawBody();
        },
      })));
    };

    const schedulePoll = (runs, seq, delayMs = POLL_BASE_MS) => {
      clearPoll();
      if (ctx.isStale() || bodySeq !== seq || activeTab !== "chat" || !needsPollTracking(runs)) return;
      pollTimer = setTimeout(() => {
        pollTimer = null;
        if (!ctx.isStale() && bodySeq === seq && activeTab === "chat" && chatCtrl && chatCtrl.isConnected()) {
          pollChat(seq);
        }
      }, delayMs);
      if (pollTimer && typeof pollTimer.unref === "function") pollTimer.unref();
    };

    const reportPollRetry = (prefix, err, seq) => {
      pollFailures += 1;
      const delay = nextRetryDelay(pollFailures);
      const errText = err && err.message ? err.message : "网络或服务暂时不可用";
      chatCtrl.setPollError(`${prefix}（${errText}），${Math.round(delay / 1000)} 秒后重试（第 ${pollFailures} 次）`);
      if (pollFailures === 1) {
        const statusMsg = `${prefix}（${errText}），正在退避重试…`;
        lastPollStatusText = statusMsg;
        show(statusMsg, true);
      }
      schedulePoll(lastRuns, seq, delay);
    };

    const fetchSettledAll = async (factories, controller) => {
      const signal = controller ? controller.signal : undefined;
      let firstError = null;
      const track = (promise) => promise.catch((err) => {
        if (!firstError && (!err || err.name !== "AbortError")) firstError = err;
        if (controller && !controller.signal.aborted) {
          try { controller.abort(); } catch (_) { /* ignore */ }
        }
        throw err;
      });
      const results = await Promise.allSettled(factories.map((fn) => track(fn(signal))));
      if (results.every((r) => r.status === "fulfilled")) {
        return results.map((r) => r.value);
      }
      const fallback = results.find((r) => r.status === "rejected");
      throw firstError || (fallback ? fallback.reason : new Error("请求失败"));
    };

    const fetchPollListsSettled = (controller) => fetchSettledAll([
      (signal) => api(projectPath("agent/sessions", pid), undefined, { signal }),
      (signal) => api(projectPath("agent/runs", pid), undefined, { signal }),
    ], controller);

    const pollChat = async (seq) => {
      clearPoll();
      abortActivePoll();
      const myPollSeq = ++pollSeq;
      const controller = typeof AbortController === "function" ? new AbortController() : null;
      activePollController = controller;
      const isPollCurrent = () => !ctx.isStale() && bodySeq === seq && pollSeq === myPollSeq
        && activeTab === "chat" && Boolean(chatCtrl && chatCtrl.isConnected());
      try {
        if (!hasActiveRun(lastRuns) && pendingFeedSession && selectedSession === pendingFeedSession) {
          const feedRes = await chatCtrl.loadFeed(selectedSession, {
            showLoading: false,
            force: false,
            signal: controller ? controller.signal : undefined,
          });
          if (activePollController === controller) activePollController = null;
          if (!isPollCurrent()) return;
          if (!feedRes || !feedRes.ok) {
            if (feedRes && feedRes.stale) {
              schedulePoll(lastRuns, seq, POLL_BASE_MS);
              return;
            }
            reportPollRetry("会话详情读取异常", feedRes && feedRes.error, seq);
            return;
          }
          pendingFeedSession = null;
          pollFailures = 0;
          clearPollStatusNotice();
          chatCtrl.setPollError(null);
          return;
        }

        const [sessions, runs] = await fetchPollListsSettled(controller);
        if (!isPollCurrent()) return;
        const prevRuns = lastRuns;
        lastRuns = runs;
        const prevUpdated = selectedSession ? lastSessionUpdated.get(selectedSession) : undefined;
        const curSess = selectedSession ? sessions.find((s) => s.id === selectedSession) : null;
        if (selectedSession && !curSess) {
          selectedSession = null;
          pendingFeedSession = null;
        }
        const selectedIsRunning = Boolean(selectedSession && runs.some(
          (r) => r.session_id === selectedSession && r.status === "running" && r.driver_active !== false,
        ));
        const sessionUpdatedChanged = Boolean(curSess && prevUpdated !== undefined && curSess.updated_at !== prevUpdated);
        const runChangedForSelected = hasSessionRunChanged(prevRuns, runs, selectedSession);
        const shouldRefreshFeed = Boolean(selectedSession && (
          selectedIsRunning || sessionUpdatedChanged || runChangedForSelected || pendingFeedSession === selectedSession
        ));
        recordSessionTimestamps(sessions);
        const syncRes = await chatCtrl.sync({
          sessions,
          runs,
          selectedSession,
          pollError: shouldRefreshFeed ? undefined : null,
          shouldRefreshFeed,
          showFeedLoading: false,
          forceFeed: false,
          sessionChanged: false,
          signal: controller ? controller.signal : undefined,
        });
        if (activePollController === controller) activePollController = null;
        if (!isPollCurrent()) return;
        if (shouldRefreshFeed && syncRes && !syncRes.ok) {
          if (syncRes.stale) {
            // Stale detail from a session the user switched away from: discard it,
            // keep the current session untouched, and continue polling active runs.
            pollFailures = 0;
            clearPollStatusNotice();
            chatCtrl.setPollError(null);
            schedulePoll(runs, seq, POLL_BASE_MS);
            return;
          }
          pendingFeedSession = selectedSession;
          reportPollRetry("会话详情读取异常", syncRes.error, seq);
          return;
        }
        if (pendingFeedSession === selectedSession) pendingFeedSession = null;
        pollFailures = 0;
        clearPollStatusNotice();
        chatCtrl.setPollError(null);
        schedulePoll(runs, seq, POLL_BASE_MS);
      } catch (e) {
        if (activePollController === controller) activePollController = null;
        if (!isPollCurrent()) return;
        if (!needsPollTracking(lastRuns)) {
          pollFailures = 0;
          clearPollStatusNotice();
          chatCtrl.setPollError(null);
          return;
        }
        reportPollRetry("状态轮询连接异常", e, seq);
      }
    };

    const refreshChat = async ({ refreshOutbound = false, forceFeed = false, showFeedLoading = false, sessionChanged = false, preserveSelection = false } = {}) => {
      const seq = bodySeq;
      if (activeTab !== "chat" || !chatCtrl || !chatCtrl.isConnected()) {
        await drawBody();
        return;
      }
      const myRefreshSeq = ++pollSeq;
      const isCurrent = () => !ctx.isStale() && bodySeq === seq && pollSeq === myRefreshSeq
        && activeTab === "chat" && Boolean(chatCtrl && chatCtrl.isConnected());
      clearPoll();
      abortActivePoll();
      const controller = typeof AbortController === "function" ? new AbortController() : null;
      activePollController = controller;
      try {
        const [outbound, sessions, runs] = await fetchSettledAll([
          (signal) => (refreshOutbound ? api(projectPath("outbound", pid), undefined, { signal }) : Promise.resolve(undefined)),
          (signal) => api(projectPath("agent/sessions", pid), undefined, { signal }),
          (signal) => api(projectPath("agent/runs", pid), undefined, { signal }),
        ], controller);
        if (!isCurrent()) return;
        const prevRuns = lastRuns;
        lastRuns = runs;
        if (selectedSession && !sessions.some((s) => s.id === selectedSession)) selectedSession = null;
        if (!preserveSelection && !composingNew && !selectedSession && sessions.length) selectedSession = sessions[0].id;
        if (pendingFeedSession && pendingFeedSession !== selectedSession) pendingFeedSession = null;
        recordSessionTimestamps(sessions);
        const runChangedForSelected = hasSessionRunChanged(prevRuns, runs, selectedSession);
        const shouldRefreshFeed = Boolean(
          forceFeed || sessionChanged || runChangedForSelected || (pendingFeedSession && pendingFeedSession === selectedSession),
        );
        const syncRes = await chatCtrl.sync({
          outbound,
          sessions,
          runs,
          selectedSession,
          pollError: shouldRefreshFeed ? undefined : null,
          shouldRefreshFeed,
          showFeedLoading,
          forceFeed,
          sessionChanged,
          signal: controller ? controller.signal : undefined,
        });
        if (activePollController === controller) activePollController = null;
        if (!isCurrent()) return;
        if (shouldRefreshFeed && syncRes && !syncRes.ok && !syncRes.stale) {
          pendingFeedSession = selectedSession;
          reportPollRetry("会话详情读取异常", syncRes.error, seq);
          return;
        }
        if (pendingFeedSession === selectedSession) pendingFeedSession = null;
        pollFailures = 0;
        clearPollStatusNotice();
        chatCtrl.setPollError(null);
        schedulePoll(runs, seq, POLL_BASE_MS);
      } catch (e) {
        if (activePollController === controller) activePollController = null;
        if (!isCurrent()) return;
        show(e && e.message ? e.message : "刷新失败", true);
        if (needsPollTracking(lastRuns)) {
          reportPollRetry("状态轮询连接异常", e, seq);
        }
      }
    };

    const handleSelectSession = (nextId, opts = {}) => {
      const nextComposing = Boolean(opts.isNew) || (nextId === null && opts.isNew !== false);
      const changed = nextId !== selectedSession || nextComposing !== composingNew;
      const explicitSessionSwitch = changed || Boolean(opts.isNew);
      composingNew = nextComposing;
      selectedSession = nextId;
      if (pendingFeedSession && pendingFeedSession !== selectedSession) {
        pendingFeedSession = null;
        if (!hasActiveRun(lastRuns)) {
          clearPoll();
          pollFailures = 0;
          clearPollStatusNotice();
          if (chatCtrl) chatCtrl.setPollError(null);
        }
      }
      if (opts.refresh) {
        refreshChat({ forceFeed: true, showFeedLoading: changed, sessionChanged: explicitSessionSwitch });
      } else if (chatCtrl && chatCtrl.isConnected()) {
        chatCtrl.sync({
          selectedSession,
          shouldRefreshFeed: true,
          showFeedLoading: true,
          forceFeed: true,
          sessionChanged: explicitSessionSwitch,
        });
        if (pollTimer === null && hasActiveRun(lastRuns)) {
          schedulePoll(lastRuns, bodySeq, POLL_BASE_MS);
        }
      } else {
        drawBody();
      }
    };

    const drawBody = async () => {
      clearPoll();
      abortActivePoll();
      clearPollStatusNotice();
      pendingFeedSession = null;
      pollSeq += 1;
      chatCtrl = null;
      const seq = ++bodySeq;
      const isCurrent = () => !ctx.isStale() && bodySeq === seq;
      bodyBox.replaceChildren(el("div", { class: "empty", text: "加载中…" }));
      try {
        const outbound = await api(projectPath("outbound", pid));
        if (!isCurrent()) return;
        if (activeTab === "outbound") {
          renderOutboundSettings(bodyBox, pid, outbound, drawBody);
          return;
        }
        const [sessions, runs] = await Promise.all([
          api(projectPath("agent/sessions", pid)),
          api(projectPath("agent/runs", pid)),
        ]);
        if (!isCurrent()) return;
        pollFailures = 0;
        lastRuns = runs;
        clearPollStatusNotice();
        if (selectedSession && !sessions.some((s) => s.id === selectedSession)) selectedSession = null;
        if (!composingNew && !selectedSession && sessions.length) selectedSession = sessions[0].id;
        recordSessionTimestamps(sessions);
        chatCtrl = createCopilotChat(
          bodyBox,
          ctx,
          pid,
          { outbound, sessions, runs, selectedSession },
          {
            onSelectSession: handleSelectSession,
            onRefresh: refreshChat,
            isCurrent,
          },
        );
        if (!isCurrent()) return;
        await chatCtrl.loadFeed(selectedSession, { showLoading: true, force: true });
        if (!isCurrent()) return;
        schedulePoll(runs, seq, POLL_BASE_MS);
      } catch (e) {
        if (!isCurrent()) return;
        const msg = e && e.message ? e.message : "加载失败";
        show(msg, true);
        bodyBox.replaceChildren(el("div", { class: "pane fill" },
          el("div", { class: "load-error" },
            el("strong", { text: "Copilot 数据读取失败" }),
            el("p", { text: msg }),
            el("button", { type: "button", class: "subtle sm", text: "重试", onclick: () => drawBody() }))));
      }
    };

    root.append(el("div", { class: "workbench" },
      heading("Copilot 与外发网关", "所有外发均经脱敏预览与人工放行；模型提议请求须人工批准并重新过本地授权范围", tabBar),
      bodyBox));
    drawTabs();
    await drawBody();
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
    const targetId = ctx.pid || state.pid;
    const cliCmd = `tandemsec audit -p ${targetId ? shellQuote(targetId) : "<project>"}`;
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
  for (const node of document.querySelectorAll("[data-count]")) {
    if (node.dataset && node.dataset.count === "projects") continue;
    if (node.getAttribute && node.getAttribute("data-count") === "projects") continue;
    node.textContent = "";
  }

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

  const [exchanges, observations, findings, rules, assets, repos, audit] = await Promise.all([
    api(projectPath("exchanges", pid)).catch(() => null),
    api(projectPath("observations", pid)).catch(() => null),
    api(projectPath("findings", pid)).catch(() => null),
    api(projectPath("rules", pid)).catch(() => null),
    api(projectPath("assets", pid)).catch(() => null),
    api(projectPath("repos", pid)).catch(() => null),
    api(projectPath("audit", pid)).catch(() => null),
  ]);
  if (isStale()) return;

  if (exchanges) set("traffic", exchanges.length >= 500 ? "500+" : String(exchanges.length));
  if (observations) set("observations", String(observations.length));
  if (findings) set("findings", String(findings.length));
  if (rules) set("rules", String(rules.length));
  if (assets) set("assets", String(assets.length));
  if (repos) set("repos", repos.length ? String(repos.length) : "");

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
  if (typeof state.viewCleanup === "function") {
    try { state.viewCleanup(); } catch (_) { /* ignore cleanup errors */ }
    state.viewCleanup = null;
  }
  const seq = ++state.renderSeq;
  const pid = state.pid;
  const cleanups = [];
  const ctx = {
    pid,
    isStale: () => state.pid !== pid || state.renderSeq !== seq,
    onCleanup: (fn) => { if (typeof fn === "function") cleanups.push(fn); },
  };
  state.viewCleanup = () => {
    while (cleanups.length) {
      const fn = cleanups.pop();
      try { fn(); } catch (_) { /* ignore */ }
    }
  };
  const root = document.getElementById("view");
  for (const link of document.querySelectorAll(".side a")) {
    if (link.dataset.view === state.view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  root.replaceChildren();
  show("");
  if (!pid) {
    renderEmptyWorkspace(root);
    updateMeta();
    refreshCounts();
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
  setupProjectSwitcher();
  state.recent = loadRecentProjects();
  document.getElementById("new-project").addEventListener("click", () => createProject("pentest"));
  try {
    state.projects = await api("/api/projects");
  } catch (e) {
    show(e.message, true);
    return;
  }
  state.pid = chooseInitialProject(state.projects);
  if (state.pid) recordProjectVisit(state.pid);
  updateProjectPicker();
  const fromHash = () => {
    if (state.ignoreHash && location.hash === state.ignoreHash) {
      state.ignoreHash = null;
      return;
    }
    state.ignoreHash = null;
    closeProjectMenu();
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
