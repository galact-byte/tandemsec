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

function originText(origin, trusted) {
  return trusted === false ? `${label(origin)}（不可信）` : label(origin);
}

function table(columns, rows, onSelect, paneClass = "pane list") {
  if (rows.length === 0) return el("div", { class: paneClass }, el("div", { class: "empty", text: "暂无数据。" }));
  const head = el("tr", {}, columns.map((c) => el("th", { scope: "col", class: c.cls ? c.cls.split(" ").filter((k) => k.startsWith("hide")).join(" ") || null : null, text: c.label })));
  const body = el("tbody");
  for (const row of rows) {
    const tr = el("tr", { class: onSelect ? null : "static" },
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

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

function severityCards(rows) {
  return el("div", { class: "cards" }, SEVERITIES.map((s) => {
    const n = rows.filter((r) => r.severity === s).length;
    return el("div", { class: `card ${n ? s : "zero"}` }, el("div", { class: "l", text: label(s) }), el("div", { class: "n", text: String(n) }));
  }));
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
    const detail = detailPane("选择一条请求，查看请求头与正文。");
    root.append(heading("流量", "代理抓到的请求、HAR 导入的记录，以及工具和 AI 助手发出的请求。", search, scope, count),
      el("div", { class: "split" }, list, detail));

    const load = async (keep) => {
      const query = new URLSearchParams();
      if (search.value) query.set("url", search.value);
      if (scope.value) query.set("in_scope", scope.value);
      const rows = await api(projectPath(`exchanges?${query}`));
      count.textContent = rows.length >= 500 ? "仅显示最近 500 条" : `共 ${rows.length} 条`;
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
    let list = el("div", { class: "pane list" });
    const detail = detailPane("选择一条观察结果进行查看。");
    const picked = new Set();
    root.append(heading("观察结果", "来自工具和 AI 助手的线索，只有人工才能把它们转为发现。",
      el("label", {}, all, " 显示已处理的"), promote),
    el("div", { class: "split" }, list, detail));

    const load = async () => {
      picked.clear();
      promote.disabled = true;
      const rows = await api(projectPath(`observations${all.checked ? "?all=true" : ""}`));
      list.replaceWith(list = table([
        { label: "", cls: "pick", cell: (r) => r.status !== "new" ? "" : el("input", {
          type: "checkbox", "aria-label": `选择：${r.title}`,
          onchange: (e) => { if (e.target.checked) picked.add(r.id); else picked.delete(r.id); promote.disabled = picked.size === 0; },
        }) },
        { label: "标题", cls: "title", cell: (r) => el("span", { class: "clamp", title: r.title, text: r.title }) },
        { label: "严重程度", cls: "tight", cell: (r) => severityTag(r.severity) },
        { label: "状态", cls: "tight", cell: (r) => statusTag(r.status) },
        { label: "来源", cls: "tight hide-sm", cell: (r) => originText(r.origin, r.trusted) },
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
      cards.replaceWith(cards = severityCards(rows));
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
    root.append(heading("授权范围", "每个主动请求都会先按这些规则判定。此处只读，修改请用命令行 tandemsec rule。"),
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
    root.append(heading("资产", "本项目已知的主机、URL 和代码仓库。"), table([
      { label: "类型", cls: "tight", cell: (r) => label(r.kind) },
      { label: "值", cls: "mono", cell: (r) => r.value },
      { label: "状态", cls: "tight", cell: (r) => statusTag(r.status) },
      { label: "来源", cls: "tight", cell: (r) => originText(r.origin, r.trusted) },
    ], rows, null, "pane fill"));
  },

  async audit(root) {
    const result = await api(projectPath("audit"));
    let summary;
    if (result.status === "intact") {
      summary = el("p", {}, el("span", { class: "tag in", text: "完整" }),
        ` 已校验 ${result.entries} 条`, result.uncommitted ? `，另有 ${result.uncommitted} 条写于最后一个锚点之后` : "");
    } else if (result.status === "broken") {
      summary = el("p", {}, el("span", { class: "tag out", text: "已损坏" }), ` 第 ${result.line} 行：${result.reason}`);
    } else {
      summary = el("p", {}, el("span", { class: "tag out", text: "被截断" }),
        ` 锚点记录 ${result.anchored} 字节，实际 ${result.found} 字节`);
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
        ["来源", `${label(e.source)} / ${label(e.origin)}`],
        ["备注", e.origin_detail],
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
    ["来源", originText(o.origin, o.trusted)],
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
        ["来源", originText(f.origin, f.trusted)],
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
  const pill = (label, value) => el("span", { class: "pill" }, `${label} `, el("b", { text: value }));
  document.getElementById("project-meta").replaceChildren(...(p
    ? [pill("场景", label(p.scenario)), pill("外发", label(p.outbound_level)), pill("状态", label(p.status))]
    : []));
}

async function start() {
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
