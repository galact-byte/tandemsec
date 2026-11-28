"use strict";

// Everything shown here comes from target traffic or tool output and is
// untrusted. The page therefore builds the DOM with textContent only and
// never assigns HTML strings.

const FINDING_STATUSES = [
  "triage", "pending_review", "confirmed", "false_positive", "not_applicable",
  "insufficient_evidence", "fixed", "pending_retest",
];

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

function scopeTag(inScope) {
  if (inScope === true) return el("span", { class: "tag in", text: "in scope" });
  if (inScope === false) return el("span", { class: "tag out", text: "out of scope" });
  return el("span", { class: "tag", text: "unchecked" });
}

function severityTag(severity) {
  return severity ? el("span", { class: `tag ${severity}`, text: severity }) : "";
}

function originText(origin, trusted) {
  return trusted === false ? `${origin} (untrusted)` : origin;
}

function table(columns, rows, onSelect) {
  if (rows.length === 0) return el("div", { class: "table-wrap" }, el("div", { class: "empty", text: "Nothing here yet." }));
  const head = el("tr", {}, columns.map((c) => el("th", { scope: "col", text: c.label })));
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
  return el("div", { class: "table-wrap" }, el("table", {}, el("thead", {}, head), body));
}

function kv(pairs) {
  return el("dl", { class: "kv" }, pairs.filter(([, v]) => v !== null && v !== undefined && v !== "")
    .map(([k, v]) => [el("dt", { text: k }), el("dd", {}, v)]));
}

function headersBlock(headers) {
  if (!headers || headers.length === 0) return el("p", { class: "muted", text: "(no headers)" });
  return el("pre", { text: headers.map(([name, value]) => `${name}: ${value}`).join("\n") });
}

function bodyBlock(body) {
  if (!body || body.size === 0) return el("p", { class: "muted", text: "(no body)" });
  if (body.missing) return el("p", { class: "muted", text: `[body of ${body.size} bytes not stored]` });
  if (body.binary || body.text === null) return el("p", { class: "muted", text: `[binary body, ${body.size} bytes]` });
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
  choice.replaceChildren(...(choices || []).map((c) => el("option", { value: c, text: c })));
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

const views = {
  async traffic(root) {
    const search = el("input", { type: "search", placeholder: "URL contains", "aria-label": "Filter by URL" });
    const scope = el("select", { "aria-label": "Scope filter" },
      el("option", { value: "", text: "All traffic" }),
      el("option", { value: "true", text: "In scope" }),
      el("option", { value: "false", text: "Out of scope" }));
    const count = el("span", { class: "muted" });
    const list = el("div");
    const detail = el("div", { class: "detail" });
    root.append(el("h1", { text: "Traffic" }),
      el("div", { class: "toolbar" }, search, scope, count),
      el("div", { class: "split" }, list, detail));

    const load = async () => {
      const query = new URLSearchParams();
      if (search.value) query.set("url", search.value);
      if (scope.value) query.set("in_scope", scope.value);
      const rows = await api(projectPath(`exchanges?${query}`));
      count.textContent = rows.length >= 500 ? "Showing the latest 500" : `${rows.length} exchanges`;
      list.replaceChildren(table([
        { label: "Time", cls: "num", cell: (r) => time(r.started_at) },
        { label: "Method", cls: "mono", cell: (r) => r.method },
        { label: "URL", cls: "url", cell: (r) => r.url },
        { label: "Status", cls: "num", cell: (r) => r.error ? el("span", { class: "tag warn", text: "error" }) : (r.status ?? "") },
        { label: "Scope", cell: (r) => scopeTag(r.in_scope) },
      ], rows, (r) => exchangeDetail(detail, r.id, load)));
      detail.replaceChildren();
    };
    let timer = null;
    search.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => load().catch((e) => show(e.message, true)), 250); });
    scope.addEventListener("change", () => load().catch((e) => show(e.message, true)));
    await load();
  },

  async observations(root) {
    const all = el("input", { type: "checkbox", id: "obs-all" });
    const promote = el("button", { class: "primary", type: "button", disabled: true, text: "Promote selected to finding" });
    const list = el("div");
    const detail = el("div", { class: "detail" });
    const picked = new Set();
    root.append(el("h1", { text: "Observations" }),
      el("p", { class: "muted", text: "Leads from tools and the copilot. Only you can turn them into findings." }),
      el("div", { class: "toolbar" }, promote, el("label", {}, all, " Show handled ones too")),
      el("div", { class: "split" }, list, detail));

    const load = async () => {
      picked.clear();
      promote.disabled = true;
      const rows = await api(projectPath(`observations${all.checked ? "?all=true" : ""}`));
      list.replaceChildren(table([
        { label: "", cls: "pick", cell: (r) => r.status !== "new" ? "" : el("input", {
          type: "checkbox", "aria-label": `Select ${r.title}`,
          onchange: (e) => { if (e.target.checked) picked.add(r.id); else picked.delete(r.id); promote.disabled = picked.size === 0; },
        }) },
        { label: "Title", cell: (r) => r.title },
        { label: "Severity", cell: (r) => severityTag(r.severity) },
        { label: "Status", cell: (r) => r.status },
        { label: "Source", cell: (r) => originText(r.origin, r.trusted) },
      ], rows, (r) => observationDetail(detail, r, load)));
      detail.replaceChildren();
    };
    promote.addEventListener("click", async () => {
      const answer = await ask({ title: "Promote to finding", text: `${picked.size} observation(s) will become one finding.` });
      if (!answer) return;
      try {
        await api(projectPath("observations/promote"), { ids: [...picked], reason: answer.reason });
        show("Promoted. The new finding is under Findings.");
        await load();
      } catch (e) { show(e.message, true); }
    });
    all.addEventListener("change", () => load().catch((e) => show(e.message, true)));
    await load();
  },

  async findings(root) {
    const list = el("div");
    const detail = el("div", { class: "detail" });
    root.append(el("h1", { text: "Findings" }), el("div", { class: "split" }, list, detail));
    const load = async () => {
      const rows = await api(projectPath("findings"));
      list.replaceChildren(table([
        { label: "Title", cell: (r) => r.title },
        { label: "Severity", cell: (r) => severityTag(r.severity) },
        { label: "Status", cell: (r) => r.status },
        { label: "Updated", cls: "num", cell: (r) => time(r.updated_at) },
      ], rows, (r) => findingDetail(detail, r.id, load)));
      detail.replaceChildren();
    };
    await load();
  },

  async rules(root) {
    const rows = await api(projectPath("rules"));
    root.append(el("h1", { text: "Scope rules" }),
      el("p", { class: "muted", text: "Read-only here. Change rules with `tandemsec rule`." }),
      table([
        { label: "Effect", cell: (r) => el("span", { class: `tag ${r.effect === "deny" ? "out" : "in"}`, text: r.effect }) },
        { label: "Kind", cell: (r) => r.target_kind },
        { label: "Target", cls: "mono", cell: (r) => r.target },
        { label: "Operations", cell: (r) => r.operations },
        { label: "Window", cls: "num", cell: (r) => r.window_start || r.window_end ? `${time(r.window_start)} – ${time(r.window_end)}` : "any time" },
        { label: "Rate", cls: "num", cell: (r) => r.rate_limit_rps ? `${r.rate_limit_rps}/s` : "" },
        { label: "Status", cell: (r) => r.status },
      ], rows));
  },

  async assets(root) {
    const rows = await api(projectPath("assets"));
    root.append(el("h1", { text: "Assets" }), table([
      { label: "Kind", cell: (r) => r.kind },
      { label: "Value", cls: "mono", cell: (r) => r.value },
      { label: "Status", cell: (r) => r.status },
      { label: "Source", cell: (r) => originText(r.origin, r.trusted) },
    ], rows));
  },

  async audit(root) {
    const result = await api(projectPath("audit"));
    let summary;
    if (result.status === "intact") {
      summary = el("p", {}, el("span", { class: "tag in", text: "intact" }),
        ` ${result.entries} entries verified`, result.uncommitted ? `, ${result.uncommitted} written after the last anchor` : "");
    } else if (result.status === "broken") {
      summary = el("p", {}, el("span", { class: "tag out", text: "broken" }), ` at line ${result.line}: ${result.reason}`);
    } else {
      summary = el("p", {}, el("span", { class: "tag out", text: "truncated" }),
        ` anchored ${result.anchored} bytes, found ${result.found}`);
    }
    root.append(el("h1", { text: "Audit log" }), summary,
      el("p", { class: "muted", text: "Run `tandemsec audit -p <project>` for the same check on the command line." }));
  },
};

async function exchangeDetail(box, id, reload) {
  box.replaceChildren(el("p", { class: "muted", text: "Loading…" }));
  try {
    const e = await api(projectPath(`exchanges/${encodeURIComponent(id)}`));
    const replay = el("button", { type: "button", class: "primary", text: "Replay" });
    replay.addEventListener("click", async () => {
      replay.disabled = true;
      try {
        const r = await api(projectPath(`exchanges/${encodeURIComponent(id)}/replay`), {});
        show(r.error ? `Replay failed: ${r.error}` : `Replayed, status ${r.status}.`, Boolean(r.error));
        await reload();
      } catch (err) {
        show(err.message, true);
      } finally {
        replay.disabled = false;
      }
    });
    box.replaceChildren(
      el("div", { class: "toolbar" }, replay, el("span", { class: "muted", text: "Sent again only if the scope rules allow it." })),
      kv([
        ["Request", `${e.method} ${e.url}`],
        ["Status", e.status ?? ""],
        ["Error", e.error],
        ["Scope", scopeTag(e.in_scope)],
        ["Started", time(e.started_at)],
        ["Duration", e.duration_ms === null ? "" : `${e.duration_ms} ms`],
        ["Source", `${e.source} / ${e.origin}`],
        ["Note", e.origin_detail],
      ]),
      el("h2", { text: "Request headers" }), headersBlock(e.request_headers),
      el("h2", { text: "Request body" }), bodyBlock(e.request_body),
      el("h2", { text: "Response headers" }), headersBlock(e.response_headers),
      el("h2", { text: "Response body" }), bodyBlock(e.response_body));
  } catch (err) {
    box.replaceChildren(el("p", { class: "muted", text: err.message }));
  }
}

function locationPairs(l) {
  if (!l) return [];
  if (l.kind === "code") {
    const line = l.start_line ? `:${l.start_line}` : "";
    return [["File", `${l.file_path}${line}`], ["Repository", l.repository_id]];
  }
  return [["URL", l.url], ["Method", l.method], ["Parameter", l.parameter]];
}

// Source lines of a code location, read from the local snapshot by the server.
function sourceBlock(source) {
  if (!source) return [];
  if (source.error) return [el("h2", { text: "Source" }), el("p", { class: "muted", text: `Source unavailable: ${source.error}` })];
  const head = `${source.file_path}:${source.start_line}-${source.end_line}`
    + (source.symbol ? ` (${source.symbol})` : "") + (source.truncated ? " [truncated]" : "");
  const lines = source.text.split("\n").map((t, i) => `${String(source.start_line + i).padStart(4)} | ${t}`);
  return [el("h2", { text: "Source" }), el("p", { class: "mono", text: head }), el("pre", { text: lines.join("\n") })];
}

function observationDetail(box, o, reload) {
  const actions = el("div", { class: "toolbar" });
  if (o.status === "new") {
    const dismiss = el("button", { type: "button", text: "Dismiss" });
    dismiss.addEventListener("click", async () => {
      const answer = await ask({ title: "Dismiss observation", text: o.title });
      if (!answer) return;
      try {
        await api(projectPath(`observations/${encodeURIComponent(o.id)}/dismiss`), { reason: answer.reason });
        show("Dismissed.");
        await reload();
      } catch (e) { show(e.message, true); }
    });
    actions.append(dismiss);
  }
  box.replaceChildren(actions, kv([
    ["Title", o.title],
    ["Class", o.vuln_class],
    ["Severity", severityTag(o.severity)],
    ["Confidence", o.confidence],
    ["Status", o.status],
    ["Source", originText(o.origin, o.trusted)],
    ...locationPairs(o.location),
    ["Created", time(o.created_at)],
  ]), ...(o.detail ? [el("h2", { text: "Detail" }), el("pre", { text: o.detail })] : []));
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
  box.replaceChildren(el("p", { class: "muted", text: "Loading…" }));
  try {
    const f = await api(projectPath(`findings/${encodeURIComponent(id)}`));
    const change = el("button", { type: "button", class: "primary", text: "Change status" });
    change.addEventListener("click", async () => {
      const answer = await ask({ title: "Change finding status", text: f.title, choices: FINDING_STATUSES, initial: f.status });
      if (!answer) return;
      try {
        await api(projectPath(`findings/${encodeURIComponent(id)}/status`), { status: answer.choice, reason: answer.reason });
        show(`Status set to ${answer.choice}.`);
        await reload();
      } catch (e) { show(e.message, true); }
    });
    box.replaceChildren(
      el("div", { class: "toolbar" }, change),
      kv([
        ["Title", f.title],
        ["Class", f.vuln_class],
        ["Severity", severityTag(f.severity)],
        ["Status", f.status],
        ["Source", originText(f.origin, f.trusted)],
        ...locationPairs(f.location),
        ["Updated", time(f.updated_at)],
      ]),
      ...sourceBlock(f.source),
      ...(f.description ? [el("h2", { text: "Description" }), el("pre", { text: f.description })] : []),
      ...(f.remediation ? [el("h2", { text: "Remediation" }), el("pre", { text: f.remediation })] : []),
      el("h2", { text: `Evidence (${f.evidence.length})` }),
      f.evidence.length === 0 ? el("p", { class: "muted", text: "No evidence attached." })
        : el("ul", {}, f.evidence.map((ev) => el("li", {}, `${ev.kind}: ${ev.caption || ev.http_exchange_id || ev.id}`))));
  } catch (err) {
    box.replaceChildren(el("p", { class: "muted", text: err.message }));
  }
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
    root.append(el("div", { class: "empty", text: "No projects yet. Create one with `tandemsec project new`." }));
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
  document.getElementById("project-meta").textContent = p
    ? `${p.scenario} · outbound ${p.outbound_level} · ${p.status}`
    : "";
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
  pick.addEventListener("change", () => { state.pid = pick.value; updateMeta(); render(); });
  const fromHash = () => {
    const name = location.hash.slice(1);
    state.view = Object.hasOwn(views, name) ? name : "traffic";
    render();
  };
  window.addEventListener("hashchange", fromHash);
  updateMeta();
  fromHash();
}

start();
