"use strict";

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_JS_PATH = path.join(__dirname, "app.js");
const APP_SOURCE = fs.readFileSync(APP_JS_PATH, "utf8");

class FakeClassList {
  constructor(owner) {
    this.owner = owner;
    this.set = new Set();
  }
  _syncFromClassName(str) {
    this.set = new Set(String(str || "").split(/\s+/).filter(Boolean));
  }
  _syncToClassName() {
    this.owner._className = [...this.set].join(" ");
  }
  add(...names) {
    for (const n of names) if (n) this.set.add(n);
    this._syncToClassName();
  }
  remove(...names) {
    for (const n of names) this.set.delete(n);
    this._syncToClassName();
  }
  contains(name) {
    return this.set.has(name);
  }
  toggle(name, force) {
    if (force === undefined) {
      if (this.set.has(name)) this.set.delete(name);
      else this.set.add(name);
    } else if (force) {
      this.set.add(name);
    } else {
      this.set.delete(name);
    }
    this._syncToClassName();
    return this.set.has(name);
  }
}

class FakeNode {
  constructor(tag = "div") {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attrs = {};
    this.dataset = {};
    this.style = {
      setProperty(k, v) { this[k] = v; },
      getPropertyValue(k) { return this[k] || ""; },
      removeProperty(k) { delete this[k]; },
    };
    this._className = "";
    this.classList = new FakeClassList(this);
    this.listeners = new Map();
    this._text = "";
    this.value = "";
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
    this.indeterminate = false;
    this.tabIndex = -1;
    this.files = [];
    this.open = false;
  }

  get className() {
    return this._className;
  }
  set className(val) {
    this._className = String(val || "");
    this.classList._syncFromClassName(this._className);
  }

  get id() {
    return this.attrs.id || "";
  }
  set id(val) {
    this.attrs.id = String(val);
  }

  get isConnected() {
    let cur = this;
    while (cur) {
      if (cur._isRoot) return true;
      cur = cur.parentNode;
    }
    return false;
  }

  get firstChild() {
    return this.children[0] || null;
  }
  get lastChild() {
    return this.children[this.children.length - 1] || null;
  }

  append(...nodes) {
    for (const raw of nodes) {
      if (raw === null || raw === undefined) continue;
      const child = raw instanceof FakeNode ? raw : createText(raw);
      child.parentNode = this;
      this.children.push(child);
    }
  }

  replaceChildren(...nodes) {
    for (const c of this.children) c.parentNode = null;
    this.children = [];
    this._text = "";
    this.append(...nodes);
  }

  replaceWith(other) {
    if (!this.parentNode) return;
    const idx = this.parentNode.children.indexOf(this);
    if (idx >= 0) {
      other.parentNode = this.parentNode;
      this.parentNode.children[idx] = other;
      this.parentNode = null;
    }
  }

  remove() {
    if (!this.parentNode) return;
    const idx = this.parentNode.children.indexOf(this);
    if (idx >= 0) this.parentNode.children.splice(idx, 1);
    this.parentNode = null;
  }

  setAttribute(key, value) {
    const str = String(value);
    this.attrs[key] = str;
    if (key === "class") this.className = str;
    if (key.startsWith("data-")) {
      const camel = key.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      this.dataset[camel] = str;
    }
  }

  getAttribute(key) {
    return Object.hasOwn(this.attrs, key) ? this.attrs[key] : null;
  }

  removeAttribute(key) {
    delete this.attrs[key];
  }

  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }

  removeEventListener(type, fn) {
    const list = this.listeners.get(type);
    if (!list) return;
    const idx = list.indexOf(fn);
    if (idx >= 0) list.splice(idx, 1);
  }

  dispatchEvent(type, event = {}) {
    const ev = {
      target: this,
      preventDefault() {},
      ...event,
    };
    for (const fn of [...(this.listeners.get(type) || [])]) {
      fn(ev);
    }
  }

  click() {
    if (this.disabled) return;
    this.dispatchEvent("click", { target: this });
  }

  closest(selector) {
    const tags = selector.split(",").map((s) => s.trim().toUpperCase());
    let cur = this;
    while (cur) {
      if (tags.includes(cur.tagName)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }

  focus() {}
  showModal() { this.open = true; }
  close() { this.open = false; this.dispatchEvent("close"); }

  set textContent(value) {
    for (const c of this.children) c.parentNode = null;
    this.children = [];
    this._text = String(value ?? "");
  }

  get textContent() {
    if (this.children.length === 0) return this._text;
    return this._text + this.children.map((c) => c.textContent).join("");
  }

  _matches(selector) {
    const sel = selector.trim();
    if (sel.includes(" ")) {
      const parts = sel.split(/\s+/);
      if (!this._matches(parts[parts.length - 1])) return false;
      let cur = this.parentNode;
      for (let i = parts.length - 2; i >= 0; i--) {
        while (cur && !cur._matches(parts[i])) cur = cur.parentNode;
        if (!cur) return false;
        cur = cur.parentNode;
      }
      return true;
    }
    if (sel.startsWith("#")) return this.id === sel.slice(1);
    if (sel.startsWith(".")) {
      return sel.slice(1).split(".").every((c) => this.classList.contains(c));
    }
    const attrEq = sel.match(/^\[([^=\]]+)="([^"]*)"\]$/);
    if (attrEq) return this.getAttribute(attrEq[1]) === attrEq[2];
    const attrHas = sel.match(/^\[([^=\]]+)\]$/);
    if (attrHas) return Object.hasOwn(this.attrs, attrHas[1]);
    const tagAttr = sel.match(/^([a-zA-Z0-9_-]+)\[([^=\]]+)="([^"]*)"\]$/);
    if (tagAttr) {
      return this.tagName === tagAttr[1].toUpperCase() && this.getAttribute(tagAttr[2]) === tagAttr[3];
    }
    return this.tagName === sel.toUpperCase();
  }

  querySelectorAll(selector) {
    const results = [];
    const walk = (node) => {
      for (const c of node.children) {
        if (c._matches(selector)) results.push(c);
        walk(c);
      }
    };
    walk(this);
    return results;
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
}

function createText(text) {
  const n = new FakeNode("#text");
  n._text = String(text ?? "");
  return n;
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flushMicrotasks(rounds = 8) {
  for (let i = 0; i < rounds; i++) {
    await new Promise((r) => setImmediate(r));
  }
}

function createHarness(fetchImpl) {
  const rootDoc = new FakeNode("html");
  rootDoc._isRoot = true;
  const body = new FakeNode("body");
  rootDoc.append(body);

  const byId = new Map();
  const make = (tag, id, cls, attrs = {}) => {
    const node = new FakeNode(tag);
    if (id) {
      node.setAttribute("id", id);
      byId.set(id, node);
    }
    if (cls) node.className = cls;
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    body.append(node);
    return node;
  };

  // Sidebar links & count badges
  const side = make("aside", null, "side");
  const countBadges = {};
  for (const view of ["overview", "traffic", "observations", "findings", "rules", "assets", "audit"]) {
    const a = new FakeNode("a");
    a.setAttribute("data-view", view);
    if (["traffic", "observations", "findings", "rules", "assets"].includes(view)) {
      const span = new FakeNode("span");
      span.className = "count";
      span.setAttribute("data-count", view);
      a.append(span);
      countBadges[view] = span;
    }
    side.append(a);
  }

  make("select", "project");
  make("div", "project-meta", "meta");
  make("button", "theme");
  make("button", "side-toggle");
  const statusEl = make("div", "status", "status");
  const viewEl = make("section", "view");
  const sbPolicy = make("span", "sb-policy", "sb-item");
  const sbOutbound = make("span", "sb-outbound", "sb-item");
  const sbOrigins = make("span", "sb-origins", "sb-item");
  const sbAudit = make("span", "sb-audit", "sb-item");

  // Ask dialog elements
  make("dialog", "ask");
  make("form", "ask-form");
  make("h2", "ask-title");
  make("p", "ask-text");
  make("textarea", "ask-reason");
  make("label", "ask-choice-label");
  make("select", "ask-choice");
  make("button", "ask-cancel");

  const document = {
    documentElement: rootDoc,
    body,
    getElementById: (id) => byId.get(id) || null,
    querySelectorAll: (sel) => rootDoc.querySelectorAll(sel),
    querySelector: (sel) => rootDoc.querySelector(sel),
    createElement: (tag) => new FakeNode(tag),
    createElementNS: (_, tag) => new FakeNode(tag),
    createTextNode: (text) => createText(text),
  };

  const windowObj = {
    addEventListener() {},
  };

  const locationObj = { hash: "#overview" };

  const context = vm.createContext({
    Node: FakeNode,
    document,
    window: windowObj,
    location: locationObj,
    URL,
    URLSearchParams,
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    navigator: { clipboard: { writeText: async () => {} } },
    fetch: fetchImpl,
    setTimeout,
    clearTimeout,
    console,
  });

  const stripped = APP_SOURCE.replace(/\nstart\(\);\s*$/, "\n");
  vm.runInContext(stripped, context, { filename: APP_JS_PATH });

  return {
    context,
    viewEl,
    statusEl,
    sbPolicy,
    sbOutbound,
    sbOrigins,
    sbAudit,
    countBadges,
    locationObj,
    run: (code) => vm.runInContext(code, context),
  };
}

function okJson(data) {
  return { ok: true, status: 200, json: async () => data };
}

function errJson(status, error) {
  return { ok: false, status, json: async () => ({ error }) };
}

// =========================================================================
// FE-01: Audit status & bottom status bar isolation / stale-response safety
// =========================================================================

test("FE-01a: switching to project with failing audit clears previous project's green INTACT status", async () => {
  const fixtures = {
    projA: {
      exchanges: [{ id: "e1", method: "GET", url: "https://a.example/", status: 200, in_scope: true, origin: "human" }],
      observations: [],
      findings: [],
      rules: [{ id: "r1", status: "active", effect: "allow", target: "a.example", target_kind: "domain", operations: "passive" }],
      assets: [],
      audit: { status: "intact", entries: 12 },
    },
    projB: {
      exchanges: [],
      observations: [],
      findings: [],
      rules: [],
      assets: [],
      // audit missing -> 500
    },
  };

  const h = createHarness(async (url) => {
    const [, pid, ep] = url.match(/^\/api\/projects\/([^/]+)\/([^?]+)/);
    const val = fixtures[pid]?.[ep];
    if (val === undefined) return errJson(500, "audit read failed");
    return okJson(val);
  });

  h.run('state.projects = [{ id: "projA", name: "A", status: "active", scenario: "pentest", outbound_level: "strict" }, { id: "projB", name: "B", status: "active", scenario: "pentest", outbound_level: "strict" }];');
  h.run('state.pid = "projA"; state.view = "overview";');
  await h.run("Promise.all([render(), refreshCounts()])");

  assert.match(h.sbAudit.textContent, /INTACT \(12\)/);
  assert.equal(h.sbAudit.classList.contains("sb-warn"), false);

  h.run('state.pid = "projB";');
  await h.run("Promise.all([render(), refreshCounts()])");

  assert.doesNotMatch(h.sbAudit.textContent, /INTACT|12/);
  assert.equal(h.sbAudit.classList.contains("sb-warn"), true, "failed audit must not stay in green intact style");
  assert.doesNotMatch(h.viewEl.textContent, /INTACT|12/);
});

test("FE-01b: same-project audit refresh failure clears green status and recovers on later success", async () => {
  let auditResp = okJson({ status: "intact", entries: 12 });
  const h = createHarness(async (url) => {
    const [, , ep] = url.match(/^\/api\/projects\/([^/]+)\/([^?]+)/);
    if (ep === "audit") return auditResp;
    return okJson([]);
  });

  h.run('state.pid = "projA";');
  await h.run("refreshCounts()");
  assert.match(h.sbAudit.textContent, /INTACT \(12\)/);
  assert.equal(h.sbAudit.classList.contains("sb-warn"), false);

  auditResp = errJson(500, "io error");
  await h.run("refreshCounts()");
  assert.doesNotMatch(h.sbAudit.textContent, /INTACT|12/);
  assert.equal(h.sbAudit.classList.contains("sb-warn"), true);

  auditResp = okJson({ status: "intact", entries: 15 });
  await h.run("refreshCounts()");
  assert.match(h.sbAudit.textContent, /INTACT \(15\)/);
  assert.equal(h.sbAudit.classList.contains("sb-warn"), false);
  assert.equal(h.sbAudit.classList.contains("sb-muted"), false);
});

test("FE-01c: pending refresh resets old audit status immediately and stale responses cannot overwrite current project", async () => {
  const gates = { projA_audit: deferred(), projA_overview: deferred() };
  let slowA = false;

  const h = createHarness(async (url) => {
    const [, pid, ep] = url.match(/^\/api\/projects\/([^/]+)\/([^?]+)/);
    if (pid === "projA" && slowA && ep === "audit") {
      return gates.projA_audit.promise;
    }
    if (pid === "projA" && slowA && ep === "exchanges") {
      return gates.projA_overview.promise;
    }
    if (pid === "projA") {
      if (ep === "audit") return okJson({ status: "intact", entries: 12 });
      if (ep === "rules") return okJson([{ status: "active", effect: "allow" }]);
      return okJson([]);
    }
    if (pid === "projB") {
      if (ep === "audit") return errJson(500, "boom");
      if (ep === "rules") return errJson(500, "rules boom");
      if (ep === "exchanges") return errJson(500, "ex boom");
      return okJson([]);
    }
    return okJson([]);
  });

  // First load projA successfully
  h.run('state.pid = "projA"; state.view = "overview";');
  await h.run("Promise.all([render(), refreshCounts()])");
  assert.match(h.sbAudit.textContent, /INTACT \(12\)/);

  // Start slow projA refresh + render, verify immediate reset before awaiting
  slowA = true;
  const pSlowCounts = h.run("refreshCounts()");
  const pSlowRender = h.run("render()");
  assert.doesNotMatch(h.sbAudit.textContent, /INTACT \(12\)/, "starting refresh must clear previous INTACT immediately");

  // Switch to projB while projA is still in-flight
  h.run('state.pid = "projB";');
  await h.run("Promise.all([render(), refreshCounts()])");

  assert.doesNotMatch(h.sbAudit.textContent, /INTACT|12/);
  assert.equal(h.sbAudit.classList.contains("sb-warn"), true);
  assert.doesNotMatch(h.sbPolicy.textContent, /ALLOW 1/);
  assert.equal(h.sbPolicy.classList.contains("sb-warn"), true);
  assert.equal(h.sbOrigins.classList.contains("sb-warn"), true);

  // Now resolve the stale projA requests
  gates.projA_audit.resolve(okJson({ status: "intact", entries: 99 }));
  gates.projA_overview.resolve(okJson([{ id: "stale", method: "GET", url: "https://stale-a.example/leak", status: 200, in_scope: true, origin: "human" }]));
  await Promise.all([pSlowCounts, pSlowRender]);
  await flushMicrotasks();

  assert.doesNotMatch(h.sbAudit.textContent, /INTACT|99/);
  assert.equal(h.sbAudit.classList.contains("sb-warn"), true);
  assert.doesNotMatch(h.viewEl.textContent, /stale-a\.example/);
});

test("FE-01d: same-project out-of-order refreshCounts cannot let an older success overwrite a newer failure", async () => {
  const firstAudit = deferred();
  let callCount = 0;

  const h = createHarness(async (url) => {
    const [, , ep] = url.match(/^\/api\/projects\/([^/]+)\/([^?]+)/);
    if (ep === "audit") {
      callCount += 1;
      if (callCount === 1) return firstAudit.promise;
      return errJson(500, "second failed");
    }
    return okJson([]);
  });

  h.run('state.pid = "projA";');
  const p1 = h.run("refreshCounts()");
  const p2 = h.run("refreshCounts()");
  await p2;
  assert.equal(h.sbAudit.classList.contains("sb-warn"), true);

  firstAudit.resolve(okJson({ status: "intact", entries: 77 }));
  await p1;
  await flushMicrotasks();

  assert.doesNotMatch(h.sbAudit.textContent, /INTACT|77/);
  assert.equal(h.sbAudit.classList.contains("sb-warn"), true);
});

// =========================================================================
// FE-02: Overview fetch failures must not masquerade as zero data & support retry
// =========================================================================

for (const failingEp of ["exchanges", "observations", "findings", "rules"]) {
  test(`FE-02: overview distinguishes ${failingEp} failure from empty data, allows retry, and keeps healthy modules working`, async () => {
    let shouldFail = true;
    const sample = {
      exchanges: [{ id: "e1", method: "GET", url: "https://target.test/api/users", status: 200, in_scope: true, origin: "human" }],
      observations: [{ id: "o1", title: "SQLi cue", severity: "high", status: "new", origin: "tool", origin_detail: "nuclei", location: { kind: "http", url: "https://target.test/api/users", method: "GET" } }],
      findings: [{ id: "f1", title: "Confirmed SQLi", severity: "high", status: "confirmed", origin: "human", location: { kind: "http", url: "https://target.test/api/users", method: "GET" }, updated_at: 1700000000000 }],
      rules: [{ id: "r1", status: "active", effect: "allow", target: "target.test", target_kind: "domain", operations: "passive,active_scan" }],
      assets: [],
      audit: { status: "intact", entries: 5 },
    };

    const h = createHarness(async (url) => {
      const [, , ep] = url.match(/^\/api\/projects\/([^/]+)\/([^?]+)/);
      if (ep === failingEp && shouldFail) return errJson(500, `${failingEp} unavailable`);
      return okJson(sample[ep]);
    });

    h.run('state.pid = "p1"; state.view = "overview";');
    await h.run("render()");

    const cards = h.viewEl.querySelectorAll(".tm");
    assert.equal(cards.length, 4);
    const valOf = (idx) => cards[idx].querySelector(".tm-v").textContent;
    const clsOf = (idx) => cards[idx].querySelector(".tm-v").className;

    if (failingEp === "exchanges") {
      assert.notEqual(valOf(0).trim(), "0", "failed exchanges must not display 0");
      assert.match(clsOf(0), /\bbad\b/);
      assert.equal(valOf(1).trim(), "1", "healthy observations still shows 1");
      assert.equal(valOf(2).trim(), "1", "healthy findings still shows 1");
    } else if (failingEp === "observations") {
      assert.equal(valOf(0).trim(), "1");
      assert.notEqual(valOf(1).trim(), "0", "failed observations must not display 0");
      assert.match(clsOf(1), /\bbad\b/);
      assert.equal(valOf(2).trim(), "1");
    } else if (failingEp === "findings") {
      assert.equal(valOf(0).trim(), "1");
      assert.equal(valOf(1).trim(), "1");
      assert.notEqual(valOf(2).trim(), "0", "failed findings must not display 0");
      assert.match(clsOf(2), /\bbad\b/);
    } else if (failingEp === "rules") {
      assert.equal(valOf(0).trim(), "1");
      assert.equal(valOf(1).trim(), "1");
      assert.equal(valOf(2).trim(), "1");
      const scopeCard = h.viewEl.querySelectorAll(".icard")[3];
      assert.doesNotMatch(scopeCard.textContent, /尚未配置允许规则/, "failed rules must not say no rules configured");
      assert.match(scopeCard.textContent, /读取失败|不可用/);
    }

    // Status banner reports partial load error
    assert.equal(h.statusEl.classList.contains("error"), true, "status banner should indicate load failure");

    // Clicking the tab of a failing list resource shows error + retry, not empty text
    const tabMap = { observations: 0, exchanges: 1, findings: 2 };
    if (Object.hasOwn(tabMap, failingEp)) {
      const segButtons = h.viewEl.querySelectorAll(".seg button");
      const tab = segButtons[tabMap[failingEp]];
      assert.notEqual(tab.querySelector(".seg-n").textContent.trim(), "0", "failed tab badge must not show 0");
      tab.click();
      const paneList = h.viewEl.querySelector(".sheet .pane.list");
      assert.doesNotMatch(paneList.textContent, /暂无|没有匹配|没有待分诊/);
      assert.match(paneList.textContent, /读取失败|不可用/);
    }

    // Recover endpoint and click a retry button
    shouldFail = false;
    const retryBtn = h.viewEl.querySelectorAll("button").find((b) => /重试/.test(b.textContent));
    assert.ok(retryBtn, `expected a retry button when ${failingEp} fails`);
    retryBtn.click();
    await flushMicrotasks(12);

    const recoveredCards = h.viewEl.querySelectorAll(".tm");
    assert.equal(recoveredCards[0].querySelector(".tm-v").textContent.trim(), "1");
    assert.equal(recoveredCards[1].querySelector(".tm-v").textContent.trim(), "1");
    assert.equal(recoveredCards[2].querySelector(".tm-v").textContent.trim(), "1");
    assert.equal(h.statusEl.textContent.trim(), "", "status error should clear after recovery");
  });
}

// =========================================================================
// FE-03: Reportable findings vs total findings vs active risk distribution
// =========================================================================

test("FE-03a: single false_positive high finding is excluded from reportable count, tab, and risk distribution while remaining viewable in Findings view", async () => {
  const fpFinding = {
    id: "f-fp",
    title: "False positive SSRF",
    severity: "high",
    status: "false_positive",
    origin: "human",
    location: { kind: "http", url: "https://app.test/fetch", method: "POST" },
    updated_at: 1700000000000,
  };

  const h = createHarness(async (url) => {
    const [, , ep] = url.match(/^\/api\/projects\/([^/]+)\/([^?]+)/);
    if (ep === "findings") return okJson([fpFinding]);
    if (ep === "audit") return okJson({ status: "intact", entries: 1 });
    return okJson([]);
  });

  h.run('state.pid = "p1"; state.view = "overview";');
  await h.run("render()");

  const cards = h.viewEl.querySelectorAll(".tm");
  assert.equal(cards[2].querySelector(".tm-v").textContent.trim(), "0", "reportable findings count must be 0 for false_positive");
  assert.match(cards[2].querySelector(".tm-s").textContent, /共 1 条/);

  const findingsTab = h.viewEl.querySelectorAll(".seg button")[2];
  assert.equal(findingsTab.querySelector(".seg-n").textContent.trim(), "0", "overview reportable tab count must be 0");
  findingsTab.click();
  assert.doesNotMatch(h.viewEl.querySelector(".sheet .pane.list").textContent, /False positive SSRF/);

  const riskCard = h.viewEl.querySelectorAll(".icard")[0];
  assert.match(riskCard.querySelector(".ih b").textContent, /\b0 项/);
  const highRow = riskCard.querySelectorAll(".meter-row").find((r) => r.querySelector(".meter-lbl").textContent === "高");
  assert.equal(highRow.querySelector(".meter-num").textContent.trim(), "0", "false_positive must not count as high risk");

  // Full Findings view still preserves history viewing
  h.run('state.view = "findings";');
  await h.run("render()");
  assert.match(h.viewEl.textContent, /False positive SSRF/, "Findings view must still allow viewing false_positive records");
});

test("FE-03b: mixed finding statuses match tandem-report filter (confirmed/fixed/pending_retest) and active risk rules", async () => {
  const findings = [
    { id: "f1", title: "FP High", severity: "high", status: "false_positive", updated_at: 1 },
    { id: "f2", title: "NA Critical", severity: "critical", status: "not_applicable", updated_at: 2 },
    { id: "f3", title: "IE Medium", severity: "medium", status: "insufficient_evidence", updated_at: 3 },
    { id: "f4", title: "Triage High", severity: "high", status: "triage", updated_at: 4 },
    { id: "f5", title: "Review Medium", severity: "medium", status: "pending_review", updated_at: 5 },
    { id: "f6", title: "Confirmed Critical", severity: "critical", status: "confirmed", updated_at: 6 },
    { id: "f7", title: "Fixed Critical", severity: "critical", status: "fixed", updated_at: 7 },
    { id: "f8", title: "Retest Low", severity: "low", status: "pending_retest", updated_at: 8 },
  ];
  const observations = [
    { id: "o1", title: "New Obs High", severity: "high", status: "new", origin: "tool" },
  ];

  const h = createHarness(async (url) => {
    const [, , ep] = url.match(/^\/api\/projects\/([^/]+)\/([^?]+)/);
    if (ep === "findings") return okJson(findings);
    if (ep === "observations") return okJson(observations);
    if (ep === "audit") return okJson({ status: "intact", entries: 9 });
    return okJson([]);
  });

  h.run('state.pid = "p1"; state.view = "overview";');
  await h.run("render()");

  // Reportable = confirmed + fixed + pending_retest = 3
  const cards = h.viewEl.querySelectorAll(".tm");
  assert.equal(cards[2].querySelector(".tm-v").textContent.trim(), "3");
  assert.match(cards[2].querySelector(".tm-s").textContent, /共 8 条/);

  // Overview reportable findings tab lists ONLY the 3 reportable findings
  const findingsTab = h.viewEl.querySelectorAll(".seg button")[2];
  assert.equal(findingsTab.querySelector(".seg-n").textContent.trim(), "3");
  findingsTab.click();
  const listText = h.viewEl.querySelector(".sheet .pane.list").textContent;
  assert.match(listText, /Confirmed Critical/);
  assert.match(listText, /Fixed Critical/);
  assert.match(listText, /Retest Low/);
  assert.doesNotMatch(listText, /FP High|NA Critical|IE Medium|Triage High|Review Medium/);

  // Risk distribution = new observations (1 high) + active unresolved findings (triage high, pending_review medium, confirmed critical, pending_retest low) = 5 total
  // Excludes false_positive, not_applicable, insufficient_evidence, and fixed.
  const riskCard = h.viewEl.querySelectorAll(".icard")[0];
  assert.match(riskCard.querySelector(".ih b").textContent, /5 项/);
  const sevNums = Object.fromEntries(
    riskCard.querySelectorAll(".meter-row").map((r) => [
      r.querySelector(".meter-lbl").textContent,
      Number(r.querySelector(".meter-num").textContent.trim()),
    ])
  );
  assert.deepEqual(sevNums, { "严重": 1, "高": 2, "中": 1, "低": 1 });

  // Findings view keeps all 8 rows and offers reportable (3) & open (3) filters
  h.run('state.view = "findings";');
  await h.run("render()");
  const allRows = h.viewEl.querySelectorAll("tbody tr");
  assert.equal(allRows.length, 8);
  const reportableChip = h.viewEl.querySelectorAll(".chip-btn").find((b) => b.textContent.includes("可出报"));
  assert.ok(reportableChip, "Findings view should provide a 可出报 filter chip");
  assert.equal(reportableChip.querySelector(".n").textContent.trim(), "3");
  reportableChip.click();
  assert.equal(h.viewEl.querySelectorAll("tbody tr").length, 3);
  const filteredText = h.viewEl.querySelector("tbody").textContent;
  assert.match(filteredText, /Confirmed Critical/);
  assert.match(filteredText, /Fixed Critical/);
  assert.match(filteredText, /Retest Low/);
  assert.doesNotMatch(filteredText, /FP High/);
});
