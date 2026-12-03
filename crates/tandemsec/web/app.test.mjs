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
      // Match native DOM Element.prototype.append / replaceChildren:
      // null and undefined are stringified into literal "null"/"undefined" text nodes.
      const child = raw instanceof FakeNode ? raw : createText(String(raw));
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
    if (key === "value") this.value = str;
    if (key === "checked") this.checked = true;
    if (key === "hidden") this.hidden = true;
    if (key.startsWith("data-")) {
      const camel = key.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      this.dataset[camel] = str;
    }
  }

  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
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
      stopPropagation() {},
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

  focus() {
    if (this._ownerDoc) this._ownerDoc.activeElement = this;
  }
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

function createHarness(fetchImpl, initialStorage = {}, options = {}) {
  const rootDoc = new FakeNode("html");
  rootDoc._isRoot = true;
  const body = new FakeNode("body");
  rootDoc.append(body);

  let nextTimerId = 1;
  const timers = new Map();
  const fakeSetTimeout = (fn, ms = 0) => {
    const id = nextTimerId++;
    const handle = { id, fn, ms, unref() {} };
    timers.set(id, handle);
    return handle;
  };
  const fakeClearTimeout = (handle) => {
    if (!handle) return;
    const id = typeof handle === "object" ? handle.id : handle;
    timers.delete(id);
  };
  const flushTimers = async () => {
    const entries = [...timers.values()];
    timers.clear();
    for (const t of entries) t.fn();
    await flushMicrotasks(20);
  };

  const byId = new Map();
  const make = (tag, id, cls, attrs = {}, parent = body) => {
    const node = new FakeNode(tag);
    if (id) {
      node.setAttribute("id", id);
      byId.set(id, node);
    }
    if (cls) node.className = cls;
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    parent.append(node);
    return node;
  };

  // Sidebar links & count badges
  const side = make("aside", null, "side");
  const countBadges = {};
  for (const view of ["overview", "projects", "traffic", "observations", "repos", "findings", "report", "copilot", "rules", "assets", "audit"]) {
    const a = new FakeNode("a");
    a.setAttribute("data-view", view);
    if (["projects", "traffic", "observations", "repos", "findings", "rules", "assets"].includes(view)) {
      const span = new FakeNode("span");
      span.className = "count";
      span.setAttribute("data-count", view);
      a.append(span);
      countBadges[view] = span;
    }
    side.append(a);
  }

  const switcher = make("div", "project-switcher", "project-switcher");
  const trigger = make("button", "project-trigger", "project-trigger", {}, switcher);
  make("span", "project-dot", "proj-dot", {}, trigger);
  make("span", "project-trigger-name", "proj-trigger-name", {}, trigger);
  const projectMenu = make("div", "project-menu", "project-menu", {}, switcher);
  projectMenu.hidden = true;
  make("button", "new-project", "secondary new-project-btn");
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

  const docListeners = new Map();
  const document = {
    documentElement: rootDoc,
    body,
    activeElement: null,
    getElementById: (id) => byId.get(id) || null,
    querySelectorAll: (sel) => rootDoc.querySelectorAll(sel),
    querySelector: (sel) => rootDoc.querySelector(sel),
    createElement: (tag) => {
      const n = new FakeNode(tag);
      n._ownerDoc = document;
      return n;
    },
    createElementNS: (_, tag) => {
      const n = new FakeNode(tag);
      n._ownerDoc = document;
      return n;
    },
    createTextNode: (text) => createText(text),
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    dispatchEvent(type, ev = {}) {
      for (const fn of [...(docListeners.get(type) || [])]) fn({ preventDefault() {}, ...ev });
    },
  };

  const storageMap = new Map(Object.entries(initialStorage));
  const localStorage = {
    getItem: (k) => (storageMap.has(k) ? storageMap.get(k) : null),
    setItem: (k, v) => { storageMap.set(k, String(v)); },
    removeItem: (k) => { storageMap.delete(k); },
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
    AbortController,
    localStorage,
    navigator: { clipboard: { writeText: async () => {} } },
    fetch: fetchImpl,
    setTimeout: options.fakeTimers ? fakeSetTimeout : setTimeout,
    clearTimeout: options.fakeTimers ? fakeClearTimeout : clearTimeout,
    console,
  });

  const stripped = APP_SOURCE.replace(/\nstart\(\);\s*$/, "\n");
  vm.runInContext(stripped, context, { filename: APP_JS_PATH });

  return {
    context,
    document,
    storageMap,
    viewEl,
    statusEl,
    projectMenu,
    sbPolicy,
    sbOutbound,
    sbOrigins,
    sbAudit,
    countBadges,
    locationObj,
    timers,
    flushTimers,
    run: (code) => vm.runInContext(code, context),
  };
}

function okJson(data) {
  return { ok: true, status: 200, json: async () => data };
}

function errJson(status, error) {
  return { ok: false, status, json: async () => ({ error }) };
}

test("project creation: empty workspace can create, select and immediately use a project", async () => {
  const project = { id: "created-1234", name: "客户端 <项目>", scenario: "whitebox", outbound_level: "strict", autonomy_level: "manual", status: "active" };
  const requests = [];
  const h = createHarness(async (url, init) => {
    if (url === "/api/projects" && init.method === "POST") {
      requests.push(JSON.parse(init.body));
      return okJson(project);
    }
    if (url.endsWith("/audit")) return okJson({ status: "intact" });
    return okJson([]);
  });
  await h.run("start()");
  const create = h.viewEl.querySelectorAll("button").find((b) => b.textContent.includes("新建项目"));
  assert.ok(create, "empty workspace must offer creation without the CLI");
  create.click();
  const dialog = h.run('document.querySelector("#new-project-dialog")');
  assert.ok(dialog.open);
  dialog.querySelector('input[type="text"]').value = "  客户端 <项目>  ";
  const whiteboxRadio = dialog.querySelector('input[value="whitebox"]');
  assert.ok(whiteboxRadio, "scenario radio cards must expose whitebox option");
  whiteboxRadio.checked = true;
  whiteboxRadio.dispatchEvent("change");
  dialog.querySelector("form").dispatchEvent("submit");
  await flushMicrotasks(30);
  assert.deepEqual(requests, [{ name: "客户端 <项目>", scenario: "whitebox" }]);
  assert.equal(h.run("state.pid"), "created-1234");
  assert.equal(h.run('document.getElementById("project-trigger-name").textContent'), "客户端 <项目>");
  assert.equal(h.countBadges.projects.textContent, "1");
  assert.equal(h.storageMap.get("tandemsec-last-project"), "created-1234");
  assert.match(h.run('document.getElementById("project-meta").textContent'), /白盒审计/);
  assert.equal(dialog.isConnected, false);
  assert.match(h.statusEl.textContent, /已创建/);
  assert.doesNotMatch(h.viewEl.textContent, /还没有项目/);
});

test("project creation: empty workspace scenario cards pre-select scenario in dialog", async () => {
  const h = createHarness(async (url) => okJson(url.endsWith("/audit") ? { status: "intact" } : []));
  await h.run("start()");
  const card = h.viewEl.querySelector('[data-launch-scenario="research"]');
  assert.ok(card, "empty workspace should provide quick scenario launch cards");
  card.click();
  const dialog = h.run('document.querySelector("#new-project-dialog")');
  assert.ok(dialog && dialog.open);
  assert.equal(dialog.querySelector('input[value="research"]').checked, true);
  assert.match(dialog.querySelector(".dlg-policy-note").textContent, /开放/);
  dialog.close();
});

test("project creation: failures preserve input for retry and pending submits cannot duplicate writes", async () => {
  const pending = deferred();
  let attempts = 0;
  const h = createHarness(async (url, init) => {
    if (url === "/api/projects" && init.method === "POST") {
      attempts += 1;
      return attempts === 1 ? errJson(500, "创建失败，请重试") : pending.promise;
    }
    return okJson(url.endsWith("/audit") ? { status: "intact" } : []);
  });
  await h.run("start()");
  h.run('document.getElementById("new-project").click()');
  const dialog = h.run('document.querySelector("#new-project-dialog")');
  assert.ok(dialog, "toolbar must provide creation even outside the empty state");
  const name = dialog.querySelector('input[type="text"]');
  const form = dialog.querySelector("form");
  const submit = dialog.querySelector('[type="submit"]');
  name.value = " ";
  form.dispatchEvent("submit");
  await flushMicrotasks();
  assert.equal(attempts, 0);
  name.value = "保留输入";
  form.dispatchEvent("submit");
  await flushMicrotasks();
  assert.equal(dialog.open, true);
  assert.equal(name.value, "保留输入");
  assert.match(dialog.querySelector('[role="alert"]').textContent, /创建失败/);
  assert.equal(submit.disabled, false);
  form.dispatchEvent("submit");
  form.dispatchEvent("submit");
  await flushMicrotasks();
  assert.equal(attempts, 2);
  assert.equal(submit.disabled, true);
  pending.resolve(okJson({ id: "retry", name: "保留输入", scenario: "pentest", outbound_level: "controlled", status: "active" }));
  await flushMicrotasks(30);
  assert.equal(h.run("state.pid"), "retry");
  assert.equal(dialog.isConnected, false);
});

test("project creation: cancellation and reopening do not write or switch the existing project", async () => {
  let writes = 0;
  const h = createHarness(async (url, init) => {
    if (init.method === "POST") writes += 1;
    if (url === "/api/projects") return okJson([{ id: "old", name: "原项目", scenario: "pentest", outbound_level: "controlled", status: "active" }]);
    return okJson(url.endsWith("/audit") ? { status: "intact" } : []);
  });
  await h.run("start()");
  h.run('document.getElementById("new-project").click()');
  let dialog = h.run('document.querySelector("#new-project-dialog")');
  assert.ok(dialog);
  dialog.querySelectorAll("button").find((b) => b.textContent === "取消").click();
  assert.equal(dialog.isConnected, false);
  h.run('document.getElementById("new-project").click()');
  dialog = h.run('document.querySelector("#new-project-dialog")');
  assert.ok(dialog.open);
  dialog.close();
  assert.equal(writes, 0);
  assert.equal(h.run("state.pid"), "old");
});

test("history projects: startup restores last opened project or picks newest active instead of oldest", async () => {
  const projects = [
    { id: "01900001-oldest", name: "早期项目", scenario: "pentest", outbound_level: "controlled", status: "active", created_at: 1000, updated_at: 1000 },
    { id: "01900002-archived", name: "归档新项目", scenario: "whitebox", outbound_level: "strict", status: "archived", created_at: 4000, updated_at: 5000 },
    { id: "01900003-newest", name: "最新活跃项目", scenario: "src", outbound_level: "controlled", status: "active", created_at: 3000, updated_at: 3500 },
  ];
  const fetcher = async (url) => {
    if (url === "/api/projects") return okJson(projects);
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  };

  // Without stored preference: newest active wins over oldest and archived
  const fresh = createHarness(fetcher);
  await fresh.run("start()");
  assert.equal(fresh.run("state.pid"), "01900003-newest");
  assert.equal(fresh.run('document.getElementById("project-trigger-name").textContent'), "最新活跃项目");

  // With stored last project: restores user's last opened project even if older
  const resumed = createHarness(fetcher, { "tandemsec-last-project": "01900001-oldest" });
  await resumed.run("start()");
  assert.equal(resumed.run("state.pid"), "01900001-oldest");
  assert.equal(resumed.run('document.getElementById("project-trigger-name").textContent'), "早期项目");
});

test("history projects: topbar switcher searches, filters archived, distinguishes duplicates, and switches safely", async () => {
  const projects = [
    { id: "01a226fa-0000-7000-8000-aaaa1111aaaa", name: "商城测试", scenario: "pentest", outbound_level: "controlled", status: "active", created_at: 1000, updated_at: 2000 },
    { id: "01a226fa-0000-7000-8000-bbbb2222bbbb", name: "商城测试", scenario: "whitebox", outbound_level: "strict", status: "archived", created_at: 3000, updated_at: 4000 },
    { id: "01a226fa-0000-7000-8000-cccc3333cccc", name: "支付网关", scenario: "src", outbound_level: "controlled", status: "active", created_at: 2500, updated_at: 3500 },
  ];
  const h = createHarness(async (url) => {
    if (url === "/api/projects") return okJson(projects);
    if (url.includes("bbbb2222bbbb/audit")) return errJson(500, "audit fail");
    if (url.endsWith("/audit")) return okJson({ status: "intact", entries: 7 });
    return okJson([]);
  });
  await h.run("start()");
  await flushMicrotasks(20);
  assert.equal(h.run("state.pid"), "01a226fa-0000-7000-8000-cccc3333cccc");
  assert.match(h.sbAudit.textContent, /INTACT \(7\)/);

  // Open switcher popover
  h.run('document.getElementById("project-trigger").click()');
  assert.equal(h.projectMenu.hidden, false);
  const allItems = h.projectMenu.querySelectorAll(".pm-item");
  assert.equal(allItems.length, 3);
  assert.match(h.projectMenu.textContent, /#1111aaaa/);
  assert.match(h.projectMenu.textContent, /#2222bbbb/);

  // Filter by archived status
  const archivedFilter = h.projectMenu.querySelectorAll(".pm-filters button").find((b) => b.textContent === "已归档");
  assert.ok(archivedFilter, "switcher must expose archived filter when archived projects exist");
  archivedFilter.click();
  const archivedItems = h.projectMenu.querySelectorAll(".pm-item");
  assert.equal(archivedItems.length, 1);
  assert.equal(archivedItems[0].getAttribute("data-project-id"), "01a226fa-0000-7000-8000-bbbb2222bbbb");

  // Search by id suffix within archived
  const search = h.projectMenu.querySelector('input[type="search"]');
  search.value = "2222bbbb";
  search.dispatchEvent("input");
  assert.equal(h.projectMenu.querySelectorAll(".pm-item").length, 1);

  // Click archived project -> switches project, closes menu, resets old audit status (FE-01)
  h.projectMenu.querySelector(".pm-item").click();
  await flushMicrotasks(25);
  assert.equal(h.projectMenu.hidden, true);
  assert.equal(h.run("state.pid"), "01a226fa-0000-7000-8000-bbbb2222bbbb");
  assert.equal(h.storageMap.get("tandemsec-last-project"), "01a226fa-0000-7000-8000-bbbb2222bbbb");
  assert.equal(h.sbAudit.classList.contains("sb-warn"), true);
  assert.doesNotMatch(h.sbAudit.textContent, /INTACT/);
  assert.match(h.run('document.getElementById("project-meta").textContent'), /已归档/);
});

test("history projects: projects view filters by status/scenario/search and opens selected project into overview", async () => {
  const projects = [
    { id: "p1-aaaa1111", name: "核心认证", scenario: "whitebox", outbound_level: "strict", status: "active", created_at: 1000, updated_at: 1500 },
    { id: "p2-bbbb2222", name: "官网渗透", scenario: "pentest", outbound_level: "controlled", status: "archived", created_at: 2000, updated_at: 2500 },
  ];
  const h = createHarness(async (url) => {
    if (url === "/api/projects") return okJson(projects);
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 3 } : []);
  });
  await h.run("start()");

  // Open switcher and jump to All Projects view
  h.run('document.getElementById("project-trigger").click()');
  const allBtn = h.projectMenu.querySelectorAll("button").find((b) => b.textContent.includes("全部项目"));
  assert.ok(allBtn);
  allBtn.click();
  await flushMicrotasks(15);
  assert.equal(h.run("state.view"), "projects");
  assert.equal(h.viewEl.querySelectorAll("tbody tr").length, 2);

  // Filter by scenario = pentest
  const scenarioSel = h.viewEl.querySelector('select[aria-label="按场景筛选"]');
  scenarioSel.value = "pentest";
  scenarioSel.dispatchEvent("change");
  assert.equal(h.viewEl.querySelectorAll("tbody tr").length, 1);
  assert.match(h.viewEl.querySelector("tbody").textContent, /官网渗透/);

  // Click open button on archived project -> enters overview
  const openBtn = h.viewEl.querySelector("tbody button");
  openBtn.click();
  await flushMicrotasks(25);
  assert.equal(h.run("state.pid"), "p2-bbbb2222");
  assert.equal(h.run("state.view"), "overview");
  assert.equal(h.locationObj.hash, "#overview");
});

test("rules view: supports adding rules directly from client without CLI", async () => {
  const created = [];
  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") return okJson([{ id: "p1", name: "测试", scenario: "pentest", outbound_level: "controlled", status: "active" }]);
    if (url === "/api/projects/p1/rules" && init.method === "POST") {
      created.push(JSON.parse(init.body));
      return okJson({ id: "r1", effect: "allow", target_kind: "domain", target: "example.com", operations: "all", status: "active" });
    }
    if (url === "/api/projects/p1/rules") return okJson(created.length ? [{ id: "r1", effect: "allow", target_kind: "domain", target: "example.com", operations: "all", status: "active" }] : []);
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });
  await h.run("start()");
  h.run('state.view = "rules";');
  await h.run("render()");
  const addBtn = h.viewEl.querySelectorAll("button").find((b) => b.textContent.includes("添加规则"));
  assert.ok(addBtn, "rules view must offer in-client rule creation");
  assert.doesNotMatch(h.viewEl.textContent, /此处只读/);
  addBtn.click();
  const dlg = h.run('document.querySelector("dialog:not(#ask)")') || h.document.body.children.find((n) => n.tagName === "DIALOG" && n.id !== "ask");
  assert.ok(dlg && dlg.open);
  dlg.querySelector('input[type="text"]').value = "example.com";
  dlg.querySelector("form").dispatchEvent("submit");
  await flushMicrotasks(20);
  assert.equal(created.length, 1);
  assert.equal(created[0].target, "example.com");
});

test("report view: summarizes reportable findings and offers HTML/DOCX export plus template learning", async () => {
  const h = createHarness(async (url) => {
    if (url === "/api/projects") return okJson([{ id: "p1", name: "报告测试", scenario: "pentest", outbound_level: "controlled", status: "active" }]);
    if (url.endsWith("/report/summary")) {
      return okJson({
        report_date: "2026-11-29",
        total: 2,
        counts: { critical: 1, high: 1, medium: 0, low: 0, info: 0 },
        findings: [{ id: "f1", title: "SQL 注入", severity: "critical", status: "confirmed", vuln_class: "CWE-89" }],
      });
    }
    if (url.endsWith("/outbound")) return okJson({ services: [], records: [], prices: [], limits: {}, usage: {} });
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });
  await h.run("start()");
  h.run('state.view = "report";');
  await h.run("render()");
  assert.match(h.viewEl.textContent, /导出内置 HTML 报告/);
  assert.match(h.viewEl.textContent, /模板学习与草稿转正/);
  assert.match(h.viewEl.textContent, /SQL 注入/);
});

test("copilot view: requires preview before releasing ask to outbound gateway", async () => {
  const calls = [];
  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") return okJson([{ id: "p1", name: "协同", scenario: "pentest", outbound_level: "open", autonomy_level: "copilot", status: "active" }]);
    if (url.endsWith("/outbound")) {
      return okJson({
        outbound_level: "open",
        autonomy_level: "copilot",
        status: "active",
        limits: { per_request_bytes: 65536, total_bytes: 524288, used_bytes: 0 },
        usage: { spent_display: "$0.00", rows: [] },
        services: [{ id: "s1", name: "local", endpoint: "http://127.0.0.1:11434", locality: "local", protocol: "ollama", status: "active", has_key: false }],
        prices: [],
        records: [],
      });
    }
    if (url.endsWith("/agent/ask") && init.method === "POST") {
      const body = JSON.parse(init.body);
      calls.push(body);
      if (!body.confirm) {
        return okJson({
          preview: true,
          verdict: "allow",
          redactions: 2,
          bytes: 512,
          content_sha256: "abcdef1234567890",
          messages: [{ role: "user", text: "redacted prompt" }],
        });
      }
      return okJson({ session_id: "sess1", turn_id: "t1", reply: "分析完成", proposals: [], observations: [], code_requests: [] });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });
  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  const inputs = h.viewEl.querySelectorAll('input[type="text"]');
  inputs[0].value = "qwen2.5";
  h.viewEl.querySelector("textarea").value = "分析登录接口";
  const prevBtn = h.viewEl.querySelectorAll("button").find((b) => b.textContent.includes("预览外发"));
  assert.ok(prevBtn);
  prevBtn.click();
  await flushMicrotasks(20);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].confirm, false);
  assert.match(h.viewEl.textContent, /redacted prompt/);

  const sendBtn = h.viewEl.querySelectorAll("button").find((b) => b.textContent.includes("确认放行发送"));
  assert.ok(sendBtn);
  sendBtn.click();
  await flushMicrotasks(25);
  assert.equal(calls.length, 2);
  assert.equal(calls[1].confirm, true);
  assert.equal(calls[1].confirm_sha256, "abcdef1234567890");
});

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

// =========================================================================
// Review Remediation: S-01, F-01..F-06, N-03..N-14
// =========================================================================

const REVIEW_SERVICES = [
  { id: "s1", name: "local", endpoint: "http://127.0.0.1:11434", locality: "local", protocol: "ollama", status: "active", has_key: false },
  { id: "s2", name: "remote", endpoint: "https://api.example.invalid/v1", locality: "external", protocol: "openai", status: "active", has_key: true },
];

function makeOutbound(overrides = {}) {
  return {
    outbound_level: "open",
    autonomy_level: "copilot",
    status: "active",
    services: REVIEW_SERVICES,
    prices: [],
    records: [],
    limits: { per_request_bytes: 1000, total_bytes: 10000, used_bytes: 256 },
    usage: {
      budget_micros: null,
      budget_display: null,
      spent_micros: 0,
      spent_display: "0.00",
      rows: [],
    },
    ...overrides,
  };
}

function findBtn(root, textOrPrefix, exact = true) {
  return root.querySelectorAll("button").find((b) =>
    exact ? b.textContent.trim() === textOrPrefix : b.textContent.trim().startsWith(textOrPrefix)
  );
}

test("S-01: Copilot isolates out-of-order session responses, tab switches, and renders retryable error state", async () => {
  const slowSession = deferred();
  const slowSessionsList = deferred();
  let failOutbound = false;
  let sessionsCalls = 0;

  const h = createHarness(async (url) => {
    if (url === "/api/projects") return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "whitebox", autonomy_level: "copilot", outbound_level: "open" }]);
    if (url.endsWith("/outbound")) return failOutbound ? errJson(500, "outbound boom") : okJson(makeOutbound());
    if (url.endsWith("/agent/sessions")) {
      sessionsCalls += 1;
      if (sessionsCalls === 1) return slowSessionsList.promise;
      return okJson([
        { id: "sess-a", title: "Session A", updated_at: 100 },
        { id: "sess-b", title: "Session B", updated_at: 200 },
      ]);
    }
    if (url.endsWith("/agent/runs")) return okJson([]);
    if (url.endsWith("/agent/sessions/sess-a")) return slowSession.promise;
    if (url.endsWith("/agent/sessions/sess-b")) {
      return okJson({ id: "sess-b", title: "Session B", turns: [{ id: "t2", prompt: "Q-B", reply: "REPLY-B", proposals: [] }] });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });

  await h.run("start()");
  h.run('state.view = "copilot";');
  const firstRender = h.run("render()");
  await flushMicrotasks();

  // Switch to outbound tab before sessions list resolves
  findBtn(h.viewEl, "外发网关与模型设置").click();
  await flushMicrotasks();
  assert.match(h.viewEl.textContent, /当前策略与用量概览/);

  // Late chat sessions response (empty list so render resolves immediately) must NOT overwrite active outbound tab
  slowSessionsList.resolve(okJson([]));
  await firstRender;
  await flushMicrotasks();
  assert.match(h.viewEl.textContent, /当前策略与用量概览/);
  assert.doesNotMatch(h.viewEl.textContent, /1\. 预览外发/);

  // Switch back to chat: sess-a starts slow, then switch to sess-b before sess-a returns
  findBtn(h.viewEl, "Copilot 对话与审批").click();
  await flushMicrotasks();
  const sessBBtn = h.viewEl.querySelectorAll(".session-item").find((b) => b.textContent.includes("Session B"));
  assert.ok(sessBBtn);
  sessBBtn.click();
  await flushMicrotasks();
  assert.match(h.viewEl.textContent, /REPLY-B/);

  // Late sess-a response must NOT overwrite sess-b
  slowSession.resolve(okJson({ id: "sess-a", title: "Session A", turns: [{ id: "t1", prompt: "Q-A", reply: "REPLY-A", proposals: [] }] }));
  await flushMicrotasks();
  assert.match(h.viewEl.textContent, /REPLY-B/);
  assert.doesNotMatch(h.viewEl.textContent, /REPLY-A/);

  // Error state must not stay stuck on "加载中…" and should offer retry
  failOutbound = true;
  findBtn(h.viewEl, "外发网关与模型设置").click();
  await flushMicrotasks();
  assert.doesNotMatch(h.viewEl.textContent, /加载中…/);
  assert.match(h.viewEl.textContent, /outbound boom/);
  assert.ok(findBtn(h.viewEl, "重试"));
});

test("F-01: clicking New Session enters true empty session and sends session_id: null", async () => {
  const askPayloads = [];
  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "whitebox", autonomy_level: "copilot", outbound_level: "open" }]);
    if (url.endsWith("/outbound")) return okJson(makeOutbound());
    if (url.endsWith("/agent/sessions")) return okJson([{ id: "old-s1", title: "Old Task", updated_at: 100 }]);
    if (url.endsWith("/agent/runs")) return okJson([]);
    if (url.endsWith("/agent/sessions/old-s1")) return okJson({ id: "old-s1", title: "Old Task", turns: [{ id: "t1", prompt: "Old Q", reply: "OLD-HISTORY-MARKER", proposals: [] }] });
    if (url.endsWith("/agent/ask")) {
      askPayloads.push(JSON.parse(init.body));
      return okJson({ preview: true, service: "local", verdict: "allow", redactions: 0, bytes: 12, content_sha256: "abc123", messages: [{ role: "user", text: "Fresh Q" }] });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks();
  assert.match(h.viewEl.textContent, /OLD-HISTORY-MARKER/);

  findBtn(h.viewEl, "新会话").click();
  await flushMicrotasks();
  assert.doesNotMatch(h.viewEl.textContent, /OLD-HISTORY-MARKER/);
  const activeItem = h.viewEl.querySelectorAll(".session-item").find((b) => b.getAttribute("aria-current") === "true");
  assert.equal(activeItem, undefined, "no old session should be marked active in new-session mode");

  h.viewEl.querySelectorAll('input[type="text"]')[0].value = "qwen2.5";
  h.viewEl.querySelector("textarea").value = "Fresh Q";
  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks();
  assert.equal(askPayloads.length, 1);
  assert.equal(askPayloads[0].session_id, null);
});

test("F-02: proposal approval card displays escaped headers and body before human approval", async () => {
  const h = createHarness(async (url) => {
    if (url === "/api/projects") return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "pentest", autonomy_level: "copilot", outbound_level: "open" }]);
    if (url.endsWith("/outbound")) return okJson(makeOutbound());
    if (url.endsWith("/agent/sessions")) return okJson([{ id: "s1", title: "Auth Check", updated_at: 100 }]);
    if (url.endsWith("/agent/runs")) return okJson([]);
    if (url.endsWith("/agent/sessions/s1")) {
      return okJson({
        id: "s1",
        title: "Auth Check",
        turns: [{
          id: "t1",
          prompt: "Check POST",
          reply: "Try this",
          proposals: [{
            id: "prop-1",
            method: "POST",
            url: "https://target.example/api/transfer",
            headers: [["Authorization", "Bearer TOKEN-MARKER"], ["X-Role", "admin"]],
            body: "{\"amount\":999,\"note\":\"<script>alert(1)</script>\"}",
            rationale: "Verify transfer authorization",
            status: "pending",
          }],
        }],
      });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks();

  const text = h.viewEl.textContent;
  assert.match(text, /Authorization/);
  assert.match(text, /Bearer TOKEN-MARKER/);
  assert.match(text, /<script>alert\(1\)<\/script>/);
  assert.equal(h.viewEl.querySelectorAll("script").length, 0, "body payload must render as text only");
});

test("F-03 + N-06: policy dialog preserves micro-dollar precision, reports partial writes, and refreshes real state on failure", async () => {
  let currentLevel = "open";
  const posts = [];
  let outboundFetches = 0;

  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "pentest", autonomy_level: "copilot", outbound_level: currentLevel }]);
    if (url.endsWith("/outbound")) {
      outboundFetches += 1;
      return okJson(makeOutbound({
        outbound_level: currentLevel,
        usage: {
          budget_micros: 5000,
          budget_display: "0.005",
          spent_micros: 1250000,
          spent_display: "1.25",
          rows: [{ service: "remote", model: "gpt-4o", calls: 3, input_tokens: 1000, output_tokens: 200, cost_micros: 1250000, cost_display: "1.25", unpriced_calls: 1 }],
        },
        prices: [{ service: "remote", model: "gpt-4o", input_micros_per_mtok: 2500000, output_micros_per_mtok: 10000000, input_display: "2.50", output_display: "10.00", updated_at: 100 }],
      }));
    }
    if (init?.method === "POST") {
      posts.push({ url, body: JSON.parse(init.body) });
      if (url.endsWith("/outbound/level")) {
        currentLevel = JSON.parse(init.body).level;
        return okJson({ ok: true, outbound_level: currentLevel });
      }
      if (url.endsWith("/autonomy")) return errJson(400, "reason required for autonomous");
      return okJson({ ok: true });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });

  await h.run("start()");
  h.run('state.view = "copilot"; state.pending = { tab: "outbound" };');
  await h.run("render()");
  await flushMicrotasks();

  // F-05 + N-06: prices, currency symbol, and usage rows (including unpriced_calls) must be visible
  const pageText = h.viewEl.textContent;
  assert.match(pageText, /\$1\.25/);
  assert.match(pageText, /\$0\.005/);
  assert.match(pageText, /gpt-4o/);
  assert.match(pageText, /\$2\.50/);
  assert.match(pageText, /\$10\.00/);
  assert.match(pageText, /1 次未计价/);

  // Open policy dialog: budget field must preserve "0.005" (not rounded to "0.01")
  const beforeFetches = outboundFetches;
  findBtn(h.viewEl, "配置策略与限额").click();
  await flushMicrotasks();
  const dlg = h.document.body.querySelectorAll("dialog").at(-1);
  const textInputs = dlg.querySelectorAll('input[type="text"]');
  assert.equal(textInputs[2].value, "0.005", "budget must preserve full micro-dollar display precision");

  // Modify level (succeeds), autonomy (fails), and budget 0.005 -> 0.01
  const sels = dlg.querySelectorAll("select");
  sels[0].value = "controlled";
  sels[1].value = "autonomous";
  textInputs[2].value = "0.01";
  dlg.querySelector("form").dispatchEvent("submit");
  await flushMicrotasks(12);

  // Dialog stays open showing partial success + error, and page re-synced real config
  assert.equal(dlg.isConnected, true, "dialog must stay open on partial failure");
  assert.match(dlg.textContent, /reason required for autonomous/);
  assert.match(dlg.textContent, /已保存/);
  assert.ok(outboundFetches > beforeFetches, "real config must be reloaded after partial failure");
  assert.ok(posts.some((p) => p.url.endsWith("/outbound/budget") && p.body.budget === "0.01"), "changing 0.005 to 0.01 must submit budget update");
});

test("dddd-next scan: selectable HTTP mode hides unrelated options and submits a restricted request", async () => {
  const requests = [];
  const h = createHarness(async (url, init) => {
    requests.push({ url, body: JSON.parse(init.body) });
    return okJson({ observations: 2, attached: 0, assets_created: 1, skipped: 0 });
  });
  h.run('state.pid = "p1"; void scanDialog();');
  const dlg = h.document.body.querySelectorAll("dialog").at(-1);
  const tool = dlg.querySelector("select");
  assert.ok(tool.children.some((o) => o.value === "dddd-next"), "dddd-next must be selectable");
  const [targets, templates] = dlg.querySelectorAll("textarea");
  const ports = dlg.querySelector('input[type="text"]');
  templates.value = "./local-templates";
  ports.value = "80,443";
  tool.value = "dddd-next";
  tool.dispatchEvent("change");
  assert.equal(templates.parentNode.hidden, true);
  assert.equal(ports.parentNode.hidden, true);
  assert.match(dlg.textContent, /仅 HTTP 指纹与路径探测/);
  assert.match(dlg.textContent, /不运行 POC、爆破或子域扩展/);
  assert.match(targets.getAttribute("placeholder"), /https?:\/\//);
  targets.value = "  https://app.example.com/\n\nhttp://app.example.com:8080/path  ";
  dlg.querySelector('input[type="checkbox"]').checked = true;
  dlg.querySelector("form").dispatchEvent("submit");
  await flushMicrotasks();
  assert.deepEqual(requests, [{ url: "/api/projects/p1/scan", body: {
    tool: "dddd-next", targets: ["https://app.example.com/", "http://app.example.com:8080/path"], insecure: true,
  } }]);
  assert.equal(dlg.isConnected, false);
  assert.match(h.statusEl.textContent, /扫描完成.*新增 2 条观察结果/);
});

test("dddd-next scan: rejects non-HTTP targets before submitting and preserves input", async () => {
  const requests = [];
  const h = createHarness(async (url) => { requests.push(url); return okJson({}); });
  h.run('state.pid = "p1"; void scanDialog();');
  const dlg = h.document.body.querySelectorAll("dialog").at(-1);
  const tool = dlg.querySelector("select");
  tool.value = "dddd-next";
  tool.dispatchEvent("change");
  const targets = dlg.querySelector("textarea");
  for (const invalid of ["", "192.0.2.10", "example.com", "ftp://example.com/", "https://", "https:example.com"]) {
    targets.value = invalid;
    dlg.querySelector("form").dispatchEvent("submit");
    await flushMicrotasks();
    assert.equal(requests.length, 0, `must reject ${JSON.stringify(invalid)} locally`);
    assert.equal(dlg.isConnected, true);
    assert.equal(targets.value, invalid);
    assert.match(dlg.querySelector('[role="alert"]').textContent, /目标|HTTP|http/);
  }
  dlg.close();
});

for (const message of ["target denied by scope", "dddd-next not found; put it on PATH", "unknown flag: -no-fallback-scheme"]) {
  test(`dddd-next scan: backend failure keeps retryable form (${message})`, async () => {
    let calls = 0;
    const h = createHarness(async () => {
      calls++;
      return calls === 1 ? errJson(400, message) : okJson({ observations: 1 });
    });
    h.run('state.pid = "p1"; void scanDialog();');
    const dlg = h.document.body.querySelectorAll("dialog").at(-1);
    const tool = dlg.querySelector("select");
    tool.value = "dddd-next";
    tool.dispatchEvent("change");
    dlg.querySelector("textarea").value = "http://app.example.com/";
    dlg.querySelector("form").dispatchEvent("submit");
    await flushMicrotasks();
    assert.equal(dlg.isConnected, true);
    assert.equal(dlg.querySelector("textarea").value, "http://app.example.com/");
    assert.equal(dlg.querySelector('[role="alert"]').textContent, message);
    assert.equal(h.statusEl.textContent, `扫描失败：${message}`);
    assert.equal(dlg.querySelector('button[type="submit"]').disabled, false);
    dlg.querySelector("form").dispatchEvent("submit");
    await flushMicrotasks();
    assert.equal(calls, 2);
    assert.equal(dlg.isConnected, false);
  });
}

test("scan tool switching restores nuclei templates and masscan ports without leaking them to dddd-next", async () => {
  const h = createHarness(async () => okJson({}));
  h.run('void scanDialog("p1");');
  const dlg = h.document.body.querySelectorAll("dialog").at(-1);
  const tool = dlg.querySelector("select");
  const templates = dlg.querySelectorAll("textarea")[1];
  const ports = dlg.querySelector('input[type="text"]');
  for (const [value, templatesHidden, portsHidden] of [
    ["dddd-next", true, true], ["nuclei", false, true], ["masscan", true, false], ["httpx", true, true],
  ]) {
    tool.value = value;
    tool.dispatchEvent("change");
    assert.equal(templates.parentNode.hidden, templatesHidden);
    assert.equal(ports.parentNode.hidden, portsHidden);
    if (value !== "dddd-next") assert.doesNotMatch(dlg.textContent, /仅 HTTP 指纹与路径探测/);
  }
  dlg.close();
});

test("F-04 + N-10: formDialog keeps input open on failure and validates empty API key / empty services", async () => {
  let failService = true;
  const keyCalls = [];

  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "whitebox", autonomy_level: "copilot", outbound_level: "open" }]);
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ services: [REVIEW_SERVICES[1]] }));
    if (url.endsWith("/outbound/services") && init?.method === "POST") {
      if (failService) return errJson(500, "keyring locked");
      return okJson({ id: "s3", name: "my-svc" });
    }
    if (url.includes("/key") && init?.method === "POST") {
      keyCalls.push(JSON.parse(init.body));
      return okJson({ ok: true });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });

  await h.run("start()");
  h.run('state.view = "copilot"; state.pending = { tab: "outbound" };');
  await h.run("render()");
  await flushMicrotasks();

  // Service creation failure must keep dialog open with input preserved and allow retry
  findBtn(h.viewEl, "添加模型服务").click();
  await flushMicrotasks();
  const dlg = h.document.body.querySelectorAll("dialog").at(-1);
  const inputs = dlg.querySelectorAll('input[type="text"]');
  inputs[0].value = "my-svc";
  inputs[1].value = "http://127.0.0.1:11434";
  dlg.querySelector("form").dispatchEvent("submit");
  await flushMicrotasks();
  assert.equal(dlg.isConnected, true, "failed form dialog must remain open");
  assert.equal(inputs[0].value, "my-svc", "filled service name must be preserved");
  assert.match(dlg.textContent, /keyring locked/);

  failService = false;
  dlg.querySelector("form").dispatchEvent("submit");
  await flushMicrotasks();
  assert.equal(dlg.isConnected, false, "dialog should close after retry succeeds");

  // Updating API key with empty input and unchecked delete must be blocked client-side
  findBtn(h.viewEl, "更新 Key").click();
  await flushMicrotasks();
  const keyDlg = h.document.body.querySelectorAll("dialog").at(-1);
  keyDlg.querySelector("form").dispatchEvent("submit");
  await flushMicrotasks();
  assert.equal(keyCalls.length, 0, "empty API key without delete checked must not send request");
  assert.equal(keyDlg.isConnected, true);
});

test("F-06: Copilot supports starting and resuming autonomous runs and displays stop_reason", async () => {
  const posts = [];
  const runs = [{
    id: "run-1",
    session_id: "s-run-1",
    goal: "Audit admin API",
    service: "local",
    model: "qwen2.5",
    status: "paused",
    stop_reason: "request blocked by scope",
    turns: 1,
    max_turns: 10,
    requests: 1,
    max_requests: 20,
  }];

  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "research", autonomy_level: "autonomous", outbound_level: "open" }]);
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "autonomous" }));
    if (url.endsWith("/agent/sessions")) return okJson([]);
    if (url.endsWith("/agent/runs") && !init?.method) return okJson(runs);
    if (url.endsWith("/agent/runs") && init?.method === "POST") {
      const body = JSON.parse(init.body);
      posts.push({ url, body });
      return okJson({ id: "run-2", session_id: "s-run-2", status: "running", turns: 0, max_turns: body.max_turns, requests: 0, max_requests: body.max_requests, ...body });
    }
    if (url.endsWith("/agent/runs/run-1/resume") && init?.method === "POST") {
      posts.push({ url, body: JSON.parse(init.body) });
      return okJson({ ...runs[0], status: "running" });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks();

  assert.match(h.viewEl.textContent, /request blocked by scope/);

  // Resume paused run
  const resumeBtn = findBtn(h.viewEl, "恢复运行");
  assert.ok(resumeBtn, "paused run card must offer 恢复运行");
  resumeBtn.click();
  await flushMicrotasks();
  const resumeDlg = h.document.body.querySelectorAll("dialog").at(-1);
  resumeDlg.querySelector("form").dispatchEvent("submit");
  await flushMicrotasks();
  assert.ok(posts.some((p) => p.url.endsWith("/agent/runs/run-1/resume")));

  // Start new autonomous run
  const startRunBtn = findBtn(h.viewEl, "启动自主任务");
  assert.ok(startRunBtn, "autonomous mode must offer 启动自主任务");
  startRunBtn.click();
  await flushMicrotasks();
  const runDlg = h.document.body.querySelectorAll("dialog").at(-1);
  runDlg.querySelector("textarea").value = "Verify IDOR on orders";
  runDlg.querySelectorAll('input[type="text"]')[0].value = "qwen2.5";
  runDlg.querySelector("form").dispatchEvent("submit");
  await flushMicrotasks();
  assert.ok(posts.some((p) => p.url.endsWith("/agent/runs") && p.body.goal === "Verify IDOR on orders"));
});

test("N-03 + N-04 + N-05 + N-12: scope guard operations, unchanged finding edit, code_requests fill, preview invalidation, and quoted audit command", async () => {
  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") return okJson([{ id: "p1", name: "My Project", status: "active", scenario: "whitebox", autonomy_level: "copilot", outbound_level: "open" }]);
    if (url.endsWith("/rules")) return okJson([{ id: "r1", effect: "allow", target_kind: "domain", target: "app.test", operations: "passive,active_scan", status: "active" }]);
    if (url.endsWith("/findings")) return okJson([{ id: "f1", title: "SQLi", severity: "high", status: "confirmed", updated_at: 100 }]);
    if (url.endsWith("/findings/f1")) return okJson({ id: "f1", title: "SQLi", severity: "high", status: "confirmed", evidence: [], locked_fields: ["severity"], updated_at: 100 });
    if (url.endsWith("/findings/f1/update") && init?.method === "POST") return okJson({ ok: true, write: "unchanged" });
    if (url.endsWith("/outbound")) return okJson(makeOutbound());
    if (url.endsWith("/agent/sessions")) return okJson([{ id: "s1", title: "Code Audit", updated_at: 100 }]);
    if (url.endsWith("/agent/runs")) return okJson([]);
    if (url.endsWith("/agent/sessions/s1")) {
      return okJson({
        id: "s1",
        title: "Code Audit",
        turns: [{
          id: "t1",
          prompt: "Audit login",
          reply: "Need auth.py",
          proposals: [],
          code_requests: [{ repository: "repo-1", file_path: "auth.py", line: 42, symbol: "fn verify", why: "check token", spec: "repo-1:auth.py:42" }],
        }],
      });
    }
    if (url.endsWith("/agent/ask")) {
      return okJson({ preview: true, service: "local", verdict: "allow", redactions: 0, bytes: 10, content_sha256: "h1", messages: [{ role: "user", text: "hi" }] });
    }
    if (url.endsWith("/audit")) return okJson({ status: "intact", entries: 3 });
    return okJson([]);
  });

  await h.run("start()");
  // N-03: Overview ACTIVE SCOPE GUARD must show both passive and active_scan
  h.run('state.view = "overview";');
  await h.run("render()");
  await flushMicrotasks();
  assert.match(h.viewEl.textContent, /被动、主动扫描/);

  // N-04: Finding detail displays locked_fields and reports unchanged accurately
  h.run('state.view = "findings";');
  await h.run("render()");
  await flushMicrotasks();
  h.viewEl.querySelector("tbody tr").click();
  await flushMicrotasks();
  assert.match(h.viewEl.textContent, /已锁定/);
  findBtn(h.viewEl, "编辑字段").click();
  await flushMicrotasks();
  const fDlg = h.document.body.querySelectorAll("dialog").at(-1);
  fDlg.querySelector("form").dispatchEvent("submit");
  await flushMicrotasks();
  assert.match(h.statusEl.textContent, /未变化/);

  // N-05: Copilot displays code_requests with fill action, and editing composer invalidates preview
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks();
  assert.match(h.viewEl.textContent, /repo-1:auth\.py:42/);
  const fillBtn = findBtn(h.viewEl, "填入代码附件");
  assert.ok(fillBtn);
  fillBtn.click();
  const codeInput = h.viewEl.querySelectorAll('input[type="text"]').find((i) => (i.getAttribute("placeholder") || "").includes("REPO:FILE:LINE"));
  assert.equal(codeInput.value, "repo-1:auth.py:42");

  // Preview displays frozen service/model, and editing prompt invalidates preview
  const modelInput = h.viewEl.querySelectorAll('input[type="text"]')[0];
  modelInput.value = "qwen2.5";
  const promptInput = h.viewEl.querySelector("textarea");
  promptInput.value = "first question";
  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks();
  assert.match(h.viewEl.textContent, /local · qwen2\.5/);
  promptInput.value = "edited question";
  promptInput.dispatchEvent("input");
  assert.doesNotMatch(h.viewEl.textContent, /2\. 确认放行发送/, "editing composer after preview must invalidate stale preview");

  // N-12 / R-02: Audit CLI command uses stable project id (safe across shells)
  h.run('state.view = "audit";');
  await h.run("render()");
  await flushMicrotasks();
  assert.match(h.viewEl.textContent, /tandemsec audit -p p1\b/);
});

// =========================================================================
// R-01: Autonomous run polling must NOT clear composer draft, focus, or preview
// =========================================================================

test("R-01a: repeated autonomous run polling preserves draft, attachments, focus, and valid preview while updating runs/feed", async () => {
  let pollCount = 0;
  let currentTurns = [
    { id: "t1", prompt: "Initial turn", reply: "TURN-1-REPLY", proposals: [], code_requests: [] },
  ];
  let currentRuns = [{
    id: "run-live",
    session_id: "sess-1",
    goal: "Check IDOR",
    service: "local",
    model: "qwen2.5",
    status: "running",
    driver_active: true,
    turns: 1,
    max_turns: 10,
    requests: 1,
    max_requests: 20,
  }];

  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "research", autonomy_level: "autonomous", outbound_level: "controlled" }]);
    }
    if (url.endsWith("/outbound")) {
      return okJson(makeOutbound({ autonomy_level: "autonomous", outbound_level: "controlled" }));
    }
    if (url.endsWith("/agent/sessions")) {
      return okJson([{ id: "sess-1", title: "Check IDOR", updated_at: 100 + pollCount * 10 }]);
    }
    if (url.endsWith("/agent/runs")) {
      pollCount += 1;
      if (pollCount >= 2) {
        currentRuns = [{ ...currentRuns[0], turns: pollCount, requests: pollCount }];
        currentTurns = [
          ...currentTurns.slice(0, 1),
          { id: `t-${pollCount}`, prompt: `Step ${pollCount}`, reply: `POLL-TURN-${pollCount}`, proposals: [], code_requests: [] },
        ];
      }
      return okJson(currentRuns);
    }
    if (url.endsWith("/agent/sessions/sess-1")) {
      return okJson({ id: "sess-1", title: "Check IDOR", turns: currentTurns });
    }
    if (url.endsWith("/agent/ask") && init?.method === "POST") {
      return okJson({
        preview: true,
        service: "local",
        verdict: "needs_approval",
        redactions: 1,
        bytes: 64,
        content_sha256: "deadbeef1234",
        messages: [{ role: "user", text: "redacted draft" }],
      });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  }, {}, { fakeTimers: true });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  const inputs = h.viewEl.querySelectorAll('input[type="text"]');
  const modelIn = inputs[0];
  const exIn = inputs[1];
  const obsIn = inputs[2];
  const codeIn = inputs[3];
  const promptIn = h.viewEl.querySelector("textarea");

  modelIn.value = "qwen2.5:14b";
  exIn.value = "ex-42";
  obsIn.value = "obs-9";
  codeIn.value = "repo-1:auth.rs:12";
  promptIn.value = "Check privilege escalation on /admin";
  promptIn.focus();

  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks(15);

  const sendBtnBefore = findBtn(h.viewEl, "2. 确认放行发送", false);
  assert.ok(sendBtnBefore, "preview should show confirmation button");
  const approveIn = h.viewEl.querySelectorAll('input[type="text"]').find((i) => (i.getAttribute("placeholder") || "").includes("放行理由"));
  assert.ok(approveIn, "needs_approval preview must include approval input");
  approveIn.value = "verified redacted body";
  approveIn.focus();

  // Trigger 3 consecutive 2500ms polls while run progresses
  for (let i = 0; i < 3; i++) {
    assert.ok(h.timers.size > 0, `expected scheduled poll timer on cycle ${i + 1}`);
    await h.flushTimers();
  }

  assert.equal(modelIn.isConnected, true, "model input must stay connected across polls");
  assert.equal(promptIn.isConnected, true, "prompt textarea must stay connected across polls");
  assert.equal(sendBtnBefore.isConnected, true, "confirm-send button must stay connected across polls");
  assert.equal(h.document.activeElement, approveIn, "focus must not be lost across polls");
  assert.equal(modelIn.value, "qwen2.5:14b");
  assert.equal(exIn.value, "ex-42");
  assert.equal(obsIn.value, "obs-9");
  assert.equal(codeIn.value, "repo-1:auth.rs:12");
  assert.equal(promptIn.value, "Check privilege escalation on /admin");
  assert.equal(approveIn.value, "verified redacted body");
  assert.match(h.viewEl.textContent, /4\/10 轮/, "autonomous run progress must still update on poll");
  assert.match(h.viewEl.textContent, /POLL-TURN-4/, "active session feed must reflect new turns");

  // User actively edits prompt -> stale preview must still invalidate
  promptIn.value = "Modified question";
  promptIn.dispatchEvent("input");
  assert.equal(findBtn(h.viewEl, "2. 确认放行发送", false), undefined, "editing draft must invalidate stale preview");
});

test("R-01b: running autonomous task in another session must not disturb current session draft or preview", async () => {
  let runsFetches = 0;
  let otherSessionFetches = 0;
  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "research", autonomy_level: "autonomous", outbound_level: "open" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "autonomous" }));
    if (url.endsWith("/agent/sessions")) {
      return okJson([
        { id: "sess-a", title: "Manual Review", updated_at: 200 },
        { id: "sess-run", title: "Background Run", updated_at: 100 + runsFetches * 5 },
      ]);
    }
    if (url.endsWith("/agent/runs")) {
      runsFetches += 1;
      return okJson([{
        id: "run-bg",
        session_id: "sess-run",
        goal: "Background probe",
        service: "local",
        model: "qwen2.5",
        status: "running",
        driver_active: true,
        turns: runsFetches,
        max_turns: 10,
        requests: runsFetches,
        max_requests: 20,
      }]);
    }
    if (url.endsWith("/agent/sessions/sess-a")) {
      otherSessionFetches += 1;
      return okJson({ id: "sess-a", title: "Manual Review", turns: [{ id: "t-a", prompt: "Q", reply: "STAY-STABLE", proposals: [] }] });
    }
    if (url.endsWith("/agent/ask") && init?.method === "POST") {
      return okJson({ preview: true, service: "local", verdict: "allow", redactions: 0, bytes: 20, content_sha256: "h-a", messages: [{ role: "user", text: "draft-a" }] });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  }, {}, { fakeTimers: true });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  const modelIn = h.viewEl.querySelectorAll('input[type="text"]')[0];
  const promptIn = h.viewEl.querySelector("textarea");
  modelIn.value = "qwen2.5";
  promptIn.value = "Draft for session A";
  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks(15);

  const fetchesBeforePoll = otherSessionFetches;
  await h.flushTimers();
  await h.flushTimers();

  assert.equal(promptIn.isConnected, true);
  assert.equal(promptIn.value, "Draft for session A");
  assert.ok(findBtn(h.viewEl, "2. 确认放行发送", false), "preview for session A must survive background run poll");
  assert.equal(otherSessionFetches, fetchesBeforePoll, "unchanged non-running session feed need not refetch on poll");
  assert.match(h.viewEl.textContent, /3\/10 轮/, "background run card should still update");
});

// =========================================================================
// R-02: Audit CLI command uses stable project ID regardless of special characters in name
// =========================================================================

test("R-02: audit CLI command uses stable project id for names with $, quotes, backticks, and spaces", async () => {
  const pid = "0196a1b2-c3d4-7e8f-9a0b-1c2d3e4f5a6b";
  const trickyName = "Project $reviewMarker 'single' \"double\" `id`";
  const h = createHarness(async (url) => {
    if (url === "/api/projects") {
      return okJson([{ id: pid, name: trickyName, status: "active", scenario: "pentest", autonomy_level: "copilot", outbound_level: "controlled" }]);
    }
    if (url.endsWith("/audit")) return okJson({ status: "intact", entries: 9 });
    return okJson([]);
  });

  await h.run("start()");
  h.run('state.view = "audit";');
  await h.run("render()");
  await flushMicrotasks();

  const cmdCode = h.viewEl.querySelector(".cmd-row code");
  assert.ok(cmdCode, "audit view should render CLI command");
  assert.equal(cmdCode.textContent, `tandemsec audit -p ${pid}`);
  assert.doesNotMatch(cmdCode.textContent, /\$reviewMarker|`/);
});

// =========================================================================
// R-03: Interrupted autonomous run (DB running, no local driver) shows resume instead of fake running/polling
// =========================================================================

test("R-03: interrupted run with driver_active=false displays interrupted state, stops polling, and offers resume/stop", async () => {
  const posts = [];
  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "research", autonomy_level: "autonomous", outbound_level: "controlled" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "autonomous", outbound_level: "controlled" }));
    if (url.endsWith("/agent/sessions")) return okJson([{ id: "s-int", title: "Interrupted Goal", updated_at: 100 }]);
    if (url.endsWith("/agent/sessions/s-int")) return okJson({ id: "s-int", title: "Interrupted Goal", turns: [] });
    if (url.endsWith("/agent/runs") && !init?.method) {
      return okJson([{
        id: "run-orphaned",
        session_id: "s-int",
        goal: "Interrupted Goal",
        service: "local",
        model: "qwen2.5",
        status: "running",
        driver_active: false,
        interrupted: true,
        turns: 1,
        max_turns: 10,
        requests: 0,
        max_requests: 20,
      }]);
    }
    if (url.endsWith("/agent/runs/run-orphaned/resume") && init?.method === "POST") {
      posts.push({ url, body: JSON.parse(init.body) });
      return okJson({
        id: "run-orphaned",
        session_id: "s-int",
        goal: "Interrupted Goal",
        service: "local",
        model: "qwen2.5",
        status: "running",
        driver_active: true,
        interrupted: false,
        turns: 1,
        max_turns: 10,
        requests: 0,
        max_requests: 20,
      });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  }, {}, { fakeTimers: true });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  const card = h.viewEl.querySelector(".run-card");
  assert.ok(card, "expected run card");
  assert.match(card.textContent, /中断待恢复/);
  assert.doesNotMatch(card.querySelector(".run-card-meta").textContent, /运行中/);
  assert.equal(findBtn(card, "接管暂停"), undefined, "interrupted run must not show takeover");
  assert.ok(findBtn(card, "恢复运行"), "interrupted run must offer 恢复运行");
  assert.ok(findBtn(card, "紧急停止"), "interrupted run must offer 紧急停止");
  assert.equal(h.timers.size, 0, "interrupted run with no local driver must not trigger useless polling");

  // Human explicitly resumes with a fresh approval reason
  findBtn(card, "恢复运行").click();
  await flushMicrotasks();
  const dlg = h.document.body.querySelectorAll("dialog").at(-1);
  const approveIn = dlg.querySelector('input[type="text"]');
  approveIn.value = "re-approved after restart";
  dlg.querySelector("form").dispatchEvent("submit");
  await flushMicrotasks(15);
  assert.equal(posts.length, 1);
  assert.equal(posts[0].body.approve, "re-approved after restart");
});

// =========================================================================
// F-01: In-flight send completion must not overwrite newer draft or switch active session
// =========================================================================

test("F-01a: switching from session A to session B while A send is in flight preserves B draft, attachments, preview, and selection", async () => {
  const sendA = deferred();
  let sessionsUpdated = false;
  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "pentest", autonomy_level: "copilot", outbound_level: "controlled" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "copilot", outbound_level: "controlled" }));
    if (url.endsWith("/agent/sessions")) {
      return okJson([
        { id: "sess-a", title: "Session A", updated_at: sessionsUpdated ? 300 : 200 },
        { id: "sess-b", title: "Session B", updated_at: 150 },
      ]);
    }
    if (url.endsWith("/agent/sessions/sess-a")) {
      return okJson({
        id: "sess-a",
        title: "Session A",
        turns: sessionsUpdated
          ? [{ id: "t-a1", prompt: "Question A", reply: "Reply A", proposals: [] }]
          : [{ id: "t-a0", prompt: "Init A", reply: "Init Reply A", proposals: [] }],
      });
    }
    if (url.endsWith("/agent/sessions/sess-b")) {
      return okJson({
        id: "sess-b",
        title: "Session B",
        turns: [{ id: "t-b0", prompt: "Init B", reply: "SESSION-B-FEED", proposals: [] }],
      });
    }
    if (url.endsWith("/agent/ask") && init?.method === "POST") {
      const body = JSON.parse(init.body);
      if (!body.confirm) {
        const isB = body.session_id === "sess-b";
        return okJson({
          preview: true,
          service: "local",
          verdict: "allow",
          redactions: 0,
          bytes: 32,
          content_sha256: isB ? "hash-b-99999999" : "hash-a-11111111",
          messages: [{ role: "user", text: body.question }],
        });
      }
      if (body.session_id === "sess-a") {
        return sendA.promise;
      }
      return okJson({ session_id: body.session_id, reply: "ok" });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  const inputs = h.viewEl.querySelectorAll('input[type="text"]');
  const [modelIn, exIn, obsIn, codeIn] = inputs;
  const promptIn = h.viewEl.querySelector("textarea");

  // Draft and confirm send in session A
  modelIn.value = "qwen2.5:14b";
  exIn.value = "ex-a1";
  promptIn.value = "Question for A";
  promptIn.dispatchEvent("input");
  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks(10);

  const sendBtnA = findBtn(h.viewEl, "2. 确认放行发送", false);
  assert.ok(sendBtnA, "expected preview send button for session A");
  sendBtnA.click();
  await flushMicrotasks(5);

  // Switch to session B while A's request is still in flight
  const btnB = h.viewEl.querySelectorAll(".session-item").find((b) => b.textContent.includes("Session B"));
  assert.ok(btnB, "expected Session B item");
  btnB.click();
  await flushMicrotasks(15);

  // Enter new draft + attachments in B and preview it
  promptIn.value = "Unsent draft for B";
  promptIn.dispatchEvent("input");
  exIn.value = "ex-b1";
  exIn.dispatchEvent("input");
  obsIn.value = "obs-b2";
  obsIn.dispatchEvent("input");
  codeIn.value = "repo:b.rs:42";
  codeIn.dispatchEvent("input");

  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks(10);
  const sendBtnB = findBtn(h.viewEl, "2. 确认放行发送", false);
  assert.ok(sendBtnB, "expected preview send button for session B");
  assert.match(h.viewEl.textContent, /#99999999/, "expected B preview hash");

  // Now resolve A's in-flight send
  sessionsUpdated = true;
  sendA.resolve(okJson({ session_id: "sess-a", reply: "Reply A", proposals: [{ id: "p1" }], observations: [], code_requests: [] }));
  await flushMicrotasks(20);

  // Must remain on session B with draft, attachments, and preview intact
  const currentBtn = h.viewEl.querySelectorAll(".session-item").find((b) => b.getAttribute("aria-current") === "true");
  assert.ok(currentBtn && currentBtn.textContent.includes("Session B"), "must stay on Session B after A completes");
  assert.match(h.viewEl.querySelector(".copilot-feed").textContent, /SESSION-B-FEED/, "feed must remain on Session B");
  assert.equal(promptIn.value, "Unsent draft for B", "B prompt draft must not be cleared");
  assert.equal(exIn.value, "ex-b1", "B exchange attachment must not be cleared");
  assert.equal(obsIn.value, "obs-b2", "B observation attachment must not be cleared");
  assert.equal(codeIn.value, "repo:b.rs:42", "B code attachment must not be cleared");
  assert.equal(sendBtnB.isConnected, true, "B valid preview must survive A completion");
  assert.match(h.statusEl.textContent, /已收到回复/, "A completion must still be reported truthfully");
});

test("F-01b: editing next question or attachments in same session while send is in flight preserves new draft and preview", async () => {
  const send1 = deferred();
  let turnCount = 1;
  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "pentest", autonomy_level: "copilot", outbound_level: "open" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "copilot", outbound_level: "open" }));
    if (url.endsWith("/agent/sessions")) return okJson([{ id: "sess-a", title: "Session A", updated_at: 100 + turnCount }]);
    if (url.endsWith("/agent/sessions/sess-a")) {
      const turns = [{ id: "t0", prompt: "Init", reply: "INIT-REPLY", proposals: [] }];
      if (turnCount >= 2) turns.push({ id: "t1", prompt: "First question", reply: "FIRST-REPLY-DONE", proposals: [] });
      return okJson({ id: "sess-a", title: "Session A", turns });
    }
    if (url.endsWith("/agent/ask") && init?.method === "POST") {
      const body = JSON.parse(init.body);
      if (!body.confirm) {
        return okJson({
          preview: true,
          service: "local",
          verdict: "allow",
          redactions: 0,
          bytes: 28,
          content_sha256: body.question.includes("Second") ? "hash-second-2222" : "hash-first-1111",
          messages: [{ role: "user", text: body.question }],
        });
      }
      return send1.promise;
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  const [modelIn, exIn, obsIn, codeIn] = h.viewEl.querySelectorAll('input[type="text"]');
  const promptIn = h.viewEl.querySelector("textarea");

  modelIn.value = "qwen2.5:14b";
  promptIn.value = "First question";
  exIn.value = "ex-1";
  promptIn.dispatchEvent("input");

  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks(10);
  findBtn(h.viewEl, "2. 确认放行发送", false).click();
  await flushMicrotasks(5);

  // While first request is still in flight, type next question, edit attachments, and preview it
  promptIn.value = "Second follow-up question";
  promptIn.dispatchEvent("input");
  exIn.value = "ex-2";
  exIn.dispatchEvent("input");
  obsIn.value = "obs-2";
  obsIn.dispatchEvent("input");
  codeIn.value = "repo:next.rs:7";
  codeIn.dispatchEvent("input");

  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks(10);
  const secondSendBtn = findBtn(h.viewEl, "2. 确认放行发送", false);
  assert.ok(secondSendBtn, "second draft should have its own preview");

  // First request completes
  turnCount = 2;
  send1.resolve(okJson({ session_id: "sess-a", reply: "FIRST-REPLY-DONE", proposals: [], observations: [], code_requests: [] }));
  await flushMicrotasks(20);

  // Newer draft, attachments, and preview must be preserved; feed should show first reply
  assert.equal(promptIn.value, "Second follow-up question");
  assert.equal(exIn.value, "ex-2");
  assert.equal(obsIn.value, "obs-2");
  assert.equal(codeIn.value, "repo:next.rs:7");
  assert.equal(secondSendBtn.isConnected, true, "second draft preview must not be cleared by first send completion");
  assert.match(h.viewEl.querySelector(".copilot-feed").textContent, /FIRST-REPLY-DONE/, "same session feed should still refresh to show completed reply");
});

test("F-01c: switching to New Session and drafting while old send is in flight keeps New Session and draft intact", async () => {
  const sendA = deferred();
  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "pentest", autonomy_level: "copilot", outbound_level: "open" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "copilot", outbound_level: "open" }));
    if (url.endsWith("/agent/sessions")) return okJson([{ id: "sess-a", title: "Session A", updated_at: 100 }]);
    if (url.endsWith("/agent/sessions/sess-a")) {
      return okJson({ id: "sess-a", title: "Session A", turns: [{ id: "t0", prompt: "Old", reply: "OLD-SESSION-FEED", proposals: [] }] });
    }
    if (url.endsWith("/agent/ask") && init?.method === "POST") {
      const body = JSON.parse(init.body);
      if (!body.confirm) {
        return okJson({ preview: true, service: "local", verdict: "allow", redactions: 0, bytes: 20, content_sha256: "hash-a", messages: [{ role: "user", text: body.question }] });
      }
      return sendA.promise;
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  const [modelIn, exIn] = h.viewEl.querySelectorAll('input[type="text"]');
  const promptIn = h.viewEl.querySelector("textarea");
  modelIn.value = "qwen2.5:14b";
  promptIn.value = "Question in A";
  promptIn.dispatchEvent("input");

  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks(10);
  findBtn(h.viewEl, "2. 确认放行发送", false).click();
  await flushMicrotasks(5);

  // Click "新会话" and start drafting
  findBtn(h.viewEl, "新会话").click();
  await flushMicrotasks(10);
  promptIn.value = "Brand new session draft";
  promptIn.dispatchEvent("input");
  exIn.value = "ex-new";
  exIn.dispatchEvent("input");

  // Resolve A's send
  sendA.resolve(okJson({ session_id: "sess-a", reply: "Done A", proposals: [], observations: [], code_requests: [] }));
  await flushMicrotasks(20);

  const selectedAfter = h.viewEl.querySelectorAll(".session-item").find((b) => b.getAttribute("aria-current") === "true");
  assert.equal(Boolean(selectedAfter), false, "must stay in New Session without selecting Session A");
  assert.match(h.viewEl.querySelector(".copilot-feed").textContent, /新会话/, "feed must remain in New Session state");
  assert.equal(promptIn.value, "Brand new session draft", "New Session prompt draft must be preserved");
  assert.equal(exIn.value, "ex-new", "New Session attachments must be preserved");
  assert.match(h.statusEl.textContent, /已收到回复/);
});

test("F-01d: normal send without edits or switches clears draft and preview, and New Session binds returned session_id", async () => {
  let created = false;
  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "pentest", autonomy_level: "copilot", outbound_level: "open" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "copilot", outbound_level: "open" }));
    if (url.endsWith("/agent/sessions")) {
      return okJson(created ? [{ id: "sess-new-1", title: "First New", updated_at: 200 }] : []);
    }
    if (url.endsWith("/agent/sessions/sess-new-1")) {
      return okJson({
        id: "sess-new-1",
        title: "First New",
        turns: [{ id: "t-new", prompt: "Start fresh", reply: "NEW-SESSION-REPLY", proposals: [] }],
      });
    }
    if (url.endsWith("/agent/ask") && init?.method === "POST") {
      const body = JSON.parse(init.body);
      if (!body.confirm) {
        return okJson({ preview: true, service: "local", verdict: "allow", redactions: 0, bytes: 20, content_sha256: "hash-new", messages: [{ role: "user", text: body.question }] });
      }
      created = true;
      return okJson({ session_id: "sess-new-1", reply: "NEW-SESSION-REPLY", proposals: [], observations: [], code_requests: [] });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  const [modelIn, exIn, obsIn, codeIn] = h.viewEl.querySelectorAll('input[type="text"]');
  const promptIn = h.viewEl.querySelector("textarea");
  modelIn.value = "qwen2.5:14b";
  exIn.value = "ex-1";
  obsIn.value = "obs-1";
  codeIn.value = "repo:a.rs:1";
  promptIn.value = "Start fresh";
  promptIn.dispatchEvent("input");

  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks(10);
  findBtn(h.viewEl, "2. 确认放行发送", false).click();
  await flushMicrotasks(20);

  assert.equal(promptIn.value, "", "normal send must clear prompt");
  assert.equal(exIn.value, "", "normal send must clear exchange input");
  assert.equal(obsIn.value, "", "normal send must clear observation input");
  assert.equal(codeIn.value, "", "normal send must clear code input");
  assert.equal(findBtn(h.viewEl, "2. 确认放行发送", false), undefined, "normal send must clear preview");
  const currentBtn = h.viewEl.querySelectorAll(".session-item").find((b) => b.getAttribute("aria-current") === "true");
  assert.ok(currentBtn && currentBtn.textContent.includes("First New"), "first New Session send must select returned session_id");
  assert.match(h.viewEl.querySelector(".copilot-feed").textContent, /NEW-SESSION-REPLY/);
  assert.match(h.statusEl.textContent, /已收到回复/);
});

// =========================================================================
// F-02: Autonomous run polling recovers from transient errors with capped backoff
// =========================================================================

test("F-02a: autonomous run poll recovers after transient runs 503, updates state, clears notice, and preserves editor/focus/preview", async () => {
  let runsCalls = 0;
  const posts = [];
  const h = createHarness(async (url, init) => {
    if (init?.method === "POST") posts.push(url);
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "research", autonomy_level: "autonomous", outbound_level: "controlled" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "autonomous", outbound_level: "controlled" }));
    if (url.endsWith("/agent/sessions")) {
      return okJson([{ id: "s-run", title: "Auto Goal", updated_at: 100 + runsCalls * 10 }]);
    }
    if (url.endsWith("/agent/sessions/s-run")) {
      return okJson({
        id: "s-run",
        title: "Auto Goal",
        turns: [{ id: `t-${runsCalls}`, prompt: "Auto", reply: `RUN-TURN-${runsCalls}`, proposals: [] }],
      });
    }
    if (url.endsWith("/agent/runs")) {
      runsCalls += 1;
      if (runsCalls === 2) return errJson(503, "Service temporarily unavailable");
      return okJson([{
        id: "run-1",
        session_id: "s-run",
        goal: "Recoverable autonomous run",
        service: "local",
        model: "qwen2.5:14b",
        status: "running",
        driver_active: true,
        turns: runsCalls,
        max_turns: 10,
        requests: runsCalls,
        max_requests: 20,
      }]);
    }
    if (url.endsWith("/agent/ask") && init?.method === "POST") {
      return okJson({
        preview: true,
        service: "local",
        verdict: "needs_approval",
        redactions: 1,
        bytes: 40,
        content_sha256: "hash-keep-me",
        messages: [{ role: "user", text: "draft" }],
      });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  }, {}, { fakeTimers: true });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  const [modelIn, exIn, obsIn, codeIn] = h.viewEl.querySelectorAll('input[type="text"]');
  const promptIn = h.viewEl.querySelector("textarea");
  modelIn.value = "qwen2.5:14b";
  exIn.value = "ex-7";
  obsIn.value = "obs-8";
  codeIn.value = "repo:f.rs:9";
  promptIn.value = "Keep my draft across 503";

  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks(15);
  const sendBtn = findBtn(h.viewEl, "2. 确认放行发送", false);
  const approveIn = h.viewEl.querySelectorAll('input[type="text"]').find((i) => (i.getAttribute("placeholder") || "").includes("放行理由"));
  approveIn.value = "approved";
  approveIn.focus();
  const postCountBeforePoll = posts.length;

  // Normal initial poll scheduled at 2500ms
  assert.equal(h.timers.size, 1);
  assert.equal([...h.timers.values()][0].ms, 2500);

  // 1st poll fails with 503
  await h.flushTimers();
  assert.equal(runsCalls, 2);
  assert.equal(h.timers.size, 1, "transient runs 503 must schedule a retry timer");
  const retryDelay = [...h.timers.values()][0].ms;
  assert.ok(retryDelay > 2500, `expected backoff delay > 2500ms, got ${retryDelay}`);
  assert.match(h.viewEl.textContent, /重试|连接异常/, "must show non-blocking poll retry notice");

  // Editor, draft, attachments, focus, and valid preview must remain intact during error
  assert.equal(promptIn.isConnected, true);
  assert.equal(sendBtn.isConnected, true);
  assert.equal(h.document.activeElement, approveIn);
  assert.equal(promptIn.value, "Keep my draft across 503");
  assert.equal(exIn.value, "ex-7");
  assert.equal(obsIn.value, "obs-8");
  assert.equal(codeIn.value, "repo:f.rs:9");
  assert.equal(posts.length, postCountBeforePoll, "retry must only read state, never POST");

  // 2nd poll recovers
  await h.flushTimers();
  assert.equal(runsCalls, 3, "retry must execute and recover");
  assert.match(h.viewEl.textContent, /3\/10 轮/, "run progress must update after recovery");
  assert.match(h.viewEl.textContent, /RUN-TURN-3/, "session feed must update after recovery");
  assert.doesNotMatch(h.viewEl.textContent, /重试|连接异常/, "retry notice must clear after recovery");
  assert.equal(h.statusEl.classList.contains("error"), false, "error status must clear after recovery");
  assert.equal(h.timers.size, 1, "active run must resume normal polling");
  assert.equal([...h.timers.values()][0].ms, 2500, "poll interval must reset to 2500ms after recovery");
  assert.equal(promptIn.isConnected, true);
  assert.equal(sendBtn.isConnected, true);
  assert.equal(h.document.activeElement, approveIn);
  assert.equal(posts.length, postCountBeforePoll, "recovery must never trigger POST requests");
});

test("F-02b: autonomous run poll recovers after transient sessions failure", async () => {
  let sessionsCalls = 0;
  let runsCalls = 0;
  const h = createHarness(async (url) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "research", autonomy_level: "autonomous", outbound_level: "open" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "autonomous" }));
    if (url.endsWith("/agent/sessions")) {
      sessionsCalls += 1;
      if (sessionsCalls === 2) return errJson(502, "Bad gateway on sessions");
      return okJson([{ id: "s-run", title: `Auto Session #${sessionsCalls}`, updated_at: 100 + sessionsCalls * 10 }]);
    }
    if (url.endsWith("/agent/sessions/s-run")) {
      return okJson({ id: "s-run", title: "Auto Session", turns: [{ id: "t1", prompt: "P", reply: `SESS-TURN-${sessionsCalls}`, proposals: [] }] });
    }
    if (url.endsWith("/agent/runs")) {
      runsCalls += 1;
      return okJson([{
        id: "run-1",
        session_id: "s-run",
        goal: "Goal",
        service: "local",
        model: "qwen2.5",
        status: "running",
        driver_active: true,
        turns: runsCalls,
        max_turns: 10,
        requests: runsCalls,
        max_requests: 20,
      }]);
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  }, {}, { fakeTimers: true });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  // First poll fails on sessions
  await h.flushTimers();
  assert.equal(sessionsCalls, 2);
  assert.equal(h.timers.size, 1, "transient sessions failure must schedule retry");
  assert.match(h.viewEl.textContent, /重试|连接异常/);

  // Next poll recovers
  await h.flushTimers();
  assert.equal(sessionsCalls, 3);
  assert.match(h.viewEl.textContent, /Auto Session #3/, "sessions list must update after recovery");
  assert.doesNotMatch(h.viewEl.textContent, /重试|连接异常/);
  assert.equal([...h.timers.values()][0].ms, 2500);
});

test("F-02c: repeated poll failures apply capped backoff without overlapping timers or concurrent requests", async () => {
  let runsCalls = 0;
  let shouldFail = true;
  let pendingRuns = null;
  let inFlightRuns = 0;
  let maxConcurrentRuns = 0;

  const h = createHarness(async (url) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "research", autonomy_level: "autonomous", outbound_level: "open" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "autonomous" }));
    if (url.endsWith("/agent/sessions")) return okJson([{ id: "s1", title: "S1", updated_at: 100 }]);
    if (url.endsWith("/agent/sessions/s1")) return okJson({ id: "s1", title: "S1", turns: [] });
    if (url.endsWith("/agent/runs")) {
      runsCalls += 1;
      inFlightRuns += 1;
      maxConcurrentRuns = Math.max(maxConcurrentRuns, inFlightRuns);
      try {
        if (runsCalls === 1) {
          return okJson([{ id: "r1", session_id: "s1", goal: "G", status: "running", driver_active: true, turns: 1, max_turns: 10, requests: 1, max_requests: 20 }]);
        }
        if (pendingRuns) {
          const res = await pendingRuns.promise;
          pendingRuns = null;
          return res;
        }
        if (shouldFail) return errJson(503, "down");
        return okJson([{ id: "r1", session_id: "s1", goal: "G", status: "running", driver_active: true, turns: 2, max_turns: 10, requests: 2, max_requests: 20 }]);
      } finally {
        inFlightRuns -= 1;
      }
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  }, {}, { fakeTimers: true });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  // Verify no timer exists while a poll request is in flight
  pendingRuns = deferred();
  const [firstTimer] = [...h.timers.values()];
  h.timers.clear();
  firstTimer.fn();
  await flushMicrotasks(5);
  assert.equal(h.timers.size, 0, "no retry timer may overlap an in-flight poll");
  pendingRuns.resolve(errJson(503, "down"));
  await flushMicrotasks(15);

  const delays = [[...h.timers.values()][0].ms];
  for (let i = 0; i < 4; i++) {
    assert.equal(h.timers.size, 1, `must keep exactly one timer after failure ${i + 1}`);
    await h.flushTimers();
    assert.equal(h.timers.size, 1, `must keep exactly one timer after failure ${i + 2}`);
    delays.push([...h.timers.values()][0].ms);
  }

  assert.equal(maxConcurrentRuns, 1, "poll requests must never run concurrently");
  assert.ok(delays[0] > 2500, `first backoff should exceed base interval: ${delays}`);
  assert.ok(delays[1] >= delays[0] && delays[2] >= delays[1], `backoff should be non-decreasing: ${delays}`);
  assert.equal(delays[3], delays[4], `backoff must hit an upper cap: ${delays}`);
  assert.ok(delays[4] <= 30000, `backoff cap must stay bounded: ${delays[4]}`);

  // Recovery resets back to 2500ms
  shouldFail = false;
  await h.flushTimers();
  assert.equal(h.timers.size, 1);
  assert.equal([...h.timers.values()][0].ms, 2500, "recovery must restore 2500ms normal poll interval");
});

test("F-02d: leaving copilot, switching project, or switching tab cancels retry timers and blocks stale updates", async () => {
  const runChecks = async (leaveAction) => {
    let p1RunsCalls = 0;
    const h = createHarness(async (url) => {
      if (url === "/api/projects") {
        return okJson([
          { id: "p1", name: "P1", status: "active", scenario: "research", autonomy_level: "autonomous", outbound_level: "open" },
          { id: "p2", name: "P2", status: "active", scenario: "research", autonomy_level: "copilot", outbound_level: "strict" },
        ]);
      }
      if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "autonomous" }));
      if (url.endsWith("/agent/sessions")) return okJson([{ id: "s1", title: "S1", updated_at: 100 }]);
      if (url.endsWith("/agent/sessions/s1")) return okJson({ id: "s1", title: "S1", turns: [] });
      if (url === "/api/projects/p1/agent/runs") {
        p1RunsCalls += 1;
        if (p1RunsCalls === 2) return errJson(503, "transient");
        return okJson([{ id: "r1", session_id: "s1", goal: "G1", status: "running", driver_active: true, turns: p1RunsCalls, max_turns: 10, requests: 1, max_requests: 20 }]);
      }
      if (url === "/api/projects/p2/agent/runs") return okJson([]);
      return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
    }, {}, { fakeTimers: true });

    await h.run("start()");
    h.run('state.view = "copilot";');
    await h.run("render()");
    await flushMicrotasks(15);

    // Trigger 503 -> enters retry wait
    await h.flushTimers();
    assert.equal(p1RunsCalls, 2);
    assert.equal(h.timers.size, 1);

    // Leave while waiting for retry
    await leaveAction(h);
    await flushMicrotasks(15);

    const callsAfterLeave = p1RunsCalls;
    assert.equal(h.timers.size, 0, "stale retry timer must be cleared upon leaving");
    await h.flushTimers();
    assert.equal(p1RunsCalls, callsAfterLeave, "stale retry must not issue any more requests for p1");
  };

  // 1. Switch tab to outbound settings
  await runChecks(async (h) => {
    findBtn(h.viewEl, "外发网关与模型设置").click();
  });

  // 2. Switch view away from copilot
  await runChecks(async (h) => {
    h.run('state.view = "overview";');
    await h.run("render()");
  });

  // 3. Switch project to p2
  await runChecks(async (h) => {
    h.run('state.pid = "p2";');
    await h.run("render()");
  });
});

test("F-02e: recovery stops polling when run completes or becomes interrupted without auto-resuming or reposting", async () => {
  const verifyTerminalState = async (recoveredRun, expectedPattern) => {
    let runsCalls = 0;
    const posts = [];
    const h = createHarness(async (url, init) => {
      if (init?.method === "POST") posts.push({ url, body: init.body });
      if (url === "/api/projects") {
        return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "research", autonomy_level: "autonomous", outbound_level: "controlled" }]);
      }
      if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "autonomous", outbound_level: "controlled" }));
      if (url.endsWith("/agent/sessions")) return okJson([{ id: "s1", title: "S1", updated_at: 100 + runsCalls }]);
      if (url.endsWith("/agent/sessions/s1")) return okJson({ id: "s1", title: "S1", turns: [] });
      if (url.endsWith("/agent/runs")) {
        runsCalls += 1;
        if (runsCalls === 1) {
          return okJson([{ id: "r1", session_id: "s1", goal: "Task", status: "running", driver_active: true, turns: 1, max_turns: 10, requests: 1, max_requests: 20 }]);
        }
        if (runsCalls === 2) return errJson(503, "temporary outage");
        return okJson([recoveredRun]);
      }
      return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
    }, {}, { fakeTimers: true });

    await h.run("start()");
    h.run('state.view = "copilot";');
    await h.run("render()");
    await flushMicrotasks(15);

    // 1st poll fails -> retry scheduled
    await h.flushTimers();
    assert.equal(h.timers.size, 1);

    // Retry succeeds with finished or interrupted run -> must stop polling
    await h.flushTimers();
    assert.equal(runsCalls, 3);
    assert.match(h.viewEl.textContent, expectedPattern);
    assert.doesNotMatch(h.viewEl.textContent, /重试|连接异常/);
    assert.equal(h.timers.size, 0, "must stop polling once run is completed or interrupted");
    assert.equal(posts.length, 0, "must never auto-resume or repost during recovery");
  };

  await verifyTerminalState(
    { id: "r1", session_id: "s1", goal: "Task", status: "completed", driver_active: false, turns: 3, max_turns: 10, requests: 3, max_requests: 20 },
    /已完成/,
  );

  await verifyTerminalState(
    { id: "r1", session_id: "s1", goal: "Task", status: "running", driver_active: false, interrupted: true, turns: 2, max_turns: 10, requests: 2, max_requests: 20 },
    /中断待恢复/,
  );
});

// =========================================================================
// Recheck regressions: E1 (new session draft binding), E2 (terminal feed retry),
// E3 (cancel/settle overlapping poll requests), E4 (no literal "null" text nodes)
// =========================================================================

test("RC-01: editing follow-up draft during first New Session send binds returned session_id without losing draft", async () => {
  const send1 = deferred();
  let created = false;
  const previewPayloads = [];
  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "pentest", autonomy_level: "copilot", outbound_level: "open" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "copilot", outbound_level: "open" }));
    if (url.endsWith("/agent/sessions")) {
      return okJson(created ? [{ id: "s1", title: "First New Session", updated_at: 200 }] : []);
    }
    if (url.endsWith("/agent/sessions/s1")) {
      return okJson({
        id: "s1",
        title: "First New Session",
        turns: [{ id: "t1", prompt: "First Q", reply: "FIRST-CREATED-REPLY", proposals: [] }],
      });
    }
    if (url.endsWith("/agent/ask") && init?.method === "POST") {
      const body = JSON.parse(init.body);
      if (!body.confirm) {
        previewPayloads.push(body);
        return okJson({
          preview: true,
          service: "local",
          verdict: "allow",
          redactions: 0,
          bytes: 24,
          content_sha256: `hash-${previewPayloads.length}`,
          messages: [{ role: "user", text: body.question }],
        });
      }
      return send1.promise;
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  const [modelIn, exIn] = h.viewEl.querySelectorAll('input[type="text"]');
  const promptIn = h.viewEl.querySelector("textarea");
  modelIn.value = "qwen2.5:14b";
  promptIn.value = "First Q";
  promptIn.dispatchEvent("input");

  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks(10);
  findBtn(h.viewEl, "2. 确认放行发送", false).click();
  await flushMicrotasks(5);

  // While first New Session request is in flight, write follow-up draft without switching session
  promptIn.value = "Follow-up Q in same new session";
  promptIn.dispatchEvent("input");
  exIn.value = "ex-follow";
  exIn.dispatchEvent("input");

  // First request completes and returns session_id "s1"
  created = true;
  send1.resolve(okJson({ session_id: "s1", reply: "FIRST-CREATED-REPLY", proposals: [], observations: [], code_requests: [] }));
  await flushMicrotasks(20);

  // Follow-up draft must remain intact, while newly created session s1 is bound and displayed
  assert.equal(promptIn.value, "Follow-up Q in same new session", "follow-up draft must not be cleared");
  assert.equal(exIn.value, "ex-follow", "follow-up attachment must not be cleared");
  const activeBtn = h.viewEl.querySelectorAll(".session-item").find((b) => b.getAttribute("aria-current") === "true");
  assert.ok(activeBtn && activeBtn.textContent.includes("First New Session"), "must bind newly created session s1");
  assert.match(h.viewEl.querySelector(".copilot-feed").textContent, /FIRST-CREATED-REPLY/, "feed must display first reply");

  // Next preview must target session_id "s1" instead of null
  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks(10);
  assert.equal(previewPayloads.at(-1).session_id, "s1", "follow-up preview must bind to s1");
});

test("RC-01b: explicitly clicking New Session again while first New Session send is in flight does not steal selection", async () => {
  const send1 = deferred();
  let created = false;
  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "pentest", autonomy_level: "copilot", outbound_level: "open" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "copilot", outbound_level: "open" }));
    if (url.endsWith("/agent/sessions")) {
      return okJson(created ? [{ id: "s1", title: "Created S1", updated_at: 200 }] : []);
    }
    if (url.endsWith("/agent/sessions/s1")) {
      return okJson({ id: "s1", title: "Created S1", turns: [{ id: "t1", prompt: "Q1", reply: "R1", proposals: [] }] });
    }
    if (url.endsWith("/agent/ask") && init?.method === "POST") {
      const body = JSON.parse(init.body);
      if (!body.confirm) {
        return okJson({ preview: true, service: "local", verdict: "allow", redactions: 0, bytes: 20, content_sha256: "h1", messages: [{ role: "user", text: body.question }] });
      }
      return send1.promise;
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  const [modelIn] = h.viewEl.querySelectorAll('input[type="text"]');
  const promptIn = h.viewEl.querySelector("textarea");
  modelIn.value = "qwen2.5:14b";
  promptIn.value = "First Q";
  promptIn.dispatchEvent("input");

  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks(10);
  findBtn(h.viewEl, "2. 确认放行发送", false).click();
  await flushMicrotasks(5);

  // User explicitly clicks "新会话" to start another separate session
  findBtn(h.viewEl, "新会话").click();
  await flushMicrotasks(10);
  promptIn.value = "Separate brand new session";
  promptIn.dispatchEvent("input");

  created = true;
  send1.resolve(okJson({ session_id: "s1", reply: "R1", proposals: [], observations: [], code_requests: [] }));
  await flushMicrotasks(20);

  const activeBtn = h.viewEl.querySelectorAll(".session-item").find((b) => b.getAttribute("aria-current") === "true");
  assert.equal(Boolean(activeBtn), false, "explicit New Session click must prevent old send from stealing selection");
  assert.equal(promptIn.value, "Separate brand new session");
});

test("RC-02: terminal run detail 503 preserves old feed, shows recoverable notice, retries detail, and stops once recovered", async () => {
  let sessionsCalls = 0;
  let runsCalls = 0;
  let detailCalls = 0;
  const h = createHarness(async (url) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "research", autonomy_level: "autonomous", outbound_level: "open" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "autonomous" }));
    if (url.endsWith("/agent/sessions")) {
      sessionsCalls += 1;
      return okJson([{ id: "s1", title: "Run Session", updated_at: sessionsCalls >= 2 ? 200 : 100 }]);
    }
    if (url.endsWith("/agent/runs")) {
      runsCalls += 1;
      if (runsCalls === 1) {
        return okJson([{ id: "r1", session_id: "s1", goal: "Task", status: "running", driver_active: true, turns: 1, max_turns: 10, requests: 1, max_requests: 20 }]);
      }
      return okJson([{ id: "r1", session_id: "s1", goal: "Task", status: "completed", driver_active: false, turns: 2, max_turns: 10, requests: 2, max_requests: 20 }]);
    }
    if (url.endsWith("/agent/sessions/s1")) {
      detailCalls += 1;
      if (detailCalls === 1) {
        return okJson({ id: "s1", title: "Run Session", turns: [{ id: "t1", prompt: "Step 1", reply: "OLD reply", proposals: [] }] });
      }
      if (detailCalls === 2) {
        return errJson(503, "Session detail temporarily unavailable");
      }
      return okJson({
        id: "s1",
        title: "Run Session",
        turns: [
          { id: "t1", prompt: "Step 1", reply: "OLD reply", proposals: [] },
          { id: "t2", prompt: "Step 2", reply: "FINAL-RECOVERED-REPLY", proposals: [] },
        ],
      });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  }, {}, { fakeTimers: true });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  assert.match(h.viewEl.querySelector(".copilot-feed").textContent, /OLD reply/);

  // Poll gets completed run + updated session timestamp, but session detail GET returns 503
  await h.flushTimers();
  assert.equal(detailCalls, 2);
  assert.match(h.viewEl.textContent, /已完成/, "run card should still reflect completed status");
  assert.match(h.viewEl.querySelector(".copilot-feed").textContent, /OLD reply/, "old feed must remain intact on detail 503");
  assert.match(h.viewEl.textContent, /重试|异常/, "must show recoverable notice when terminal detail fetch fails");
  assert.equal(h.timers.size, 1, "must schedule retry for failed terminal session detail sync");

  // Retry succeeds and recovers final reply, then stops polling completely
  await h.flushTimers();
  assert.equal(detailCalls, 3, "retry must re-fetch session detail");
  assert.match(h.viewEl.querySelector(".copilot-feed").textContent, /FINAL-RECOVERED-REPLY/, "final reply must appear after detail recovery");
  assert.doesNotMatch(h.viewEl.textContent, /重试|异常/, "error notice must clear after detail recovery");
  assert.equal(h.timers.size, 0, "must stop all polling once terminal detail is synced");
});

test("RC-03: fast-failing sessions 503 aborts pending sibling runs request so retries never overlap pending requests", async () => {
  let sessionsCalls = 0;
  let runsCalls = 0;
  const runsSignals = [];
  const pendingRuns = [];

  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "research", autonomy_level: "autonomous", outbound_level: "open" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "autonomous" }));
    if (url.endsWith("/agent/sessions")) {
      sessionsCalls += 1;
      if (sessionsCalls === 1) return okJson([{ id: "s1", title: "S1", updated_at: 100 }]);
      return errJson(503, "sessions fast 503");
    }
    if (url.endsWith("/agent/sessions/s1")) return okJson({ id: "s1", title: "S1", turns: [] });
    if (url.endsWith("/agent/runs")) {
      runsCalls += 1;
      if (runsCalls === 1) {
        return okJson([{ id: "r1", session_id: "s1", goal: "G", status: "running", driver_active: true, turns: 1, max_turns: 10, requests: 1, max_requests: 20 }]);
      }
      runsSignals.push(init?.signal || null);
      const d = deferred();
      pendingRuns.push(d);
      return d.promise;
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  }, {}, { fakeTimers: true });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  // Trigger two backoff cycles where sessions immediately 503s while runs hangs
  await h.flushTimers();
  assert.equal(runsSignals.length, 1);
  assert.ok(runsSignals[0], "poll requests must pass an AbortSignal");
  assert.equal(runsSignals[0].aborted, true, "sibling hanging runs request must be aborted when sessions fails");

  await h.flushTimers();
  assert.equal(runsSignals.length, 2);
  assert.equal(runsSignals[1].aborted, true, "second hanging runs request must also be aborted before next retry");
  assert.equal(h.timers.size, 1, "exactly one retry timer must be active");
});

test("RC-04: normal Copilot sidebar, manual New Session, and repo outline never render literal null text nodes", async () => {
  const hasLiteralNullText = (root) => {
    const hits = [];
    const walk = (n) => {
      if (n.tagName === "#TEXT" && (n._text === "null" || n._text === "undefined")) {
        hits.push(n._text);
      }
      for (const c of n.children || []) walk(c);
    };
    walk(root);
    return hits;
  };

  // 1. Copilot with <= 8 runs and no pollError + manual mode New Session
  const h = createHarness(async (url) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "pentest", autonomy_level: "manual", outbound_level: "strict" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "manual", outbound_level: "strict" }));
    if (url.endsWith("/agent/sessions")) return okJson([]);
    if (url.endsWith("/agent/runs")) return okJson([]);
    if (url.endsWith("/repos")) return okJson([{ id: "repo1", name: "app-src", snapshot_path: "/tmp/s", commit_hash: "abc", created_at: 100 }]);
    if (url.endsWith("/repos/repo1/outline")) return okJson({ files: 1, symbols: [{ kind: "fn", name: "login", file_path: "auth.rs", start_line: 1, end_line: 10 }], skipped: [] });
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);
  assert.deepEqual(hasLiteralNullText(h.viewEl), [], "Copilot view must not render literal null text nodes");

  // 2. Repos view outline with <= 300 symbols and 0 skipped files
  h.run('state.view = "repos";');
  await h.run("render()");
  await flushMicrotasks(15);
  const firstRepo = h.viewEl.querySelector("tbody tr");
  if (firstRepo) firstRepo.click();
  await flushMicrotasks(15);
  assert.deepEqual(hasLiteralNullText(h.viewEl), [], "Repos view must not render literal null text nodes");
});

// =========================================================================
// Recheck-2 regressions: E1 (switching session during delayed poll feed),
// E2 (terminal run with unchanged session timestamp), E3 (proposal status executed)
// =========================================================================

test("RC2-01 (E1): switching to session B while A poll detail is delayed keeps polling alive and preserves B draft, focus, and preview", async () => {
  let runsCalls = 0;
  let aDetailCalls = 0;
  const delayedADetail = deferred();

  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "research", autonomy_level: "autonomous", outbound_level: "controlled" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "autonomous", outbound_level: "controlled" }));
    if (url.endsWith("/agent/sessions")) {
      return okJson([
        { id: "sess-a", title: "Session A", updated_at: 200 },
        { id: "sess-b", title: "Session B", updated_at: 100 },
      ]);
    }
    if (url.endsWith("/agent/runs")) {
      runsCalls += 1;
      return okJson([{
        id: "run-a",
        session_id: "sess-a",
        goal: "Run on A",
        service: "local",
        model: "qwen2.5",
        status: runsCalls >= 3 ? "succeeded" : "running",
        driver_active: runsCalls < 3,
        turns: runsCalls,
        max_turns: 5,
        requests: runsCalls,
        max_requests: 10,
      }]);
    }
    if (url.endsWith("/agent/sessions/sess-a")) {
      aDetailCalls += 1;
      if (aDetailCalls === 1) {
        return okJson({ id: "sess-a", title: "Session A", turns: [{ id: "t-a1", prompt: "A1", reply: "SESSION-A-TURN-1", proposals: [] }] });
      }
      return delayedADetail.promise;
    }
    if (url.endsWith("/agent/sessions/sess-b")) {
      return okJson({ id: "sess-b", title: "Session B", turns: [{ id: "t-b1", prompt: "B1", reply: "SESSION-B-FEED", proposals: [] }] });
    }
    if (url.endsWith("/agent/ask") && init?.method === "POST") {
      return okJson({
        preview: true,
        service: "local",
        verdict: "allow",
        redactions: 0,
        bytes: 24,
        content_sha256: "bbbb99998888",
        messages: [{ role: "user", text: "draft B" }],
      });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  }, {}, { fakeTimers: true });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  assert.equal(runsCalls, 1);
  assert.equal(aDetailCalls, 1);

  // Trigger poll #1 -> starts delayed detail fetch for sess-a
  const [firstTimer] = [...h.timers.values()];
  h.timers.clear();
  firstTimer.fn();
  await flushMicrotasks(10);
  assert.equal(runsCalls, 2);
  assert.equal(aDetailCalls, 2, "poll should have started delayed detail request for sess-a");

  // Switch to session B while A's poll detail is still pending
  const btnB = h.viewEl.querySelectorAll(".session-item").find((b) => b.textContent.includes("Session B"));
  assert.ok(btnB, "expected Session B item");
  btnB.click();
  await flushMicrotasks(15);
  assert.match(h.viewEl.querySelector(".copilot-feed").textContent, /SESSION-B-FEED/);

  // Draft in B, preview, and focus textarea
  const [modelIn, exIn] = h.viewEl.querySelectorAll('input[type="text"]');
  const promptIn = h.viewEl.querySelector("textarea");
  modelIn.value = "qwen2.5";
  exIn.value = "ex-b";
  promptIn.value = "Draft for B during A stale detail";
  findBtn(h.viewEl, "1. 预览外发", false).click();
  await flushMicrotasks(15);
  const sendBtnB = findBtn(h.viewEl, "2. 确认放行发送", false);
  assert.ok(sendBtnB, "expected B preview");
  promptIn.focus();

  // Release delayed A detail response (stale)
  delayedADetail.resolve(okJson({
    id: "sess-a",
    title: "Session A",
    turns: [{ id: "t-a2", prompt: "A2", reply: "STALE-A-SHOULD-NOT-SHOW", proposals: [] }],
  }));
  await flushMicrotasks(15);

  // Stale A detail must be discarded, B stays intact, and poll timer MUST still be scheduled
  assert.doesNotMatch(h.viewEl.querySelector(".copilot-feed").textContent, /STALE-A-SHOULD-NOT-SHOW/);
  assert.match(h.viewEl.querySelector(".copilot-feed").textContent, /SESSION-B-FEED/);
  assert.equal(h.timers.size, 1, "active run polling must continue after stale detail from A is discarded");

  // Next poll executes, observes run succeeded, updates sidebar, and preserves B draft/focus/preview
  await h.flushTimers();
  assert.equal(runsCalls, 3, "polling must continue fetching runs after switching to B");
  assert.match(h.viewEl.textContent, /已完成/, "finished run status must update in sidebar");
  assert.equal(h.timers.size, 0, "polling stops once run finishes");
  assert.equal(promptIn.isConnected, true);
  assert.equal(promptIn.value, "Draft for B during A stale detail");
  assert.equal(exIn.value, "ex-b");
  assert.equal(h.document.activeElement, promptIn);
  assert.equal(sendBtnB.isConnected, true);
  const activeBtn = h.viewEl.querySelectorAll(".session-item").find((b) => b.getAttribute("aria-current") === "true");
  assert.ok(activeBtn && activeBtn.textContent.includes("Session B"), "must remain on Session B");
});

test("RC2-02 (E2 + E3): terminal run transition with unchanged session updated_at syncs final executed proposal and retries if detail 503s", async () => {
  const runScenario = async (failTerminalDetailOnce) => {
    let runsCalls = 0;
    let detailCalls = 0;
    const posts = [];

    const h = createHarness(async (url, init) => {
      if (init?.method === "POST") posts.push(url);
      if (url === "/api/projects") {
        return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "research", autonomy_level: "autonomous", outbound_level: "open" }]);
      }
      if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "autonomous" }));
      // Session updated_at stays FIXED at 100 across the whole run!
      if (url.endsWith("/agent/sessions")) {
        return okJson([{ id: "s1", title: "Timeout Session", updated_at: 100 }]);
      }
      if (url.endsWith("/agent/runs")) {
        runsCalls += 1;
        if (runsCalls === 1) {
          return okJson([{
            id: "r1", session_id: "s1", goal: "Check /admin", service: "local", model: "qwen2.5",
            status: "running", driver_active: true, turns: 1, max_turns: 1, requests: 0, max_requests: 5,
          }]);
        }
        return okJson([{
          id: "r1", session_id: "s1", goal: "Check /admin", service: "local", model: "qwen2.5",
          status: "timed_out", driver_active: false, stop_reason: "turn limit reached",
          turns: 1, max_turns: 1, requests: 1, max_requests: 5,
        }]);
      }
      if (url.endsWith("/agent/sessions/s1")) {
        detailCalls += 1;
        if (detailCalls === 1) {
          return okJson({
            id: "s1",
            title: "Timeout Session",
            turns: [{
              id: "t1",
              prompt: "Check /admin",
              reply: "Proposing GET /admin",
              proposals: [{ id: "pr-1", method: "GET", url: "http://target/admin", status: "approved", headers: [], body: "" }],
            }],
          });
        }
        if (failTerminalDetailOnce && detailCalls === 2) {
          return errJson(503, "detail temporarily down on timeout");
        }
        return okJson({
          id: "s1",
          title: "Timeout Session",
          turns: [{
            id: "t1",
            prompt: "Check /admin",
            reply: "Proposing GET /admin",
            proposals: [{
              id: "pr-1",
              method: "GET",
              url: "http://target/admin",
              status: "executed",
              exchange_id: "ex-final-001",
              headers: [],
              body: "",
            }],
          }],
        });
      }
      return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
    }, {}, { fakeTimers: true });

    await h.run("start()");
    h.run('state.view = "copilot";');
    await h.run("render()");
    await flushMicrotasks(15);

    assert.match(h.viewEl.querySelector(".copilot-feed").textContent, /已批准/);

    // Poll observes running -> timed_out with unchanged session updated_at
    await h.flushTimers();
    assert.equal(runsCalls, 2);
    assert.equal(detailCalls, 2, "must fetch final session detail on active->terminal transition even when updated_at is unchanged");
    assert.match(h.viewEl.textContent, /已超时/);

    if (failTerminalDetailOnce) {
      // Old proposal remains visible with recoverable notice & scheduled detail retry
      assert.match(h.viewEl.querySelector(".copilot-feed").textContent, /已批准/);
      assert.match(h.viewEl.textContent, /会话详情读取异常|重试/);
      assert.equal(h.timers.size, 1, "failed terminal detail sync must schedule retry");

      // Retry recovers executed proposal and stops polling
      await h.flushTimers();
      assert.equal(detailCalls, 3);
      assert.doesNotMatch(h.viewEl.textContent, /会话详情读取异常|重试/);
    }

    // Verify E3: real backend status "executed" displays Chinese label with completed tag class "in"
    const propCard = h.viewEl.querySelector(".proposal-card");
    assert.ok(propCard, "expected proposal card");
    const statusBadge = propCard.querySelector(".proposal-head .tag");
    assert.ok(statusBadge, "expected proposal status badge");
    assert.equal(statusBadge.textContent, "已执行", "backend status 'executed' must map to '已执行'");
    assert.equal(statusBadge.classList.contains("in"), true, "backend status 'executed' must use completed 'in' tag style");
    assert.equal(statusBadge.classList.contains("warn"), false, "backend status 'executed' must not fall back to 'warn'");
    assert.match(propCard.textContent, /查看流量/, "executed proposal must expose exchange link without manual click");
    assert.equal(h.timers.size, 0, "must stop polling after final detail sync succeeds");
    assert.equal(posts.length, 0, "must never POST during terminal sync or recovery");
  };

  await runScenario(false);
  await runScenario(true);
});

// =========================================================================
// Recheck-3 regressions: traffic debounce cleanup & refreshChat concurrency/abort
// =========================================================================

test("RC3-01: leaving traffic view cancels pending search debounce timer and prevents post-leave fetch", async () => {
  const searchFetches = [];
  const h = createHarness(async (url) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "pentest", autonomy_level: "copilot", outbound_level: "controlled" }]);
    }
    if (url.includes("/exchanges")) {
      if (url.includes("url=admin")) searchFetches.push(url);
      return okJson([]);
    }
    if (url.endsWith("/proxy/status")) return okJson({ running: false });
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  }, {}, { fakeTimers: true });

  await h.run("start()");
  h.run('state.view = "traffic";');
  await h.run("render()");
  await flushMicrotasks(15);

  const search = h.viewEl.querySelector('input[type="search"]');
  assert.ok(search, "expected traffic search input");
  search.value = "admin";
  search.dispatchEvent("input");
  assert.equal(h.timers.size, 1, "debounce timer should be scheduled after typing");

  // Leave traffic view before 220ms debounce fires
  h.run('state.view = "overview";');
  await h.run("render()");
  await flushMicrotasks(15);

  assert.equal(h.timers.size, 0, "leaving traffic view must cancel pending search debounce timer");
  await h.flushTimers();
  assert.equal(searchFetches.length, 0, "cancelled debounce must not fetch filtered exchanges after leaving");
});

test("RC3-02: overlapping refreshChat aborts superseded requests and ignores out-of-order stale results", async () => {
  let runsCalls = 0;
  const firstRefreshRuns = deferred();
  const runsSignals = [];

  const h = createHarness(async (url, init) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "research", autonomy_level: "autonomous", outbound_level: "open" }]);
    }
    if (url.endsWith("/outbound")) return okJson(makeOutbound({ autonomy_level: "autonomous" }));
    if (url.endsWith("/agent/sessions")) return okJson([{ id: "s1", title: "S1", updated_at: 100 }]);
    if (url.endsWith("/agent/sessions/s1")) return okJson({ id: "s1", title: "S1", turns: [] });
    if (url.endsWith("/agent/runs")) {
      runsCalls += 1;
      if (runsCalls === 1) {
        return okJson([{ id: "r1", session_id: "s1", goal: "Task", status: "running", driver_active: true, turns: 1, max_turns: 10, requests: 1, max_requests: 20 }]);
      }
      runsSignals.push(init?.signal || null);
      if (runsCalls === 2) {
        // First manual refresh (from takeover) hangs
        return firstRefreshRuns.promise;
      }
      // Second manual refresh (from stop) finishes first with newer state
      return okJson([{ id: "r1", session_id: "s1", goal: "Task", status: "cancelled", driver_active: false, turns: 2, max_turns: 10, requests: 2, max_requests: 20 }]);
    }
    if (url.endsWith("/takeover") || url.endsWith("/stop")) {
      return okJson({ ok: true });
    }
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  }, {}, { fakeTimers: true });

  await h.run("start()");
  h.run('state.view = "copilot";');
  await h.run("render()");
  await flushMicrotasks(15);

  // Trigger first refreshChat via takeover
  findBtn(h.viewEl, "接管暂停").click();
  await flushMicrotasks(5);
  h.document.getElementById("ask-reason").value = "pause first";
  h.document.getElementById("ask-form").dispatchEvent("submit");
  await flushMicrotasks(10);
  assert.equal(runsCalls, 2, "first refreshChat should be in flight");

  // Trigger second refreshChat via stop while first refreshChat is still pending
  findBtn(h.viewEl, "紧急停止").click();
  await flushMicrotasks(5);
  h.document.getElementById("ask-reason").value = "stop now";
  h.document.getElementById("ask-form").dispatchEvent("submit");
  await flushMicrotasks(15);

  assert.equal(runsCalls, 3, "second refreshChat should have completed");
  assert.ok(runsSignals[0], "refreshChat must pass AbortSignal");
  assert.equal(runsSignals[0].aborted, true, "superseded refreshChat request must be aborted");
  assert.match(h.viewEl.textContent, /已取消/, "newer cancelled status must be displayed");

  // Even if first refreshChat's promise resolves late with stale "paused" state, it must not overwrite "cancelled"
  firstRefreshRuns.resolve(okJson([{ id: "r1", session_id: "s1", goal: "Task", status: "paused", driver_active: false, turns: 1, max_turns: 10, requests: 1, max_requests: 20 }]));
  await flushMicrotasks(15);
  assert.match(h.viewEl.textContent, /已取消/, "stale refreshChat result must not overwrite newer state");
  assert.doesNotMatch(h.viewEl.textContent, /已暂停 · 1\/10 轮/);
});

// =========================================================================
// Recheck-4 regressions: P2-01 (out-of-list exchange evidence jump),
// P2-02 (traffic refresh button error handling & visible notice)
// =========================================================================

test("RC4-01 (P2-01): viewing historical exchange evidence outside the 500-row list fetches its detail and surfaces errors", async () => {
  const detailCalls = [];
  const h = createHarness(async (url) => {
    if (url === "/api/projects") {
      return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "pentest", autonomy_level: "copilot", outbound_level: "controlled" }]);
    }
    if (url.endsWith("/findings")) {
      return okJson([{
        id: "f1", title: "Legacy SQLi", severity: "high", status: "confirmed",
        vuln_class: "sqli", origin: "human", updated_at: 100,
      }]);
    }
    if (url.endsWith("/findings/f1")) {
      return okJson({
        id: "f1", title: "Legacy SQLi", severity: "high", status: "confirmed",
        vuln_class: "sqli", origin: "human", updated_at: 100,
        evidence: [
          { id: "ev-1", kind: "http_exchange", caption: "Old request", http_exchange_id: "old-evidence" },
          { id: "ev-2", kind: "http_exchange", caption: "Deleted request", http_exchange_id: "old-missing" },
        ],
      });
    }
    if (url.includes("/exchanges?")) {
      // List only returns recent rows, not old-evidence
      return okJson([{
        id: "recent-1", method: "GET", url: "http://target/recent", status: 200,
        in_scope: true, origin: "human", started_at: 500, duration_ms: 12,
      }]);
    }
    if (url.endsWith("/exchanges")) return okJson([]);
    if (url.endsWith("/exchanges/old-evidence")) {
      detailCalls.push("old-evidence");
      return okJson({
        id: "old-evidence",
        method: "POST",
        url: "http://target/legacy-login?id=1",
        http_version: "HTTP/1.1",
        status: 500,
        duration_ms: 42,
        in_scope: true,
        origin: "human",
        source: "proxy",
        started_at: 10,
        request_headers: [["Host", "target"]],
        request_body: { text: "user=admin'", size: 11, truncated: false },
        response_headers: [["Content-Type", "text/plain"]],
        response_body: { text: "SQL syntax error near admin", size: 27, truncated: false },
      });
    }
    if (url.endsWith("/exchanges/old-missing")) {
      detailCalls.push("old-missing");
      return errJson(404, "exchange not found");
    }
    if (url.endsWith("/proxy/status")) return okJson({ running: false });
    return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
  });

  await h.run("start()");
  h.run('state.view = "findings";');
  await h.run("render()");
  await flushMicrotasks(15);

  // Open finding detail and click "查看流量" for old-evidence
  h.viewEl.querySelector("tbody tr").click();
  await flushMicrotasks(15);
  const viewTrafficBtns = h.viewEl.querySelectorAll("button").filter((b) => b.textContent.trim() === "查看流量");
  assert.equal(viewTrafficBtns.length, 2, "expected two evidence traffic buttons");
  viewTrafficBtns[0].click();
  assert.equal(h.run("location.hash"), "#traffic", "clicking 查看流量 must navigate to #traffic");
  // Fake harness location.hash does not auto-fire hashchange; mirror browser hashchange -> render()
  h.run('state.view = "traffic";');
  await h.run("render()");
  await flushMicrotasks(20);

  assert.deepEqual(detailCalls, ["old-evidence"], "must fetch detail directly when selectId is outside the recent list");
  assert.match(h.viewEl.textContent, /legacy-login/, "historical exchange URL must render in detail pane");
  assert.match(h.viewEl.textContent, /user=admin'/, "historical exchange request body must render");

  // Changing filter/search must clear pinned out-of-list id instead of refetching it
  const search = h.viewEl.querySelector('input[type="search"]');
  search.value = "recent";
  search.dispatchEvent("input");
  await flushMicrotasks(15);
  assert.deepEqual(detailCalls, ["old-evidence"]);

  // Now test error path when historical exchange detail returns 404
  h.run('go("traffic", { selectId: "old-missing" });');
  await flushMicrotasks(20);
  assert.deepEqual(detailCalls, ["old-evidence", "old-missing"]);
  assert.match(h.viewEl.textContent, /无法加载流量.*exchange not found/, "failed historical detail must display clear error in detail pane");
});

test("RC4-02 (P2-02): traffic refresh failure keeps existing rows, surfaces visible error without unhandled rejection, and clears on recovery", async () => {
  let listCalls = 0;
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on("unhandledRejection", onUnhandled);
  try {
    const h = createHarness(async (url) => {
      if (url === "/api/projects") {
        return okJson([{ id: "p1", name: "Demo", status: "active", scenario: "pentest", autonomy_level: "copilot", outbound_level: "controlled" }]);
      }
      if (url.endsWith("/proxy/status")) {
        return okJson({ running: true, same_project: true, project_id: "p1", addr: "127.0.0.1:8080", block: false });
      }
      if (url.includes("/exchanges?")) {
        listCalls += 1;
        if (listCalls === 2) return errJson(503, "injected refresh 503");
        return okJson([{
          id: `ex-${listCalls}`,
          method: "GET",
          url: `http://target/step-${listCalls}`,
          status: 200,
          in_scope: true,
          origin: "human",
          started_at: 100 + listCalls,
          duration_ms: 5,
        }]);
      }
      // Count endpoint succeeds even while list refresh fails
      if (url.endsWith("/exchanges")) {
        return okJson([{ id: "ex-1", origin: "human" }]);
      }
      return okJson(url.endsWith("/audit") ? { status: "intact", entries: 1 } : []);
    });

    await h.run("start()");
    h.run('state.view = "traffic";');
    await h.run("render()");
    await flushMicrotasks(15);

    assert.match(h.viewEl.textContent, /step-1/);
    const refreshBtn = findBtn(h.viewEl, "刷新流量");
    assert.ok(refreshBtn, "expected 刷新流量 button when proxy is running");

    // Trigger refresh -> list fails 503 while counts succeed
    refreshBtn.click();
    await flushMicrotasks(20);
    await new Promise((r) => setTimeout(r, 10));

    assert.equal(unhandled.length, 0, "refresh failure must not leak unhandled promise rejection");
    assert.match(h.viewEl.textContent, /step-1/, "existing traffic rows must stay visible on refresh failure");
    assert.equal(h.statusEl.classList.contains("error"), true, "refresh failure must show visible error status");
    assert.match(h.statusEl.textContent, /injected refresh 503/);
    assert.equal(refreshBtn.disabled, false, "refresh button must re-enable after failure");

    // Next refresh succeeds -> updates list and clears previous refresh error notice
    refreshBtn.click();
    await flushMicrotasks(20);
    assert.match(h.viewEl.textContent, /step-3/, "subsequent refresh must update rows");
    assert.equal(h.statusEl.classList.contains("error"), false, "successful refresh must clear prior refresh error");
  } finally {
    process.off("unhandledRejection", onUnhandled);
  }
});
