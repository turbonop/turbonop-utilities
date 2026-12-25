// The pages (pages.js) against a stand-in `vscode`: one per thing shown,
// links followed in place, Back and Forward, read again after a rebuild,
// and restored after a reload: `node test/pages.test.js`.
"use strict";

const assert = require("assert");
const path = require("path");
const Module = require("module");

const root = path.join(__dirname, "..");
const h = require("../lib/hexcavator.js");
const reports = require("../lib/report.js");

/** An event: `on(f)`, `fire(x)`. */
function event() {
  const all = [];
  return { on: (f) => (all.push(f), { dispose() {} }), fire: (x) => Promise.all(all.map((f) => f(x))) };
}

const made = { copied: null, saveAs: null, open: [], saved: [], wrote: [], uris: null, panels: [], watchers: [], serializers: {}, context: {}, errors: [], commands: {}, documents: {}, shown: [], warned: [], answer: undefined, browsed: [] };

function panel(viewType, title, viewColumn) {
  const [message, state, dispose] = [event(), event(), event()];
  let html = "";
  const p = {
    viewType,
    title,
    viewColumn,
    visible: true,
    active: true,
    revealed: 0,
    posted: [],
    webview: {
      cspSource: "self:",
      asWebviewUri: (u) => u.fsPath,
      postMessage: (m) => p.posted.push(m),
      onDidReceiveMessage: message.on,
      get html() {
        return html;
      },
      set html(text) {
        html = text;
        if (!made.starting) {
          p.listens();
        }
      },
    },
    onDidChangeViewState: state.on,
    onDidDispose: dispose.on,
    reveal: () => p.revealed++,
    dispose() {
      p.closed = true;
      dispose.fire();
    },
    // (What VS Code or the page does.)
    says: (m) => message.fire(m),
    listens: () => p.says({ command: "listening", visit: p.remembers().page.visit }),
    turn(on) {
      p.visible = p.active = on;
      return state.fire({ webviewPanel: p });
    },
    remembers: () => ({ page: JSON.parse(/data-page="([^"]*)"/.exec(p.webview.html)[1].replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&")) }),
    of: (kind) => p.posted.filter((m) => m.kind === kind),
  };
  made.panels.push(p);
  return p;
}

class CancellationTokenSource {
  constructor() {
    this.token = { cancelled: false, on: [] };
  }
  cancel() {
    this.token.cancelled = true;
    this.token.on.forEach((f) => f());
  }
  dispose() {}
}

const vscode = {
  env: { shell: "bash", uriScheme: "vscode", openExternal: async (u) => void made.browsed.push(u.text), clipboard: { writeText: async (t) => void (made.copied = t) } },
  ProgressLocation: { Notification: 15 },
  CancellationTokenSource,
  RelativePattern: class {
    constructor(base, pattern) {
      this.file = path.join(base.fsPath, pattern);
    }
  },
  Uri: { file: (p) => ({ fsPath: p }), from: (u) => u, parse: (text) => ({ text }) },
  Range: class {
    constructor(line) {
      this.line = line;
    }
  },
  ViewColumn: { Active: -1, Beside: -2, One: 1 },
  StatusBarAlignment: { Right: 2 },
  EventEmitter: class {},
  window: {
    createWebviewPanel: panel,
    createStatusBarItem: () => ({ show() {}, hide() {} }),
    registerCustomEditorProvider: () => ({}),
    registerWebviewPanelSerializer: (type, s) => (made.serializers[type] = s),
    showErrorMessage: (m) => void made.errors.push(m),
    showInformationMessage: () => {},
    showWarningMessage: async (m) => (made.warned.push(m), made.answer),
    showTextDocument: async (doc, { selection }) => void made.shown.push([doc, selection.line]),
    showSaveDialog: async () => made.saveAs && { fsPath: made.saveAs },
    showOpenDialog: async () => made.open.map((f) => ({ fsPath: f })),
    withProgress: (_options, f) => f({}, undefined),
    registerUriHandler: (h) => (made.uris = h),
    setStatusBarMessage: () => {},
  },
  workspace: {
    registerTextDocumentContentProvider: (scheme, provider) => void (made.documents[scheme] = provider),
    openTextDocument: async (uri) => {
      const provider = made.documents[uri.scheme];
      if (!provider) {
        throw new Error("no such file");
      }
      return { name: uri.path, text: await provider.provideTextDocumentContent(uri) };
    },
    fs: { writeFile: async (to, bytes) => void made.saved.push([to.fsPath, String(bytes)]) },
    getConfiguration: () => ({ get: () => undefined }),
    createFileSystemWatcher: ({ file }) => {
      const changed = event();
      const w = { file, onDidChange: changed.on, onDidCreate: () => {}, write: () => changed.fire(), dispose: () => (w.gone = true) };
      made.watchers.push(w);
      return w;
    },
  },
  commands: {
    registerCommand: (id, f) => (made.commands[id] = f),
    executeCommand: (id, k, v) => void (made.context[k] = v),
  },
};
const resolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  return request === "vscode" ? "vscode" : resolve.call(this, request, ...rest);
};
require.cache.vscode = { id: "vscode", filename: "vscode", loaded: true, exports: vscode };

const pages = require(path.join(root, "pages.js"));

/** What hexcavator answers, by its command; and what it was asked. */
let answers = {};
const asked = [];
const caps = JSON.stringify({ files: [{ format: "pe", kind: "linked", debug: { kind: "pdb" }, commands: ["symbols", "data", "why"] }] });
const memento = () => {
  const m = new Map();
  return { get: (k) => m.get(k), update: (k, v) => m.set(k, v) };
};
const [globalState, workspaceState] = [memento(), memento()];
pages.register(
  { subscriptions: [], extension: { id: "x.y" }, extensionPath: root, globalState, workspaceState },
  {
    runHexc: async (args, token, _raw, writes) => {
      asked.push(args);
      if (writes) {
        made.wrote.push(args);
        return "";
      }
      const a = args[0] === "info" ? caps : answers[args[0]];
      const v = typeof a === "function" ? await a(args, token) : a;
      return typeof v === "string" ? v : JSON.stringify(v);
    },
    sidebar: () => ({ caps: async () => null, add() {} }),
    compareInstances() {},
    binaries: {},
  }
);

/** Symbols named "g_…" are data; the rest, functions. */
const usual = {
  symbols: (args) => ({ rows: [{ name: "x", kind: /g_/.test(args[2]) ? "data" : "function" }] }),
  disasm: (args) => ({ name: args[args.length - 1], files: [], lines: [] }),
  data: (args) => ({ name: args[args.length - 1] }),
  init: { phases: [] },
  signature: { files: [{}] },
  about: (args) => ({ name: args[args.length - 1] }),
  part: (args) => ({ name: args[args.length - 1] }),
};
const last = () => made.panels[made.panels.length - 1];
const tests = [];
const test = (name, f) => tests.push([name, f]);

test("one page for each thing shown; closed, it is made again", async () => {
  await pages.openDisassembly("/b/a.exe", "main");
  const p = last();
  assert.strictEqual(p.viewType, "hexcSymbol");
  assert.strictEqual(p.of("disasm")[0].listing.name, "main");
  await pages.openDisassembly("/b/a.exe", "main");
  assert.strictEqual(last(), p);
  assert.strictEqual(p.revealed, 1);
  p.dispose();
  await pages.openDisassembly("/b/a.exe", "main");
  assert.notStrictEqual(last(), p);
  last().dispose();
});

test("a link is followed in place, back, and forward", async () => {
  await pages.openDisassembly("/b/a.exe", "main");
  const p = last();
  const count = made.panels.length;
  await p.says({ command: "disassemble", name: "f<int>()" });
  await p.says({ command: "inspect", name: "g_table" });
  assert.strictEqual(made.panels.length, count, "no page more");
  assert.strictEqual(p.title, "▦ g_table");
  assert.match(p.webview.html, /data-view\.js/);
  assert.strictEqual(p.of("data")[0].data.name, "g_table");
  assert.deepStrictEqual([made.context["hexcavator.canGoBack"], made.context["hexcavator.canGoForward"]], [true, false]);
  assert.strictEqual(p.remembers().page.back, "⟨/⟩ f<int>()");

  await p.says({ command: "back" });
  assert.strictEqual(p.title, "⟨/⟩ f<int>()");
  assert.match(p.webview.html, /disasm-view\.js/);
  assert.strictEqual(p.remembers().page.forward, "▦ g_table");
  await made.commands["hexcavator.back"]();
  assert.strictEqual(p.title, "⟨/⟩ main");
  await p.says({ command: "back" });
  assert.strictEqual(p.title, "⟨/⟩ main", "nothing before the first");
  await made.commands["hexcavator.forward"]();
  assert.strictEqual(p.title, "⟨/⟩ f<int>()");
  // Another link from there: what was forward is gone.
  await p.says({ command: "disassemble", name: "h" });
  assert.strictEqual(p.remembers().page.forward, undefined);
  assert.strictEqual(p.remembers().page.visits.length, 3);

  // Ctrl+click: a page of its own, among this one's tabs.
  p.viewColumn = 2;
  await p.says({ command: "disassemble", name: "k", aside: true });
  assert.strictEqual(made.panels.length, count + 1);
  assert.strictEqual(last().viewColumn, 2);
  assert.strictEqual(p.title, "⟨/⟩ h");
  last().dispose();
  p.dispose();
});

test("Dependencies: asked as the page wants them, and a library's exports", async () => {
  answers.deps = (args) => (args.includes("--exports") ? { module: 2, name: "b.dll", exports: [{ name: "f", usedBy: ["a.exe"] }] } : { modules: [] });
  asked.length = 0;
  await pages.openPage("deps", { file: "/b/a.exe" });
  const p = last();
  const of = () => asked.filter((a) => a[0] === "deps");
  assert.deepStrictEqual(of(), [], "nothing until the page says what it shows");
  // (No library's exports before that either; nor of what has no path.)
  await p.says({ command: "exports", module: 2, path: "/b/b.dll" });
  assert.deepStrictEqual(of(), []);
  await p.says({ command: "ready", system: false, facts: false });
  await p.says({ command: "refresh", system: true, facts: true });
  await p.says({ command: "exports", module: 2, path: "/b/b.dll" });
  await p.says({ command: "exports", module: 2 });
  // (What is loaded by name; and what that loads, which is nothing without.)
  await p.says({ command: "refresh", dynamic: true });
  await p.says({ command: "refresh", dynamic: true, follow: true });
  await p.says({ command: "exports", module: 2, path: "/b/b.dll" });
  await p.says({ command: "refresh", follow: true });
  assert.deepStrictEqual(of(), [
    ["deps", "--json", "/b/a.exe"],
    ["deps", "--json", "--system", "--modules", "/b/a.exe"],
    ["deps", "--json", "--system", "--exports", "/b/b.dll", "/b/a.exe"],
    ["deps", "--json", "--dynamic", "/b/a.exe"],
    ["deps", "--json", "--follow-dynamic", "/b/a.exe"],
    ["deps", "--json", "--follow-dynamic", "--exports", "/b/b.dll", "/b/a.exe"],
    ["deps", "--json", "/b/a.exe"],
  ]);
  const exported = { kind: "exports", module: 2, exports: [{ name: "f", usedBy: ["a.exe"] }] };
  assert.deepStrictEqual(p.of("exports"), [exported, exported]);
  answers.deps = () => Promise.reject(new Error("gone"));
  await p.says({ command: "exports", module: 3, path: "/b/c.dll" });
  assert.deepStrictEqual(p.of("exports")[2], { kind: "exports", module: 3, failed: "gone" });
  p.dispose();
});

test("Dependencies: another search order, saved graphs, and a comparison", async () => {
  const loaders = [
    { step: "program", what: "the program's directory", directories: ["/b"] },
    { step: "system", what: "the system directory", directories: ["/s"] },
  ];
  const own = [{ step: null, what: "a directory", directories: ["/mine"] }, loaders[0]];
  answers.deps = (args) => (args.includes("--") ? { differs: true } : { modules: [], searched: args.includes("--order") ? own : loaders });
  asked.length = 0;
  await pages.openPage("deps", { file: "/b/a.exe" });
  const p = last();
  const of = () => asked.splice(0).filter((a) => a[0] === "deps");
  await p.says({ command: "ready", system: false, facts: false });
  assert.strictEqual(p.of("deps")[0].search, null);
  // An order of the page's; what isn't one isn't asked.
  await p.says({ command: "refresh", search: ["directory /x", "default"] });
  await p.says({ command: "refresh", search: ["directory /x\ndefault"] });
  assert.deepStrictEqual(of(), [
    ["deps", "--json", "/b/a.exe"],
    ["deps", "--json", "--search", "directory /x", "--search", "default", "/b/a.exe"],
    ["deps", "--json", "/b/a.exe"],
  ]);
  // A file's, which the page then has the lines of.
  made.open = ["/o/order.txt"];
  await p.says({ command: "loadOrder" });
  assert.deepStrictEqual(p.of("deps").pop().search, ["directory /mine", "program"]);
  await p.says({ command: "pickDirectory" });
  assert.deepStrictEqual(p.of("directory"), [{ kind: "directory", path: "/o/order.txt" }]);
  made.open = ["/b/old.json"];
  await p.says({ command: "compare" });
  assert.deepStrictEqual(p.of("compared"), [{ kind: "compared", comparison: { differs: true } }]);
  made.saveAs = "/o/out";
  await p.says({ command: "saveOrder" });
  await p.says({ command: "saveGraph" });
  const searched = ["--search", "directory /mine", "--search", "program"];
  assert.deepStrictEqual(of(), [
    ["deps", "--json", "--order", "/o/order.txt", "/b/a.exe"],
    ["deps", "--json", ...searched, "/b/a.exe", "--", "/b/old.json"],
    ["deps", ...searched, "--save-order", "/o/out", "/b/a.exe"],
    ["deps", ...searched, "--save", "/o/out", "/b/a.exe"],
  ]);
  made.open = [];
  made.saveAs = undefined;
  // An order that can't be read: the page keeps the one it had.
  answers.deps = (args) => (args.includes("--order") ? Promise.reject(new Error("line 1: what?")) : { modules: [], searched: own });
  made.open = ["/o/bad.txt"];
  await p.says({ command: "loadOrder" });
  await p.says({ command: "exports", module: 1, path: "/b/b.dll" });
  assert.deepStrictEqual(of().pop(), ["deps", "--json", ...searched, "--exports", "/b/b.dll", "/b/a.exe"]);
  made.open = [];
  made.errors.length = 0;
  p.dispose();
});

test("an answer to a page that has moved on is dropped", async () => {
  let answer;
  answers.disasm = (args) => (args[args.length - 1] === "slow" ? new Promise((r) => (answer = r)) : usual.disasm(args));
  await pages.openDisassembly("/b/a.exe", "main");
  const p = last();
  const going = p.says({ command: "disassemble", name: "slow" });
  await new Promise((r) => setTimeout(r, 10));
  await p.says({ command: "back" });
  answer({ name: "slow", files: [] });
  await going;
  assert.deepStrictEqual(p.of("disasm").map((m) => m.listing.name), ["main", "main"]);
  p.dispose();
});

test("cancelled as it opens, a page closes; read again, it stays", async () => {
  const cancelled = (_, token) => new Promise((_, no) => token.on.push(() => no(Object.assign(new Error("Cancelled"), { cancelled: true }))));
  answers.init = cancelled;
  let opening = pages.openPage("init", { file: "/b/a.exe" });
  await new Promise((r) => setTimeout(r, 5));
  await last().says({ command: "cancel" });
  await opening;
  assert.ok(last().closed);
  answers.init = usual.init;
  await pages.openPage("init", { file: "/b/a.exe" });
  const p = last();
  answers.init = cancelled;
  opening = p.says({ command: "refresh" });
  await new Promise((r) => setTimeout(r, 5));
  await p.says({ command: "cancel" });
  await opening;
  assert.ok(!p.closed);
  assert.strictEqual(p.of("cancelled").length, 1);
  p.dispose();
});

test("a failure is the page's; one of a page already read is said too", async () => {
  answers.init = () => Promise.reject(new Error("no such file"));
  await pages.openPage("init", { file: "/b/a.exe" });
  const p = last();
  assert.deepStrictEqual(p.of("failed"), [{ kind: "failed", message: "no such file" }]);
  assert.deepStrictEqual(made.errors, []);
  answers.init = usual.init;
  await p.says({ command: "refresh" });
  answers.init = () => Promise.reject(new Error("gone"));
  await p.says({ command: "refresh" });
  assert.deepStrictEqual(made.errors, ["hexcavator: gone"]);
  p.dispose();
});

test("a binary built again is read again: once, when the page is in view", async () => {
  await pages.openPage("init", { file: "/b/a.exe" });
  const p = last();
  const [w] = made.watchers.filter((w) => !w.gone);
  assert.strictEqual(path.basename(w.file), "a.exe");
  const settled = () => new Promise((r) => setTimeout(r, 1600));
  await w.write();
  await w.write();
  await settled();
  assert.strictEqual(p.of("init").length, 2);
  // Hidden: not until it is shown.
  await p.turn(false);
  await w.write();
  await settled();
  assert.strictEqual(p.of("init").length, 2);
  await p.turn(true);
  await new Promise((r) => setTimeout(r, 5));
  assert.strictEqual(p.of("init").length, 3);
  // Read while a linker writes it: tried again, and nothing said of it.
  const errors = made.errors.length;
  let times = 0;
  answers.init = () => (times++ ? usual.init : Promise.reject(new Error("truncated")));
  await w.write();
  await settled();
  await settled();
  assert.strictEqual(p.of("init").length, 4);
  assert.strictEqual(made.errors.length, errors);
  p.dispose();
  assert.ok(made.watchers.every((w) => w.gone), "none left watching");
});

test("restored after a reload, with its history", async () => {
  await pages.openDisassembly("/b/a.exe", "main");
  const before = last();
  await before.says({ command: "disassemble", name: "f" });
  const state = before.remembers();
  before.dispose();
  const p = panel("hexcSymbol", "", 1);
  await made.serializers.hexcSymbol.deserializeWebviewPanel(p, state);
  assert.strictEqual(p.title, "⟨/⟩ f");
  assert.strictEqual(p.webview.options.enableScripts, true);
  await p.says({ command: "back" });
  assert.strictEqual(p.title, "⟨/⟩ main");
  p.dispose();
  // A state that says nothing of use: closed, not left empty.
  for (const bad of [undefined, {}, { page: { visits: [], at: 0 } }, { page: { visits: [{ kind: "constructor", what: { file: "a" } }], at: 0 } }, { page: { visits: [{ kind: "code", what: null }], at: 0 } }]) {
    const p = panel("hexcSymbol", "", 1);
    await made.serializers.hexcSymbol.deserializeWebviewPanel(p, bad);
    assert.ok(p.closed, JSON.stringify(bad));
  }
});

test("a query edited is the page's own, restored too", async () => {
  answers.symbols = { rows: [] };
  await pages.openTable("Query", ["symbols", "/b/a.exe", "a"], { file: "/b/a.exe", query: "a" });
  const p = last();
  await p.says({ command: "query", query: " b " });
  assert.deepStrictEqual(asked[asked.length - 1], ["symbols", "--json", "/b/a.exe", "b"]);
  const { page } = p.of("visits")[0];
  assert.strictEqual(page.visits[0].what.query, "b");
  // Asked for again, it is this page; the first query, another.
  await pages.openTable("Query", ["symbols", "/b/a.exe", "b"], { file: "/b/a.exe", query: "b" });
  assert.strictEqual(p.revealed, 1);
  p.dispose();
});

test("a query's rows are asked for as they are looked at", async () => {
  const q = "kind=function sort by file desc";
  answers.symbols = (args) => (args.includes("--csv") ? "name,file\nf(),3\n" : { rowCount: 900, from: 0, rows: [{ name: "f()", file: 3 }] });
  await pages.openTable("Query", ["symbols", "-n", "0", "/b/a.exe", q], { file: "/b/a.exe", query: q });
  const p = last();
  const lastAsked = () => asked[asked.length - 1];
  assert.deepStrictEqual(lastAsked(), ["symbols", "--json", "-n", "200", "/b/a.exe", q]);
  assert.strictEqual(p.of("table")[0].paged, true);
  await p.says({ command: "page", generation: 4, from: 400, n: 200, filter: "x", sort: "file", desc: true });
  assert.deepStrictEqual(lastAsked(), ["symbols", "--json", "-n", "200", "--from", "400", "--filter", "x", "--sort", "file", "/b/a.exe", q]);
  assert.strictEqual(p.of("page")[0].generation, 4);
  await p.says({ command: "page", generation: 5, from: 0, n: 200, filter: "", sort: "name", desc: true });
  assert.deepStrictEqual(lastAsked(), ["symbols", "--json", "-n", "200", "--sort", "name", "--reverse", "/b/a.exe", q]);
  // Copied as CSV: every row, by hexcavator.
  await p.says({ command: "copyRows", filter: "x", sort: "name", desc: false });
  assert.deepStrictEqual(lastAsked(), ["symbols", "--csv", "-n", "0", "--filter", "x", "--sort", "name", "/b/a.exe", q]);
  // One that fails says so to the rows that asked.
  answers.symbols = () => Promise.reject(new Error("gone"));
  await p.says({ command: "page", generation: 6, from: 0, n: 200 });
  assert.deepStrictEqual(p.of("failed").map((m) => [m.generation, m.message]), [[6, "gone"]]);
  p.dispose();
  answers.symbols = { rows: [] };
});

test("a type compared leads to its layout in both builds; one in that, in place", async () => {
  answers.types = { changed: [] };
  const [file, base] = ["/b/new.exe", "/b/old.exe"];
  await pages.openTable("Types", ["types", "-n", "0", file, "--", base], { file, base });
  const list = last();
  assert.strictEqual(list.of("table")[0].shape, "typesDiff");
  await list.says({ command: "layout", name: "ns::T" });
  const p = last();
  assert.notStrictEqual(p, list, "beside the list");
  assert.strictEqual(p.viewColumn, vscode.ViewColumn.Beside);
  assert.deepStrictEqual(asked[asked.length - 1], ["types", "--json", "--layout", "ns::T", file, "--", base]);
  assert.strictEqual(p.of("table")[0].shape, "layoutDiff");
  assert.strictEqual(p.title, "Layout Before and After: ns::T");
  const count = made.panels.length;
  await p.says({ command: "layout", name: "ns::U" });
  assert.strictEqual(made.panels.length, count);
  assert.strictEqual(p.title, "Layout Before and After: ns::U");
  assert.strictEqual(p.remembers().page.back, "Layout Before and After: ns::T");
  await p.says({ command: "layout", name: "ns::V", aside: true });
  assert.strictEqual(made.panels.length, count + 1);
  [last(), p, list].forEach((x) => x.dispose());
});

test("a symbol of a comparison: its page leads to it before and after", async () => {
  answers.about = { state: "same", differences: [], before: null, after: null };
  answers.diff = { changed: [] };
  const [file, base] = ["/b/new.exe", "/b/old.exe"];
  await pages.openTable("Functions", ["diff", "--functions", "-n", "0", base, file], { file, base });
  const list = last();
  await list.says({ command: "inspect", name: "f" });
  const code = last();
  assert.strictEqual(code.viewType, "hexcSymbol");
  assert.strictEqual(code.of("disasm")[0].base, base);
  // A link from there keeps the comparison.
  await code.says({ command: "inspect", name: "g_table" });
  assert.strictEqual(code.of("data")[0].base, base);
  await code.says({ command: "beforeAfter", name: "g_table" });
  const about = last();
  assert.strictEqual(about.title, "Before and After: g_table");
  assert.deepStrictEqual(asked[asked.length - 1], ["about", "--json", file, "g_table", "--", base]);
  assert.strictEqual(about.of("table")[0].shape, "aboutDiff");
  // What only the old build has: a page of that build alone.
  await list.says({ command: "inspect", name: "gone", base: true });
  const old = last();
  assert.deepStrictEqual([old.of("disasm")[0].file, old.of("disasm")[0].base], [base, undefined]);
  // And of one binary, there is nothing to compare with.
  const count = made.panels.length;
  await old.says({ command: "beforeAfter", name: "gone" });
  assert.strictEqual(made.panels.length, count);
  [old, about, code, list].forEach((x) => x.dispose());
});

test("a link's question is answered in place, among those it leads to", async () => {
  const [file, base] = ["/b/a.exe", "/b/old.exe"];
  await pages.ask(file, { about: "f" });
  const p = last();
  const count = made.panels.length;
  await p.says({ command: "ask", part: "x.lib", kind: "library" });
  assert.strictEqual(made.panels.length, count, "no page more");
  assert.deepStrictEqual(asked[asked.length - 1], ["part", "--json", "-n", "0", "--kind", "library", file, "x.lib"]);
  assert.strictEqual(p.title, "Library: x.lib");
  await p.says({ command: "back" });
  assert.strictEqual(p.title, "About f");
  // Nothing is asked of what isn't a question.
  const before = asked.length;
  await p.says({ command: "ask", part: "x", kind: "constructor" });
  await p.says({ command: "ask" });
  assert.strictEqual(asked.length, before);
  // What only the old build has is asked of it.
  await pages.openTable("t", ["findings", file, "--", base], { file, base });
  const diff = last();
  await diff.says({ command: "ask", about: "gone", base: true });
  assert.deepStrictEqual(asked[asked.length - 1], ["about", "--json", "-n", "0", base, "gone"]);
  [last(), diff, p].forEach((x) => x.dispose());
});

test("a page's link opens it again", async () => {
  // (What VS Code does with a URI: its query is decoded, once.)
  const open = (link) => {
    const u = new URL(link);
    return made.uris.handleUri({ path: u.pathname, query: decodeURIComponent(u.search.slice(1)) });
  };
  const file = process.platform === "win32" ? "c:\\b\\a & 100% b.exe" : "/b/a & 100% b.exe";
  const base = file.replace("a &", "old &");
  const tool = (id, more) => {
    const has = { format: "pe", tools: ["unreachable", "typesDiff"] };
    const t = h.toolsFor({ file, ...more }, has, has).flatMap((g) => g.tools).find((x) => x.id === id);
    return pages.openTable(h.titleOf(t, { file, ...more }), t.args, { file, ...more, tool: id });
  };
  const q = "kind=data and name~'^a & b' limit 5";
  const { title: queried, args } = h.queryOf(file, q);
  for (const [show, title] of [
    [() => pages.openDisassembly(file, "operator&=<int, '+'>#1"), "⟨/⟩ operator&=<int, '+'>#1"],
    [() => pages.ask(file, { part: "d:\\x y.lib", kind: "library", aside: true }), "Library: x y.lib"],
    [() => pages.openPage("init", { file }), "Initialization: a & 100% b.exe"],
    [() => pages.ask(file, { part: "x.obj", kind: "object", within: ".text", withinKind: "section" }), "Object: x.obj in .text"],
    [() => pages.ask(file, { part: "x.obj", kind: "object" }, undefined, false, base), "Before and After: Object: x.obj"],
    [() => pages.openBeforeAfter(file, base, "f"), "Before and After: f"],
    [() => pages.openLayoutDiff(file, base, "T"), "Layout Before and After: T"],
    [() => pages.ask(file, { why: "f" }), "Why is f here?"],
    // (Those that ask nothing by name.)
    [() => tool("unreachable"), "Unreachable Code and Data (a & 100% b.exe)"],
    [() => tool("typesDiff", { base }), "Type Layouts Compared (a & 100% b.exe vs old & 100% b.exe)"],
    [() => pages.openTable(queried, args, { file, query: q }), "Query Symbols (a & 100% b.exe)"],
  ]) {
    made.copied = null;
    await show();
    const what = last().remembers().page.visits;
    await last().turn(true);
    await made.commands["hexcavator.copyLink"]();
    assert.match(made.copied, /^vscode:\/\/x\.y\/open\?/);
    last().dispose();
    const count = made.panels.length;
    await open(made.copied);
    assert.deepStrictEqual(made.errors, []);
    assert.strictEqual(made.panels.length, count + 1);
    assert.strictEqual(last().title, title);
    assert.deepStrictEqual(last().remembers().page.visits, what);
    last().dispose();
  }
  // Of what only its command says, there is no link.
  await pages.openTable("t", ["findings", file], { file });
  await last().turn(true);
  made.copied = null;
  await made.commands["hexcavator.copyLink"]();
  assert.strictEqual(made.copied, null);
  last().dispose();
});

test("where nothing opens a link, none is copied", async () => {
  const { env } = require("vscode");
  await pages.openPage("init", { file: process.platform === "win32" ? "c:\\b\\a.exe" : "/b/a.exe" });
  await last().turn(true);
  const scheme = env.uriScheme;
  made.copied = null;
  env.uriScheme = "";
  await made.commands["hexcavator.copyLink"]();
  env.uriScheme = scheme;
  assert.strictEqual(made.copied, null);
  last().dispose();
});

test("a report's link has all its files", () => {
  const p = process.platform === "win32" ? "c:/" : "/";
  const what = { file: `${p}a.exe`, base: `${p}b.exe`, more: [`${p}c&d.exe`, `${p}e.exe`], moreBases: [`${p}f.exe`], given: { "debug-file": `${p}a.debug` } };
  const [path, query] = h.linkTo("report", what).split("?");
  const to = h.linked(path, decodeURIComponent(query));
  assert.deepStrictEqual([to.kind, reports.report(to.what)], ["report", what]);
});

test("a report's link has how it is shown", async () => {
  answers.size = reportAnswers({});
  const file = process.platform === "win32" ? "c:\\b\\a.exe" : "/b/a.exe";
  await pages.openPage("report", { file });
  await last().says({ command: "regroup", sources: ["sections", "symbols"] });
  await last().says({ command: "filter", filter: "^a & b%" });
  await last().says({ command: "stripped", on: true });
  await last().says({ command: "constantsByUse", on: true });
  await last().turn(true);
  await made.commands["hexcavator.copyLink"]();
  last().dispose();
  // (Another page has since been grouped otherwise.)
  await pages.openPage("report", { file });
  await last().says({ command: "regroup", sources: ["symbols"] });
  last().dispose();
  const u = new URL(made.copied);
  await made.uris.handleUri({ path: u.pathname, query: decodeURIComponent(u.search.slice(1)) });
  const [r] = last().of("report");
  assert.deepStrictEqual([r.levels, r.filter, r.stripped, r.constantsByUse], [["sections", "symbols"], "^a & b%", true, true]);
  last().dispose();
  // What makes no sense of it is left out.
  for (const query of ["by=nonesuch&stripped=yes", "by=&filter="]) {
    await made.uris.handleUri({ path: "/open", query: `file=${file}&page=report&${query}` });
    const [plain] = last().of("report");
    assert.deepStrictEqual([plain.levels, plain.filter, plain.stripped, plain.constantsByUse], [["symbols"], "", false, false]);
    last().dispose();
  }
  assert.deepStrictEqual(made.errors, []);
  globalState.update("hexcavator.symbolsView", undefined);
});

test("a link that isn't one of ours opens nothing, and is told why", async () => {
  const local = process.platform === "win32" ? "c:/a.exe" : "/a.exe";
  const count = made.panels.length;
  const before = asked.length;
  for (const [path, query, why] of [
    ["/run", `file=${local}`, /nothing Hexcavator has/],
    ["/open", "page=init", /names no file/],
    ["/open", "page=init&file=//server/share/a.exe", /isn't on this machine/],
    ["/open", "page=init&file=\\\\server\\share\\a.exe", /isn't on this machine/],
    ["/open", `page=init&file=${local}&base=//server/a.exe`, /isn't on this machine/],
    ["/open", "page=init&file=a.exe", /isn't on this machine/],
    ["/open", `file=${local}`, /what to open/],
    ["/open", `file=${local}&page=table&args=x`, /doesn't have: table/],
    ["/open", `file=${local}&page=constructor`, /doesn't have/],
    ["/open", `file=${local}&page=code`, /needs a name/],
    ["/open", `file=${local}&about=%`, /encoded/],
    ["/open", `file=${local}&page=report&more=//server/a.exe`, /isn't on this machine/],
    ["/open", `file=${local}&page=report&more=${local}&more=//server/a.exe`, /isn't on this machine/],
    ["/open", `file=${local}&page=report&debug=//server/a.pdb`, /isn't on this machine/],
    ["/open", `file=${local}&tool=constructor`, /what to open/],
    ["/open", `file=${local}&tool=query`, /what to open/],
    ["/open", `file=${local}&query=--debug=x`, /what to open/],
    ["/open", `file=${local}&args=x&layoutOf=T`, /what to open/],
  ]) {
    made.errors.length = 0;
    await made.uris.handleUri({ path, query });
    assert.strictEqual(made.errors.length, 1, query);
    assert.match(made.errors[0], why);
  }
  assert.strictEqual(made.panels.length, count);
  assert.strictEqual(asked.length, before);
});

test("a table is saved as a workbook by its command, which may write", async () => {
  const [file, base] = ["/b/a.exe", "/b/old.exe"];
  await pages.openTable("t", ["types", "--layout", "T", file, "--", base], { file, base });
  made.wrote.length = 0;
  await last().says({ command: "saveWorkbook" });
  assert.deepStrictEqual(made.wrote, [], "nowhere picked");
  made.saveAs = "/b/out.xlsx";
  await last().says({ command: "saveWorkbook" });
  assert.deepStrictEqual(made.wrote, [["types", "--xlsx", "/b/out.xlsx", "--layout", "T", file, "--", base]]);
  last().dispose();
});

/** A report's answers: the sources there are (a configuration's, and one's own), and the table asked for. */
const SOURCES = ["sections", "groups", "compileunits", "libraries", "symbols", "crates"];
function reportAnswers(configs) {
  return (args) => {
    const at = args.indexOf("-d");
    const value = (o) => (args.find((a) => a.startsWith(`--${o}=`)) || "").slice(o.length + 3);
    const defined = [...value("config-text").matchAll(/name: "([^"]*)"\n  base_data_source: "([^"]*)"/g)].map(([, name, base]) => ({ name, base, rewrites: [] }));
    if (args.includes("--list-sources")) {
      const config = value("config") ? configs[value("config")] : {};
      if (!config || typeof config === "string") {
        throw new Error(config || "no such file");
      }
      if (defined.some((d) => SOURCES.includes(d.name))) {
        throw new Error("the name of a built-in source");
      }
      return { sources: SOURCES.map((name) => ({ name, description: name })), custom: [...(config.custom || []), ...defined], dataSources: config.by || [], sourceFilter: config.filter || null, filenames: [], baseFilenames: [] };
    }
    if (value("source-filter") === "(") {
      throw new Error("hexcavator size: --source-filter: unclosed group\n\nusage: hexcavator size [options] <file>...\n\n`hexcavator help size` gives its options.");
    }
    if (args.includes("--mangled")) {
      return { names: [] };
    }
    const columns = at < 0 ? SOURCES.slice(0, 5) : args[at + 1].split(",");
    const unknown = columns.find((c) => !SOURCES.includes(c) && !defined.some((d) => d.name === c));
    if (unknown) {
      throw new Error(`unknown data source '${unknown}'`);
    }
    if (columns.includes("crates") && args.includes("/b/plain.exe")) {
      throw new Error("no debug information");
    }
    return { columns, strings: ["[None]"], rows: [], file: 0, vm: 0 };
  };
}
const tablesAsked = () => asked.filter((a) => a[0] === "size" && a.includes("--table"));

test("a report by a configuration's sources, kept with the workspace", async () => {
  const mine = { name: "package", base: "compileunits", rewrites: [{ pattern: "a", replacement: "b" }] };
  const configs = { "/w/ok.bloaty": { custom: [mine], by: ["package", "symbols"], filter: "std" }, "/w/bad.bloaty": "bad.bloaty: line 3: missing }" };
  answers.size = reportAnswers(configs);
  await pages.openReport("/b/a.exe");
  const p = last();
  const shown = () => p.of("report")[p.of("report").length - 1];
  assert.deepStrictEqual(shown().levels, ["symbols"]);
  assert.deepStrictEqual(shown().sources.custom, []);
  // A bad file is said to be, and isn't kept.
  made.open = ["/w/bad.bloaty"];
  await p.says({ command: "chooseConfig" });
  assert.deepStrictEqual(p.of("badConfig").map((m) => m.message), ["bad.bloaty: line 3: missing }"]);
  assert.strictEqual(workspaceState.get("hexcavator.dataSources"), undefined);
  // A good one is what the report is by.
  made.open = ["/w/ok.bloaty"];
  await p.says({ command: "chooseConfig" });
  assert.deepStrictEqual([shown().levels, shown().filter, shown().sources.config], [["package", "symbols"], "std", "/w/ok.bloaty"]);
  const args = tablesAsked().pop();
  assert.deepStrictEqual(args.slice(0, 4), ["size", "--table", "-d", "package,symbols"]);
  assert.ok(args.some((a) => a.startsWith("--config-text=") && a.includes('name: "package"')) && args.includes("--source-filter=std"), args.join(" "));
  assert.ok(made.watchers.some((w) => w.file === path.join("/w/ok.bloaty") && !w.gone), "read again as it is saved");
  // The command line that does the same.
  await p.says({ command: "copyCommand" });
  assert.match(made.copied, /size -d '?package,symbols'? -n 0 '?--config=\/w\/ok\.bloaty'? '?--source-filter=std'? \/b\/a\.exe$/);
  // Another page of this workspace is by them too; its filter is its own.
  await pages.openReport("/b/c.exe");
  assert.deepStrictEqual([last().of("report")[0].levels, last().of("report")[0].filter], [["package", "symbols"], ""]);
  last().dispose();
  assert.strictEqual(globalState.get("hexcavator.symbolsView"), undefined, "not every workspace's");
  // Broken since: said, and the report is of what is left.
  configs["/w/ok.bloaty"] = "ok.bloaty: line 1: no";
  await p.says({ command: "refresh" });
  assert.deepStrictEqual([shown().levels, shown().sources.problem, shown().sources.config], [["symbols"], "ok.bloaty: line 1: no", "/w/ok.bloaty"]);
  await p.says({ command: "forgetConfig" });
  assert.deepStrictEqual([shown().sources.problem, shown().sources.config], [undefined, null]);
  p.dispose();
});

test("a source defined in the page: previewed, kept, changed, saved, and deleted", async () => {
  answers.size = reportAnswers({});
  await pages.openReport("/b/a.exe");
  const p = last();
  const shown = () => p.of("report")[p.of("report").length - 1];
  const source = { name: "dir", base: "compileunits", rewrites: [{ pattern: "^(.*)/", replacement: "\\1" }] };
  await p.says({ command: "preview", id: 7, source });
  assert.deepStrictEqual([p.of("preview")[0].id, p.of("preview")[0].table.columns], [7, ["compileunits", "dir"]]);
  await p.says({ command: "preview", id: 8, source: { name: "x" } });
  assert.strictEqual(p.of("preview").length, 1, "not a source");
  // One that can't be isn't kept.
  await p.says({ command: "define", was: null, source: { ...source, name: "symbols" } });
  assert.match(p.of("undefined")[0].message, /built-in/);
  assert.deepStrictEqual(shown().levels, ["symbols"]);
  await p.says({ command: "define", was: null, source });
  assert.strictEqual(p.of("defined").length, 1);
  assert.deepStrictEqual(shown().levels, ["dir", "symbols"]);
  assert.strictEqual(shown().sources.custom[0].own, true);
  await p.says({ command: "define", was: "dir", source: { ...source, name: "directory" } });
  assert.deepStrictEqual(shown().levels, ["directory", "symbols"], "renamed where it was");
  made.saveAs = "/w/mine.bloaty";
  await p.says({ command: "saveConfig" });
  assert.strictEqual(made.saved[0][0], "/w/mine.bloaty");
  assert.match(made.saved[0][1], /name: "directory"[^]*pattern: "\^\(\.\*\)\/"\n    replacement: "\\\\1"/);
  await p.says({ command: "undefine", name: "directory" });
  assert.deepStrictEqual([shown().levels, workspaceState.get("hexcavator.dataSources").own], [["symbols"], []]);
  p.dispose();
});

test("what a report can't be is said, and it stays as it was", async () => {
  answers.size = reportAnswers({});
  await pages.openReport("/b/plain.exe");
  const p = last();
  await p.says({ command: "filter", filter: "(" });
  assert.deepStrictEqual(p.of("failed"), [{ kind: "failed", message: "--source-filter: unclosed group", filter: "(" }]);
  await p.says({ command: "regroup", sources: ["crates", "symbols"] });
  assert.strictEqual(p.of("failed")[1].message, "no debug information");
  await p.says({ command: "refresh" });
  assert.deepStrictEqual(tablesAsked().pop(), ["size", "--table", "/b/plain.exe"], "neither is kept");
  p.dispose();
  // Remembered from another file: this one opens by its symbols, and says why.
  await pages.openReport("/b/a.exe");
  await last().says({ command: "regroup", sources: ["crates", "symbols"] });
  assert.deepStrictEqual(globalState.get("hexcavator.symbolsView"), { sources: ["crates", "symbols"] });
  last().dispose();
  await pages.openReport("/b/plain.exe");
  const [r] = last().of("report");
  assert.deepStrictEqual([r.levels, r.problem], [["symbols"], "By crates, symbols: no debug information"]);
  last().dispose();
  globalState.update("hexcavator.symbolsView", undefined);
});

test("more files, and what is given for them: the same page, with Back", async () => {
  answers.size = reportAnswers({});
  await pages.openReport("/b/a.exe", "/b/old.exe");
  const p = last();
  made.open = ["/b/x.dll", "/b/y.dll"];
  await p.says({ command: "addFiles", ofBase: false });
  made.open = ["/b/oldx.dll"];
  await p.says({ command: "addFiles", ofBase: true });
  made.open = ["/b/a.map"];
  await p.says({ command: "give", what: "map" });
  await p.says({ command: "give", what: "rm" });
  assert.strictEqual(last(), p);
  assert.strictEqual(p.title, "Symbols: a.exe + 2 more vs old.exe + 1 more");
  assert.deepStrictEqual(tablesAsked().pop(), ["size", "--table", "--map=/b/a.map", "/b/a.exe", "/b/x.dll", "/b/y.dll", "--", "/b/old.exe", "/b/oldx.dll"]);
  await p.says({ command: "removeFile", ofBase: false, at: 0 });
  assert.deepStrictEqual(tablesAsked().pop().slice(3), ["/b/a.exe", "/b/y.dll", "--", "/b/old.exe", "/b/oldx.dll"]);
  await p.says({ command: "give", what: "map", clear: true });
  assert.ok(!tablesAsked().pop().some((a) => a.startsWith("--map")));
  await p.says({ command: "back" });
  assert.ok(tablesAsked().pop().includes("--map=/b/a.map"));
  p.dispose();
});

test("nothing is said before the page listens, and all of it again if it is loaded again", async () => {
  made.starting = true;
  await pages.openPage("build", { file: "/b/late.exe" });
  const p = last();
  assert.deepStrictEqual(p.posted, []);
  // (Not this page's word: that of what was there before it.)
  await p.says({ command: "listening", visit: 0 });
  assert.deepStrictEqual(p.posted, []);
  await p.listens();
  const all = p.posted.map((m) => m.kind);
  assert.strictEqual(all[0], "loading");
  assert.ok(all.length > 1, all.join());
  p.posted.length = 0;
  await p.listens();
  assert.deepStrictEqual(p.posted.map((m) => m.kind), ["visits", ...all]);
  made.starting = false;
  p.dispose();
});

test("a source file that isn't here: the debug information's text, or its address", async () => {
  const [has, linked, gone] = ["R:\\src\\has.cs", "R:\\src\\linked.cs", "R:\\src\\gone.cs"];
  const url = "https://example.com/linked.cs";
  answers.disasm = () => ({ name: "main", sources: [has, linked, __filename], embeddedSources: [has], lines: [] });
  answers.sourcefiles = (args) => ({ source: args[3], text: args[3] === has ? "one\r\ntwo" : null, url: args[3] === linked ? url : null });
  asked.length = 0;
  await pages.openDisassembly("/b/a.dll", "main");
  const p = last();
  const [first, second, here] = p.of("disasm")[0].sources;
  assert.deepStrictEqual([first, second], [{ path: has, lines: ["one", "two"] }, { path: linked, lines: null }]);
  assert.ok(here.lines.length > 100, "one that is here is read");
  assert.deepStrictEqual(asked.filter((a) => a[0] === "sourcefiles"), [["sourcefiles", "--json", "--text", has, "/b/a.dll"]]);

  await p.says({ command: "openSource", file: has, line: 2 });
  assert.deepStrictEqual(made.shown, [[{ name: "/has.cs", text: "one\r\ntwo" }, 1]]);
  // Only the user opens a page of the Web.
  await p.says({ command: "openSource", file: linked, line: 1 });
  assert.ok(made.warned[0].includes(url));
  assert.deepStrictEqual(made.browsed, []);
  made.answer = "Open in Browser";
  await p.says({ command: "openSource", file: linked, line: 1 });
  assert.deepStrictEqual(made.browsed, [url]);
  await p.says({ command: "openSource", file: gone, line: 1 });
  assert.strictEqual(made.warned.pop(), `${gone} is not on this machine.`);
  answers.sourcefiles = () => Promise.reject(new Error("no debug information"));
  await p.says({ command: "openSource", file: has, line: 1 });
  assert.strictEqual(made.warned.pop(), `${has} is not on this machine.`);
  p.dispose();
});

test("every kind of page: its files, and VS Code activated to restore it", () => {
  const fs = require("fs");
  const pkg = require(path.join(root, "package.json"));
  for (const [name, k] of Object.entries(pages.KINDS)) {
    for (const f of [...k.scripts, ...k.styles, ...(k.moreStyles || [])]) {
      assert.ok(fs.existsSync(path.join(root, "media", f)), `${name}: ${f}`);
    }
    assert.ok(pkg.activationEvents.includes(`onWebviewPanel:${k.type}`), k.type);
    assert.ok(made.serializers[k.type], k.type);
  }
  assert.ok(pkg.activationEvents.includes("onUri"));
  assert.strictEqual(pkg.activationEvents.length, Object.keys(made.serializers).length + 1);
});

(async () => {
  for (const [name, f] of tests) {
    answers = { ...usual };
    made.errors.length = 0;
    await f();
    console.log("ok   " + name);
  }
  console.log("all passed");
  // (sidebar.js may keep a timer.)
  process.exit(0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
