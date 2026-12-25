// Tests for lib/hexcavator.js, and for the sidebar's tree (sidebar.js) against a
// stand-in for the `vscode` module: `node test/sidebar.test.js [hexcavator.exe]`.
// With hexcavator, the tree is read from the repository's test binaries.
"use strict";

const assert = require("assert");
const path = require("path");
const Module = require("module");
const { execFile } = require("child_process");
const h = require(path.join(__dirname, "..", "lib", "hexcavator.js"));

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test("which hexcavator runs", () => {
  const exe = process.platform === "win32" ? "hexcavator.exe" : "hexcavator";
  const repo = path.join(__dirname, "..", "..", "..", "..", "target");
  const release = path.join(repo, "release", exe);
  const debug = path.join(repo, "debug", exe);
  assert.strictEqual(h.hexcPath("C:/tools/hexcavator.exe", () => true), "C:/tools/hexcavator.exe");
  assert.strictEqual(h.hexcPath("", (p) => p === release || p === debug), release);
  assert.strictEqual(h.hexcPath(undefined, (p) => p === debug), debug);
  assert.strictEqual(h.hexcPath("", () => false), "hexcavator");
  // A release VSIX's own hexcavator comes before any build in a repository.
  const bundled = path.join(__dirname, "..", "bin", exe);
  assert.strictEqual(h.hexcPath("", (p) => p === bundled || p === release), bundled);
  assert.strictEqual(h.hexcPath("C:/tools/hexcavator.exe", (p) => p === bundled), "C:/tools/hexcavator.exe");
});

test("file names", () => {
  assert.strictEqual(h.baseName("C:\\a/b\\c.exe"), "c.exe");
});

test("the binary in an Apple bundle", () => {
  const files = new Set([
    "/b/Foo.app.dSYM/Contents/Resources/DWARF/Foo",
    "/b/Bar.dSYM/Contents/Resources/DWARF/libbar.dylib",
    "/b/Foo.app/Contents/MacOS/Foo",
    "/b/Phone.app/Phone",
    "/b/Kit.framework/Versions/Current/Kit",
    "/b/Flat.framework/Flat",
    "C:\\b\\Drv.kext\\Contents\\MacOS\\Drv",
  ]);
  const isFile = (p) => files.has(p);
  const list = (dir) => [...files].filter((f) => f.startsWith(dir + "/")).map((f) => f.slice(dir.length + 1)).filter((f) => !f.includes("/"));
  assert.strictEqual(h.bundleBinary("/b/Foo.app.dSYM", isFile, list), "/b/Foo.app.dSYM/Contents/Resources/DWARF/Foo");
  // (A dSYM whose DWARF file is named for its image's file: the one there.)
  assert.strictEqual(h.bundleBinary("/b/Bar.dSYM/", isFile, list), "/b/Bar.dSYM/Contents/Resources/DWARF/libbar.dylib");
  assert.strictEqual(h.bundleBinary("/b/Foo.app", isFile, list), "/b/Foo.app/Contents/MacOS/Foo");
  assert.strictEqual(h.bundleBinary("/b/Phone.app", isFile, list), "/b/Phone.app/Phone");
  assert.strictEqual(h.bundleBinary("/b/Kit.framework", isFile, list), "/b/Kit.framework/Versions/Current/Kit");
  assert.strictEqual(h.bundleBinary("/b/Flat.framework", isFile, list), "/b/Flat.framework/Flat");
  assert.strictEqual(h.bundleBinary("C:\\b\\Drv.kext", isFile, list), "C:\\b\\Drv.kext\\Contents\\MacOS\\Drv");
  assert.strictEqual(h.bundleBinary("/b/Empty.app", isFile, list), null);
  assert.strictEqual(h.bundleBinary("/b/src", isFile, list), null);
});

/** What hexcavator says an image with debug information supports (of any format). */
const IMAGE = {
  format: "pe",
  tools: ["report", "compare", "info", "dump", "deps", "resources", "relocations", "disassemble", "init", "findings", "recommend", "why", "refs", "xref", "unreachable", "vtables", "identical", "query", "types", "templates", "layout", "inlines", "sourcefiles", "annotations", "data", "functionsDiff", "findingsDiff", "typesDiff", "everythingDiff", "lenses"],
};

/** hexcavator's own answer of one (`info --json`). */
const ANSWER = {
  path: "/b/a.exe",
  format: "pe",
  kind: "linked",
  debug: { path: "/b/a.pdb", kind: "pdb", own: false },
  strippable: false,
  commands: ["info", "dump pdb", "dump", "size", "diff", "symbols", "about", "disasm", "data", "refs", "why", "vtables", "part", "at", "findings", "recommend", "export", "resources", "deps", "init", "symbolize", "security", "budget", "batch", "relocations", "signature", "types", "inlines", "sourcefiles", "annotations"],
};

test("tools: by the commands that read a file, and what it is", () => {
  const all = h.toolsOf(ANSWER);
  assert.deepStrictEqual(IMAGE.tools.filter((id) => !all.includes(id)), []);
  assert.ok(all.includes("pdb") && all.includes("audit") && !all.includes("stripped") && !all.includes("constantsByUse") && !all.includes("generics") && !all.includes("dwarf"));
  // Without debug information, what only that says is left out.
  const bare = h.toolsOf({ ...ANSWER, debug: null, strippable: true, commands: ANSWER.commands.filter((c) => !["dump pdb", "types", "inlines", "sourcefiles", "annotations"].includes(c)) });
  assert.deepStrictEqual(bare, ["report", "compare", "info", "stripped", "dump", "disassemble", "part", "resources", "deps", "checksec", "everythingDiff", "signature", "relocations", "init"]);
  assert.ok(h.toolsOf({ ...ANSWER, format: "dex", constantsByUse: true }).includes("constantsByUse"));
  assert.deepStrictEqual(h.toolsOf({ format: "elf", kind: "object", debug: null, commands: ["info", "dump", "size", "diff", "symbols", "disasm"] }), ["report", "compare", "info", "dump", "disassemble", "everythingDiff", "query", "functionsDiff", "lenses"]);
});

test("a query that names a symbol exactly", () => {
  assert.strictEqual(h.nameIs("main"), "name='main'");
  assert.strictEqual(h.nameIs("`string'"), 'name="`string\'"');
  assert.strictEqual(h.nameIs(`\`string': "%s"`), "name~'^`string.: .%s.$'");
  assert.strictEqual(h.nameIs(`a'"(b)`), "name~'^a..\\(b\\)$'");
});

test("tools: every one for an image with debug information, the same few for any file hexcavator can't say of, comparisons for a diff", () => {
  const ids = (entry, caps, base) => h.toolsFor(entry, caps, base).flatMap((g) => g.tools.map((t) => t.id));
  const image = ids({ file: "a.exe" }, IMAGE);
  for (const id of ["report", "compare", "findings", "why", "refs", "xref", "unreachable", "vtables", "identical", "query", "types", "layout", "inlines", "sourcefiles", "annotations", "disassemble", "dump"]) {
    assert.ok(image.includes(id), id);
  }
  // (Whatever its name says.)
  for (const file of ["a.o", "a.lib", "a.exe", "libz.so.1", "noext"]) {
    assert.deepStrictEqual(ids({ file }), ["report", "compare", "info"], file);
  }
  assert.deepStrictEqual(ids({ file: "a.exe", base: "b.exe" }, IMAGE, IMAGE), ["sizeDiff", "sectionsDiff", "functionsDiff", "findingsDiff", "typesDiff", "everythingDiff"]);
  assert.deepStrictEqual(ids({ file: "a.so", base: "b.so" }), ["sizeDiff", "sectionsDiff"]);
  // Every tool runs something: arguments, or a question first.
  for (const g of h.toolsFor({ file: "a.exe" }, IMAGE)) {
    for (const t of g.tools) {
      assert.ok(["panel", "pick-base", "disassemble", "tree", "text"].includes(t.run), t.id);
      if (t.run === "text") {
        assert.ok(t.args || t.ask, t.id);
      }
    }
  }
});

test("tools: as hexcavator says the file supports them, whatever its name", () => {
  const ids = (entry, caps, base) => h.toolsFor(entry, caps, base).flatMap((g) => g.tools.map((t) => t.id));
  // An ELF image with DWARF (no extension): every tool hexcavator lists.
  const elf = { format: "elf", tools: ["report", "compare", "info", "disassemble", "findings", "why", "refs", "xref", "query", "types", "sourcefiles", "functionsDiff"] };
  const got = ids({ file: "/bin/app" }, elf);
  for (const id of elf.tools.filter((t) => t !== "functionsDiff")) {
    assert.ok(got.includes(id), id);
  }
  assert.ok(!got.includes("annotations") && !got.includes("functionsDiff"));
  // A diff: the comparisons both files support.
  assert.deepStrictEqual(ids({ file: "/bin/app", base: "/old/app" }, elf, elf), ["sizeDiff", "sectionsDiff", "functionsDiff"]);
  assert.deepStrictEqual(ids({ file: "/bin/app", base: "/old/app" }, elf, { tools: [] }), ["sizeDiff", "sectionsDiff"]);
  // Empty groups are left out.
  assert.deepStrictEqual(h.toolsFor({ file: "x" }, { tools: ["report"] }).map((g) => g.label), ["Views"]);
  assert.ok(h.can(elf, "why") && !h.can(elf, "annotations") && !h.can(null, "why"));
});

test("tools: Rust's, of a program that has any, as tables", () => {
  const rust = (caps) => h.sidebarFor({ file: "a.exe" }, caps).misc.filter((t) => ["generics", "panics", "futures"].includes(t.id));
  assert.deepStrictEqual(rust(IMAGE), []);
  const all = rust({ ...IMAGE, tools: [...IMAGE.tools, "generics", "panics", "futures"] });
  assert.deepStrictEqual(all.map((t) => t.args), [["generics", "-n", "0", "a.exe"], ["panics", "-n", "0", "a.exe"], ["futures", "-n", "0", "a.exe"]]);
  assert.ok(all.every((t) => h.isTable(t) && h.shapeOf(t.args) === t.id));
  // Without debug information, its futures' types aren't known.
  assert.deepStrictEqual(rust({ format: "macho", tools: ["generics", "panics"] }).map((t) => t.id), ["generics", "panics"]);
});

test("a .NET assembly's metadata, and its portable PDB", () => {
  const caps = { format: "pe", debug: { kind: "portable-pdb", path: "a.pdb" }, tools: ["report", "compare", "info", "dump", "dotnet"] };
  const { items, misc } = h.sidebarFor({ file: "a.dll" }, caps);
  const item = (id) => items.find((x) => x.id === id);
  assert.deepStrictEqual(item("dotnet").args, ["dump", "dotnet", "--headers", "--tables", "--resources", "--strings", "a.dll"]);
  assert.deepStrictEqual(item("debuginfo").args, ["dump", "dotnet", "--headers", "--tables", "a.pdb"]);
  assert.ok(!misc.some((x) => x.id === "dotnet"));
  assert.ok(h.toolsOf({ ...ANSWER, commands: ["info", "dump dotnet"] }).includes("dotnet"));
});

test("the signatures of a file with no security options", () => {
  const of = (tools) => h.sidebarFor({ file: "app.apk" }, { format: "apk", tools: ["report", "compare", "info", ...tools] }).items;
  assert.strictEqual(of(["signature"]).find((x) => x.id === "signature").run, "signature");
  // (Build Information has them.)
  assert.ok(!of(["signature", "checksec"]).some((x) => x.id === "signature"));
  assert.ok(!of([]).some((x) => x.id === "signature"));
});

test("tools that ask", () => {
  const tools = h.toolsFor({ file: "a.exe" }, IMAGE).flatMap((g) => g.tools);
  const tool = (id) => tools.find((t) => t.id === id);
  assert.deepStrictEqual(h.argsWith(tool("query"), { file: "a.exe" }, "group by library"), ["symbols", "-n", "0", "a.exe", "group by library"]);
  assert.deepStrictEqual(h.argsWith(tool("layout"), { file: "a.exe" }, "Diamond"), ["types", "--layout", "Diamond", "a.exe"]);
  assert.strictEqual(h.titleOf(tool("layout"), { file: "C:\\x\\a.exe" }, "Diamond"), "A Type's Layout: Diamond (a.exe)");
  assert.strictEqual(h.titleOf(tool("types"), { file: "a.exe", base: "b.exe" }), "Type Layouts (a.exe vs b.exe)");
});

test("tools shown as tables, with --json", () => {
  const tools = h.toolsFor({ file: "a.exe" }, IMAGE).flatMap((g) => g.tools);
  const tool = (id) => tools.find((t) => t.id === id);
  for (const id of ["unreachable", "vtables", "identical", "types", "inlines", "sourcefiles", "annotations", "query", "layout"]) {
    assert.ok(h.isTable(tool(id)), id);
  }
  assert.ok(!h.isTable(tool("dump")), "headers stay text");
  assert.deepStrictEqual(h.jsonArgs(["refs", "--unreachable", "a.exe"]), ["refs", "--json", "--unreachable", "a.exe"]);
  assert.deepStrictEqual(h.jsonArgs(["dump", "pdb", "a.pdb"]), ["dump", "pdb", "--json", "a.pdb"]);
  assert.deepStrictEqual(h.jsonArgs(["symbols", "--json", "a.exe", "q"]), ["symbols", "--json", "a.exe", "q"]);
});

test("why-chains", () => {
  const rows = h.whyRows({
    reached: true,
    keptBy: { name: "mainCRTStartup", reason: "the entry point" },
    chain: [
      { edge: "jumps-to", name: "__scrt_common_main_seh()" },
      { edge: "calls", name: "main" },
    ],
  });
  assert.deepStrictEqual(rows.map((r) => [r.label, r.description]), [
    ["mainCRTStartup", "the entry point"],
    ["__scrt_common_main_seh()", "jumps to"],
    ["main", "calls"],
  ]);
  assert.strictEqual(h.whyRows({ reached: false, comdat: false })[0].label, "Nothing reaches it");
  assert.strictEqual(h.whyRows({ reached: true })[0].label, "It is a root");
});

test("functions by the source line they start at", () => {
  const rows = [
    { name: "f<int>", file: 40, source: "C:\\src\\a.cpp", line: 10 },
    { name: "f<long>", file: 90, source: "c:/SRC/A.cpp", line: 10 },
    { name: "g", file: 12, source: "C:\\src\\a.cpp", line: 3 },
    { name: "folded", file: 0, source: "C:\\src\\a.cpp", line: 5 },
    { name: "elsewhere", file: 7, source: "C:\\src\\b.cpp", line: 1 },
    { name: "no line", file: 7 },
  ];
  const by = h.functionsByLine(rows, h.samePath("C:\\Src\\a.cpp"));
  assert.deepStrictEqual(by.map(([line, fns]) => [line, fns.map((f) => f.name)]), [
    [3, ["g"]],
    [10, ["f<long>", "f<int>"]],
  ]);
});

test("hexcavator serve's options from the settings", () => {
  const none = h.serveLaunch(() => undefined);
  assert.deepStrictEqual(none, { args: ["serve"], env: {} });
  const set = {
    arch: "x86_64",
    symbolServers: ["https://msdl.microsoft.com/download/symbols", " "],
    debuginfod: ["https://debuginfod.example"],
    symbolCache: "C:\\symcache",
    symbolPath: "C:\\syms;D:\\more",
  };
  const l = h.serveLaunch((k) => set[k]);
  assert.deepStrictEqual(l.args, [
    "--arch",
    "x86_64",
    "--symbol-server",
    "https://msdl.microsoft.com/download/symbols",
    "--debuginfod",
    "https://debuginfod.example",
    "--symbol-cache",
    "C:\\symcache",
    "serve",
  ]);
  assert.deepStrictEqual(l.env, { TURBONOP_SYMBOL_PATH: "C:\\syms;D:\\more" });
});

test("the archives a setting has for a binary", () => {
  const set = { "C:\\out\\app.exe": ["C:\\libs\\a.lib", " "], app: "libfoo.a" };
  assert.deepStrictEqual(h.withArchives(["size", "-n", "0", "c:/out/app.exe"], set), ["size", "--archive", "C:\\libs\\a.lib", "-n", "0", "c:/out/app.exe"]);
  assert.deepStrictEqual(h.withArchives(["part", "/build/app", "main.o"], set), ["part", "--archive", "libfoo.a", "/build/app", "main.o"]);
  for (const args of [["size", "/build/other"], ["disasm", "/build/app", "main"], ["size", "--archive", "b.a", "/build/app"]]) {
    assert.deepStrictEqual(h.withArchives(args, set), args);
  }
  assert.deepStrictEqual(h.withArchives(["size", "/build/app"], undefined), ["size", "/build/app"]);
});

test("source paths from another machine", () => {
  const maps = [["R:\\", "C:\\repo\\"], ["/build/", "/home/me/"]];
  assert.strictEqual(h.mapSource("r:/tools/a.cpp", maps), "C:\\repo\\tools/a.cpp");
  assert.strictEqual(h.mapSource("/build/x/y.c", maps), "/home/me/x/y.c");
  assert.strictEqual(h.mapSource("/elsewhere/y.c", maps), "/elsewhere/y.c");
  assert.strictEqual(h.sharedTail("R:\\tools\\xref\\main.cpp", "C:/jm/Analysis/tools/xref/main.cpp"), 3);
  // Found by its last directories under a root, the most of them first.
  const here = new Set([path.join("/ws", "tools", "xref", "main.cpp")]);
  const exists = (p) => here.has(p);
  assert.strictEqual(h.localSource("R:\\tools\\xref\\main.cpp", [], ["/other", "/ws"], exists), path.join("/ws", "tools", "xref", "main.cpp"));
  assert.strictEqual(h.localSource("R:\\main.cpp", [], ["/ws"], exists), null, "a name alone is not enough");
  // Lenses: rows recorded elsewhere match by their tail when none is exact.
  const rows = [
    { name: "main", file: 202, source: "R:\\tools\\xref\\main.cpp", line: 7 },
    { name: "other", file: 9, source: "R:\\tools\\lines\\main.cpp", line: 3 },
  ];
  const mine = h.samePath("C:\\jm\\Analysis\\tools\\xref\\main.cpp");
  const by = h.functionsByLine(rows, mine, [], () => true);
  assert.deepStrictEqual(by.map(([line, fns]) => [line, fns.map((f) => f.name)]), [[7, ["main"]]]);
  // Not when the recorded file is on this machine (another checkout).
  assert.deepStrictEqual(h.functionsByLine(rows, mine, [], () => false), []);
  // A mapping makes it exact.
  assert.strictEqual(h.functionsByLine(rows, h.samePath("C:\\repo\\tools\\xref\\main.cpp"), maps).length, 1);
});

// ------------------------------------------------------- the tree itself

/** Enough of the `vscode` module for sidebar.js's tree. */
function fakeVscode(config) {
  class EventEmitter {
    constructor() {
      this.listeners = [];
      this.event = (l) => {
        this.listeners.push(l);
        return { dispose: () => (this.listeners = this.listeners.filter((x) => x !== l)) };
      };
    }
    fire(v) {
      this.listeners.forEach((l) => l(v));
    }
  }
  class TreeItem {
    constructor(label, collapsibleState) {
      this.label = label;
      this.collapsibleState = collapsibleState;
    }
  }
  class MarkdownString {
    constructor() {
      this.value = "";
    }
    appendText(t) {
      this.value += t;
      return this;
    }
    appendMarkdown(t) {
      this.value += t;
      return this;
    }
    appendCodeblock(t) {
      this.value += "\n```\n" + t + "\n```\n";
      return this;
    }
  }
  const configChanged = new EventEmitter();
  return {
    /** Changes setting hexcavator.`key`, as the settings editor does. */
    setConfig(key, value) {
      config[key] = value;
      configChanged.fire({ affectsConfiguration: (s) => s === `hexcavator.${key}` });
    },
    EventEmitter,
    TreeItem,
    MarkdownString,
    TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
    ThemeIcon: class {
      constructor(id) {
        this.id = id;
      }
    },
    ThemeColor: class {},
    RelativePattern: class {},
    Range: class {
      constructor(l0, c0, l1, c1) {
        Object.assign(this, { line: l0, character: c0, endLine: l1, endCharacter: c1 });
      }
    },
    CodeLens: class {
      constructor(range, command) {
        Object.assign(this, { range, command });
      }
    },
    env: { shell: "/bin/sh" },
    Uri: { file: (p) => ({ fsPath: p }), from: (x) => x },
    workspace: {
      getConfiguration: () => ({ get: (k, d) => (k in config ? config[k] : d) }),
      onDidChangeConfiguration: configChanged.event,
      createFileSystemWatcher: () => ({ onDidChange() {}, onDidCreate() {}, dispose() {} }),
    },
  };
}

function loadSidebar(config) {
  const vscode = fakeVscode(config);
  const resolve = Module._resolveFilename;
  Module._resolveFilename = function (request, ...rest) {
    return request === "vscode" ? "vscode" : resolve.call(this, request, ...rest);
  };
  require.cache.vscode = { id: "vscode", filename: "vscode", loaded: true, exports: vscode };
  // (Loaded anew, on this `vscode`.)
  const file = path.join(__dirname, "..", "sidebar.js");
  delete require.cache[file];
  return require(file);
}

function runner(exe) {
  const calls = [];
  const run = (args) =>
    new Promise((resolve, reject) => {
      calls.push(args);
      execFile(exe, args, { maxBuffer: 1 << 30 }, (error, stdout, stderr) => (error && !(error.code === 1 && stdout) ? reject(new Error(stderr || error.message)) : resolve(stdout)));
    });
  return { run, calls };
}

const memento = () => {
  const m = new Map();
  return { get: (k) => m.get(k), update: (k, v) => m.set(k, v) };
};

async function treeTests(exe) {
  const repo = path.join(__dirname, "..", "..", "..", "..");
  const image = path.join(repo, "testdata", "xref", "xref-x64.exe");
  const renamed = path.join(repo, "testdata", "xref", "xref-x64-renamed.exe");
  const { Sidebar } = loadSidebar({ path: exe });
  const { run, calls } = runner(exe);
  const context = { workspaceState: memento(), subscriptions: [] };
  const sidebar = new Sidebar(context, { runHexc: run });
  const kids = async (node) => await sidebar.getChildren(node);
  const typed = (arg) => h.quote(arg, "sh");
  const item = async (node) => await sidebar.getTreeItem(node);

  // Entries: in the order opened (a binary opened again keeps its place),
  // kept in the workspace's state, no repeats.
  sidebar.add(image, null);
  sidebar.add(image, renamed);
  sidebar.add(image, null);
  const roots = await kids();
  assert.strictEqual(roots.length, 2);
  assert.strictEqual((await item(roots[0])).label, "xref-x64.exe");
  assert.strictEqual((await item(roots[1])).label, "xref-x64.exe ⇄ xref-x64-renamed.exe");
  assert.deepStrictEqual(context.workspaceState.get("hexcavator.entries").map((e) => !!e.base), [false, true]);

  // A binary: what it is, its pages, Compare; then the other queries.
  const top = await kids(roots[0]);
  assert.deepStrictEqual(top.map((n) => n.type), ["tool", "tool", "tool", "tool", "tool", "tool", "tool", "tool", "tool", "tool", "tool", "tool", "tool", "group"]);
  assert.deepStrictEqual(
    await Promise.all(top.map(async (n) => (await item(n)).label)),
    ["Headers", "File Format", "Dependencies", "Resources", "Relocations", "Build Information", "Debug Information", "Initialization", "Symbols", "Types", "Sources", "Size Reduction Opportunities", "Compare With Another Build…", "Miscellaneous Queries"]
  );
  // Dependencies: a page of its own.
  assert.strictEqual(top[2].tool.run, "deps");
  // Resources: a page of its own.
  assert.strictEqual(top[3].tool.run, "resources");
  assert.ok(sidebar.commandFor(top[3]).includes(`resources ${typed(image)}`));
  // Relocations: a page of its own.
  assert.strictEqual(top[4].tool.run, "relocations");
  assert.ok(sidebar.commandFor(top[4]).includes(`relocations ${typed(image)}`));
  assert.strictEqual(top[11].tool.id, "findings");
  // Build Information: a page of its own.
  assert.strictEqual(top[5].tool.run, "buildinfo");
  assert.ok(sidebar.commandFor(top[5]).includes(`security --audit ${typed(image)}`));
  // Debug Information: the PDB hexcavator found.
  const debugTool = top[6].tool;
  assert.deepStrictEqual(debugTool.args.slice(0, 3), ["dump", "pdb", "--summary"]);
  assert.ok(debugTool.args[3].endsWith("xref-x64.pdb"), debugTool.args[3]);
  // Initialization: a page of its own.
  assert.strictEqual(top[7].tool.run, "init");
  assert.strictEqual(top[8].tool.run, "panel");
  assert.strictEqual(top[9].tool.run, "types");
  // Sources: the Symbols page, grouped by source file.
  assert.strictEqual(top[10].tool.run, "sources");
  assert.ok(sidebar.commandFor(top[10]).includes(`size -d 'sourcefiles,symbols' -n 0 ${typed(image)}`));
  const misc = top[13];
  assert.strictEqual((await item(misc)).collapsibleState, 1, "collapsed");
  const miscKids = await kids(misc);
  // (Findings is a page of its own now; Recommendations is in it.)
  assert.ok(!miscKids.some((n) => n.type === "recs"), "no Recommendations");

  // Tools show their command lines.
  const tools = miscKids.filter((n) => n.type === "tool");
  const unreachable = tools.find((t) => t.tool.id === "unreachable");
  const tip = (await item(unreachable)).tooltip.value;
  assert.ok(tip.includes(`refs --unreachable -n 0 ${typed(image)}`), tip);
  // (Not what the pages do: Disassemble, Why Is This Here?, References,
  // a type's layout; Hardening and the audit; type layouts by
  // padding; code by source file.)
  assert.strictEqual(tools.filter((t) => t.tool.id === "query").length, 1, "Query Symbols");
  for (const id of ["disassemble", "why", "refs", "layout", "checksec", "audit", "types", "sourcefiles", "recommend", "findings", "annotations"]) {
    assert.ok(!tools.some((t) => t.tool.id === id), id);
  }
  const whyTool = { tool: h.toolsFor({ file: image }, IMAGE).flatMap((g) => g.tools).find((t) => t.id === "why"), entry: roots[0].entry };
  assert.ok(sidebar.commandFor(whyTool).includes(`why ${typed(image)} '<symbol>'`));
  assert.ok(sidebar.commandFor(whyTool, "main").endsWith(`why ${typed(image)} main`));

  // The command line, for the shell the terminal runs.
  const env = require.cache.vscode.exports.env;
  env.shell = "C:\\Windows\\System32\\cmd.exe";
  assert.ok(sidebar.commandFor(whyTool, 'f" & calc "%x%').endsWith(' ^"f\\^"^ ^&^ calc^ \\^"^%^x^%^"'), sidebar.commandFor(whyTool, 'f" & calc "%x%'));
  env.shell = "powershell.exe";
  assert.ok(sidebar.commandFor(whyTool, "$(calc)`'").endsWith(" '$(calc)`'''"));
  env.shell = "/bin/sh";

  // Why main is there, and what refers to it, as results under the binary.
  sidebar.addResult(roots[0].entry, { kind: "why", name: "main(int, char**)" });
  sidebar.addResult(roots[0].entry, { kind: "refs", name: "main(int, char**)" });
  const withResults = (await kids(roots[0])).filter((n) => n.type === "result");
  assert.strictEqual(withResults.length, 2);
  const refs = await kids(withResults[0]);
  assert.deepStrictEqual(refs.map((r) => r.label), ["Reached from a root", "Referred to by", "Refers to"]);
  const callers = await kids(refs[1]);
  assert.strictEqual(callers[0].name, "__scrt_common_main_seh()");
  // Each reference opens into its own.
  const further = await kids(callers[0]);
  assert.ok(further.some((g) => g.label === "Referred to by"));
  const why = await kids(withResults[1]);
  assert.deepStrictEqual(why.map((r) => r.label), ["mainCRTStartup(void*)", "__scrt_common_main_seh()", "main(int, char**)"]);
  assert.strictEqual(why[0].description, "the entry point");
  // What nothing reaches says so.
  sidebar.addResult(roots[0].entry, { kind: "why", name: "dead_entry(int)" });
  const results = async () => (await kids(roots[0])).filter((n) => n.type === "result");
  const dead = await kids((await results())[0]);
  assert.strictEqual(dead[0].label, "Nothing reaches it");
  // A name hexcavator doesn't know is a failure shown in the tree.
  sidebar.addResult(roots[0].entry, { kind: "why", name: "no such thing" });
  const none = await kids((await results())[0]);
  assert.strictEqual(none[0].label, "hexcavator failed");
  assert.match(none[0].description, /no function or data named/);

  // The source of a function, from the PDB.
  const where = await sidebar.sourceOf(roots[0].entry, "main(int, char**)");
  assert.ok(where.file.endsWith("main.cpp") && where.line === 53, JSON.stringify(where));
  // Symbols to pick from, largest first; all of them counted, and looked in.
  const of = roots[0].entry.file;
  const ask = async (args) => JSON.parse(await run(args));
  const some = await ask(h.symbolsArgs(of, true, "", 5));
  assert.strictEqual(some.rows.length, 5);
  assert.ok(some.matchCount > 10 && some.rows[0].file >= some.rows[1].file);
  const mains = await ask(h.symbolsArgs(of, true, "MAIN char**", 5));
  assert.ok(mains.rows.some((r) => r.name === "main(int, char**)"), JSON.stringify(mains));
  assert.ok((await ask(h.symbolsArgs(of, false, "exe_common.inl", 5))).matchCount > 0, "by source file");
  assert.strictEqual((await ask(h.symbolsArgs(of, true, "no 'such\" [name", 5))).matchCount, 0);
  // What is at an address: the symbol there, and how far into it.
  const [there] = h.atPicks(await ask(h.atArgs(of, "0x140001004")));
  assert.match(there.name, /unit_circle/);
  assert.match(there.description, /^\+0x4 · /);
  assert.match(there.detail, /^0x140001004 · \.text · main\.obj$/);
  const types = await ask(h.typesArgs(of, "exc rec", 1));
  assert.ok(types.matchCount > 1 && types.types.length === 1 && /exc.*rec/i.test(types.types[0].name), JSON.stringify(types));
  const others = await ask(h.compareArgs(of, "main(int, char**)", "", 3, null));
  assert.strictEqual(others.matchCount, some.matchCount - 1);
  assert.strictEqual(others.rows.length, 3);

  // Lenses over the functions of the fixture's main.cpp, from the PDB.
  const { SizeLenses } = require(path.join(__dirname, "..", "sidebar.js"));
  const lenses = new SizeLenses(sidebar);
  const mainCpp = path.join(repo, "tools", "xref", "main.cpp");
  const found = await lenses.provideCodeLenses({ uri: { scheme: "file", fsPath: mainCpp.toUpperCase() } });
  const titles = found.map((l) => l.command.title);
  assert.ok(found.length >= 4, titles.join("; "));
  const mainLens = found.find((l) => l.command.arguments[0] && l.command.arguments[0].name === "main(int, char**)");
  assert.ok(mainLens && mainLens.command.title === "202 B in xref-x64.exe", titles.join("; "));
  assert.strictEqual(mainLens.range.line, where.line - 1);
  assert.ok(titles.includes("why is it here?"));
  // None for a file the binaries have no code from, nor for diffs.
  assert.deepStrictEqual(await lenses.provideCodeLenses({ uri: { scheme: "file", fsPath: path.join(repo, "README.md") } }), []);

  // A diff: its Symbols page (the change), and its sections, functions,
  // findings, and types compared.
  const diffTop = await kids(roots[1]);
  assert.deepStrictEqual(diffTop.map((n) => n.type), ["tool", "tool", "tool", "tool", "tool", "tool"]);
  assert.deepStrictEqual(await Promise.all(diffTop.map(async (n) => (await item(n)).label)), ["Symbols", "Sections Compared", "Functions Compared", "Findings Compared", "Types", "Everything Compared"]);
  assert.deepStrictEqual(diffTop.map((n) => n.tool.id), ["symbols", "sectionsDiff", "functionsDiff", "findingsDiff", "typesDiff", "everythingDiff"]);
  // (All of each: none stops at the command line's default count.)
  const all = Object.fromEntries(diffTop.slice(1).map(({ tool }) => [tool.id, tool.args.slice(tool.args.indexOf("-n")).slice(0, 2)]));
  assert.deepStrictEqual(all, { sectionsDiff: ["-n", "0"], functionsDiff: ["-n", "0"], findingsDiff: ["-n", "0"], typesDiff: ["-n", "0"], everythingDiff: ["-n", "0"] });
  // Each one's command answers (as the pages ask it).
  for (const { tool } of diffTop.slice(1)) {
    const out = await run(h.isTable(tool) ? h.jsonArgs(tool.args) : tool.args);
    assert.ok(h.isTable(tool) ? Object.keys(JSON.parse(out)).length : /TOTAL|^Section table: /m.test(out), tool.id);
  }

  // A refresh: the results stay.
  sidebar.refresh(roots[0].entry);
  await kids(roots[0]);
  assert.strictEqual(sidebar.state(roots[0].entry).results.length, 4);
  sidebar.remove(roots[1].entry);
  assert.strictEqual((await kids()).length, 1);
  sidebar.clear();
  assert.strictEqual((await kids()).length, 0);
}

test("hexcavator missing, then found: said so in the tree, and recovered from by itself", async () => {
  const { Sidebar } = loadSidebar({ path: "/no/hexcavator" });
  const vscode = require.cache.vscode.exports;
  const info = { files: [{ format: "pe", kind: "object", debug: null, commands: ["info", "size", "diff"] }] };
  let works = false;
  let asked = 0;
  const runHexc = async () => {
    asked++;
    if (!works) {
      throw Object.assign(new Error('hexcavator was not found ("/no/hexcavator"); set hexcavator.path'), { unavailable: true });
    }
    return info;
  };
  const sidebar = new Sidebar({ workspaceState: memento(), subscriptions: [] }, { runHexc });
  const entry = sidebar.add("/b/a.exe", null);
  const kids = async () => (await sidebar.getChildren({ type: "entry", entry })).map((n) => sidebar.getTreeItem(n));
  let items = await kids();
  assert.deepStrictEqual(items.map((i) => i.label), ["hexcavator can't be run", "Set hexcavator.path…", "Try Again"]);
  assert.match(items[0].description, /not found/);
  assert.deepStrictEqual([items[1].command.command, items[1].command.arguments], ["workbench.action.openSettings", ["hexcavator.path"]]);
  assert.strictEqual(items[2].command.command, "hexcavator.refresh");
  // Not kept: asked again when the tree is.
  await kids();
  assert.strictEqual(asked, 2);
  // Another setting changes nothing; the path set, the tree is read again.
  let redrawn = 0;
  sidebar.onDidChangeTreeData(() => redrawn++);
  works = true;
  vscode.setConfig("codeLens", false);
  assert.strictEqual(redrawn, 0);
  vscode.setConfig("path", "/yes/hexcavator");
  assert.strictEqual(redrawn, 1);
  items = await kids();
  assert.deepStrictEqual(items.map((i) => i.label), ["File Format", "Symbols", "Compare With Another Build…"]);
  // What works is kept, and what the last hexcavator said is not.
  await kids();
  assert.strictEqual(asked, 3);
  works = false;
  vscode.setConfig("path", "/no/hexcavator");
  assert.strictEqual((await kids())[0].label, "hexcavator can't be run");
  sidebar.dispose();
});

test("a file hexcavator can't read, and a program that isn't hexcavator", async () => {
  const { Sidebar, parseCaps } = loadSidebar({});
  const sidebar = new Sidebar({ workspaceState: memento(), subscriptions: [] }, { runHexc: async () => ({ files: [{ path: "a", error: "The system cannot find the file specified." }] }) });
  const entry = sidebar.add("/b/a.exe", null);
  const items = (await sidebar.getChildren({ type: "entry", entry })).map((n) => sidebar.getTreeItem(n));
  assert.deepStrictEqual(items.map((i) => i.label), ["hexcavator can't read it", "Try Again"]);
  assert.match(items[0].description, /cannot find/);
  assert.throws(() => parseCaps("usage: something else"), (e) => e.unavailable && /not understood/.test(e.message));
  // (An older hexcavator's answer: what every file has.)
  assert.deepStrictEqual(parseCaps({ files: [{ format: "pe", tools: ["report"] }] }), h.capsFallback());
});

/** The sidebar as registered, its commands called as VS Code does, with what they opened. */
function registered(entries, answers) {
  const sidebarModule = loadSidebar({});
  const vscode = require.cache.vscode.exports;
  const commands = new Map();
  const did = { tables: [], about: [], beforeAfter: [], asked: [], messages: [] };
  vscode.languages = { registerCodeLensProvider: () => ({}) };
  vscode.workspace.registerTextDocumentContentProvider = () => ({});
  vscode.commands = {
    registerCommand: (id, f) => commands.set(id, f),
    executeCommand: async (id, ...args) => {
      const kept = { "hexcavator.row.about": did.about, "hexcavator.row.beforeAfter": did.beforeAfter }[id];
      return kept ? kept.push(args[0]) : commands.get(id)(...args);
    },
  };
  vscode.window = {
    createTreeView: () => ({ reveal: async () => {} }),
    showQuickPick: async (items) => (did.asked.push(items.map((i) => i.label)), items.find((i) => i.label === answers.pick)),
    showInputBox: async () => answers.name,
    showInformationMessage: async (m) => void did.messages.push(m),
    showErrorMessage: async (m) => void did.messages.push(m),
  };
  const sidebar = sidebarModule.register(
    { subscriptions: [], workspaceState: memento() },
    {
      runHexc: async (args) => ({ files: [answers.info || ANSWER] }),
      pickBinary: async () => answers.open && { fsPath: answers.open },
      openTable: async (title, args, options) => did.tables.push({ title, args, options }),
    }
  );
  entries.forEach(([file, base]) => sidebar.add(file, base));
  return { run: (id, ...args) => vscode.commands.executeCommand(id, ...args), did, sidebar };
}

test("an address typed", () => {
  for (const typed of ["0x1000", " 0X140001000 ", "140001000", "00007ff6`1b2a1062"]) {
    assert.ok(h.typedAddress(typed), typed);
  }
  assert.strictEqual(h.typedAddress("00007ff6`1b2a1062"), "00007ff61b2a1062");
  for (const typed of ["", "add", "face", "main", "0x", "0xg", "12345678901234567"]) {
    assert.strictEqual(h.typedAddress(typed), null, typed);
  }
  assert.deepStrictEqual(h.atPicks({ address: "0x10", sources: { sections: { label: ".data" } }, symbols: [] }), []);
});

test("Go to Symbol or Address opens what is picked", async () => {
  const quickPick = (typed) => {
    const on = {};
    const event = (name) => (f) => void (on[name] = f);
    const qp = { value: "", selectedItems: [], onDidChangeValue: event("value"), onDidAccept: event("accept"), onDidHide: event("hide"), dispose() {} };
    qp.show = () => {
      qp.value = typed;
      on.accept();
    };
    return qp;
  };
  const go = async (typed, answer) => {
    const { run, sidebar } = registered([["/b/a.exe", null]], {});
    const did = { asked: [], opened: [] };
    require.cache.vscode.exports.window.createQuickPick = () => quickPick(typed);
    sidebar.deps.runHexc = async (args) => (did.asked.push(args), JSON.stringify(answer));
    sidebar.deps.inspect = async (file, name) => void did.opened.push([file, name]);
    await run("hexcavator.goTo");
    return did;
  };
  let did = await go("0x1004", { address: "0x1004", offset: null, sources: { symbols: { label: "f()", start: "0x1000", end: "0x1010" } }, symbols: [{ name: "f()", kind: "Function", folded: false }] });
  assert.deepStrictEqual(did.asked[0], ["at", "--json", "/b/a.exe", "0x1004"]);
  assert.deepStrictEqual(did.opened, [["/b/a.exe", "f()"]]);
  did = await go("vec push", { matchCount: 1, rows: [{ name: "vec::push(int)", kind: "function", file: 9 }] });
  assert.strictEqual(did.asked[0][0], "symbols");
  assert.deepStrictEqual(did.opened, [["/b/a.exe", "vec::push(int)"]]);
});

test("Query Symbols, from the Command Palette and on a binary", async () => {
  // The one binary open: no question; its table has the query to edit.
  let { run, did } = registered([["/b/a.exe", null]], {});
  await run("hexcavator.query");
  assert.deepStrictEqual(did.asked, []);
  assert.deepStrictEqual(did.tables[0].args.slice(0, 4), ["symbols", "-n", "0", "/b/a.exe"]);
  assert.strictEqual(did.tables[0].options.query, did.tables[0].args[4]);
  assert.doesNotMatch(did.tables[0].options.query, /limit/);
  // Several: which? (A diff's new build is one, once.)
  ({ run, did } = registered([["/b/a.exe", null], ["/b/b.exe", "/old/b.exe"], ["/b/b.exe", null]], { pick: "b.exe" }));
  await run("hexcavator.query");
  assert.deepStrictEqual(did.asked, [["a.exe", "b.exe"]]);
  assert.strictEqual(did.tables[0].args[3], "/b/b.exe");
  // On an item: its binary.
  await run("hexcavator.query", { type: "entry", entry: { file: "/b/a.exe", base: null } });
  assert.strictEqual(did.tables[1].args[3], "/b/a.exe");
  // None open: one opened. None picked: nothing.
  let sidebar;
  ({ run, did, sidebar } = registered([], { open: "/b/c.exe" }));
  await run("hexcavator.query");
  assert.strictEqual(did.tables[0].args[3], "/b/c.exe");
  assert.strictEqual(sidebar.entries.length, 1);
  ({ run, did } = registered([], {}));
  await run("hexcavator.query");
  assert.strictEqual(did.tables.length, 0);
  // Without debug information: said so.
  ({ run, did } = registered([["/b/a.exe", null]], { info: { ...ANSWER, debug: null } }));
  await run("hexcavator.query");
  assert.match(did.messages[0], /debug information/);
  assert.strictEqual(did.tables.length, 0);
});

/** A stand-in for createQuickPick's, driven by hand. */
function quickPick() {
  const on = {};
  const qp = { value: "", items: [], selectedItems: [], show() {}, dispose: () => (qp.disposed = true) };
  for (const e of ["DidChangeValue", "DidAccept", "DidHide"]) {
    qp["on" + e] = (f) => void (on[e] = f);
  }
  qp.type = (v) => ((qp.value = v), on.DidChangeValue(v));
  qp.enter = (label) => ((qp.selectedItems = qp.items.filter((i) => i.label.startsWith(label))), on.DidAccept());
  qp.hide = () => on.DidHide();
  return qp;
}

test("a name picked from a great many: found by hexcavator, and what is listed said", async () => {
  const { searchPick } = loadSidebar({});
  const vscode = require.cache.vscode.exports;
  const names = Array.from({ length: 300000 }, (_, i) => `f${i}`);
  const asked = [];
  let qp;
  vscode.window = { createQuickPick: () => (qp = quickPick()) };
  const pick = (more) =>
    searchPick({
      title: "Function",
      asTyped: true,
      search: async (typed, n) => {
        asked.push([typed, n]);
        const all = names.filter((x) => x.includes(typed));
        return { items: all.slice(0, n).map((name) => ({ label: name, name })), matched: all.length };
      },
      ...more,
    });
  const settled = () => new Promise((r) => setTimeout(r, 200));

  let answer = pick();
  await settled();
  assert.strictEqual(qp.title, `Function (the largest 200 of ${(300000).toLocaleString()})`);
  assert.strictEqual(qp.items.length, 201);
  // More of them, from where the list ended.
  qp.enter("$(ellipsis)");
  await settled();
  assert.strictEqual(qp.items.length, 2001);
  assert.strictEqual(qp.activeItems[0].name, "f200");
  // The last of all, found; as typed quickly, asked for once.
  asked.length = 0;
  for (const v of ["f2", "f29", "f299999"]) {
    qp.type(v);
  }
  await settled();
  assert.deepStrictEqual(asked, [["f299999", 200]]);
  assert.strictEqual(qp.title, "Function (1 that matches)");
  qp.enter("f299999");
  assert.strictEqual(await answer, "f299999");
  assert.ok(qp.disposed);

  // Entered before its matches came: not one of what was listed before.
  answer = pick();
  await settled();
  qp.type("f123456");
  qp.enter("f0");
  assert.strictEqual(await answer, "f123456");
  // Nothing matches: as typed, or nothing.
  for (const [asTyped, want] of [[true, "zz"], [false, undefined]]) {
    answer = pick({ asTyped });
    await settled();
    qp.type(" zz ");
    qp.enter("");
    assert.strictEqual(await answer, want);
  }
  // Dismissed; and what can't be listed, typed.
  answer = pick();
  qp.hide();
  assert.strictEqual(await answer, undefined);
  answer = pick({ search: async () => Promise.reject(new Error("no symbols")) });
  await settled();
  assert.match(qp.placeholder, /no symbols/);
  qp.type("main");
  await settled();
  qp.enter("nothing listed");
  assert.strictEqual(await answer, "main");
});

test("template families, to compare instances of", () => {
  assert.strictEqual(h.familyOf("std::vector<int, std::allocator<int>>::push_back(int)"), "std::vector<>::push_back");
  assert.strictEqual(h.familyOf("main(int, char**)"), null);
  const q = h.compareArgs("a.exe", "v<int>::f(int)", "", 9, "v<>::f")[3];
  assert.match(q, /name~'\^v<\.\*>::f'/);
  assert.match(q, /limit 0$/);
});

test("nothing the extension asks for is cut to a count", () => {
  for (const tool of h.toolsFor({ file: "a.exe" }, IMAGE).concat(h.toolsFor({ file: "a.exe", base: "b.exe" }, IMAGE)).flatMap((g) => g.tools)) {
    const args = tool.args || [];
    const n = args.indexOf("-n");
    assert.ok(n < 0 || args[n + 1] === "0", args.join(" "));
    // (These list 20 without it.)
    assert.ok(n >= 0 || !["types", "inlines", "sourcefiles", "relocations"].includes(args[0]), args.join(" "));
  }
});

test("About a Symbol: a name typed, listed or not", async () => {
  let { run, did } = registered([["/b/a.exe", null]], { name: "  ns::gone(int) " });
  await run("hexcavator.about");
  assert.deepStrictEqual(did.about, [{ file: "/b/a.exe", name: "ns::gone(int)" }]);
  for (const name of [undefined, " "]) {
    ({ run, did } = registered([["/b/a.exe", null]], { name }));
    await run("hexcavator.about");
    assert.deepStrictEqual(did.about, []);
  }
  // A diff's: it in both builds.
  ({ run, did } = registered([["/b/a.exe", "/b/old.exe"]], { name: "ns::f(int)" }));
  await run("hexcavator.about", { type: "entry", entry: { file: "/b/a.exe", base: "/b/old.exe" } });
  assert.deepStrictEqual([did.about, did.beforeAfter], [[], [{ file: "/b/a.exe", name: "ns::f(int)", base: "/b/old.exe" }]]);
  // Both are in the Command Palette (not hidden there).
  const { menus, commands } = require(path.join(__dirname, "..", "package.json")).contributes;
  for (const id of ["hexcavator.query", "hexcavator.about"]) {
    assert.ok(commands.some((c) => c.command === id) && !menus.commandPalette.some((m) => m.command === id), id);
  }
});

(async () => {
  let failed = 0;
  for (const [name, fn] of tests) {
    try {
      await fn();
      console.log(`ok   ${name}`);
    } catch (e) {
      failed++;
      console.log(`FAIL ${name}\n${e.stack}`);
    }
  }
  const exe = process.argv[2];
  if (exe) {
    try {
      await treeTests(exe);
      console.log("ok   the tree, read from the test binaries");
    } catch (e) {
      failed++;
      console.log(`FAIL the tree\n${e.stack}`);
    }
  } else {
    console.log("(skipped the tree: give hexcavator's path to read the test binaries)");
  }
  process.exit(failed ? 1 : 0);
})();
