// Hexcavator: runs `hexcavator` on binaries and shows what it reports. A sidebar
// of binaries and builds compared (sidebar.js) opens their headers,
// symbols, types, sources, data, and disassembly. Size reports show as
// interactive treemaps or sunbursts, diffs, or findings, and there is an
// "Open With" editor for binaries.
"use strict";

const vscode = require("vscode");
const path = require("path");
const disasm = require("./media/disasm.js");
const pages = require("./pages.js");
const sidebarModule = require("./sidebar.js");
const lib = require("./lib/hexcavator.js");
const { HexcServer } = require("./lib/server.js");

/** The sidebar, once activated (reports opened elsewhere are added to it). */
let sidebar = null;

// Binaries hexcavator reads: PE images and COFF objects and libraries, ELF and
// Mach-O files and archives, WebAssembly modules, and Java's and Android's
// classes and packages, and LLVM bitcode.
const EXTENSIONS = ["exe", "dll", "sys", "efi", "obj", "lib", "so", "o", "a", "ko", "elf", "axf", "out", "dylib", "bundle", "wasm", "class", "jar", "dex", "war", "ear", "jmod", "aar", "apk", "aab", "apks", "bc"];
const BINARIES = { Binaries: EXTENSIONS, "All files": ["*"] };

/** The server, for the configured hexcavator (restarted when that changes). */
let server = null;

/** The Hexcavator output channel: each hexcavator request, and how long it took. */
let channel = null;
function log(text) {
  if (channel) {
    channel.appendLine(`[${new Date().toISOString().slice(11, 23)}] ${text}`);
  }
}

/**
 * The status bar's note of hexcavator's requests that have run for a while
 * (click: the log; Restart hexcavator, in the Hexcavator pane's ... menu, ends
 * them).
 */
let busy = null;
let busyTimer = null;
function showBusy() {
  if (!busy || !server) {
    return;
  }
  const now = Date.now();
  const slow = [...server.pending.entries()].filter(([, p]) => now - p.started > 3000);
  if (!slow.length) {
    busy.hide();
  } else {
    const oldest = Math.max(...slow.map(([, p]) => now - p.started));
    busy.text = `$(sync~spin) hexcavator: ${slow.length} running (${Math.round(oldest / 1000)} s)`;
    busy.tooltip = new vscode.MarkdownString(
      slow.map(([id, p]) => `#${id} \`${lib.commandLine("hexcavator", p.message.args).replace(/`/g, "'")}\` (${Math.round((now - p.started) / 1000)} s)`).join("\n\n") +
        "\n\nClick for the log; **Restart hexcavator**, in the Hexcavator pane's **…** menu, ends them."
    );
    busy.show();
  }
  clearTimeout(busyTimer);
  if (server.pending.size) {
    busyTimer = setTimeout(showBusy, 1000);
  }
}

/**
 * Runs hexcavator with `args`; resolves with its standard output (a `--json`
 * command's as its value, unless `raw`: see lib.parsed). `writes`: it may
 * write a file.
 */
function runHexc(args, cancel, raw, writes) {
  const config = vscode.workspace.getConfiguration("hexcavator");
  const exe = lib.hexcPath(config.get("path"));
  const launch = lib.serveLaunch((name) => config.get(name));
  if (!server || server.key !== HexcServer.keyOf(exe, launch)) {
    if (server) {
      server.stop();
    }
    server = new HexcServer(exe, launch, log);
    server.onChange = showBusy;
  }
  return server.run(lib.withArchives(args, config.get("archives")), cancel, raw, writes);
}

async function pickBinary(title) {
  const picked = await vscode.window.showOpenDialog({ title, canSelectMany: false, filters: BINARIES });
  return picked && picked[0];
}

/** Two functions of one binary, side by side (VS Code's diff editor), without their addresses. */
function compareFunctions(file, a, b) {
  const side = (name) => vscode.Uri.from(disasm.disasmUri(file, name, "diff"));
  return vscode.commands.executeCommand("vscode.diff", side(a), side(b), `${a} ↔ ${b}`, { preview: false });
}

/**
 * Another function of `file` to compare `name` with, picked: the same
 * template's instances first (what SizeBench's template foldability
 * compares), then the rest, largest first.
 */
function pickFunctionToCompare(file, name) {
  const family = lib.familyOf(name);
  const isSame = (r) => lib.familyOf(r.name) === family;
  const query = async (typed, n, of) => lib.parsed(await runHexc(lib.compareArgs(file, name, typed, n, of)));
  const item = (r) => ({ label: r.name, description: `${Number(r.file).toLocaleString()} B`, name: r.name });
  const heading = (label) => ({ label, kind: vscode.QuickPickItemKind.Separator });
  return sidebarModule.searchPick({
    title: `Compare ${name} with…`,
    placeholder: "Type to find, among all the functions",
    search: async (typed, n) => {
      const same = family ? ((await query(typed, 0, family)).rows || []).filter(isSame) : [];
      // (As many more as the family has, which this one lists too.)
      const all = await query(typed, n + same.length, null);
      const rest = (all.rows || []).filter((r) => !family || !isSame(r));
      return {
        items: [
          ...(same.length ? [heading(`Instances of ${family}`), ...same.map(item)] : []),
          ...(rest.length ? [heading("Other functions"), ...rest.map(item)] : []),
        ],
        matched: all.matchCount,
      };
    },
  });
}

/** Two of a template family's instances, picked, compared. */
async function compareInstances(file, names) {
  if (!Array.isArray(names) || names.length < 2) {
    return;
  }
  const picked = await vscode.window.showQuickPick(
    names.map((n, i) => ({ label: n, picked: i < 2 })),
    { canPickMany: true, placeHolder: "Pick two instances to compare (the two largest are picked)" }
  );
  if (!picked) {
    return;
  }
  if (picked.length !== 2) {
    vscode.window.showWarningMessage("Pick two instances to compare.");
    return;
  }
  await compareFunctions(file, picked[0].label, picked[1].label);
}

/**
 * Disassembly documents (`hexcavator-disasm:` URIs): `hexcavator disasm`'s
 * listing of one function, read-only, highlighted by the extension's
 * grammar. Opening one again shows it again (VS Code keeps the document).
 */
class DisassemblyProvider {
  constructor() {
    this.changed = new vscode.EventEmitter();
    this.onDidChange = this.changed.event;
  }

  async provideTextDocumentContent(uri, cancel) {
    const target = disasm.parseDisasmQuery(uri.query);
    if (!target) {
      return "(no function named)";
    }
    try {
      const args = ["disasm", target.file, target.name];
      if (target.style === "blocks") {
        args.push("--blocks");
      }
      const text = await runHexc(args, cancel);
      return target.style === "diff" ? disasm.withoutAddresses(text) : text;
    } catch (e) {
      return `(hexcavator could not disassemble ${target.name}: ${e.message})
`;
    }
  }
}

/** Opens where a type is defined (hexcavator types --definition), at its line. */
async function typeDefinition(file, name) {
  let where = null;
  try {
    const r = lib.parsed(await runHexc(["types", "--definition", name, "--json", file]));
    where = r && r.source ? { file: r.source, line: r.line || 1 } : null;
  } catch {
    // (Not recorded: said so below.)
  }
  await sidebarModule.openDefinition(where, name, file);
}

/** What refers to a type, as tables. */
function typeReferences(file, name) {
  return pages.ask(file, { typeRefs: name });
}

function activate(context) {
  pages.register(context, { runHexc, sidebar: () => sidebar, compareInstances, binaries: BINARIES });
  channel = vscode.window.createOutputChannel("Hexcavator");
  busy = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 99);
  busy.command = "hexcavator.showLog";
  context.subscriptions.push(
    channel,
    busy,
    vscode.commands.registerCommand("hexcavator.showLog", () => channel.show(true)),
    vscode.commands.registerCommand("hexcavator.restartServer", () => {
      if (server) {
        server.restart();
      }
      vscode.window.setStatusBarMessage("hexcavator restarted", 2000);
    }),
    vscode.workspace.registerTextDocumentContentProvider(disasm.SCHEME, new DisassemblyProvider())
  );
  // The report's rows' context menu (VS Code passes the row's
  // data-vscode-context).
  const row = (fn) => (ctx) => ctx && typeof ctx.file === "string" && typeof ctx.name === "string" && fn(ctx);
  const symbolNode = (ctx) => ({ type: "symbol", entry: { file: ctx.file, base: null }, name: ctx.name });
  context.subscriptions.push(
    vscode.commands.registerCommand("hexcavator.row.disassemble", row((ctx) => pages.openDisassembly(ctx.file, ctx.name))),
    // A function of both builds: its code in each, side by side (VS Code's
    // diff editor), without their addresses.
    vscode.commands.registerCommand(
      "hexcavator.row.disassemblyDiff",
      row((ctx) => {
        if (typeof ctx.base !== "string") {
          return;
        }
        const side = (file) => vscode.Uri.from(disasm.disasmUri(file, ctx.name, "diff"));
        return vscode.commands.executeCommand(
          "vscode.diff",
          side(ctx.base),
          side(ctx.file),
          `${ctx.name}: ${path.basename(ctx.base)} \u2194 ${path.basename(ctx.file)}`,
          { preview: false }
        );
      })
    ),
    // A function and another of its binary (another instance of its
    // template, say), side by side.
    vscode.commands.registerCommand(
      "hexcavator.row.compareWith",
      row(async (ctx) => {
        const other = await pickFunctionToCompare(ctx.file, ctx.name);
        return other && compareFunctions(ctx.file, ctx.name, other);
      })
    ),
    // A graph saved from a Dependencies page, or by `hexcavator deps --save`,
    // perhaps on another machine: on the page again.
    vscode.commands.registerCommand("hexcavator.openGraph", async () => {
      const picked = await vscode.window.showOpenDialog({ title: "Open a saved dependency graph", canSelectMany: false, filters: { "Dependency graphs": ["json"], "All files": ["*"] } });
      return picked && picked[0] && pages.openPage("deps", { file: picked[0].fsPath });
    }),
    vscode.commands.registerCommand("hexcavator.row.viewData", row((ctx) => pages.openData(ctx.file, ctx.name))),
    // (Why it is there, and what refers to it and what it refers to: a
    // page each.)
    vscode.commands.registerCommand("hexcavator.row.why", row((ctx) => pages.ask(ctx.file, { why: ctx.name }))),
    // Everything known about one symbol (hexcavator about), or why it isn't
    // there. (The sidebar's symbols ask with their file and name too.)
    vscode.commands.registerCommand("hexcavator.row.about", row((ctx) => pages.ask(ctx.file, { about: ctx.name }))),
    // It in both builds of a comparison: what differs.
    vscode.commands.registerCommand("hexcavator.row.beforeAfter", row((ctx) => typeof ctx.base === "string" && pages.openBeforeAfter(ctx.newFile || ctx.file, ctx.base, ctx.name))),
    vscode.commands.registerCommand("hexcavator.row.refs", row((ctx) => pages.ask(ctx.file, { refs: ctx.name }))),
    vscode.commands.registerCommand("hexcavator.type.layout", row((ctx) => pages.openLayout(ctx.file, ctx.name))),
    // (In both builds of a comparison; `file` is the one that has the row's.)
    vscode.commands.registerCommand("hexcavator.type.layoutDiff", row((ctx) => typeof ctx.base === "string" && pages.openLayoutDiff(ctx.newFile || ctx.file, ctx.base, ctx.name))),
    vscode.commands.registerCommand("hexcavator.type.refs", row((ctx) => typeReferences(ctx.file, ctx.name))),
    vscode.commands.registerCommand("hexcavator.type.definition", row((ctx) => typeDefinition(ctx.file, ctx.name))),
    vscode.commands.registerCommand("hexcavator.row.goToSource", row((ctx) => vscode.commands.executeCommand("hexcavator.symbol.goToSource", symbolNode(ctx)))),
    vscode.commands.registerCommand("hexcavator.row.copyName", row(async (ctx) => {
      await vscode.env.clipboard.writeText(ctx.name);
      vscode.window.setStatusBarMessage("Copied the name", 2000);
    }))
  );
  sidebar = sidebarModule.register(context, {
    runHexc,
    pickBinary,
    openReport: (file, base, at) => pages.openReport(file, base, at),
    openSources: (file) => pages.openReport(file, undefined, undefined, true),
    findings: (file) => {
      sidebar.add(file, null);
      return pages.openPage("findings", { file });
    },
    openTypes: (file) => pages.openPage("types", { file }),
    openBuildInfo: (file) => pages.openPage("build", { file }),
    openSignature: (file) => pages.openPage("signature", { file }),
    openDeps: (file) => pages.openPage("deps", { file }),
    openInit: (file) => pages.openPage("init", { file }),
    openResources: (file) => pages.openPage("resources", { file }),
    openRelocations: (file) => pages.openPage("relocations", { file }),
    openDisassembly: pages.openDisassembly,
    openData: pages.openData,
    openTable: pages.openTable,
    inspect: pages.inspectSymbol,
  });
}

function deactivate() {
  if (server) {
    server.stop();
    server = null;
  }
}

module.exports = { activate, deactivate, sizeArgs: pages.sizeArgs, runHexc, EXTENSIONS };
