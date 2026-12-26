// The Hexcavator sidebar: the binaries and diffs opened. A binary's items
// say what it is (Headers, File Format, Build Information, Debug
// Information) and open its contents (the Symbols, Types, and Sources
// pages); Compare adds a diff; the other queries (each with its hexcavator
// command line, Findings among them) are under Miscellaneous Queries; and
// the answers asked for (why a symbol is there, what refers to it) follow.
"use strict";

const vscode = require("vscode");
const path = require("path");
const fs = require("fs");
const h = require("./lib/hexcavator.js");

/** Whether `p` is a folder. */
function isFolder(p) {
  try {
    return fs.statSync(p).isDirectory();
  } catch {
    return false;
  }
}

/** Whether `p` is a file. */
function isFileAt(p) {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

/** The files in folder `p` (none if it can't be read). */
function listFolder(p) {
  try {
    return fs.readdirSync(p, { withFileTypes: true }).filter((e) => e.isFile()).map((e) => e.name);
  } catch {
    return [];
  }
}

const STORE = "hexcavator.entries";
const MAX_ENTRIES = 20;
const OUT_SCHEME = "hexcavator-out";

/** The settings `hexcavator serve` is started by (runHexc, lib serveLaunch), or asked with (lib withArchives). */
const SERVER_SETTINGS = ["path", "archives", "arch", "symbolPath", "symbolServers", "debuginfod", "symbolCache"].map((s) => `hexcavator.${s}`);

/** The command line that runs hexcavator with `args`, as the terminal's shell needs it typed. */
function commandLine(args) {
  const config = vscode.workspace.getConfiguration("hexcavator");
  return h.commandLine(h.hexcPath(config.get("path")), h.withArchives(args, config.get("archives")), h.shellOf(vscode.env.shell));
}

const keyOf = (entry) => `${entry.file}\u0000${entry.base || ""}`;

/** hexcavator's output as a read-only document (`hexcavator-out:` URIs). */
class OutputProvider {
  constructor(runHexc) {
    this.runHexc = runHexc;
    this.changed = new vscode.EventEmitter();
    this.onDidChange = this.changed.event;
  }

  static uri(title, args) {
    const safe = title.replace(/[\\/:*?"<>|]+/g, "_").slice(0, 120);
    return vscode.Uri.from({ scheme: OUT_SCHEME, path: `/${safe}`, query: new URLSearchParams({ args: JSON.stringify(args) }).toString() });
  }

  static argsOf(uri) {
    try {
      return JSON.parse(new URLSearchParams(uri.query).get("args"));
    } catch {
      return null;
    }
  }

  async provideTextDocumentContent(uri, cancel) {
    const args = OutputProvider.argsOf(uri);
    if (!args) {
      return "(no command)";
    }
    const header = `$ ${commandLine(args)}\n\n`;
    try {
      // (Its text, a `--json` command's too.)
      return header + (await this.runHexc(args, cancel, true));
    } catch (e) {
      return header + `(failed: ${e.message})\n`;
    }
  }

  refresh(uri) {
    this.changed.fire(uri);
  }
}

class Sidebar {
  /**
   * `deps`: runHexc(args, cancel), openReport(file, base), findings(file),
   * openDisassembly(file, name).
   */
  constructor(context, deps) {
    this.context = context;
    this.deps = deps;
    /** @type {(title: string, args: string[]) => any} Shows a command's text (register gives it). */
    this.showOutput = undefined;
    this.changed = new vscode.EventEmitter();
    this.onDidChangeTreeData = this.changed.event;
    this.entries = (context.workspaceState.get(STORE) || []).filter((e) => e && typeof e.file === "string");
    this.cache = new Map();
    this.watchers = new Map();
    this.entries.forEach((e) => this.watch(e));
    // Another hexcavator, or one started otherwise: what the last said (or
    // that it couldn't be run) no longer holds.
    this.settings = vscode.workspace.onDidChangeConfiguration((e) => {
      if (SERVER_SETTINGS.some((s) => e.affectsConfiguration(s))) {
        looseCaps.clear();
        this.refresh();
      }
    });
  }

  // ------------------------------------------------------------ entries

  save() {
    this.context.workspaceState.update(
      STORE,
      this.entries.map((e) => ({ file: e.file, base: e.base || null }))
    );
  }

  add(file, base) {
    const entry = { file, base: base || null };
    const key = keyOf(entry);
    const existing = this.entries.find((e) => keyOf(e) === key);
    if (!existing) {
      // (In the order opened: an entry keeps its place, so that the list
      // doesn't move under the pointer; past the most kept, the oldest go.)
      this.entries.push(entry);
      this.watch(entry);
      for (const old of this.entries.splice(0, Math.max(0, this.entries.length - MAX_ENTRIES))) {
        this.unwatch(old);
      }
    }
    this.save();
    this.changed.fire();
    return existing || entry;
  }

  remove(entry) {
    this.entries = this.entries.filter((e) => keyOf(e) !== keyOf(entry));
    this.cache.delete(keyOf(entry));
    this.unwatch(entry);
    this.save();
    this.changed.fire();
  }

  clear() {
    this.entries.forEach((e) => this.unwatch(e));
    this.entries = [];
    this.cache.clear();
    this.save();
    this.changed.fire();
  }

  /** Forgets what was read of an entry (or all), and reads it again. */
  refresh(entry) {
    if (entry) {
      const c = this.cache.get(keyOf(entry));
      this.cache.set(keyOf(entry), { results: c ? c.results : [] });
    } else {
      for (const [k, c] of this.cache) {
        this.cache.set(k, { results: c.results });
      }
    }
    this.changed.fire();
  }

  /** A rebuilt binary invalidates what was read of it. */
  watch(entry) {
    const key = keyOf(entry);
    if (this.watchers.has(key)) {
      return;
    }
    const subs = [];
    for (const file of [entry.file, entry.base].filter(Boolean)) {
      const w = vscode.workspace.createFileSystemWatcher(new vscode.RelativePattern(vscode.Uri.file(path.dirname(file)), path.basename(file)));
      const again = () => this.refresh(this.entries.find((e) => keyOf(e) === key));
      w.onDidChange(again);
      w.onDidCreate(again);
      subs.push(w);
    }
    this.watchers.set(key, subs);
  }

  unwatch(entry) {
    for (const w of this.watchers.get(keyOf(entry)) || []) {
      w.dispose();
    }
    this.watchers.delete(keyOf(entry));
  }

  dispose() {
    this.settings.dispose();
    for (const subs of this.watchers.values()) {
      subs.forEach((w) => w.dispose());
    }
  }

  state(entry) {
    const key = keyOf(entry);
    let c = this.cache.get(key);
    if (!c) {
      c = { results: [] };
      this.cache.set(key, c);
    }
    return c;
  }

  /**
   * `what` of an entry, run once (and kept) until it is refreshed. A
   * command's failure is kept too, and shown, until then; not one to run
   * hexcavator at all, nor one that `retry` says to ask again after.
   */
  once(entry, what, args, parse, retry) {
    const c = this.state(entry);
    if (!c[what]) {
      const asked = this.deps.runHexc(args).then((out) => (parse ? parse(out) : out));
      c[what] = asked;
      asked.catch((e) => {
        if ((retry || e.unavailable) && c[what] === asked) {
          delete c[what];
        }
      });
    }
    return c[what];
  }

  /**
   * What hexcavator says `file` (the entry's, or its base's) supports: its
   * format, debug information, and tools (`hexcavator info --json`). Rejects
   * if hexcavator can't be run (`unavailable`) or can't read the file.
   */
  caps(entry, which = "file") {
    const file = which === "base" ? entry.base : entry.file;
    return this.once(entry, which + "Caps", ["info", "--json", file], parseCaps, true);
  }

  /** The functions from source files named as `source` is: all of them. */
  functionsFrom(entry, source) {
    return this.once(entry, "from:" + h.baseName(source).toLowerCase(), h.sourceFunctionsArgs(entry.file, source), (out) => h.parsed(out).rows || []);
  }

  /** The source file and line of the symbol `name`, if the debug information has them. */
  /** Where function `name` is defined (hexcavator disasm --definition): its file and line, or null. */
  async sourceOf(entry, name) {
    try {
      return await this.once(entry, "source:" + name, ["disasm", "--definition", "--json", entry.file, name], (out) => {
        const r = h.parsed(out);
        return r && r.source ? { file: r.source, line: r.line || 1 } : null;
      });
    } catch {
      return null;
    }
  }

  addResult(entry, result) {
    const c = this.state(entry);
    c.results = [result, ...c.results.filter((r) => !(r.kind === result.kind && r.name === result.name))];
    this.changed.fire();
    return result;
  }

  removeResult(entry, result) {
    const c = this.state(entry);
    c.results = c.results.filter((r) => r !== result);
    this.changed.fire();
  }

  // --------------------------------------------------------------- tree

  getChildren(node) {
    if (!node) {
      return this.entries.map((entry) => ({ type: "entry", entry }));
    }
    const entry = node.entry;
    switch (node.type) {
      case "entry":
        return Promise.all([this.caps(entry), entry.base ? this.caps(entry, "base") : null]).then(([caps, baseCaps]) => {
          const kids = [];
          if (entry.base) {
            // A diff: its Symbols page (the change: what was added,
            // removed, grew, or shrank; each function's code compared), and
            // what else of the two builds both support comparing.
            kids.push({ type: "tool", entry, tool: { id: "symbols", label: "Symbols", icon: "symbol-method", detail: "every symbol's change in size: added, removed, grew, shrank; grouped, filtered, as a tree or a map", run: "panel" } });
            for (const tool of h.toolsFor(entry, caps, baseCaps).flatMap((g) => g.tools)) {
              // (The Symbols page is the size diff.)
              if (tool.id !== "sizeDiff") {
                kids.push({ type: "tool", entry, tool: tool.id === "typesDiff" ? Object.assign({}, tool, { label: "Types" }) : tool });
              }
            }
          } else {
            const { items, misc } = h.sidebarFor(entry, caps);
            for (const tool of items) {
              kids.push({ type: "tool", entry, tool });
            }
            if (misc.length) {
              kids.push({ type: "group", entry, group: { label: "Miscellaneous Queries", icon: "search", tools: misc, collapsed: true } });
            }
          }
          for (const result of this.state(entry).results) {
            kids.push({ type: "result", entry, result });
          }
          return kids;
        }).catch((e) => problemNodes(entry, e));
      case "group":
        return node.group.tools.map((tool) => ({ type: "tool", entry, tool }));
      case "result":
        return this.resultChildren(entry, node.result);
      case "refGroup":
        return node.list.map((r) => ({ type: "ref", entry, name: r.name, edge: r.edge }));
      case "ref":
        return this.refsOf(entry, node.name);
      default:
        return [];
    }
  }

  resultChildren(entry, result) {
    if (result.kind === "why") {
      return this.once(entry, "why:" + result.name, ["why", "--json", entry.file, result.name], h.parsed).then(
        (why) =>
          h.whyRows(why).map((r) => (r.name ? { type: "symbol", entry, name: r.name, label: r.label, description: r.description, icon: r.icon } : { type: "info", ...r })),
        (e) => [failure(e)]
      );
    }
    return this.refsOf(entry, result.name);
  }

  refsOf(entry, name) {
    return this.once(entry, "refs:" + name, ["refs", "--json", entry.file, name], h.parsed).then(
      (r) => {
        const groups = [];
        const head = { type: "info", label: r.reached ? "Reached from a root" : "Nothing reaches it", description: `${h.formatSize(r.size)}${r.isCode ? " of code" : ""}`, icon: r.reached ? "pass" : "circle-slash" };
        groups.push(head);
        if ((r.referrers || []).length) {
          groups.push({ type: "refGroup", entry, label: "Referred to by", list: r.referrers, icon: "arrow-left" });
        }
        if ((r.references || []).length) {
          groups.push({ type: "refGroup", entry, label: "Refers to", list: r.references, icon: "arrow-right" });
        }
        return groups;
      },
      (e) => [failure(e)]
    );
  }

  getTreeItem(node) {
    const C = vscode.TreeItemCollapsibleState;
    const icon = (id, color) => new vscode.ThemeIcon(id, color ? new vscode.ThemeColor(color) : undefined);
    switch (node.type) {
      case "entry": {
        const e = node.entry;
        const item = new vscode.TreeItem(e.base ? `${h.baseName(e.file)} ⇄ ${h.baseName(e.base)}` : h.baseName(e.file), C.Expanded);
        item.id = "entry:" + keyOf(e);
        item.description = path.dirname(e.file);
        item.tooltip = e.base ? `${e.file}\ncompared with\n${e.base}` : e.file;
        item.iconPath = icon(e.base ? "diff" : "file-binary");
        item.contextValue = e.base ? "hexcavator.diff" : "hexcavator.binary";
        item.resourceUri = undefined;
        return item;
      }
      case "result": {
        const r = node.result;
        const item = new vscode.TreeItem(r.name, C.Expanded);
        item.id = `result:${keyOf(node.entry)}\u0000${r.kind}\u0000${r.name}`;
        item.description = r.kind === "why" ? "why is it here?" : "references";
        item.iconPath = icon(r.kind === "why" ? "debug-step-into" : "references", "charts.blue");
        item.contextValue = "hexcavator.result";
        item.tooltip = r.kind === "why" ? `The chain of references from a root to ${r.name}` : `What refers to ${r.name}, and what it refers to: expand each to follow it`;
        return item;
      }
      case "refGroup": {
        const item = new vscode.TreeItem(node.label, C.Expanded);
        item.description = String(node.list.length);
        item.iconPath = icon(node.icon);
        return item;
      }
      case "ref": {
        const item = new vscode.TreeItem(node.name, C.Collapsed);
        item.description = node.edge.replace("-", " ");
        item.iconPath = icon(node.edge.startsWith("call") ? "symbol-method" : node.edge.startsWith("owns") ? "symbol-namespace" : "symbol-variable");
        item.contextValue = "hexcavator.symbol.pe";
        item.tooltip = `${node.edge.replace("-", " ")} ${node.name}`;
        return item;
      }
      case "symbol": {
        const item = new vscode.TreeItem(node.label || node.name, C.None);
        item.description = node.description;
        item.iconPath = icon(node.icon || "symbol-misc", node.color);
        item.contextValue = "hexcavator.symbol.pe";
        item.tooltip = node.tooltip || node.name;
        return item;
      }
      case "group": {
        const item = new vscode.TreeItem(node.group.label, node.group.collapsed ? C.Collapsed : C.Expanded);
        item.id = `group:${keyOf(node.entry)}\u0000${node.group.label}`;
        item.iconPath = icon(node.group.icon);
        return item;
      }
      case "tool": {
        const t = node.tool;
        const item = new vscode.TreeItem(t.label, C.None);
        item.iconPath = icon(t.icon);
        item.command = { command: "hexcavator.runTool", title: t.label, arguments: [node] };
        item.contextValue = t.args || t.ask ? "hexcavator.tool.command" : "hexcavator.tool";
        const md = new vscode.MarkdownString();
        md.appendText(t.detail);
        const line = this.commandFor(node);
        if (line) {
          md.appendMarkdown("\n\n").appendCodeblock(line, "shell");
        }
        item.tooltip = md;
        return item;
      }
      case "info": {
        const item = new vscode.TreeItem(node.label, C.None);
        item.description = node.description;
        item.iconPath = icon(node.icon || "info", node.color);
        item.command = node.command;
        item.tooltip = node.tooltip || [node.label, node.description].filter(Boolean).join(": ");
        return item;
      }
      default:
        return new vscode.TreeItem("?");
    }
  }

  getParent() {
    return undefined;
  }

  /** The command line a tool runs (with what it asks for as `<…>`). */
  commandFor(node, answer) {
    const t = node.tool;
    const e = node.entry;
    const ask = answer ?? (t.ask ? `<${t.ask}>` : undefined);
    switch (t.id) {
      case "report":
      case "symbols":
        return commandLine(["size", "-d", "symbols", "-n", "0", e.file, ...(e.base ? ["--", e.base] : [])]);
      case "buildinfo":
        return commandLine(["security", "--audit", e.file]);
      case "signature":
        return commandLine(["signature", e.file]);
      case "resources":
        return commandLine(["resources", e.file]);
      case "relocations":
        return commandLine(["relocations", e.file]);
      case "sourcesPage":
        return commandLine(["size", "-d", "sourcefiles,symbols", "-n", "0", e.file]);
      case "typesPage":
        return commandLine(["types", "--json", "-n", "0", e.file]);
      case "sizeDiff":
        return commandLine(["size", "-d", "sections,compileunits,symbols", e.file, "--", e.base]);
      case "findings":
        return commandLine(["findings", e.file]);
      case "why":
        return commandLine(["why", e.file, ask]);
      case "refs":
        return commandLine(["refs", e.file, ask]);
      case "disassemble":
        return commandLine(["disasm", e.file, ask]);
      default: {
        const args = t.ask ? h.argsWith(t, e, ask) : t.args;
        return args ? commandLine(args) : null;
      }
    }
  }
}

function failure(e) {
  return { type: "info", label: "hexcavator failed", description: e.message.split("\n")[0], tooltip: e.message, icon: "error", color: "errorForeground" };
}

/** What opens the setting for the hexcavator to run. */
const OPEN_PATH_SETTING = { command: "workbench.action.openSettings", title: "Set hexcavator.path", arguments: ["hexcavator.path"] };

/**
 * An entry's items when hexcavator can't say what it is: why (the program
 * can't be run, or it can't read the file), and what to do about it.
 */
function problemNodes(entry, e) {
  const first = e.message.split("\n")[0];
  const again = { type: "info", label: "Try Again", icon: "refresh", command: { command: "hexcavator.refresh", title: "Try Again", arguments: [{ type: "entry", entry }] } };
  if (!e.unavailable) {
    return [{ type: "info", label: "hexcavator can't read it", description: first, tooltip: e.message, icon: "error", color: "errorForeground" }, again];
  }
  return [
    { type: "info", label: "hexcavator can't be run", description: first, tooltip: e.message, icon: "error", color: "errorForeground", command: OPEN_PATH_SETTING },
    { type: "info", label: "Set hexcavator.path…", description: "the hexcavator to run", icon: "gear", command: OPEN_PATH_SETTING },
    again,
  ];
}

/** Says why a command couldn't be done; if hexcavator can't be run, with a button for its setting. */
async function showProblem(e) {
  const set = "Set hexcavator.path";
  if ((await vscode.window.showErrorMessage(`hexcavator: ${e.message}`, ...(e.unavailable ? [set] : []))) === set) {
    vscode.commands.executeCommand(OPEN_PATH_SETTING.command, ...OPEN_PATH_SETTING.arguments);
  }
}

// ----------------------------------------------------------------- asking

/** Rows a pick list starts with (and a quick pick draws without a stall). */
const PICKS = 200;

/**
 * A name picked from more than a list can show: hexcavator looks for what is
 * typed among all of them. `search(typed, n)` gives `{items, matched}`: the
 * first `n` (each with its `name`), and how many there are. The title says
 * how many are listed of how many, and the last item lists more. A name
 * typed that nothing matches is taken as given if `asTyped`.
 * @param {{ title: string, placeholder: string, search: Function, asTyped?: boolean }} what
 */
function searchPick({ title, placeholder, search, asTyped }) {
  const qp = vscode.window.createQuickPick();
  qp.title = title;
  qp.placeholder = placeholder;
  qp.busy = true;
  let limit = PICKS;
  let listed = null; // what was typed for the items listed
  let running = false;
  let again = false;
  let accept = false;
  let closed = false;
  let timer = null;
  return new Promise((resolve) => {
    const finish = (name) => {
      closed = true;
      clearTimeout(timer);
      resolve(name);
      qp.dispose();
    };
    const take = (item) => finish(item ? item.name : (asTyped && qp.value.trim()) || undefined);
    // (One search at a time: what is typed during one is looked for after.)
    const run = async (from) => {
      if (running) {
        again = true;
        return;
      }
      running = qp.busy = true;
      const typed = qp.value;
      const n = limit;
      let found;
      let failed;
      try {
        found = await search(typed, n);
      } catch (e) {
        failed = e;
      }
      running = false;
      if (closed) {
        return;
      }
      if (again || typed !== qp.value) {
        again = false;
        clearTimeout(timer);
        run();
        return;
      }
      listed = typed;
      const { items, matched } = found || { items: [], matched: 0 };
      const picks = items.filter((i) => i.name !== undefined).length;
      const count = matched.toLocaleString();
      const all = picks >= matched;
      qp.title = failed ? title : `${title} (${all ? count : `the largest ${picks.toLocaleString()} of ${count}`}${typed.trim() ? (matched === 1 ? " that matches" : " that match") : ""})`;
      if (failed) {
        qp.placeholder = `hexcavator could not list them (${failed.message.split("\n")[0]})${asTyped ? ": type a name" : ""}`;
      }
      // (alwaysShow: hexcavator has filtered them; its matches aren't the list's own.)
      qp.items = [
        ...items.map((i) => ({ ...i, alwaysShow: true })),
        ...(all ? [] : [{ label: `$(ellipsis) List more of the ${count}`, description: "or type more of the name", more: true, alwaysShow: true }]),
      ];
      if (from && qp.items[from]) {
        qp.activeItems = [qp.items[from]];
      }
      qp.busy = false;
      if (accept) {
        accept = false;
        take(items.find((i) => i.name !== undefined));
      }
    };
    qp.onDidChangeValue(() => {
      limit = PICKS;
      accept = false;
      clearTimeout(timer);
      timer = setTimeout(run, 120);
    });
    qp.onDidAccept(() => {
      const picked = /** @type {any} */ (qp.selectedItems[0]);
      // Entered before its matches came: the first of them, when they do.
      if (listed !== qp.value) {
        accept = true;
        clearTimeout(timer);
        run();
      } else if (picked && picked.more) {
        const from = qp.items.length - 1;
        limit *= 10;
        run(from);
      } else {
        take(picked);
      }
    });
    qp.onDidHide(() => !closed && finish(undefined));
    qp.show();
    run();
  });
}

/**
 * Asks for a symbol (or a function, or a type) of `entry`, from those
 * hexcavator finds for what is typed, largest first; a name typed that is not
 * found is taken as given.
 */
async function askName(sidebar, entry, what) {
  // (A list to pick from needs the symbols hexcavator's queries give.)
  let caps;
  try {
    caps = await sidebar.caps(entry);
  } catch (e) {
    showProblem(e);
    return undefined;
  }
  const listed = h.can(caps, "query");
  if (!listed || what === "query") {
    return vscode.window.showInputBox({
      title: what === "query" ? `Query the symbols of ${h.baseName(entry.file)}` : `Function in ${h.baseName(entry.file)}`,
      prompt:
        what === "query"
          ? "A filter, then group by / sort by / select / limit: kind=function file>4k sort by file desc limit 20"
          : "Its name as the symbol table or name section has it, or demangled",
      value: what === "query" ? sidebar.context.workspaceState.get("hexcavator.lastQuery") || "" : "",
      ignoreFocusOut: true,
    });
  }
  const ask = async (args) => h.parsed(await sidebar.deps.runHexc(args));
  return searchPick({
    title: `${what === "type" ? "Type" : what === "function" ? "Function" : "Symbol"} in ${h.baseName(entry.file)}`,
    placeholder: "Type to find, among all of them; Enter takes what is typed if nothing matches",
    asTyped: true,
    search:
      what === "type"
        ? async (typed, n) => {
            const out = await ask(h.typesArgs(entry.file, typed, n));
            const items = (out.types || []).map(({ name, size, waste }) => ({ label: name, description: `${h.formatSize(size)}${waste ? ` · ${h.formatSize(waste)} padding` : ""}`, name }));
            return { items, matched: out.matchCount };
          }
        : async (typed, n) => symbolPicks(await ask(h.symbolsArgs(entry.file, what === "function", typed, n))),
  });
}

/**
 * The binary a command is about: that of the item it was run on; else (from
 * the Command Palette) the one open in the sidebar, one picked if there are
 * more, or one opened if there is none. Undefined if none was picked.
 */
async function askBinary(sidebar, node, title) {
  if (node && node.entry) {
    return { file: node.entry.file, base: null };
  }
  const files = [...new Set(sidebar.entries.map((e) => e.file))];
  if (!files.length) {
    const uri = await sidebar.deps.pickBinary(title);
    return uri && sidebar.add(uri.fsPath, null);
  }
  if (files.length === 1) {
    return { file: files[0], base: null };
  }
  const picked = await vscode.window.showQuickPick(
    files.map((file) => ({ label: h.baseName(file), description: path.dirname(file), file })),
    { title, placeHolder: "Of which binary?", matchOnDescription: true }
  );
  return picked && { file: picked.file, base: null };
}

/** Query Symbols: a binary's, its query to edit where its answer is. */
async function querySymbols(sidebar, provider, node) {
  const entry = await askBinary(sidebar, node, "Query the symbols of…");
  if (!entry) {
    return;
  }
  let caps;
  try {
    caps = await sidebar.caps(entry);
  } catch (e) {
    showProblem(e);
    return;
  }
  const tool = h.toolsFor(entry, caps).flatMap((g) => g.tools).find((t) => t.id === "query");
  if (!tool) {
    vscode.window.showInformationMessage(`hexcavator queries symbols by the debug information; none was found for ${h.baseName(entry.file)}.`);
    return;
  }
  await runTool(sidebar, provider, { tool, entry });
}

/**
 * About a Symbol: all that is known of one, by a name typed as it is (not
 * picked from those there are: for one that isn't, it says why); of a
 * diff's, what differs of it.
 */
async function aboutSymbol(sidebar, node) {
  const base = node && node.entry && node.entry.base;
  const entry = await askBinary(sidebar, node, "About a symbol of…");
  if (!entry) {
    return;
  }
  const name = await vscode.window.showInputBox({
    title: `About a symbol of ${h.baseName(entry.file)}`,
    prompt: "A function or datum, by its full name (demangled or mangled). If the binary doesn't have it, why not." + (base ? ` Compared with ${h.baseName(base)}'s.` : ""),
    placeHolder: "ns::function(int, char const*)",
    ignoreFocusOut: true,
  });
  if (name && name.trim()) {
    const what = { file: entry.file, name: name.trim() };
    await (base ? vscode.commands.executeCommand("hexcavator.row.beforeAfter", { ...what, base }) : vscode.commands.executeCommand("hexcavator.row.about", what));
  }
}

/**
 * Go to Symbol or Address: a symbol found by what is typed, among all of
 * them, or the one at an address typed; opened as what it is, code or data.
 */
async function goTo(sidebar, node) {
  const entry = await askBinary(sidebar, node, "Go to a symbol or address of…");
  if (!entry) {
    return;
  }
  const ask = async (args) => h.parsed(await sidebar.deps.runHexc(args));
  const name = await searchPick({
    title: `Go to a symbol or address in ${h.baseName(entry.file)}`,
    placeholder: "Part of a name, source file, or object; or an address (0x140001000)",
    search: async (typed, n) => {
      const address = h.typedAddress(typed);
      if (address) {
        try {
          const items = h.atPicks(await ask(h.atArgs(entry.file, address)));
          return { items, matched: items.length };
        } catch (e) {
          // (Nothing is there: digits may be a name's.)
          if (/^0x/i.test(address)) {
            throw e;
          }
        }
      }
      return symbolPicks(await ask(h.symbolsArgs(entry.file, false, typed, n)));
    },
  });
  if (name) {
    await sidebar.deps.inspect(entry.file, name);
  }
}

/** Symbols found (symbolsArgs' answer), to pick from. */
function symbolPicks(out) {
  const items = (out.rows || []).map((r) => ({
    label: r.name,
    description: `${h.formatSize(r.file)} ${r.kind}`,
    detail: r.source ? `${h.baseName(r.source)}:${r.line}` : r.compiland ? h.baseName(r.compiland) : undefined,
    name: r.name,
  }));
  return { items, matched: out.matchCount };
}

// --------------------------------------------------------------- commands

async function openOutput(provider, title, args) {
  const uri = OutputProvider.uri(title, args);
  const doc = await vscode.workspace.openTextDocument(uri);
  await vscode.window.showTextDocument(doc, { preview: false });
}

async function runTool(sidebar, provider, node) {
  const { tool, entry } = node;
  const pickBinary = sidebar.deps.pickBinary;
  switch (tool.run) {
    case "panel":
      if (tool.id === "findings") {
        return sidebar.deps.findings(entry.file);
      }
      return sidebar.deps.openReport(entry.file, entry.base);
    case "types":
      return sidebar.deps.openTypes(entry.file);
    case "buildinfo":
      return sidebar.deps.openBuildInfo(entry.file);
    case "signature":
      return sidebar.deps.openSignature(entry.file);
    case "deps":
      return sidebar.deps.openDeps(entry.file);
    case "init":
      return sidebar.deps.openInit(entry.file);
    case "resources":
      return sidebar.deps.openResources(entry.file);
    case "relocations":
      return sidebar.deps.openRelocations(entry.file);
    case "sources":
      return sidebar.deps.openSources(entry.file);
    case "pick-base": {
      const base = await pickBinary(`Base build to compare ${h.baseName(entry.file)} with`);
      if (base) {
        sidebar.add(entry.file, base.fsPath);
      }
      return;
    }
    case "disassemble": {
      const name = await askName(sidebar, entry, "function");
      if (name) {
        await sidebar.deps.openDisassembly(entry.file, name);
      }
      return;
    }
    case "tree": {
      const name = await askName(sidebar, entry, "symbol");
      if (name) {
        sidebar.addResult(entry, { kind: tool.id, name });
      }
      return;
    }
    case "text": {
      // A query opens its table, its query to edit there.
      if (tool.id === "query" && sidebar.deps.openTable) {
        const last = sidebar.context.workspaceState.get("hexcavator.lastQuery") || "kind=function sort by file desc";
        return sidebar.deps.openTable(h.titleOf(tool, entry), ["symbols", "-n", "0", entry.file, last], { file: entry.file, query: last });
      }
      let answer;
      if (tool.ask) {
        answer = await askName(sidebar, entry, tool.ask);
        if (!answer) {
          return;
        }
        if (tool.ask === "query") {
          sidebar.context.workspaceState.update("hexcavator.lastQuery", answer);
        }
      }
      const args = tool.ask ? h.argsWith(tool, entry, answer) : tool.args;
      if (h.isTable(tool) && sidebar.deps.openTable) {
        return sidebar.deps.openTable(h.titleOf(tool, entry, answer), args, { file: entry.file, base: entry.base, tool: tool.ask ? undefined : tool.id });
      }
      return openOutput(provider, h.titleOf(tool, entry, answer), args);
    }
  }
}

/** The binary a symbol node is of, and its name. */
function symbolOf(node) {
  if (!node) {
    return null;
  }
  return node.name ? { entry: node.entry, name: node.name } : null;
}

/**
 * Lenses over the functions of a source file that the binaries opened in
 * the sidebar have code from (by their debug information's line tables): each one's size,
 * and links to its code and why it is there.
 */
class SizeLenses {
  constructor(sidebar) {
    this.sidebar = sidebar;
    this.changed = new vscode.EventEmitter();
    this.onDidChangeCodeLenses = this.changed.event;
    sidebar.onDidChangeTreeData(() => this.changed.fire());
  }

  async provideCodeLenses(doc) {
    if (!vscode.workspace.getConfiguration("hexcavator").get("codeLens", true) || doc.uri.scheme !== "file") {
      return [];
    }
    const here = h.samePath(doc.uri.fsPath);
    const lenses = [];
    for (const entry of this.sidebar.entries) {
      if (entry.base) {
        continue;
      }
      let rows;
      try {
        if (!h.can(await this.sidebar.caps(entry), "lenses")) {
          continue;
        }
        rows = await this.sidebar.functionsFrom(entry, doc.uri.fsPath);
      } catch {
        continue;
      }
      const elsewhere = new Map();
      const isElsewhere = (src) => {
        if (!elsewhere.has(src)) {
          elsewhere.set(src, !fs.existsSync(src));
        }
        return elsewhere.get(src);
      };
      for (const [line, fns] of h.functionsByLine(rows, here, sourceMaps(), isElsewhere)) {
        const range = new vscode.Range(line - 1, 0, line - 1, 0);
        const total = fns.reduce((s, r) => s + r.file, 0);
        const where = h.baseName(entry.file);
        if (fns.length === 1) {
          const node = { type: "symbol", entry, name: fns[0].name };
          lenses.push(
            new vscode.CodeLens(range, { title: `${h.formatSize(total)} in ${where}`, tooltip: `${fns[0].name}: ${h.formatBytes(total)} bytes of code in ${entry.file}`, command: "hexcavator.symbol.disassemble", arguments: [node] }),
            new vscode.CodeLens(range, { title: "why is it here?", command: "hexcavator.symbol.why", arguments: [node] })
          );
        } else {
          lenses.push(
            new vscode.CodeLens(range, {
              title: `${h.plural(fns.length, "function")}, ${h.formatSize(total)} in ${where}`,
              tooltip: fns.map((r) => `${r.name}: ${h.formatSize(r.file)}`).join("\n"),
              command: "hexcavator.pickFunction",
              arguments: [entry, fns],
            })
          );
        }
      }
    }
    return lenses;
  }
}

function register(context, deps) {
  const sidebar = new Sidebar(context, deps);
  const lenses = new SizeLenses(sidebar);
  const provider = new OutputProvider(deps.runHexc);
  // (For the table views' Open as Text.)
  sidebar.showOutput = (title, args) => openOutput(provider, title, args);
  const view = vscode.window.createTreeView("hexcavator.binaries", { treeDataProvider: sidebar, showCollapseAll: true });
  const reveal = (entry) => view.reveal({ type: "entry", entry }, { expand: true, focus: false }).then(undefined, () => {});
  const cmd = (id, fn) => vscode.commands.registerCommand(id, fn);
  /** Open Binary: the file given (from the Explorer), or one picked, in the pane. */
  const open = async (uri) => {
    let file = uri && uri.fsPath ? uri.fsPath : (await deps.pickBinary("Binary to open in Hexcavator"))?.fsPath;
    // An Apple bundle (a dSYM, a framework, an app): the binary in it.
    if (file && isFolder(file)) {
      const inside = h.bundleBinary(file, isFileAt, listFolder);
      if (!inside) {
        vscode.window.showWarningMessage(`Hexcavator: no binary found in ${h.baseName(file)}`);
        return;
      }
      file = inside;
    }
    if (file) {
      reveal(sidebar.add(file, null));
      vscode.commands.executeCommand("hexcavator.binaries.focus");
    }
  };
  context.subscriptions.push(
    sidebar,
    view,
    vscode.workspace.registerTextDocumentContentProvider(OUT_SCHEME, provider),
    vscode.languages.registerCodeLensProvider({ scheme: "file" }, lenses),
    cmd("hexcavator.pickFunction", async (entry, fns) => {
      if (!entry || !Array.isArray(fns)) {
        return;
      }
      const picked = await vscode.window.showQuickPick(
        fns.map((r) => ({ label: r.name, description: h.formatSize(r.file), r })),
        { title: `Functions here in ${h.baseName(entry.file)}`, placeHolder: "Disassemble which?" }
      );
      if (picked) {
        deps.openDisassembly(entry.file, picked.r.name);
      }
    }),
    cmd("hexcavator.open", (uri) => open(uri)),
    // The Explorer's Open in Hexcavator: the same, on the file clicked.
    cmd("hexcavator.openInPane", (uri) => open(uri)),
    cmd("hexcavator.openDiff", async (uri) => {
      const file = uri && uri.fsPath ? uri.fsPath : (await deps.pickBinary("New build"))?.fsPath;
      if (!file) {
        return;
      }
      const base = await deps.pickBinary(`Base build to compare ${h.baseName(file)} with`);
      if (base) {
        reveal(sidebar.add(file, base.fsPath));
        vscode.commands.executeCommand("hexcavator.binaries.focus");
      }
    }),
    cmd("hexcavator.remove", (node) => node && sidebar.remove(node.entry)),
    cmd("hexcavator.clear", () => sidebar.clear()),
    cmd("hexcavator.refresh", (node) => sidebar.refresh(node && node.entry)),
    cmd("hexcavator.revealFile", (node) => node && vscode.commands.executeCommand("revealFileInOS", vscode.Uri.file(node.entry.file))),
    cmd("hexcavator.showReport", (node) => {
      if (!node) {
        return;
      }
      deps.openReport(node.entry.file, node.entry.base);
    }),
    cmd("hexcavator.runTool", (node) => node && runTool(sidebar, provider, node)),
    cmd("hexcavator.query", (node) => querySymbols(sidebar, provider, node)),
    cmd("hexcavator.about", (node) => aboutSymbol(sidebar, node)),
    cmd("hexcavator.goTo", (node) => goTo(sidebar, node)),
    cmd("hexcavator.copyCommand", async (node) => {
      const line = node && sidebar.commandFor(node);
      if (line) {
        await vscode.env.clipboard.writeText(line);
        vscode.window.setStatusBarMessage(`Copied: ${line}`, 3000);
      }
    }),
    cmd("hexcavator.runInTerminal", (node) => {
      if (!node || !node.tool) {
        return;
      }
      const t = node.tool;
      const args =
        t.args ||
        {
          report: ["size", "-d", "sections,compileunits,symbols", node.entry.file],
          sizeDiff: ["size", "-d", "sections,compileunits,symbols", node.entry.file, "--", node.entry.base],
          findings: ["findings", node.entry.file],
        }[t.id];
      if (!args) {
        vscode.window.showInformationMessage(`"${t.label}" asks for a name: copy its command line instead.`);
        return;
      }
      const exe = h.hexcPath(vscode.workspace.getConfiguration("hexcavator").get("path"));
      // hexcavator itself, not a shell: nothing to quote.
      const term = vscode.window.createTerminal({ name: `hexcavator ${args[0]}`, shellPath: exe, shellArgs: args, isTransient: true });
      term.show();
    }),
    cmd("hexcavator.removeResult", (node) => node && sidebar.removeResult(node.entry, node.result)),
    cmd("hexcavator.symbol.why", (node) => {
      const s = symbolOf(node);
      if (s) {
        const entry = sidebar.add(s.entry.file, s.entry.base);
        sidebar.addResult(entry, { kind: "why", name: s.name });
        reveal(entry);
      }
    }),
    cmd("hexcavator.symbol.about", (node) => {
      const s = symbolOf(node);
      if (s) {
        vscode.commands.executeCommand("hexcavator.row.about", { file: s.entry.file, name: s.name });
      }
    }),
    cmd("hexcavator.symbol.refs", (node) => {
      const s = symbolOf(node);
      if (s) {
        const entry = sidebar.add(s.entry.file, s.entry.base);
        sidebar.addResult(entry, { kind: "refs", name: s.name });
        reveal(entry);
      }
    }),
    cmd("hexcavator.symbol.open", (node) => {
      const s = symbolOf(node);
      if (s) {
        deps.inspect(s.entry.file, s.name);
      }
    }),
    cmd("hexcavator.symbol.viewData", (node) => {
      const s = symbolOf(node);
      if (s) {
        deps.openData(s.entry.file, s.name);
      }
    }),
    cmd("hexcavator.symbol.disassemble", (node) => {
      const s = symbolOf(node);
      if (s) {
        deps.openDisassembly(s.entry.file, s.name);
      }
    }),
    cmd("hexcavator.symbol.copyName", async (node) => {
      const s = symbolOf(node);
      if (s) {
        await vscode.env.clipboard.writeText(s.name);
      }
    }),
    cmd("hexcavator.symbol.goToSource", async (node) => {
      const s = symbolOf(node);
      if (!s) {
        return;
      }
      try {
        await openDefinition(await sidebar.sourceOf(s.entry, s.name), s.name, s.entry.file);
      } catch (e) {
        vscode.window.showErrorMessage(`hexcavator: ${e.message}`);
      }
    })
  );
  return sidebar;
}

/**
 * Opens a definition (`where`: the file the binary records, and a line)
 * beside, at its line: the file found on this machine (see findSource);
 * else says where it is.
 */
async function openDefinition(where, name, binary) {
  if (!where) {
    vscode.window.showInformationMessage(`The debug information doesn't say where ${name} is defined.`);
    return;
  }
  const local = findSource(where.file, binary);
  if (!local) {
    vscode.window.showWarningMessage(
      `${name} is defined at ${where.file}:${where.line}, which is not on this machine (hexcavator.sourcePathMap maps a build's paths to yours).`
    );
    return;
  }
  const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(local));
  const line = Math.max(0, where.line - 1);
  await vscode.window.showTextDocument(doc, { selection: new vscode.Range(line, 0, line, 0), viewColumn: vscode.ViewColumn.Beside });
}

/** The hexcavator.sourcePathMap setting, as [recorded, local] pairs. */
function sourceMaps() {
  const m = vscode.workspace.getConfiguration("hexcavator").get("sourcePathMap") || {};
  return Object.entries(m).filter(([k, v]) => typeof k === "string" && typeof v === "string");
}

/**
 * Where the source file a binary (`binary`) records as `recorded` is on
 * this machine (see lib/hexcavator.js localSource): looked for under the
 * workspace's folders and the binary's directories; `null` if nowhere.
 */
function findSource(recorded, binary) {
  const roots = (vscode.workspace.workspaceFolders || []).map((f) => f.uri.fsPath);
  let dir = binary ? path.dirname(binary) : null;
  for (let i = 0; dir && i < 8; i++) {
    roots.push(dir);
    const up = path.dirname(dir);
    dir = up === dir ? null : up;
  }
  return h.localSource(recorded, sourceMaps(), roots);
}

/**
 * What `hexcavator info --json` answered of one file. Throws if it couldn't
 * read the file (it says why), or if this isn't its answer; an older
 * hexcavator's: what every file has.
 */
function parseCaps(out) {
  let all;
  try {
    all = h.parsed(out);
  } catch {
    all = null;
  }
  const caps = all && Array.isArray(all.files) ? all.files[0] : null;
  if (!caps) {
    throw Object.assign(new Error("hexcavator info's answer was not understood (is hexcavator.path hexcavator?)"), { unavailable: true });
  }
  if (caps.error) {
    throw new Error(caps.error);
  }
  return Array.isArray(caps.commands) ? Object.assign({}, caps, { tools: h.toolsOf(caps) }) : h.capsFallback();
}

/** What hexcavator says files support, outside the sidebar's entries, by path. */
const looseCaps = new Map();

/**
 * What hexcavator says `file` supports (`hexcavator info --json`), with `runHexc`; kept
 * for a minute (a rebuilt file may say otherwise); what every file has if it
 * can't say, which isn't kept.
 */
function capsOf(file, runHexc) {
  const kept = looseCaps.get(file);
  if (kept && Date.now() - kept.at < 60000) {
    return kept.caps;
  }
  const caps = runHexc(["info", "--json", file]).then(parseCaps).catch(() => {
    looseCaps.delete(file);
    return h.capsFallback();
  });
  looseCaps.set(file, { at: Date.now(), caps });
  return caps;
}

module.exports = { register, commandLine, Sidebar, SizeLenses, OutputProvider, searchPick, keyOf, capsOf, parseCaps, findSource, openDefinition };
