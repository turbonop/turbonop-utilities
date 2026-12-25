// Hexcavator's pages: the webview panels that show what `hexcavator` reports.
//
// Each kind of page (KINDS) says what makes it up (its scripts, styles, and
// body), its title, and what it reads and answers. A Page is a panel; a
// Visit is one thing shown in it: a symbol's page follows links in place,
// so it has several, with Back and Forward. What every page does is here
// once: opened again, it is shown again; hexcavator runs with a spinner and
// Cancel; a rebuilt binary is read again; and after VS Code reloads, the
// page comes back with what it showed.
"use strict";

const vscode = require("vscode");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const disasm = require("./media/disasm.js");
const sidebarModule = require("./sidebar.js");
const lib = require("./lib/hexcavator.js");
const reports = require("./lib/report.js");
const { reportPage: ofReport } = require("./lib/report-page.js");

/** How long a binary written again is left alone before it is read (ms). */
const SETTLE = 1500;
/** The most visits a page remembers. */
const HISTORY = 50;

const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
const shortened = (name) => (name.length > 40 ? name.slice(0, 39) + "…" : name);
const isName = (s) => typeof s === "string" && s !== "";
/** A file's name, and how many `more` are with it. */
const named = (file, more) => path.basename(file) + (Array.isArray(more) && more.length ? ` + ${more.length} more` : "");

/** A kind of page with a header, a toolbar, and one part below them. */
const plain = (type, scripts, rest) => ({ type, styles: ["view.css"], bodyClass: "treemode", body: '<div id="main"></div>', scripts, ...rest });

/** A kind of page drawn as the disassembly is. */
const symbolic = (type, styles, scripts, rest) => ({ type, styles: ["disasm-view.css"], moreStyles: styles, body: '<div id="body"></div>', scripts, ...rest });

/** The Symbols page's parts, which the findings share. */
const mapped = (type, rest) => ({
  type,
  styles: ["view.css"],
  body: '<div id="main"><div id="map" role="tree"></div><div id="tip" role="tooltip"></div></div>\n<div id="legend"></div>\n<div id="details"></div>',
  scripts: ["treemap.js", "disasm.js", "list.js", "table.js", "report-options.js", "view.js"],
  ...rest,
});

/**
 * The kinds of pages, by name. `type` is the panel's (VS Code's viewType);
 * kinds of one type can follow each other in a panel. `title(what)`;
 * `open(visit)` gives what the page does: `load(refresh)`, `on` (what its
 * messages do, besides those every page has), and `active(on)`.
 */
const KINDS = {
  report: mapped("hexcSize", {
    title: ({ file, base, sources, more, moreBases }) => (base ? `Symbols: ${named(file, more)} vs ${named(base, moreBases)}` : `${sources ? "Sources" : "Symbols"}: ${named(file, more)}`),
    open: reportPage,
  }),
  findings: mapped("hexcFindings", { title: ({ file }) => `Size Reduction: ${path.basename(file)}`, open: findingsPage }),
  table: symbolic("hexcTable", ["table-view.css"], ["list.js", "table.js", "shapes.js", "table-view.js"], { title: ({ title }) => title, open: tablePage }),
  code: symbolic("hexcSymbol", [], ["graph.js", "disasm.js", "list.js", "disasm-view.js"], { title: ({ name }) => `⟨/⟩ ${shortened(name)}`, open: codePage }),
  data: symbolic("hexcSymbol", ["data-view.css"], ["list.js", "data-view.js"], { title: ({ name }) => `▦ ${shortened(name)}`, open: dataPage }),
  types: plain("hexcTypes", ["list.js", "types-view.js"], { title: ({ file }) => `Types: ${path.basename(file)}`, open: typesPage }),
  layout: plain("hexcLayout", ["list.js", "layout-view.js"], { title: ({ name }) => `Layout: ${name}`, open: layoutPage }),
  build: plain("hexcBuildInfo", ["list.js", "buildinfo-view.js"], { title: ({ file }) => `Build Information: ${path.basename(file)}`, open: buildPage }),
  signature: plain("hexcSignature", ["list.js", "buildinfo-view.js"], { title: ({ file }) => `Signature: ${path.basename(file)}`, open: signaturePage }),
  deps: plain("hexcDeps", ["list.js", "table.js", "deps-view.js"], { title: ({ file }) => `Dependencies: ${path.basename(file)}`, open: depsPage }),
  init: plain("hexcInit", ["list.js", "init-view.js"], { title: ({ file }) => `Initialization: ${path.basename(file)}`, open: initPage }),
  relocations: plain("hexcRelocations", ["list.js", "table.js", "relocations-view.js"], { title: ({ file }) => `Relocations: ${path.basename(file)}`, open: relocationsPage }),
  // (Its icons, cursors, and bitmaps are shown as data: URLs.)
  resources: plain("hexcResources", ["list.js", "resources-view.js"], { images: true, title: ({ file }) => `Resources: ${path.basename(file)}`, open: resourcesPage }),
};

/** What the pages need of the rest of the extension (see register). */
let deps = null;
/** The extension's context, once activated. */
let context = null;
/** The open pages, by what they show. */
const openPages = new Map();

const keyOf = (kind, what) => `${kind}\u0000${JSON.stringify(what)}`;

/** The options of a page's webview. */
const webviewOptions = () => ({
  enableScripts: true,
  localResourceRoots: [vscode.Uri.file(path.join(context.extensionPath, "media"))],
});

/** A page's HTML. `memory`: what it shows and showed, which its state keeps. */
function html(webview, kind, what, memory) {
  const k = KINDS[kind];
  const media = (name) => webview.asWebviewUri(vscode.Uri.file(path.join(context.extensionPath, "media", name)));
  const nonce = crypto.randomBytes(16).toString("base64");
  const styles = [...k.styles, "loading.css", "list.css", ...(k.moreStyles || [])];
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${webview.cspSource}; script-src 'nonce-${nonce}';${k.images ? " img-src data:;" : ""}">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
${styles.map((s) => `<link rel="stylesheet" href="${media(s)}">`).join("\n")}
<title>${esc(k.title(what))}</title>
</head>
<body${k.bodyClass ? ` class="${k.bodyClass}"` : ""} data-page="${esc(JSON.stringify(memory))}">
<nav id="history" aria-label="History" hidden></nav>
<header id="header"></header>
<div id="toolbar"></div>
${k.body}
${["format.js", "page.js", "loading.js", ...k.scripts].map((s) => `<script nonce="${nonce}" src="${media(s)}"></script>`).join("\n")}
</body>
</html>`;
}

// ------------------------------------------------------------------- pages

/** A panel, and what it shows: a visit, among those before and after it. */
class Page {
  /**
   * `visits` ([{ kind, what }]) and which is shown, `at`. `editor`: the
   * panel is a custom editor's, which VS Code opens, closes, and restores.
   */
  constructor(panel, visits, at, editor) {
    this.panel = panel;
    this.visits = visits;
    this.at = at;
    this.editor = !!editor;
    this.watchers = [];
    panel.webview.onDidReceiveMessage((m) => m && this.visit.message(m), undefined, context.subscriptions);
    panel.onDidChangeViewState(() => {
      this.visit.shown();
      showHistory(this);
    });
    panel.onDidDispose(() => {
      this.disposed = true;
      this.leave();
      showHistory(null);
    });
  }

  /** What it shows: { kind, what }. */
  get now() {
    return this.visits[this.at];
  }

  /** Shows the visit it is at. `options`: the visit's own (`at`, a row). */
  show(options) {
    this.leave();
    const { kind, what } = this.now;
    if (!this.editor) {
      this.panel.title = KINDS[kind].title(what);
      this.panel.iconPath = vscode.Uri.file(path.join(context.extensionPath, "media", "icon.svg"));
      openPages.set(keyOf(kind, what), this);
    }
    this.watch([what.file, what.base].filter(isName));
    this.visit = new Visit(this, kind, what, options || {});
    this.panel.webview.html = html(this.panel.webview, kind, what, this.memory());
    showHistory(this);
    return this.visit.start();
  }

  /** What its state keeps of it, to restore it by, and to draw its history. */
  memory() {
    const title = (v) => v && KINDS[v.kind].title(v.what);
    return { visit: this.visit.id, visits: this.visits, at: this.at, back: title(this.visits[this.at - 1]), forward: title(this.visits[this.at + 1]), kind: this.now.kind };
  }

  /** Follows a link: shows another thing in place, after what it shows. */
  go(kind, what) {
    if (keyOf(kind, what) === keyOf(this.now.kind, this.now.what)) {
      return undefined;
    }
    this.visits = [...this.visits.slice(0, this.at + 1), { kind, what }].slice(-HISTORY);
    this.at = this.visits.length - 1;
    return this.show();
  }

  /** Back (-1) or forward (1), if there is one. */
  step(by) {
    if (!this.visits[this.at + by]) {
      return undefined;
    }
    this.at += by;
    return this.show();
  }

  /** What it shows is `what` now (its query edited, say), read already. */
  became(what) {
    this.forget();
    this.visits[this.at] = { kind: this.now.kind, what };
    openPages.set(keyOf(this.now.kind, what), this);
    this.visit.post({ kind: "visits", page: this.memory() });
  }

  forget() {
    const key = keyOf(this.now.kind, this.now.what);
    for (const k of [key, ...[...openPages].filter(([, p]) => p === this).map(([k]) => k)]) {
      if (openPages.get(k) === this) {
        openPages.delete(k);
      }
    }
  }

  leave() {
    this.forget();
    this.watchers.forEach((w) => w.dispose());
    this.watchers = [];
    if (this.visit) {
      this.visit.end();
    }
  }

  /** A binary built again is read again: once it is whole, and in view. */
  watch(files) {
    for (const file of files) {
      const w = vscode.workspace.createFileSystemWatcher(new vscode.RelativePattern(vscode.Uri.file(path.dirname(file)), path.basename(file)));
      w.onDidChange(() => this.visit.rebuilt());
      w.onDidCreate(() => this.visit.rebuilt());
      this.watchers.push(w);
    }
  }
}

/** How many visits there have been. */
let visits = 0;

/**
 * One thing a page shows. What it says after the page has left it is
 * dropped; what it says before the page listens waits until it does.
 */
class Visit {
  constructor(page, kind, what, options) {
    this.id = ++visits;
    this.page = page;
    this.what = what;
    this.options = options;
    this.running = new Set();
    /** What the page is to be told once it listens; null: it does. @type {object[] | null} */
    this.unheard = [];
    this.wasRead = false;
    this.stale = false;
    this.does = KINDS[kind].open(this);
  }

  get current() {
    return this.page.visit === this && !this.page.disposed && !this.over;
  }

  async start() {
    await this.does.load(false);
  }

  end() {
    this.over = true;
    clearTimeout(this.timer);
    this.running.forEach((r) => r.cancel());
  }

  post(m) {
    if (!this.current) {
      return;
    }
    if (this.unheard) {
      this.unheard.push(m);
    } else {
      this.page.panel.webview.postMessage(m);
    }
  }

  /**
   * The page listens. (VS Code can lose what is posted before, as its first
   * webview starts.) If it did already, it was loaded again (its tab moved
   * to another window, say), and has nothing: it is told all again.
   */
  listens() {
    const unheard = this.unheard;
    this.unheard = null;
    if (unheard) {
      unheard.forEach((m) => this.post(m));
      return undefined;
    }
    this.post({ kind: "visits", page: this.page.memory() });
    return this.does.load(false);
  }

  /**
   * Runs hexcavator with `args`: the page's spinner shows meanwhile, saying
   * `text`, with Cancel. Resolves with its value (its JSON's, or what `read` makes
   * of its output).
   */
  async run(text, args, read = lib.parsed) {
    const source = new vscode.CancellationTokenSource();
    this.running.add(source);
    this.post({ kind: "loading", text });
    try {
      return read(await deps.runHexc(args, source.token));
    } finally {
      this.running.delete(source);
      source.dispose();
    }
  }

  /**
   * Reads what the page shows: `read()` gives the message to post. Cancelled
   * as it opened, the page closes; read again, it stays as it was. A failure
   * is `failed(message)`'s message, else every page's own.
   */
  async show(read, failed) {
    try {
      const m = await read();
      if (!m) {
        return;
      }
      this.post(m);
      this.wasRead = true;
      this.tries = 0;
    } catch (e) {
      if (!this.current) {
        return;
      }
      if (e.cancelled) {
        if (this.wasRead || this.page.editor || this.page.at > 0) {
          this.post({ kind: "cancelled" });
        } else {
          this.page.panel.dispose();
        }
      } else if (this.again && this.tries < 3) {
        // (Read while it was being written, most likely: again, soon.)
        this.tries++;
        this.post({ kind: "cancelled" });
        this.rebuilt();
      } else {
        if (this.wasRead && !failed) {
          vscode.window.showErrorMessage(`hexcavator: ${e.message}`);
        }
        this.post(failed ? failed(e.message) : { kind: "failed", message: e.message });
      }
    } finally {
      this.again = false;
    }
  }

  rebuilt() {
    clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      this.stale = true;
      this.shown();
    }, SETTLE);
  }

  /** The page came into view, or left it, or became the active one. */
  shown() {
    const { panel } = this.page;
    if (this.stale && panel.visible && this.current) {
      this.stale = false;
      this.again = true;
      this.tries = this.tries || 0;
      this.does.load(true);
    }
    if (this.does.active) {
      this.does.active(panel.active);
    }
  }

  /** The build this one is compared with, if it is: { base }. */
  compared() {
    return isName(this.what.base) ? { base: this.what.base } : {};
  }

  async message(m) {
    const own = this.does.on && this.does.on[m.command];
    if (own) {
      await own(m);
      return;
    }
    switch (m.command) {
      case "listening":
        // (An earlier visit's page may say so late.)
        if (m.visit === this.id) {
          await this.listens();
        }
        break;
      case "cancel":
        this.running.forEach((r) => r.cancel());
        break;
      case "refresh":
        await this.does.load(true);
        break;
      case "back":
        await this.page.step(-1);
        break;
      case "forward":
        await this.page.step(1);
        break;
      case "copy":
        if (isName(m.text)) {
          await vscode.env.clipboard.writeText(m.text);
          vscode.window.setStatusBarMessage(m.what ? `Copied ${m.what}` : "Copied", 2000);
        }
        break;
      case "inspect":
      case "disassemble":
        // (`base`: a symbol only the other build has.)
        if (isName(m.name) && this.what.file) {
          const file = m.base && this.what.base ? this.what.base : this.what.file;
          // (One of the build compared: its page can show it before and after.)
          const base = file === this.what.base ? {} : this.compared();
          await follow(this.page, m.command === "inspect" ? await symbolKind(file, m.name, m.hint) : "code", { file, name: m.name, ...base }, m.aside);
        }
        break;
      case "beforeAfter":
        if (isName(m.name) && this.what.file && this.what.base) {
          await openBeforeAfter(this.what.file, this.what.base, m.name, this.page, m.aside);
        }
        break;
      case "ask":
        // (`base`: of what only the other build has; `both`: compared.)
        await ask(m.base && this.what.base ? this.what.base : this.what.file, m, this.page, m.aside, m.both ? this.what.base : undefined);
        break;
      case "layout":
        // (A type's: in both builds, or in the one that has the page's.)
        if (isName(m.name) && this.what.file) {
          await (this.what.base ? openLayoutDiff(this.what.file, this.what.base, m.name, this.page, m.aside) : openLayout(this.what.file, m.name));
        }
        break;
      case "openSource":
        if (isName(m.file)) {
          await openSource(m.file, m.line, this.what.file);
        }
        break;
    }
  }
}

/** Opens a page, or shows it if it is open. `options`: `at`, a row to go to; `column`. */
async function openPage(kind, what, options) {
  const o = options || {};
  const existing = openPages.get(keyOf(kind, what));
  if (existing) {
    existing.panel.reveal(undefined, false);
    if (o.at) {
      existing.visit.post({ kind: "goto", at: o.at });
    }
    return;
  }
  const { type, title } = KINDS[kind];
  const panel = vscode.window.createWebviewPanel(type, title(what), o.column || vscode.ViewColumn.Active, { ...webviewOptions(), retainContextWhenHidden: true });
  await new Page(panel, [{ kind, what }], 0).show(o);
}

/** Follows a link of `page` to a symbol: in place on a symbol's page, unless `aside`. */
async function follow(page, kind, what, aside) {
  const inPlace = page && KINDS[page.now.kind].type === KINDS[kind].type;
  if (kind === "data" && !(await hasData(what.file))) {
    return;
  }
  if (inPlace && !aside) {
    await page.go(kind, what);
  } else {
    await openPage(kind, what, { column: inPlace ? page.panel.viewColumn : vscode.ViewColumn.Beside });
  }
}

/** Whether `file`'s data can be shown; says why not otherwise. */
async function hasData(file) {
  if (lib.can(await sidebarModule.capsOf(file, deps.runHexc), "data")) {
    return true;
  }
  vscode.window.showInformationMessage(`hexcavator reads data with its type from debug information; none was found for ${path.basename(file)}.`);
  return false;
}

/** The page that is active, whose history the commands Back and Forward are for. */
let activePage = null;
function showHistory(page) {
  if (page && page.panel.active) {
    activePage = page;
  } else if (!page || page === activePage) {
    activePage = activePage && !activePage.disposed && activePage.panel.active ? activePage : null;
  }
  const has = (by) => !!(activePage && activePage.visits[activePage.at + by]);
  vscode.commands.executeCommand("setContext", "hexcavator.canGoBack", has(-1));
  vscode.commands.executeCommand("setContext", "hexcavator.canGoForward", has(1));
}

/** The visits a webview's state remembers, those that make sense; and which was shown. */
function remembered(state) {
  const page = state && state.page;
  const visits = page && Array.isArray(page.visits) ? page.visits : [];
  const good = (v) => v && Object.prototype.hasOwnProperty.call(KINDS, v.kind) && v.what && typeof v.what === "object" && isName(v.what.file);
  const at = visits[page && page.at];
  const kept = visits.filter(good);
  return kept.includes(at) ? { visits: kept, at: kept.indexOf(at) } : null;
}

/** Restores a page VS Code kept the tab of (its window reloaded). */
async function restore(panel, state) {
  const r = remembered(state);
  if (!r) {
    panel.dispose();
    return;
  }
  panel.webview.options = webviewOptions();
  await new Page(panel, r.visits, r.at).show();
}

// ----------------------------------------------------- the Symbols page

/** The status bar's summary of the report in the active panel. */
let status = null;
function showStatus(report) {
  if (!status) {
    return;
  }
  if (!report) {
    status.hide();
    return;
  }
  const t = report.total;
  const f = (n) => {
    const units = ["B", "KiB", "MiB", "GiB"];
    let v = Math.abs(n);
    let u = 0;
    while (v >= 1024 && u < units.length - 1) {
      v /= 1024;
      u++;
    }
    return (n < 0 ? "-" : report.diff && n > 0 ? "+" : "") + v.toFixed(u && v < 100 ? 1 : 0) + " " + units[u];
  };
  status.text = `$(graph) ${f(t.file)} file · ${f(t.vm)} memory${report.stripped ? " (stripped)" : ""}`;
  status.tooltip = (report.diff ? "Size change (Hexcavator)" : "Size (Hexcavator)") + (report.stripped ? ", as if stripped" : "");
  status.show();
}

/** hexcavator size's arguments for a report on `file` (against `base`), as reportArgs gives them. */
const sizeArgs = (file, base, format, sources) => reports.reportArgs({ file, ...(base ? { base } : {}) }, { sources }, format);

function reportPage(visit) {
  return ofReport(visit, { deps: { ...deps, openReport: showReport }, context, showStatus, saveAs });
}

/**
 * Opens (or shows) the Symbols page of `file` (or its diff with `base`), at
 * the row `at` (a path of names) if given; `sources`: the Sources page, the
 * same page grouped by source file at first (its grouping remembered apart).
 */
function openReport(file, base, at, sources) {
  return showReport({ file, base, sources }, { at });
}

/** The same, of all that `what` says (see lib/report.js). */
function showReport(what, options) {
  deps.sidebar().add(what.file, what.base);
  return openPage("report", reports.report(what), options);
}

/**
 * Saves a command's output in a file picked, `name` at first. `choice`: its
 * `label` and `ext`, the command's arguments (`args(target)`), and whether it
 * `prints` it (else it writes the file itself).
 */
async function saveAs(choice, name) {
  const target = await vscode.window.showSaveDialog({
    defaultUri: vscode.Uri.file(name),
    filters: { [choice.label]: [choice.ext] },
  });
  if (!target) {
    return;
  }
  try {
    const out = await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: `hexcavator: exporting to ${path.basename(target.fsPath)}`, cancellable: true },
      (_progress, cancel) => deps.runHexc(choice.args(target.fsPath), cancel, true, !choice.prints)
    );
    if (choice.prints) {
      await vscode.workspace.fs.writeFile(target, Buffer.from(out, "utf8"));
    }
    vscode.window.showInformationMessage(`Exported to ${target.fsPath}`);
  } catch (e) {
    if (!e.cancelled) {
      vscode.window.showErrorMessage(`hexcavator: ${e.message}`);
    }
  }
}

function findingsPage(visit) {
  const { file } = visit.what;
  return {
    load: () =>
      visit.show(async () => {
        // The build changes that would save space (hexcavator recommend), alongside.
        const recs = deps.runHexc(["recommend", "--json", "-n", "0", file]).then(
          (out) => ({ recommendations: lib.parsed(out) }),
          (e) => ({ recommendationsError: e.message })
        );
        const findings = await visit.run(`Examining ${path.basename(file)}…`, ["findings", "--com", "--json", "-n", "0", file]);
        return { kind: "findings", file, findings, ...(await recs) };
      }),
    on: { compareInstances: (m) => deps.compareInstances(file, m.names) },
  };
}

// ------------------------------------------------------------ tables

/**
 * A tool's output (hexcavator `args` with --json) as tables. `options.file` is
 * the binary (for opening symbols), `options.base` that it is compared with
 * (for those only it has); `options.query`, a query to edit;
 * `options.tool`, the sidebar's tool it is, for a link to it.
 */
function openTable(title, args, options) {
  const { file, base, query, tool } = options || {};
  return openPage("table", { title, args, file: file || "", ...(base ? { base } : {}), ...(query === undefined ? {} : { query }), ...(tool ? { tool } : {}) });
}

/**
 * Opens a table a link of `page` leads to: in place, if that shows the same
 * of something else (a type's layout, from another's), unless `aside`;
 * beside what lists it, or, of a symbol's page, among its tabs.
 */
async function followTable(page, what, aside) {
  const now = page && page.now;
  if (now && now.kind === "table" && lib.follows(what.args, now.what.args) && !aside) {
    await page.go("table", what);
    return;
  }
  const beside = page && !(now && (now.kind === "table" ? lib.follows(what.args, now.what.args) : KINDS[now.kind].type === KINDS.code.type));
  await openPage("table", what, { column: beside ? vscode.ViewColumn.Beside : page && page.panel.viewColumn });
}

/** Opens what answers a link's question of `file` (lib.asked's), or of it and `base` compared; from `page`, if given. */
async function ask(file, link, page, aside, base) {
  const answer = isName(file) ? lib.asked(file, link, base) : null;
  if (answer) {
    // (What was asked, for a link to the page: see copyLink.)
    await followTable(page, { ...answer, file, link: lib.askedOf(link, base) }, aside);
  }
}

/** A type's layout in `base` and in `file`, member by member (from a link of `page`, if given). */
const openLayoutDiff = (file, base, name, page, aside) => ask(file, { layoutOf: name }, page, aside, base);

/** A symbol in `base` and in `file`: what differs of it, its code or bytes too. */
const openBeforeAfter = (file, base, name, page, aside) => ask(file, { about: name }, page, aside, base);

function tablePage(visit) {
  const load = async () => {
    const { title, args, file, base, query, filter } = visit.what;
    // (`debug`: the rows' symbols open in the views that need debug
    // information.)
    const debug = lib.can(await sidebarModule.capsOf(file, deps.runHexc), "why");
    // (A query's rows: the first of them, and the rest as they are looked at.)
    const paged = lib.isPaged(args);
    const message = { kind: "table", paged, title, file, base, debug, query, filter, shape: lib.shapeOf(args), command: sidebarModule.commandLine(args) };
    await visit.show(
      async () => ({ ...message, json: await visit.run(`Running ${lib.commandLine("hexcavator", args)}…`, lib.jsonArgs(paged ? lib.pageArgs(args, { n: 200 }) : args)) }),
      (error) => ({ ...message, json: null, error })
    );
  };
  const page = rowsOf(visit, "Reading its symbols…", (m) => lib.jsonArgs(lib.pageArgs(visit.what.args, m)));
  return {
    load,
    on: {
      page: (m) => (lib.isPaged(visit.what.args) && Number.isSafeInteger(m.from) && Number.isSafeInteger(m.n) ? page(m) : undefined),
      copyRows: async ({ filter, sort, desc }) => {
        const { args } = visit.what;
        if (lib.isPaged(args)) {
          await vscode.env.clipboard.writeText(await visit.run("Copying the table…", lib.withOptions(lib.pageArgs(args, { filter, sort, desc }), "--csv"), String));
          vscode.window.setStatusBarMessage("Copied the table as CSV", 2000);
        }
      },
      query: async (m) => {
        const query = typeof m.query === "string" ? m.query.trim() : "";
        const { what } = visit;
        if (query && what.query !== undefined) {
          visit.what = { ...what, query, args: [...what.args.slice(0, -1), query] };
          visit.page.became(visit.what);
          context.workspaceState.update("hexcavator.lastQuery", query);
          await load();
        }
      },
      openText: () => deps.sidebar().showOutput(visit.what.title, visit.what.args),
      saveWorkbook: () => {
        const { title, args, file } = visit.what;
        const stem = title.replace(/[^\w.-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 80) || "hexcavator";
        return saveAs({ label: "Excel workbook", ext: "xlsx", args: (target) => lib.withOptions(args, "--xlsx", target) }, path.join(file ? path.dirname(file) : "", `${stem}.xlsx`));
      },
    },
  };
}

// ----------------------------------------------------------- symbols

/**
 * What a symbol is: "code" or "data". The debug information says (by its
 * kind); otherwise `hint` (from the section it is in), else code.
 */
async function symbolKind(file, name, hint) {
  if (!lib.can(await sidebarModule.capsOf(file, deps.runHexc), "query")) {
    return hint === "data" ? "data" : "code";
  }
  try {
    const out = await deps.runHexc(["symbols", file, `${lib.nameIs(name)} select name, kind limit 5`, "--json"]);
    const kinds = (lib.parsed(out).rows || []).map((r) => r.kind);
    if (kinds.some((k) => /function|thunk|block/.test(k))) {
      return "code";
    }
    if (kinds.length) {
      return "data";
    }
  } catch {
    // (Fall back on the hint.)
  }
  return hint === "data" ? "data" : "code";
}

/** Opens a symbol: a function's code, or a datum's bytes and fields. */
async function inspectSymbol(file, name, hint) {
  await follow(null, await symbolKind(file, name, hint), { file, name });
}

const openDisassembly = (file, name) => follow(null, "code", { file, name });
const openData = (file, name) => follow(null, "data", { file, name });

/** The listing as a text document (bloaty's labels, or by block). */
async function openDisassemblyText(file, name, style) {
  const uri = vscode.Uri.from(disasm.disasmUri(file, name, style));
  const doc = await vscode.workspace.openTextDocument(uri);
  if (doc.languageId !== "hexcavator-disasm") {
    await vscode.languages.setTextDocumentLanguage(doc, "hexcavator-disasm");
  }
  await vscode.window.showTextDocument(doc, { viewColumn: vscode.ViewColumn.Beside, preview: true });
}

/** The text of each of `files` that is on this machine (by line), else null. */
async function readSources(files) {
  return Promise.all(
    (files || []).map(async (f) => {
      try {
        const stat = await fs.promises.stat(f);
        if (!stat.isFile() || stat.size > 8 << 20) {
          return { path: f, lines: null };
        }
        return { path: f, lines: (await fs.promises.readFile(f, "utf8")).split(/\r?\n/) };
      } catch {
        return { path: f, lines: null };
      }
    })
  );
}

/** Opens a source file the debug information names, at `line`, if it is here. */
async function openSource(recorded, line, binary) {
  const local = sidebarModule.findSource(recorded, binary) || recorded;
  try {
    const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(local));
    const at = Math.max(0, (Number(line) || 1) - 1);
    await vscode.window.showTextDocument(doc, { viewColumn: vscode.ViewColumn.One, preview: true, selection: new vscode.Range(at, 0, at, 0) });
  } catch {
    vscode.window.showWarningMessage(`${recorded} is not on this machine.`);
  }
}

function codePage(visit) {
  const { file, name } = visit.what;
  const mode = () => context.globalState.get("hexcavator.disasmMode") || vscode.workspace.getConfiguration("hexcavator").get("disassemblyView") || "blocks";
  return {
    load: () =>
      visit.show(
        async () => {
          const listing = await visit.run(`Disassembling ${shortened(name)}…`, ["disasm", "--json", file, name]);
          return { kind: "disasm", file, ...visit.compared(), listing, sources: await readSources(listing.sources), mode: mode() };
        },
        (e) => ({ kind: "disasm", file, name, error: `hexcavator could not disassemble ${name}: ${e}` })
      ),
    on: {
      openText: (m) => openDisassemblyText(file, name, m.mode === "blocks" || m.mode === "graph" ? "blocks" : "raw"),
      mode: (m) => context.globalState.update("hexcavator.disasmMode", m.mode),
    },
  };
}

function dataPage(visit) {
  const { file, name } = visit.what;
  // How much of it to read (hexcavator's own choice, the first megabyte, until
  // the page asks for all of it), and whether to show every element of its
  // arrays (else the first of each, with how many more there are).
  let most = [];
  let elements = [];
  const load = () =>
    visit.show(
      async () => ({ kind: "data", file, ...visit.compared(), data: await visit.run(`Reading ${shortened(name)}…`, ["data", "--json", ...most, ...elements, file, name]) }),
      (e) => ({ kind: "data", file, name, error: `hexcavator could not read ${name}: ${e}` })
    );
  return {
    load,
    on: {
      allElements: () => {
        elements = ["-n", "0"];
        return load();
      },
      readAll: (m) => {
        if (Number.isSafeInteger(m.size) && m.size > 0) {
          most = ["--max", String(m.size)];
          return load();
        }
        return undefined;
      },
    },
  };
}

// ------------------------------------------------------------- types

/**
 * What answers a page's asking for rows: hexcavator, with the arguments
 * `args(m)`. (The spinner, saying `text`, while they are being read: the
 * first, from the debug information, can take a while.)
 */
function rowsOf(visit, text, args) {
  let reading = 0;
  return async (m) => {
    const slow = setTimeout(() => visit.post({ kind: "loading", text, cancellable: false }), 300);
    reading++;
    try {
      visit.post(Object.assign({ kind: "page", generation: m.generation }, lib.parsed(await deps.runHexc(args(m)))));
    } catch (e) {
      visit.post({ kind: "failed", generation: m.generation, message: e.message });
    } finally {
      clearTimeout(slow);
      if (--reading === 0) {
        visit.post({ kind: "idle" });
      }
    }
  };
}

/**
 * The Types page asks for the rows in view (a page at a time, filtered and
 * sorted by hexcavator, which keeps the types in memory).
 */
function typesPage(visit) {
  const { file } = visit.what;
  const page = rowsOf(visit, `Reading ${path.basename(file)}'s types…`, (m) => {
    const args = ["types", "--json", "-n", String(m.n || 200), "--from", String(m.from || 0), "--sort", String(m.sort || "name"), "--owned"];
    // (Sizes come the largest first, and names from A.)
    if (!!m.desc === !["size", "waste", "code"].includes(m.sort)) {
      args.push("--reverse");
    }
    if (isName(m.filter)) {
      args.push("--filter", m.filter);
      if (m.regex) {
        args.push("--regex");
      }
    }
    args.push(file);
    return args;
  });
  return {
    load: async () => visit.post({ kind: "types", file }),
    on: { page, layout: (m) => (isName(m.name) ? openLayout(file, m.name) : undefined) },
  };
}

/** Opens a type's layout (as a tree whose bases and members open). */
const openLayout = (file, name) => openPage("layout", { file, name });

function layoutPage(visit) {
  const { file, name } = visit.what;
  return {
    load: () => visit.show(async () => ({ kind: "layout", file, layout: await visit.run(`Reading ${name}…`, ["types", "--layout", name, "--code", "--json", file]) })),
    on: {
      expand: async (m) => {
        if (!Number.isSafeInteger(m.ty)) {
          return;
        }
        try {
          visit.post({ kind: "inner", ty: m.ty, layout: lib.parsed(await deps.runHexc(["types", "--expand", String(m.ty), "--json", file])) });
        } catch (e) {
          visit.post({ kind: "inner", ty: m.ty, layout: { parts: [] }, message: e.message });
        }
      },
    },
  };
}

// ----------------------------------------------- a binary's other pages

/**
 * Build Information: the binary's security options, the build options its
 * objects differ in, and each object's command line (hexcavator security
 * --audit), with its signatures (verified by hexcavator).
 */
function buildPage(visit) {
  const { file } = visit.what;
  return {
    load: () =>
      visit.show(async () => {
        const signature = deps.runHexc(["signature", "--json", file]).then((out) => lib.parsed(out).files[0], (e) => ({ error: e.message }));
        const report = await visit.run(`Reading how ${path.basename(file)} was built…`, ["security", "--audit", "--json", file]);
        return { kind: "build", file, report: report.files[0], signature: await signature };
      }),
    on: { open: (m) => (isName(m.path) ? openSource(m.path, 1, file) : undefined) },
  };
}

/** Signature: a file's signatures alone, as Build Information shows them. */
function signaturePage(visit) {
  const { file } = visit.what;
  return {
    load: () =>
      visit.show(async () => {
        const answer = await visit.run(`Verifying the signatures of ${path.basename(file)}…`, ["signature", "--json", file]);
        return { kind: "build", file, report: null, signature: answer.files[0] };
      }),
  };
}

/** A search order as its file's lines: the steps of `graph`'s, each on its own. */
function searchLines(graph) {
  return (graph.searched || []).map((s) => (s.step === null ? `directory ${s.directories[0]}` : s.step));
}

/**
 * Dependencies: what the binary loads, where its loader finds each library,
 * and what's missing (hexcavator deps; with --system, system libraries' own too;
 * with --modules, what each one's file says of it).
 */
function depsPage(visit) {
  const { file } = visit.what;
  // What the page asks for: system libraries' own, what is loaded by name
  // as the program runs (`dynamic`; `follow`, and what that loads), what
  // files say of themselves, and the search order, if not the loader's (`search`, its
  // lines; or `order`, a file of them, till its answer says its lines).
  let asked = null;
  const options = (a) => [...(a.system ? ["--system"] : []), ...(a.follow ? ["--follow-dynamic"] : a.dynamic ? ["--dynamic"] : []), ...(a.order ? ["--order", a.order] : (a.search || []).flatMap((line) => ["--search", line]))];
  const load = (as) =>
    visit.show(async () => {
      const graph = await visit.run(`Finding what ${path.basename(file)} loads…`, ["deps", "--json", ...options(as), ...(as.facts ? ["--modules"] : []), file]);
      const search = as.order ? searchLines(graph) : as.search;
      asked = { ...as, order: undefined, search };
      return { kind: "deps", file, graph, search };
    });
  const ask = (m) => {
    const search = Array.isArray(m.search) && m.search.length && m.search.every((line) => isName(line) && !/[\r\n]/.test(line)) ? m.search : null;
    asked = { system: !!m.system, dynamic: !!m.dynamic, follow: !!m.dynamic && !!m.follow, facts: !!m.facts, search };
    return load(asked);
  };
  const pick = async (title, more) => ((await vscode.window.showOpenDialog({ title, canSelectMany: false, defaultUri: vscode.Uri.file(path.dirname(file)), ...more })) || [])[0];
  const beside = (extension) => path.join(path.dirname(file), `${path.basename(file).replace(/\.json$/i, "")}.${extension}`);
  return {
    // (Read once the page says whether system libraries' are wanted.)
    load: async () => (asked === null ? undefined : load(asked)),
    on: {
      ready: ask,
      refresh: ask,
      // The search order: a directory to add, a file of one read and written.
      pickDirectory: async () => {
        const picked = await pick("A directory to search", { canSelectFiles: false, canSelectFolders: true });
        if (picked) {
          visit.post({ kind: "directory", path: picked.fsPath });
        }
      },
      loadOrder: async () => {
        const picked = asked && (await pick("Search in the order a file gives"));
        if (picked) {
          await load({ ...asked, order: picked.fsPath });
        }
      },
      saveOrder: async () => asked && saveAs({ label: "Search order", ext: "txt", args: (to) => ["deps", ...options(asked), "--save-order", to, file] }, beside("order.txt")),
      // The graph: whole, to open on another machine; its modules as CSV.
      saveGraph: async () => asked && saveAs({ label: "Dependency graph", ext: "json", args: (to) => ["deps", ...options(asked), "--save", to, file] }, beside("deps.json")),
      saveCsv: async () => asked && saveAs({ label: "CSV", ext: "csv", prints: true, args: () => ["deps", ...options(asked), "--csv", file] }, beside("deps.csv")),
      // Another build, or a saved graph, to compare with: what differs.
      compare: async () => {
        const picked = asked && (await pick(`Compare what ${path.basename(file)} loads with another program, or a saved graph (the one before)`));
        if (picked) {
          await visit.show(async () => ({
            kind: "compared",
            comparison: await visit.run(`Comparing with ${path.basename(picked.fsPath)}…`, ["deps", "--json", ...options(asked), file, "--", picked.fsPath]),
          }));
        }
      },
      // (What a library exports, and which modules use each.)
      exports: async (m) => {
        if (!asked || !isName(m.path) || !Number.isSafeInteger(m.module)) {
          return;
        }
        try {
          const found = lib.parsed(await deps.runHexc(["deps", "--json", ...options(asked), "--exports", m.path, file]));
          visit.post({ kind: "exports", module: m.module, exports: found.exports });
        } catch (e) {
          visit.post({ kind: "exports", module: m.module, failed: String((e && e.message) || e) });
        }
      },
      // (A library it loads, to look inside: in the sidebar.)
      openBinary: (m) => isName(m.path) && fs.existsSync(m.path) && deps.sidebar().add(m.path),
    },
  };
}

/**
 * Initialization: what runs when the binary is loaded, before its main, in
 * order (hexcavator init), each function opening to what it calls (hexcavator
 * init --callees, asked as opened).
 */
function initPage(visit) {
  const { file } = visit.what;
  return {
    load: () => visit.show(async () => ({ kind: "init", file, data: await visit.run(`Finding what runs before ${path.basename(file)}'s main…`, ["init", "--json", "--calls", file]) })),
    on: {
      callees: async (m) => {
        if (Number.isSafeInteger(m.node)) {
          try {
            visit.post(Object.assign({ kind: "callees" }, lib.parsed(await deps.runHexc(["init", "--json", "--callees", String(m.node), file]))));
          } catch {
            visit.post({ kind: "callees", node: m.node, callees: [] });
          }
        }
      },
    },
  };
}

/**
 * Relocations: what the loader patches when it loads the binary, by table,
 * type, section, the data each patches and what each points to, and the
 * tables of pointers offsets could replace (hexcavator relocations).
 */
function relocationsPage(visit) {
  const { file } = visit.what;
  return {
    load: () => visit.show(async () => ({ kind: "relocations", file, report: await visit.run(`Reading ${path.basename(file)}'s relocations…`, ["relocations", "--json", "-n", "0", file]) })),
  };
}

/** What --save writes, by how an item is shown: its file's extension. */
const SAVED_AS = { group: null, image: null, bitmap: "bmp", text: "txt", table: "txt" };

/**
 * Resources: what the binary holds besides its code, and what it says of
 * itself (hexcavator resources), each decoded when it's selected (--show),
 * saved (--save) or copied on request.
 */
function resourcesPage(visit) {
  const { file } = visit.what;
  const show = async (m, args) => {
    if (typeof m.id !== "string") {
      return;
    }
    try {
      visit.post({ kind: "item", item: lib.parsed(await deps.runHexc(["resources", "--json", ...args, "--show", m.id, file])) });
    } catch (e) {
      visit.post({ kind: "itemFailed", id: m.id, message: e.message });
    }
  };
  return {
    load: () => visit.show(async () => ({ kind: "resources", file, list: await visit.run(`Reading ${path.basename(file)}'s resources…`, ["resources", "--json", file]) })),
    on: {
      show: (m) => show(m, ["--max", "64k"]),
      // (All of an item's bytes: `show` gives the first 64 KB.)
      whole: (m) => show(m, ["--max", "0"]),
      save: async (m) => {
        if (typeof m.id !== "string") {
          return;
        }
        // (A name for the file: the resource's, and what it'll be.)
        const ext = m.view === "group" || m.view === "image" ? (/CURSOR/.test(m.id) ? "cur" : "ico") : SAVED_AS[m.view] || "bin";
        const stem = String(m.name || m.id).replace(/^#/, "").replace(/[^\w.-]+/g, "_") || "resource";
        const target = await vscode.window.showSaveDialog({
          defaultUri: vscode.Uri.file(path.join(path.dirname(file), `${stem}.${ext}`)),
          title: `Save ${m.id}`,
        });
        if (!target) {
          return;
        }
        try {
          await deps.runHexc(["resources", "--show", m.id, "--save", target.fsPath, file], undefined, false, true);
          vscode.window.setStatusBarMessage(`Saved ${m.id} to ${path.basename(target.fsPath)}`, 3000);
        } catch (e) {
          vscode.window.showErrorMessage(`hexcavator: ${e.message}`);
        }
      },
    },
  };
}

// -------------------------------------------------------------- links

/** Copies a link to what the active page shows: it opens in VS Code, from anywhere. */
async function copyLink() {
  if (!vscode.env.uriScheme) {
    vscode.window.showInformationMessage("There are no links to pages here, where a file is open in this browser only: Hexcavator in VS Code has them.");
    return;
  }
  const now = activePage && activePage.now;
  const { shown } = activePage ? activePage.visit.does : {};
  const link = now && lib.linkTo(now.kind, shown ? shown() : now.what);
  if (!link) {
    vscode.window.showInformationMessage(now ? "Hexcavator has no links to this page: Copy Command Line, in its pane, has what it shows." : "Open a page of Hexcavator's to copy a link to.");
    return;
  }
  await vscode.env.clipboard.writeText(`${vscode.env.uriScheme}://${context.extension.id}${link}`);
  vscode.window.setStatusBarMessage("Copied a link to this page", 2000);
}

/** Opens what a link leads to. (VS Code has asked whether to.) */
async function openLink(uri) {
  try {
    const to = lib.linked(uri.path, uri.query);
    if ("table" in to) {
      await openTable(to.table.title, to.table.args, to.table);
    } else if ("link" in to) {
      await ask(to.file, to.link, undefined, false, to.base);
    } else if (to.kind === "report") {
      await showReport(to.what);
    } else {
      await openPage(to.kind, to.what);
    }
  } catch (e) {
    vscode.window.showErrorMessage(`Hexcavator: ${e.message}`);
  }
}

// ---------------------------------------------------------- registered

/** "Open With… → Hexcavator Size": the report as the binary's editor. */
class SizeEditor {
  openCustomDocument(uri) {
    return { uri, dispose() {} };
  }

  resolveCustomEditor(document, panel) {
    panel.webview.options = webviewOptions();
    new Page(panel, [{ kind: "report", what: { file: document.uri.fsPath } }], 0, true).show();
  }
}

/**
 * Registers the pages. `given`: runHexc(args, cancel, raw), sidebar()
 * (once there is one), compareInstances(file, names), and binaries (the
 * filters of a dialog that opens one).
 */
function register(extension, given) {
  context = extension;
  deps = given;
  status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  context.subscriptions.push(
    status,
    vscode.window.registerCustomEditorProvider("hexcavator.sizeEditor", new SizeEditor(), {
      webviewOptions: { retainContextWhenHidden: true },
      supportsMultipleEditorsPerDocument: true,
    }),
    ...[...new Set(Object.values(KINDS).map((k) => k.type))].map((type) => vscode.window.registerWebviewPanelSerializer(type, { deserializeWebviewPanel: restore })),
    vscode.window.registerUriHandler({ handleUri: openLink }),
    vscode.commands.registerCommand("hexcavator.copyLink", copyLink),
    vscode.commands.registerCommand("hexcavator.back", () => activePage && activePage.step(-1)),
    vscode.commands.registerCommand("hexcavator.forward", () => activePage && activePage.step(1))
  );
}

module.exports = { register, ask, openPage, openReport, openTable, openLayout, openLayoutDiff, openBeforeAfter, openDisassembly, openData, inspectSymbol, sizeArgs, KINDS };
