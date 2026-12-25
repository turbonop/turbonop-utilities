// The Symbols page's side of the extension: what its report is of, and by
// (lib/report.js), kept as the page changes it; the data sources there are,
// with the workspace's own (a configuration file of Bloaty's, and those
// defined in a page); and what the page asks to pick, preview, export, and
// compare. (pages.js has what every page does.)
"use strict";

const vscode = require("vscode");
const path = require("path");
const lib = require("./hexcavator.js");
const reports = require("./report.js");

/** Where the workspace's own data sources are kept. */
const OWN = "hexcavator.dataSources";
const CONFIGURATIONS = { "Bloaty configurations": ["bloaty", "textproto", "pbtxt", "txt"], "All files": ["*"] };

/** What hexcavator says is wrong, without how its command line is used. */
const said = (message) => String(message).replace(/\r?\n\r?\nusage: [^]*$/, "").replace(/^hexcavator size: /, "");

/**
 * The Symbols page. `tools`: what pages.js has for it: `deps` (see its
 * register), `context` (the extension's), showStatus(report), and
 * saveAs(choice, name).
 */
function reportPage(visit, { deps, context, showStatus, saveAs }) {
  // (Restored, or a link's: only what makes sense of it.)
  const { view: linked, ...what } = reports.report(visit.what);
  const { file, base } = what;
  const name = path.basename(file);
  // The grouping last picked on a Symbols page (else none: every symbol).
  // (The Sources page: grouped by source file at first; remembered apart.
  // One of sources of the workspace's own, only there.)
  const viewKey = what.sources ? "hexcavator.sourcesView" : "hexcavator.symbolsView";
  const first = what.sources ? ["sourcefiles", "symbols"] : reports.PLAIN;
  const remembered = context.workspaceState.get(viewKey) || context.globalState.get(viewKey) || {};
  let settings = reports.kept(context.workspaceState.get(OWN));
  // (As if stripped, constants by use, and the filter: this page's own; neither at first, but
  // for what a link says.)
  /** @type {{ sources: string[], stripped: boolean, constantsByUse: boolean, filter: string, custom?: any[], config?: string | null, asks?: any }} */
  let view = { stripped: false, constantsByUse: false, filter: "", ...linked, sources: (linked && linked.sources) || (Array.isArray(remembered.sources) ? remembered.sources : first) };
  let status = null;
  // Which reading of it is the last asked for.
  let turn = 0;
  let previewing = null;

  /**
   * The data sources there are, with the workspace's own; what is wrong
   * with those (`problem`) leaves them out, a file's first.
   */
  async function sourcesOf(from) {
    const list = async (s, file = what.file) => lib.parsed(await deps.runHexc(reports.listArgs(s, file)));
    const marked = (l, problem) => ({
      ...l,
      custom: l.custom.map((c) => (from.own.some((o) => o.name === c.name) ? { ...c, own: true } : c)),
      problem,
    });
    try {
      return marked(await list(from));
    } catch (e) {
      const without = await list({ config: null, own: from.own }).catch(() => list({ config: null, own: [] }, ""));
      return marked(without, said(e.message));
    }
  }

  /** Each symbol's mangled name, read in the background (a PE image's: the table has the others'). */
  async function names() {
    try {
      visit.post({ kind: "names", names: lib.parsed(await deps.runHexc(reports.namesArgs(what))).names || [] });
    } catch {
      // (No names: the column stays empty.)
    }
  }

  /** The table of `asked`, a view; or, as the page opens, of the usual one, if this file can't have what was remembered. */
  async function tableOf(asked, opening) {
    const text = base ? `Comparing ${name} with ${path.basename(base)}…` : `Reading ${name}…`;
    try {
      return { asked, table: await visit.run(text, reports.tableArgs(what, asked)) };
    } catch (e) {
      const plain = { ...asked, sources: reports.PLAIN };
      if (!opening || e.cancelled || asked.sources.join() === plain.sources.join()) {
        throw e;
      }
      return { asked: plain, table: await visit.run(text, reports.tableArgs(what, plain)), problem: `By ${asked.sources.join(", ")}: ${said(e.message)}` };
    }
  }

  /**
   * Reads the report, with `change` made to its view, which is kept if that
   * can be read: every label of every symbol at once (a diff's: each one's
   * change), which the page groups itself.
   */
  async function load(refresh, change) {
    const mine = ++turn;
    let named = false;
    let read = false;
    await visit.show(
      async () => {
        const list = await sourcesOf(settings);
        const next = { ...view, ...change, custom: list.custom, config: settings.config, asks: list };
        next.sources = reports.known(next.sources, list);
        const { asked, table: t, problem } = await tableOf(next, !refresh);
        // (What hexcavator says the file supports, for the page's menus and chips.)
        const caps = await deps.sidebar().caps({ file, base: null }).catch(() => null);
        if (mine !== turn) {
          return null; // (Another was asked for since: that is what it shows.)
        }
        view = asked;
        read = true;
        named = !!base || t.columns.includes("rawsymbols");
        status = { diff: !!t.diff, stripped: view.stripped, total: { name: "TOTAL", file: t.file, vm: t.vm, oldFile: t.oldFile, oldVm: t.oldVm } };
        return {
          kind: "report",
          file,
          base,
          table: t,
          levels: view.sources,
          refresh,
          at: refresh ? undefined : visit.options.at,
          tools: caps && Array.isArray(caps.tools) ? caps.tools : undefined,
          format: caps && caps.format,
          // (The Stripped box: for files a strip takes something from.)
          stripped: view.stripped,
          strippable: lib.can(caps, "stripped"),
          // (The Constants by Use box: for Java's and Android's bytecode.)
          constantsByUse: view.constantsByUse,
          hasConstants: lib.can(caps, "constantsByUse"),
          more: what.more,
          moreBases: what.moreBases,
          given: what.given,
          filter: view.filter,
          problem,
          sources: sourcesMessage(list),
        };
      },
      // (Said in the page, by what was asked: the report shown stays.)
      (message) => ({ kind: "failed", message: said(message), filter: change && change.filter })
    );
    if (read && visit.current) {
      if (visit.page.panel.active) {
        showStatus(status);
      }
      if (!named) {
        names();
      }
    }
  }

  const sourcesMessage = (list) => ({ builtIn: list.sources, custom: list.custom, config: settings.config, problem: list.problem });

  /** Keeps `levels` for the next page: with the workspace, if any is its own. */
  function remember(levels) {
    const own = levels.some((l) => (view.custom || []).some((c) => c.name === l));
    context.workspaceState.update(viewKey, own ? { sources: levels } : undefined);
    if (!own) {
      context.globalState.update(viewKey, { sources: levels });
    }
  }

  /** Changes the workspace's own data sources, and reads the report again, with `change` too. */
  async function define(next, change) {
    settings = next;
    context.workspaceState.update(OWN, settings);
    watchConfiguration();
    await load(true, change);
  }

  /** The configuration file is read again when it is written. */
  let watched = null;
  function watchConfiguration() {
    if (settings.config && settings.config !== watched) {
      watched = settings.config;
      visit.page.watch([watched]);
    }
  }

  const pick = async (title, more) => (await vscode.window.showOpenDialog({ title, canSelectMany: false, defaultUri: vscode.Uri.file(path.dirname(file)), ...more })) || [];
  /** The same report, of other files: in place, with Back. */
  const go = (change) => visit.page.go("report", reports.report({ ...what, ...change }));

  const on = {
    regroup: async (m) => {
      if (!Array.isArray(m.sources) || !m.sources.length || !m.sources.every((s) => typeof s === "string")) {
        return;
      }
      // (The page regrouped its table itself.)
      if (m.local) {
        view = { ...view, sources: m.sources };
      } else {
        await load(true, { sources: m.sources });
      }
      if (view.sources.join() === m.sources.join()) {
        remember(view.sources);
      }
    },
    filter: (m) => (typeof m.filter === "string" ? load(true, { filter: m.filter }) : undefined),
    stripped: (m) => load(true, { stripped: !!m.on }),
    constantsByUse: (m) => load(true, { constantsByUse: !!m.on }),
    chooseConfig: async () => {
      const [picked] = await pick("A configuration file with data sources (Bloaty's)", { filters: CONFIGURATIONS, ...(settings.config ? { defaultUri: vscode.Uri.file(settings.config) } : {}) });
      if (!picked) {
        return;
      }
      const next = { ...settings, config: picked.fsPath };
      let list;
      try {
        list = lib.parsed(await deps.runHexc(reports.listArgs(next)));
      } catch (e) {
        // (A bad one isn't kept.)
        visit.post({ kind: "badConfig", message: said(e.message) });
        return;
      }
      // What it asks for is what the page shows, as it is for `size --config`.
      const levels = list.dataSources.length ? { sources: list.dataSources } : {};
      await define(next, { ...levels, ...(list.sourceFilter ? { filter: list.sourceFilter } : {}) });
      if (levels.sources && view.sources.join() === levels.sources.join()) {
        remember(view.sources);
      }
    },
    forgetConfig: () => define({ ...settings, config: null }),
    editConfig: async () => {
      if (settings.config) {
        try {
          await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(vscode.Uri.file(settings.config)), { viewColumn: vscode.ViewColumn.Beside });
        } catch (e) {
          vscode.window.showErrorMessage(`Hexcavator: ${e.message}`);
        }
      }
    },
    // What a source being defined makes of its base's labels.
    preview: async (m) => {
      const source = reports.customSource(m.source);
      if (previewing) {
        previewing.cancel();
      }
      if (!source) {
        return;
      }
      const cancel = (previewing = new vscode.CancellationTokenSource());
      try {
        const table = lib.parsed(await deps.runHexc(reports.previewArgs(what, source), cancel.token));
        visit.post({ kind: "preview", id: m.id, table });
      } catch (e) {
        if (!e.cancelled) {
          visit.post({ kind: "preview", id: m.id, problem: said(e.message) });
        }
      }
    },
    // One defined, in place of the one it was (`was`: its name), if any.
    define: async (m) => {
      const source = reports.customSource(m.source);
      if (!source) {
        return;
      }
      const at = settings.own.findIndex((s) => s.name === m.was);
      const own = at < 0 ? [...settings.own, source] : settings.own.map((s, i) => (i === at ? source : s));
      const next = { ...settings, own };
      try {
        await deps.runHexc(reports.listArgs(next));
      } catch (e) {
        visit.post({ kind: "undefined", message: said(e.message) });
        return;
      }
      visit.post({ kind: "defined" });
      const levels = view.sources.map((s) => (s === m.was ? source.name : s));
      await define(next, { sources: levels.includes(source.name) ? levels : [source.name, ...levels] });
      remember(view.sources);
    },
    undefine: async (m) => {
      await define({ ...settings, own: settings.own.filter((s) => s.name !== m.name) });
      remember(view.sources);
    },
    // All of the workspace's own, as a file that hexcavator and Bloaty read.
    saveConfig: async () => {
      const target = settings.own.length && (await vscode.window.showSaveDialog({ defaultUri: vscode.Uri.file(path.join(path.dirname(file), "sources.bloaty")), filters: CONFIGURATIONS }));
      if (target) {
        await vscode.workspace.fs.writeFile(target, Buffer.from(reports.configText(settings.own), "utf8"));
        vscode.window.setStatusBarMessage(`Saved ${path.basename(target.fsPath)}`, 3000);
      }
    },
    // More files, summed with the first (`ofBase`: with the base).
    addFiles: async (m) => {
      const picked = await pick(m.ofBase ? "More base files, summed with the first" : "More files, summed with the first", { canSelectMany: true, filters: deps.binaries });
      if (picked.length) {
        const which = m.ofBase ? "moreBases" : "more";
        await go({ [which]: [...(what[which] || []), ...picked.map((u) => u.fsPath)] });
      }
    },
    removeFile: (m) => {
      const which = m.ofBase ? "moreBases" : "more";
      return go({ [which]: (what[which] || []).filter((_, i) => i !== m.at) });
    },
    give: async (m) => {
      if (!Object.prototype.hasOwnProperty.call(reports.GIVEN, m.what)) {
        return;
      }
      const picked = m.clear ? [undefined] : (await pick(reports.GIVEN[m.what], {})).map((u) => u.fsPath);
      if (picked.length) {
        await go({ given: { ...what.given, [m.what]: picked[0] } });
      }
    },
    // Where its symbols are, once the column is asked for.
    addresses: async () => {
      const { sources } = view;
      try {
        const { names } = lib.parsed(await deps.runHexc(reports.addressesArgs(what, sources)));
        visit.post({ kind: "addresses", names });
      } catch (e) {
        visit.post({ kind: "addresses", names: [], problem: said(e.message) });
      }
    },
    copyCommand: async () => {
      await vscode.env.clipboard.writeText(lib.commandLine("hexcavator", reports.commandArgs(what, view), lib.shellOf(vscode.env.shell)));
      vscode.window.setStatusBarMessage("Copied the command line", 2000);
    },
    compare: async () => {
      const last = context.workspaceState.get(`hexcavator.base:${file}`);
      const [picked] = await pick(`Base build to compare ${name} with`, { filters: deps.binaries, defaultUri: last ? vscode.Uri.file(last) : undefined });
      if (picked) {
        context.workspaceState.update(`hexcavator.base:${file}`, picked.fsPath);
        await deps.openReport({ ...what, base: picked.fsPath, sources: undefined });
      }
    },
    export: () => exportReport(what, view, saveAs),
    compareInstances: (m) => deps.compareInstances(file, m.names),
  };
  visit.page.watch([...(what.more || []), ...(what.moreBases || []), ...Object.values(what.given || {})]);
  watchConfiguration();
  // (`shown`: what a link to the page is made of.)
  const shown = () => ({ ...what, view: { sources: view.sources, filter: view.filter, stripped: view.stripped, constantsByUse: view.constantsByUse } });
  return { load, on, shown, active: (is) => showStatus(is ? status : null) };
}

async function exportReport(what, view, saveAs) {
  const size = (...format) => reports.reportArgs(what, view, format);
  const report = [
    { label: "CSV", description: "hexcavator size --csv", args: () => size("--csv"), prints: true, ext: "csv" },
    { label: "TSV", description: "hexcavator size --tsv", args: () => size("--tsv"), prints: true, ext: "tsv" },
    { label: "JSON", description: "hexcavator size --json", args: () => size("--json"), prints: true, ext: "json" },
    { label: "Excel workbook", description: "hexcavator size --xlsx", args: (target) => size("--xlsx", target), ext: "xlsx" },
    { label: "Text, as Bloaty prints it", description: "hexcavator size", args: () => size(), prints: true, ext: "txt" },
    { label: "Text, with every range each source labels", description: "hexcavator size --raw-map", args: () => size("--raw-map"), prints: true, ext: "txt" },
  ];
  // (Of one build: its sections, objects, symbols, and inlined copies.)
  const { file } = what;
  const all = [
    { label: "All tables, as an Excel workbook", description: "hexcavator export", args: (target) => ["export", "-o", target, "--format", "xlsx", file], ext: "xlsx", of: "tables" },
    { label: "All tables, as SQL for SQLite", description: "hexcavator export", args: (target) => ["export", "-o", target, "--format", "sql", file], ext: "sql", of: "tables" },
  ];
  const choice = await vscode.window.showQuickPick(what.base ? report : [...report, ...all], { title: "Export the report as" });
  if (choice) {
    await saveAs(choice, `${file}.${choice.of || "size"}.${choice.ext}`);
  }
}

module.exports = { reportPage };
