// The Symbols page: a report (or a diff) of every symbol, as a tree (by
// default), a nested treemap, or a sunburst; grouped by what the grouping
// chips choose (Section, Library, Object, Group, in the order dragged),
// filtered as you type (a substring of the name or mangled name, or a
// regular expression), with breadcrumbs, a sortable table of the current
// level, and a hover card; or the findings. It talks to the extension
// through messages (compare, refresh, export, copy, regroup); it renders on
// its own too (the tests load it in a plain page).
"use strict";

(function () {
  const vscode = typeof acquireVsCodeApi === "function" ? acquireVsCodeApi() : null;
  window.__hexcVscode = vscode;
  const post = (m) => vscode && vscode.postMessage(m);
  const $ = (id) => document.getElementById(id);

  const state = {
    message: null,
    path: [],
    domain: "file",
    mode: "tree",
    sort: { key: "size", desc: true },
    // A diff's filter by change: "added", "removed", "grew", "shrank" (none:
    // all).
    kinds: new Set(),
    query: "",
    // The filter: a substring, or a regular expression; the last that
    // compiled (an invalid one leaves it).
    regex: false,
    matcher: null,
    invalid: false,
    // The report as the filter leaves it (null: unfiltered).
    filtered: null,
    // Each symbol's mangled name, by its shown name (hexcavator size --mangled).
    mangled: new Map(),
    showMangled: false,
    // Where each symbol is ({ list, at }: its addresses, and its place among
    // them all), by its name (hexcavator size --addresses): null until asked for.
    addresses: null,
    showAddresses: false,
    // Which level's names the filter is of: a source, or "" (any level's);
    // null: the symbols', or (without them) the last level's.
    filterLevel: null,
    // What went wrong with what was asked for last.
    problem: null,
    selected: -1,
    // The tree's open rows (keys of paths) and selected row ({ path, row });
    // and while
    // filtering (when rows holding a match are open), those closed.
    open: new Set(),
    closed: new Set(),
    treeSel: null,
    // The rows the tree shows (all of them; only those in view are drawn),
    // and the list that draws them.
    treeRows: [],
    list: null,
  };
  // Restore the view's settings across reloads.
  const saved = vscode && vscode.getState();
  if (saved) {
    Object.assign(state, {
      domain: saved.domain || "file",
      mode: saved.mode || "tree",
      regex: !!saved.regex,
      showMangled: !!saved.showMangled,
      showAddresses: !!saved.showAddresses,
      sort: saved.sort && ["name", "size", "file", "vm", ...(saved.showAddresses ? ["address"] : [])].includes(saved.sort.key) ? saved.sort : state.sort,
    });
  }
  const save = () =>
    vscode && vscode.setState({ domain: state.domain, mode: state.mode, regex: state.regex, showMangled: state.showMangled, showAddresses: state.showAddresses, sort: state.sort });

  const report = () => state.message.report;
  const isDiff = () => !!report().diff;
  // (Before the report is drawn: the message's.)
  const isDiffMessage = () => !!(state.message && state.message.report && state.message.report.diff);
  // (What the filter leaves: every view draws it.)
  const total = () => state.filtered || report().total;
  const current = () => rowAt(total(), state.path) || total();
  const value = (row) => rowValue(row, state.domain);
  const signed = (row) => signedValue(row, state.domain);
  const sign = (n) => (isDiff() && n > 0 ? "+" : "");
  const shown = (n) => sign(n) + formatSize(n);

  /**
   * Shows the row at `at` (a path of names): the deepest part of it the
   * report has, among its siblings, selected.
   */
  function goTo(at) {
    let n = 0;
    while (n < at.length && rowAt(total(), at.slice(0, n + 1))) {
      n++;
    }
    if (state.mode === "tree") {
      revealInTree(at.slice(0, n));
      return;
    }
    const row = rowAt(total(), at.slice(0, n));
    if (n && row && !row.children) {
      go(at.slice(0, n - 1));
      state.list.move(sortedChildren(current()).findIndex((c) => c.name === at[n - 1]), false, "center");
    } else {
      go(at.slice(0, n));
    }
  }

  function go(path) {
    state.path = path;
    state.selected = -1;
    render();
  }

  // ---------------------------------------------------------------- header

  function renderHeader() {
    const m = state.message;
    const head = $("header");
    const t = total();
    const chips = [
      el("span", { class: "chip" + (isDiff() ? diffClass(t.file) : "") }, el("b", {}, "File "), shown(t.file)),
      el("span", { class: "chip" + (isDiff() ? diffClass(t.vm) : "") }, el("b", {}, "Virtual "), shown(t.vm)),
    ];
    if (state.filtered) {
      chips.unshift(el("span", { class: "chip muted", title: "The sizes beside it are what the filter leaves" }, "filtered, of " + shown(report().total.file)));
    }
    if (report().filtered) {
      const { file, vm } = report().filtered;
      chips.push(el("span", { class: "chip muted", title: `The source filter (${m.filter || ""}) left out ${formatSize(file)} of the file, and ${formatSize(vm)} of memory` }, "left out: " + formatSize(file)));
    }
    head.replaceChildren(
      el(
        "div",
        { class: "title" },
        el("span", { class: "name" }, baseName(m.file)),
        andMore(m.more),
        m.base ? el("span", { class: "vs" }, " vs ", el("span", { class: "name" }, baseName(m.base)), andMore(m.moreBases)) : null,
        el("span", { class: "path", title: m.file }, m.file || "")
      ),
      el("div", { class: "chips" }, chips),
      el(
        "div",
        { class: "actions" },
        // (As if stripped: the debug information and symbol tables still
        // name things, but their bytes don't count. This page's alone.)
        vscode && m.strippable
          ? el(
              "label",
              {
                class: "toggle stripped",
                title: "Size the file as if it were stripped: its debug information and symbol tables (.debug_*, .symtab; the debug map; name) still name what is left, but their own bytes aren't counted. The file isn't changed. (This page only.)",
              },
              el("input", { type: "checkbox", checked: m.stripped ? true : undefined, onchange: (e) => post({ command: "stripped", on: e.target.checked }) }),
              " Stripped"
            )
          : null,
        vscode && m.hasConstants
          ? el(
              "label",
              {
                class: "toggle constants",
                title: "Count each constant, string, and id as the class's, method's, or field's that alone uses it, not as the constant pool's or the DEX file's table's. The total is the same. (This page only.)",
              },
              el("input", { type: "checkbox", checked: m.constantsByUse ? true : undefined, onchange: (e) => post({ command: "constantsByUse", on: e.target.checked }) }),
              " Constants by Use"
            )
          : null,
        vscode ? el("button", { class: "icon", title: "Compare with another build…", "aria-label": "Compare with another build…", onclick: () => post({ command: "compare" }) }, "⇄ Compare") : null,
        vscode ? el("button", { class: "icon", title: "Run hexcavator again", "aria-label": "Run hexcavator again", onclick: () => post({ command: "refresh" }) }, "⟳") : null,
        vscode ? el("button", { class: "icon", title: "Export the report", "aria-label": "Export the report", onclick: () => post({ command: "export" }) }, "⤓") : null
      )
    );
  }

  /** How many more files are summed with one, if any are. */
  const andMore = (files) => (files && files.length ? el("span", { class: "vs", title: files.join("\n") }, ` + ${files.length} more`) : null);

  const diffClass = (n) => (n > 0 ? " grows" : n < 0 ? " shrinks" : "");

  /** What is wrong with what was asked for last, above the report shown still. */
  function renderProblem() {
    const old = $("problem");
    if (old) {
      old.remove();
    }
    if (state.problem) {
      $("toolbar").after(
        el("div", { id: "problem", class: "problem", role: "alert" }, el("pre", {}, state.problem), el("button", { class: "icon", title: "Dismiss", "aria-label": "Dismiss", onclick: () => ((state.problem = null), renderProblem()) }, "×"))
      );
    }
  }

  // --------------------------------------------------------------- toolbar

  function segmented(options, value, onchange, title) {
    return el(
      "span",
      { class: "segmented", role: "radiogroup", title },
      options.map(([v, label]) =>
        el("button", { class: v === value ? "on" : "", role: "radio", "aria-checked": v === value ? "true" : "false", onclick: () => onchange(v) }, label)
      )
    );
  }

  function renderToolbar() {
    const bar = $("toolbar");
    const crumbs = el("nav", { class: "crumbs", "aria-label": "Path" });
    const names = ["TOTAL", ...state.path];
    names.forEach((name, i) => {
      if (i > 0) {
        crumbs.append(el("span", { class: "sep" }, "›"));
      }
      crumbs.append(
        i < names.length - 1
          ? el("a", { href: "#", onclick: (e) => { e.preventDefault(); go(state.path.slice(0, i)); } }, name)
          : el("span", { class: "here" }, name)
      );
    });
    const sources = report().sources || [];
    const level = state.path.length;
    const input = el("input", {
      id: "search",
      type: "search",
      class: state.invalid ? "invalid" : "",
      placeholder: state.regex ? "Filter by a regular expression…" : "Filter by name…",
      title: `Shows the ${filterSource() ? sourceLabel(filterSource()).toLowerCase() + " names (mangled ones too)" : "names of every level"} that have this, and what they are in; Esc clears it`,
      value: state.query,
      oninput: (e) => setFilter(e.target.value),
      onkeydown: (e) => {
        if (e.key === "Escape") {
          e.target.value = "";
          setFilter("");
        }
      },
    });
    const regex = el(
      "button",
      {
        class: "toggle" + (state.regex ? " on" : ""),
        title: "Use a regular expression",
        "aria-label": "Use a regular expression",
        "aria-pressed": String(state.regex),
        onclick: () => {
          state.regex = !state.regex;
          save();
          setFilter(state.query, true);
        },
      },
      ".*"
    );
    bar.replaceChildren(
      ...[
      crumbs,
      el("span", { class: "level" }, level < sources.length ? `by ${sources[level]}` : ""),
      el("span", { class: "spacer" }),
      vscode ? groupingChips(sources) : null,
      isDiff() ? changeChips() : null,
      el("span", { class: "searchbox" }, input, regex, sources.length > 1 ? filterLevels(sources) : null),
      segmented([["file", "File"], ["vm", "Virtual"], ["both", "Larger"]], state.domain, (v) => { state.domain = v; save(); render(); }, "Which sizes: in the file, in memory, or the larger of the two"),
      segmented([["treemap", "Treemap"], ["sunburst", "Sunburst"], ["tree", "Tree"]], state.mode, (v) => { state.mode = v; save(); render(); }, "How to draw it"),
      ].filter(Boolean)
    );
    // (Typing goes on where it was.)
    if (state.typing) {
      const box = /** @type {HTMLInputElement} */ ($("search"));
      box.focus();
      box.setSelectionRange(box.value.length, box.value.length);
    }
  }

  /** The source whose names the filter is of: the one chosen, or the symbols', or the last level's ("": any level's). */
  function filterSource() {
    const sources = report().sources || [];
    if (state.filterLevel === "" || sources.includes(state.filterLevel)) {
      return state.filterLevel;
    }
    return sources.includes("symbols") ? "symbols" : sources[sources.length - 1] || "";
  }

  /** Which level's names the filter is of. */
  function filterLevels(sources) {
    const now = filterSource();
    return el(
      "select",
      {
        id: "filterlevel",
        class: "group",
        title: "Which names the filter is of",
        "aria-label": "Which names the filter is of",
        onchange: (e) => {
          state.filterLevel = e.target.value;
          setFilter(state.query, true);
        },
      },
      sources.map((s) => el("option", { value: s, selected: s === now }, `in ${sourceLabel(s)}`)),
      el("option", { value: "", selected: now === "" }, "in any level")
    );
  }

  /**
   * A diff's filter by what happened to each symbol: a chip each for added,
   * removed, grew, and shrank. None on: all of them; else only those on
   * (with the text filter, if any). Their groups are summed again.
   */
  function changeChips() {
    const box = el("span", { class: "chips-group changes", role: "group", "aria-label": "Show only" }, el("span", { class: "muted" }, "Show"));
    for (const [kind, mark, label] of [
      ["added", "+", "Added"],
      ["removed", "\u2212", "Removed"],
      ["grew", "\u2197", "Grew"],
      ["shrank", "\u2198", "Shrank"],
    ]) {
      const on = state.kinds.has(kind);
      box.append(
        el(
          "button",
          {
            class: "gchip kind " + kind + (on ? " on" : ""),
            "aria-pressed": String(on),
            "data-kind": kind,
            title: on ? `Showing what ${label.toLowerCase()}; click to stop` : `Show only what ${label.toLowerCase()} (with the others on)`,
            onclick: () => {
              if (on) {
                state.kinds.delete(kind);
              } else {
                state.kinds.add(kind);
              }
              applyFilter();
              state.path = state.path.filter((_, i) => rowAt(total(), state.path.slice(0, i + 1)));
              render();
            },
          },
          el("b", { class: "change " + kind }, mark),
          " " + label
        )
      );
    }
    return box;
  }

  /**
   * Reports by `levels` (sources, outermost first): made here when the table
   * has each of them, and is of nothing they decide; else hexcavator makes the
   * table that has (some are apart, being costly).
   */
  function applyLevels(levels, focus) {
    const m = state.message;
    if (levels.join() === report().sources.join()) {
      return;
    }
    state.focusChip = focus || null;
    // (A filter is of the levels' names: of the same ones, in any order.)
    const same = !m.filter || levels.length === m.table.columns.length;
    if (m.table && same && levels.every((l) => m.table.columns.includes(l))) {
      // (Made here at once; the extension remembers the grouping.)
      m.levels = levels;
      m.report = fromTable(m.table, levels);
      applyFilter();
      state.path = [];
      render();
      post({ command: "regroup", sources: levels, local: true });
      state.addresses = null;
      wantAddresses();
    } else {
      post({ command: "regroup", sources: levels });
    }
  }

  /**
   * The grouping control: a chip for each level, in order, then those often
   * used that aren't on (the rest are in the Sources panel). Click one to
   * group by it or not; drag the ones on (or press Alt+Left and Alt+Right) to
   * order them, outermost first.
   */
  function groupingChips(on) {
    // (COFF groups are a PE image's; the rest, every format's.)
    const available = (id) => id !== "groups" || state.message.format === "pe";
    const box = el("span", { class: "chips-group", role: "group", "aria-label": "Group by" }, el("span", { class: "muted" }, "Group by"));
    for (const id of [...on, ...CHIPS.map((c) => c[0]).filter((c) => !on.includes(c))]) {
      const active = on.includes(id);
      const ok = active || available(id);
      const usual = CHIPS.find((c) => c[0] === id);
      const about = usual ? usual[2] : `the ${id} source`;
      const chip = el(
        "button",
        {
          class: "gchip" + (active ? " on" : "") + (ok ? "" : " off"),
          draggable: active ? "true" : undefined,
          disabled: ok ? undefined : true,
          title: ok
            ? `${active ? "Grouped" : "Group"} by ${about}${active ? " (drag to reorder; Alt+Left and Alt+Right move it)" : ""}`
            : "This file has no COFF groups (a PE image's debug information has them)",
          "aria-pressed": String(active),
          "data-id": id,
          onclick: () => applyLevels(active ? withoutLevel(on, id) : withLevel(on, id)),
          onkeydown: (e) => {
            if (active && e.altKey && (e.key === "ArrowLeft" || e.key === "ArrowRight")) {
              e.preventDefault();
              e.stopPropagation();
              applyLevels(movedLevel(on, id, e.key === "ArrowLeft" ? -1 : 1), id);
            }
          },
          ondragstart: (e) => {
            e.dataTransfer.setData("text/plain", id);
            e.dataTransfer.effectAllowed = "move";
          },
          ondragover: (e) => {
            if (active) {
              e.preventDefault();
            }
          },
          ondrop: (e) => {
            e.preventDefault();
            applyLevels(movedLevel(on, e.dataTransfer.getData("text/plain"), id));
          },
        },
        active ? `${on.indexOf(id) + 1} ` : "",
        sourceLabel(id)
      );
      box.append(chip);
    }
    const open = !options.box.hidden;
    box.append(
      el(
        "button",
        {
          id: "sources",
          class: "gchip more" + (open ? " open" : ""),
          "aria-expanded": String(open),
          "aria-controls": "options",
          title: "Every data source, in any order; custom ones and configuration files; a source filter; more files and their debug information",
          onclick: () => showOptions(options.box.hidden),
        },
        "More…"
      )
    );
    if (state.focusChip) {
      const id = state.focusChip;
      state.focusChip = null;
      requestAnimationFrame(() => {
        const c = [...document.querySelectorAll(".gchip")].find((x) => /** @type {HTMLElement} */ (x).dataset.id === id);
        if (c) {
          /** @type {HTMLElement} */ (c).focus();
        }
      });
    }
    return box;
  }

  /** The Sources panel (report-options.js), under the toolbar. */
  const options = (() => {
    const box = el("div", { id: "options", role: "region", "aria-label": "Sources and files", hidden: true });
    $("toolbar").after(box);
    return { box, panel: reportOptions(box, { post, message: () => state.message, apply: (levels) => applyLevels(levels), close: () => showOptions(false) }) };
  })();

  function showOptions(shown) {
    options.box.hidden = !shown;
    options.panel.render();
    render();
    if (!shown) {
      $("sources").focus();
    }
  }

  /**
   * A report from hexcavator's table (`hexcavator size --table`: a row per distinct set
   * of labels, one per source, with its sizes), grouped by `levels` (in
   * order): the rows summed by those labels, as hexcavator rolls
   * them up (rows of no size left out; a row whose one child is [None] or
   * [Unmapped], below the top, or has its own name, has none).
   */
  function fromTable(t, levels) {
    const columns = levels.map((l) => t.columns.indexOf(l)).filter((i) => i >= 0);
    const S = t.strings;
    // (A diff's rows: the change in file and memory size, then the base's
    // sizes; a row unchanged is left out, as hexcavator's diffs leave it, but
    // counts in its groups' base sizes.)
    const diff = !!t.diff;
    const root = { name: "TOTAL", file: 0, vm: 0, oldFile: 0, oldVm: 0, kids: new Map() };
    for (const r of t.rows) {
      const k = r.length - (diff ? 4 : 2);
      const f = r[k];
      const v = r[k + 1];
      const of = diff ? r[k + 2] : 0;
      const ov = diff ? r[k + 3] : 0;
      root.file += f;
      root.vm += v;
      root.oldFile += of;
      root.oldVm += ov;
      let n = root;
      for (const i of columns) {
        const name = S[r[i]];
        let c = n.kids.get(name);
        if (!c) {
          c = { name, file: 0, vm: 0, oldFile: 0, oldVm: 0, kids: new Map() };
          n.kids.set(name, c);
        }
        c.file += f;
        c.vm += v;
        c.oldFile += of;
        c.oldVm += ov;
        n = c;
      }
    }
    const finish = (n, top) => {
      let kids = [...n.kids.values()].filter((c) => c.file || c.vm);
      if (!top && kids.length === 1 && (kids[0].name === "[None]" || kids[0].name === "[Unmapped]")) {
        kids = [];
      }
      if (kids.length === 1 && kids[0].name === n.name) {
        kids = [];
      }
      const out = { name: n.name, file: n.file, vm: n.vm };
      if (diff) {
        out.oldFile = n.oldFile;
        out.oldVm = n.oldVm;
      }
      if (kids.length) {
        out.children = kids.map((c) => finish(c, false));
      }
      return out;
    };
    return { sources: levels, diff, filtered: t.filtered, total: finish(root, true) };
  }

  /** Each symbol's mangled name, from a table that has them (not PE's). */
  function mangledFromTable(t) {
    const shown = t.columns.indexOf("symbols");
    const raw = t.columns.indexOf("rawsymbols");
    if (shown < 0 || raw < 0) {
      return;
    }
    const map = new Map();
    for (const r of t.rows) {
      const a = t.strings[r[shown]];
      const b = t.strings[r[raw]];
      if (a !== b && !b.startsWith("[") && !map.has(a)) {
        map.set(a, b);
      }
    }
    state.mangled = map;
  }

  /**
   * Sets the filter to `query` (a substring, or with the regex toggle a
   * regular expression; an invalid one leaves the last that compiled):
   * the report is then the rows of a level (see filterSource) whose name or
   * mangled name it matches, all that is in them, and what they are in, its
   * sizes summed again.
   */
  function setFilter(query, force) {
    if (query === state.query && !force) {
      return;
    }
    state.query = query;
    const q = query.trim();
    if (!q) {
      state.matcher = null;
      state.invalid = false;
    } else if (state.regex) {
      try {
        const re = new RegExp(q, "i");
        state.matcher = (s) => re.test(s);
        state.invalid = false;
      } catch {
        state.invalid = true;
      }
    } else {
      const lower = q.toLowerCase();
      state.matcher = (s) => s.toLowerCase().includes(lower);
      state.matcher.lower = lower;
      state.invalid = false;
    }
    applyFilter();
    state.path = state.path.filter((_, i) => rowAt(total(), state.path.slice(0, i + 1)));
    state.typing = true;
    render();
    state.typing = false;
  }

  function applyFilter() {
    state.closed.clear();
    const m = state.matcher;
    // Whether a symbol matches: its name, or its mangled name. (Its text in
    // lower case is kept, so that each letter typed doesn't make it again.)
    const matches = (row) => {
      const mangled = state.mangled.get(row.name);
      if (m.lower === undefined) {
        return m(row.name) || (mangled !== undefined && m(mangled));
      }
      if (row.text === undefined || row.mangled !== mangled) {
        row.mangled = mangled;
        row.text = (mangled === undefined ? row.name : `${row.name}\n${mangled}`).toLowerCase();
      }
      return row.text.includes(m.lower);
    };
    // (A diff's: what happened to each symbol, as the chips choose.)
    const kinds = isDiffMessage() && state.kinds.size ? state.kinds : null;
    if ((!m && !kinds) || !state.message || state.message.kind !== "report") {
      state.filtered = null;
      return;
    }
    const source = filterSource();
    const level = source === "" ? -1 : report().sources.indexOf(source);
    // (`depth`: the row's level, -1 the total's. A row with nothing in it
    // stands for the levels below it too. `inside`: a row above matches.)
    const keep = (row, depth, inside) => {
      const asked = depth >= 0 && !inside && (level < 0 || depth === level || (depth < level && !row.children));
      const all = inside || !m || (asked && matches(row));
      if (!row.children) {
        return all && (!kinds || kinds.has(changeOf(row)[0])) ? row : null;
      }
      if (all && !kinds) {
        return row;
      }
      if (!all && depth === level && level >= 0) {
        return null;
      }
      const kids = row.children.map((c) => keep(c, depth + 1, all)).filter(Boolean);
      if (!kids.length) {
        return null;
      }
      const sum = (k) => kids.reduce((n, c) => n + (c[k] || 0), 0);
      // (`holds`: it is here for what is in it, so it is open at first.)
      const out = { name: row.name, file: sum("file"), vm: sum("vm"), children: kids, holds: true };
      if (isDiff()) {
        out.oldFile = sum("oldFile");
        out.oldVm = sum("oldVm");
      }
      return out;
    };
    const t = report().total;
    state.filtered = keep(t, -1, false) || { name: t.name, file: 0, vm: 0, children: [] };
  }

  // ------------------------------------------------------------- the card

  function card(row, path, e) {
    const tip = $("tip");
    const parent = rowAt(total(), path.slice(0, -1)) || total();
    tip.replaceChildren(
      el("div", { class: "tname" }, row.name),
      row.description ? el("div", { class: "tdesc" }, row.description) : null,
      state.mangled.get(row.name) ? el("div", { class: "tpath mono" }, state.mangled.get(row.name)) : null,
      el("div", { class: "tpath" }, path.slice(0, -1).join(" › ") || "TOTAL"),
      el(
        "table",
        {},
        el("tr", {}, el("td", {}, "File"), el("td", { class: "n" }, shown(row.file)), el("td", { class: "n muted" }, formatBytes(row.file) + " B")),
        el("tr", {}, el("td", {}, "Virtual"), el("td", { class: "n" }, shown(row.vm)), el("td", { class: "n muted" }, formatBytes(row.vm) + " B")),
        isDiff()
          ? null
          : el("tr", {}, el("td", {}, "Share"), el("td", { class: "n" }, percent(value(row), value(parent)) + " of parent"), el("td", { class: "n muted" }, percent(value(row), value(total())) + " of all"))
      ),
      row.children ? el("div", { class: "thint" }, `${row.children.length} inside · click to open`) : null,
      row.otherCount ? el("div", { class: "thint" }, `${row.otherCount} smaller rows together`) : null
    );
    tip.className = "show";
    const r = $("main").getBoundingClientRect();
    const x = Math.min(e.clientX - r.left + 14, r.width - tip.offsetWidth - 6);
    const y = Math.min(e.clientY - r.top + 14, r.height - tip.offsetHeight - 6);
    tip.style.left = Math.max(4, x) + "px";
    tip.style.top = Math.max(4, y) + "px";
  }

  function hideCard() {
    $("tip").className = "";
  }

  // --------------------------------------------------------------- treemap

  function zoomInto(path, from) {
    const row = rowAt(total(), path);
    if (!row || !row.children) {
      return;
    }
    // Grow the box to fill the map, then show what is inside.
    const map = $("map");
    if (from && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      const ghost = el("div", { class: "ghost" });
      Object.assign(ghost.style, { left: from.x + "px", top: from.y + "px", width: from.w + "px", height: from.h + "px", background: from.color });
      map.append(ghost);
      requestAnimationFrame(() => {
        Object.assign(ghost.style, { left: "0px", top: "0px", width: map.clientWidth + "px", height: map.clientHeight + "px", opacity: "0.6" });
      });
      setTimeout(() => go(path), 170);
    } else {
      go(path);
    }
  }

  /** What a chart of no change says: where there is some, if it's of the other size. */
  function noChange() {
    const kids = current().children || [];
    const elsewhere = [["file", "File", "in the file"], ["vm", "Virtual", "in memory"]].find(([domain]) => domain !== state.domain && kids.some((c) => c[domain]));
    if (!elsewhere || state.domain === "both") {
      return "No change here.";
    }
    const [domain, name, where] = elsewhere;
    const show = (e) => { e.preventDefault(); state.domain = domain; save(); render(); };
    return ["No change here of this size. ", el("a", { href: "#", onclick: show }, `Show ${name}`), `: what changed ${where}.`];
  }

  function renderTreemap() {
    const map = $("map");
    map.replaceChildren();
    const rect = { x: 0, y: 0, w: map.clientWidth, h: map.clientHeight };
    // (Every level below here, as deep as the boxes have room for.)
    const levels = Math.max(1, (report().sources || []).length - state.path.length);
    const boxes = layoutNested(current(), rect, state.domain, { levels, limit: 2000 });
    state.left = boxes.left;
    if (!boxes.length) {
      map.append(el("div", { class: "empty" }, isDiff() ? noChange() : "Nothing more to show here."));
      return;
    }
    const maxAbs = Math.max(1, ...boxes.map((b) => Math.abs(signed(b.row))));
    const top = state.path[0];
    const frag = document.createDocumentFragment();
    for (const b of boxes) {
      const c = b.row;
      const path = [...state.path, ...b.path];
      const color = isDiff() ? diffColor(signed(c), maxAbs) : colorFor(c.name, state.path.length + b.depth, top ?? b.path[0]);
      const box = el("div", {
        class: "box" + (c.children ? " zoomable" : "") + (b.header ? " parent" : "") + (b.depth ? " inner" : "") + (isDiff() ? diffClass(signed(c)) : ""),
        role: "treeitem",
        tabindex: b.depth ? "-1" : "0",
        "aria-label": `${c.name}, ${shown(signed(c))}`,
      });
      Object.assign(box.style, {
        left: b.x + "px",
        top: b.y + "px",
        width: Math.max(0, b.w - 1) + "px",
        height: Math.max(0, b.h - 1) + "px",
        background: color,
      });
      if (b.w > 40 && b.h > 16) {
        box.append(el("span", { class: "label" }, c.name));
        // (A header's size is beside its name: only if there is room for both.)
        if (b.header ? b.w > 70 + 7 * c.name.length : b.h > 30) {
          box.append(el("span", { class: "size" }, shown(signed(c))));
        }
      }
      box.addEventListener("mousemove", (e) => { e.stopPropagation(); card(c, path, e); });
      box.addEventListener("mouseleave", hideCard);
      box.addEventListener("click", (e) => {
        e.stopPropagation();
        zoomInto(path, { x: b.x, y: b.y, w: b.w, h: b.h, color });
      });
      box.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          zoomInto(path, { x: b.x, y: b.y, w: b.w, h: b.h, color });
        }
      });
      frag.append(box);
    }
    map.append(frag);
  }

  // -------------------------------------------------------------- sunburst

  function renderSunburst() {
    const map = $("map");
    map.replaceChildren();
    const w = map.clientWidth;
    const h = map.clientHeight;
    const arcs = sunburst(current(), state.domain, 4, 0.006);
    // As many rings as the tree has below here (up to 4), so none is empty.
    const levels = Math.max(1, ...arcs.map((a) => a.depth + 1));
    const radius = Math.max(40, Math.min(w, h) / 2 - 8);
    const hole = radius * (levels > 2 ? 0.22 : 0.3);
    const ring = (radius - hole) / levels;
    const cx = w / 2;
    const cy = h / 2;
    const maxAbs = Math.max(1, ...arcs.map((a) => Math.abs(signed(a.row))));
    const root = svgEl("svg", { width: w, height: h, class: "sun", role: "tree" });
    const center = svgEl("circle", { cx, cy, r: hole - 2, class: "center", onclick: () => state.path.length && go(state.path.slice(0, -1)) });
    root.append(center);
    const cur = current();
    root.append(
      svgEl("text", { x: cx, y: cy - 4, class: "ctitle", "text-anchor": "middle" }, cur.name.length > 18 ? cur.name.slice(0, 17) + "…" : cur.name),
      svgEl("text", { x: cx, y: cy + 14, class: "csize", "text-anchor": "middle" }, shown(signed(cur)))
    );
    const top = state.path[0];
    for (const a of arcs) {
      const path = [...state.path, ...a.path];
      const fill = isDiff() ? diffColor(signed(a.row), maxAbs) : colorFor(a.row.name, state.path.length + a.depth, top ?? a.path[0]);
      const p = svgEl("path", {
        d: arcPath(cx, cy, hole + a.depth * ring, hole + (a.depth + 1) * ring - 1, a.start, a.end),
        fill,
        class: "arc" + (a.row.children ? " zoomable" : ""),
        onmousemove: (e) => card(a.row, path, e),
        onmouseleave: hideCard,
        onclick: () => a.row.children && go(path),
      });
      root.append(p);
    }
    map.append(root);
  }

  // ----------------------------------------------------------------- table

  /** Where a row's symbol is, if it is one: null if that isn't known. */
  function addressOf(row, depth) {
    return (state.addresses && isSymbolLevel(report().sources, depth) && state.addresses.get(row.name)) || null;
  }

  /** Asks where the symbols are, if the column is shown and they aren't here yet. */
  function wantAddresses() {
    if (state.showAddresses && !state.addresses && !summed()) {
      state.addresses = new Map();
      post({ command: "addresses" });
    }
  }

  /** The addresses there are, each name's with its place in their order (as a number: they needn't fit in one). */
  function addressesFrom(names) {
    return new Map(names.map((n, i) => [n.name, { list: n.addresses, at: i }]));
  }

  // Each row's children as sorted last.
  const inOrder = new WeakMap();

  function sortedChildren(row) {
    const kids = row.children || [];
    const { key, desc } = state.sort;
    const as = `${key} ${desc} ${key === "size" ? state.domain : key === "address" ? (state.addresses || {}).size : ""}`;
    const had = inOrder.get(row);
    if (had && had.as === as) {
      return had.kids;
    }
    // (Those without an address last, either way.)
    const where = (c) => {
      const a = state.addresses && state.addresses.get(c.name);
      return a ? a.at : desc ? -1 : Number.MAX_SAFE_INTEGER;
    };
    const by = { name: (c) => c.name, address: where, size: value, file: (c) => c.file, vm: (c) => c.vm }[key];
    const sorted = sortBy(kids, by, desc);
    inOrder.set(row, { as, kids: sorted });
    return sorted;
  }

  /**
   * What a symbol row at `path` is, by the section it is in: "code",
   * "data", or (no section level) "any".
   */
  function sectionKind(path) {
    const sources = report().sources || [];
    const i = sources.findIndex((s) => s === "sections" || s === "segments" || s === "groups");
    if (i < 0 || i >= path.length) {
      return "any";
    }
    return /^(\.text|\.init|\.fini|\.plt|__text|__stubs|__stub_helper|Code|PAGE|INIT|\.orpc)/i.test(path[i]) ? "code" : "data";
  }

  // What hexcavator says the file supports (its tools; nothing if it couldn't
  // say).
  const can = (tool) => {
    const tools = state.message.tools;
    return Array.isArray(tools) && tools.includes(tool);
  };

  /** Whether the report is of several files, summed: a row doesn't say which of them has it. */
  const summed = () => !!((state.message.more || []).length || (state.message.moreBases || []).length);

  /**
   * How a row can be opened: "code" (disassembled), "data" (its bytes
   * and value), "any" (hexcavator decides), or null (not a symbol, or nothing
   * opens it here).
   */
  function openKind(row, path) {
    if (!vscode || isDiff() || summed() || !isSymbolName(row.name) || !isSymbolLevel(report().sources, path.length - 1)) {
      return null;
    }
    const kind = sectionKind(path);
    const code = can("disassemble");
    if (kind === "code") {
      return code ? "code" : null;
    }
    if (kind === "data") {
      return can("data") ? "data" : null;
    }
    return code ? (can("data") ? "any" : "code") : null;
  }

  /** Whether a row is a symbol of two builds compared: it before and after is what opens. */
  const isCompared = (row, path) => !!vscode && isDiff() && !summed() && isSymbolName(row.name) && isSymbolLevel(report().sources, path.length - 1);

  /**
   * What a row that is a part of the binary asks: that part, or, nested in a
   * section or group (or an object's or library's sections), its share.
   */
  function partQuestion(row, path, kind) {
    const isPlace = (k) => k === "section" || k === "group";
    const above = path.slice(0, -1).map((name, i) => ({ name, kind: PART_KINDS[report().sources[i]] })).reverse();
    const other = above.find((a) => a.kind && isPlace(a.kind) !== isPlace(kind) && isSymbolName(a.name) && !/^\[/.test(a.name));
    const both = isDiff() || undefined;
    if (!other) {
      return { part: row.name, kind, both };
    }
    return isPlace(kind)
      ? { part: other.name, kind: other.kind, within: row.name, withinKind: kind, both }
      : { part: row.name, kind, within: other.name, withinKind: other.kind, both };
  }

  /** Opens a row's symbol: its code or its data; or, of a diff's, what differs of it; or the part it is. */
  function openRow(row, path) {
    if (isCompared(row, path)) {
      post({ command: "beforeAfter", name: row.name });
      return;
    }
    const kind = openKind(row, path);
    const part = partKind(row, path);
    if (kind) {
      post({ command: "inspect", name: row.name, hint: kind });
    } else if (part) {
      post({ command: "ask", ...partQuestion(row, path, part) });
    }
  }

  /** What the rows of a source are, to `ask` about: a section, group, object, or library. */
  const PART_KINDS = { sections: "section", groups: "group", compileunits: "object", libraries: "library" };

  /** What part of the binary a row is, if it is one with a page of its own ("[...]" isn't, nor all of a Rust crate's objects, "shop-*.rcgu.o"). */
  function partKind(row, path) {
    const source = (report().sources || [])[path.length - 1];
    return vscode && !summed() && can("part") && isSymbolName(row.name) && !/^\[|-\*\.\w+(\.o)?$/.test(row.name) ? PART_KINDS[source] || null : null;
  }

  /** The button that opens a row's symbol (in its own column), or the page of the part it is. */
  function openButton(row, path) {
    const kind = isCompared(row, path) ? "compared" : openKind(row, path);
    const part = kind ? null : partKind(row, path);
    if (part) {
      const question = partQuestion(row, path, part);
      const whole = { section: "What this section holds", group: "What this group holds", object: "This object's symbols, and how it was built", library: "This library's objects and symbols" }[part];
      const about = (question.within ? `Only what of ${question.part} is in ${question.within}` : whole) + (question.both ? ", before and after" : "");
      return el("button", { class: "act", title: `${about} (D)`, "aria-label": `${about}: ${row.name}`, onclick: (e) => { e.stopPropagation(); openRow(row, path); } }, "▤");
    }
    if (!kind) {
      return null;
    }
    const what = { code: ["⟨/⟩", "Disassemble"], data: ["▦", "View data"], any: ["↗", "Open (code or data)"], compared: ["⇄", "Before and after"] }[kind];
    return el(
      "button",
      {
        class: "act",
        title: `${what[1]} (D)`,
        "aria-label": `${what[1]} ${row.name}`,
        onclick: (e) => {
          e.stopPropagation();
          openRow(row, path);
        },
      },
      what[0]
    );
  }

  /** VS Code's context menu for a row: what its commands need. */
  function rowContext(row, path) {
    const kind = openKind(row, path);
    // (A diff's symbol: its own menu, which compares its code in each build;
    // what opens one build's doesn't apply.)
    const diffSymbol = isCompared(row, path);
    return JSON.stringify({
      webviewSection: diffSymbol ? "diffSymbol" : kind ? "symbol" : "row",
      symbolKind: diffSymbol ? sectionKind(path) : kind || "none",
      canQuery: can("why") && !isDiff(),
      canData: can("data") && !isDiff(),
      canCompare: diffSymbol,
      // (A diff's: the base, and what happened to it: a function in both
      // builds has its code compared.)
      symbolChange: isDiff() ? changeOf(row)[0] : "none",
      base: isDiff() ? state.message.base : undefined,
      file: state.message.file,
      name: row.name,
      path,
      preventDefaultContextMenuItems: true,
    });
  }

  // ------------------------------------------------------------------ tree

  // A tree of the rows below the current one, as Windows draws one: each
  // row with its twisty and guide lines, and its rollups (its sizes, share
  // of its parent and of the whole, and how many rows are inside).
  const treeKey = (path) => path.join("\u0000");

  /** A row of the tree: its report row, the tree row it is in, and how deep. */
  class TreeRow {
    constructor(row, up, depth, last) {
      this.row = row;
      this.up = up;
      this.depth = depth;
      this.last = last;
    }
    // (Made when asked for: a tree may have a million rows.)
    get path() {
      const out = [];
      for (let r = this; r; r = r.up) {
        out.push(r.row.name);
      }
      return [...state.path, ...out.reverse()];
    }
    get lasts() {
      const out = [];
      for (let r = this; r; r = r.up) {
        out.push(r.last);
      }
      return out.reverse();
    }
  }

  /**
   * The rows shown: each open row's children, depth first, in order (or
   * every row, with `every`).
   */
  function visibleRows(every) {
    const out = [];
    const walk = (row, up, depth, prefix) => {
      const kids = sortedChildren(row);
      for (let i = 0; i < kids.length; i++) {
        const c = kids[i];
        const r = new TreeRow(c, up, depth, i === kids.length - 1);
        out.push(r);
        if (c.children) {
          const key = prefix === null ? c.name : prefix + "\u0000" + c.name;
          // (Filtering opens every row that holds a match.)
          if (every || isOpen(key, c)) {
            walk(c, r, depth + 1, key);
          }
        }
      }
    };
    walk(current(), null, 0, state.path.length ? treeKey(state.path) : null);
    return out;
  }

  /** Which of the tree's rows is the one selected (-1: none shown). */
  function selectedIndex() {
    const s = state.treeSel;
    if (!s) {
      return -1;
    }
    const at = state.treeRows.findIndex((r) => r.row === s.row);
    // (Filtered, or a new report: a row of the same path.)
    const row = at < 0 ? rowAt(total(), s.path) : null;
    return row ? state.treeRows.findIndex((r) => r.row === row) : at;
  }

  /** Shows the row at `path` (from the top) in the tree: its ancestors open, it selected. */
  function revealInTree(path) {
    state.path = [];
    for (let k = 1; k < path.length; k++) {
      state.open.add(treeKey(path.slice(0, k)));
      state.closed.delete(treeKey(path.slice(0, k)));
    }
    state.treeSel = path.length ? { path, row: rowAt(total(), path) } : null;
    render();
    const i = selectedIndex();
    if (i >= 0) {
      state.list.move(i, false, "center");
    }
  }

  /**
   * What Ctrl+F looks in: every row of the tree below the current one,
   * those in closed rows too (going to one opens them).
   */
  function treeFinder() {
    let every = [];
    let of = null;
    return {
      start: (done) => {
        const now = `${state.sort.key} ${state.sort.desc} ${state.domain} ${treeKey(state.path)}`;
        if (!of || of[0] !== now || of[1] !== total()) {
          every = visibleRows(true);
          of = [now, total()];
        }
        done();
      },
      count: () => every.length,
      text: (i) => {
        const c = every[i].row;
        const mangled = state.mangled.get(c.name);
        const where = state.showAddresses && addressOf(c, state.path.length + every[i].depth);
        return [c.name, mangled, c.description, ...(where ? where.list : [])].filter(Boolean).join("\n");
      },
      go: (i) => {
        const shown = state.treeRows.findIndex((r) => r.row === every[i].row);
        if (shown >= 0) {
          state.list.move(shown, false, "center");
          return;
        }
        for (let r = every[i].up; r; r = r.up) {
          const k = treeKey(r.path);
          state.open.add(k);
          state.closed.delete(k);
        }
        state.treeSel = { path: every[i].path, row: every[i].row };
        renderTree();
        state.list.move(selectedIndex(), false, "center");
      },
    };
  }
  const finder = treeFinder();

  /**
   * Whether the tree's row `key` (`row`, the report's) is open: while
   * filtering, every row that holds a match is, but those closed since; else
   * those opened.
   */
  function isOpen(key, row) {
    return row.holds ? !state.closed.has(key) : state.open.has(key);
  }

  function toggle(path, open) {
    const k = treeKey(path);
    const row = rowAt(total(), path) || {};
    const now = open ?? !isOpen(k, row);
    if (row.holds) {
      if (now) {
        state.closed.delete(k);
      } else {
        state.closed.add(k);
      }
    } else if (now) {
      state.open.add(k);
    } else {
      state.open.delete(k);
    }
    renderTree();
  }

  /** Opens every row below the current one. */
  function expandAll() {
    const walk = (row, prefix) => {
      for (const c of row.children || []) {
        if (c.children) {
          const key = prefix === null ? c.name : prefix + "\u0000" + c.name;
          state.open.add(key);
          walk(c, key);
        }
      }
    };
    walk(current(), state.path.length ? treeKey(state.path) : null);
    renderTree();
  }

  function renderTree() {
    const map = $("map");
    const rows = visibleRows();
    state.treeRows = rows;
    let at = selectedIndex();
    if (at < 0) {
      at = rows.length ? 0 : -1;
      state.treeSel = rows.length ? { path: rows[0].path, row: rows[0].row } : null;
    }
    const old = map.querySelector(".treewrap");
    const top = old ? old.scrollTop : 0;
    const focused = !!old && old.contains(document.activeElement);
    const mangledHead = state.showMangled ? el("th", {}, "Mangled") : null;
    const addresses = state.showAddresses && !summed();
    // Sortable by name, or by either size (a diff's: its change, signed, so
    // that descending is growth first and ascending shrinkage first); a
    // click again reverses it.
    const head = (key, label, cls, about) =>
      sortHeading(
        state.sort,
        key,
        label,
        () => {
          state.sort = { key, desc: state.sort.key === key ? !state.sort.desc : key !== "name" && key !== "address" };
          save();
          renderTree();
        },
        { class: cls, title: about }
      );
    const change = isDiff() ? " (its change: ▾ growth first, ▴ shrinkage first)" : "";
    const table = el(
      "table",
      { class: "rows tree", role: "treegrid" },
      el(
        "thead",
        {},
        el(
          "tr",
          {},
          el("th", { class: "acts" }),
          head("name", "Name", "", "Sort by name"),
          mangledHead,
          addresses ? head("address", "Address", "address", `Sort by address: where each symbol is${isDiff() ? " in the new build" : ""}`) : null,
          head("file", "File", "n", "Sort by file size" + change),
          head("vm", "Virtual", "n", "Sort by virtual size" + change),
          el("th", { class: "share" }, isDiff() ? "" : "Of parent"),
          el("th", { class: "n" }, isDiff() ? "" : "Of all"),
          el("th", { class: "n" }, "Items")
        )
      ),
      el("tbody")
    );
    const wrap = el(
      "div",
      { class: "treewrap" },
      el(
        "div",
        { class: "tablebar" },
        el("span", {}, plural(rows.length, "row") + (state.filtered ? " match" : "")),
        el("span", { class: "spacer" }),
        vscode
          ? el(
              "label",
              { class: "check", title: "Show each symbol's mangled (decorated) name" },
              el("input", {
                type: "checkbox",
                checked: state.showMangled ? true : undefined,
                onchange: (e) => {
                  state.showMangled = e.target.checked;
                  save();
                  renderTree();
                },
              }),
              "Mangled names"
            )
          : null,
        vscode && !summed()
          ? el(
              "label",
              { class: "check addresses", title: "Show where each symbol is (sort by it for the order they are in)" },
              el("input", {
                type: "checkbox",
                checked: state.showAddresses ? true : undefined,
                onchange: (e) => {
                  state.showAddresses = e.target.checked;
                  if (!state.showAddresses && state.sort.key === "address") {
                    state.sort = { key: "size", desc: true };
                  }
                  save();
                  wantAddresses();
                  renderTree();
                },
              }),
              "Addresses"
            )
          : null,
        el("a", { href: "#", onclick: (e) => { e.preventDefault(); state.closed.clear(); expandAll(); } }, "Expand all"),
        el("a", { href: "#", onclick: (e) => { e.preventDefault(); state.open.clear(); for (const r of state.treeRows) { if (r.row.holds) { state.closed.add(treeKey(r.path)); } } renderTree(); } }, "Collapse all")
      ),
      table
    );
    map.replaceChildren(wrap);
    const whole = value(total());
    const keys = treeKeys({
      open: (i) => (rows[i].row.children ? isOpen(treeKey(rows[i].path), rows[i].row) : undefined),
      depth: (i) => rows[i].depth,
      toggle: (i) => toggle(rows[i].path),
    });
    state.list = new RowList(table, table.tBodies[0], {
      count: () => rows.length,
      row: (i) => treeRow(rows[i], whole),
      text: (i) => {
        const c = rows[i].row;
        const where = addressOf(c, state.path.length + rows[i].depth);
        return [c.name, state.showMangled ? state.mangled.get(c.name) || "" : null, addresses ? (where ? where.list.join(" ") : "") : null, c.file, c.vm].filter((x) => x !== null).join("\t");
      },
      scroller: wrap,
      select: (i) => (state.treeSel = { path: rows[i].path, row: rows[i].row }),
      key: (e, i, list) => {
        if ((e.key === "d" || e.key === "D") && i >= 0) {
          openRow(rows[i].row, rows[i].path);
          return true;
        }
        return keys(e, i, list);
      },
      find: finder,
    });
    state.list.put(at);
    state.list.paint();
    wrap.scrollTop = top;
    state.list.paint();
    if (focused) {
      table.focus({ preventScroll: true });
    }
  }

  /**
   * What happened to a diff's row, by its sizes before and after (in the
   * domain shown; either, where one is zero): added (nothing before),
   * removed (nothing after), grew, shrank, or the same. As [class, mark,
   * description].
   */
  function changeOf(c) {
    const before = (domainOf(c, state.domain) === "vm" ? c.oldVm : c.oldFile) || 0;
    const now = signed(c);
    const beforeAny = (c.oldVm || 0) + (c.oldFile || 0);
    const afterAny = (c.oldVm || 0) + (c.vm || 0) + (c.oldFile || 0) + (c.file || 0);
    if (beforeAny === 0 && afterAny > 0) {
      return ["added", "+", "Added: new in this build"];
    }
    if (beforeAny > 0 && afterAny === 0) {
      return ["removed", "\u2212", "Removed: gone from this build"];
    }
    if (now > 0) {
      return ["grew", "\u2197", `Grew by ${formatSize(now)} (from ${formatSize(before)})`];
    }
    if (now < 0) {
      return ["shrank", "\u2198", `Shrank by ${formatSize(-now)} (from ${formatSize(before)})`];
    }
    return ["same", "", "The same size"];
  }

  /** One row of the tree. */
  function treeRow(r, whole) {
    const c = r.row;
    const path = r.path;
    const lasts = r.lasts;
    const key = treeKey(path);
    const open = isOpen(key, c);
    const parentValue = value(r.up ? r.up.row : current());
    const share = parentValue ? (100 * value(c)) / parentValue : 0;
    // Guides: a line down through each ancestor level with rows below.
    const guides = lasts.slice(0, -1).map((last) => el("span", { class: "guide" + (last ? " none" : "") }));
    const elbow = el("span", { class: "guide elbow" + (lasts[lasts.length - 1] ? " last" : "") });
    const twisty = c.children
      ? el(
          "span",
          {
            class: "twisty",
            role: "button",
            "aria-label": open ? "Collapse" : "Expand",
            onclick: (e) => {
              e.stopPropagation();
              state.treeSel = { path, row: c };
              toggle(path);
            },
          },
          open ? "▾" : "▸"
        )
      : el("span", { class: "twisty leaf" });
    // A diff's row: what happened to it (added, removed, grew, shrank); else
    // its color.
    let swatch;
    if (isDiff()) {
      const [kind, mark, about] = changeOf(c);
      swatch = el("span", { class: "change " + kind, title: about, "aria-label": about }, mark);
    } else {
      swatch = el("span", { class: "swatch" });
      swatch.style.background = colorFor(c.name, path.length - 1, path[0]);
    }
    const act = openButton(c, path);
    const items = c.children ? `${c.children.length}` : c.otherCount ? plural(c.otherCount, "row") : "";
    const mangled = state.mangled.get(c.name);
    const tr = el(
      "tr",
      {
        class: isDiff() ? diffClass(signed(c)).trim() : "",
        role: "row",
        "aria-level": String(r.depth + 1),
        "aria-expanded": c.children ? String(open) : undefined,
        "data-key": key,
        "data-vscode-context": rowContext(c, path),
        ondblclick: () => c.children && toggle(path),
        onmousemove: (e) => card(c, path, e),
        onmouseleave: hideCard,
      },
      el("td", { class: "acts" }, act),
      el("td", { class: "tname" }, el("span", { class: "indent" }, guides, elbow), twisty, swatch, el("span", { class: "label", title: mangled ? `${c.name}\n${mangled}` : c.name }, c.name), c.description ? el("span", { class: "desc", title: c.description }, c.description) : null),
      state.showMangled ? el("td", { class: "mangled mono", title: mangled || "" }, mangled || "") : null,
      state.showAddresses && !summed() ? addressCell(addressOf(c, path.length - 1)) : null,
      el("td", { class: "n" + (isDiff() ? diffClass(c.file) : "") }, shown(c.file)),
      el("td", { class: "n" + (isDiff() ? diffClass(c.vm) : "") }, shown(c.vm)),
      el("td", { class: "share" }, isDiff() ? "" : bar(share), isDiff() ? "" : el("span", { class: "pct" }, percent(value(c), parentValue))),
      el("td", { class: "n muted" }, isDiff() ? "" : percent(value(c), whole)),
      el("td", { class: "n muted" }, items)
    );
    return tr;
  }

  /** A row's address (of several symbols of one name, the first, and how many more). */
  function addressCell(where) {
    const more = where && where.list.length > 1 ? ` + ${where.list.length - 1}` : "";
    return el("td", { class: "address mono", title: where ? where.list.join("\n") : "" }, where ? where.list[0] : "", more ? el("span", { class: "muted" }, more) : null);
  }

  function renderTable() {
    const details = $("details");
    const row = current();
    const kids = sortedChildren(row);
    const whole = value(row);
    const head = (key, label, cls) =>
      sortHeading(
        state.sort,
        key,
        label,
        () => {
          state.sort = { key, desc: state.sort.key === key ? !state.sort.desc : key !== "name" };
          save();
          renderTable();
        },
        { class: cls }
      );
    const draw = (c) => {
      const share = whole ? (100 * value(c)) / whole : 0;
      const name = c.children
        ? el("a", { href: "#", onclick: (e) => { e.preventDefault(); go([...state.path, c.name]); } }, c.name)
        : el("span", {}, c.name);
      // A function's code, or a datum's bytes, from a symbols level.
      const act = openButton(c, [...state.path, c.name]);
      const tr = el(
        "tr",
        {
          class: isDiff() ? diffClass(signed(c)).trim() : "",
          "data-vscode-context": rowContext(c, [...state.path, c.name]),
          ondblclick: () => c.children && go([...state.path, c.name]),
        },
        el("td", { class: "acts" }, act),
        el("td", { class: "name", title: c.name }, name, c.description ? el("span", { class: "desc", title: c.description }, c.description) : null),
        el("td", { class: "n" + (isDiff() ? diffClass(c.file) : "") }, shown(c.file)),
        el("td", { class: "n" + (isDiff() ? diffClass(c.vm) : "") }, shown(c.vm)),
        el("td", { class: "share" }, isDiff() ? "" : bar(share), isDiff() ? "" : el("span", { class: "pct" }, percent(value(c), whole)))
      );
      return tr;
    };
    const table = el(
      "table",
      { class: "rows below" },
      el("thead", {}, el("tr", {}, el("th", { class: "acts" }), head("name", "Name"), head("file", "File", "n"), head("vm", "Virtual", "n"), head("size", isDiff() ? "" : "Share", "share"))),
      el("tbody")
    );
    details.replaceChildren(
      el(
        "div",
        { class: "tablebar" },
        el("span", {}, plural(kids.length, "row")),
        el("span", { class: "spacer" }),
        vscode ? el("a", { href: "#", onclick: (e) => { e.preventDefault(); post({ command: "copy", text: markdown(row, kids) }); } }, "Copy as Markdown") : null
      ),
      table
    );
    details.scrollTop = 0;
    state.list = new RowList(table, table.tBodies[0], {
      count: () => kids.length,
      row: (i) => draw(kids[i]),
      text: (i) => [kids[i].name, kids[i].file, kids[i].vm].join("\t"),
      whole: kids.length <= 200,
      scroller: details,
      select: (i) => (state.selected = i),
      open: (i) => kids[i].children && go([...state.path, kids[i].name]),
      key: (e, i) => {
        if ((e.key === "d" || e.key === "D") && i >= 0) {
          openRow(kids[i], [...state.path, kids[i].name]);
          return true;
        }
        return false;
      },
    });
    if (state.selected >= 0 && state.selected < kids.length) {
      state.list.put(state.selected);
    }
  }

  // (Styles set through the DOM, which the page's security policy allows.)
  function bar(share) {
    const b = el("span", { class: "bar" });
    b.style.width = Math.min(100, share).toFixed(1) + "px";
    return b;
  }

  function markdown(row, kids) {
    const lines = [`| ${row.name} | File | Virtual |`, "|---|--:|--:|"];
    for (const c of kids) {
      lines.push(`| ${c.name.replace(/[\\|]/g, "\\$&")} | ${shown(c.file)} | ${shown(c.vm)} |`);
    }
    return lines.join("\n");
  }

  // -------------------------------------------------------------- findings

  /** A link to the page that answers `question` (lib/hexcavator.js's asked). */
  const asks = (question, text, title) =>
    vscode
      ? el("a", { href: "#", class: "sym", title: title || (question.inlinee ? "Where each copy of it is" : "All that is known of it"), onclick: (e) => { e.preventDefault(); e.stopPropagation(); post({ command: "ask", ...question }); } }, text)
      : text;

  /**
   * What wastes space in a file of Java's or Android's bytecode, and in the
   * archive it ships in: a card for each kind. (hexcavator recommend's say
   * the same of them.)
   */
  function renderPackaging(f, file) {
    const about = (n, estimate) => `${estimate ? "about " : ""}${formatSize(n)}`;
    // (One file may be in several: the largest kind is recoverable for sure.)
    const largest = f.packaging.reduce((n, g) => Math.max(n, g.wastedFile), 0);
    $("header").replaceChildren(
      el("div", { class: "title" }, el("span", { class: "name" }, baseName(file)), el("span", { class: "path", title: file }, file)),
      el("div", { class: "chips" }, el("span", { class: "chip" + (largest ? " grows" : "") }, el("b", {}, "Largest "), formatSize(largest)))
    );
    $("toolbar").replaceChildren(el("span", { class: "here" }, "Size Reduction Opportunities"), el("span", { class: "level" }, "what could be smaller, how, and by how much"));
    const main = $("main");
    if (main) {
      main.remove();
    }
    const details = $("details");
    details.className = "findings";
    details.replaceChildren(...(f.notes || []).map((note) => el("p", { class: "none" }, note)));
    if (!f.packaging.length) {
      details.append(el("p", { class: "none" }, "Nothing in it is there twice, uncompressed, or for debugging."));
    }
    for (const g of f.packaging) {
      const columns = [{ label: "Bytes", numeric: true }, { label: "Copies", numeric: true }, { label: "Name" }, { label: "Of it" }];
      const rows = g.items.map((i) => {
        const paths = i.paths.length > 1 ? i.paths : [];
        return [
          { text: about(i.wastedFile, i.isEstimate), sort: i.wastedFile },
          i.paths.length,
          i.name,
          [i.detail, ...paths].join("; "),
        ];
      });
      const advice = g.advice.charAt(0).toUpperCase() + g.advice.slice(1);
      details.append(
        el(
          "details",
          { class: "card" },
          el("summary", {}, el("h2", {}, g.title), el("span", { class: "chip" }, g.wastedFile ? about(g.wastedFile, g.isEstimate) : g.count.toLocaleString())),
          el("p", {}, `${advice}.`),
          sortableTable(columns, rows, { sort: { col: 0, desc: true } })
        )
      );
    }
  }

  function renderFindings() {
    const f = state.message.findings;
    if (f.packaging) {
      renderPackaging(f, state.message.file || "");
      return;
    }
    const file = state.message.file || "";
    // Build changes (hexcavator recommend): each measured, an estimate of the bytes
    // the change would save. (Not its duplicated variables: Duplicate data,
    // below, lists them.)
    const all = state.message.recommendations;
    const recs = all && Object.assign({}, all, { recommendations: (all.recommendations || []).filter((r) => r.kind !== "duplicates") });
    if (recs) {
      recs.saving = recs.recommendations.reduce((n, r) => n + (r.saving || 0), 0);
    }
    // Wasteful virtuals: COM classes' (their virtual functions are
    // interfaces others call) only when asked for; the findings come with
    // them (--com), each marked.
    const v = f.wastefulVirtuals;
    const com = !!state.includeCom;
    const virtuals = {
      items: v.items.filter((i) => com || !i.com),
      count: com ? v.count : v.count - (v.comCount || 0),
      wasted: com ? v.wasted : v.wasted - (v.comWasted || 0),
    };
    const wasted = f.duplicateData.wastedFile + virtuals.wasted + ((recs && recs.saving) || 0);
    $("header").replaceChildren(
      el("div", { class: "title" }, el("span", { class: "name" }, baseName(file)), el("span", { class: "path", title: file }, file)),
      el("div", { class: "chips" }, el("span", { class: "chip" + (wasted ? " grows" : "") }, el("b", {}, "Recoverable "), formatSize(wasted)))
    );
    $("toolbar").replaceChildren(el("span", { class: "here" }, "Size Reduction Opportunities"), el("span", { class: "level" }, "what could be smaller, how, and by how much"));
    const main = $("main");
    if (main) {
      main.remove();
    }
    const details = $("details");
    details.className = "findings";
    details.replaceChildren();
    // Each kind of finding: a card, closed at first, with a sortable table.
    const size = (n) => ({ text: formatSize(n), sort: n });
    // (The first `numeric` columns are numbers: all but the last, unless said.)
    // (Without debug information, a kind may not be recorded: not found
    // isn't none.)
    const families = f.dotnet ? "Generic families" : "Template families";
    const unknown = new Set([["Duplicate data", f.duplicateData], [families, f.templateFamilies], ["Wasteful virtuals", f.wastefulVirtuals]].filter((k) => k[1].known === false).map((k) => k[0]));
    for (const note of f.notes || []) {
      details.append(el("p", { class: "none" }, note));
    }
    const section = (title, summary, wasted, head, rows, numeric = head.length - 1, open = false) => {
      const columns = head.map((h, i) => ({ label: h, numeric: i < numeric }));
      const table = rows.length ? sortableTable(columns, rows, { sort: { col: 0, desc: true } }) : el("p", { class: "none" }, unknown.has(title) ? "Not known: nothing read of the build records them." : "None found.");
      details.append(
        el(
          "details",
          { class: "card" + (rows.length ? "" : " empty"), open },
          el("summary", {}, el("h2", {}, title), el("span", { class: "chip" }, wasted)),
          el("p", {}, summary),
          table
        )
      );
    };
    if (recs) {
      // (The link's options as recorded, a PDB's, or else as the image
      // shows them; in its toolchain's terms.)
      const linked = [];
      const l = recs.link || recs.judged;
      if (l) {
        const [ref, icf] = recs.toolchain === "msvc" ? ["/OPT:REF", "/OPT:ICF"] : recs.toolchain === "apple" ? ["-dead_strip", "ICF"] : ["--gc-sections", "--icf"];
        linked.push(`${ref} ${l.optRef ? "on" : "off"}`, `${icf} ${l.optIcf ? "on" : "off"}${recs.link ? "" : " (as the image shows it)"}`);
      }
      section(
        "Build changes",
        `Changes to how it's built that would make it smaller, each measured on this build: the saving is the bytes it would no longer hold.${linked.length ? ` (Linked with ${linked.join(", ")}.)` : ""}`,
        `save ${formatSize(recs.saving || 0)}`,
        ["Saving", "Change", "For example"],
        (recs.recommendations || []).map((r) => {
          const examples = r.examples || [];
          const text = examples.map((e) => `${e.name} (${formatSize(e.size)})`).join("; ");
          // (The largest few here; all of them on a page of their own.)
          const first = examples.slice(0, 5);
          const node = () =>
            el(
              "span",
              {},
              first.map((e, i) => [i ? "; " : "", exampleLinks(r.kind, e.name).map((p) => (p.link ? asks(p.link, p.text) : p.text)), ` (${formatSize(e.size)})`]),
              examples.length > first.length ? [" ", asks({ changes: true }, `and ${(examples.length - first.length).toLocaleString()} more…`, "All that each change would remove or shrink")] : null
            );
          return [size(r.saving), r.advice, { text, sort: text, node }];
        }),
        1
      );
    } else if (state.message.recommendationsError) {
      section("Build changes", state.message.recommendationsError, "", ["Saving", "Change", "For example"], []);
    }
    const d = f.duplicateData;
    section(
      "Duplicate data",
      `${plural(d.count, "variable")} copied into several compilands. A file-scope static or non-extern const in a header gets a copy in every compiland that includes it: make it inline constexpr, or extern with one definition.`,
      `${formatSize(d.wastedFile)} wasted`,
      ["Wasted", "Size", "Copies", "Variable"],
      d.items.map((i) => [
        size(Math.max(i.wastedFile, i.wastedVm)),
        size(Math.max(i.file, i.vm)),
        { text: String(i.copyCount), sort: i.copyCount, node: () => asks({ copiesOf: i.name }, String(i.copyCount), "Each copy, and the object it is in") },
        hexcSymbolCell(file, i.name, "data"),
      ])
    );
    const comToggle = v.comCount
      ? el(
          "label",
          { class: "toggle" },
          el("input", {
            type: "checkbox",
            checked: com,
            onchange: (e) => {
              state.includeCom = e.target.checked;
              state.virtualsOpen = true;
              renderFindings();
            },
          }),
          ` Include ${v.comCount} COM classes (${formatSize(v.comWasted)}): their virtual functions are interfaces that other code calls`
        )
      : null;
    section(
      "Wasteful virtuals",
      [`${plural(virtuals.count, "class", "classes")} with virtual functions that needn't be virtual: each costs a vtable slot in every class that derives from it. `, comToggle],
      `${formatSize(virtuals.wasted)} of vtable slots`,
      ["Wasted", "Per slot", "Class and functions"],
      virtuals.items.map((i) => {
        const functions = [...i.pureWithOneOverride.map((n) => [n, "pure, one override"]), ...i.neverOverridden.map((n) => [n, "never overridden"])];
        const com = i.com ? " (COM)" : "";
        const text = `${i.class}${com}: ${functions.map(([n, why]) => `${n} (${why})`).join("; ")}`;
        const layout = () => (vscode ? el("a", { href: "#", class: "sym", title: `The layout of ${i.class}`, onclick: (e) => { e.preventDefault(); post({ command: "layout", name: i.class }); } }, i.class) : i.class);
        const node = () => el("span", {}, layout(), `${com}: `, functions.map(([n, why], k) => [k ? "; " : "", asks({ about: `${i.class}::${n}` }, n), ` (${why})`]));
        return [size(i.wasted), size(i.perSlot), { text, sort: text, node }];
      }),
      2,
      !!state.virtualsOpen
    );
    state.virtualsOpen = false;
    // Exception handling (hexcavator recommend's): what it costs each function,
    // and the cleanups nothing a function calls can throw through.
    const eh = all && all.exceptions;
    if (eh) {
      const needless = (eh.functions || []).filter((x) => x.needless);
      section(
        "Exception handling",
        `What each function's exception handling costs: ${
          all.toolchain === "wasm"
            ? `the instructions that say what it catches (${formatSize(eh.unwindSize)} in all), and its cleanups' and handlers' code (${formatSize(eh.handlerSize)})`
            : `its unwind information (${formatSize(eh.unwindSize)} in all), and its cleanups' and handlers' data (${formatSize(eh.handlerSize)})`
        }.${
          needless.length ? ` ${needless.length} carry cleanups though nothing they call can throw: noexcept on what they call would remove them.` : ""
        }`,
        `${formatSize(eh.unwindSize + eh.handlerSize)} in all`,
        ["Size", all.toolchain === "wasm" ? "Catching" : "Unwind", "Handlers", "Function"],
        (eh.functions || []).map((x) => [
          size(x.unwindSize + x.handlerSize),
          size(x.unwindSize),
          size(x.handlerSize),
          x.needless
            ? { text: `${x.name} (cleanups nothing can throw through)`, sort: x.name, node: () => el("span", {}, hexcSymbolLink(file, x.name, "code"), " (cleanups nothing can throw through)") }
            : hexcSymbolCell(file, x.name, "code"),
        ]),
        3
      );
    }
    const t = f.templateFamilies;
    // (Of .NET's, the table of templates has the methods, their overloads
    // together: not the types' data, `[method table] ...`.)
    const instances = (family) => (f.dotnet ? family.split("(")[0] : family);
    const familyLink = (family) => (f.dotnet && family.startsWith("[") ? family : asks({ template: instances(family) }, family, "Its instances"));
    section(
      families,
      f.dotnet
        ? `${plural(t.count, "generic")} with several instances. Those over classes share one instance's code: each value type has its own. Nearly identical instances can share a method that isn't generic.`
        : `${plural(t.count, "template")} instantiated several times. Nearly identical instances can share a type-independent base or helper.`,
      `${formatSize(t.size)} in all`,
      ["Size", "Instances", "Similar", "Template"],
      t.items.map((i) => [
        size(Math.max(i.file, i.vm)),
        i.instanceCount,
        i.similarity == null ? { text: "-", sort: "" } : { text: Math.round(i.similarity * 100) + "%", sort: i.similarity },
        // Its instances; and two of them side by side: what tells them apart.
        (i.functions || []).length >= 2
          ? {
              text: i.family,
              node: el(
                "span",
                {},
                familyLink(i.family),
                " ",
                el("a", { href: "#", title: "Compare two instances' code, side by side", onclick: (e) => { e.preventDefault(); post({ command: "compareInstances", names: i.functions }); } }, "compare…")
              ),
            }
          : { text: i.family, node: () => familyLink(i.family) },
      ])
    );
  }

  // ------------------------------------------------------------------ main

  function render() {
    if (!state.message) {
      return;
    }
    if (state.message.kind === "findings") {
      renderFindings();
      return;
    }
    hideCard();
    renderHeader();
    renderToolbar();
    const tree = state.mode === "tree";
    document.body.classList.toggle("treemode", tree);
    if (state.mode === "sunburst") {
      renderSunburst();
    } else if (tree) {
      renderTree();
    } else {
      renderTreemap();
    }
    if (tree) {
      $("details").replaceChildren();
    } else {
      renderTable();
    }
    $("legend").replaceChildren(
      isDiff() && tree
        ? el(
            "span",
            { class: "changes" },
            el("b", { class: "change added" }, "+"),
            "added ",
            el("b", { class: "change removed" }, "−"),
            "removed ",
            el("b", { class: "change grew" }, "↗"),
            "grew ",
            el("b", { class: "change shrank" }, "↘"),
            "shrank · click File or Virtual to sort by the change, again to reverse"
          )
        : isDiff()
        ? el("span", {}, el("i", { class: "sw grows" }), "grew ", el("i", { class: "sw shrinks" }), "shrank · stronger color, larger change")
        : el("span", {}, tree ? "Arrows move, open, and close · Enter toggles · / filters · right-click a symbol for more" : `Click a box to open it · Backspace goes back · / filters${state.mode === "treemap" && state.left ? ` · ${state.left.toLocaleString()} too small to draw are in the table below` : ""}`)
    );
  }

  document.addEventListener("keydown", (e) => {
    // (The rows' keys are the list's: list.js.)
    if (e.defaultPrevented || !state.message || state.message.kind !== "report") {
      return;
    }
    const typing = e.target && (e.target.tagName === "INPUT" || e.target.tagName === "SELECT");
    if (e.key === "/" && !typing) {
      e.preventDefault();
      $("search").focus();
    } else if ((e.key === "Backspace" || (e.altKey && e.key === "ArrowLeft")) && !typing && state.path.length) {
      e.preventDefault();
      go(state.path.slice(0, -1));
    }
  });

  window.addEventListener("message", (e) => {
    const m = e.data;
    if (!m || !m.kind) {
      return;
    }
    if (options.panel.message(m)) {
      return;
    }
    if (m.kind === "failed") {
      // (A grouping this file lacks, say: the report shown stays.)
      if (!state.message) {
        $("header").replaceChildren(el("div", { class: "title" }, el("span", { class: "name" }, m.message === "Cancelled" ? "Cancelled" : "hexcavator failed")), el("div", { class: "path" }, m.message || ""));
      } else if (state.message.kind === "report") {
        state.problem = m.message;
        renderProblem();
      }
      return;
    }
    if (m.kind === "names") {
      state.mangled = new Map((m.names || []).map((n) => [n.name, n.mangled]));
      if (state.message && state.message.kind === "report") {
        applyFilter();
        render();
      }
      return;
    }
    if (m.kind === "addresses") {
      state.addresses = addressesFrom(m.names || []);
      if (m.problem) {
        state.problem = `No addresses: ${m.problem}`;
      }
      if (state.message && state.message.kind === "report") {
        render();
        renderProblem();
      }
      return;
    }
    if (m.kind === "goto") {
      if (state.message && state.message.kind === "report" && Array.isArray(m.at)) {
        goTo(m.at);
      }
      return;
    }
    // A refresh keeps the place, where it still exists.
    const keep = state.message && m.refresh && state.message.file === m.file ? state.path : [];
    // Every label of every symbol at once (hexcavator size --table): the report
    // is made here, by the grouping chosen, and made again when it changes.
    if (m.kind === "report" && m.table) {
      m.report = fromTable(m.table, m.levels || []);
      mangledFromTable(m.table);
    }
    state.message = m;
    state.problem = m.problem || null;
    applyFilter();
    state.path = m.kind === "report" && rowAt(total(), keep) ? keep : [];
    state.selected = -1;
    render();
    if (m.kind === "report") {
      // (By names that may be others now, or in a build made again.)
      state.addresses = null;
      wantAddresses();
      options.panel.renewed();
      renderProblem();
      if (Array.isArray(m.at)) {
        goTo(m.at);
      }
    }
  });
  let pending = 0;
  window.addEventListener("resize", () => {
    cancelAnimationFrame(pending);
    pending = requestAnimationFrame(() => render());
  });
})();
