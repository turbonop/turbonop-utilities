// The Dependencies page: what a binary loads (hexcavator deps -json). First
// whether it loads, and what's wrong (each problem opens to its library).
// Then three views: the tree (each library it names, where its platform's
// loader would find it, and what that loads: each library's own once, later
// a pointer to it); the libraries, each once, with what its file says of it;
// and the process, what it gets and needs by all its modules' marks. The
// selected library's imports are below, beside what it exports, and who uses
// each.
"use strict";

(function () {
  const vscode = typeof acquireVsCodeApi === "function" ? acquireVsCodeApi() : null;
  window.__hexcVscode = vscode;
  const post = (m) => vscode && vscode.postMessage(m);
  const $ = (id) => document.getElementById(id);

  const state = {
    file: null,
    graph: null,
    system: false,
    // "tree", "libraries", or "process".
    view: "tree",
    query: "",
    // The module whose details are shown, and the libraries' exports asked
    // for so far (null: not come yet), by module.
    module: null,
    exports: new Map(),
    asking: null,
    // Open rows' keys (paths of edge indexes), the selected row's.
    open: new Set(),
    closed: new Set(),
    selected: null,
    // The rows the tree shows, and the list that draws them.
    rows: [],
    list: null,
    error: null,
  };
  const saved = vscode && vscode.getState();
  if (saved) {
    state.system = !!saved.system;
    state.view = ["libraries", "process"].includes(saved.view) ? saved.view : "tree";
  }
  const save = () => vscode && vscode.setState({ system: state.system, view: state.view });
  // (What a module's file says of it is read when the libraries are shown.)
  const question = (command) => ({ command, system: state.system, facts: state.view === "libraries" });

  const isApiSet = (name) => /^(api|ext)-/i.test(name);
  const KIND = {
    "delay-load": "delay-load",
    forwarder: "forwarder",
    interpreter: "interpreter",
    "weak-dylib": "weak",
    "reexport-dylib": "re-export",
    "lazy-dylib": "lazy",
    "upward-dylib": "upward",
    assembly: "assembly",
    "optional-assembly": "optional assembly",
    "delay-forwarder": "forwarder, delay-loaded",
    preload: "preloaded",
    filter: "filter for",
    auxiliary: "auxiliary filter for",
    audit: "audit",
  };
  const NEED = {
    root: { text: "the file", title: "the file asked about" },
    required: { text: "to load", title: "the program doesn't load without it" },
    optional: { text: "optional", title: "loaded with the program, which would do without it" },
    later: { text: "later", title: "loaded when something first uses it (delay-loaded, lazy)" },
  };

  /** How a module's status reads. */
  function where(m) {
    switch (m.status) {
      case "found":
        return { text: m.path, how: m.how, bad: false };
      case "missing":
        return { text: "not found", bad: true };
      case "wrong-architecture":
        return { text: `wrong architecture: ${m.path} is ${m.detail && m.detail.arch}`, bad: true };
      case "unreadable":
        return { text: `unreadable: ${m.detail && m.detail.why}`, bad: true };
      case "api-set":
        return m.detail && m.detail.known ? { text: "API set with no host on this system", bad: true } : { text: "API set (no schema to resolve it)", bad: false };
      case "api-set-host-missing":
        return { text: `API set: its host, ${m.detail && m.detail.host}, not found`, bad: true };
      case "shared-cache":
        return { text: "in the dyld shared cache", bad: false };
      case "unsearched":
        return { text: "a system library: not searched (no system root for it on this machine)", bad: false };
      case "assembly":
        return m.path ? { text: m.path, how: "side-by-side assembly", bad: false } : { text: "side-by-side assembly, not found", bad: true };
      case "host":
        return { text: "the host's: its runtime, or JavaScript", bad: false };
      case "unknown":
        return { text: `can't be told: ${m.detail && m.detail.why}`, bad: false };
      default:
        return { text: m.status, bad: false };
    }
  }

  /**
   * The rows shown, depth first: each module's dependencies under it, a
   * module's own only where it first appears (later ones point there).
   */
  function rows() {
    const g = state.graph;
    const out = [];
    const first = new Map();
    // The module each is first shown under.
    const under = new Map([[0, 0]]);
    const q = state.query.toLowerCase();
    // (A filter shows every row whose name matches, and the rows above it.)
    const matches = (d) => !q || d.name.toLowerCase().includes(q) || baseName(g.modules[d.module].path || "").toLowerCase().includes(q);
    const walk = (m, depth, prefix) => {
      const mod = g.modules[m];
      const kept = [];
      mod.deps.forEach((d, i) => {
        const key = `${prefix}/${i}`;
        const again = first.has(d.module);
        if (!again) {
          first.set(d.module, key);
        }
        const target = g.modules[d.module];
        const expandable = !again && target.deps.length > 0;
        const open = expandable && (q ? !state.closed.has(key) : state.open.has(key) || (depth === 0 && !state.closed.has(key)));
        const row = { d, parent: m, key, depth, again, expandable, open, target, firstKey: again ? first.get(d.module) : null };
        if (!again) {
          under.set(d.module, m);
        }
        row.under = under.get(d.module);
        const at = out.length;
        out.push(row);
        let below = 0;
        if (open) {
          below = walk(d.module, depth + 1, key);
        }
        if (q && !matches(d) && below === 0) {
          out.length = at;
        } else {
          kept.push(row);
        }
      });
      return kept.length;
    };
    walk(0, 0, "");
    return out;
  }

  function render() {
    const g = state.graph;
    const root = g.modules[0];
    const errors = g.problems.filter((p) => p.severity === "error").length;
    const warnings = g.problems.length - errors;
    const view = (key, label, title) =>
      el("button", { class: state.view === key ? "on" : "", "aria-pressed": String(state.view === key), "data-view": key, title, onclick: () => show(key) }, label);
    $("header").replaceChildren(
      el("div", { class: "title" }, el("span", { class: "name" }, root.name), el("span", { class: "path", title: state.file }, state.file)),
      el(
        "div",
        { class: "chips" },
        el("span", { class: "chip" }, el("b", {}, `${root.format || ""} ${root.arch || ""}`)),
        el("span", { class: "chip" }, `${g.modules.length - 1} libraries`),
        el("span", { class: "chip" + (errors ? " grows" : "") }, plural(errors, "error")),
        el("span", { class: "chip" + (warnings ? " grows" : "") }, plural(warnings, "warning")),
        el("span", { class: "chip", title: "where system libraries are looked for" }, "System root: " + (g.sysroot || "none"))
      )
    );
    const filter = el("input", {
      type: "search",
      placeholder: "Filter by name",
      value: state.query,
      oninput: (e) => {
        state.query = e.target.value;
        filterRows();
      },
    });
    const system = el("input", {
      type: "checkbox",
      id: "system",
      checked: state.system,
      onchange: (e) => {
        state.system = e.target.checked;
        save();
        post(question("refresh"));
      },
    });
    $("toolbar").replaceChildren(
      el("span", { class: "here" }, "Dependencies"),
      el(
        "span",
        { class: "segmented" },
        view("tree", "Tree", "what each module loads, and where its loader finds it"),
        view("libraries", "Libraries", "each library once, with what its file says of it"),
        view("process", "Process", "what the process gets and needs, by the marks of every module in it")
      ),
      el("span", { class: "spacer" }),
      state.view === "process" ? "" : el("span", { class: "searchbox" }, filter),
      el("label", { class: "toggle", title: "read what system libraries load too (and report their problems)" }, system, " System libraries' own"),
      state.view === "tree" ? el("a", { href: "#", onclick: (e) => { e.preventDefault(); state.open.clear(); state.closed.clear(); renderTree(); } }, "Collapse all") : ""
    );
    state.list = null;
    state.table = null;
    const body = el("div", { class: "treewrap" });
    $("main").replaceChildren(
      el("div", { class: "depspage" }, el("div", { class: "conclusion " + g.outcome, role: "status" }, g.conclusion), wrong(), (state.view !== "process" && inShort()) || "", body, el("div", { id: "depdetails" }))
    );
    if (state.view === "tree") {
      renderTree();
    } else if (state.view === "libraries") {
      renderLibraries(body);
    } else {
      body.append(processView());
    }
    if (state.view !== "process" && state.module !== null && !state.list) {
      details(state.module, null);
    }
  }

  /** Changes the view. */
  function show(key) {
    if (state.view === key) {
      return;
    }
    state.view = key;
    save();
    if (key === "libraries" && !state.graph.modules.some((m) => m.facts)) {
      post(question("refresh"));
    }
    render();
  }

  const filterRows = () => (state.table ? state.table.filter(matching()) : renderTree());

  /** A module as a link to its place in the tree. */
  const link = (m) => el("a", { href: "#", title: "show it in the tree", onclick: (e) => { e.preventDefault(); reveal(m); } }, state.graph.modules[m].name);
  /** Links, with commas. */
  const links = (list, between) => list.flatMap((m, i) => (i ? [between || ", ", link(m)] : [link(m)]));

  /** What's wrong, then what else there is to say. */
  function wrong() {
    const g = state.graph;
    const problems = g.problems.map((p) =>
      el(
        "div",
        { class: "problem " + p.severity, onclick: () => reveal(p.module), title: "show it in the tree" },
        el("span", { class: "sev" }, p.severity === "error" ? "✖" : "⚠"),
        " ",
        p.message
      )
    );
    const notes = (g.notes || []).map((n) => el("div", { class: "note muted" }, n));
    const cycles = (g.cycles || []).map((c) => el("details", { class: "note muted" }, el("summary", {}, `${c.length} modules load each other, which is no error`), links(c)));
    return el("div", { class: "problems" + (problems.length ? "" : " none") }, problems.length ? problems : "No problems found.", notes, cycles);
  }

  /** What the process gets, a word each: more in its own view. */
  function inShort() {
    const { program, protections } = state.graph.process;
    if (!protections.length) {
      return null;
    }
    return el(
      "div",
      { class: "inshort" },
      el("span", { class: "muted" }, program ? "Its process:" : "A process that loads it:"),
      protections.map((p) => el("a", { href: "#", class: "gets " + p.verdict, title: p.why, onclick: (e) => { e.preventDefault(); show("process"); } }, `${p.name}: ${p.says}`))
    );
  }

  /** What the process gets and needs: why, which modules, and what loads them. */
  function processView() {
    const { program, protections, requirements } = state.graph.process;
    const box = el("div", { class: "process" });
    const reasons = (list) =>
      list.length
        ? el(
            "ul",
            {},
            list.map((r) =>
              el("li", {}, link(r.module), `: ${r.why}`, r.way.length > 1 ? el("span", { class: "muted" }, "  (loaded by ", links(r.way.slice(0, -1), " > "), ")") : null)
            )
          )
        : null;
    if (!protections.length && !requirements.length) {
      return appendAll(box, ["Nothing is known of what a process of this format gets by its modules' marks."]);
    }
    appendAll(box, [
      el("h3", {}, program ? "What its process gets" : "What a process that loads it gets"),
      protections.map((p) =>
        el(
          "section",
          { "data-key": p.key },
          el("div", {}, el("b", {}, p.name), ": ", el("span", { class: "gets " + p.verdict }, p.says), `; ${p.why}`),
          reasons(p.without),
          p.later ? el("div", { class: "later" }, el("span", { class: "muted" }, "A library loaded later: "), p.later) : null
        )
      ),
      requirements.length ? el("h3", {}, "What it needs of the system") : null,
      requirements.map((q) => el("section", { "data-key": q.key }, el("div", {}, el("b", {}, q.name), `: ${q.needs}; ${q.why}`), reasons(q.by))),
    ]);
    return box;
  }

  const RANK = ["root", "required", "optional", "later"];
  const hex = (n) => (n === undefined || n === null ? "" : typeof n === "string" ? n : "0x" + n.toString(16));
  /** Whether a module's name or file matches the filter (null: there is none). */
  function matching() {
    const q = state.query.toLowerCase();
    return q ? (m) => m.name.toLowerCase().includes(q) || (m.path || "").toLowerCase().includes(q) : null;
  }

  /** A checksum, and whether it is the file's. */
  function checksum(c) {
    if (!c) {
      return "";
    }
    const none = Number(c.recorded) === 0;
    const right = Number(c.recorded) === Number(c.real);
    return none ? { text: "none", sort: "", cls: "muted" } : { text: right ? hex(c.recorded) : `${hex(c.recorded)}, wrong`, title: right ? "its contents'" : `its contents' is ${hex(c.real)}`, cls: right ? "" : "bad" };
  }

  /** Each module once, those needed most first. */
  function renderLibraries(body) {
    const g = state.graph;
    const facts = (m) => m.facts || {};
    const columns = [
      { label: "Library", of: (m) => m.name },
      { label: "Needed", title: "How much the file needs it", of: (m) => ({ ...NEED[m.need], sort: RANK.indexOf(m.need) }) },
      { label: "Found by", of: (m) => ({ text: where(m).how || (m.path ? "" : where(m).text), cls: where(m).bad ? "bad" : "" }) },
      { label: "Machine", of: (m) => m.arch || "" },
      { label: "Version", of: (m) => facts(m).version || "" },
      { label: "Linked (UTC)", of: (m) => (facts(m).reproducible ? { text: "reproducibly", sort: "", title: "a reproducible link: its time isn't recorded" } : facts(m).linkTime ? new Date(facts(m).linkTime * 1000).toISOString().slice(0, 19).replace("T", " ") : "") },
      { label: "Checksum", of: (m) => checksum(facts(m).checksum) },
      { label: "Subsystem", of: (m) => facts(m).subsystem || "" },
      { label: "Preferred base", of: (m) => hex(facts(m).preferredBase) },
      { label: "File size", numeric: true, of: (m) => (m.facts ? { text: facts(m).file.toLocaleString(), sort: facts(m).file } : "") },
      { label: "In memory", numeric: true, of: (m) => (m.facts && facts(m).vm != null ? { text: facts(m).vm.toLocaleString(), sort: facts(m).vm } : "") },
      { label: "Exports", numeric: true, of: (m) => (m.status === "found" ? { text: m.exportCount.toLocaleString(), sort: m.exportCount } : "") },
      { label: "Symbols", title: "Where its symbols are, if its file has or names any", of: (m) => (m.facts ? facts(m).symbolFiles.join(", ") || "none but its exports" : "") },
      { label: "Own name", title: "What it calls itself, if not its file's name", of: (m) => (facts(m).ownName && facts(m).ownName !== m.name ? facts(m).ownName : "") },
      { label: "Where", of: (m) => (m.path ? { text: where(m).text, cls: where(m).bad ? "bad" : "" } : "") },
    ];
    // (Columns of nothing are of another format.)
    const text = (c, m) => {
      const cell = c.of(m);
      return cell && typeof cell === "object" ? cell.text : cell;
    };
    const used = columns.filter((c, i) => i < 3 || g.modules.some((m) => text(c, m)));
    state.table = sortableTable(used, g.modules, {
      cls: "libraries",
      cell: (m, c) => used[c].of(m),
      sort: { col: 1, desc: false },
      filter: matching(),
      select: (m) => details(m.id, null),
      open: (m) => reveal(m.id),
      onrow: (tr, m) => tr.setAttribute("data-module", String(m.id)),
    });
    body.append(state.table);
  }

  /** Opens the rows down to the first appearance of module `m`. */
  function reveal(m) {
    if (state.view !== "tree") {
      state.view = "tree";
      save();
      render();
    }
    const all = [];
    const walk = (at, prefix, seen) => {
      state.graph.modules[at].deps.forEach((d, i) => {
        const key = `${prefix}/${i}`;
        all.push({ key, module: d.module });
        if (!seen.has(d.module)) {
          seen.add(d.module);
          walk(d.module, key, seen);
        }
      });
    };
    walk(0, "", new Set());
    const hit = all.find((r) => r.module === m);
    if (!hit) {
      return;
    }
    const parts = hit.key.split("/").slice(1);
    for (let i = 1; i < parts.length; i++) {
      const k = "/" + parts.slice(0, i).join("/");
      state.open.add(k);
      state.closed.delete(k);
    }
    state.selected = hit.key;
    renderTree();
    const i = state.rows.findIndex((r) => r.key === hit.key);
    if (i >= 0) {
      state.list.move(i, false, "center");
    }
  }

  function toggle(r) {
    if (r.open) {
      state.open.delete(r.key);
      state.closed.add(r.key);
    } else {
      state.open.add(r.key);
      state.closed.delete(r.key);
    }
    renderTree();
  }

  /** Draws the tree's rows as they now are: in the table there is, if there is one. */
  function renderTree() {
    state.rows = rows();
    if (state.list) {
      state.list.refresh();
      return;
    }
    const table = el(
      "table",
      { class: "rows tree deps", role: "treegrid" },
      el("thead", {}, el("tr", {}, el("th", {}, "Library"), el("th", {}, "Where"), el("th", {}, "Found by"))),
      el("tbody")
    );
    const wrap = document.querySelector(".depspage .treewrap");
    wrap.replaceChildren(table);
    state.list = new RowList(table, table.tBodies[0], {
      count: () => state.rows.length,
      row: (i) => drawRow(state.rows[i]),
      text: (i) => {
        const r = state.rows[i];
        const w = where(r.target);
        return [nameOf(r), r.again ? above(r) : w.text, r.again ? "" : w.how || ""].join("\t");
      },
      keep: (i) => state.rows[i].key,
      scroller: wrap,
      select: (i) => {
        state.selected = state.rows[i].key;
        details(state.rows[i].d.module, state.rows[i].d, state.rows[i].parent);
      },
      key: treeKeys({
        open: (i) => (state.rows[i].expandable ? state.rows[i].open : undefined),
        depth: (i) => state.rows[i].depth,
        toggle: (i) => toggle(state.rows[i]),
      }),
      open: (i) => state.rows[i].again && reveal(state.rows[i].d.module),
    });
    const at = state.rows.findIndex((r) => r.key === state.selected);
    if (at >= 0) {
      state.list.put(at);
      details(state.rows[at].d.module, state.rows[at].d, state.rows[at].parent);
    }
  }

  const nameOf = (r) => (isApiSet(r.d.name) && r.target.status === "found" ? `${r.d.name} → ${r.target.name}` : r.d.name);

  /** Where a library shown already is. */
  const above = (r) => (r.d.module === 0 ? "(the file itself)" : r.under ? `(above, under ${state.graph.modules[r.under].name})` : "(above)");

  function drawRow(r) {
    const w = where(r.target);
    const missing = r.d.missing || 0;
    const twisty = r.expandable
      ? el("span", { class: "twisty", role: "button", "aria-label": r.open ? "Collapse" : "Expand", onclick: (e) => { e.stopPropagation(); toggle(r); } }, r.open ? "▾" : "▸")
      : el("span", { class: "twisty leaf" });
    return el(
      "tr",
      {
        "data-key": r.key,
        class: [w.bad ? "grows" : "", r.target.system ? "system" : ""].join(" ").trim(),
        "aria-level": String(r.depth + 1),
        "aria-expanded": r.expandable ? String(r.open) : undefined,
        ondblclick: () => (r.again ? reveal(r.d.module) : r.expandable && toggle(r)),
      },
      el(
        "td",
        { class: "tname" },
        el("span", { class: "indent" }, guides(r.depth)),
        twisty,
        el("span", { class: "label" }, nameOf(r)),
        KIND[r.d.kind] ? el("span", { class: "muted" }, `  [${KIND[r.d.kind]}]`) : null,
        missing ? el("span", { class: "bad" }, `  ${missing} missing`) : null
      ),
      el("td", { class: "where mono" + (w.bad ? " bad" : "") + (r.again ? " muted" : ""), title: w.text }, r.again ? above(r) : w.text),
      el("td", { class: "how muted" }, r.again ? "" : w.how || "")
    );
  }

  /**
   * The selected library: where; what `parent` imports from it (by `d`: null
   * from the list of libraries, where no one importer is meant); and beside
   * that all it exports, with who uses each.
   */
  function details(id, d, parent) {
    const box = $("depdetails");
    if (!box) {
      return;
    }
    const g = state.graph;
    const m = g.modules[id];
    state.module = id;
    const w = where(m);
    const head = el(
      "div",
      { class: "detailhead" },
      el("b", {}, m.name),
      `  ${m.format || ""} ${m.arch || ""}`,
      m.exports ? `  ·  ${m.exports.toLocaleString()} exports` : "",
      `  ·  ${NEED[m.need].title}`,
      m.path && m.status !== "assembly"
        ? el("a", { href: "#", title: "add it to the Hexcavator view, to look inside it", onclick: (e) => { e.preventDefault(); post({ command: "openBinary", path: m.path }); } }, "  Explore it")
        : null
    );
    if (!d) {
      const by = g.modules.filter((o) => o.deps.some((x) => x.module === id)).map((o) => o.id);
      box.replaceChildren(...[head, lookedIn(m, w), by.length ? el("div", {}, el("span", { class: "muted" }, "Loaded by "), links(by)) : null, unresolvedIn(m), exportsOf(m)].filter((p) => p));
      return;
    }
    const imports = d.imports || [];
    const importName = (i) => (i.name != null ? i.name + (i.version ? `@${i.version}` : "") : `#${i.ordinal}`);
    const importStatus = (i) =>
      ({
        found: "found",
        forwarded: `forwarded to ${i.forwardedTo}`,
        "broken-forwarder": `MISSING: forwarded to ${i.forwardedTo}, which isn't there`,
        "circular-forwarder": `MISSING: forwarded to ${i.forwardedTo}, and so back to itself`,
        "unchecked-forwarder": `forwarded to ${i.forwardedTo} (not checked)`,
        missing: i.weak ? "missing (weak: no failure)" : "MISSING",
        unchecked: "not checked",
      })[i.status] || i.status;
    const table = el("table", { class: "rows imports" }, el("thead", {}, el("tr", {}, el("th", {}, `Imported from it by ${g.modules[parent].name} (${imports.length.toLocaleString()})`), el("th", {}, "Status"))), el("tbody"));
    if (imports.length) {
      new RowList(table, table.tBodies[0], {
        count: () => imports.length,
        row: (k) => {
          const i = imports[k];
          const bad = (i.status === "missing" && !i.weak) || i.status === "broken-forwarder" || i.status === "circular-forwarder";
          return el("tr", { class: bad ? "grows" : "" }, el("td", { class: "mono", title: importName(i) }, importName(i)), el("td", { class: bad ? "bad" : "muted" }, importStatus(i)));
        },
        text: (k) => `${importName(imports[k])}\t${importStatus(imports[k])}`,
        whole: imports.length <= 200,
      });
    }
    // (replaceChildren writes null as text: what isn't there is left out.)
    const parts = [
      head,
      lookedIn(m, w),
      unresolvedIn(m),
      el(
        "div",
        { class: "beside" },
        el(
          "div",
          {},
          imports.length
            ? table
            : el("div", { class: "muted" }, m.format === "ELF" || d.kind === "interpreter" ? "(ELF imports are by name from every library loaded: who uses each export is beside.)" : "(nothing imported by name)")
        ),
        exportsOf(m)
      ),
    ];
    box.replaceChildren(...parts.filter((p) => p));
  }

  /** Where a module is; for one not found, everywhere it was looked for. */
  function lookedIn(m, w) {
    const tried = (m.detail && m.detail.tried) || [];
    const at = el("div", { class: w.bad ? "bad" : "muted" }, w.text + (w.how ? `  (${w.how})` : ""));
    return tried.length ? el("div", {}, at, el("details", {}, el("summary", {}, `Looked for in ${plural(tried.length, "place")}`), tried.map((t) => el("div", { class: "mono" }, t)))) : at;
  }

  function unresolvedIn(m) {
    const list = (m.unresolved || []).map((i) => el("li", { class: "bad mono" }, i.name + (i.version ? `@${i.version}` : "")));
    return list.length ? el("div", {}, el("b", {}, "Used, and defined by nothing loaded:"), el("ul", {}, list)) : null;
  }

  /** What a module exports, and who uses each: asked for once it stays selected. */
  function exportsOf(m) {
    const box = el("div", { class: "exports", "data-module": String(m.id) });
    clearTimeout(state.asking);
    if (state.exports.get(m.id)) {
      drawExports(box, m.id);
    } else if (m.path && m.status === "found" && m.exports) {
      box.append(el("span", { class: "muted" }, "Finding what it exports, and who uses each…"));
      if (!state.exports.has(m.id)) {
        state.asking = setTimeout(() => {
          state.exports.set(m.id, null);
          post({ command: "exports", module: m.id, path: m.path, system: state.system });
        }, 200);
      }
    } else if (m.status === "found") {
      box.append(el("span", { class: "muted" }, "It exports nothing."));
    }
    return box;
  }

  function drawExports(box, id) {
    const { exports, failed } = state.exports.get(id);
    if (failed) {
      box.replaceChildren(el("span", { class: "bad" }, failed));
      return;
    }
    const nameOf = (e) => (e.name != null ? e.name : `#${e.ordinal}`);
    const used = exports.filter((e) => e.usedBy.length).length;
    const columns = [{ label: `Exports (${exports.length.toLocaleString()}; ${used.toLocaleString()} used)` }, ...(exports.some((e) => e.ordinal != null) ? [{ label: "Ordinal", numeric: true }] : []), { label: "Used by", title: "The modules read that import it. (A program may look others up as it runs.)" }];
    const cell = (e, c) => {
      if (c === 0) {
        const text = nameOf(e) + (e.forwardedTo ? ` → ${e.forwardedTo}` : "");
        return { text, cls: "mono" + (e.usedBy.length ? "" : " muted") };
      }
      return c === columns.length - 1 ? e.usedBy.join(", ") : e.ordinal == null ? "" : e.ordinal;
    };
    // (Those used first, and each as its table has it.)
    const rows = [...exports.filter((e) => e.usedBy.length), ...exports.filter((e) => !e.usedBy.length)];
    box.replaceChildren(sortableTable(columns, rows, { cell }));
  }

  window.addEventListener("message", (e) => {
    const m = e.data;
    if (!m || !m.kind) {
      return;
    }
    if (m.kind === "failed") {
      $("header").replaceChildren(el("div", { class: "title" }, el("span", { class: "name" }, "hexcavator failed")), el("div", { class: "path" }, m.message || ""));
      return;
    }
    if (m.kind === "exports") {
      state.exports.set(m.module, m);
      const box = document.querySelector(`#depdetails .exports[data-module="${Number(m.module)}"]`);
      if (box) {
        drawExports(box, m.module);
      }
      return;
    }
    if (m.kind === "deps") {
      state.file = m.file;
      // (Its modules may be others now.)
      state.exports.clear();
      if (state.graph && state.module !== null) {
        const was = state.graph.modules[state.module].name;
        const now = m.graph.modules.findIndex((x) => x.name === was);
        state.module = now < 0 ? null : now;
      }
      state.graph = m.graph;
      render();
    }
  });
  post(question("ready"));
})();
