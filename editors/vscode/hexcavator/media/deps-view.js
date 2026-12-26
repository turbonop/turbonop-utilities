// The Dependencies page: what a binary loads (hexcavator deps --json). First
// whether it loads, and what's wrong (each problem opens to its library).
// Then three views: the tree (each library it names, where its platform's
// loader would find it, and what that loads: each library's own once, later
// a pointer to it); the libraries, each once, with what its file says of it;
// and the process, what it gets and needs by all its modules' marks. The
// selected library's imports are below, beside what it exports, and who uses
// each. The search order can be changed (a directory put first, say), the
// graph saved and opened again on another machine, and two compared. What the
// code loads by name as it runs is added if asked for, each call in a view of
// its own.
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
    // Whether what is loaded by name as the program runs is read, and what
    // that loads in turn.
    dynamic: false,
    follow: false,
    // The search order asked for (its lines), if not the loader's; and
    // whether its panel is open.
    search: null,
    searchOpen: false,
    // How it differs from another, if it is compared.
    comparison: null,
    // The graph asked for is the one there is, with what files say of
    // themselves: a comparison with it still holds.
    sameGraph: false,
    // "tree", "libraries", "process", "calls", or "comparison".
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
    state.dynamic = !!saved.dynamic;
    state.follow = !!saved.follow;
    state.view = ["libraries", "process"].includes(saved.view) ? saved.view : "tree";
    state.search = Array.isArray(saved.search) ? saved.search : null;
  }
  const save = () => vscode && vscode.setState({ system: state.system, dynamic: state.dynamic, follow: state.follow, view: state.view, search: state.search });
  // (What a module's file says of it is read when the libraries are shown.)
  const question = (command) => ({ command, system: state.system, facts: state.view === "libraries", search: state.search, dynamic: state.dynamic, follow: state.follow });

  const FORMAT = { pe: "PE", elf: "ELF", macho: "Mach-O", wasm: "WebAssembly", dex: "DEX", class: "Java class", jar: "JAR", war: "WAR", ear: "EAR", jmod: "JMOD", jimage: "Java runtime image", apk: "APK", apks: "APK set", aab: "Android App Bundle", aar: "AAR" };
  const formatOf = (m) => FORMAT[m.format] || m.format || "";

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
    "run-time": "by name, as it runs",
    framework: "framework",
    runtime: "the runtime",
    application: "its application",
    "assembly-reference": ".NET assembly",
    "platform-invoke": "P/Invoke",
  };
  const NEED = {
    root: { text: "the file", title: "the file asked about" },
    required: { text: "to load", title: "the program doesn't load without it" },
    optional: { text: "optional", title: "loaded with the program, which would do without it" },
    later: { text: "later", title: "loaded when something first uses it (delay-loaded, lazy, an assembly, a P/Invoke's library), or asks for it by name" },
  };

  /** How a module's status reads. */
  function where(m) {
    switch (m.status) {
      case "found":
        return { text: m.path, how: m.how, bad: false };
      case "missing":
        return { text: "not found", bad: true };
      case "wrong-architecture":
        return { text: `wrong architecture: ${m.path} is ${m.statusDetail && m.statusDetail.arch}`, bad: true };
      case "wrong-version":
        return { text: `wrong version: ${m.path} is ${m.statusDetail && m.statusDetail.version}, not ${m.statusDetail && m.statusDetail.wantedVersion}`, bad: true };
      case "framework":
        return { text: m.path, how: ".NET's framework", bad: false };
      case "unreadable":
        return { text: `unreadable: ${m.statusDetail && m.statusDetail.why}`, bad: true };
      case "api-set":
        return m.statusDetail && m.statusDetail.schemaFound ? { text: "API set with no host on this system", bad: true } : { text: "API set (no schema to resolve it)", bad: false };
      case "api-set-host-missing":
        return { text: `API set: its host, ${m.statusDetail && m.statusDetail.host}, not found`, bad: true };
      case "shared-cache":
        return { text: "in the dyld shared cache", bad: false };
      case "unsearched":
        return { text: "a system library: not searched (no system root for it on this machine)", bad: false };
      case "assembly":
        return m.path ? { text: m.path, how: "side-by-side assembly", bad: false } : { text: "side-by-side assembly, not found", bad: true };
      case "host":
        return { text: "the host's: its runtime, or JavaScript", bad: false };
      case "unknown":
        return { text: `can't be told: ${m.statusDetail && m.statusDetail.why}`, bad: false };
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
    // (Each module being walked, and its next dependency: a graph may be
    // deeper than calls can go. `row`: the row the module's are under.)
    const stack = [{ m: 0, i: 0, prefix: "", row: null, at: 0 }];
    // A row whose own have all been seen: shown if it matches, or one of
    // those under it is.
    const done = (row, at) => {
      if (q && out.length === at + 1 && !matches(row.d)) {
        out.length = at;
      }
    };
    while (stack.length) {
      const top = stack[stack.length - 1];
      const d = g.modules[top.m].deps[top.i];
      if (!d) {
        stack.pop();
        if (top.row) {
          done(top.row, top.at);
        }
        continue;
      }
      const depth = stack.length - 1;
      const key = `${top.prefix}/${top.i++}`;
      const again = first.has(d.module);
      if (!again) {
        first.set(d.module, key);
        under.set(d.module, top.m);
      }
      const target = g.modules[d.module];
      const expandable = !again && target.deps.length > 0;
      const open = expandable && (q ? !state.closed.has(key) : state.open.has(key) || (depth === 0 && !state.closed.has(key)));
      const row = { d, parent: top.m, key, depth, again, expandable, open, target, under: under.get(d.module) };
      const at = out.length;
      out.push(row);
      if (open) {
        stack.push({ m: d.module, i: 0, prefix: key, row, at });
      } else {
        done(row, at);
      }
    }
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
        el("span", { class: "chip" }, el("b", {}, `${formatOf(root)} ${root.arch || ""}`)),
        el("span", { class: "chip" }, plural(g.modules.length - 1, "library", "libraries")),
        el("span", { class: "chip" + (errors ? " grows" : "") }, plural(errors, "error")),
        el("span", { class: "chip" + (warnings ? " grows" : "") }, plural(warnings, "warning")),
        g.system && g.system.name ? el("span", { class: "chip", title: "the system whose libraries were looked for" }, "System: " + g.system.name) : "",
        el("span", { class: "chip", title: "where system libraries are looked for" }, "System root: " + (g.sysroot || "none")),
        g.saved ? el("span", { class: "chip", title: "made earlier, perhaps on another machine: no file it names was read now" }, "Saved graph") : ""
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
      disabled: !!g.saved,
      onchange: (e) => {
        state.system = e.target.checked;
        save();
        post(question("refresh"));
      },
    });
    const byName = g.modules.some((m) => m.runTime);
    const option = (key, disabled) =>
      el("input", {
        type: "checkbox",
        id: key,
        checked: state[key],
        disabled,
        onchange: (e) => {
          state[key] = e.target.checked;
          save();
          post(question("refresh"));
        },
      });
    if ((state.view === "calls" && !byName) || (state.view === "run" && !g.run)) {
      state.view = "tree";
    }
    $("toolbar").replaceChildren(
      el("span", { class: "here" }, "Dependencies"),
      el(
        "span",
        { class: "segmented" },
        view("tree", "Tree", "what each module loads, and where its loader finds it"),
        view("libraries", "Libraries", "each library once, with what its file says of it"),
        view("process", "Process", "what the process gets and needs, by the marks of every module in it"),
        byName ? view("calls", "By name", "each call that loads a library, or looks a symbol up, by name as the program runs") : "",
        g.run ? view("run", "When run", "what the program loaded when it was run (hexcavator deps --run), beside what its files say") : "",
        state.comparison ? view("comparison", "Comparison", "what differs from the graph it is compared with") : ""
      ),
      el("span", { class: "spacer" }),
      state.view === "process" ? "" : el("span", { class: "searchbox" }, filter),
      el("label", { class: "toggle", title: "read what system libraries load too (and report their problems)" }, system, " System libraries' own"),
      el("label", { class: "toggle", title: "what the code of the program and its libraries gives LoadLibrary, dlopen, and their like, as far as it shows" }, option("dynamic", !!g.saved), " Loaded by name"),
      state.dynamic && !g.saved ? el("label", { class: "toggle", title: "what those libraries load in turn, and by name" }, option("follow", false), " and what those load") : "",
      state.view === "tree" ? el("a", { href: "#", onclick: (e) => { e.preventDefault(); state.open.clear(); state.closed.clear(); renderTree(); } }, "Collapse all") : "",
      command("compare", "Compare with…", "what differs from another build of it, or from a graph saved on another machine"),
      command("saveGraph", "Save graph…", "all of it, in a file that this page opens on any machine, without the libraries"),
      command("saveCsv", "Save CSV…", "each module once, with what its file says of it")
    );
    state.list = null;
    state.table = null;
    const body = el("div", { class: "treewrap" });
    $("main").replaceChildren(
      el("div", { class: "depspage" }, el("div", { class: "conclusion " + g.outcome, role: "status" }, g.conclusion), wrong(), (state.view !== "process" && inShort()) || "", searchOrder(), body, el("div", { id: "depdetails" }))
    );
    if (state.view === "tree") {
      renderTree();
    } else if (state.view === "libraries") {
      renderLibraries(body);
    } else if (state.view === "calls") {
      renderCalls(body);
    } else if (state.view === "comparison") {
      renderComparison(body);
    } else if (state.view === "run") {
      renderRun(body);
    } else {
      body.append(processView());
    }
    if (["tree", "libraries"].includes(state.view) && state.module !== null && !state.list) {
      details(state.module, null);
    }
  }

  /** A link that asks the extension for something. */
  const command = (name, label, title) => el("a", { href: "#", "data-command": name, title, onclick: (e) => { e.preventDefault(); post({ command: name }); } }, label);

  /** The search order in effect, as its file's lines. */
  const searchLines = () => state.search || (state.graph.searched || []).map((s) => (s.step === null ? `directory ${s.directories[0]}` : s.step));

  /** Searches in another order: `lines` (null: the loader's). */
  function searchIn(lines) {
    state.search = lines;
    state.searchOpen = true;
    save();
    post(question("refresh"));
  }

  /**
   * Where libraries are looked for, in order: each of the loader's steps, and
   * the user's own directories. Each can be moved or left out, to see what
   * would load.
   */
  function searchOrder() {
    const g = state.graph;
    const steps = g.searched || [];
    if (!steps.length) {
      return "";
    }
    const lines = searchLines();
    const changed = (change) => {
      const now = lines.slice();
      change(now);
      searchIn(now);
    };
    const button = (label, title, off, change) => el("button", { title, "aria-label": title, disabled: off, onclick: () => changed(change) }, label);
    const row = (s, i) =>
      el(
        "li",
        { "data-line": lines[i] },
        g.saved
          ? null
          : el(
              "span",
              { class: "moves" },
              button("↑", "Search it earlier", i === 0, (now) => now.splice(i - 1, 2, now[i], now[i - 1])),
              button("↓", "Search it later", i === steps.length - 1, (now) => now.splice(i, 2, now[i + 1], now[i])),
              button("✕", "Leave it out", steps.length === 1, (now) => now.splice(i, 1))
            ),
        s.step === null ? el("b", {}, "a directory given") : s.what,
        s.directories.length ? el("span", { class: "mono muted" }, `  ${s.directories.join("; ")}`) : null
      );
    return el(
      "details",
      { id: "searchorder", open: state.searchOpen, ontoggle: (e) => (state.searchOpen = e.target.open) },
      el("summary", {}, state.search ? el("b", {}, "Search order: yours, not the loader's") : "Search order"),
      el("ol", {}, steps.map(row)),
      g.saved
        ? null
        : el(
            "div",
            { class: "commands" },
            command("pickDirectory", "Search a directory first…", "what would load if this directory came first"),
            command("loadOrder", "Read an order…", "from a file (its form: hexcavator help deps)"),
            command("saveOrder", "Save this order…", "to a file, for this page or hexcavator deps --order"),
            state.search ? el("a", { href: "#", id: "loaders", onclick: (e) => { e.preventDefault(); searchIn(null); } }, "The loader's order again") : null
          )
    );
  }

  /** What differs from the other graph: a row for each difference. */
  function renderComparison(body) {
    const c = state.comparison;
    const rows = [
      ...c.removed.map((m) => ({ what: "Only before", name: m.name, before: m.place, after: "", more: m.loadedHow.join(", ") })),
      ...c.added.map((m) => ({ what: "Only after", name: m.name, before: "", after: m.place, more: m.loadedHow.join(", ") })),
      ...c.changed.flatMap((m) => m.differences.map((d) => ({ what: `Another ${d.what}`, name: m.name, before: d.old, after: d.new, more: "" }))),
      ...c.newlyMissing.map((s) => symbolRow("Import newly missing", s)),
      ...c.noLongerMissing.map((s) => symbolRow("Import no longer missing", s)),
      ...c.protections.map((p) => ({ what: "Protection", name: p.name, before: p.old || "", after: p.new || "", more: p.newWhy || p.oldWhy || "" })),
      ...c.requirements.map((p) => ({ what: "Need", name: p.name, before: p.old || "", after: p.new || "", more: p.newWhy || p.oldWhy || "" })),
    ];
    const side = (label, s) => el("div", {}, el("span", { class: "muted" }, `${label}: `), el("span", { class: "mono" }, s.path), s.saved ? " (a saved graph)" : "", s.systemName ? `, on ${s.systemName}` : "", `. ${s.conclusion}`);
    body.append(
      el(
        "div",
        { class: "sides" },
        side("Before", c.before),
        side("After", c.after),
        (c.notes || []).map((n) => el("div", { class: "muted" }, n)),
        rows.length ? null : el("div", {}, "They're the same.")
      )
    );
    if (rows.length) {
      const members = ["what", "name", "before", "after", "more"];
      const columns = [{ label: "Difference" }, { label: "Of" }, { label: "Before" }, { label: "After" }, { label: "Loaded or imported by, or why" }];
      state.table = sortableTable(columns, rows, { cls: "comparison", cell: (r, i) => ({ text: r[members[i]], title: r[members[i]] }), filter: matching() });
      body.append(state.table);
    }
  }

  /**
   * What the program loaded when it was run: only in a graph saved by whoever
   * ran it, since this page runs nothing.
   */
  function renderRun(body) {
    const g = state.graph;
    const run = g.run;
    const by = (a) => (a ? `${a.name}${a.rva ? `, just before ${a.rva}` : ""}${a.function ? `, in ${a.function}` : ""}${a.certainty === "likely" ? " (likely)" : ""}` : "");
    const how = (l) => ({ start: "as it started", linked: "with what is linked with it", name: "by name", unknown: l.loadedDuring ? `while ${l.loadedDuring} was being loaded` : "not known" })[l.loadedHow] || l.loadedHow;
    const found = (l) => (l.elsewhere ? "Loaded from another place than was found" : l.module !== null ? "Loaded, as was found" : l.isSystem ? "Found only by running it (the system's)" : "Found only by running it");
    const failed = { load: "Not loaded: it failed", lookup: "No such symbol", initializer: "Its initializer failed" };
    const rows = [
      ...run.loaded.map((l) => ({ what: found(l), name: l.name, place: l.path, how: how(l) + (l.unloaded ? "; unloaded later" : ""), by: by(l.askedBy) })),
      ...run.failures.map((f) => ({ what: failed[f.kind] || f.kind, name: f.name, place: f.library || "", how: f.why || "", by: by(f.askedBy) })),
      ...run.notSeen.map((m) => ({ what: "Not loaded in this run", name: g.modules[m].name, place: where(g.modules[m]).text, how: "", by: "" })),
    ];
    body.append(
      el(
        "div",
        { class: "sides" },
        el("div", {}, run.conclusion, run.arguments.length ? el("span", { class: "muted" }, "  Its arguments: ", el("span", { class: "mono" }, run.arguments.join(" "))) : null),
        run.complete ? null : el("div", {}, "More happened than was kept."),
        (run.notes || []).map((n) => el("div", { class: "muted" }, n))
      )
    );
    const members = ["what", "name", "place", "how", "by"];
    const columns = [{ label: "In this run" }, { label: "Name" }, { label: "Where" }, { label: "How, or why not" }, { label: "Asked for by" }];
    state.table = sortableTable(columns, rows, { cls: "ran", cell: (r, i) => ({ text: r[members[i]], title: r[members[i]] }), filter: matching() });
    body.append(state.table);
  }

  const KNOWN = {
    certain: { text: "certain", title: "the call passes this name whenever it is made" },
    likely: { text: "likely", title: "the call passes this name by all the code read" },
    possible: { text: "possible", title: "a name near a call whose own isn't known, which it may take" },
    unknown: { text: "not known", title: "computed as the program runs, or read from memory that changes" },
  };

  /** Each call that loads a library, or looks a symbol up, by name. */
  function renderCalls(body) {
    const g = state.graph;
    const rows = [];
    const unread = [];
    g.modules.forEach((m) => {
      if (!m.runTime) {
        return;
      }
      if (m.runTime.whyUnread) {
        unread.push(`What ${m.name} loads by name isn't known: ${m.runTime.whyUnread}`);
      }
      if (m.runTime.uncalled.length) {
        unread.push(`${m.name} has ${m.runTime.uncalled.join(", ")}, and no call of it was found.`);
      }
      const loads = new Map(m.runTime.calls.filter((c) => c.does !== "looks-up").map((c) => [c.address, c]));
      m.runTime.calls.forEach((c) => {
        const d = c.dep === null ? null : m.deps[c.dep];
        const from = c.lookedUpIn === "call" ? loads.get(c.lookedUpInCall) : null;
        const of = { program: "the program", all: "all that is loaded", unknown: "not known", call: from && from.name ? from.name : "what another call gives" }[c.lookedUpIn] || "";
        let comesTo = "";
        if (c.does === "looks-up" && d) {
          const i = d.imports.find((x) => (c.name === null ? x.ordinal === c.ordinal : x.name === c.name || x.name === `_${c.name}`));
          comesTo = !i || i.status === "unchecked" ? "not checked" : i.status === "missing" || /^(broken|circular)/.test(i.status) ? "not there" : "found";
        } else if (d) {
          comesTo = where(g.modules[d.module]).text;
        } else if (c.does === "finds" && c.name !== null) {
          comesTo = "nothing read here loads it";
        }
        rows.push({
          module: d ? d.module : null,
          name: c.name !== null ? c.name : c.ordinal !== null ? `#${c.ordinal}` : "",
          known: c.certainty,
          routine: c.routine || "",
          of,
          comesTo,
          flags: c.flags !== null ? c.flags : c.unknownFlags ? "not known" : "",
          by: (c.function || "") + (c.through ? ` (through ${c.through})` : ""),
          at: c.address,
          loader: m.name,
        });
      });
    });
    body.append(el("div", { class: "muted" }, unread.map((n) => el("div", {}, n)), rows.length ? null : el("div", {}, "No call that loads a library, or looks a symbol up, by name was found.")));
    if (!rows.length) {
      return;
    }
    const columns = [
      { label: "Name", of: (r) => ({ text: r.name || "?", cls: "mono" }) },
      { label: "Known", title: "How the name is known", of: (r) => KNOWN[r.known] || r.known },
      { label: "Given to", of: (r) => ({ text: r.routine, cls: "mono" }) },
      { label: "Looked up in", of: (r) => ({ text: r.of, cls: "mono" }) },
      { label: "Comes to", of: (r) => r.comesTo },
      { label: "Flags", title: "How the library is looked for", of: (r) => r.flags },
      { label: "Function", of: (r) => ({ text: r.by, cls: "mono", title: r.by }) },
      { label: "Address", of: (r) => ({ text: r.at, cls: "mono" }) },
      { label: "Module", of: (r) => r.loader },
    ];
    state.table = sortableTable(columns, rows, {
      cls: "calls",
      cell: (r, c) => columns[c].of(r),
      filter: matching(),
      open: (r) => r.module !== null && reveal(r.module),
    });
    body.append(state.table);
  }

  const symbolRow = (what, s) => ({ what, name: `${s.name}${s.library ? ` from ${s.library}` : ""}`, before: s.oldStatus || "", after: s.newStatus || "", more: s.importer });

  /** Changes the view. */
  function show(key) {
    if (state.view === key) {
      return;
    }
    state.view = key;
    save();
    if (key === "libraries" && !state.graph.saved && !state.graph.modules.some((m) => m.facts)) {
      state.sameGraph = true;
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
        p.message,
        p.symbols ? ": " + p.symbols.join(", ") : ""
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
    if (q && ["comparison", "calls"].includes(state.view)) {
      return (r) => Object.values(r).some((v) => String(v).toLowerCase().includes(q));
    }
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
    // (Depth first, as the rows are: the modules on the way, and which of
    // each one's dependencies is next.)
    const seen = new Set();
    const way = [{ m: 0, i: 0, key: "" }];
    let hit = null;
    while (way.length && hit === null) {
      const top = way[way.length - 1];
      const d = state.graph.modules[top.m].deps[top.i];
      if (!d) {
        way.pop();
        continue;
      }
      const key = `${top.key}/${top.i++}`;
      if (d.module === m) {
        hit = key;
      } else if (!seen.has(d.module)) {
        seen.add(d.module);
        way.push({ m: d.module, i: 0, key });
      }
    }
    if (hit === null) {
      return;
    }
    way.slice(1).forEach(({ key }) => {
      state.open.add(key);
      state.closed.delete(key);
    });
    state.selected = hit;
    renderTree();
    const i = state.rows.findIndex((r) => r.key === hit);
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
    // (What isn't there, that the program asks for by name, is no fault.)
    const byName = r.d.kind === "run-time";
    const w = byName ? { ...where(r.target), bad: false } : where(r.target);
    const missing = r.d.missingCount || 0;
    const twisty = r.expandable
      ? el("span", { class: "twisty", role: "button", "aria-label": r.open ? "Collapse" : "Expand", onclick: (e) => { e.stopPropagation(); toggle(r); } }, r.open ? "▾" : "▸")
      : el("span", { class: "twisty leaf" });
    return el(
      "tr",
      {
        "data-key": r.key,
        class: [w.bad ? "grows" : "", r.target.isSystem ? "system" : ""].join(" ").trim(),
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
        KIND[r.d.kind] ? el("span", { class: "muted" }, `  [${byName && r.d.certainty === "possible" ? "possibly " : ""}${KIND[r.d.kind]}]`) : null,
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
      `  ${formatOf(m)} ${m.arch || ""}`,
      m.exportCount ? `  ·  ${plural(m.exportCount, "export")}` : "",
      `  ·  ${NEED[m.need].title}`,
      m.path && m.status !== "assembly" && m.status !== "framework" && !g.saved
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
            : el("div", { class: "muted" }, m.format === "elf" || d.kind === "interpreter" ? "(ELF imports are by name from every library loaded: who uses each export is beside.)" : "(nothing imported by name)")
        ),
        exportsOf(m)
      ),
    ];
    box.replaceChildren(...parts.filter((p) => p));
  }

  /** Where a module is; for one not found, everywhere it was looked for. */
  function lookedIn(m, w) {
    const tried = (m.statusDetail && m.statusDetail.tried) || [];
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
    } else if (state.graph.saved) {
      box.append(el("span", { class: "muted" }, "(A saved graph has how many symbols each library exports, not which.)"));
    } else if (m.path && m.status === "found" && m.exportCount) {
      box.append(el("span", { class: "muted" }, "Finding what it exports, and who uses each…"));
      if (!state.exports.has(m.id)) {
        state.asking = setTimeout(() => {
          state.exports.set(m.id, null);
          post({ command: "exports", module: m.id, path: m.path });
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
    if (m.kind === "directory") {
      searchIn([`directory ${m.path}`, ...searchLines()]);
      return;
    }
    if (m.kind === "compared") {
      state.comparison = m.comparison;
      state.view = "comparison";
      render();
      return;
    }
    if (m.kind === "deps") {
      state.file = m.file;
      state.search = m.search || null;
      // (A comparison was with the graph as it was.)
      if (!state.sameGraph) {
        state.comparison = null;
      }
      state.sameGraph = false;
      if (!state.comparison && state.view === "comparison") {
        state.view = "tree";
      }
      save();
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
