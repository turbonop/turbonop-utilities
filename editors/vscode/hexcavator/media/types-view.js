// The Types page: every class, structure, and union of a binary (from its
// PDB or DWARF), with its size; sorted by name at first (or by any column),
// filtered as you type (a substring of the name or mangled name, or a
// regular expression). hexcavator keeps the types; the page asks it for the rows
// in view (hexcavator types -json -from -n, with the filter and the order), so a
// program with hundreds of thousands of types scrolls and filters at once.
// A row's context menu (or a double click) shows its layout or what refers
// to it.
"use strict";

(function () {
  const vscode = typeof acquireVsCodeApi === "function" ? acquireVsCodeApi() : null;
  window.__hexcVscode = vscode;
  const post = (m) => vscode && vscode.postMessage(m);
  const $ = (id) => document.getElementById(id);
  // Rows asked for at a time: to show, and to look through (find, copy).
  const PAGE = 200;
  const MANY = 20000;

  const state = {
    file: null,
    query: "",
    regex: false,
    showMangled: false,
    sort: { key: "name", desc: false },
    // What hexcavator said: how many types, and how many the filter leaves.
    types: 0,
    waste: 0,
    matched: null,
    // Rows by their place in the filtered, sorted list; and the pages asked
    // for (by their first row).
    rows: new Map(),
    asked: new Set(),
    // A new filter or order: answers to older questions are dropped.
    generation: 0,
    selected: null,
    error: null,
    // The list that draws them; and what waits for every row to have come.
    list: null,
    waiting: [],
  };
  const saved = vscode && vscode.getState();
  if (saved) {
    Object.assign(state, { regex: !!saved.regex, showMangled: !!saved.showMangled, sort: saved.sort || state.sort });
  }
  const save = () => vscode && vscode.setState({ regex: state.regex, showMangled: state.showMangled, sort: state.sort });

  function el(tag, attrs, ...children) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === undefined || v === null || v === false) {
        continue;
      }
      if (k === "class") {
        e.className = v;
      } else if (k.startsWith("on")) {
        e.addEventListener(k.slice(2), v);
      } else {
        e.setAttribute(k, v === true ? "" : v);
      }
    }
    for (const c of children.flat()) {
      if (c !== undefined && c !== null && c !== false) {
        e.append(c instanceof Node ? c : document.createTextNode(String(c)));
      }
    }
    return e;
  }

  function formatSize(n) {
    const units = ["B", "KiB", "MiB", "GiB"];
    let v = Math.abs(n);
    let u = 0;
    while (v >= 1024 && u < units.length - 1) {
      v /= 1024;
      u++;
    }
    return (n < 0 ? "-" : "") + v.toFixed(u === 0 || v >= 100 ? 0 : v >= 10 ? 1 : 2) + " " + units[u];
  }

  /** Forgets the rows (a new filter or order), and asks for those in view. */
  function restart() {
    state.generation++;
    state.rows.clear();
    state.asked.clear();
    state.waiting = [];
    state.matched = null;
    state.error = null;
    renderTable();
  }

  /** Asks hexcavator for the `n` rows from row `from`. */
  function request(from, n) {
    post({
      command: "page",
      generation: state.generation,
      from,
      n,
      filter: state.query.trim(),
      regex: state.regex,
      sort: state.sort.key,
      desc: state.sort.desc,
    });
  }

  /** Asks for the page holding row `at`, unless it has been. */
  function ask(at) {
    const from = Math.floor(at / PAGE) * PAGE;
    if (!state.asked.has(from)) {
      state.asked.add(from);
      request(from, PAGE);
    }
  }

  /** The first row that hasn't come. */
  function missing() {
    let k = 0;
    while (k < state.matched && state.rows.has(k)) {
      k++;
    }
    return k;
  }

  /** Runs `done` once every row has come (to look through them all). */
  function everyRow(done) {
    if (state.matched != null && missing() >= state.matched) {
      done();
      return;
    }
    state.waiting.push(done);
    if (state.waiting.length === 1 && state.matched != null) {
      request(missing(), MANY);
    }
  }

  /** More rows came: what waits for them all, or the rest asked for. */
  function came(had) {
    if (!state.waiting.length) {
      return;
    }
    const next = missing();
    // (An answer that gave nothing new: there is no more to have.)
    if (next < state.matched && state.rows.size > had) {
      request(next, MANY);
      return;
    }
    for (const done of state.waiting.splice(0)) {
      done();
    }
  }

  let typing = 0;
  function setFilter(query, force) {
    if (query === state.query && !force) {
      return;
    }
    state.query = query;
    if (state.regex && query.trim()) {
      try {
        new RegExp(query.trim());
        $("search").classList.remove("invalid");
      } catch {
        // (The last that compiled stays.)
        $("search").classList.add("invalid");
        return;
      }
    } else {
      $("search").classList.remove("invalid");
    }
    // (A request a keystroke, at most every 60 ms.)
    clearTimeout(typing);
    typing = setTimeout(restart, 60);
  }

  function render() {
    renderHeader();
    renderToolbar();
    renderTable();
  }

  function renderHeader() {
    const name = (state.file || "").split(/[\\/]/).pop();
    $("header").replaceChildren(
      el("div", { class: "title" }, el("span", { class: "name" }, name), el("span", { class: "path", title: state.file }, state.file || "")),
      el(
        "div",
        { class: "chips" },
        el("span", { class: "chip" }, el("b", {}, "Types "), state.types.toLocaleString()),
        el("span", { class: "chip", title: "Bytes their padding wastes, per instance" }, el("b", {}, "Padding "), formatSize(state.waste))
      ),
      el("div", { class: "actions" }, vscode ? el("button", { class: "icon", title: "Run hexcavator again", "aria-label": "Run hexcavator again", onclick: () => post({ command: "refresh" }) }, "⟳") : null)
    );
  }

  /** The toolbar: drawn once (the filter box keeps its focus as you type). */
  function renderToolbar() {
    const input = el("input", {
      id: "search",
      type: "search",
      placeholder: state.regex ? "Filter by a regular expression…" : "Filter by name…",
      title: "Shows the types whose name (or mangled name) has this; Esc clears it",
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
        onclick: (e) => {
          state.regex = !state.regex;
          e.currentTarget.classList.toggle("on", state.regex);
          e.currentTarget.setAttribute("aria-pressed", String(state.regex));
          (/** @type {HTMLInputElement} */ ($("search"))).placeholder = state.regex ? "Filter by a regular expression…" : "Filter by name…";
          save();
          setFilter(state.query, true);
        },
      },
      ".*"
    );
    $("toolbar").replaceChildren(
      el("span", { class: "here" }, "Types"),
      el("span", { class: "level" }, "classes, structures, and unions"),
      el("span", { class: "spacer" }),
      el(
        "label",
        { class: "check", title: "Show each type's mangled (decorated) name" },
        el("input", {
          type: "checkbox",
          checked: state.showMangled ? true : undefined,
          onchange: (e) => {
            state.showMangled = e.target.checked;
            save();
            renderTable();
          },
        }),
        "Mangled names"
      ),
      el("span", { class: "searchbox" }, input, regex)
    );
  }

  function renderTable() {
    const main = $("main");
    const old = main.querySelector(".treewrap");
    const top = old ? old.scrollTop : 0;
    const head = (key, label, cls) =>
      el(
        "th",
        {
          class: (cls || "") + " sortable" + (state.sort.key === key ? " sorted" : ""),
          onclick: () => {
            state.sort = { key, desc: state.sort.key === key ? !state.sort.desc : key === "size" || key === "waste" || key === "code" };
            save();
            restart();
          },
        },
        label,
        state.sort.key === key ? (state.sort.desc ? " ▾" : " ▴") : ""
      );
    const table = el(
      "table",
      { class: "rows tree types", role: "grid" },
      el(
        "thead",
        {},
        el(
          "tr",
          {},
          head("name", "Name"),
          state.showMangled ? head("mangled", "Mangled") : null,
          head("size", "Size", "n"),
          head("waste", "Padding", "n"),
          // (What it owns in the binary: an image's types, not a PDB's alone.)
          state.hasCode ? head("code", "Code", "n") : null,
          state.hasCode ? el("th", { class: "n", title: "its static members, vtables, and RTTI" }, "Data") : null
        )
      ),
      el("tbody")
    );
    const count =
      state.error != null
        ? state.error
        : state.matched == null
          ? "…"
          : state.query.trim()
            ? `${state.matched.toLocaleString()} of ${state.types.toLocaleString()} types match`
            : `${state.types.toLocaleString()} types`;
    const wrap = el(
      "div",
      { class: "treewrap" },
      el(
        "div",
        { class: "tablebar" },
        el("span", { id: "count" }, count),
        el("span", { class: "spacer" }),
        el("span", { class: "muted" }, "Double-click a type for its layout; right-click for more")
      ),
      table
    );
    const focused = !!old && old.contains(document.activeElement);
    const at = state.list ? state.list.cursor : -1;
    main.replaceChildren(wrap);
    state.list = new RowList(table, table.tBodies[0], {
      count: () => state.matched || 0,
      row: drawRow,
      // (Its name, and its mangled name: what the filter looks at.)
      text: (i) => {
        const [name, mangled, size, waste] = state.rows.get(i) || [];
        return name === undefined ? "" : [name, mangled || "", size, waste].join("\t");
      },
      scroller: wrap,
      need: (a, b) => {
        for (let k = a; k < b; k += PAGE) {
          ask(k);
        }
        ask(b - 1);
      },
      all: everyRow,
      copy: (text) => post({ command: "copy", text, what: "the types" }),
      select: (i) => (state.selected = (state.rows.get(i) || [null])[0]),
      open: (i) => state.rows.has(i) && post({ command: "layout", name: state.rows.get(i)[0] }),
    });
    if (state.matched == null) {
      ask(0);
    } else if (at >= 0 && at < state.matched && state.selected === (state.rows.get(at) || [])[0]) {
      state.list.put(at);
    }
    state.list.paint();
    wrap.scrollTop = state.matched == null ? 0 : top;
    state.list.paint();
    if (focused) {
      table.focus({ preventScroll: true });
    }
  }

  /** Row `k`, if hexcavator has sent it. */
  function drawRow(k) {
    const t = state.rows.get(k);
    if (!t) {
      return el("tr", { class: "pending" }, el("td", { colspan: String(3 + (state.showMangled ? 1 : 0) + (state.hasCode ? 2 : 0)), class: "muted" }, "…"));
    }
    const [name, mangled, size, waste, union, incomplete, code, data, functions] = t;
    return el(
      "tr",
      {
        "data-vscode-context": JSON.stringify({ webviewSection: "type", file: state.file, name, preventDefaultContextMenuItems: true }),
        ondblclick: () => post({ command: "layout", name }),
      },
      el("td", { class: "tname", title: mangled ? `${name}\n${mangled}` : name }, el("span", { class: "label" }, (union ? "union " : "") + name)),
      state.showMangled ? el("td", { class: "mangled mono", title: mangled || "" }, mangled || "") : null,
      el("td", { class: "n", title: `${size.toLocaleString()} bytes` }, formatSize(size)),
      el("td", { class: "n muted" }, incomplete ? "?" : waste ? formatSize(waste) : ""),
      state.hasCode
        ? el("td", { class: "n", title: code ? `${functions} functions, ${code.toLocaleString()} bytes of code` : "no code in the binary" }, code ? formatSize(code) : "")
        : null,
      state.hasCode ? el("td", { class: "n muted", title: data ? `${data.toLocaleString()} bytes` : "" }, data ? formatSize(data) : "") : null
    );
  }

  document.addEventListener("keydown", (e) => {
    const typingIn = e.target && e.target.tagName === "INPUT";
    if (e.key === "/" && !typingIn) {
      e.preventDefault();
      $("search").focus();
    }
  });

  window.addEventListener("message", (e) => {
    const m = e.data;
    if (!m || !m.kind) {
      return;
    }
    if (m.kind === "failed") {
      if (m.generation === undefined || m.generation === state.generation) {
        state.error = m.message || "hexcavator failed";
        state.matched = state.matched ?? 0;
        if (state.file) {
          renderTable();
        } else {
          $("header").replaceChildren(el("div", { class: "title" }, el("span", { class: "name" }, "hexcavator failed")), el("div", { class: "path" }, m.message || ""));
        }
      }
      return;
    }
    if (m.kind === "types") {
      // A page opened (or refreshed): the first rows come next.
      state.file = m.file;
      state.generation++;
      state.rows.clear();
      state.asked.clear();
      state.waiting = [];
      state.matched = null;
      render();
      return;
    }
    if (m.kind === "page" && m.generation === state.generation) {
      const fresh = state.matched == null;
      state.types = m.types;
      state.waste = m.waste;
      state.matched = m.matched;
      state.error = null;
      const had = state.rows.size;
      m.list.forEach((row, k) => state.rows.set(m.from + k, row));
      // (Rows carry their code where hexcavator read the image's symbols.)
      const hasCode = m.list.some((row) => row[6] != null);
      if (fresh || hasCode !== !!state.hasCode) {
        state.hasCode = hasCode;
        // (Not the toolbar: the filter box is being typed in.)
        renderHeader();
        renderTable();
      } else {
        const count = $("count");
        if (count) {
          count.textContent = state.query.trim() ? `${state.matched.toLocaleString()} of ${state.types.toLocaleString()} types match` : `${state.types.toLocaleString()} types`;
        }
        state.list.renew(m.from, m.from + m.list.length);
      }
      came(had);
    }
  });
})();
