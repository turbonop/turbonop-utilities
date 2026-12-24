// A tool's output as tables (hexcavator ... -json): its numbers as a summary,
// each list as a sortable table with a filter (of every row, however many:
// only those in view are drawn), names that open their
// symbols, and source paths that open their files. A query's view has
// its query to edit and run again.
"use strict";

(function () {
  const vscode = typeof acquireVsCodeApi === "function" ? acquireVsCodeApi() : null;
  window.__hexcVscode = vscode;
  const post = (m) => vscode && vscode.postMessage(m);
  const $ = (id) => document.getElementById(id);
  const state = { message: null, filter: "" };

  // Columns whose values name a symbol (to open), or a source file.
  // (A class's leads to its layout, a template family's to its instances.)
  const NAME_KEYS = ["name", "new", "old", "class", "family", "function"];
  const PATH_KEYS = ["file", "source"];
  const isPath = (v) => typeof v === "string" && (/^[A-Za-z]:[\\/]/.test(v) || v.startsWith("/"));

  /** Whether a comparison's row, or a name in it (its old one), is the base build's. */
  const isBase = (table, key) => !!state.message.base && (table.title === "Removed" || key === "old");

  /** What a cell says, whole: to filter by, find, and copy. */
  const textOf = (row, col) => (col.text ? col.text(row) : cellText(row[col.key]));

  /** Shows the rows with `text` only (a link's: a function's copies, say). */
  function filterBy(text) {
    const box = /** @type {HTMLInputElement} */ ($("filter"));
    box.value = state.filter = text;
    filters.forEach((f) => f());
    box.focus();
  }

  /**
   * What a link of shapes.js's says it does, and does.
   * @returns {[string, () => void]}
   */
  function follow(link, table) {
    const base = !!state.message.base && (link.base || !!table.base);
    if (link.name !== undefined) {
      return [`Open ${link.name} (code or data)${base ? " in the base build" : ""}; right-click for more`, () => post({ command: "inspect", name: link.name, base: base || undefined })];
    }
    if (link.type !== undefined) {
      return [state.message.base ? `The layout of ${link.type}, before and after` : `The layout of ${link.type}`, () => post({ command: "layout", name: link.type })];
    }
    if (link.filter !== undefined) {
      return [`Show only the rows with ${link.filter}`, () => filterBy(link.filter)];
    }
    if (link.about !== undefined) {
      return [link.both ? `${link.about}, before and after` : `All that is known of ${link.about}`, () => post({ command: "ask", about: link.about, both: link.both })];
    }
    if (link.inlinee !== undefined) {
      return [`Where each copy of ${link.inlinee} is`, () => post({ command: "ask", inlinee: link.inlinee })];
    }
    if (link.template !== undefined) {
      return [`The instances of ${link.template}`, () => post({ command: "ask", template: link.template, base: base || undefined })];
    }
    if (link.part !== undefined) {
      const { part, kind, within, withinKind, both } = link;
      const what = within === undefined ? `What ${part} holds` : `Only what of ${part} is in ${within}`;
      return [what + (both ? ", before and after" : ""), () => post({ command: "ask", part, kind, within, withinKind, both })];
    }
    return [`Open ${link.file}:${link.line}`, () => post({ command: "openSource", file: link.file, line: link.line })];
  }

  /** A cell of a table that says what its columns are (shapes.js). */
  function shapedCell(row, col, table) {
    const v = row[col.key];
    const bytes = col.size && typeof v === "number";
    const text = bytes ? (col.signed && v > 0 ? "+" : "") + formatSize(v) : typeof v === "number" && !col.text ? v.toLocaleString() : textOf(row, col);
    const link = text && vscode && col.link && col.link(row);
    let node;
    if (link && (link.name === undefined || state.message.debug)) {
      const [title, go] = follow(link, table);
      node = el("a", { href: "#", class: link.name !== undefined || link.type !== undefined ? "sym" : null, title, onclick: (e) => { e.preventDefault(); go(); } }, text);
    }
    return { text, node, sort: v, title: bytes ? `${v.toLocaleString()} bytes` : undefined, cls: col.mono ? "mono" : undefined };
  }

  function cell(row, col, table) {
    if (table.shaped) {
      return shapedCell(row, col, table);
    }
    const v = row[col.key];
    const m = state.message;
    if (col.size && typeof v === "number") {
      return { text: formatSize(v), sort: v, title: `${v.toLocaleString()} bytes` };
    }
    if (typeof v === "number") {
      return { text: v.toLocaleString(), sort: v };
    }
    const text = cellText(v);
    if (m.debug && NAME_KEYS.includes(col.key) && typeof v === "string" && v && !/^\[/.test(v)) {
      // (A class, and a template, are no symbols: its layout, its instances.)
      const [title, go] =
        col.key === "class"
          ? follow({ type: v }, table)
          : col.key === "family"
            ? [`The instances of ${v}`, () => post({ command: "ask", template: v })]
            : [`Open ${v} (code or data); right-click for more`, () => post({ command: "inspect", name: v, base: isBase(table, col.key) || undefined })];
      const link = el("a", { href: "#", class: "sym", title, onclick: (e) => { e.preventDefault(); go(); } }, v);
      return { text, node: link, sort: text };
    }
    if (PATH_KEYS.includes(col.key) && isPath(v)) {
      const line = typeof row.line === "number" ? row.line : 1;
      const link = el(
        "a",
        {
          href: "#",
          title: `Open ${v}${row.line ? ":" + row.line : ""}`,
          onclick: (e) => {
            e.preventDefault();
            post({ command: "openSource", file: v, line });
          },
        },
        baseName(v)
      );
      return { text: v, node: link, sort: v, title: v };
    }
    // Addresses as written; other paths by their file name (in full on hover).
    if (/^0x[0-9a-f]+$/i.test(text)) {
      return { text, sort: parseInt(text, 16), cls: "hex" };
    }
    if (isPath(v)) {
      return { text: baseName(v), sort: v, title: v };
    }
    return { text, sort: text };
  }

  /** What VS Code's context menu needs for a row: its symbol, if any. */
  function rowContext(row, table) {
    const m = state.message;
    const type = table.type && table.type(row);
    if (type) {
      return JSON.stringify({ webviewSection: "type", file: table.base ? m.base : m.file, name: type, canCompare: !!m.base, newFile: m.file, base: m.base, preventDefaultContextMenuItems: true });
    }
    const links = table.shaped ? table.columns.map((c) => c.link && c.link(row)).filter((l) => l && (l.name !== undefined || (l.about !== undefined && l.both))) : [];
    const name = table.shaped ? links.map((l) => (l.name === undefined ? l.about : l.name))[0] : NAME_KEYS.filter((k) => k !== "class" && k !== "family").map((k) => row[k]).find((v) => typeof v === "string" && v);
    return JSON.stringify({
      webviewSection: m.debug && name ? "symbol" : "row",
      symbolKind: "any",
      canQuery: !!m.debug,
      canData: !!m.debug,
      canCompare: !!m.base && !!name && m.shape !== "aboutDiff",
      newFile: m.file,
      base: m.base,
      file: isBase(table) || (links.length && links[0].base && m.base) ? m.base : m.file,
      name: name || "",
      preventDefaultContextMenuItems: true,
    });
  }

  /** What a cell sorts by: a number, an address's value, or its text. */
  function sortOf(v) {
    if (typeof v === "number") {
      return v;
    }
    const text = cellText(v);
    return /^0x[0-9a-f]+$/i.test(text) ? parseInt(text, 16) : text;
  }

  /**
   * Whether a row of `table` has `filter` in it. (Each row's text is kept,
   * so that each letter typed doesn't make it again.)
   */
  function matcher(table, filter) {
    const f = filter.toLowerCase();
    if (!f) {
      return null;
    }
    table.texts = table.texts || new Map();
    return (row) => {
      let text = table.texts.get(row);
      if (text === undefined) {
        text = table.columns.map((c) => textOf(row, c)).join("\n").toLowerCase();
        table.texts.set(row, text);
      }
      return text.includes(f);
    };
  }

  function csv(columns, rows) {
    return csvText([columns.map((c) => c.label), ...rows.map((r) => columns.map((c) => textOf(r, c)))]);
  }

  function render() {
    const m = state.message;
    if (!m) {
      return;
    }
    $("header").replaceChildren(
      el("div", { class: "title" }, el("span", { class: "name" }, m.title), el("span", { class: "path", title: m.base ? `${m.file}\nvs ${m.base}` : m.file }, baseName(m.file) + (m.base ? ` vs ${baseName(m.base)}` : ""))),
      el(
        "div",
        { class: "actions" },
        vscode ? el("button", { class: "icon", title: "This command's output as text", "aria-label": "This command's output as text", onclick: () => post({ command: "openText" }) }, "Open as Text") : null,
        vscode ? el("button", { class: "icon", title: "Save all of it as an Excel workbook, a sheet for each table", "aria-label": "Save as an Excel workbook", onclick: () => post({ command: "saveWorkbook" }) }, "Save as Excel…") : null,
        vscode ? el("button", { class: "icon", title: "Copy the command line", "aria-label": "Copy the command line", onclick: () => post({ command: "copy", text: m.command, what: "the command line" }) }, "Copy Command") : null,
        vscode ? el("button", { class: "icon", title: "Run hexcavator again", "aria-label": "Run hexcavator again", onclick: () => post({ command: "refresh" }) }, "⟳") : null
      )
    );
    const query =
      m.query !== undefined
        ? el(
            "span",
            { class: "query" },
            el("input", {
              id: "query",
              type: "text",
              value: m.query,
              placeholder: "kind=function file>4k group by compiland sort by file desc limit 50",
              title: "A filter (name~'^std::' and kind=data), then group by, sort by, select, limit: Enter runs it",
              onkeydown: (e) => {
                if (e.key === "Enter") {
                  post({ command: "query", query: e.target.value });
                }
              },
            }),
            el("button", { class: "icon", onclick: () => post({ command: "query", query: (/** @type {HTMLInputElement} */ ($("query"))).value }) }, "Run")
          )
        : null;
    $("toolbar").replaceChildren(
      ...[
        query,
        el("input", {
          id: "filter",
          type: "search",
          placeholder: "Filter rows…",
          value: state.filter,
          oninput: (e) => {
            state.filter = e.target.value;
            for (const f of filters) {
              f();
            }
          },
        }),
        el("code", { class: "cmd muted", title: m.command }, m.command),
      ].filter(Boolean)
    );
    renderBody();
  }

  /** What filters each table shown, by the filter as it is. */
  let filters = [];

  function renderBody() {
    const m = state.message;
    const body = $("body");
    body.replaceChildren();
    filters = [];
    if (m.error) {
      body.append(el("pre", { class: "note error" }, m.error));
      return;
    }
    const shape = m.shape && SHAPES[m.shape];
    const { summary, tables, notes } = shape ? shape(m.json) : tablesOf(m.json);
    tables.forEach((t) => (t.shaped = !!shape));
    if (summary.length) {
      body.append(
        el(
          "div",
          { class: "chips" },
          summary.map((s) =>
            el("span", { class: "chip" }, el("b", {}, s.label + " "), s.size && typeof s.value === "number" ? formatSize(s.value) : typeof s.value === "number" ? s.value.toLocaleString() : s.value === false ? "no" : cellText(s.value))
          )
        )
      );
    }
    for (const n of notes) {
      body.append(el("p", { class: "about" }, n));
    }
    for (const t of tables) {
      const total = t.rows.length.toLocaleString();
      const count = el("span", { class: "muted", role: "status" });
      const none = el("p", { class: "note" }, t.rows.length ? "No rows match the filter." : t.empty || "None.");
      const changed = (n) => {
        count.textContent = (n === null ? "… of " : n === t.rows.length ? "" : `${n.toLocaleString()} of `) + `${total} ${t.rows.length === 1 ? "row" : "rows"}`;
        none.hidden = n !== 0;
      };
      const first = t.columns.findIndex((c) => c.size);
      let table = null;
      if (t.rows.length) {
        table = sortableTable(
          t.columns.map((c) => ({ label: c.label, numeric: c.numeric, title: c.title })),
          t.rows,
          {
            cell: (r, c) => cell(r, t.columns[c], t),
            key: (r, c) => sortOf(r[t.columns[c].key]),
            text: (r, c) => textOf(r, t.columns[c]),
            sort: first >= 0 && !t.unsorted ? { col: first, desc: true } : undefined,
            filter: matcher(t, state.filter),
            changed,
            onrow: (tr, row) => {
              tr.setAttribute("data-vscode-context", rowContext(row, t));
              const mark = t.mark && t.mark(row);
              if (mark) {
                tr.classList.add(mark);
                tr.cells[0].title = mark;
                tr.cells[0].setAttribute("aria-label", mark);
              }
            },
          }
        );
        filters.push(() => table.filter(matcher(t, state.filter)));
      } else {
        changed(0);
      }
      body.append(
        el(
          "section",
          { class: "tsection" },
          el(
            "div",
            { class: "tablebar" },
            el("h2", {}, t.title || "Rows"),
            count,
            el("span", { class: "spacer" }),
            vscode && table ? el("a", { href: "#", onclick: (e) => { e.preventDefault(); post({ command: "copy", text: csv(t.columns, table.shown()), what: "the table as CSV" }); } }, "Copy as CSV") : null
          ),
          table,
          none
        )
      );
    }
    if (!tables.length && !summary.length && !notes.length) {
      body.append(el("pre", { class: "code text" }, JSON.stringify(m.json, null, 2)));
    }
  }

  window.addEventListener("message", (e) => {
    const m = e.data;
    if (!m || m.kind !== "table") {
      return;
    }
    // (A link's, to the rows it is about: at first.)
    if (!state.message && typeof m.filter === "string") {
      state.filter = m.filter;
    }
    state.message = m;
    render();
  });
})();
