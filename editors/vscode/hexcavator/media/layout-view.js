// A type's layout as a tree: each base, vfptr, vbptr, member (bitfields by
// bit), and hole, by offset; a base or member that is a class, structure,
// or union (or an array of them) opens to show its own layout, a layer at
// a time, asked of hexcavator when first opened (hexcavator types -ty). A Rust
// enum's variants come after what it always has, each with the discriminants
// it is live for and its members below it. Offsets are
// from the start of the outermost type.
"use strict";

(function () {
  const vscode = typeof acquireVsCodeApi === "function" ? acquireVsCodeApi() : null;
  window.__hexcVscode = vscode;
  const post = (m) => vscode && vscode.postMessage(m);
  const $ = (id) => document.getElementById(id);

  const state = {
    file: null,
    layout: null,
    // Layouts asked for and given, by type reference; open rows' keys.
    layouts: new Map(),
    asked: new Set(),
    open: new Set(),
    // The rows the tree shows, and the lists that draw them and what the type
    // owns.
    rows: [],
    list: null,
  };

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

  const label = (p) => (p.kind === "member" ? p.name : `[${p.kind}]`);
  const at = (offset, p) => (p.bit != null ? `${offset}.${p.bit}` : String(offset));
  const extent = (p) => (p.bits != null ? `:${p.bits}` : String(p.size));

  const byPlace = (list) => [...list].sort((a, b) => a.offset - b.offset || (a.bit || 0) - (b.bit || 0));
  const variantParts = (l) => l.variantParts || [];

  /** A layout's parts, by offset (then bit): those always there, a
   * discriminant among them. */
  const parts = (l) => byPlace([...(l.parts || []), ...variantParts(l).map((v) => v.discriminant).filter(Boolean)]);

  /** When a variant is live, as its row says it. */
  function whenText(variant) {
    const when = variant.when == null ? "no discriminant recorded" : /^[a-z]+$/.test(variant.when) ? variant.when : `discriminant ${variant.when}`;
    return variant.uninhabited ? `${when} (can't be: uninhabited)` : when;
  }

  function toggle(key, ty) {
    if (state.open.has(key)) {
      state.open.delete(key);
    } else {
      state.open.add(key);
      if (!state.layouts.has(ty) && !state.asked.has(ty)) {
        state.asked.add(ty);
        post({ command: "expand", ty });
      }
    }
    renderTree();
  }

  /** The rows shown: each open row's parts below it, at its offset. */
  function rows() {
    const out = [];
    const add = (list, base, depth, prefix, seen) => {
      for (const [k, p] of list.entries()) {
        const key = `${prefix}/${k}`;
        const open = p.expand != null && state.open.has(key);
        out.push({ p, offset: base + p.offset, depth, key, open });
        if (open) {
          const inner = state.layouts.get(p.expand);
          if (!inner) {
            out.push({ loading: true, depth: depth + 1, key: key + "/…" });
          } else if (!seen.includes(p.expand)) {
            walk(inner, base + p.offset, depth + 1, key, [...seen, p.expand]);
          }
        }
      }
    };
    const walk = (layout, base, depth, prefix, seen) => {
      add(parts(layout), base, depth, prefix, seen);
      for (const [i, part] of variantParts(layout).entries()) {
        for (const [k, variant] of part.variants.entries()) {
          const key = `${prefix}/v${i}.${k}`;
          out.push({ variant, when: whenText(variant), depth, key });
          add(byPlace(variant.parts), base, depth + 1, key, seen);
        }
      }
    };
    walk(state.layout, 0, 0, "", []);
    return out;
  }

  function render() {
    const l = state.layout;
    const name = (state.file || "").split(/[\\/]/).pop();
    $("header").replaceChildren(
      el("div", { class: "title" }, el("span", { class: "name" }, (l.union ? "union " : "") + l.name), el("span", { class: "path", title: state.file }, name)),
      el(
        "div",
        { class: "chips" },
        el("span", { class: "chip" }, el("b", {}, "Size "), `${l.size.toLocaleString()} B`),
        el("span", { class: "chip" + (l.waste ? " grows" : "") }, el("b", {}, "Padding "), l.incomplete ? "unknown" : `${l.waste.toLocaleString()} B`),
        // What it owns in the binary (an image's types): its functions'
        // code, and its static members, vtables, and RTTI.
        l.owns ? el("span", { class: "chip", title: `${l.owns.functions} functions` }, el("b", {}, "Code "), `${l.owns.code.toLocaleString()} B`) : null,
        l.owns ? el("span", { class: "chip", title: "static members, vtables, RTTI" }, el("b", {}, "Data "), `${l.owns.data.toLocaleString()} B`) : null
      )
    );
    $("toolbar").replaceChildren(
      el("span", { class: "here" }, "Layout"),
      el("span", { class: "level" }, "by offset; open a base or member to see its own"),
      el("span", { class: "spacer" }),
      el("a", { href: "#", onclick: (e) => { e.preventDefault(); state.open.clear(); renderTree(); } }, "Collapse all")
    );
    state.list = null;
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
      { class: "rows tree layout", role: "treegrid" },
      el("thead", {}, el("tr", {}, el("th", { class: "n" }, "Offset"), el("th", { class: "n" }, "Size"), el("th", {}, "Part"), el("th", {}, "Type"))),
      el("tbody")
    );
    const wrap = el("div", { class: "treewrap" }, table);
    $("main").replaceChildren(wrap);
    state.list = new RowList(table, table.tBodies[0], {
      count: () => state.rows.length,
      row: (i) => drawRow(state.rows[i]),
      text: (i) => {
        const { p, variant, offset, when } = state.rows[i];
        return p ? [at(offset, p), extent(p), label(p), p.type || ""].join("\t") : variant ? ["", "", `variant ${variant.name}`, when].join("\t") : "";
      },
      keep: (i) => state.rows[i].key,
      scroller: wrap,
      key: treeKeys({
        open: (i) => (state.rows[i].p && state.rows[i].p.expand != null ? state.rows[i].open : undefined),
        depth: (i) => state.rows[i].depth,
        toggle: (i) => toggle(state.rows[i].key, state.rows[i].p.expand),
      }),
    });
    const owned = owns();
    if (owned) {
      wrap.append(owned);
    }
  }

  function drawRow(r) {
    if (r.loading) {
      return el("tr", {}, el("td"), el("td"), el("td", { class: "tname muted" }, el("span", { class: "indent" }, indent(r.depth)), "…"), el("td"));
    }
    if (r.variant) {
      return el(
        "tr",
        { class: "variant" },
        el("td"),
        el("td"),
        el("td", { class: "tname" }, el("span", { class: "indent" }, indent(r.depth)), el("span", { class: "twisty leaf" }), el("span", { class: "muted" }, "variant "), el("span", { class: "label" }, r.variant.name)),
        el("td", { class: "muted" }, r.when)
      );
    }
    const p = r.p;
    const twisty =
      p.expand != null
        ? el(
            "span",
            {
              class: "twisty",
              role: "button",
              "aria-label": r.open ? "Collapse" : "Expand",
              onclick: (e) => {
                e.stopPropagation();
                toggle(r.key, p.expand);
              },
            },
            r.open ? "▾" : "▸"
          )
        : el("span", { class: "twisty leaf" });
    const hole = p.kind === "padding" || p.kind === "tail padding" || p.kind === "bit padding";
    return el(
      "tr",
      {
        class: hole ? "hole" : "",
        "aria-level": String(r.depth + 1),
        "aria-expanded": p.expand != null ? String(r.open) : undefined,
        ondblclick: () => p.expand != null && toggle(r.key, p.expand),
      },
      el("td", { class: "n" }, at(r.offset, p)),
      el("td", { class: "n" }, extent(p)),
      el("td", { class: "tname" }, el("span", { class: "indent" }, indent(r.depth)), twisty, el("span", { class: "label" + (hole ? " muted" : "") }, label(p))),
      el("td", { class: "mono type", title: p.type || "" }, p.type || "")
    );
  }

  /** What the type owns in the binary: its symbols, largest first, and the
   * methods it declares that have no code there. */
  function owns() {
    const o = state.layout.owns;
    if (!o) {
      return null;
    }
    const draw = (s) =>
      el(
        "tr",
        { class: s.folded ? "muted" : "" },
        el("td", { class: "n", title: `${s.file.toLocaleString()} bytes in the file, ${s.vm.toLocaleString()} in memory` }, Math.max(s.file, s.vm).toLocaleString()),
        el("td", { class: "mono" }, s.rva),
        el("td", { class: "label", title: s.folded ? "folded into another function's identical code: no bytes of its own" : s.kind }, hexcSymbolLink(state.file, s.name))
      );
    const table = el("table", { class: "rows owned" }, el("thead", {}, el("tr", {}, el("th", { class: "n" }, "Size"), el("th", {}, "RVA"), el("th", {}, "Symbol"))), el("tbody"));
    if (o.symbols.length) {
      new RowList(table, table.tBodies[0], {
        count: () => o.symbols.length,
        row: (i) => draw(o.symbols[i]),
        text: (i) => [Math.max(o.symbols[i].file, o.symbols[i].vm), o.symbols[i].rva, o.symbols[i].name].join("\t"),
        whole: o.symbols.length <= 200,
      });
    }
    return el(
      "section",
      { class: "owns" },
      el("h3", {}, `In the binary: ${o.functions} functions (${o.code.toLocaleString()} B of code), ${o.data.toLocaleString()} B of data`),
      o.symbols.length
        ? table
        : el("p", { class: "muted" }, "None of its code or data is in the binary."),
      o.absent.length
        ? el("p", { class: "muted" }, `Declared, with no code in the binary (inlined wherever called, or never called and removed): ${o.absent.join(", ")}`)
        : null
    );
  }

  function indent(depth) {
    const out = [];
    for (let i = 0; i < depth; i++) {
      out.push(el("span", { class: "guide none" }));
    }
    return out;
  }

  window.addEventListener("message", (e) => {
    const m = e.data;
    if (!m || !m.kind) {
      return;
    }
    if (m.kind === "failed") {
      if (!state.layout) {
        $("header").replaceChildren(el("div", { class: "title" }, el("span", { class: "name" }, "hexcavator failed")), el("div", { class: "path" }, m.message || ""));
      }
      return;
    }
    if (m.kind === "layout") {
      state.file = m.file;
      state.layout = m.layout;
      state.layouts.clear();
      state.asked.clear();
      render();
    } else if (m.kind === "inner") {
      state.layouts.set(m.ty, m.layout || { parts: [] });
      renderTree();
    }
  });
})();
