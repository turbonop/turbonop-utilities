// The data view: a datum's value read as its type (hexcavator data --json), as a
// tree beside its bytes as a debugger shows memory (db/dw/dd/dq). The two
// are linked: a member's bytes light up as it is pointed at, and a byte's
// member. Pointers are links to what they point into.
"use strict";

(function () {
  const vscode = typeof acquireVsCodeApi === "function" ? acquireVsCodeApi() : null;
  window.__hexcVscode = vscode;
  const post = (m) => vscode && vscode.postMessage(m);
  const $ = (id) => document.getElementById(id);
  const state = { message: null, mode: "both", unit: 1, open: new Set([""]), sel: null };
  const saved = vscode && vscode.getState();
  if (saved) {
    Object.assign(state, { mode: saved.mode || "both", unit: saved.unit || 1 });
  }
  const save = () => vscode && vscode.setState({ mode: state.mode, unit: state.unit });

  const data = () => state.message.data;
  /** Its bytes (kept, for the message they came in). */
  let read = { of: null, bytes: null };
  const bytes = () => {
    if (read.of !== data()) {
      const hex = data().bytes || "";
      const digit = (i) => {
        const c = hex.charCodeAt(i);
        return c <= 57 ? c - 48 : (c | 32) - 87;
      };
      const out = new Uint8Array(hex.length / 2);
      for (let i = 0; i < out.length; i++) {
        out[i] = digit(2 * i) * 16 + digit(2 * i + 1);
      }
      read = { of: data(), bytes: out };
    }
    return read.bytes;
  };
  const hexAddr = (n) => BigInt(data().address) + BigInt(n);
  const fmtAddr = (a) => a.toString(16).padStart(16, "0");

  // ------------------------------------------------------------- the tree

  /** Each value with its path (a key), depth, and parent's key. */
  function flatten(root, every) {
    const out = [];
    const walk = (v, key, depth) => {
      out.push({ v, key, depth });
      if (v.children && (every || state.open.has(key))) {
        v.children.forEach((c, i) => walk(c, key + "/" + i, depth + 1));
        if (v.elided) {
          out.push({ v: { name: `… ${v.elided.toLocaleString()} more`, kind: "elided", offset: v.offset, size: 0, text: "" }, key: key + "/more", depth: depth + 1 });
        }
      }
    };
    walk(root, "", 0);
    return out;
  }

  /** The leaf values (no children), for finding a byte's member. */
  function leaves(root) {
    const out = [];
    const walk = (v, key) => {
      if (v.children && v.children.length) {
        v.children.forEach((c, i) => walk(c, key + "/" + i));
      } else {
        out.push({ v, key });
      }
    };
    walk(root, "");
    return out;
  }

  /** What a pointer's target names, as a symbol to open (without +offset). */
  const symbolOf = (target) => String(target || "").replace(/\+0x[0-9a-f]+$/i, "");

  function targetLink(target) {
    return el(
      "a",
      {
        class: "target",
        href: "#",
        title: `Open ${symbolOf(target)} (Ctrl+click: in a page of its own); right-click for more`,
        "data-vscode-context": hexcSymbolContext(state.message.file, symbolOf(target)),
        onclick: (e) => {
          e.preventDefault();
          e.stopPropagation();
          post({ command: "inspect", name: symbolOf(target) });
        },
      },
      target
    );
  }

  // The lists that draw the value's tree and the bytes.
  let treeList = null;
  let hexRows = null;

  /** What refers to a datum asked for by its address. */
  function referrers(box, datum) {
    const all = datum.referrers;
    if (datum.referrersUnknown || !all.length) {
      box.append(el("p", { class: "note" }, datum.referrersUnknown ? `What refers to it isn't known: ${datum.referrersUnknown}` : "Nothing found refers to it."));
      return;
    }
    const list = el("div", {});
    new RowList(list, list, {
      count: () => all.length,
      row: (i) => el("div", { class: "prow" }, all[i].name.startsWith("[") ? all[i].name : targetLink(all[i].name), el("span", { class: "muted" }, " " + all[i].edge.replace("-", " "))),
      text: (i) => `${all[i].name}\t${all[i].edge.replace("-", " ")}`,
      height: 19,
      scroller: box,
      header: false,
    });
    box.append(el("div", { class: "ptrs" }, el("h3", {}, `What refers to it (${all.length.toLocaleString()})`), list));
  }

  /** A link to what is at an address no symbol names. */
  function addressLink(address) {
    return el(
      "a",
      {
        class: "target",
        href: "#",
        title: `Open what is at ${address}`,
        onclick: (e) => {
          e.preventDefault();
          e.stopPropagation();
          post({ command: "inspect", name: address, hint: "data" });
        },
      },
      address
    );
  }

  function renderTree(box) {
    const root = data().decoded;
    if (!root) {
      const { strings } = data();
      const why = data().kind === "unnamed" ? "Nothing names what is here: its bytes, and what is recognized in them." : null;
      if (data().ir) {
        box.append(el("p", { class: "note" }, "Its definition, as LLVM IR. (Its bytes are its value's records in the bitcode.)"), el("pre", {}, data().ir));
      } else {
        box.append(el("p", { class: "note" }, why || "No type for this datum in the debug information (a public, a string, or a compiler's table): its bytes only."));
      }
      if (data().referrers) {
        referrers(box, data());
      }
      if (strings && strings.length) {
        const row = (t) => `+${t.offset.toString(16).padEnd(6)} ${JSON.stringify(t.text)}${t.encoding === "utf-8" ? "" : ` (${t.encoding.toUpperCase()})`}`;
        const list = el("div", {});
        new RowList(list, list, {
          count: () => strings.length,
          row: (i) => el("div", { class: "prow", title: strings[i].text }, row(strings[i])),
          text: (i) => row(strings[i]),
          height: 19,
          scroller: box,
          header: false,
        });
        box.append(el("div", { class: "ptrs" }, el("h3", {}, `Text (${strings.length.toLocaleString()}, recognized)`), list));
      }
      return;
    }
    const rows = flatten(root);
    const table = el(
      "table",
      { class: "vtree", role: "treegrid" },
      el("thead", {}, el("tr", {}, el("th", {}, "Name"), el("th", {}, "Value"), el("th", {}, "Type"), el("th", { class: "n" }, "Offset"), el("th", { class: "n" }, "Size"))),
      el("tbody")
    );
    const labelOf = (v) => (v.kind === "padding" ? "(padding)" : v.name || v.type || "");
    const draw = (r) => {
      const v = r.v;
      const open = state.open.has(r.key);
      const twisty = v.children && v.children.length ? el("span", { class: "twisty", onclick: (e) => { e.stopPropagation(); toggle(r.key); } }, open ? "▾" : "▸") : el("span", { class: "twisty leaf" });
      const bits = v.bits ? el("span", { class: "muted" }, ` :${v.bits[1]} @bit ${v.bits[0]}`) : null;
      if (v.kind === "elided") {
        const all = el("a", { href: "#", class: "showall", onclick: (e) => { e.preventDefault(); e.stopPropagation(); post({ command: "allElements" }); } }, "Show all of them");
        return el(
          "tr",
          { class: "k-elided", "data-key": r.key, "aria-level": String(r.depth + 1) },
          el("td", { class: "vname" }, el("span", { class: "indent" }, " ".repeat(r.depth * 3)), twisty, el("span", { class: "label" }, v.name)),
          el("td", { class: "vval", colspan: "4" }, vscode ? all : null)
        );
      }
      const value = [v.text ? el("span", { class: "val k-" + v.kind }, v.text) : null, v.targetName ? [" ", targetLink(v.targetName)] : null];
      return el(
        "tr",
        {
          class: "k-" + v.kind,
          "data-key": r.key,
          onmouseenter: () => lightBytes(v.offset, v.size),
          onmouseleave: () => lightBytes(-1, 0),
          "aria-level": String(r.depth + 1),
          "aria-expanded": v.children && v.children.length ? String(open) : undefined,
          ondblclick: () => v.children && toggle(r.key),
        },
        el("td", { class: "vname" }, el("span", { class: "indent" }, " ".repeat(r.depth * 3)), twisty, el("span", { class: "label", title: labelOf(v) }, labelOf(v)), bits),
        el("td", { class: "vval", title: v.text || "" }, value),
        el("td", { class: "vtype muted", title: v.type || "" }, v.name ? v.type : ""),
        el("td", { class: "n muted" }, "+" + Number(v.offset).toString(16)),
        el("td", { class: "n muted" }, v.size ? String(v.size) : "")
      );
    };
    const list = new RowList(table, table.tBodies[0], {
      count: () => rows.length,
      row: (i) => draw(rows[i]),
      text: (i) => {
        const v = rows[i].v;
        return [labelOf(v), [v.text, v.targetName].filter(Boolean).join(" "), v.type || "", "+" + Number(v.offset).toString(16), v.size].join("\t");
      },
      scroller: box,
      whole: rows.length <= 200,
      // (Its bytes are marked beside it.)
      select: (i) => {
        state.sel = rows[i].key;
        if (hexRows) {
          hexRows.redraw();
        }
      },
      key: treeKeys({
        open: (i) => (rows[i].v.children && rows[i].v.children.length ? state.open.has(rows[i].key) : undefined),
        depth: (i) => rows[i].depth,
        toggle: (i) => toggle(rows[i].key),
      }),
      find: finder(root),
    });
    treeList = { list, rows };
    list.put(rows.findIndex((r) => r.key === state.sel));
    box.append(
      el(
        "div",
        { class: "tablebar" },
        el("a", { href: "#", onclick: (e) => { e.preventDefault(); expandAll(root, ""); render(); } }, "Expand all"),
        el("a", { href: "#", onclick: (e) => { e.preventDefault(); state.open = new Set([""]); render(); } }, "Collapse all")
      ),
      table
    );
  }

  /** What Ctrl+F looks in: every value, in those closed too. */
  function finder(root) {
    let every = null;
    return {
      start: (done) => {
        every = every || flatten(root, true);
        done();
      },
      count: () => every.length,
      text: (i) => [every[i].v.name, every[i].v.text, every[i].v.targetName, every[i].v.type].filter(Boolean).join("\n"),
      go: (i) => {
        const key = every[i].key;
        let shut = false;
        for (let up = key; up; ) {
          up = up.slice(0, up.lastIndexOf("/"));
          shut = shut || !state.open.has(up);
          state.open.add(up);
        }
        if (shut) {
          render();
        }
        treeList.list.move(treeList.rows.findIndex((r) => r.key === key), false, "center");
      },
    };
  }

  function expandAll(v, key) {
    if (v.children) {
      state.open.add(key);
      v.children.forEach((c, i) => expandAll(c, key + "/" + i));
    }
  }

  function toggle(key) {
    if (state.open.has(key)) {
      state.open.delete(key);
    } else {
      state.open.add(key);
    }
    render();
  }

  // -------------------------------------------------------------- the hex

  function renderHex(box) {
    const b = bytes();
    const unit = state.unit;
    const pointers = new Map();
    for (const p of data().pointers || []) {
      for (let i = 0; i < p.size; i++) {
        pointers.set(p.offset + i, p);
      }
    }
    const asciiOf = (line) => Array.from(b.subarray(line, line + 16), (x) => (x >= 0x20 && x < 0x7f ? String.fromCharCode(x) : ".")).join("");
    const draw = (line) => {
      const selected = state.sel !== null ? findByKey(state.sel) : null;
      const cells = [];
      for (let i = line; i < Math.min(line + 16, b.length); i += unit) {
        // A unit's bytes, little-endian, as one number.
        let text = "";
        for (let k = Math.min(unit, b.length - i) - 1; k >= 0; k--) {
          text += b[i + k].toString(16).padStart(2, "0");
        }
        const p = pointers.get(i);
        const inSel = selected && i >= selected.offset && i < selected.offset + Math.max(selected.size, 1);
        cells.push(
          el(
            "span",
            {
              class: "b" + (p ? " ptr" : "") + (inSel ? " sel" : "") + ((i - line) === 8 && unit < 8 ? " gap" : ""),
              "data-off": String(i),
              title: p ? `+${i.toString(16)}: → ${p.target}${p.name ? " " + p.name : ""}` : `+${i.toString(16)}`,
              onmouseenter: () => lightMember(i),
              onmouseleave: () => lightMember(-1),
              onclick: () => {
                if (p && p.name) {
                  post({ command: "inspect", name: symbolOf(p.name) });
                }
              },
            },
            text
          )
        );
      }
      return el("div", { class: "hrow" }, el("span", { class: "addr" }, fmtAddr(hexAddr(line))), el("span", { class: "cells u" + unit }, cells), el("span", { class: "ascii" }, asciiOf(line)));
    };
    const hexBox = el("div", { class: "hex" });
    hexRows = new RowList(hexBox, hexBox, {
      count: () => Math.ceil(b.length / 16),
      row: (i) => draw(i * 16),
      text: (i) => `${fmtAddr(hexAddr(i * 16))}  ${Array.from(b.subarray(i * 16, i * 16 + 16), (x) => x.toString(16).padStart(2, "0")).join(" ")}  ${asciiOf(i * 16)}`,
      height: 19,
      scroller: box,
      header: false,
    });
    box.append(hexBox);
    const ps = data().pointers || [];
    if (ps.length) {
      const pointer = (p) => el("div", { class: "prow" }, el("span", { class: "muted" }, "+" + p.offset.toString(16).padEnd(6)), " ", p.name || !Number(p.target) ? el("span", { class: "num" }, p.target) : addressLink(p.target), " ", p.name ? targetLink(p.name) : el("span", { class: "muted" }, p.text ? JSON.stringify(p.text) : "(no symbol)"));
      const list = el("div", {});
      new RowList(list, list, {
        count: () => ps.length,
        row: (i) => pointer(ps[i]),
        text: (i) => `+${ps[i].offset.toString(16)}\t${ps[i].target}\t${ps[i].name || ps[i].text || ""}`,
        height: 19,
        scroller: box,
        header: false,
      });
      box.append(
        el(
          "div",
          { class: "ptrs" },
          el("h3", {}, `Pointers (${ps.length.toLocaleString()}, ${ps[0].likely ? "likely: words that are addresses in the image, which doesn't record them" : "from base relocations"})`),
          list
        )
      );
    }
    if (data().read < data().vm) {
      box.append(el("p", { class: "note" }, `The first ${data().read.toLocaleString()} of ${data().vm.toLocaleString()} bytes. `, el("a", { href: "#", id: "readall", onclick: (e) => { e.preventDefault(); post({ command: "readAll", size: data().vm }); } }, "Read all of them")));
    }
  }

  function findByKey(key) {
    let v = data().decoded;
    if (!v) {
      return null;
    }
    for (const part of key.split("/").slice(1)) {
      v = v.children && v.children[Number(part)];
      if (!v) {
        return null;
      }
    }
    return v;
  }

  function lightBytes(offset, size) {
    for (const c of document.querySelectorAll(".hex .b.hot")) {
      c.classList.remove("hot");
    }
    if (offset < 0) {
      return;
    }
    for (const c of document.querySelectorAll(".hex .b")) {
      const o = Number(c.getAttribute("data-off"));
      if (o + state.unit > offset && o < offset + Math.max(size, 1)) {
        c.classList.add("hot");
      }
    }
  }

  let leafCache = null;
  function lightMember(offset) {
    for (const r of document.querySelectorAll(".vtree tr.hot")) {
      r.classList.remove("hot");
    }
    const info = $("byteinfo");
    if (offset < 0 || !data().decoded) {
      if (info) {
        info.textContent = "";
      }
      return;
    }
    leafCache = leafCache || leaves(data().decoded);
    // The deepest value holding the byte: its row (if shown) and its path.
    const hit = leafCache.filter((l) => l.v.size > 0 && offset >= l.v.offset && offset < l.v.offset + l.v.size).pop();
    if (!hit) {
      return;
    }
    let key = hit.key;
    while (key && !document.querySelector(`.vtree tr[data-key="${key}"]`)) {
      key = key.slice(0, key.lastIndexOf("/"));
    }
    const row = document.querySelector(`.vtree tr[data-key="${key}"]`);
    if (row) {
      row.classList.add("hot");
    }
    if (info) {
      info.textContent = `+${offset.toString(16)}: ${pathOf(hit.key)}${hit.v.text ? " = " + hit.v.text : ""}`;
    }
  }

  function pathOf(key) {
    let v = data().decoded;
    const names = [];
    for (const part of key.split("/").slice(1)) {
      v = v.children[Number(part)];
      names.push(v.kind === "padding" ? "(padding)" : v.name.startsWith("[") ? v.name : (names.length ? "." : "") + v.name);
    }
    return names.join("").replace(/^\./, "") || data().name;
  }

  // ----------------------------------------------------------------- page

  function render() {
    const m = state.message;
    if (!m) {
      return;
    }
    if (m.error) {
      $("header").replaceChildren(el("div", { class: "title" }, el("span", { class: "name" }, m.name || "")));
      $("toolbar").replaceChildren();
      $("body").replaceChildren(el("p", { class: "note error" }, m.error));
      return;
    }
    const d = data();
    leafCache = null;
    $("header").replaceChildren(
      el("div", { class: "title" }, el("span", { class: "name", title: d.name }, d.name), el("span", { class: "path", title: m.file }, baseName(m.file))),
      el("div", { class: "facts muted" }, [d.section, `${d.vm} bytes`, d.file < d.vm ? `${d.file} in the file` : null, d.address, d.decoded ? d.decoded.type : d.kind].filter(Boolean).join(" · ")),
      el(
        "div",
        { class: "actions" },
        vscode && m.base ? el("button", { class: "icon", title: `What differs of it in ${m.base}, and here`, "aria-label": "Before and After", onclick: () => post({ command: "beforeAfter", name: d.name }) }, "Before and After") : null,
        vscode ? el("button", { class: "icon", title: "Copy the bytes as hex", "aria-label": "Copy the bytes as hex", onclick: () => post({ command: "copy", text: d.bytes }) }, "Copy Bytes") : null,
        vscode ? el("button", { class: "icon", title: "Run hexcavator again", "aria-label": "Run hexcavator again", onclick: () => post({ command: "refresh" }) }, "⟳") : null
      )
    );
    const seg = (options, value, onchange, title) =>
      el("span", { class: "segmented", title }, options.map(([v, label]) => el("button", { class: v === value ? "on" : "", onclick: () => onchange(v) }, label)));
    $("toolbar").replaceChildren(
      seg([["both", "Both"], ["typed", "Typed"], ["hex", "Hex"]], state.mode, (v) => { state.mode = v; save(); render(); }, "What to show"),
      state.mode !== "typed" ? seg([[1, "db"], [2, "dw"], [4, "dd"], [8, "dq"]], state.unit, (v) => { state.unit = v; save(); render(); }, "Bytes, words, doublewords, or quadwords (little-endian)") : null,
      el("span", { class: "spacer" }),
      el("span", { id: "byteinfo", class: "muted" })
    );
    const body = $("body");
    // (Drawn again as a row opens, say: scrolled where it was.)
    const at = new Map([...body.children].map((p) => [p.className, p.scrollTop]));
    const focused = document.activeElement && document.activeElement.classList.contains("vtree");
    body.replaceChildren();
    hexRows = null;
    body.className = "mode-" + state.mode;
    if (state.mode !== "hex") {
      const box = el("div", { class: "pane typed" });
      renderTree(box);
      body.append(box);
    }
    if (state.mode !== "typed") {
      const box = el("div", { class: "pane hexpane" });
      renderHex(box);
      body.append(box);
    }
    for (const [name, top] of at) {
      const pane = [...body.children].find((p) => p.className === name);
      if (pane && top) {
        liveLists().forEach((l) => l.paint());
        pane.scrollTop = top;
        liveLists().forEach((l) => l.paint());
      }
    }
    if (focused && treeList) {
      treeList.list.table.focus({ preventScroll: true });
    }
  }

  window.addEventListener("message", (e) => {
    const m = e.data;
    if (!m || m.kind !== "data") {
      return;
    }
    const shown = state.message;
    state.message = m;
    // (Read again, all of it: open where it was.)
    const same = shown && !m.error && shown.file === m.file && shown.data && shown.data.name === m.data.name;
    if (!same) {
      state.open = new Set([""]);
      state.sel = null;
    }
    render();
  });
})();
