// The disassembly view: a function's code (hexcavator disasm --json) as
// a listing (raw), by basic block, with its source lines, or as a graph of
// its blocks. Labels and calls are links; it talks to the extension through
// messages (disassemble, openSource, openText, copy, mode).
"use strict";

(function () {
  const vscode = typeof acquireVsCodeApi === "function" ? acquireVsCodeApi() : null;
  window.__hexcVscode = vscode;
  const post = (m) => vscode && vscode.postMessage(m);
  const $ = (id) => document.getElementById(id);
  const MODES = [
    ["raw", "Raw"],
    ["blocks", "Blocks"],
    ["source", "Source"],
    ["graph", "Graph"],
  ];
  const state = { message: null, mode: "blocks", bytes: false, zoom: 1, flash: null, reg: null, part: 0 };
  const saved = vscode && vscode.getState();
  if (saved) {
    Object.assign(state, { mode: saved.mode || state.mode, bytes: !!saved.bytes, zoom: saved.zoom || 1, vars: saved.vars !== false });
  }
  const save = () => vscode && vscode.setState({ mode: state.mode, bytes: state.bytes, zoom: state.zoom, vars: state.vars });
  if (state.vars === undefined) {
    state.vars = true;
  }

  // (A .NET method compiled ahead of time has native code beside its IL:
  // part 0 is the listing itself, the rest its pieces of native code.)
  const parts = () => [state.message.listing, ...(state.message.listing.native || [])];
  const listing = () => parts()[state.part] || state.message.listing;
  const hasCode = () => Array.isArray(listing().lines);
  const hex = (a) => a.replace(/^0x/, "");

  // --------------------------------------------------------------- tokens

  const REG = /^(?:[re]?[abcd]x|[abcd][lh]|[re]?(?:si|di|sp|bp|ip)|sil|dil|spl|bpl|r(?:[89]|1[0-5])[dwb]?|[xyz]mm(?:[12]?\d|3[01])|k[0-7]|[cdefgs]s|st\(\d\)|[wx](?:[12]?\d|30)|[wx]zr|w?sp|[qdshbv](?:[12]?\d|3[01])|lr|fp|nzcv)$/i;

  /** Whether `word` is a register of the listing's instruction set. */
  function isRegister(word) {
    switch (listing().isa) {
      case "msil":
      case "jvm":
        return false;
      case "dalvik":
        return /^v\d+$/.test(word);
      default:
        return REG.test(word);
    }
  }

  /** The IL that `line` starts the native code of, as rows above it. */
  const ilOf = (line) => (line.il || []).map((text) => ({ make: () => el("div", { class: "ln il" }, el("span", { class: "ins muted" }, "; " + text)), text: "; " + text }));

  /** A link to the code of `name`, shown as `text`. */
  const calleeLink = (text, name) =>
    el(
      "a",
      {
        class: "callee",
        href: "#",
        title: `Disassemble ${name} (Ctrl+click: in a page of its own); right-click for more`,
        "data-vscode-context": hexcSymbolContext(state.message.file, name, "code"),
        onclick: (e) => {
          e.preventDefault();
          post({ command: "disassemble", name });
        },
      },
      text
    );

  /** An instruction's text, colored, its labels and its call's callee links. */
  function instruction(line) {
    if (listing().isa === "llvm-ir") {
      return irInstruction(line);
    }
    // (A WebAssembly one's is indented by the blocks it is in.)
    const m = /^(\s*\S+)(\s*)(.*)$/.exec(line.text) || [line.text, line.text, "", ""];
    const out = [el("span", { class: "mn" + (line.flow !== "next" ? " flow-" + line.flow : "") }, m[1]), m[2]];
    let ops = m[3];
    // (Bytecode's names it by its class and descriptor, after a DEX file's
    // registers and before its number: `callee` is what it is found by.)
    const called = line.callee && /^(\{[^}]*\}, |)(.*?)( \/\/ .*|)$/.exec(ops);
    if (called) {
      out.push(called[1], calleeLink(called[2], line.callee), el("span", { class: "muted" }, called[3]));
      return out;
    }
    // (WebAssembly's names its callee after the function's index.)
    const indexed = line.target && /^call\b|^return_call\b/.test(m[1].trim()) && /^(\d+ )<(.*)>$/.exec(ops);
    if (indexed) {
      out.push(indexed[1]);
      ops = indexed[2];
    }
    // A direct call's operand is its callee's name: a link to its code.
    // (Unless it has none: an address, or a place in memory.)
    if (indexed || (line.flow === "call" && line.target && ops && (ops.startsWith("[native] ") || !/^[\[{]/.test(ops)) && !/^(?:0x)?[0-9a-f]+h?$/i.test(ops))) {
      out.push(calleeLink(ops, ops));
      return out;
    }
    // Operands: labels, registers, numbers, the rest as is.
    const parts = ops.split(/(\bL\d+\b|[A-Za-z_][\w()]*|#?-?(?:0x[0-9a-fA-F]+|[0-9][0-9a-fA-F]*h|\d+)\b|[\[\],+\-*!{}#])/);
    for (const p of parts) {
      if (!p) {
        continue;
      }
      if (/^L\d+$/.test(p) && labelBlock(p) !== null) {
        out.push(el("a", { class: "lbl", href: "#", onclick: (e) => { e.preventDefault(); goToLabel(p); } }, p));
      } else if (isRegister(p)) {
        out.push(regSpan(p));
      } else if (/^#?-?(?:0x[0-9a-fA-F]+|[0-9][0-9a-fA-F]*h|\d+)$/.test(p)) {
        out.push(el("span", { class: "num" }, p));
      } else {
        out.push(p);
      }
    }
    return out;
  }

  /** LLVM IR's: its values light as registers do, and what it names by `@` is
   *  a link to its code. */
  function irInstruction(line) {
    return irParts(line.text).map(({ kind, text }) => {
      switch (kind) {
        case "operation":
          return el("span", { class: "mn" + (line.flow !== "next" ? " flow-" + line.flow : "") }, text);
        case "value":
          return regSpan(text);
        case "label":
          return labelBlock(text) === null ? text : el("a", { class: "lbl", href: "#", onclick: (e) => { e.preventDefault(); goToLabel(text); } }, text);
        case "number":
          return el("span", { class: "num" }, text);
        case "symbol": {
          // (Its name without the `@`, and the quotes.)
          const name = text.replace(/^@"?|"$/g, "");
          if (line.flow !== "call" || name.startsWith("llvm.")) {
            return text;
          }
          return el(
            "a",
            {
              class: "callee",
              href: "#",
              title: `Disassemble ${name} (Ctrl+click: in a page of its own); right-click for more`,
              "data-vscode-context": hexcSymbolContext(state.message.file, name, "code"),
              onclick: (e) => {
                e.preventDefault();
                post({ command: "disassemble", name });
              },
            },
            text
          );
        }
        default:
          return text;
      }
    });
  }

  /** A register, by its family: hovering lights every use; a click pins it. */
  function regSpan(name) {
    const family = registerFamily(name);
    return el(
      "span",
      {
        class: "reg" + (state.reg === family ? " pinned" : ""),
        "data-reg": family,
        title: state.reg === family ? "Click to stop highlighting" : `Click to highlight every ${family} (and its parts)`,
        onmouseenter: () => lightRegister(family, "lit"),
        onmouseleave: () => lightRegister(null, "lit"),
        onclick: (e) => {
          e.stopPropagation();
          state.reg = state.reg === family ? null : family;
          lightRegister(state.reg, "pinned");
        },
      },
      name
    );
  }

  function lightRegister(family, cls) {
    for (const r of document.querySelectorAll(".reg." + cls)) {
      r.classList.remove(cls);
    }
    if (family) {
      for (const r of document.querySelectorAll(`.reg[data-reg="${family}"]`)) {
        r.classList.add(cls);
      }
    }
  }

  let labelIndex = new Map();
  function labelBlock(name) {
    return labelIndex.has(name) ? labelIndex.get(name) : null;
  }

  function goToLabel(name) {
    const b = labelBlock(name);
    if (b === null) {
      return;
    }
    state.flash = b;
    let target = /** @type {HTMLElement} */ (document.querySelector(`[data-block="${b}"]`));
    if (target) {
      target.scrollIntoView({ block: state.mode === "graph" ? "center" : "start", inline: "center", behavior: "smooth" });
    } else {
      target = /** @type {HTMLElement} */ (drawBlock(b));
    }
    if (target) {
      target.classList.remove("flash");
      void target.offsetWidth;
      target.classList.add("flash");
    }
  }

  // ---------------------------------------------------------------- views

  // The listing's rows ({ make, text, block }: the block it starts, if any),
  // and what draws them: a short listing whole, its text to select as any
  // is; past LONG lines, only the lines in view.
  const LONG = 2000;
  let shown = null;

  /** Puts `rows` on the page, in an element of class `cls`. */
  function putLines(body, cls, rows, long) {
    const box = el("div", { class: "code " + cls });
    const draw = (r) => {
      const e = r.make();
      if (r.block !== undefined) {
        e.setAttribute("data-block", String(r.block));
      }
      return e;
    };
    if (long) {
      // (As wide as its longest line, whichever are drawn.)
      box.style.minWidth = `${rows.reduce((n, r) => Math.max(n, Math.min(r.text.length, 500)), 0) + 16}ch`;
    }
    shown = {
      rows,
      list: new RowList(box, box, {
        count: () => rows.length,
        row: (i) => draw(rows[i]),
        text: (i) => rows[i].text,
        height: 19,
        whole: !long,
        prose: !long,
        scroller: body,
        header: false,
      }),
    };
    body.append(box);
    shown.list.paint();
  }

  /** Scrolls to where block `k` starts, in a listing with only some lines drawn. */
  function drawBlock(k) {
    const i = shown ? shown.rows.findIndex((r) => r.block === k) : -1;
    if (i < 0) {
      return null;
    }
    shown.list.reveal(i, "center");
    return document.querySelector(`[data-block="${k}"]`);
  }

  /** A line's row, `opts` as lineRow's. */
  const lineText = (line, label) => `${hex(line.address)}  ${state.bytes ? line.bytes + "  " : ""}${label ? label + ": " : ""}${line.text}${varText(line)}`;
  const lineOf = (line, opts) => ({ make: () => lineRow(line, opts), text: lineText(line, opts && opts.label) });
  const isLong = () => listing().lines.length > LONG;

  /** The block each line is in, and each block's label (or the entry's name). */
  function blockOfLines() {
    const of = new Array(listing().lines.length).fill(0);
    listing().blocks.forEach((b, k) => {
      for (let i = b.firstInstruction; i < b.firstInstruction + b.instructionCount; i++) {
        of[i] = k;
      }
    });
    return of;
  }

  const blockName = (k) => listing().blocks[k].label || (k === 0 ? "entry" : `block ${k}`);

  function lineRow(line, opts) {
    return el(
      "div",
      { class: "ln", "data-address": line.address },
      el("span", { class: "addr" }, hex(line.address)),
      state.bytes ? el("span", { class: "bytes" }, line.bytes.replace(/(..)(?!$)/g, "$1 ")) : null,
      opts && opts.label !== undefined ? el("span", { class: "lab" }, opts.label ? opts.label + ":" : "") : null,
      el("span", { class: "ins" }, instruction(line)),
      varNote(line)
    );
  }

  // ------------------------------------------------------------ variables

  /** The variables' notes for a line (as windbg shows them), or null. */
  function varNotes(line) {
    const vars = listing().variables;
    if (!state.vars || !Array.isArray(vars) || !vars.length) {
      return [];
    }
    return annotate(line.text, BigInt(line.address), vars, listing().isa);
  }

  const varText = (line) => {
    const notes = varNotes(line);
    return notes.length ? "  ; " + notes.join(", ") : "";
  };

  function varNote(line) {
    const notes = varNotes(line);
    return notes.length ? el("span", { class: "vars", title: notes.join("\n") }, "; " + notes.join(", ")) : null;
  }

  function renderVariables(box) {
    const vars = listing().variables;
    if (!state.vars || !Array.isArray(vars) || !vars.length) {
      return;
    }
    const at = (r) => `[${r.base}${r.offset < 0 ? "-" : "+"}${Math.abs(r.offset).toString(16)}h]`;
    // (In memory, or where a pointer there points.)
    const place = (r) =>
      r.register !== undefined
        ? r.field !== undefined
          ? `${r.register} (at +${r.field})`
          : r.register
        : r.pointer
          ? `[${at(r.pointer)}]`
          : at(r);
    const rows = vars.map((v) =>
      el(
        "tr",
        {},
        el("td", { class: "vname" }, v.name, v.param ? el("span", { class: "muted" }, " (param)") : null, v.inlined ? el("span", { class: "muted" }, " (inlined)") : null),
        el("td", { class: "muted" }, v.type),
        el(
          "td",
          {},
          v.ranges.map((r, i) => [i ? ", " : "", el("span", { class: "reg-like", title: `${hex(r.start)} to ${hex(r.end)}${r.gaps.length ? ` (${plural(r.gaps.length, "gap")})` : ""}` }, place(r)), el("span", { class: "muted" }, ` ${hex(r.start)}–${hex(r.end)}`)])
        )
      )
    );
    box.append(
      el(
        "details",
        { class: "varlist", open: state.varsOpen ? true : undefined, ontoggle: (e) => (state.varsOpen = e.target.open) },
        el("summary", {}, `Variables (${vars.length}) — where each lives (from the debug information)`),
        el("table", {}, rows)
      )
    );
  }

  /** What of the function isn't instructions, as a row (none: no rows). */
  function rest() {
    const r = listing().rest;
    if (!r) {
      return [];
    }
    const text = "(not instructions) " + r.bytes.replace(/(..)(?!$)/g, "$1 ");
    return [{ make: () => el("div", { class: "ln rest" }, el("span", { class: "addr" }, hex(r.address)), el("span", { class: "ins muted" }, text)), text: `${hex(r.address)}  ${text}` }];
  }

  /** `rows`, the first of them where block `k` starts (null: none does). */
  function withBlock(rows, k) {
    if (k !== null) {
      rows[0].block = k;
    }
    return rows;
  }

  function renderRaw(body) {
    const of = blockOfLines();
    const blocks = listing().blocks;
    const rows = listing().lines.flatMap((line, i) => withBlock([...ilOf(line), lineOf(line, { label: line.label || "" })], blocks[of[i]].firstInstruction === i ? of[i] : null));
    putLines(body, "raw", [...rows, ...rest()], isLong());
  }

  function edgeText(b) {
    const names = { taken: "taken", "not-taken": "else", jump: "jump", next: "falls into" };
    return b.successors.map((s) => [names[s.edge] || s.edge, blockName(s.block), s.block]);
  }

  function successorLinks(b) {
    const edges = edgeText(b);
    if (!edges.length) {
      return el("span", { class: "muted" }, "(leaves the function)");
    }
    return edges.map(([what, name, k], i) => [
      i ? " · " : "",
      el("span", { class: "muted" }, what + " "),
      el("a", { class: "lbl", href: "#", onclick: (e) => { e.preventDefault(); goToBlock(k); } }, name),
    ]);
  }

  function goToBlock(k) {
    const name = listing().blocks[k].label;
    if (name) {
      goToLabel(name);
      return;
    }
    const target = document.querySelector(`[data-block="${k}"]`);
    if (target) {
      target.scrollIntoView({ block: "center", inline: "center", behavior: "smooth" });
    } else {
      drawBlock(k);
    }
  }

  function renderBlocks(body) {
    const l = listing();
    const from = l.blocks.map(() => []);
    l.blocks.forEach((b, j) => new Set(b.successors.map((s) => s.block)).forEach((k) => from[k] && from[k].push(j)));
    const title = (b, k) => (b.label ? b.label + ":" : k === 0 ? l.name + ":" : "");
    const head = (b, k) =>
      el(
        "div",
        { class: "bhead" },
        el("span", { class: "bname" }, title(b, k)),
        from[k].length ? el("span", { class: "from muted" }, "from ", from[k].map((j, i) => [i ? ", " : "", el("a", { class: "lbl", href: "#", onclick: (e) => { e.preventDefault(); goToBlock(j); } }, blockName(j))])) : null
      );
    const foot = (b) => el("div", { class: "bfoot" }, "↳ ", successorLinks(b));
    const headText = (b, k) => `${title(b, k)}${from[k].length ? "  from " + from[k].map(blockName).join(", ") : ""}`;
    const footText = (b) => "↳ " + (edgeText(b).map(([what, name]) => `${what} ${name}`).join(" · ") || "(leaves the function)");
    const linesOf = (b) => l.lines.slice(b.firstInstruction, b.firstInstruction + b.instructionCount);
    // (Long: each block's lines are rows, one after another; short: each
    // block a panel of its own.)
    const rows = isLong()
      ? l.blocks.flatMap((b, k) => [{ make: () => head(b, k), text: headText(b, k), block: k }, ...linesOf(b).flatMap((line) => [...ilOf(line), lineOf(line)]), { make: () => foot(b), text: footText(b) }])
      : l.blocks.map((b, k) => ({
          make: () => el("section", { class: "block" }, head(b, k), linesOf(b).flatMap((line) => [...ilOf(line).map((row) => row.make()), lineRow(line)]), foot(b)),
          text: [headText(b, k), ...linesOf(b).flatMap((line) => [...ilOf(line).map((row) => row.text), lineText(line)]), footText(b)].join("\n"),
          block: k,
        }));
    putLines(body, "blocks", [...rows, ...rest()], isLong());
  }

  function renderSource(body) {
    const l = listing();
    const files = l.sources || [];
    const sources = state.message.sources || [];
    const of = blockOfLines();
    const rows = [];
    if (!files.length) {
      body.append(el("p", { class: "note" }, "No line information for this function in its debug information."));
    }
    let last = null;
    l.lines.forEach((line, i) => {
      const src = line.sourceIndex === undefined ? null : [line.sourceIndex, line.line];
      const key = src ? src.join(":") : "";
      if (key !== last) {
        last = key;
        if (src) {
          const [fi, n] = src;
          const text = sources[fi] && sources[fi].lines ? sources[fi].lines[n - 1] : null;
          const missing = text === null || text === undefined;
          const at = `${baseName(files[fi])}:${n}`;
          const make = () =>
            el(
              "div",
              { class: "src" },
              el(
                "a",
                {
                  class: "where",
                  href: "#",
                  title: `${files[fi]}:${n}`,
                  onclick: (e) => {
                    e.preventDefault();
                    post({ command: "openSource", file: files[fi], line: n });
                  },
                },
                at
              ),
              el("span", { class: "stext" + (missing ? " muted" : "") }, missing ? "(source not found on this machine)" : text.replace(/\t/g, "    ") || " ")
            );
          rows.push({ make, text: `${at}  ${missing ? "" : text}` });
        } else if (files.length) {
          rows.push({ make: () => el("div", { class: "src" }, el("span", { class: "where muted" }, "(no line)")), text: "(no line)" });
        }
      }
      rows.push(...withBlock([...ilOf(line), lineOf(line, { label: line.label || "" })], l.blocks[of[i]].firstInstruction === i ? of[i] : null));
    });
    putLines(body, "source", [...rows, ...rest()], isLong());
  }

  // ---------------------------------------------------------------- graph

  let measure = null;
  function charWidth() {
    if (!measure) {
      const probe = el("span", { class: "gprobe" }, "0".repeat(100));
      document.body.append(probe);
      measure = probe.getBoundingClientRect().width / 100 || 7.2;
      probe.remove();
    }
    return measure;
  }

  function renderGraph(body) {
    const l = listing();
    const cw = charWidth();
    const lineH = 17;
    const sizes = l.blocks.map((b, k) => {
      const lines = l.lines.slice(b.firstInstruction, b.firstInstruction + b.instructionCount);
      const longest = Math.max(blockName(k).length + 2, ...lines.map((x) => x.text.length + (state.bytes ? x.bytes.length * 1.5 + 2 : 0) + 10));
      return { w: Math.min(720, Math.ceil(longest * cw) + 20), h: (lines.length + 1) * lineH + 12 };
    });
    const edges = [];
    l.blocks.forEach((b, k) => b.successors.forEach((s) => edges.push({ from: k, to: s.block, kind: s.edge })));
    const g = layoutGraph(l.blocks.length, sizes, edges);
    const canvas = el("div", { class: "gcanvas" });
    canvas.style.width = g.width + "px";
    canvas.style.height = g.height + "px";
    const lines = svgEl("svg", { class: "gedges", width: g.width, height: g.height });
    const defs = svgEl("defs");
    for (const kind of ["taken", "not-taken", "jump", "next"]) {
      const marker = svgEl("marker", { id: "arrow-" + kind, viewBox: "0 0 10 10", refX: "9", refY: "5", markerWidth: "7", markerHeight: "7", orient: "auto-start-reverse" });
      marker.append(svgEl("path", { d: "M0,0 L10,5 L0,10 z", class: "head " + kind }));
      defs.append(marker);
    }
    lines.append(defs);
    for (const e of g.edges) {
      lines.append(svgEl("path", { d: edgePath(e), class: "edge " + e.kind + (e.back ? " back" : ""), "marker-end": `url(#arrow-${e.kind})`, "data-from": e.from, "data-to": e.to }));
    }
    canvas.append(lines);
    const nodes = new Map();
    g.nodes.forEach((n, k) => {
      const b = l.blocks[k];
      const node = el(
        "div",
        {
          class: "gnode" + (k === 0 ? " entry" : "") + (b.successors.length ? "" : " exit"),
          "data-block": String(k),
          onmouseenter: () => highlight(k, true),
          onmouseleave: () => highlight(k, false),
        },
        el("div", { class: "ghead" }, el("span", { class: "bname" }, k === 0 && !b.label ? l.name : blockName(k)), el("span", { class: "muted" }, hex(l.lines[b.firstInstruction].address))),
        l.lines.slice(b.firstInstruction, b.firstInstruction + b.instructionCount).map((line, i) =>
          el("div", { class: "gline", "data-line": String(b.firstInstruction + i) }, state.bytes ? el("span", { class: "bytes" }, line.bytes) : null, el("span", { class: "ins" }, instruction(line)), varNote(line))
        )
      );
      Object.assign(node.style, { left: n.x + "px", top: n.y + "px", width: n.w + "px", minHeight: n.h + "px" });
      canvas.append(node);
      nodes.set(k, node);
    });
    findOnly(
      canvas,
      {
        count: () => l.lines.length,
        text: (i) => lineText(l.lines[i], l.lines[i].label),
        go: (i) => {
          for (const e of canvas.querySelectorAll(".gline.hit")) {
            e.classList.remove("hit");
          }
          const line = canvas.querySelector(`.gline[data-line="${i}"]`);
          line.classList.add("hit");
          line.scrollIntoView({ block: "center", inline: "center" });
        },
      },
      nodes
    );
    const wrap = el("div", { class: "gwrap" }, canvas);
    applyZoom(canvas);
    body.append(wrap);
    // Drag to pan.
    let drag = null;
    wrap.addEventListener("mousedown", (e) => {
      if (e.target.closest("a")) {
        return;
      }
      drag = { x: e.clientX, y: e.clientY, left: wrap.scrollLeft, top: wrap.scrollTop };
      wrap.classList.add("dragging");
    });
    window.addEventListener("mousemove", (e) => {
      if (drag) {
        wrap.scrollLeft = drag.left - (e.clientX - drag.x);
        wrap.scrollTop = drag.top - (e.clientY - drag.y);
      }
    });
    window.addEventListener("mouseup", () => {
      drag = null;
      wrap.classList.remove("dragging");
    });
    wrap.addEventListener(
      "wheel",
      (e) => {
        if (e.ctrlKey) {
          e.preventDefault();
          setZoom(state.zoom * (e.deltaY < 0 ? 1.1 : 1 / 1.1));
        }
      },
      { passive: false }
    );
  }

  function highlight(k, on) {
    for (const p of document.querySelectorAll(`path.edge[data-from="${k}"], path.edge[data-to="${k}"]`)) {
      p.classList.toggle("hot", on);
    }
  }

  function applyZoom(canvas) {
    const c = canvas || document.querySelector(".gcanvas");
    if (!c) {
      return;
    }
    c.style.transform = `scale(${state.zoom})`;
    c.style.transformOrigin = "0 0";
    // The scroll area follows the scaled size.
    const holder = c.parentElement;
    if (holder) {
      c.style.marginRight = (parseFloat(c.style.width) * (state.zoom - 1)) + "px";
      c.style.marginBottom = (parseFloat(c.style.height) * (state.zoom - 1)) + "px";
    }
  }

  function setZoom(z) {
    state.zoom = Math.max(0.2, Math.min(2.5, z));
    save();
    applyZoom();
    const pct = $("zoompct");
    if (pct) {
      pct.textContent = Math.round(state.zoom * 100) + "%";
    }
  }

  function fit() {
    const wrap = document.querySelector(".gwrap");
    const c = /** @type {HTMLElement} */ (document.querySelector(".gcanvas"));
    if (!wrap || !c) {
      return;
    }
    const w = parseFloat(c.style.width);
    const h = parseFloat(c.style.height);
    setZoom(Math.min(1, (wrap.clientWidth - 8) / w, (wrap.clientHeight - 8) / h));
  }

  // ----------------------------------------------------------------- page

  function renderHeader() {
    const m = state.message;
    const l = listing();
    const facts = [];
    if (l.isa) {
      facts.push(l.isa);
    }
    if (hasCode()) {
      facts.push(plural(l.size, "byte"), plural(l.lines.length, "instruction"), plural(l.blocks.length, "block"));
    }
    $("header").replaceChildren(
      el("div", { class: "title" }, el("span", { class: "name", title: l.name }, l.name), el("span", { class: "path", title: m.file }, baseName(m.file))),
      el("div", { class: "facts muted" }, facts.join(" · ")),
      el(
        "div",
        { class: "actions" },
        vscode && m.base ? el("button", { class: "icon", title: `What differs of it in ${m.base}, and here`, "aria-label": "Before and After", onclick: () => post({ command: "beforeAfter", name: l.name }) }, "Before and After") : null,
        vscode ? el("button", { class: "icon", title: "Open this listing as a text document", "aria-label": "Open this listing as a text document", onclick: () => post({ command: "openText", mode: state.mode }) }, "Open as Text") : null,
        vscode ? el("button", { class: "icon", title: "Copy the listing", "aria-label": "Copy the listing", onclick: () => post({ command: "copy", text: plainText() }) }, "Copy") : null,
        vscode ? el("button", { class: "icon", title: "Run hexcavator again", "aria-label": "Run hexcavator again", onclick: () => post({ command: "refresh" }) }, "⟳") : null
      )
    );
  }

  /** Which of a .NET method's code is shown: its IL, or a piece of native. */
  function partChoice() {
    const all = parts();
    if (all.length < 2) {
      return null;
    }
    return el(
      "span",
      { class: "segmented", role: "radiogroup", title: "Which of its code to show" },
      all.map((part, i) =>
        el(
          "button",
          {
            class: i === state.part ? "on" : "",
            role: "radio",
            title: part.name,
            "aria-checked": i === state.part ? "true" : "false",
            onclick: () => {
              state.part = i;
              state.reg = null;
              render();
            },
          },
          partName(part, i, all)
        )
      )
    );
  }

  function partName(part, i, all) {
    if (i === 0) {
      return part.isa === "msil" ? "IL" : "Code";
    }
    const suffix = / \[([^[\]]+)\]$/.exec(part.name);
    const plain = suffix ? suffix[1] : "native";
    // (Two pieces of one name are told apart by number.)
    const before = all.slice(1, i).filter((other) => other.name === part.name).length;
    return before ? `${plain} ${before + 1}` : plain;
  }

  /** The native code of a generic method's instantiations, as links. */
  function renderInstances(body) {
    const all = state.message.listing.instances || [];
    if (!all.length || state.part !== 0) {
      return;
    }
    const row = (instance) =>
      el(
        "div",
        {},
        el(
          "a",
          {
            class: "callee",
            href: "#",
            title: `Disassemble ${instance.name}`,
            "data-vscode-context": hexcSymbolContext(state.message.file, instance.name, "code"),
            onclick: (e) => {
              e.preventDefault();
              post({ command: "disassemble", name: instance.name });
            },
          },
          instance.name
        ),
        el("span", { class: "muted" }, ` ${hex(instance.address)}, ${instance.size} bytes`)
      );
    body.append(el("details", { class: "varlist", open: all.length <= 20 ? true : undefined }, el("summary", {}, `Native code of its instantiations (${all.length})`), all.map(row)));
  }

  function renderToolbar() {
    const modes = el(
      "span",
      { class: "segmented", role: "radiogroup", title: "How to show it" },
      MODES.map(([v, label]) =>
        el(
          "button",
          {
            class: v === state.mode ? "on" : "",
            role: "radio",
            "aria-checked": v === state.mode ? "true" : "false",
            disabled: !hasCode() && v !== "raw" ? true : undefined,
            onclick: () => {
              state.mode = v;
              save();
              post({ command: "mode", mode: v });
              render();
            },
          },
          label
        )
      )
    );
    const bytes = el("label", { class: "check" }, el("input", { type: "checkbox", checked: state.bytes ? true : undefined, onchange: (e) => { state.bytes = e.target.checked; save(); render(); } }), " Bytes");
    const hasVars = Array.isArray(listing().variables) && listing().variables.length > 0;
    const vars = hasVars
      ? el("label", { class: "check", title: "Name the registers and stack slots that hold parameters and locals (from the debug information)" }, el("input", { type: "checkbox", checked: state.vars ? true : undefined, onchange: (e) => { state.vars = e.target.checked; save(); render(); } }), " Variables")
      : null;
    const zoom =
      state.mode === "graph"
        ? el(
            "span",
            { class: "zoom" },
            el("button", { class: "icon", title: "Zoom out", "aria-label": "Zoom out", onclick: () => setZoom(state.zoom / 1.2) }, "−"),
            el("span", { id: "zoompct", class: "muted" }, Math.round(state.zoom * 100) + "%"),
            el("button", { class: "icon", title: "Zoom in", "aria-label": "Zoom in", onclick: () => setZoom(state.zoom * 1.2) }, "+"),
            el("button", { class: "icon", title: "Fit the graph in the view", "aria-label": "Fit the graph in the view", onclick: fit }, "Fit")
          )
        : null;
    const legend =
      state.mode === "graph"
        ? el("span", { class: "glegend muted" }, el("i", { class: "sw taken" }), "taken ", el("i", { class: "sw not-taken" }), "not taken ", el("i", { class: "sw jump" }), "jump ", el("i", { class: "sw next" }), "falls into")
        : null;
    $("toolbar").replaceChildren(...[partChoice(), modes, bytes, vars, el("span", { class: "spacer" }), legend, zoom].filter(Boolean));
  }

  /** The listing as text, as shown (for copying). */
  function plainText() {
    const l = listing();
    if (!hasCode()) {
      return l.text || "";
    }
    const lines = [l.name + ":", ...(l.heading || []).map((text) => "  // " + text)];
    const pad = (s, n) => s + " ".repeat(Math.max(0, n - s.length));
    if (state.mode === "blocks" || state.mode === "graph") {
      l.blocks.forEach((b, k) => {
        lines.push("");
        if (b.label) {
          lines.push(b.label + ":");
        }
        for (const x of l.lines.slice(b.firstInstruction, b.firstInstruction + b.instructionCount)) {
          lines.push(...(x.il || []).map((text) => "  ; " + text));
          lines.push(`  ${pad(hex(x.address), 16)}  ${x.text}`);
        }
        void k;
      });
    } else {
      for (const x of l.lines) {
        lines.push(...(x.il || []).map((text) => "  ; " + text));
        lines.push(`  ${pad(hex(x.address), 16)}  ${pad(x.label ? x.label + ":" : "", 5)}${x.text}`);
      }
    }
    return lines.join("\n") + "\n";
  }

  function render() {
    if (!state.message) {
      return;
    }
    if (state.message.error) {
      $("header").replaceChildren(el("div", { class: "title" }, el("span", { class: "name" }, state.message.name || "")));
      $("toolbar").replaceChildren();
      $("body").replaceChildren(el("p", { class: "note error" }, state.message.error));
      return;
    }
    const l = listing();
    labelIndex = new Map();
    if (hasCode()) {
      l.blocks.forEach((b, k) => b.label && labelIndex.set(b.label, k));
    } else if (state.mode !== "raw") {
      state.mode = "raw";
    }
    renderHeader();
    renderToolbar();
    const body = $("body");
    body.replaceChildren();
    shown = null;
    body.className = "mode-" + state.mode;
    if (!hasCode()) {
      const lines = (l.text || "").split("\n");
      putLines(body, "text", lines.map((text) => ({ make: () => el("div", {}, text || " "), text })), lines.length > LONG);
      return;
    }
    // (A .NET method's header, locals, and protected regions.)
    if ((l.heading || []).length) {
      body.append(el("div", { class: "heading muted" }, l.heading.map((text) => el("div", {}, text))));
    }
    if (state.mode !== "graph") {
      renderVariables(body);
      renderInstances(body);
    }
    switch (state.mode) {
      case "raw":
        renderRaw(body);
        break;
      case "source":
        renderSource(body);
        break;
      case "graph":
        renderGraph(body);
        break;
      default:
        renderBlocks(body);
    }
  }

  window.addEventListener("message", (e) => {
    const m = e.data;
    if (!m || m.kind !== "disasm") {
      return;
    }
    state.message = m;
    state.part = 0;
    if (m.mode && !saved) {
      state.mode = m.mode;
    }
    render();
  });
})();
