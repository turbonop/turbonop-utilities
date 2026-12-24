// The Symbols page's Sources panel: every data source a report can be by,
// chosen and put in order, nested as deep as there are sources; the custom
// ones a configuration file (Bloaty's) defines, and those defined here, each
// rule's effect shown as it is typed; the source filter; and the files the
// report is of. The page (view.js) gives it what to show, and the extension
// does what it asks (lib/report-page.js).
"use strict";

/** The levels a page's chips name: [source, name, what it is of each symbol]. */
const CHIPS = [
  ["sections", "Section", "the section (or segment) each symbol is in"],
  ["libraries", "Library", "the library each symbol's object came from (a Rust unit's: its crate), where the file says"],
  ["compileunits", "Object", "the object file, or the compile unit, each symbol came from"],
  ["groups", "Group", "the COFF group (.text$mn, .rdata$r, ...) each symbol is in"],
  ["crates", "Crate", "the Rust crate (or C++ namespace) each symbol is in"],
  ["crateorigins", "Crate origin", "whether each symbol is the Rust standard library's, a dependency's, or the program's own"],
  ["sourcefiles", "Source", "the source file each byte of code came from (its line tables: an inlined header's code, the header's)"],
];

/** The rest, by name: chips once they are chosen. */
const OTHERS = { symbols: "Symbol", rawsymbols: "Mangled symbol", fullsymbols: "Full symbol", segments: "Segment", armembers: "Archive member", inputfiles: "File", archs: "Architecture", inlines: "Source line" };

/** What a source is called on the page. */
function sourceLabel(name) {
  const chip = CHIPS.find((c) => c[0] === name);
  return chip ? chip[1] : Object.prototype.hasOwnProperty.call(OTHERS, name) ? OTHERS[name] : name;
}

/** `levels` with `name` too: last, but before the symbols, if those are (each level is of what is under it). */
function withLevel(levels, name) {
  const last = levels.length - 1;
  return levels[last] === "symbols" ? [...levels.slice(0, last), name, "symbols"] : [...levels, name];
}

/** `levels` without `name` (the symbols, if nothing is left). */
function withoutLevel(levels, name) {
  const left = levels.filter((l) => l !== name);
  return left.length ? left : ["symbols"];
}

/** `levels` with `name` moved to where `to` is (a level's name), or by so many places. */
function movedLevel(levels, name, to) {
  const from = levels.indexOf(name);
  const at = typeof to === "number" ? from + to : levels.indexOf(to);
  if (from < 0 || at < 0 || at >= levels.length || at === from) {
    return levels;
  }
  const out = levels.filter((l) => l !== name);
  out.splice(at, 0, name);
  return out;
}

/**
 * What rules make of each label: from hexcavator's table of a source's labels
 * and what they became, each pair once, the changed first and the largest
 * first of each.
 */
function rewritten(table) {
  const pairs = new Map();
  for (const [from, to, file, vm] of table.rows) {
    const key = `${from} ${to}`;
    const p = pairs.get(key) || { from: table.strings[from], to: table.strings[to], file: 0, vm: 0 };
    p.file += file;
    p.vm += vm;
    pairs.set(key, p);
  }
  const all = [...pairs.values()];
  const size = (p) => Math.max(p.file, p.vm);
  all.sort((a, b) => Number(b.from !== b.to) - Number(a.from !== a.to) || size(b) - size(a));
  return { all, changed: all.filter((p) => p.from !== p.to).length, labels: new Set(all.map((p) => p.to)).size };
}

/**
 * The panel, in `box`. `host`: post(m), message() (the page's report),
 * apply(levels) (reports by them), and close().
 */
function reportOptions(box, host) {
  // The source being defined ({ was, name, base, rewrites }), and what its
  // rules do; what the extension said of a file or a source; the filter as
  // it is typed.
  let editing = null;
  let previewId = 0;
  let previewTimer = 0;
  let said = {};
  let typed = null;

  const link = (text, title, onclick, more) => el("button", { class: "small", type: "button", title, onclick, ...more }, text);

  /** Whether this file can have a source (COFF groups are a PE image's). */
  const available = (name) => name !== "groups" || host.message().format === "pe";

  function sourceRow(source, levels) {
    const at = levels.indexOf(source.name);
    const on = at >= 0;
    const move = (by) => host.apply(movedLevel(levels, source.name, by));
    return el(
      "li",
      { class: "source" + (on ? " on" : ""), "data-source": source.name },
      el(
        "label",
        {},
        el("input", {
          type: "checkbox",
          checked: on,
          disabled: !on && !(source.available ?? available(source.name)),
          onchange: () => host.apply(on ? withoutLevel(levels, source.name) : withLevel(levels, source.name)),
        }),
        el("span", { class: "place" }, on ? String(at + 1) : ""),
        el("b", {}, sourceLabel(source.name)),
        el("span", { class: "about" }, source.description)
      ),
      on
        ? el(
            "span",
            { class: "moves" },
            link("↑", `${sourceLabel(source.name)}: a level out`, () => move(-1), { "aria-label": `Move ${source.name} a level out`, disabled: at === 0 }),
            link("↓", `${sourceLabel(source.name)}: a level in`, () => move(1), { "aria-label": `Move ${source.name} a level in`, disabled: at === levels.length - 1 })
          )
        : null,
      source.own
        ? [
            link("Edit…", "Change its rules", () => edit(source)),
            link("Delete", "Delete it from this workspace", () => host.post({ command: "undefine", name: source.name })),
          ]
        : null
    );
  }

  function levelsPart(m, levels) {
    const given = m.sources || { builtIn: [], custom: [] };
    const custom = given.custom.map((c) => ({
      name: c.name,
      own: c.own,
      description: `${sourceLabel(c.base)} names, rewritten by ${plural(c.rewrites.length, "rule")}${c.own ? "" : " (the configuration file's)"}`,
    }));
    const all = [...custom, ...given.builtIn];
    // (Those chosen first, in their order.)
    const chosen = levels.map((l) => all.find((s) => s.name === l) || { name: l, description: "" });
    return el(
      "section",
      { "aria-label": "Levels" },
      el("h3", {}, "Levels"),
      el("p", {}, "What the report is by: each level inside the one above it, as many as you like, in any order."),
      el("ul", { class: "sources" }, [...chosen, ...all.filter((s) => !levels.includes(s.name))].map((s) => sourceRow(s, levels)))
    );
  }

  function filterPart(m) {
    const input = el("input", {
      id: "sourcefilter",
      type: "text",
      class: said.filter ? "invalid" : "",
      spellcheck: "false",
      placeholder: "A regular expression…",
      "aria-label": "Source filter",
      value: typed === null ? m.filter || "" : typed,
      oninput: (e) => (typed = e.target.value),
      onkeydown: (e) => e.key === "Enter" && apply(),
    });
    const apply = (to) => host.post({ command: "filter", filter: to === undefined ? input.value : to });
    return el(
      "section",
      { "aria-label": "Source filter" },
      el("h3", {}, "Source filter"),
      el("p", {}, "Only the bytes that some level's name for matches; the rest are counted as left out."),
      el("div", { class: "line" }, input, link("Apply", "Read the report again, filtered (Enter)", () => apply()), m.filter ? link("Clear", "Without a filter", () => ((typed = null), apply(""))) : null),
      said.filter ? el("pre", { class: "problem", role: "alert" }, said.filter) : null
    );
  }

  function customPart(m) {
    const { config, custom, problem } = m.sources || { custom: [] };
    const own = custom.filter((c) => c.own);
    return el(
      "section",
      { "aria-label": "Custom sources" },
      el("h3", {}, "Custom sources"),
      el("p", {}, "Another source's names, rewritten by regular expressions: directories from object files, say, or components from symbols. They are kept with this workspace."),
      el(
        "div",
        { class: "line" },
        el("span", { class: "what" }, "Configuration file (Bloaty's): "),
        config ? el("span", { class: "path", title: config }, baseName(config)) : el("span", { class: "muted" }, "none"),
        link("Choose…", "Choose a configuration file: its sources can be reported by here", () => host.post({ command: "chooseConfig" })),
        config ? [link("Open", "Open it in the editor: the report is read again as it is saved", () => host.post({ command: "editConfig" })), link("Forget", "Without its sources", () => host.post({ command: "forgetConfig" }))] : null
      ),
      [problem, said.config].filter(Boolean).map((p) => el("pre", { class: "problem", role: "alert" }, p)),
      el(
        "div",
        { class: "line" },
        link("New source…", "Define one here", () => edit(null)),
        own.length ? link("Save as a configuration file…", "Save those defined here in a file that hexcavator and Bloaty read", () => host.post({ command: "saveConfig" })) : null
      )
    );
  }

  /** Starts to define a source, or to change one. */
  function edit(source) {
    const m = host.message();
    const was = source && m.sources.custom.find((c) => c.name === source.name);
    editing = was
      ? { was: was.name, name: was.name, base: was.base, rewrites: was.rewrites.map((r) => ({ ...r })) }
      : { was: null, name: "", base: "compileunits", rewrites: [{ pattern: "", replacement: "" }] };
    said = { ...said, source: null };
    render();
    preview(0);
    /** @type {HTMLElement} */ (box.querySelector(".editor input")).focus();
  }

  /** The source as it is defined so far: a rule without a pattern isn't one yet. */
  const defined = (name) => ({ name, base: editing.base, rewrites: editing.rewrites.filter((r) => r.pattern) });

  /** Asks what the rules do, once typing pauses. */
  function preview(wait) {
    clearTimeout(previewTimer);
    previewTimer = setTimeout(() => editing && host.post({ command: "preview", id: ++previewId, source: defined(editing.name || "(new)") }), wait);
  }

  function editor(m) {
    const rule = (r, i) => {
      const field = (key, about) =>
        el("input", {
          type: "text",
          class: "mono",
          spellcheck: "false",
          "data-rule": `${i} ${key}`,
          placeholder: about,
          "aria-label": `Rule ${i + 1}: ${about}`,
          value: r[key],
          oninput: (e) => {
            r[key] = e.target.value;
            preview(250);
          },
        });
      const all = editing.rewrites;
      const change = (next) => {
        editing.rewrites = next;
        render();
        preview(0);
      };
      return el(
        "div",
        { class: "line rule" },
        field("pattern", "names that match (a regular expression)"),
        el("span", { class: "muted" }, "→"),
        field("replacement", "become (\\1 is the first group)"),
        link("↑", "Tried before the one above it", () => change(all.map((x, k) => (k === i - 1 ? all[i] : k === i ? all[i - 1] : x))), { "aria-label": `Move rule ${i + 1} up`, disabled: i === 0 }),
        link("×", "Delete this rule", () => change(all.filter((_, k) => k !== i)), { "aria-label": `Delete rule ${i + 1}` })
      );
    };
    const done = () => {
      clearTimeout(previewTimer);
      editing = null;
      render();
    };
    const rules = el(
      "div",
      {},
      el(
        "div",
        { class: "line" },
        el("label", {}, "Name ", el("input", { type: "text", "data-field": "name", spellcheck: "false", value: editing.name, oninput: (e) => (editing.name = e.target.value) })),
        el(
          "label",
          {},
          "of each ",
          el(
            "select",
            {
              class: "group",
              "aria-label": "The source whose names it rewrites",
              onchange: (e) => {
                editing.base = e.target.value;
                preview(0);
              },
            },
            m.sources.builtIn.map((s) => el("option", { value: s.name, selected: s.name === editing.base }, sourceLabel(s.name)))
          )
        )
      ),
      el("p", {}, "The first rule that matches a name rewrites all of it; a name that none matches stays as it is."),
      editing.rewrites.map(rule),
      el(
        "div",
        { class: "line" },
        link("Add a rule", "Tried after those above", () => {
          editing.rewrites.push({ pattern: "", replacement: "" });
          render();
        }),
        el("span", { class: "spacer" }),
        link(editing.was === null ? "Define it" : "Save it", "Keep it with this workspace, and report by it", () => host.post({ command: "define", was: editing.was, source: defined(editing.name.trim()) }), { class: "small primary" }),
        link("Cancel", "Leave it as it was", done)
      ),
      said.source ? el("pre", { class: "problem", role: "alert" }, said.source) : null
    );
    return el("section", { class: "parts editor", "aria-label": "A custom source" }, rules, el("div", { class: "preview", "aria-live": "polite" }));
  }

  /** What the rules do, below them (which keep the focus): every label, before and after. */
  function showPreview(m) {
    const at = box.querySelector(".preview");
    if (!at || !editing || m.id !== previewId) {
      return;
    }
    if (m.problem) {
      at.replaceChildren(el("pre", { class: "problem", role: "alert" }, m.problem));
      return;
    }
    const { all, changed, labels } = rewritten(m.table);
    const size = (n) => ({ text: formatSize(n), sort: n });
    at.replaceChildren(
      el("p", {}, `${changed.toLocaleString()} of ${plural(all.length, "name")} rewritten; ${plural(labels, "name")} in all.`),
      el(
        "div",
        { class: "previewrows" },
        sortableTable(
          [{ label: "Name" }, { label: "Becomes" }, { label: "File", numeric: true }, { label: "Virtual", numeric: true }],
          all.map((p) => [p.from, p.from === p.to ? { text: "(as it is)", sort: "" } : p.to, size(p.file), size(p.vm)])
        )
      )
    );
  }

  function filesPart(m) {
    const given = m.given || {};
    const list = (first, more, ofBase) =>
      el(
        "ul",
        { class: "files" },
        el("li", { title: first }, baseName(first)),
        (more || []).map((f, i) => el("li", { title: f }, baseName(f), " ", link("×", `Without ${f}`, () => host.post({ command: "removeFile", ofBase, at: i }), { "aria-label": `Remove ${baseName(f)}` })))
      );
    const give = (what, label) =>
      el(
        "div",
        { class: "line" },
        el("span", { class: "what" }, `${label}: `),
        given[what] ? el("span", { class: "path", title: given[what] }, baseName(given[what])) : el("span", { class: "muted" }, "found by itself, if there is any"),
        link("Choose…", `Choose it: ${label.toLowerCase()}`, () => host.post({ command: "give", what })),
        given[what] ? link("Clear", "As it is found", () => host.post({ command: "give", what, clear: true })) : null
      );
    const side = (first, more, ofBase) => [
      el("h4", {}, ofBase ? "Compared with" : m.base ? "This build" : "Files"),
      list(first, more, ofBase),
      el("div", { class: "line" }, link("Add files…", "Sum more files with it (the File source tells them apart)", () => host.post({ command: "addFiles", ofBase }))),
      give(ofBase ? "base-debug" : "debug", "Debug information"),
      give(ofBase ? "base-map" : "map", "Linker's map"),
      give(ofBase ? "base-debug-file" : "debug-file", "Separate DWARF, or source map"),
    ];
    return el("section", { "aria-label": "Files" }, el("h3", {}, "Files"), side(m.file, m.more, false), m.base ? side(m.base, m.moreBases, true) : null);
  }

  /** Draws it all again, what has the focus keeping it. */
  function render() {
    const m = host.message();
    if (box.hidden || !m) {
      return;
    }
    const focus = /** @type {HTMLInputElement} */ (box.contains(document.activeElement) ? document.activeElement : null);
    const key = focus && ["id", "data-rule", "data-field"].map((a) => focus.hasAttribute(a) && `[${a}="${focus.getAttribute(a)}"]`).find(Boolean);
    const at = key && focus.selectionStart;
    const top = box.scrollTop;
    const rows = box.querySelector(".preview");
    box.replaceChildren(
      el(
        "div",
        { class: "line head" },
        el("h2", {}, editing ? (editing.was === null ? "A new source" : `The source ${editing.was}`) : "Sources and files"),
        el("span", { class: "spacer" }),
        link("Copy Command Line", "Copy the hexcavator size command line that reports the same", () => host.post({ command: "copyCommand" })),
        link("Close", "Close this panel (Esc)", host.close)
      ),
      editing ? editor(m) : el("div", { class: "parts" }, levelsPart(m, m.report.sources), el("div", {}, filterPart(m), customPart(m)), filesPart(m))
    );
    // (The rules' effect stays, until there is another.)
    const now = box.querySelector(".preview");
    if (rows && now) {
      now.replaceWith(rows);
    }
    box.scrollTop = top;
    const again = key && /** @type {HTMLInputElement} */ (box.querySelector(key));
    if (again) {
      again.focus();
      again.setSelectionRange(at, at);
    }
  }

  box.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !e.defaultPrevented) {
      e.preventDefault();
      host.close();
    }
  });

  return {
    render,
    /** Another report came: what was said of the last is over, and what was typed is in it. */
    renewed() {
      said = {};
      typed = null;
      render();
    },
    /** A message for the panel: whether it was one. */
    message(m) {
      if (m.kind === "preview") {
        showPreview(m);
      } else if (m.kind === "badConfig") {
        said = { ...said, config: m.message };
        render();
      } else if (m.kind === "undefined") {
        said = { ...said, source: m.message };
        render();
      } else if (m.kind === "defined") {
        clearTimeout(previewTimer);
        editing = null;
        render();
      } else if (m.kind === "failed" && m.filter !== undefined) {
        said = { ...said, filter: m.message };
        typed = typed === null ? m.filter : typed;
        render();
      } else {
        return false;
      }
      return true;
    },
  };
}

if (typeof module !== "undefined") {
  module.exports = { CHIPS, sourceLabel, withLevel, withoutLevel, movedLevel, rewritten, reportOptions };
}
