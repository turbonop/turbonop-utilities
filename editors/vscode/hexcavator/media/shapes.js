// The answers a plain table of hexcavator's JSON (table.js's tablesOf)
// doesn't show well, as tables of their own: each function here gives
// { summary, tables, notes }, for the table page to draw. A table's columns
// are { key, label, numeric, size }, as tablesOf's, and may have:
//
//   text(row)   what the cell says, if not the value it sorts by
//   link(row)   where it leads: { name, base } a symbol (`base`: in the base
//               build), { type, base } a type, { filter } the page's rows
//               with that text, or { file, line } a source line
//   mono        shown as code, its spaces kept
//
// and a table `mark(row)`, which says what became of a row in a comparison
// ("added", "removed", "changed"); `type(row)`, the type it is of, for its
// menu; and `empty`, what it says without rows. Plain functions, tested
// under Node.
"use strict";

/** Whether a name is a symbol's (not "[section .data]", "(none)"). */
const isOfSymbol = (name) => typeof name === "string" && name !== "" && !/^[[(]/.test(name);

/** A column of sizes in bytes. */
const sizeColumn = (key, label, more) => ({ key, label, numeric: true, size: true, ...more });
/** A column of numbers. */
const numberColumn = (key, label, more) => ({ key, label, numeric: true, size: false, ...more });
/** A column of text. */
const textColumn = (key, label, more) => ({ key, label, numeric: false, size: false, ...more });

/** What was and what is, in one: the value once, if it is the same. */
const fromTo = (before, after) => (before === after ? String(after) : `${before} → ${after}`);

const formatBytes = (n) => count(n, "byte", "bytes");

const count = (n, one, many) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

/** What a comparison's mark is, as a column: a sign, and what it means. */
const SIGNS = { added: "+", removed: "−", changed: "~" };
const markColumn = textColumn("mark", "", { title: "What became of each: added (+), removed (−), or changed (~)", text: (r) => SIGNS[r.mark] || "", mono: true });

/** Two builds' types compared (hexcavator types <new> -- <old>). */
function typesDiff(json) {
  const name = textColumn("name", "Type", { link: (r) => ({ type: r.name }) });
  const type = (r) => r.name;
  const changed = (json.changed || []).map((t) => ({ ...t, change: t.newSize - t.oldSize }));
  return {
    summary: [],
    notes: ["Select a type to see its layout before and after, member by member."],
    tables: [
      {
        title: "Changed layout",
        columns: [
          sizeColumn("change", "Change", { signed: true }),
          sizeColumn("oldSize", "Size before"),
          sizeColumn("newSize", "Size after"),
          sizeColumn("oldWaste", "Padding before"),
          sizeColumn("newWaste", "Padding after"),
          name,
        ],
        // (The largest change first, as hexcavator gives them.)
        unsorted: true,
        rows: changed,
        type,
      },
      { title: "Added", columns: [sizeColumn("size", "Size"), name], rows: json.added || [], type },
      { title: "Removed", columns: [sizeColumn("size", "Size"), name], rows: json.removed || [], type, base: true },
    ],
  };
}

const BECAME = {
  added: "added",
  removed: "removed",
  moved: "moved",
  resized: "resized",
  retyped: "another type",
  typeChanged: "its type's layout changed",
  whenChanged: "live for other values",
};

/** What `changes` make of a row: its mark. */
const markOf = (changes) => (changes.includes("added") ? "added" : changes.includes("removed") ? "removed" : changes.length ? "changed" : "");

/** The type with a layout of its own that a part's `type` is, or is an array of. */
function laidOut(part) {
  if (!part || part.expand === null || part.expand === undefined) {
    return null;
  }
  let t = part.type.replace(/(\s*\[\d*\])+$/, "");
  for (let m; (m = /^\[(.*); \d+\]$/.exec(t)); ) {
    t = m[1];
  }
  return t.replace(/^(?:(?:const|volatile) )+/, "") || null;
}

/** One type's layout, before and after (hexcavator types --layout <name> <new> -- <old>). */
function layoutDiff(json) {
  const { before, after } = json;
  const rows = [];
  const hasVariants = (json.variantParts || []).length > 0;
  // (A place sorts by its bits: a bitfield's, by its first.)
  const place = (p) => (p ? p.offset * 8 + (p.bit || 0) : null);
  const placeText = (p) => (p ? (p.bit !== null && p.bit !== undefined ? `${p.offset}.${p.bit}` : String(p.offset)) : "");
  const extent = (p) => (p.bits !== null && p.bits !== undefined ? count(p.bits, "bit", "bits") : p.size.toLocaleString());
  const add = (d, variant) => {
    const is = d.after || d.before;
    if (!is) {
      return;
    }
    const was = d.before || is;
    rows.push({
      mark: markOf(d.changes),
      before: place(d.before),
      beforeText: placeText(d.before),
      after: place(d.after),
      afterText: placeText(d.after),
      size: is.size,
      sizeText: fromTo(extent(was), extent(is)),
      part: is.kind === "member" ? is.name : `[${is.kind}]`,
      type: fromTo(was.type, is.type),
      laidOut: laidOut(is),
      gone: !d.after,
      became: d.changes.map((c) => BECAME[c] || c).join(", "),
      variant,
    });
  };
  (json.parts || []).forEach((d) => add(d, ""));
  for (const v of json.variantParts || []) {
    if (v.discriminant) {
      add(v.discriminant, "");
    }
    for (const one of v.variants) {
      const when = (s) => (!s ? "" : s.uninhabited ? "never (uninhabited)" : s.when === null || s.when === undefined ? "no discriminant recorded" : /^[a-z]+$/.test(s.when) ? s.when : `discriminant ${s.when}`);
      const [was, is] = [when(one.before || one.after), when(one.after || one.before)];
      rows.push({ mark: markOf(one.changes), before: null, after: null, size: null, part: "[variant]", type: fromTo(was, is), became: one.changes.map((c) => BECAME[c] || c).join(", "), variant: one.name });
      one.parts.forEach((d) => add(d, one.name));
    }
  }
  const summary = [];
  if (before && after) {
    const bytes = (a, b) => (a === b ? `${b.toLocaleString()} B` : `${a.toLocaleString()} → ${b.toLocaleString()} B (${b > a ? "+" : "−"}${Math.abs(b - a).toLocaleString()})`);
    summary.push({ label: "Size", value: bytes(before.size, after.size) });
    summary.push({ label: "Padding", value: before.incomplete || after.incomplete ? "unknown" : bytes(before.waste, after.waste) });
  } else {
    const only = after || before;
    summary.push({ label: "Size", value: `${only.size.toLocaleString()} B` }, { label: "Padding", value: only.incomplete ? "unknown" : `${only.waste.toLocaleString()} B` });
  }
  const notes = [];
  if (!before) {
    notes.push("Added: the old build doesn't have it.");
  } else if (!after) {
    notes.push("Removed: the new build doesn't have it.");
  } else if (!json.changed) {
    notes.push("Its layout is the same in both builds.");
  }
  return {
    summary,
    notes,
    tables: [
      {
        title: "Its parts",
        columns: [
          markColumn,
          numberColumn("before", "Offset before", { text: (r) => r.beforeText || "" }),
          numberColumn("after", "Offset after", { text: (r) => r.afterText || "" }),
          numberColumn("size", "Size", { text: (r) => r.sizeText || "" }),
          ...(hasVariants ? [textColumn("variant", "Variant")] : []),
          textColumn("part", "Part", { mono: true }),
          textColumn("type", "Type", { mono: true, link: (r) => (r.laidOut ? { type: r.laidOut } : null) }),
          textColumn("became", "What changed"),
        ],
        rows,
        mark: (r) => r.mark,
        type: (r) => r.laidOut || null,
        unsorted: true,
      },
    ],
  };
}

/**
 * The function templates (and generic functions) with several instances, by
 * what folding their identical ones would save (hexcavator types
 * --templates), and every instance: those of one body have the same code,
 * which refers to the same things.
 */
function templates(json) {
  const list = json.list || [];
  const instances = [];
  for (const t of list) {
    const bodies = t.bodies || [];
    bodies.forEach((b, i) => {
      for (const c of b.copies) {
        c.names.forEach((name, k) => {
          instances.push({
            template: t.name,
            body: i + 1,
            // (Folded already: its bytes are the first's.)
            size: k ? 0 : b.size,
            rva: c.rva,
            name,
            note: k ? "folded into the one above it" : b.copies.length > 1 ? `identical to ${count(b.copies.length - 1, "other", "others")}` : "",
          });
        });
      }
    });
    for (const name of t.foldedElsewhere || []) {
      instances.push({ template: t.name, body: null, size: 0, rva: "", name, note: "folded into another function" });
    }
  }
  return {
    summary: [
      { label: "Templates", value: json.templates },
      { label: "Size", value: json.size, size: true },
      { label: "Folding would save", value: json.saving, size: true },
    ],
    notes: ["Instances with the same code, that refers to the same things, could share one copy (/OPT:ICF, --icf). Select a template to show only the rows that name it: its instances."],
    tables: [
      {
        title: "Templates",
        empty: "No template has several instances.",
        columns: [
          sizeColumn("saving", "Saving", { title: "What folding the identical instances would save" }),
          sizeColumn("size", "Size", { title: "The code of all its instances" }),
          numberColumn("instances", "Instances", { title: "By name; a name's overloads are one template's" }),
          numberColumn("copies", "Copies", { title: "Those with code of their own" }),
          numberColumn("distinct", "Distinct", { title: "The copies that would be left with the identical ones folded" }),
          numberColumn("similarity", "Alike", { title: "The bytes that are equal at equal offsets, from one copy to the next", text: (r) => (typeof r.similarity === "number" ? `${Math.round(r.similarity / 10)}%` : "") }),
          textColumn("name", "Template", { mono: true, link: (r) => ({ filter: r.name }) }),
        ],
        rows: list,
      },
      {
        title: "Instances",
        columns: [
          sizeColumn("size", "Size"),
          textColumn("name", "Instance", { link: (r) => (isOfSymbol(r.name) ? { name: r.name } : null) }),
          numberColumn("body", "Body", { title: "Its template's instances with the same number are identical" }),
          textColumn("rva", "Address", { mono: true }),
          textColumn("note", "Folding"),
          textColumn("template", "Template", { mono: true, link: (r) => ({ filter: r.template }) }),
        ],
        rows: instances,
        // (By template and body, as hexcavator gives them.)
        unsorted: true,
      },
    ],
  };
}

const DIFFERS = {
  name: "name",
  kind: "kind",
  address: "address",
  size: "size",
  section: "section",
  group: "COFF group",
  compiland: "compiland",
  library: "library",
  source: "source line",
  folding: "folding",
  code: "code",
  references: "references",
  data: "data",
};

/** One symbol, before and after (hexcavator about <new> <name> -- <old>). */
function aboutDiff(json) {
  const { before, after } = json;
  const differs = json.differences || [];
  const [b, a] = [before || {}, after || {}];
  const bytes = (s) => (s.file === undefined ? "" : s.file === s.vm ? count(s.vm, "byte", "bytes") : `${s.file.toLocaleString()} bytes in the file, ${s.vm.toLocaleString()} in memory`);
  const line = (s) => (s.source ? `${s.source.file}:${s.source.line}` : "");
  const symbol = (name, base) => (isOfSymbol(name) ? { name, base } : null);
  const placed = (s) => s.placement || {};
  // (Each: what it is, the difference that says it is another, and it in each.)
  const facts = [
    ["Name", "name", b.name, a.name, symbol(b.name, true), symbol(a.name, false)],
    ["Kind", "kind", b.kind, a.kind],
    ["Size", "size", bytes(b), bytes(a)],
    ["Address", "address", b.address, a.address],
    ["Section", "section", placed(b).section, placed(a).section],
    ["COFF group", "group", placed(b).group, placed(a).group],
    ["Compiland", "compiland", placed(b).compiland, placed(a).compiland],
    ["Library", "library", placed(b).library, placed(a).library],
    ["Source", "source", line(b), line(a), b.source, a.source],
    ["Folded into", "folding", b.foldedInto, a.foldedInto, symbol(b.foldedInto, true), symbol(a.foldedInto, false)],
    ["Copies of its name", "", b.copies > 1 ? b.copies.toLocaleString() : "", a.copies > 1 ? `${a.copies.toLocaleString()} (one of them compared)` : ""],
  ];
  const rows = facts
    .filter(([, , was, is]) => was || is)
    .map(([what, difference, was, is, wasLink, isLink]) => ({ mark: differs.includes(difference) ? "changed" : "", what, before: was || "", after: is || "", wasLink, isLink }));
  const sides = [textColumn("before", "Before", { link: (r) => r.wasLink || null }), textColumn("after", "After", { link: (r) => r.isLink || null })];
  const words = differs.map((d) => DIFFERS[d] || d).join(", ");
  const notes = [];
  switch (json.state) {
    case "added":
      notes.push("Added: the old build doesn't have it.");
      break;
    case "removed":
      notes.push("Removed: the new build doesn't have it.");
      break;
    case "same":
      notes.push(words ? `The same, but for its ${words}.` : "The same in both builds.");
      break;
    default:
      notes.push(`Changed: its ${words}.`);
  }
  if (json.absence) {
    notes.push(`In the ${json.state === "added" ? "old" : "new"} build: ${json.absence}.`);
  }
  const summary = before && after && before.vm !== after.vm ? [{ label: "Size", value: `${before.vm.toLocaleString()} → ${after.vm.toLocaleString()} B (${after.vm > before.vm ? "+" : "−"}${Math.abs(after.vm - before.vm).toLocaleString()})` }] : [];
  /** @type {any[]} */
  const tables = [{ title: before && after ? "Before and after" : "What it is", columns: [markColumn, textColumn("what", "Property"), ...sides], rows, mark: (r) => r.mark, unsorted: true }];
  const code = json.code;
  if (code) {
    const listing = code.listing;
    if (listing) {
      summary.push({ label: "Code alike", value: `${Math.round(listing.similarity / 10)}% of ${listing.before.toLocaleString()} → ${listing.after.toLocaleString()} lines` });
      const marks = { "+": "added", "-": "removed" };
      tables.push({
        title: "Its code, addresses left out",
        columns: [markColumn, textColumn("line", "Instruction", { mono: true })],
        rows: listing.lines.map(([mark, text]) => ({ mark: marks[mark] || "", line: text })),
        mark: (r) => r.mark,
        unsorted: true,
      });
    } else if (code.sameInstructions) {
      notes.push(`Its instructions are the same${code.references.length ? ", but refer to other names" : ", and refer to the same names"}.`);
    }
    if (code.unlisted) {
      notes.push(`Its instructions differ (no listing: ${code.unlisted}).`);
    }
    if (code.references.length) {
      tables.push({
        title: "What its code refers to",
        columns: [textColumn("before", "Before", { link: (r) => symbol(r.before, true) }), textColumn("after", "After", { link: (r) => symbol(r.after, false) })],
        rows: code.references,
      });
    }
    if (code.unnamed) {
      notes.push(`It refers to ${count(code.unnamed, "place", "places")} no symbol names (a jump table, say), whose contents aren't compared.`);
    }
  }
  const data = json.data;
  if (data) {
    if (data.differing) {
      notes.push(`Of the first ${count(data.compared, "byte", "bytes")}, ${data.differing.toLocaleString()} differ.`);
    } else if (!data.pointers.length) {
      notes.push(`The ${count(data.compared, "byte", "bytes")} that both have are the same.`);
    }
    const offset = numberColumn("offset", "Offset", { text: (r) => `0x${r.offset.toString(16)}` });
    if (data.bytes.length) {
      tables.push({
        title: "Bytes that differ",
        columns: [offset, sizeColumn("size", "Size"), textColumn("before", "Before", { mono: true }), textColumn("after", "After", { mono: true })],
        rows: data.bytes,
        unsorted: true,
      });
    }
    if (data.pointers.length) {
      const shown = (v) => v || "(no pointer)";
      tables.push({
        title: "Pointers that point elsewhere",
        columns: [
          offset,
          textColumn("before", "Before", { text: (r) => shown(r.before), link: (r) => symbol(r.before, true) }),
          textColumn("after", "After", { text: (r) => shown(r.after), link: (r) => symbol(r.after, false) }),
        ],
        rows: data.pointers,
      });
    }
  }
  return { summary, notes, tables };
}

/** What a Rust command's answer says of itself: `note`, and that there is no Rust. */
const rustNotes = (json) => [json.note, json.rust === false ? "There is no Rust in it, as far as its symbols and debug information say." : ""].filter(Boolean);

/** A Rust program's generic functions, by what all their copies take (hexcavator generics). */
function generics(json) {
  const functions = json.functions || [];
  const by = (list) => (list || []).map((c) => `${c.crate} (${count(c.copies, "copy", "copies")}, ${formatBytes(c.size)})`).join("; ");
  const copies = functions.flatMap((f) => (f.list || []).map((c) => ({ ...c, by: c.by || "", function: f.name, crate: f.crate })));
  const notes = [...rustNotes(json)];
  if (functions.length) {
    notes.push("Each generic function, with all its copies. Select one to show only the rows with its name, its copies among them.");
  }
  if (functions.some((f) => !f.certain)) {
    notes.push("Those marked ~ have only a name in common: the older mangling has no type arguments, and two versions of a crate can have one name.");
  }
  if (json.unsaid && json.unsaid.functions) {
    notes.push(`${count(json.unsaid.functions, "more function", "more functions")} (${formatBytes(json.unsaid.size)}) may be generic, for all their names say: of an impl used with one type. They aren't listed.`);
  }
  return {
    summary: [
      { label: "Generic functions", value: functions.length },
      { label: "Copies", value: json.copies },
      { label: "Size", value: json.size, size: true },
      { label: "Of all functions", value: json.codeSize, size: true },
    ],
    notes,
    tables: [
      {
        title: "Generic functions",
        empty: "It has no generic functions.",
        columns: [
          sizeColumn("size", "Size", { title: "Of all its copies" }),
          numberColumn("copies", "Copies"),
          numberColumn("instantiations", "Different", { title: "How many of its copies differ in their arguments: the rest are the same one, compiled in more than one crate" }),
          numberColumn("folded", "Folded", { title: "How many more the linker folded into others with the same code" }),
          sizeColumn("largest", "Largest", { title: "Its largest copy" }),
          textColumn("name", "Function", { mono: true, text: (f) => (f.certain ? "" : "~") + f.name, link: (f) => ({ filter: f.name }) }),
          textColumn("crate", "Crate"),
          textColumn("by", "Compiled for", { title: "The crates that caused it to be compiled", text: (f) => by(f.by) }),
        ],
        rows: functions,
      },
      {
        title: "Crates that caused them",
        columns: [sizeColumn("size", "Size"), numberColumn("copies", "Copies"), textColumn("crate", "Crate", { link: (c) => ({ filter: c.crate }) })],
        rows: json.crates || [],
      },
      {
        title: "Copies",
        columns: [
          sizeColumn("size", "Size"),
          textColumn("name", "Copy", { link: (c) => (isOfSymbol(c.name) ? { name: c.name } : null) }),
          textColumn("address", "Address", { mono: true }),
          textColumn("by", "Compiled for"),
          textColumn("function", "Function", { mono: true }),
          textColumn("crate", "Crate"),
        ],
        rows: copies,
      },
    ],
  };
}

/** What a Rust program's panics cost it (hexcavator panics). */
function panics(json) {
  const all = [
    ["Functions that do nothing but panic", json.functions],
    [`Other functions' code on the way to one (${count(json.calls || 0, "call", "calls")})`, json.code],
    ["More functions that nothing else reaches", json.reachedFunctions],
    ["Data that nothing else reaches (at most)", json.reachedData],
  ].filter(([, c]) => c);
  const notes = [...rustNotes(json)];
  if (json.locations && json.locations.count) {
    notes.push(
      `The panics are given ${count(json.locations.count, "source location", "source locations")} (${formatBytes(json.locations.size)}), in ${count(json.distinctFiles, "file", "files")} (${formatBytes(json.files.size)}, in ${count(json.files.count, "copy", "copies")} of their names).`
    );
  }
  const symbol = textColumn("name", "Function", { link: (r) => (isOfSymbol(r.name) ? { name: r.name } : null) });
  const calls = numberColumn("calls", "Calls", { title: "Calls of what only panics" });
  const address = textColumn("address", "Address", { mono: true });
  const crate = textColumn("crate", "Crate");
  return {
    summary: [{ label: "There only for panics", value: json.size, size: true }],
    notes,
    tables: [
      { title: "What is there only for panics", columns: [sizeColumn("size", "Size"), numberColumn("count", "Count"), textColumn("what", "What")], rows: all.map(([what, c]) => ({ what, ...c })), unsorted: true },
      {
        title: "By crate",
        columns: [
          sizeColumn("size", "Code", { title: "Code on the way to a panic" }),
          calls,
          numberColumn("functions", "Functions", { title: "Functions with such code" }),
          numberColumn("locations", "Locations", { title: "Source locations its panics are given" }),
          textColumn("crate", "Crate", { link: (c) => ({ filter: c.crate }) }),
        ],
        rows: (json.crates || []).map((c) => ({ crate: c.crate, calls: c.calls, size: c.code.size, functions: c.code.count, locations: c.locations.count })),
      },
      { title: "By what is called", columns: [calls, symbol], rows: json.kinds || [] },
      {
        title: "Functions that can panic",
        columns: [sizeColumn("code", "Code for it", { title: "Its code on the way to a panic" }), calls, sizeColumn("size", "Of its size"), symbol, address, crate],
        rows: json.callers || [],
      },
      { title: "Functions only panics need", columns: [sizeColumn("size", "Size"), symbol, address, crate], rows: json.only || [] },
    ],
  };
}

const FUTURES_OF = { function: "async fn", block: "async block", closure: "async closure" };

/** A Rust program's futures, and what each holds over its waits (hexcavator futures). */
function futures(json) {
  const all = json.futures || [];
  const known = new Set(all.map((f) => f.name));
  const isWait = (s) => typeof s.at === "object" && s.at !== null;
  const when = (s) => (isWait(s) ? `wait ${s.at.wait}` : s.at === "start" ? "at its start" : s.at === "end" ? `at its end (${s.name})` : s.name);
  const held = [];
  for (const f of all) {
    // (What it holds once finished is only what the compiler left there.)
    for (const s of f.states.filter((x) => x.at !== "end")) {
      const row = { future: f.name, state: when(s), stateSize: s.size };
      if (!s.holds.length) {
        held.push({ ...row, name: "(nothing)", type: "", offset: null, size: 0 });
      }
      for (const h of s.holds) {
        held.push({ ...row, name: h.name, type: h.type, offset: h.offset, size: h.size });
      }
    }
  }
  const notes = [...rustNotes(json)];
  if (all.length) {
    notes.push("A future is as large as the wait that keeps the most. __awaitee is the future waited for, held whole (Box::pin holds a pointer). Select a future's waits to show only the rows that name it: what it holds, and what holds it.");
  }
  return {
    summary: [
      { label: "Futures", value: all.length },
      { label: "Largest", value: all.reduce((n, f) => Math.max(n, f.size), 0), size: true },
    ],
    notes,
    tables: [
      {
        title: "Futures",
        empty: "It has no futures: no async functions or blocks.",
        columns: [
          sizeColumn("size", "Size"),
          numberColumn("waits", "Waits", { text: (f) => count(f.waits, "wait", "waits"), link: (f) => ({ filter: f.name }) }),
          sizeColumn("padding", "Padding", { title: "The bytes no state uses" }),
          textColumn("name", "Future", { link: (f) => ({ type: f.name }) }),
          textColumn("kind", "Of", { text: (f) => FUTURES_OF[f.kind] || f.kind }),
          textColumn("crate", "Crate"),
          textColumn("file", "Source", { text: (f) => (f.file ? `${f.file}:${f.line || 1}` : ""), link: (f) => (f.file ? { file: f.file, line: f.line || 1 } : null) }),
        ],
        rows: all.map((f) => ({ ...f, waits: f.states.filter(isWait).length })),
        type: (f) => f.name,
      },
      {
        title: "What each holds",
        columns: [
          textColumn("state", "When"),
          sizeColumn("stateSize", "In all", { title: "The bytes it has something in then" }),
          sizeColumn("size", "Size"),
          numberColumn("offset", "Offset"),
          textColumn("name", "Variable", { mono: true }),
          textColumn("type", "Type", { mono: true, link: (h) => (known.has(h.type) ? { type: h.type } : null) }),
          textColumn("future", "Future", { link: (h) => ({ type: h.future }) }),
        ],
        rows: held,
        type: (h) => (known.has(h.type) ? h.type : h.future),
        // (By future and wait, as hexcavator gives them.)
        unsorted: true,
      },
    ],
  };
}

/** The answers with tables of their own, by what lib/hexcavator.js's shapeOf calls them. */
const SHAPES = { typesDiff, layoutDiff, templates, aboutDiff, generics, panics, futures };

if (typeof module !== "undefined") {
  module.exports = { SHAPES, laidOut };
}
