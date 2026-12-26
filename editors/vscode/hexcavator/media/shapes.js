// The answers a plain table of hexcavator's JSON (table.js's tablesOf)
// doesn't show well, as tables of their own: each function here gives
// { summary, tables, notes }, for the table page to draw. A table's columns
// are { key, label, numeric, size }, as tablesOf's, and may have:
//
//   text(row)   what the cell says, if not the value it sorts by
//   link(row)   where it leads: { name, base } a symbol (`base`: in the base
//               build), { type, base } a type, { filter } the page's rows
//               with that text, { file, line } a source line, { about }
//               all that is known of a symbol, { inlinee } an inlined
//               function's copies, { template, base } a function template's
//               instances, or { part, kind } a section, group, object, or
//               library, or ({ within, withinKind }) an object's or
//               library's share of a section or group; of { about } and
//               { part }, `both`: it before and after
//   mono        shown as code, its spaces kept
//
// and a table `mark(row)`, which says what became of a row in a comparison
// ("added", "removed", "changed"); `type(row)`, the type it is of, for its
// menu; and `empty`, what it says without rows. Plain functions, tested
// under Node.
"use strict";

/** Whether a name is a symbol's (not "[section .data]", "(in no symbol)"). */
const isOfSymbol = (name) => typeof name === "string" && name !== "" && !/^(\[|\((?!anonymous namespace\)))/.test(name);

/** What the kinds of parts of a binary are called. */
const KIND_NAMES = { section: "section", group: "COFF group", object: "object", library: "library" };

/** A column of sizes in bytes. */
const sizeColumn = (key, label, more) => ({ key, label, numeric: true, size: true, ...more });
/** A column of numbers. */
const numberColumn = (key, label, more) => ({ key, label, numeric: true, size: false, ...more });
/** A column of text. */
const textColumn = (key, label, more) => ({ key, label, numeric: false, size: false, ...more });

/** What was and what is, in one: the value once, if it is the same. */
const fromTo = (before, after) => (before === after ? String(after) : `${before} → ${after}`);

const formatBytes = (n) => plural(n, "byte");

/** What a comparison's mark is, as a column: a sign, and what it means. */
const SIGNS = { added: "+", removed: "−", changed: "~" };
const markColumn = textColumn("mark", "", { title: "What became of each: added (+), removed (−), or changed (~)", text: (r) => SIGNS[r.mark] || "", mono: true });

/** Two builds' types compared (hexcavator types <new> -- <old>). */
function typesDiff(json) {
  const name = textColumn("name", "Type", { link: (r) => ({ type: r.name }) });
  const type = (r) => r.name;
  const changed = (json.changed || []).map((t) => ({ ...t, change: t.newSize === null || t.oldSize === null ? null : t.newSize - t.oldSize }));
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
  "type-changed": "its type's layout changed",
  "when-changed": "live for other values",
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
  const place = (p) => (p && p.offset !== null ? p.offset * 8 + (p.bit || 0) : null);
  const placeText = (p) => (p ? (p.offset === null ? "?" : p.bit !== null && p.bit !== undefined ? `${p.offset}.${p.bit}` : String(p.offset)) : "");
  const extent = (p) => (p.bits !== null && p.bits !== undefined ? plural(p.bits, "bit") : p.size === null ? "?" : p.size.toLocaleString());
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
      part: is.kind === "member" ? is.name : `[${is.kind.replace("-", " ")}]`,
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
    const bytes = (a, b) => (a === null || b === null ? (a === b ? "unknown" : `${a === null ? "unknown" : `${a.toLocaleString()} B`} → ${b === null ? "unknown" : `${b.toLocaleString()} B`}`) : a === b ? `${b.toLocaleString()} B` : `${a.toLocaleString()} → ${b.toLocaleString()} B (${b > a ? "+" : "−"}${Math.abs(b - a).toLocaleString()})`);
    summary.push({ label: "Size", value: bytes(before.size, after.size) });
    summary.push({ label: "Padding", value: before.incomplete || after.incomplete ? "unknown" : bytes(before.waste, after.waste) });
  } else {
    const only = after || before;
    summary.push({ label: "Size", value: only.size === null ? "unknown" : `${only.size.toLocaleString()} B` }, { label: "Padding", value: only.incomplete ? "unknown" : `${only.waste.toLocaleString()} B` });
  }
  const notes = [];
  if (!before) {
    notes.push("Added: the old build doesn't have it.");
  } else if (!after) {
    notes.push("Removed: the new build doesn't have it.");
  } else if (!json.differs) {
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
  const list = json.templates || [];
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
            note: k ? "folded into the one above it" : b.copies.length > 1 ? `identical to ${plural(b.copies.length - 1, "other")}` : "",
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
      { label: "Templates", value: json.templateCount },
      { label: "Size", value: json.size, size: true },
      { label: "Folding would save", value: json.saving, size: true },
    ],
    notes: [...(json.notes || []), "Instances with the same code, that refers to the same things, could share one copy (/OPT:ICF, --icf). Select a template to show only the rows that name it: its instances."],
    tables: [
      {
        title: "Templates",
        empty: "No template has several instances.",
        columns: [
          sizeColumn("saving", "Saving", { title: "What folding the identical instances would save" }),
          sizeColumn("size", "Size", { title: "The code of all its instances" }),
          numberColumn("instanceCount", "Instances", { title: "By name; a name's overloads are one template's" }),
          numberColumn("copyCount", "Copies", { title: "Those with code of their own" }),
          numberColumn("distinctCount", "Distinct", { title: "The copies that would be left with the identical ones folded" }),
          numberColumn("similarity", "Alike", { title: "The bytes that are equal at equal offsets, from one copy to the next", text: (r) => (typeof r.similarity === "number" ? `${Math.round(r.similarity * 100)}%` : "") }),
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

/** Where what `it` is of is in the source, to open. */
const sourceLink = (it) => (it.source ? { file: it.source, line: it.line || 1 } : null);

/** One symbol, before and after (hexcavator about <new> <name> -- <old>). */
function aboutDiff(json) {
  const { before, after } = json;
  const differs = json.differences || [];
  const [b, a] = [before || {}, after || {}];
  const bytes = (s) => (s.file === undefined ? "" : s.file === s.vm ? formatBytes(s.vm) : `${s.file.toLocaleString()} bytes in the file, ${s.vm.toLocaleString()} in memory`);
  const line = (s) => (s.source ? `${s.source}:${s.line}` : "");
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
    ["Source", "source", line(b), line(a), sourceLink(b), sourceLink(a)],
    ["Folded into", "folding", b.foldedInto, a.foldedInto, symbol(b.foldedInto, true), symbol(a.foldedInto, false)],
    ["Copies of its name", "", b.copyCount > 1 ? b.copyCount.toLocaleString() : "", a.copyCount > 1 ? `${a.copyCount.toLocaleString()} (one of them compared)` : ""],
  ];
  const rows = facts
    .filter(([, , was, is]) => was || is)
    .map(([what, difference, was, is, wasLink, isLink]) => ({ mark: differs.includes(difference) ? "changed" : "", what, before: was || "", after: is || "", wasLink, isLink }));
  const sides = [textColumn("before", "Before", { link: (r) => r.wasLink || null }), textColumn("after", "After", { link: (r) => r.isLink || null })];
  const words = differs.map((d) => DIFFERS[d] || d).join(", ");
  const notes = [...(json.notes || [])];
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
      summary.push({ label: "Code alike", value: `${Math.round(listing.similarity * 100)}% of ${listing.oldLineCount.toLocaleString()} → ${listing.newLineCount.toLocaleString()} lines` });
      const marks = { new: "added", old: "removed" };
      tables.push({
        title: "Its code, addresses left out",
        columns: [markColumn, textColumn("line", "Instruction", { mono: true })],
        rows: listing.lines.map((l) => ({ mark: marks[l.in] || "", line: l.text })),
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
        columns: [textColumn("old", "Before", { link: (r) => symbol(r.old, true) }), textColumn("new", "After", { link: (r) => symbol(r.new, false) })],
        rows: code.references,
      });
    }
    if (code.unnamedCount) {
      notes.push(`It refers to ${plural(code.unnamedCount, "place")} no symbol names (a jump table, say), whose contents aren't compared.`);
    }
  }
  const data = json.data;
  if (data) {
    if (data.differing) {
      notes.push(`Of the first ${formatBytes(data.compared)}, ${data.differing.toLocaleString()} differ.`);
    } else if (!data.pointers.length) {
      notes.push(`The ${formatBytes(data.compared)} that both have are the same.`);
    }
    const offset = numberColumn("offset", "Offset", { text: (r) => `0x${r.offset.toString(16)}` });
    if (data.bytes.length) {
      tables.push({
        title: "Bytes that differ",
        columns: [offset, sizeColumn("size", "Size"), textColumn("old", "Before", { mono: true }), textColumn("new", "After", { mono: true })],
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
          textColumn("old", "Before", { text: (r) => shown(r.old), link: (r) => symbol(r.old, true) }),
          textColumn("new", "After", { text: (r) => shown(r.new), link: (r) => symbol(r.new, false) }),
        ],
        rows: data.pointers,
      });
    }
  }
  return { summary, notes, tables };
}

const MATCHES = { function: "function", data: "data", inlined: "inlined function", discarded: "dropped by the linker", type: "type" };

/** Where a name leads, by what it is. */
function leads(what, name) {
  switch (what) {
    case "function":
    case "data":
      return isOfSymbol(name) ? { about: name } : null;
    case "inlined":
      return { inlinee: name };
    case "type":
      return { type: name };
    default:
      return null;
  }
}

/** A function's copies in others, each function's together, then each. */
function copyTables(copies) {
  const into = textColumn("function", "Function", { link: (r) => (isOfSymbol(r.function) ? { name: r.function } : null) });
  // (Which functions alone, not where or how often: a .NET image's list.)
  if (copies.unplaced) {
    const functions = copies.functions || [];
    const instances = numberColumn("instanceCount", "Of instances", { title: "If given: it is one of so many instances of a generic method, and it may be others of them that it is inlined into" });
    return [{ title: "Functions it is inlined into", empty: "It is inlined into none.", columns: functions.some((f) => f.instanceCount) ? [into, instances] : [into], rows: functions }];
  }
  return [
    {
      title: "Functions it is inlined into",
      empty: "It is inlined into none.",
      columns: [sizeColumn("size", "Size", { title: "Its copies' own bytes there" }), numberColumn("copyCount", "Copies"), into],
      rows: copies.functions || [],
    },
    {
      title: "Each copy",
      columns: [
        sizeColumn("size", "Size", { title: "Its own bytes" }),
        sizeColumn("wholeSize", "With what is in it", { title: "Its bytes, and those of what is inlined into it" }),
        numberColumn("rangeCount", "Pieces", { title: "In how many places its code is" }),
        textColumn("address", "Address", { mono: true }),
        into,
        textColumn("through", "Inlined through", { title: "The inlined function that this copy is directly in, if any", link: (r) => (r.through ? { inlinee: r.through } : null) }),
      ],
      rows: copies.sites || [],
    },
  ];
}

/** The functions inlined into an image's code (hexcavator inlines). */
function inlines(json) {
  if (json.unplaced) {
    return {
      summary: [{ label: "Functions", value: json.inlineeCount }],
      notes: json.notes || [],
      tables: [
        {
          title: "Inlined functions",
          empty: "Nothing is recorded as inlined.",
          columns: [numberColumn("functionCount", "Functions", { title: "How many functions it is inlined into" }), textColumn("name", "Function", { link: (r) => ({ inlinee: r.name }) })],
          rows: json.inlinees || [],
        },
      ],
    };
  }
  return {
    summary: [
      { label: "Functions", value: json.inlineeCount },
      { label: "Copies", value: json.siteCount },
      { label: "Size", value: json.size, size: true },
    ],
    notes: json.notes ? json.notes : ["A copy's size is its own code's, not that of what is inlined into it. Select a function to see where each copy is."],
    tables: [
      {
        title: "Inlined functions",
        empty: "Nothing is recorded as inlined.",
        columns: [sizeColumn("size", "Size"), numberColumn("copyCount", "Copies"), numberColumn("functionCount", "Functions", { title: "How many functions they are in" }), textColumn("name", "Function", { link: (r) => ({ inlinee: r.name }) })],
        rows: json.inlinees || [],
      },
    ],
  };
}

/** One inlined function's copies (hexcavator inlines --of). */
function copies(json) {
  if (json.unplaced) {
    return { summary: [{ label: "In functions", value: json.functionCount }], notes: ["How often it is inlined into each, and how many bytes that takes, isn't recorded."], tables: copyTables(json) };
  }
  return {
    summary: [
      { label: "Copies", value: json.copyCount },
      { label: "In functions", value: json.functionCount },
      { label: "Size", value: json.size, size: true },
    ],
    notes: [],
    tables: copyTables(json),
  };
}

/** What a reason why a name has no one symbol is said after, but for most. */
const HEADS = { ambiguous: "Not one symbol's name", "no-bytecode": "No bytecode" };

/** Everything known of one symbol, or why it isn't there (hexcavator about). */
function about(json) {
  const notes = [...(json.notes || [])];
  const facts = [];
  const add = (what, value, link) => value && facts.push({ what, value, link: link || null });
  /** @type {any[]} */
  const tables = [{ title: "What is known", columns: [textColumn("what", "Property"), textColumn("value", "Value", { link: (r) => r.link })], rows: facts, unsorted: true }];
  if (!json.found) {
    const reason = json.reason || "";
    notes.push(`${HEADS[json.why] || "Not in the binary"}: ${reason}.`, ...(json.notRecorded || []).map((n) => `Not known: ${n}.`));
    add("Type", json.typeName, { type: json.typeName });
  } else {
    const p = json.placement || {};
    const size = json.file === json.vm ? formatBytes(json.vm) : `${formatBytes(json.file)} in the file, ${json.vm.toLocaleString()} in memory`;
    add("Name", json.name, isOfSymbol(json.name) ? { name: json.name } : null);
    add("Kind", json.kind);
    add("Size", size);
    add("Address", json.address);
    add("Section", p.section, { part: p.section, kind: "section" });
    add("COFF group", p.group && p.groupDescription ? `${p.group} (${p.groupDescription})` : p.group, { part: p.group, kind: "group" });
    add("Object", p.compiland, { part: p.compiland, kind: "object" });
    // (Most likely, if its sources say, not the linker, or only possible; or not known, which isn't "none".)
    add("Library", p.library && ["likely", "possible"].includes(p.libraryKnown) ? `${p.library} (${p.libraryKnown})` : p.library, { part: p.library, kind: "library" });
    add("Library", p.compiland && !p.library && p.libraryKnown === "not-known" ? "not known (its linker's map would say, or its archives may show it)" : "");
    add("Source", json.source && `${json.source}:${json.line}`, sourceLink(json));
    add("Folded into", json.foldedInto, { about: json.foldedInto });
  }
  add("Class", json.memberOf, { type: json.memberOf });
  add("Declared", (json.declared || []).join("; "));
  const pgo = json.pgo;
  if (pgo) {
    const counts = pgo.invocations === null || pgo.invocations === undefined ? "" : `; called ${plural(pgo.invocations, "time")} in training`;
    add("PGO", `${pgo.optimized ? "optimized with its profile" : pgo.countsValid ? "seen in training, not optimized with its profile" : "none"}${counts}; compiled for ${pgo.optimizedForSpeed ? "speed" : "size"}`);
  }
  if (!facts.length) {
    tables.pop();
  }
  if ((json.matches || []).length) {
    tables.push({
      title: json.why === "ambiguous" ? "Which it could be" : "Names like it",
      columns: [textColumn("what", "Kind", { text: (r) => MATCHES[r.what] || r.what }), textColumn("name", "Name", { link: (r) => leads(r.what, r.name) }), textColumn("address", "Address", { mono: true })],
      rows: json.matches,
      unsorted: true,
    });
  }
  if ((json.namesakes || []).length) {
    tables.push({
      title: "Others of its name",
      columns: [
        textColumn("address", "Address", { mono: true, link: (r) => ({ about: r.address }) }),
        sizeColumn("vm", "Size"),
        textColumn("compiland", "Object", { link: (r) => (r.compiland ? { part: r.compiland, kind: "object" } : null) }),
        textColumn("source", "Source", { link: sourceLink, text: (r) => (r.source ? `${r.source}:${r.line}` : "") }),
      ],
      rows: json.namesakes,
    });
  }
  if ((json.foldedNames || []).length) {
    tables.push({ title: "Folded into it", columns: [textColumn("name", "Name", { link: (r) => leads("function", r.name) })], rows: json.foldedNames.map((name) => ({ name })) });
  }
  if ((json.blocks || []).length > 1) {
    tables.push({
      title: "Its code's blocks",
      columns: [textColumn("block", "Block"), sizeColumn("file", "Size"), textColumn("address", "Address", { mono: true }), textColumn("group", "COFF group", { link: (r) => (r.group ? { part: r.group, kind: "group" } : null) })],
      rows: json.blocks.map((b) => ({ ...b, group: (b.placement || {}).group || "" })),
      unsorted: true,
    });
  }
  if ((json.inlinedFunctions || []).length) {
    const name = textColumn("name", "Function", { link: (r) => ({ inlinee: r.name }) });
    const count = json.inlinedInstanceCount;
    tables.push({
      title: count ? `Inlined into one or more of its ${count.toLocaleString()} instances` : "Inlined into it",
      columns: json.inlinedUnplaced
        ? [name]
        : [
            sizeColumn("size", "Size"),
            numberColumn("copyCount", "Copies"),
            numberColumn("depth", "Depth", { title: "How many inlined functions the outermost copy is in (0: directly in this one)" }),
            name,
          ],
      rows: json.inlinedFunctions,
    });
  }
  if (json.inlinedCopies) {
    tables.push(...copyTables(json.inlinedCopies));
  }
  return { summary: [], notes, tables };
}

/** One library, object, section, or COFF group (hexcavator part). */
function part(json) {
  const isFile = json.kind === "object" || json.kind === "library";
  const share = (n, of) => (of ? `${((100 * n) / of).toFixed(1)}%` : "none");
  const { within } = json;
  const summary = [
    { label: "File", value: json.file, size: true },
    { label: "Memory", value: json.vm, size: true },
    { label: "Of the binary's sections", value: share(json.vm, json.of.vm) },
    ...(isFile ? [] : [{ label: "Known to be some object's", value: share(json.attributed.vm, json.vm) }]),
    { label: "Has a symbol", value: share(json.namedSize, json.vm) },
  ];
  const kinds = KIND_NAMES;
  const notes = [...(json.notes || []), within ? `Only what of this ${kinds[json.kind]} is in ${within.name}.` : "", isFile ? "" : `At ${json.address}${json.description ? `: ${json.description}` : ""}.`].filter(Boolean);
  const sizes = [sizeColumn("file", "File"), sizeColumn("vm", "Memory")];
  const isPlace = (kind) => kind === "section" || kind === "group";
  // (Of an object or library and a section or group: that share, by itself.)
  const shareOf = (r, kind) => (isFile ? { part: json.name, kind: json.kind, within: r.name, withinKind: kind } : { part: r.name, kind, within: json.name, withinKind: json.kind });
  const shares = (kind) => (!within && isFile === isPlace(kind) ? [textColumn("share", "Its share", { title: `Only what of the ${isFile ? kinds[json.kind] : "row's"} is in the ${isFile ? "row's" : kinds[json.kind]}`, text: () => "its symbols there", link: (r) => shareOf(r, kind) })] : []);
  const named = (title, kind, rows) => ({
    title,
    columns: [
      ...sizes,
      textColumn("name", "Name", { link: (r) => ({ part: r.name, kind }) }),
      ...(rows.some((r) => r.likely || r.possible) ? [textColumn("likely", "How sure", { text: (r) => (r.possible ? "possible" : r.likely ? "likely" : "certain") })] : []),
      ...(rows.some((r) => r.description) ? [textColumn("description", "What it holds")] : []),
      ...shares(kind),
    ],
    rows,
  });
  const tables = [];
  const list = (title, kind, rows) => (rows || []).length && tables.push(named(title, kind, rows));
  if ((json.also || []).length) {
    tables.push({ title: "Of the same name", columns: [textColumn("kind", "Kind", { text: (r) => kinds[r.kind], link: (r) => ({ part: json.name, kind: r.kind }) })], rows: json.also.map((kind) => ({ kind })) });
  }
  if (within) {
    const whole = (name, kind, size, description) => ({ name, kind, description: description || "", file: size.file, vm: size.vm, share: json.vm / (size.vm || 1) });
    tables.push({
      title: "What it is a share of",
      columns: [
        numberColumn("share", "Share", { title: "This share, of all its bytes in memory", text: (r) => share(json.vm, r.vm) }),
        ...sizes,
        textColumn("kind", "Kind", { text: (r) => kinds[r.kind] }),
        textColumn("name", "Name", { link: (r) => ({ part: r.name, kind: r.kind }) }),
        textColumn("description", "What it holds"),
      ],
      rows: [whole(within.name, within.kind, within, within.description), whole(json.name, json.kind, within.partTotal)],
      unsorted: true,
    });
  }
  list("Sections it is in", "section", within ? [] : json.sections);
  list("COFF groups", "group", json.groups);
  list(json.kind === "object" ? "Its library" : "Libraries", "library", json.libraries);
  list("Objects", "object", json.objects);
  if (isFile && !within) {
    tables.push({
      title: "Built with",
      empty: "How it was built isn't recorded.",
      columns: buildColumns(json.kind),
      rows: json.builds || [],
      unsorted: true,
    });
  }
  tables.push({
    title: "Symbols",
    empty: "No symbol is known to be there.",
    columns: [
      ...sizes,
      textColumn("address", "Address", { mono: true }),
      textColumn("kind", "Kind"),
      textColumn("name", "Name", { link: (r) => (isOfSymbol(r.name) ? { name: r.name } : null) }),
      textColumn("folded", "Folding", { text: (r) => (r.folded ? "folded into another" : "") }),
      ...(json.kind === "object" ? [] : [textColumn("compiland", "Object", { link: (r) => (r.compiland ? { part: r.compiland, kind: "object" } : null) })]),
    ],
    rows: json.symbols || [],
  });
  return { summary, notes, tables };
}

/** What was built how: the columns of an object's or a library's builds. */
function buildColumns(kind) {
  const whole = kind === "object";
  return [
    ...(whole ? [] : [numberColumn("objectCount", "Objects", { title: "Linked: some may have left no bytes in the binary" })]),
    textColumn("compiler", "Compiler", { text: (r) => r.compiler || "(not recorded)" }),
    textColumn("language", "Language", { text: (r) => r.language || "(not recorded)" }),
    ...(whole
      ? [
          textColumn("source", "Source", { link: (r) => (r.source ? { file: r.source, line: 1 } : null) }),
          textColumn("directory", "Directory"),
          textColumn("arguments", "Command line", { mono: true, text: (r) => (r.arguments ? r.arguments.join(" ") : "(not recorded)") }),
        ]
      : []),
  ];
}

/** A part of two builds: what of it differs (hexcavator part <new> <name> -- <old>). */
function partDiff(json) {
  const { before, after } = json;
  const kind = KIND_NAMES[json.kind];
  const within = (after || before || {}).within;
  const none = { file: 0, vm: 0 };
  const [b, a] = [before || none, after || none];
  const both = (was, is) => (was === is ? formatSize(is) : `${formatSize(was)} → ${formatSize(is)} (${is > was ? "+" : "−"}${formatSize(Math.abs(is - was))})`);
  const summary = [
    { label: "File", value: both(b.file, a.file) },
    { label: "Memory", value: both(b.vm, a.vm) },
  ];
  const states = {
    added: `Added: the old build doesn't have this ${kind}.`,
    removed: `Removed: the new build doesn't have this ${kind}.`,
    changed: `Changed: this ${kind}, and what of it differs.`,
    "same-sizes": `This ${kind} and all in it have the same sizes in both builds. (Their code may still differ.)`,
  };
  const notes = [
    states[json.state],
    json.absence ? `In the ${json.state === "added" ? "old" : "new"} build: ${json.absence}.` : "",
    within ? `Only what of it is in ${within.name}.` : "",
    before && after && before.name !== after.name ? `In the old build: ${before.name}` : "",
    ...((before && before.notes) || []).map((note) => `In the old build: ${note}`),
    ...((after && after.notes) || []).map((note) => `In the new build: ${note}`),
  ].filter(Boolean);
  const tables = [];
  const list = (title, found, link, isSymbols) => {
    const all = (found || {}).changed || [];
    if (!all.length) {
      return;
    }
    const zero = { file: 0, vm: 0, copyCount: 0 };
    const rows = all.map((c) => {
      const [was, is] = [c.before || zero, c.after || zero];
      return { mark: c.state, name: c.name, was: c.oldName || "", kind: c.kind || "", file: is.file - was.file, fileBefore: was.file, fileAfter: is.file, vm: is.vm - was.vm, vmBefore: was.vm, vmAfter: is.vm, copies: c.before && c.after ? is.copyCount - was.copyCount : 0, copiesText: fromTo(was.copyCount, is.copyCount) };
    });
    tables.push({
      title: `${title} that differ (${found.sameCount.toLocaleString()} have the same size)`,
      columns: [
        markColumn,
        sizeColumn("file", "File change", { signed: true }),
        sizeColumn("fileBefore", "File before"),
        sizeColumn("fileAfter", "File after"),
        sizeColumn("vm", "Memory change", { signed: true }),
        sizeColumn("vmBefore", "Memory before"),
        sizeColumn("vmAfter", "Memory after"),
        ...(isSymbols ? [textColumn("kind", "Kind")] : []),
        textColumn("name", "Name", { link: (r) => link(r.name) }),
        ...(rows.some((r) => r.was) ? [textColumn("was", "Name before")] : []),
        ...(isSymbols && rows.some((r) => r.copies) ? [numberColumn("copies", "Of that name", { title: "How many symbols have the name: their sizes are added up", text: (r) => r.copiesText })] : []),
      ],
      rows,
      mark: (r) => r.mark,
      // (What changed the most first, as hexcavator gives them.)
      unsorted: true,
    });
  };
  // (All of a Rust crate's objects, "shop-*.rcgu.o", have no page.)
  const ofPart = (of) => (name) => (/-\*\.\w+(\.o)?$/.test(name) ? null : { part: name, kind: of, both: true, ...(within && (of === "object" || of === "library") ? { within: within.name, withinKind: within.kind } : {}) });
  list("Sections", json.sectionChanges, ofPart("section"));
  list("COFF groups", json.groupChanges, ofPart("group"));
  list("Libraries", json.libraryChanges, ofPart("library"));
  list("Objects", json.objectChanges, ofPart("object"));
  list("Symbols", json.symbolChanges, (name) => (isOfSymbol(name) ? { about: name, both: true } : null), true);
  if ((json.buildChanges || []).length) {
    tables.push({
      title: "Built differently",
      columns: [markColumn, ...buildColumns(json.kind)],
      rows: json.buildChanges.map((r) => ({ ...r, mark: r.state })),
      mark: (r) => r.mark,
      unsorted: true,
    });
  }
  return { summary, notes, tables };
}

/** What a Rust command's answer says of itself: its notes, and that there is no Rust. */
const rustNotes = (json) => [
  ...(json.notes || []),
  json.rust === false ? "There is no Rust in it, as far as its symbols and debug information say." : "",
  json.unnamed ? `There is Rust in it (it names the source file ${json.unnamed}), but nothing names its functions: what is below isn't known, not none.` : "",
].filter(Boolean);

/** A Rust program's generic functions, by what all their copies take (hexcavator generics). */
function generics(json) {
  const functions = json.functions || [];
  const by = (list) => (list || []).map((c) => `${c.crate} (${plural(c.copyCount, "copy", "copies")}, ${formatBytes(c.size)})`).join("; ");
  const copies = functions.flatMap((f) => (f.copies || []).map((c) => ({ ...c, by: c.instantiatedBy || "", function: f.name, crate: f.crate })));
  const notes = [...rustNotes(json)];
  if (functions.length) {
    notes.push("Each generic function, with all its copies. Select one to show only the rows with its name, its copies among them.");
  }
  if (functions.some((f) => !f.certain)) {
    notes.push("Those marked ~ have only a name in common: the older mangling has no type arguments, and two versions of a crate can have one name.");
  }
  if (json.unsaid && json.unsaid.functionCount) {
    notes.push(`${plural(json.unsaid.functionCount, "more function")} (${formatBytes(json.unsaid.size)}) may be generic, for all their names say: of an impl used with one type. They aren't listed.`);
  }
  return {
    summary: [
      { label: "Generic functions", value: functions.length },
      { label: "Copies", value: json.copyCount },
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
          numberColumn("copyCount", "Copies"),
          numberColumn("instantiationCount", "Different", { title: "How many of its copies differ in their arguments: the rest are the same one, compiled in more than one crate" }),
          numberColumn("foldedCount", "Folded", { title: "How many more the linker folded into others with the same code" }),
          sizeColumn("largestSize", "Largest", { title: "Its largest copy" }),
          textColumn("name", "Function", { mono: true, text: (f) => (f.certain ? "" : "~") + f.name, link: (f) => ({ filter: f.name }) }),
          textColumn("crate", "Crate"),
          textColumn("instantiators", "Compiled for", { title: "The crates that caused it to be compiled", text: (f) => by(f.instantiators) }),
        ],
        rows: functions,
      },
      {
        title: "Crates that caused them",
        columns: [sizeColumn("size", "Size"), numberColumn("copyCount", "Copies"), textColumn("crate", "Crate", { link: (c) => ({ filter: c.crate }) })],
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
    ["Functions that do nothing but panic", json.panicFunctions],
    [`Other functions' code on the way to one (${plural(json.callCount || 0, "call")})`, json.code],
    ["More functions that nothing else reaches", json.reachedFunctions],
    ["Data that nothing else reaches (at most)", json.reachedData],
  ].filter(([, c]) => c);
  const notes = [...rustNotes(json)];
  if (json.locations && json.locations.count) {
    notes.push(
      `The panics are given ${plural(json.locations.count, "source location")} (${formatBytes(json.locations.size)}), in ${plural(json.distinctFileCount, "file")} (${formatBytes(json.locationFiles.size)}, in ${plural(json.locationFiles.count, "copy", "copies")} of their names).`
    );
  }
  const symbol = textColumn("name", "Function", { link: (r) => (isOfSymbol(r.name) ? { name: r.name } : null) });
  const calls = numberColumn("callCount", "Calls", { title: "Calls of what only panics" });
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
        rows: (json.crates || []).map((c) => ({ crate: c.crate, callCount: c.callCount, size: c.code.size, functions: c.code.count, locations: c.locations.count })),
      },
      { title: "By what is called", columns: [calls, symbol], rows: json.kinds || [] },
      {
        title: "Functions that can panic",
        columns: [sizeColumn("codeSize", "Code for it", { title: "Its code on the way to a panic" }), calls, sizeColumn("size", "Of its size"), symbol, address, crate],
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
  const isWait = (s) => s.at === "wait";
  const when = (s) => (isWait(s) ? `wait ${s.wait}` : s.at === "start" ? "at its start" : s.at === "end" ? `at its end (${s.name})` : s.name);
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
          numberColumn("waits", "Waits", { text: (f) => plural(f.waits, "wait"), link: (f) => ({ filter: f.name }) }),
          sizeColumn("padding", "Padding", { title: "The bytes no state uses" }),
          textColumn("name", "Future", { link: (f) => ({ type: f.name }) }),
          textColumn("kind", "Of", { text: (f) => FUTURES_OF[f.kind] || f.kind }),
          textColumn("crate", "Crate"),
          textColumn("source", "Source", { text: (f) => (f.source ? `${f.source}:${f.line || 1}` : ""), link: sourceLink }),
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

/** The build changes that would save space, and what each would remove or shrink (hexcavator recommend). */
function recommend(json) {
  const all = json.recommendations || [];
  const change = { mono: false, link: (r) => ({ filter: r.advice }) };
  return {
    summary: [{ label: "Saving", value: json.saving, size: true }],
    notes: [...(json.notes || []), "Select a change to show only what it would remove or shrink."].filter(Boolean),
    tables: [
      {
        title: "Changes",
        empty: "Nothing to change was found.",
        columns: [sizeColumn("saving", "Saving"), numberColumn("exampleCount", "Items"), textColumn("advice", "Change", change)],
        rows: all,
      },
      {
        title: "What they would remove or shrink",
        columns: [sizeColumn("size", "Size"), textColumn("name", "Name", { link: (r) => exampleLinks(r.kind, r.name).map((p) => p.link).find(Boolean) || null }), textColumn("advice", "Change", change)],
        rows: all.flatMap((r) => (r.examples || []).map((e) => ({ ...e, kind: r.kind, advice: r.advice }))),
        unsorted: true,
      },
    ],
  };
}

/** What each build's findings gained and lost (hexcavator findings <new> -- <old>). */
function findingsDiff(json) {
  const only = (r) => r.new === null || r.new === undefined;
  const table = (title, of, found, link) => ({
    title,
    empty: found && found.known === false ? "Not compared: what was read of the builds doesn't record them." : "The same in both builds.",
    columns: [
      sizeColumn("change", "Change", { signed: true }),
      sizeColumn("old", "Before"),
      sizeColumn("new", "After"),
      numberColumn("oldCount", `${of} before`),
      numberColumn("newCount", `${of} after`),
      textColumn("name", "Name", { link }),
    ],
    rows: ((found || {}).changes || []).map((r) => ({ ...r, change: (r.new || 0) - (r.old || 0) })),
    // (The largest change first, as hexcavator gives them.)
    unsorted: true,
  });
  if (json.packaging) {
    const kinds = json.packaging;
    return {
      summary: kinds.map((k) => ({ label: k.title, value: fromTo(formatSize(k.old || 0), formatSize(k.new || 0)) })),
      notes: [...(json.notes || []), ...(kinds.length ? [] : ["Neither build has anything there twice, uncompressed, or for debugging."])],
      tables: kinds.map((k) => table(k.title, "Files", k)),
    };
  }
  const [data, templates, virtuals] = [json.duplicateData, json.templateFamilies, json.wastefulVirtuals];
  const total = (label, found) => ({ label, value: found ? fromTo(formatSize(found.old || 0), formatSize(found.new || 0)) : "" });
  return {
    summary: [total("Duplicate data", data), total("Wasteful virtuals", virtuals), total("Template families", templates)],
    notes: json.notes || [],
    tables: [
      table("Duplicate data", "Copies", data, (r) => ({ name: r.name, base: only(r) })),
      table("Wasteful virtuals", "Functions", virtuals, (r) => ({ type: r.name })),
      table("Template families", "Instances", templates, (r) => ({ template: r.name, base: only(r) })),
    ],
  };
}

/** The answers with tables of their own, by what lib/hexcavator.js's shapeOf calls them. */
const SHAPES = { typesDiff, layoutDiff, templates, about, aboutDiff, inlines, copies, part, partDiff, recommend, findingsDiff, generics, panics, futures };

if (typeof module !== "undefined") {
  module.exports = { SHAPES, isOfSymbol, laidOut };
}
