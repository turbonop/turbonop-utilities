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

const count = (n, one, many) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

/** What a comparison's mark is, as a column: a sign, and what it means. */
const SIGNS = { added: "+", removed: "−", changed: "~" };
const markColumn = textColumn("mark", "", { text: (r) => SIGNS[r.mark] || "", mono: true });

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
    notes: ["Instances with the same code, that refers to the same things, could share one copy (/OPT:ICF, --icf). Select a template to see only its instances."],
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
  const tables = [{ title: before && after ? "Before and after" : "What it is", columns: [markColumn, textColumn("what", ""), ...sides], rows, mark: (r) => r.mark, unsorted: true }];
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

/** The answers with tables of their own, by what lib/hexcavator.js's shapeOf calls them. */
const SHAPES = { typesDiff, layoutDiff, templates, aboutDiff };

if (typeof module !== "undefined") {
  module.exports = { SHAPES, laidOut };
}
