// What the table page makes of the answers with tables of their own
// (media/shapes.js), of hexcavator's own answers: `node test/shapes.test.js
// <hexcavator>`.
"use strict";

const assert = require("assert");
const path = require("path");
const { execFileSync } = require("child_process");
Object.assign(globalThis, require("../media/format.js")); // (A page loads it first.)
const { SHAPES, isOfSymbol, laidOut } = require("../media/shapes.js");
const { cellText } = require("../media/table.js");
const h = require("../lib/hexcavator.js");

const testdata = path.join(__dirname, "..", "..", "..", "..", "testdata");
const data = (...parts) => path.join(testdata, ...parts);
const exe = process.argv[2] || h.hexcPath("");

// What stands for no symbol isn't a link; a name in an anonymous namespace is.
assert.deepStrictEqual(["f", "(anonymous namespace)::f", "(in no symbol)", "[section .data]", ""].map(isOfSymbol), [true, true, false, false, false]);

/** A command's answer as the page shows it: { summary, notes, tables }. */
function shown(args) {
  const shape = h.shapeOf(args);
  assert.ok(shape && SHAPES[shape], `${args[0]}: ${shape}`);
  return SHAPES[shape](JSON.parse(execFileSync(exe, h.jsonArgs(args), { encoding: "utf8", maxBuffer: 1 << 28, stdio: ["ignore", "pipe", "ignore"] })));
}

/** A table's rows, as its cells say them. */
const texts = (table) => table.rows.map((r) => table.columns.map((c) => (c.text ? c.text(r) : cellText(r[c.key]))));
const titled = (answer, title) => {
  const t = answer.tables.find((x) => x.title === title);
  assert.ok(t, `${title}: ${answer.tables.map((x) => x.title)}`);
  return t;
};
/** Where a row's cell in column `label` leads. */
const link = (table, row, label) => table.columns.find((c) => c.label === label).link(row);

const tests = [];
const test = (name, f) => tests.push([name, f]);

test("inlined methods of a .NET image, whose places and sizes it doesn't say", () => {
  const image = data("clr", "crossgen", "Trim.dll");
  const [table] = shown(["inlines", "-n", "0", image]).tables;
  assert.deepStrictEqual(table.columns.map((c) => c.label), ["Functions", "Function"]);
  const { inlinee } = link(table, table.rows[0], "Function");
  const copies = shown(["inlines", "-n", "0", "--of", inlinee, image]);
  assert.deepStrictEqual(copies.tables.map((t) => t.title), ["Functions it is inlined into"]);
  assert.strictEqual(copies.tables[0].rows.length, table.rows[0].functionCount);
  const about = shown(["about", image, copies.tables[0].rows[0].function]);
  assert.deepStrictEqual(titled(about, "Inlined into it").columns.map((c) => c.label), ["Function"]);
});

test("the commands with tables of their own", () => {
  assert.strictEqual(h.shapeOf(["types", "-n", "0", "a", "--", "b"]), "typesDiff");
  assert.strictEqual(h.shapeOf(["types", "--layout", "T", "a", "--", "b"]), "layoutDiff");
  assert.strictEqual(h.shapeOf(["types", "--templates", "-n", "0", "a"]), "templates");
  assert.deepStrictEqual(["generics", "panics", "futures"].map((c) => h.shapeOf([c, "-n", "0", "a"])), ["generics", "panics", "futures"]);
  assert.strictEqual(h.shapeOf(["about", "a", "f", "--", "b"]), "aboutDiff");
  assert.strictEqual(h.shapeOf(["about", "a", "--"]), "about", "a symbol of that name");
  for (const plain of [["types", "-n", "0", "a"], ["refs", "a"], ["types", "--refs", "T", "a"], ["findings", "-n", "0", "a"]]) {
    assert.strictEqual(h.shapeOf(plain), undefined, plain.join(" "));
  }
});

const layouts = (format) => ["layouts-v2-" + format, "layouts-" + format].map((f) => data("layouts", f));

test("types compared: the largest change first, each leading to its layout", () => {
  const [file, base] = layouts("x86_64-windows.dll");
  const answer = shown(["types", "-n", "0", file, "--", base]);
  const changed = titled(answer, "Changed layout");
  assert.deepStrictEqual(texts(changed)[0], ["-8", "56", "48", "2", "0", "layouts::Data"]);
  assert.strictEqual(changed.rows.length, 4);
  assert.deepStrictEqual(link(changed, changed.rows[0], "Type"), { type: "layouts::Data" });
  assert.deepStrictEqual(texts(titled(answer, "Added")), [["4", "layouts::New"]]);
  assert.deepStrictEqual(texts(titled(answer, "Removed")), [["2", "layouts::Old"]]);
});

test("a layout before and after, in every format", () => {
  for (const format of ["x86_64-windows.dll", "x86_64-linux", "wasm.wasm"]) {
    const [file, base] = layouts(format);
    const answer = shown(["types", "--layout", "layouts::Everything", file, "--", base]);
    assert.deepStrictEqual(answer.summary.map((s) => s.value), ["32 → 24 B (−8)", "5 → 3 B (−2)"], format);
    const parts = titled(answer, "Its parts");
    assert.deepStrictEqual(texts(parts), [
      ["", "0", "0", "4", "first", "u32", ""],
      ["~", "4", "4", "4", "ratio", "u32 → f32", "another type"],
      ["−", "8", "", "1", "gone", "u8", "removed"],
      ["−", "9", "", "1", "[padding]", "", "removed"],
      ["~", "10", "8", "2 → 4", "count", "u16 → u32", "moved, resized, another type"],
      ["−", "12", "", "4", "[padding]", "", "removed"],
      ["~", "16", "12", "16 → 8", "inner", "layouts::Inner", "moved, resized, its type's layout changed"],
      ["+", "", "20", "1", "new", "u8", "added"],
      ["+", "", "21", "3", "[tail padding]", "", "added"],
    ], format);
    assert.deepStrictEqual(link(parts, parts.rows[6], "Type"), { type: "layouts::Inner" });
    assert.strictEqual(link(parts, parts.rows[0], "Type"), null);
  }
});

test("a type of one build, and one that is the same in both", () => {
  const [file, base] = layouts("x86_64-linux");
  assert.match(shown(["types", "--layout", "layouts::New", file, "--", base]).notes[0], /^Added/);
  assert.match(shown(["types", "--layout", "layouts::Old", file, "--", base]).notes[0], /^Removed/);
  assert.match(shown(["types", "--layout", "layouts::Same", file, "--", base]).notes[0], /same in both/);
});

test("a Rust enum's variants, with their members", () => {
  const [a, b] = ["enums-x86_64-linux", "enums-wasm.wasm"].map((f) => data("rust", f));
  const parts = titled(shown(["types", "--layout", "enums::Shape", a, "--", b]), "Its parts");
  assert.deepStrictEqual(parts.columns.map((c) => c.label).slice(4, 6), ["Variant", "Part"]);
  const rows = texts(parts);
  assert.ok(rows.some((r) => r[4] === "Circle" && r[5] === "[variant]" && r[6] === "discriminant 1"), JSON.stringify(rows));
  assert.ok(rows.some((r) => r[4] === "Rectangle" && r[5] === "width" && r[1] === "4"), JSON.stringify(rows));
});

test("templates, and every instance of each", () => {
  for (const format of ["x86_64-windows.dll", "x86_64-linux", "x86_64-linux-folded", "arm64-macos.dylib", "wasm.wasm"]) {
    const args = ["types", "--templates", "-n", "0", data("generics", "generics-" + format)];
    const answer = shown(args);
    const all = titled(answer, "Templates");
    const each = titled(answer, "Instances");
    assert.ok(all.rows.length >= 1, format);
    for (const [i, t] of all.rows.entries()) {
      const mine = each.rows.filter((r) => r.template === t.name);
      assert.strictEqual(mine.reduce((n, r) => n + r.size, 0), t.size, `${format}: ${t.name}'s size`);
      assert.strictEqual(new Set(mine.map((r) => r.body).filter((b) => b !== null)).size, t.bodies.length, `${format}: ${t.name}'s bodies`);
      assert.deepStrictEqual(link(all, all.rows[i], "Template"), { filter: t.name });
    }
    assert.deepStrictEqual(link(each, each.rows[0], "Instance"), { name: each.rows[0].name });
  }
  const windows = shown(["types", "--templates", "-n", "0", data("generics", "generics-x86_64-windows.dll")]);
  assert.deepStrictEqual(texts(titled(windows, "Templates")), [
    ["100", "201", "4", "4", "2", "33%", "generics::fill<>"],
    ["0", "24", "2", "2", "2", "83%", "generics::weigh<>"],
  ]);
  assert.deepStrictEqual(texts(titled(windows, "Instances"))[0].slice(0, 5), ["50", "generics::fill<char>(*[char; 16], *char)", "1", "0x1000", "identical to 2 others"]);
  const folded = titled(shown(["types", "--templates", "-n", "0", data("generics", "generics-x86_64-linux-folded")]), "Instances");
  assert.ok(folded.rows.some((r) => /^folded into/.test(r.note)), "what the linker folded");
});

test("a symbol before and after: a function's code, and what it refers to", () => {
  const [file, base] = [data("diff", "diff-v2.exe"), data("diff", "diff-v1.exe")];
  const about = (name) => shown(["about", file, name, "--", base]);
  const changed = "transform(int)";
  const answer = about(changed);
  assert.match(answer.notes[0], /^Changed: its .*code/);
  const facts = titled(answer, "Before and after");
  assert.deepStrictEqual(link(facts, facts.rows[0], "Before"), { name: changed, base: true });
  assert.deepStrictEqual(link(facts, facts.rows[0], "After"), { name: changed, base: false });
  const lines = titled(answer, "Its code, addresses left out");
  assert.ok(lines.rows.some((r) => r.mark === "added") && lines.rows.some((r) => r.mark === "removed") && lines.rows.some((r) => !r.mark));
  assert.match(about("added_fn(int)").notes.join(" "), /^Added.* In the old build: /);
  const removed = titled(about("removed_fn(int)"), "What it is");
  assert.ok(removed.rows.every((r) => r.after === ""), "nothing in the new build");
});

test("a symbol before and after: a datum's bytes and pointers, and names", () => {
  const side = { name: "g", kind: "data", rva: "0x10", address: "0x10", file: 0, vm: 8, placement: { section: ".data" }, source: null, foldedInto: null, copyCount: 2 };
  const answer = SHAPES.aboutDiff({
    name: "g",
    state: "changed",
    differences: ["data"],
    before: side,
    after: side,
    code: { sameInstructions: true, references: [{ old: "f_old", new: "[section .text]" }], unnamedCount: 2, listing: null },
    data: { compared: 8, differing: 1, bytes: [{ offset: 16, size: 1, old: "00", new: "ff" }], pointers: [{ offset: 0, old: null, new: "f" }] },
  });
  assert.deepStrictEqual(texts(titled(answer, "Bytes that differ")), [["0x10", "1", "00", "ff"]]);
  const pointers = titled(answer, "Pointers that point elsewhere");
  assert.deepStrictEqual(texts(pointers), [["0x0", "(no pointer)", "f"]]);
  assert.strictEqual(link(pointers, pointers.rows[0], "Before"), null);
  assert.deepStrictEqual(link(pointers, pointers.rows[0], "After"), { name: "f", base: false });
  const refers = titled(answer, "What its code refers to");
  assert.deepStrictEqual(link(refers, refers.rows[0], "Before"), { name: "f_old", base: true });
  assert.strictEqual(link(refers, refers.rows[0], "After"), null, "no symbol's name");
  assert.ok(answer.notes.some((n) => /refers to 2 places/.test(n)) && answer.notes.some((n) => /1 differ/.test(n)), answer.notes.join(" "));
  assert.ok(texts(titled(answer, "Before and after")).some((r) => r[1] === "Size" && r[2] === "0 bytes in the file, 8 in memory"));
});

const formats = ["exe", "elf", "macho", "wasm"];
const shop = (format) => data("four-formats", `shop.${format}`);
/** What a link's question is answered with. */
const followed = (file, link) => shown(h.asked(file, link).args);

test("one symbol: what is known of it, each part of that leading on", () => {
  for (const format of formats) {
    const file = shop(format);
    const answer = followed(file, { about: "run" });
    const known = titled(answer, "What is known");
    const fact = (what) => known.rows.find((r) => r.what === what);
    assert.strictEqual(fact("Name").value, "run(int)", format);
    assert.match(fact("Address").value, /^0x/);
    const section = fact("Section");
    assert.deepStrictEqual(section.link, { part: section.value, kind: "section" });
    // The object it is from: what it holds has the symbol, whose size agrees.
    const object = followed(file, fact("Object").link);
    const mine = titled(object, "Symbols").rows.find((r) => r.name === "run(int)");
    assert.strictEqual(`${mine.vm} bytes`, fact("Size").value, format);
    assert.strictEqual(mine.address, fact("Address").value, format);
    // What is inlined into it, and each of that one's copies.
    const inlined = titled(answer, "Inlined into it");
    const clamp = inlined.rows.find((r) => r.name === "shop::clamp");
    const copies = followed(file, link(inlined, clamp, "Function"));
    const each = titled(copies, "Each copy");
    assert.strictEqual(each.rows.length, copies.summary[0].value, format);
    assert.strictEqual(each.rows.filter((r) => r.function === "run(int)").reduce((n, r) => n + r.size, 0), clamp.size, format);
  }
});

test("why a name is no symbol's, and what it could be", () => {
  for (const format of formats) {
    const several = followed(shop(format), { about: "largest" });
    assert.match(several.notes[0], /^Not one symbol's name/, format);
    const which = titled(several, "Which it could be");
    assert.strictEqual(which.rows.length, 2);
    assert.deepStrictEqual(link(which, which.rows[0], "Name"), { about: which.rows[0].name });
    const type = followed(shop(format), { about: "Order" });
    const known = titled(type, "What is known");
    assert.deepStrictEqual(link(known, known.rows[0], "Value"), { type: "shop::Order" });
    const nothing = followed(shop(format), { about: "nonesuch" });
    assert.deepStrictEqual(nothing.tables, [], format);
    assert.ok(nothing.notes.some((n) => /^Not known: /.test(n)), format);
  }
});

test("a section, and the objects it is made of", () => {
  for (const [format, name] of [["exe", ".text"], ["elf", ".text"], ["macho", "__TEXT,__text"], ["wasm", "Code"]]) {
    const answer = followed(shop(format), { part: name, kind: "section" });
    const objects = titled(answer, "Objects");
    assert.strictEqual(objects.rows.length, 2, format);
    const object = followed(shop(format), link(objects, objects.rows[0], "Name"));
    assert.strictEqual(titled(object, "Built with").rows.length, 1, format);
    assert.ok(titled(object, "Sections it is in").rows.some((s) => s.name === name), format);
    assert.ok(object.summary.every((s) => s.value !== undefined && !/NaN/.test(String(s.value))));
  }
});

test("an object's share of a section, from the page of either", () => {
  for (const [format, name] of [["exe", ".text"], ["elf", ".text"], ["macho", "__TEXT,__text"], ["wasm", "Code"]]) {
    const section = followed(shop(format), { part: name, kind: "section" });
    const objects = titled(section, "Objects");
    const row = objects.rows[0];
    const question = link(objects, row, "Its share");
    assert.deepStrictEqual(question, { part: row.name, kind: "object", within: name, withinKind: "section" });
    const object = followed(shop(format), { part: row.name, kind: "object" });
    const places = titled(object, "Sections it is in");
    assert.deepStrictEqual(link(places, places.rows.find((r) => r.name === name), "Its share"), question, format);
    const share = followed(shop(format), question);
    assert.strictEqual(share.summary[1].value, row.vm, format);
    const of = titled(share, "What it is a share of");
    assert.deepStrictEqual(of.rows.map((r) => r.name), [name, row.name]);
    assert.ok(texts(of).every((r) => /%$/.test(r[0])), format);
    assert.ok(titled(share, "Symbols").rows.length < titled(object, "Symbols").rows.length, format);
    assert.ok(!share.tables.some((t) => t.title === "Built with" || t.title === "Sections it is in"));
  }
});

test("a part before and after: what of it differs", () => {
  const between = (format, link) => shown(h.asked(data("four-formats", `shop-v2.${format}`), link, shop(format)).args);
  for (const [format, name] of [["exe", ".text"], ["elf", ".text"], ["macho", "__TEXT,__text"], ["wasm", "Code"]]) {
    const answer = between(format, { part: name, kind: "section" });
    const symbols = answer.tables.find((t) => /^Symbols that differ/.test(t.title));
    const refund = symbols.rows.find((r) => r.name === "shop::refund(int)");
    assert.strictEqual(symbols.mark(refund), "added", format);
    assert.strictEqual(refund.vmBefore, 0);
    assert.deepStrictEqual(link(symbols, refund, "Name"), { about: refund.name, both: true });
    assert.match(answer.summary[1].value, / → .*[(][+]/, format);
    const objects = answer.tables.find((t) => /^Objects that differ/.test(t.title));
    assert.strictEqual(link(objects, objects.rows[0], "Name").both, true, format);
  }
  const share = between("elf", { part: "shop.cpp", kind: "object", within: ".text", withinKind: "section" });
  assert.ok(share.notes.includes("Only what of it is in .text."), share.notes);
  const added = between("exe", { part: "shop-v2-shop.obj", kind: "object" });
  assert.match(added.notes[0], /^Added: /);
  assert.match(added.notes[1], /^In the old build: no object /);
  assert.ok(titled(added, "Built differently").rows.length === 1);
});

test("every inlined function, each leading to its copies", () => {
  const answer = shown(["inlines", "-n", "0", shop("elf")]);
  const all = titled(answer, "Inlined functions");
  assert.strictEqual(all.rows.length, answer.summary[0].value);
  assert.deepStrictEqual(link(all, all.rows[0], "Function"), { inlinee: all.rows[0].name });
});

test("the build changes, and what each would remove", () => {
  for (const format of formats) {
    const answer = followed(shop(format), { changes: true });
    const what = titled(answer, "What they would remove or shrink");
    const all = titled(answer, "Changes").rows;
    assert.strictEqual(what.rows.length, all.reduce((n, r) => n + r.exampleCount, 0), format);
    const unused = what.rows.find((r) => r.name === "shop::describe(int, int)");
    assert.deepStrictEqual(link(what, unused, "Name"), { about: unused.name }, format);
  }
});

test("findings compared: a class's leads to its layout, a template's to its instances", () => {
  const image = (build) => data("sizebench", "bin", `SizeBenchV2.AnalysisEngine.Tests.CppTestCases${build}.dll`);
  const answer = shown(["findings", "-n", "0", image("After"), "--", image("Before")]);
  const first = (title) => link(titled(answer, title), titled(answer, title).rows[0], "Name");
  assert.deepStrictEqual(first("Duplicate data"), { name: "duplicatedPointArray", base: false });
  assert.deepStrictEqual(first("Wasteful virtuals"), { type: "std::exception" });
  assert.deepStrictEqual(first("Template families"), { template: "std::vector<>::_Reallocate", base: true });
  assert.strictEqual(titled(answer, "Duplicate data").rows[0].change, -24);
});

test("findings of packages compared: a table for each kind", () => {
  const apk = (name) => data("android", `${name}.apk`);
  const answer = shown(["findings", "-n", "0", apk("debug"), "--", apk("release")]);
  const stripped = titled(answer, "Native libraries not stripped");
  assert.strictEqual(stripped.rows.length, 3);
  assert.ok(stripped.rows.every((r) => r.change > 0 && r.old === null));
  assert.ok(!answer.tables.some((t) => t.title === "Wasteful virtuals"));
  const same = shown(["findings", "-n", "0", apk("sparse"), "--", apk("compact")]);
  assert.deepStrictEqual([same.tables.length, same.notes.length > 0], [0, true]);
});

test("what a recommendation's examples name", () => {
  const of = (kind, name) => exampleLinks(kind, name).map((p) => p.link || p.text);
  assert.deepStrictEqual(of("identical-data", "a::x = b::y"), [{ about: "a::x" }, " = ", { about: "b::y" }]);
  assert.deepStrictEqual(of("icf", "f(int) (3 copies)"), [{ about: "f(int)" }, " (3 copies)"]);
  assert.deepStrictEqual(of("inlining", "f (4 copies, 318 bytes; 214 as calls and a copy)"), [{ inlinee: "f" }, " (4 copies, 318 bytes; 214 as calls and a copy)"]);
  assert.deepStrictEqual(of("inlining", "<inlinee 0x80000007> (4 copies, 8 bytes)"), ["<inlinee 0x80000007>", " (4 copies, 8 bytes)"]);
  assert.deepStrictEqual(of("gc", "[pdata] f()"), ["[pdata] f()"]);
  assert.deepStrictEqual(of("strip", ".debug_info"), [".debug_info"]);
});

test("a link's question, of what it can be asked of", () => {
  assert.strictEqual(h.asked("a", { part: ".text", kind: "constructor" }), null);
  assert.strictEqual(h.asked("a", { about: 5 }), null);
  assert.strictEqual(h.asked("a", {}), null);
  assert.strictEqual(h.asked("a", { layoutOf: "T" }), null, "nothing to compare with");
  assert.deepStrictEqual(h.asked("a", { part: "x", kind: "object", within: ".text", withinKind: "constructor" }).args, ["part", "-n", "0", "--kind", "object", "--in", ".text", "a", "x"]);
  assert.strictEqual(h.shapeOf(["part", "a", "x", "--", "b"]), "partDiff");
  assert.ok(h.follows(["about", "-n", "0", "a", "f"], ["part", "-n", "0", "a", "x.obj"]));
  assert.ok(!h.follows(["about", "-n", "0", "a", "f"], ["generics", "a"]));
});

const shops = ["shop-x86_64-windows.exe", "shop-x86_64-linux", "shop-wasm.wasm", "shop-arm64-macos"];

test("Rust's generic functions, with every copy", () => {
  for (const f of shops) {
    const answer = shown(["generics", "-n", "0", data("rust", f)]);
    const functions = titled(answer, "Generic functions");
    const copies = titled(answer, "Copies");
    assert.ok(functions.rows.length >= 3, f);
    for (const g of functions.rows) {
      const mine = copies.rows.filter((c) => c.function === g.name && c.crate === g.crate);
      assert.strictEqual(mine.length, g.copyCount, `${f}: ${g.name}`);
      assert.strictEqual(mine.reduce((n, c) => n + c.size, 0), g.size, `${f}: ${g.name}`);
    }
    assert.ok(titled(answer, "Crates that caused them").rows.some((c) => c.crate === "shop"), f);
  }
  const windows = titled(shown(["generics", "-n", "0", data("rust", shops[0])]), "Generic functions");
  assert.deepStrictEqual(texts(windows)[1], ["235", "2", "2", "0", "224", "money::largest<_>", "money 0.2.0", "pricing (1 copy, 224 bytes); shop (1 copy, 11 bytes)"]);
  assert.deepStrictEqual(link(windows, windows.rows[1], "Function"), { filter: "money::largest<_>" });
});

test("what Rust's panics cost", () => {
  for (const f of shops) {
    const answer = shown(["panics", "-n", "0", data("rust", f)]);
    const [size] = answer.summary;
    const parts = titled(answer, "What is there only for panics");
    assert.strictEqual(parts.rows.reduce((n, r) => n + r.size, 0), size.value, f);
    const callers = titled(answer, "Functions that can panic");
    assert.ok(callers.rows.length > 0 && callers.rows.every((r) => link(callers, r, "Function").name === r.name), f);
    assert.ok(titled(answer, "By crate").rows.some((c) => c.crate === "shop" && c.callCount > 0), f);
    assert.ok(titled(answer, "Functions only panics need").rows.length > 0, f);
  }
});

test("Rust's futures, and what each holds over its waits", () => {
  for (const f of shops.slice(0, 3)) {
    const answer = shown(["futures", "-n", "0", data("rust", f)]);
    const all = titled(answer, "Futures");
    const checkout = all.rows.find((r) => /^shop::checkout::\{async_fn_env#0\}$/.test(r.name));
    assert.ok(checkout && checkout.waits === 2, f);
    assert.deepStrictEqual(link(all, checkout, "Future"), { type: checkout.name });
    const held = titled(answer, "What each holds");
    const awaited = held.rows.find((r) => r.future === checkout.name && r.state === "wait 0" && r.name === "__awaitee");
    assert.strictEqual(awaited.type, "shop::fetch::{async_fn_env#0}", f);
    assert.deepStrictEqual(link(held, awaited, "Type"), { type: awaited.type });
    const plain = held.rows.find((r) => r.name === "items");
    assert.strictEqual(link(held, plain, "Type"), null);
    assert.ok(held.rows.every((r) => !/end/.test(r.state)), "not what it leaves behind");
  }
});

test("a program without Rust: said so", () => {
  for (const command of ["generics", "panics", "futures"]) {
    const answer = shown([command, "-n", "0", data("xref", "xref-x64.exe")]);
    assert.match(answer.notes[0], /no Rust/, command);
  }
});

test("a .NET assembly: what the runtime decides isn't known, and why each table is empty", () => {
  const image = data("clr", "Sample.dll");
  for (const [args, why] of [
    [["types", "--templates", "-n", "0", image], "instantiated as a .NET assembly runs"],
    [["inlines", "-n", "0", image], "nothing is inlined in IL"],
    [["recommend", "-n", "0", image], "no linker drops or folds"],
    [["generics", "-n", "0", image], "a .NET assembly"],
    [["panics", "-n", "0", image], "no Rust"],
    [["futures", "-n", "0", image], "no Rust"],
  ]) {
    assert.match(shown(args).notes.join(" "), new RegExp(why), args[0]);
  }
  const layout = shown(["types", "--layout", "Sample.Circle", image, "--", image]);
  assert.deepStrictEqual(layout.summary.map((s) => s.value), ["unknown", "unknown"]);
  assert.ok(texts(titled(layout, "Its parts")).some((r) => r.includes("?") && r.includes("radius")));
  const changed = shown(["types", "-n", "0", image, "--", data("clr", "Hello.exe")]);
  assert.ok(titled(changed, "Added").rows.some((r) => r.name === "Sample.Circle" && r.size === null));
});

test("the type that has a layout, of an array's or a const one's", () => {
  const part = (type, expand = 1) => ({ type, expand });
  assert.strictEqual(laidOut(part("ns::T")), "ns::T");
  assert.strictEqual(laidOut(part("const ns::T[3][4]")), "ns::T");
  assert.strictEqual(laidOut(part("[[ns::T; 4]; 2]")), "ns::T");
  assert.strictEqual(laidOut(part("int", null)), null);
  assert.strictEqual(laidOut(null), null);
});

for (const [name, f] of tests) {
  f();
  console.log("ok   " + name);
}
console.log("all passed");
