// What the table page makes of the answers with tables of their own
// (media/shapes.js), of hexcavator's own answers: `node test/shapes.test.js
// <hexcavator>`.
"use strict";

const assert = require("assert");
const path = require("path");
const { execFileSync } = require("child_process");
Object.assign(globalThis, require("../media/format.js")); // (A page loads it first.)
const { SHAPES, laidOut } = require("../media/shapes.js");
const { cellText } = require("../media/table.js");
const h = require("../lib/hexcavator.js");

const testdata = path.join(__dirname, "..", "..", "..", "..", "testdata");
const data = (...parts) => path.join(testdata, ...parts);
const exe = process.argv[2] || h.hexcPath("");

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

test("the commands with tables of their own", () => {
  assert.strictEqual(h.shapeOf(["types", "-n", "0", "a", "--", "b"]), "typesDiff");
  assert.strictEqual(h.shapeOf(["types", "-layout", "T", "a", "--", "b"]), "layoutDiff");
  assert.strictEqual(h.shapeOf(["types", "-templates", "-n", "0", "a"]), "templates");
  assert.deepStrictEqual(["generics", "panics", "futures"].map((c) => h.shapeOf([c, "-n", "0", "a"])), ["generics", "panics", "futures"]);
  assert.strictEqual(h.shapeOf(["about", "a", "f", "--", "b"]), "aboutDiff");
  assert.strictEqual(h.shapeOf(["about", "a", "--"]), undefined, "a symbol of that name");
  for (const plain of [["types", "-n", "0", "a"], ["refs", "a"], ["types", "-refs", "T", "a"], ["findings", "-n", "0", "a", "--", "b"]]) {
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
    const answer = shown(["types", "-layout", "layouts::Everything", file, "--", base]);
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
  assert.match(shown(["types", "-layout", "layouts::New", file, "--", base]).notes[0], /^Added/);
  assert.match(shown(["types", "-layout", "layouts::Old", file, "--", base]).notes[0], /^Removed/);
  assert.match(shown(["types", "-layout", "layouts::Same", file, "--", base]).notes[0], /same in both/);
});

test("a Rust enum's variants, with their members", () => {
  const [a, b] = ["enums-x86_64-linux", "enums-wasm.wasm"].map((f) => data("rust", f));
  const parts = titled(shown(["types", "-layout", "enums::Shape", a, "--", b]), "Its parts");
  assert.deepStrictEqual(parts.columns.map((c) => c.label).slice(4, 6), ["Variant", "Part"]);
  const rows = texts(parts);
  assert.ok(rows.some((r) => r[4] === "Circle" && r[5] === "[variant]" && r[6] === "discriminant 1"), JSON.stringify(rows));
  assert.ok(rows.some((r) => r[4] === "Rectangle" && r[5] === "width" && r[1] === "4"), JSON.stringify(rows));
});

test("templates, and every instance of each", () => {
  for (const format of ["x86_64-windows.dll", "x86_64-linux", "x86_64-linux-folded", "arm64-macos.dylib", "wasm.wasm"]) {
    const args = ["types", "-templates", "-n", "0", data("generics", "generics-" + format)];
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
  const windows = shown(["types", "-templates", "-n", "0", data("generics", "generics-x86_64-windows.dll")]);
  assert.deepStrictEqual(texts(titled(windows, "Templates")), [
    ["100", "201", "4", "4", "2", "33%", "generics::fill<>"],
    ["0", "24", "2", "2", "2", "83%", "generics::weigh<>"],
  ]);
  assert.deepStrictEqual(texts(titled(windows, "Instances"))[0].slice(0, 5), ["50", "generics::fill<char>(char32_t[16]*, char32_t*)", "1", "0x1000", "identical to 2 others"]);
  const folded = titled(shown(["types", "-templates", "-n", "0", data("generics", "generics-x86_64-linux-folded")]), "Instances");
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
  const side = { name: "g", kind: "data", rva: "0x10", address: "0x10", file: 0, vm: 8, placement: { section: ".data" }, source: null, foldedInto: null, copies: 2 };
  const answer = SHAPES.aboutDiff({
    name: "g",
    state: "changed",
    differences: ["data"],
    before: side,
    after: side,
    code: { sameInstructions: true, references: [{ before: "f_old", after: "[section .text]" }], unnamed: 2, listing: null },
    data: { compared: 8, differing: 1, bytes: [{ offset: 16, size: 1, before: "00", after: "ff" }], pointers: [{ offset: 0, before: null, after: "f" }] },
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

const shops = ["shop-x86_64-windows.exe", "shop-x86_64-linux", "shop-wasm.wasm", "shop-arm64-macos"];

test("Rust's generic functions, with every copy", () => {
  for (const f of shops) {
    const answer = shown(["generics", "-n", "0", data("rust", f)]);
    const functions = titled(answer, "Generic functions");
    const copies = titled(answer, "Copies");
    assert.ok(functions.rows.length >= 3, f);
    for (const g of functions.rows) {
      const mine = copies.rows.filter((c) => c.function === g.name && c.crate === g.crate);
      assert.strictEqual(mine.length, g.copies, `${f}: ${g.name}`);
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
    assert.ok(titled(answer, "By crate").rows.some((c) => c.crate === "shop" && c.calls > 0), f);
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
