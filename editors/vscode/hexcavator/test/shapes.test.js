// What the table page makes of the answers with tables of their own
// (media/shapes.js), of hexcavator's own answers: `node test/shapes.test.js
// <hexcavator>`.
"use strict";

const assert = require("assert");
const path = require("path");
const { execFileSync } = require("child_process");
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
