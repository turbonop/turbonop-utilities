// What a report is asked for (lib/report.js), its panel's own parts
// (media/report-options.js), and the page's side of the extension's part
// of it: `node test/report.test.js <hexcavator.exe>`. (The page in the
// extension: pages.test.js; drawn: harness.py.)
"use strict";

const assert = require("assert");
const path = require("path");
const { spawnSync } = require("child_process");
const reports = require("../lib/report.js");
const { withLevel, withoutLevel, movedLevel, rewritten, sourceLabel } = require("../media/report-options.js");
const { layoutNested, rowValue, signedValue, domainOf } = require("../media/treemap.js");

const exe = process.argv[2];
const testdata = path.join(__dirname, "..", "..", "..", "..", "testdata");
const tests = [];
const test = (name, f) => tests.push([name, f]);

const run = (args) => {
  const r = spawnSync(path.resolve(exe), args, { encoding: "utf8", maxBuffer: 1 << 28 });
  assert.strictEqual(r.status, 0, `${args.join(" ")}: ${r.stderr}`);
  return r.stdout;
};
const json = (args) => JSON.parse(run(args));

/** Rules of awkward characters: a configuration's strings hold them all. */
const kind = { name: "kind of \"it\"", base: "sections", rewrites: [{ pattern: "^\\.(debug|sym).*$", replacement: "names \"\\1\" \\\\ é" }, { pattern: "^\t|[\\n]", replacement: "" }] };

test("the usual sources are asked for at once, others by name, a filter of the levels alone", () => {
  const what = { file: "a.exe" };
  assert.deepStrictEqual(reports.tableArgs(what, { sources: ["libraries", "symbols"] }), ["size", "--table", "a.exe"]);
  assert.deepStrictEqual(reports.tableArgs(what, { sources: ["crates", "symbols"] }), ["size", "--table", "-d", "crates,symbols", "a.exe"]);
  assert.deepStrictEqual(reports.tableArgs(what, { sources: ["symbols"], filter: "-x" }), ["size", "--table", "-d", "symbols", "--source-filter=-x", "a.exe"]);
  assert.deepStrictEqual(reports.tableArgs(what, { sources: ["symbols"], stripped: true }), ["size", "--table", "--stripped", "a.exe"]);
  assert.deepStrictEqual(reports.tableArgs(what, { sources: ["symbols"], constantsByUse: true }), ["size", "--table", "--constants-by-use", "a.exe"]);
});

test("every file, and what is given for each", () => {
  const what = reports.report({ file: "a", base: "b", more: ["c", 1, ""], moreBases: ["d"], given: { map: "a.map", "base-debug": "b.pdb", rm: "x" }, args: ["x"] });
  assert.deepStrictEqual(what, { file: "a", base: "b", more: ["c"], moreBases: ["d"], given: { map: "a.map", "base-debug": "b.pdb" } });
  assert.deepStrictEqual(reports.reportArgs(what, { sources: ["symbols"] }, "--csv"), ["size", "-d", "symbols", "-n", "0", "--csv", "--map=a.map", "--base-debug=b.pdb", "a", "c", "--", "b", "d"]);
  // (The names are the first build's; without a base, there is nothing of it.)
  assert.deepStrictEqual(reports.namesArgs(what), ["size", "--mangled", "--map=a.map", "a", "c"]);
  assert.deepStrictEqual(reports.report({ file: "a", moreBases: ["d"], more: "x", given: null }), { file: "a" });
});

test("levels: added before the symbols, moved, and never none", () => {
  assert.deepStrictEqual(withLevel(["sections", "symbols"], "crates"), ["sections", "crates", "symbols"]);
  assert.deepStrictEqual(withLevel(["symbols", "sections"], "crates"), ["symbols", "sections", "crates"]);
  assert.deepStrictEqual(withoutLevel(["crates"], "crates"), ["symbols"]);
  const levels = ["a", "b", "c"];
  assert.deepStrictEqual(movedLevel(levels, "a", "c"), ["b", "c", "a"]);
  assert.deepStrictEqual(movedLevel(levels, "c", "a"), ["c", "a", "b"]);
  assert.deepStrictEqual(movedLevel(levels, "b", -1), ["b", "a", "c"]);
  for (const [name, to] of [["a", -1], ["c", 1], ["x", "a"], ["", "b"], ["b", "b"]]) {
    assert.strictEqual(movedLevel(levels, name, to), levels);
  }
  assert.strictEqual(sourceLabel("constructor"), "constructor");
  const list = { sources: [{ name: "symbols" }, { name: "crates" }], custom: [{ name: "mine" }] };
  assert.deepStrictEqual(reports.known(["mine", "crates", "gone", "mine"], list), ["mine", "crates"]);
  assert.deepStrictEqual(reports.known(["gone"], list), ["symbols"]);
  assert.deepStrictEqual(reports.known(null, list), ["symbols"]);
});

test("what was kept is read back; what isn't a source isn't", () => {
  assert.deepStrictEqual(reports.kept(undefined), { config: null, own: [] });
  assert.deepStrictEqual(reports.kept({ config: "x", own: [kind, null, { name: "a" }, { name: "a", base: "symbols", rewrites: [{ pattern: 1 }] }] }), { config: "x", own: [kind] });
});

test("the larger of two sizes, a change's sign kept", () => {
  const row = { file: 5, vm: -9 };
  assert.deepStrictEqual([rowValue(row, "both"), signedValue(row, "both"), domainOf(row, "both"), signedValue(row, "file")], [9, -9, "vm", 5]);
});

test("a treemap nests as deep as its levels", () => {
  const nest = (d) => ({ name: `l${d}`, file: 100, vm: 0, ...(d < 6 ? { children: [nest(d + 1)] } : {}) });
  const boxes = layoutNested(nest(0), { x: 0, y: 0, w: 1000, h: 800 }, "file", { levels: 6 });
  assert.deepStrictEqual(boxes.map((b) => b.depth), [0, 1, 2, 3, 4, 5]);
  assert.strictEqual(boxes[5].path.length, 6);
});

if (exe) {
  const elf = path.join(testdata, "four-formats", "shop.elf");
  const other = path.join(testdata, "four-formats", "shop-v2.elf");

  test("a configuration's text says what was defined, whatever is in it", () => {
    const list = json(reports.listArgs({ config: null, own: [kind] }));
    assert.deepStrictEqual(list.custom, [kind]);
    assert.ok(list.sources.some((s) => s.name === "sections" && s.description));
  });

  test("a table by one's own source is the report by it, on every format", () => {
    for (const f of ["shop.exe", "shop.elf", "shop.macho", "shop.wasm"]) {
      const file = path.join(testdata, "four-formats", f);
      const view = { sources: [kind.name, "symbols", "sections"], custom: [kind], filter: "s" };
      for (const what of [{ file }, { file, more: [other] }, { file, base: other, moreBases: [file] }]) {
        const t = json(reports.tableArgs(what, view));
        const r = json(reports.reportArgs(what, view, "--json"));
        assert.deepStrictEqual(t.columns, view.sources);
        assert.deepStrictEqual([t.file, t.vm], [r.total.file, r.total.vm], f);
        assert.deepStrictEqual(t.filtered, { file: r.filtered.file, vm: r.filtered.vm }, f);
      }
      assert.ok(json(reports.namesArgs({ file })).names);
    }
  });

  test("what rules do: each name once, the rewritten first", () => {
    const shown = rewritten(json(reports.previewArgs({ file: elf, base: other }, kind)));
    assert.ok(shown.changed > 1 && shown.changed < shown.all.length);
    assert.deepStrictEqual(new Set(shown.all.map((p) => p.from)).size, shown.all.length);
    assert.ok(shown.all.slice(0, shown.changed).every((p) => p.to === 'names "debug" \\ é' || p.to === 'names "sym" \\ é'), JSON.stringify(shown.all[0]));
    assert.ok(shown.all.slice(shown.changed).every((p) => p.from === p.to));
    assert.strictEqual(shown.labels, new Set(shown.all.map((p) => p.to)).size);
  });

  test("where the symbols are, by the names the levels give them", () => {
    const at = (sources) => json(reports.addressesArgs({ file: elf, base: other, more: [other] }, sources)).names;
    const shown = at(["sections", "symbols"]);
    const raw = at(["rawsymbols"]);
    const total = shown.find((n) => n.name === "shop::total()");
    assert.strictEqual(raw.find((n) => n.addresses[0] === total.addresses[0]).name, "_ZN4shop5totalERKNS_5OrderE");
    assert.deepStrictEqual(at(["crates"]), shown);
  });

  test("the command line copied names the file, if that says no more than the page", () => {
    const view = { sources: ["kind", "symbols"], custom: [{ ...kind, name: "kind" }], config: "r.bloaty", asks: { sourceFilter: null, baseFilenames: [] } };
    assert.deepStrictEqual(reports.commandArgs({ file: "a" }, view), ["size", "-d", "kind,symbols", "-n", "0", "--config=r.bloaty", "a"]);
    assert.match(reports.commandArgs({ file: "a" }, { ...view, asks: { sourceFilter: "x", baseFilenames: [] } })[5], /^--config-text=/);
    assert.match(reports.commandArgs({ file: "a" }, { ...view, asks: { sourceFilter: null, baseFilenames: ["b"] } })[5], /^--config-text=/);
    assert.match(reports.commandArgs({ file: "a" }, { ...view, custom: [{ ...view.custom[0], own: true }] })[5], /^--config-text=/);
    assert.deepStrictEqual(reports.commandArgs({ file: "a" }, { ...view, sources: ["symbols"] }), ["size", "-d", "symbols", "-n", "0", "a"]);
  });
}

for (const [name, f] of tests) {
  f();
  console.log("ok   " + name);
}
console.log("all passed");
