// Tests for list.js's arithmetic: `node test/list.test.js`.
"use strict";

const assert = require("assert");
const path = require("path");
const { TALLEST, Extent, PagedRows, ranges, scan, sorted, gradually } = require(path.join(__dirname, "..", "media", "list.js"));

const all = (steps) => {
  for (;;) {
    const r = steps.next();
    if (r.done) {
      return r.value;
    }
  }
};

// Where the rows are. Lists short enough are as tall as their rows.
let e = new Extent(1000, 22, 600);
assert.strictEqual(e.real, 22000);
assert.deepStrictEqual(e.window(2200, e.toRows(2200), 0), { first: 100, last: 128, before: 2200, after: 22000 - 128 * 22 });
// Taller, no taller than a browser allows; each end is reached, and every
// view between is filled by the rows whose place it is.
for (const [count, row, view] of [
  [1000000, 22, 600],
  [100000000, 22, 1200],
  [363637, 22, 600],
  [1000000, 23.4, 37],
]) {
  e = new Extent(count, row, view);
  assert.ok(e.real <= TALLEST && e.scaled === count * row > TALLEST);
  assert.strictEqual(e.toRows(0), 0);
  assert.ok(Math.abs(e.toRows(e.real - view) - (count * row - view)) < 1e-3, "the last rows, at the end");
  for (let k = 0; k <= 5000; k++) {
    // (More of them near the ends.)
    const part = k < 1000 ? k * 1e-5 : k > 4000 ? 1 - (5000 - k) * 1e-5 : k / 5000;
    const y = part * (e.real - view);
    const v = e.toRows(y);
    assert.ok(Math.abs(e.toReal(v) - y) < 1e-3, "there and back");
    const w = e.window(y, v, 20);
    assert.ok(w.before >= 0 && w.after >= 0 && w.first >= 0 && w.last <= count);
    assert.ok(Math.abs(w.before + (w.last - w.first) * row + w.after - e.real) < 1e-3, "as tall as it says");
    // Row `first` is drawn where the view expects it, and rows cover it.
    assert.ok(Math.abs(w.before - y - (w.first * row - v)) < 1e-3);
    assert.ok(w.before <= y + 1e-3 && w.before + (w.last - w.first) * row >= y + view - 1e-3, `the view filled: ${count} at ${y}`);
    assert.ok(w.last - w.first <= view / row + 43);
  }
}
// Scrolled before and past it (a list among others): its first and last rows.
e = new Extent(1000000, 22, 600);
assert.strictEqual(e.window(-300, e.toRows(-300), 5).first, 0);
assert.strictEqual(e.window(e.real - 100, e.toRows(e.real - 100), 5).last, 1000000);
assert.strictEqual(new Extent(0, 22, 600).window(0, 0, 20).last, 0);

// Selections.
let s = ranges.add([], 5, 2);
assert.deepStrictEqual(s, [[2, 5]]);
s = ranges.add(s, 6, 6);
s = ranges.add(s, 9, 10);
assert.deepStrictEqual(s, [[2, 6], [9, 10]]);
assert.strictEqual(ranges.size(s), 7);
s = ranges.remove(s, 4);
assert.deepStrictEqual(s, [[2, 3], [5, 6], [9, 10]]);
assert.ok(ranges.has(s, 5) && !ranges.has(s, 4));
assert.deepStrictEqual(ranges.remove(ranges.remove(s, 2), 3), [[5, 6], [9, 10]]);

// Sorting in steps is a stable sort, whatever the size.
let seed = 7;
const random = () => (seed = (seed * 48271) % 2147483647);
for (const n of [0, 1, 2, 2047, 2048, 2049, 4097, 30000]) {
  const keys = Array.from({ length: n }, () => random() % 1000);
  const compare = (a, b) => keys[a] - keys[b];
  const order = keys.map((_, i) => i);
  assert.deepStrictEqual(all(sorted(order.slice(), compare)), order.slice().sort(compare), `${n} sorted`);
}
assert.deepStrictEqual(all(scan(5000, (i) => i % 2500 === 0)), [0, 2500]);
assert.deepStrictEqual(all(scan(3, (i) => i > 5, [4, 9, 6])), [9, 6]);

// Work done little by little: a short one at once, a stopped one never.
let result = null;
gradually(scan(10, () => true), (r) => (result = r.length));
assert.strictEqual(result, 10);
function* forever() {
  for (;;) {
    yield;
  }
}
const stop = gradually(forever(), () => assert.fail("it never ends"), 1);
stop();

// Rows asked for as they are looked at: each page once.
const asked = [];
const pages = new PagedRows((m) => asked.push(m));
const answer = (m, count) => ({ generation: m.generation, from: m.from, count, rows: Array.from({ length: Math.max(0, Math.min(m.n, count - m.from)) }, (_, k) => m.from + k) });
pages.need(0, 1);
pages.need(0, 30);
assert.deepStrictEqual(asked.map((m) => [m.from, m.n]), [[0, 200]]);
assert.strictEqual(pages.count, null);
// (What waits for them all, before it is known how many.)
let whole = 0;
pages.every(() => whole++);
assert.strictEqual(asked.length, 1);
let drawn = 0;
assert.ok(pages.came(answer(asked[0], 50000), () => drawn++));
assert.deepStrictEqual([pages.count, pages.get(199), pages.get(200), drawn], [50000, 199, undefined, 1]);
for (let k = 1; k < asked.length; k++) {
  pages.came(answer(asked[k], 50000));
}
assert.deepStrictEqual(asked.map((m) => m.from), [0, 200, 20200, 40200]);
assert.strictEqual(whole, 1);
assert.strictEqual(pages.get(49999), 49999);
pages.every(() => whole++);
assert.strictEqual(whole, 2);
// Another filter: the old one's answers are not its rows; a view between
// two pages needs both.
asked.length = 0;
pages.restart();
pages.need(390, 410);
assert.deepStrictEqual(asked.map((m) => m.from), [200, 400]);
assert.ok(!pages.came({ ...answer(asked[0], 9), generation: asked[0].generation - 1 }));
assert.strictEqual(pages.count, null);
// One that gives nothing new ends the wait.
pages.every(() => whole++);
pages.came({ ...answer(asked[1], 500) });
assert.deepStrictEqual([whole, asked[2].from], [2, 0]);
pages.came({ generation: pages.generation, from: 0, count: 500, rows: [] });
assert.strictEqual(whole, 3);

console.log("all passed");
