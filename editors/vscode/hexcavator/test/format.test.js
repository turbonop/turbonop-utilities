// Tests for media/format.js: `node test/format.test.js`.
"use strict";

const assert = require("assert");
const { baseName, formatSize, plural, csvText } = require("../media/format.js");

assert.strictEqual(baseName("C:\\build\\app.exe"), "app.exe");
assert.strictEqual(baseName("/usr/lib/libc.so.6"), "libc.so.6");
assert.strictEqual(baseName("app.exe"), "app.exe");
assert.strictEqual(baseName("odd\nfolder/app"), "app");
assert.strictEqual(baseName(undefined), "");

assert.strictEqual(formatSize(0), "0 B");
assert.strictEqual(formatSize(1023), "1023 B");
assert.strictEqual(formatSize(1536), "1.50 KiB");
assert.strictEqual(formatSize(10.5 * 1024), "10.5 KiB");
assert.strictEqual(formatSize(105 * 1024 * 1024), "105 MiB");
assert.strictEqual(formatSize(-2048), "-2.00 KiB");
assert.strictEqual(formatSize(3 * 2 ** 40), "3.00 TiB");

assert.strictEqual(plural(1, "row"), "1 row");
assert.strictEqual(plural(0, "row"), "0 rows");
assert.strictEqual(plural(2, "copy", "copies"), "2 copies");
assert.strictEqual(plural(1234, "row"), `${(1234).toLocaleString()} rows`);

assert.strictEqual(csvText([["Name", "Size"], ["f(int, int)", "12"], ['operator""_s', "3"]]), 'Name,Size\n"f(int, int)",12\n"operator""""_s",3\n');

console.log("format: ok");
