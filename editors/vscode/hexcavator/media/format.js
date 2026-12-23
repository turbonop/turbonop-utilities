// Sizes, counts, paths, and tables as text, the same on every page (and in
// lib/hexcavator.js). Plain functions with no DOM access, so they run (and
// are tested) outside a browser too.
"use strict";

/** The last part of a path (either separator). */
function baseName(file) {
  return String(file || "").split(/[\\/]/).pop();
}

/** A size as bloaty prints it: 1024-based units, about three digits. */
function formatSize(n) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = Math.abs(n);
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u++;
  }
  const digits = u === 0 || v >= 100 ? 0 : v >= 10 ? 1 : 2;
  return (n < 0 ? "-" : "") + v.toFixed(digits) + " " + units[u];
}

/** How many, of what: "1 row", "1,234 rows". `many`: its plural, if it isn't `one` and an s. */
function plural(n, one, many) {
  return `${n.toLocaleString()} ${n === 1 ? one : many || one + "s"}`;
}

/** Rows of text (the headings' first) as CSV. */
function csvText(rows) {
  const quoted = (s) => (/[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s);
  return rows.map((r) => r.map(quoted).join(",") + "\n").join("");
}

/** How a recommendation's examples name what they are of, by its kind; the rest name no symbol. */
const EXAMPLES = {
  // A symbol's name, as it is.
  "function-sections": /^(.+)$/s,
  "data-sections": /^(.+)$/s,
  gc: /^(.+)$/s,
  noexcept: /^(.+)$/s,
  "vague-linkage": /^(.+)$/s,
  bsymbolic: /^(.+)$/s,
  visibility: /^(.+)$/s,
  // The first of several folded together: "f (3 copies)".
  icf: /^(.+)( \(\d+ copies\))$/s,
  // An inlined function: "f (4 copies, 318 bytes; ...)".
  inlining: /^(.+)( \(\d+ copies, .*\))$/s,
};

/**
 * What a recommendation's (hexcavator recommend) example is made of: parts
 * of its text, each with where it leads (as lib/hexcavator.js's asked takes
 * it), if it names something.
 */
function exampleLinks(kind, name) {
  const symbol = (text) => (/^[[<(]/.test(text) ? { text } : { text, link: { about: text } });
  if (kind === "identical-data") {
    // (Several of the same bytes: "a = b".)
    return name.split(" = ").flatMap((text, i) => (i ? [{ text: " = " }, symbol(text)] : [symbol(text)]));
  }
  const m = Object.prototype.hasOwnProperty.call(EXAMPLES, kind) && EXAMPLES[kind].exec(name);
  if (!m) {
    return [{ text: name }];
  }
  const is = kind === "inlining" && !/^</.test(m[1]) ? { text: m[1], link: { inlinee: m[1] } } : symbol(m[1]);
  return m[2] ? [is, { text: m[2] }] : [is];
}

if (typeof module !== "undefined") {
  module.exports = { baseName, formatSize, plural, csvText, exampleLinks };
}
