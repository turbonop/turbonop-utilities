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

if (typeof module !== "undefined") {
  module.exports = { baseName, formatSize, plural, csvText };
}
