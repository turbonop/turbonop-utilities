// What a report is asked for (hexcavator size), as plain data: the data
// sources it is grouped by, those of one's own (Bloaty's custom data
// sources), a source filter, and the files it is of; and the command lines
// that ask for it. No `vscode` dependency, so it is tested under Node.
//
// A report is of `what`: { file, base, more, moreBases, given }: more files
// (and more base files) are summed with the first, and `given` has the debug
// information and maps picked for them, by GIVEN's names. How it is shown is
// its `view`: { sources, filter, stripped, constantsByUse,
// custom, config }: `sources` the
// levels, in order; `custom` the custom sources there are (as hexcavator size
// --list-sources --json gives them); `config` the file some are from.
"use strict";

/** The sources of the table hexcavator gives unless asked for others: regrouped by any of them, it needn't be asked again. */
const USUAL = ["sections", "groups", "compileunits", "libraries", "symbols"];

/** What a report's levels are unless they are chosen. */
const PLAIN = ["symbols"];

/** What may be given for a report's files, by the option that gives it. */
const GIVEN = {
  debug: "Debug information (a PDB, or a file with DWARF)",
  map: "Linker's map",
  "debug-file": "Separate DWARF file, or source map",
  "base-debug": "The base's debug information (a PDB, or a file with DWARF)",
  "base-map": "The base's linker's map",
  "base-debug-file": "The base's separate DWARF file, or source map",
};

const isText = (s) => typeof s === "string";
const isName = (s) => isText(s) && s !== "";

/** `text` as a string of a configuration file (protobuf's text format). */
function configString(text) {
  const escapes = { "\n": "\\n", "\r": "\\r", "\t": "\\t", '"': '\\"', "\\": "\\\\" };
  return `"${String(text).replace(/[\n\r\t"\\]/g, (c) => escapes[c])}"`;
}

/** Custom sources as a configuration file defines them. */
function configText(custom) {
  return custom
    .map((s) => {
      const rules = s.rewrites.map((r) => `  rewrite: {\n    pattern: ${configString(r.pattern)}\n    replacement: ${configString(r.replacement)}\n  }\n`);
      return `custom_data_source: {\n  name: ${configString(s.name)}\n  base_data_source: ${configString(s.base)}\n${rules.join("")}}\n`;
    })
    .join("");
}

/** A custom source as it was kept, or a page gave it; null if it isn't one. */
function customSource(s) {
  if (!s || !isText(s.name) || !isName(s.base) || !Array.isArray(s.rewrites) || !s.rewrites.every((r) => r && isText(r.pattern) && isText(r.replacement))) {
    return null;
  }
  return { name: s.name, base: s.base, rewrites: s.rewrites.map(({ pattern, replacement }) => ({ pattern, replacement })) };
}

/** The workspace's sources of its own, as they were kept: { config, own }. */
function kept(settings) {
  const s = settings || {};
  return { config: isName(s.config) ? s.config : null, own: (Array.isArray(s.own) ? s.own : []).map(customSource).filter(Boolean) };
}

/** The arguments that define the custom sources among `levels`. */
function defined(levels, custom) {
  const used = (custom || []).filter((s) => levels.includes(s.name));
  return used.length ? [`--config-text=${configText(used)}`] : [];
}

/** The options `what` and `view` give, besides the levels. */
function options(what, view) {
  const given = Object.keys(GIVEN).filter((k) => isName((what.given || {})[k]) && (what.base || !k.startsWith("base-")));
  return [...(view.stripped ? ["--stripped"] : []), ...(view.constantsByUse ? ["--constants-by-use"] : []), ...(isName(view.filter) ? [`--source-filter=${view.filter}`] : []), ...given.map((k) => `--${k}=${what.given[k]}`)];
}

/** The files of `what`, as a command line names them. */
function files(what) {
  return [what.file, ...(what.more || []), ...(what.base ? ["--", what.base, ...(what.moreBases || [])] : [])];
}

/** hexcavator size's arguments for a report in `format` (its option, or its options): every row. */
function reportArgs(what, view, format) {
  return ["size", "-d", view.sources.join(","), "-n", "0", ...[format].flat(), ...defined(view.sources, view.custom), ...options(what, view), ...files(what)];
}

/**
 * The table of the files' labels, which a page groups itself (hexcavator size
 * --table): of the usual sources, all at once, if those will do; else of the
 * levels alone (some are costly, and a filter is of the levels' labels).
 */
function tableArgs(what, view) {
  const usual = !isName(view.filter) && view.sources.every((s) => USUAL.includes(s));
  return ["size", "--table", ...(usual ? [] : ["-d", view.sources.join(","), ...defined(view.sources, view.custom)]), ...options(what, view), ...files(what)];
}

/** Each symbol's name and mangled one (hexcavator size --mangled). */
function namesArgs(what) {
  const { base, moreBases, ...rest } = what;
  return ["size", "--mangled", ...options(rest, {}), ...files(rest)];
}

/** Where each symbol of the levels is, by the names they give it (hexcavator size --addresses): the first file's. */
function addressesArgs(what, sources) {
  const { base, moreBases, more, ...rest } = what;
  const named = sources.filter((s) => ["symbols", "rawsymbols", "fullsymbols"].includes(s));
  return ["size", "--addresses", ...(named.length ? ["-d", named.join(",")] : []), ...options(rest, {}), rest.file];
}

/**
 * The command line that prints the report: its configuration by its file's
 * name, if every custom source is from it, and what else it asks for (`asks`:
 * what hexcavator says of it) wouldn't change the report.
 */
function commandArgs(what, view) {
  const used = (view.custom || []).filter((s) => view.sources.includes(s.name));
  const asks = view.asks || {};
  const more = (asks.sourceFilter && !isName(view.filter)) || ((asks.baseFilenames || []).length && !what.base);
  if (!used.length || !view.config || more || used.some((s) => s.own)) {
    return reportArgs(what, view, []);
  }
  return ["size", "-d", view.sources.join(","), "-n", "0", `--config=${view.config}`, ...options(what, view), ...files(what)];
}

/** The data sources there are, with a workspace's (see kept): as they are in `file`'s format. */
function listArgs(settings, file) {
  return ["size", "--list-sources", "--json", ...(file ? [file] : []), ...(settings.config ? [`--config=${settings.config}`] : []), ...(settings.own.length ? [`--config-text=${configText(settings.own)}`] : [])];
}

/** What a custom source's rules do to its base's labels: a table of each label before and after. */
function previewArgs(what, source) {
  const view = { sources: [source.base, source.name], custom: [source] };
  const { base, moreBases, ...rest } = what;
  return ["size", "--table", "-d", view.sources.join(","), ...defined(view.sources, view.custom), ...options(rest, view), ...files(rest)];
}

/** `levels` without those that aren't among the sources there are (another workspace's, or a file's no longer), and each once; the usual, if none is left. */
function known(levels, list) {
  const names = [...list.sources, ...list.custom].map((s) => s.name);
  const good = (Array.isArray(levels) ? levels : []).filter((l, i, all) => names.includes(l) && all.indexOf(l) === i);
  return good.length ? good : PLAIN;
}

/** `what` with only what makes sense of it (it may be a restored page's, or a link's). */
function report(what) {
  const list = (l) => (Array.isArray(l) ? l.filter(isName) : []);
  const given = Object.keys(GIVEN).filter((k) => isName((what.given || {})[k])).map((k) => [k, what.given[k]]);
  const base = isName(what.base) ? what.base : undefined;
  return {
    file: what.file,
    ...(base ? { base } : {}),
    ...(what.sources ? { sources: true } : {}),
    ...(list(what.more).length ? { more: list(what.more) } : {}),
    ...(base && list(what.moreBases).length ? { moreBases: list(what.moreBases) } : {}),
    ...(given.length ? { given: Object.fromEntries(given) } : {}),
    // (A link's: how it is shown at first.)
    ...(what.view ? { view: viewOf(what.view) } : {}),
  };
}

/** How a link says a report is shown: its levels (undefined: those it would have), its filter, whether as if stripped, and whose its constants are. */
function viewOf(view) {
  const v = view || {};
  const sources = (Array.isArray(v.sources) ? v.sources : []).filter(isName);
  return { sources: sources.length ? sources : undefined, filter: isText(v.filter) ? v.filter : "", stripped: v.stripped === true, constantsByUse: v.constantsByUse === true };
}

module.exports = { viewOf, USUAL, PLAIN, GIVEN, configText, customSource, kept, reportArgs, tableArgs, namesArgs, addressesArgs, commandArgs, listArgs, previewArgs, known, report };
