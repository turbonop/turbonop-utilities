// What the sidebar shows and runs, as plain data: the tools for a binary
// or a diff (each with its hexcavator command line), its settings, and the
// like. No `vscode` dependency, so it is tested under Node.
"use strict";

const { baseName } = require("../media/format.js");
const { GIVEN } = require("./report.js");

/**
 * The binary in an Apple bundle (a folder): a dSYM's DWARF file
 * (`Foo.dSYM/Contents/Resources/DWARF/Foo`), a framework's
 * (`Foo.framework/Foo`, or `Versions/Current/Foo`), or an app's, a
 * plug-in's, or a kernel extension's (`Contents/MacOS/Foo`, or an iOS
 * app's `Foo.app/Foo`). `isFile(path)` says whether a file is there; `list
 * (dir)` names a folder's files (for a dSYM whose DWARF file is named
 * otherwise). Null if `dir` isn't a bundle, or has no binary.
 */
function bundleBinary(dir, isFile, list) {
  const m = /^(.*)\.(dSYM|framework|app|appex|bundle|kext|xpc|plugin)$/i.exec(baseName(String(dir || "").replace(/[\\/]+$/, "")));
  if (!m) {
    return null;
  }
  const sep = /\\/.test(dir) && !/\//.test(dir) ? "\\" : "/";
  const join = (...parts) => [String(dir).replace(/[\\/]+$/, ""), ...parts].join(sep);
  // (A dSYM's name is its image's, with the image's own extension: Foo.app.dSYM.)
  const name = m[1].replace(/\.(app|framework|appex|bundle|kext|xpc|plugin|dylib)$/i, "");
  const candidates =
    m[2].toLowerCase() === "dsym"
      ? [join("Contents", "Resources", "DWARF", name)]
      : m[2].toLowerCase() === "framework"
        ? [join(name), join("Versions", "Current", name)]
        : [join("Contents", "MacOS", name), join(name)];
  const found = candidates.find((c) => isFile(c));
  if (found) {
    return found;
  }
  if (m[2].toLowerCase() === "dsym" && list) {
    const dwarf = join("Contents", "Resources", "DWARF");
    const files = list(dwarf) || [];
    if (files.length === 1) {
      return dwarf + sep + files[0];
    }
  }
  return null;
}

/**
 * How the shell at `shell` (vscode.env.shell: the terminal's) quotes:
 * "powershell" (Windows PowerShell), "pwsh" (PowerShell 7), "cmd", "fish",
 * or "sh" (any POSIX shell); for one not known, as the platform's own does.
 */
function shellOf(shell, platform = process.platform) {
  const name = baseName(shell).toLowerCase().replace(/\.exe$/, "");
  if (["powershell", "pwsh", "cmd", "fish"].includes(name)) {
    return name;
  }
  if (/^pwsh-/.test(name)) {
    return "pwsh";
  }
  return /^(ba|da|z|k|mk|a)?sh$|^wsl$/.test(name) || platform !== "win32" ? "sh" : "powershell";
}

/** Characters a terminal acts on rather than types: a paste must not hold them. */
const CONTROL = /[\x00-\x1f\x7f-\x9f]/;

/** `s`, split into runs of its control characters and of the rest. */
const byControl = (s) => s.split(/([\x00-\x1f\x7f-\x9f])/).filter(Boolean);

/** `s` as the C runtime reads an argument back from a command line, without the quotes around it. */
const crtEscaped = (s) => s.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, "$1$1");

/**
 * `s` as Windows PowerShell must hold it to give it whole to a program. It
 * escapes no quotes, drops an empty argument (and --%, even quoted), and
 * quotes one with a space only if the quotes before the space are even in
 * number: with any of that, the quotes around it are given here, and each
 * in it as two, which keeps them odd at every space.
 */
function forWindowsPowerShell(s) {
  if (s === "" || s === "--%" || s.includes('"')) {
    return `"${s.replace(/(\\*)"/g, '$1$1""').replace(/(\\+)$/, "$1$1")}"`;
  }
  return /[\s\x85]/.test(s) ? crtEscaped(s) : s;
}

/**
 * An argument as it is typed in `shell` (see shellOf) to be given to a
 * program as it is, whatever it holds (names come from the files looked at,
 * and may be made to run something when pasted): nothing in it is expanded,
 * ends the argument, or is a character the terminal would act on.
 */
function quote(arg, shell = shellOf()) {
  const s = String(arg);
  const plain = shell === "sh" || shell === "fish" ? /^(--?[\w-]*|[\w/][\w./:+-]*)$/ : /^(--?[\w-]*|[\w\\/][\w.\\/:+-]*)$/;
  if (plain.test(s) && !/[^\x20-\x7e]/.test(s)) {
    return s;
  }
  switch (shell) {
    case "cmd": {
      // (It has no way to write a control character: a name with one won't
      // be found, but nor will it do anything.)
      const t = s.replace(new RegExp(CONTROL, "g"), "?");
      const quoted = `"${crtEscaped(t)}"`;
      if (!/["%]/.test(t)) {
        return quoted;
      }
      // Quotes don't stop %variables%, and cmd doesn't know \" for a quote:
      // each special character by its own ^, the quotes too, and what
      // follows a %, so that it names no variable.
      let out = "";
      let last = "";
      for (const c of quoted) {
        out += (/[\x20-\x7e]/.test(c) && /[^\w.\\/:-]/.test(c)) || last === "%" ? "^" + c : c;
        last = c;
      }
      return out;
    }
    case "powershell":
    case "pwsh": {
      const t = shell === "pwsh" ? s : forWindowsPowerShell(s);
      // (It takes the typographic quotes for ' too.)
      const literal = (x) => `'${x.replace(/['\u2018-\u201b]/g, "$&$&")}'`;
      if (t === "--%") {
        return `@(${literal(t)})`; // (PowerShell 7 drops it, quoted or not, but not from an array.)
      }
      if (!CONTROL.test(t)) {
        return literal(t);
      }
      return `(''+${byControl(t).map((x) => (CONTROL.test(x) ? `[char]${x.charCodeAt(0)}` : literal(x))).join("+")})`;
    }
    case "fish":
      return byControl(s || "").map((x) => (CONTROL.test(x) ? `\\u${x.charCodeAt(0).toString(16).padStart(4, "0")}` : `'${x.replace(/[\\']/g, "\\$&")}'`)).join("") || "''";
    default: {
      if (!CONTROL.test(s)) {
        return `'${s.replace(/'/g, "'\\''")}'`;
      }
      // $'...', everything special in it by its bytes in octal: in a shell
      // without it, a wrong name, but still one harmless word.
      const octal = (c) => [...Buffer.from(c, "utf8")].map((b) => "\\" + b.toString(8).padStart(3, "0")).join("");
      return `$'${s.replace(/[\x00-\x1f\x7f-\x9f'\\]/g, octal)}'`;
    }
  }
}

/**
 * hexcavator's `args`, a size report's as if the file were stripped if
 * `stripped` (a page's Stripped box): its debug information and symbol
 * tables still name what is left, but their own bytes don't count.
 */
function withStripped(args, stripped) {
  return stripped && args[0] === "size" && !args.includes("--stripped") ? ["size", "--stripped", ...args.slice(1)] : args;
}

/** The commands that name libraries (those with `--archive`). */
const NAMES_LIBRARIES = ["size", "budget", "about", "at", "symbols", "findings", "part"];

/**
 * hexcavator's `args`, with the archives that the setting `archives` has for
 * the binary they are of: `{"<its path, or its file's name>": ["libfoo.a"]}`.
 */
function withArchives(args, archives) {
  if (!archives || typeof archives !== "object" || !NAMES_LIBRARIES.includes(args[0]) || args.includes("--archive")) {
    return args;
  }
  const whole = (p) => String(p).replace(/\\/g, "/").toLowerCase();
  const its = Object.entries(archives).filter(([name]) => args.slice(1).some((a) => whole(a) === whole(name) || (baseName(name) === name && whole(baseName(a)) === whole(name))));
  const given = [...new Set(its.flatMap(([, paths]) => [].concat(paths || [])).map((p) => String(p).trim()).filter(Boolean))];
  return given.length ? withOptions(args, ...given.flatMap((p) => ["--archive", p])) : args;
}

/** The command line that runs hexcavator `exe` with `args`, typed in `shell` (see shellOf). */
function commandLine(exe, args, shell = shellOf()) {
  let program = quote(exe, shell);
  if (program !== exe) {
    if (shell === "cmd") {
      // (A path has no quotes in it, and cmd takes no other way to write one with spaces.)
      program = `"${exe}"`;
    } else if (shell === "powershell" || shell === "pwsh") {
      program = `& ${program}`; // (Else it is a string, not a command.)
    }
  }
  return [program, ...args.map((a) => quote(a, shell))].join(" ");
}

/**
 * A query filter that matches the symbol named `name` exactly. (Query
 * strings have no escapes: quote with whichever quote the name lacks, or,
 * with both in it, match a regular expression that stands `.` for them.)
 */
function nameIs(name) {
  if (!name.includes("'")) {
    return `name='${name}'`;
  }
  if (!name.includes('"')) {
    return `name="${name}"`;
  }
  return `name~'^${asPattern(name)}$'`;
}

/** `text` as a regular expression in a query's `'` quotes (`.` for a quote). */
function asPattern(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/['"]/g, ".");
}

/** What is typed to find a name, as a regular expression: its words, in order, any case. */
function typedPattern(typed) {
  return "(?i)" + typed.trim().split(/\s+/).map(asPattern).join(".*");
}

/**
 * Each tool that not every file has: the command it runs, and whether it says
 * little of a linked image that has no debug information ("debug"). (What an
 * object or a library says of itself is what its commands read.)
 */
const NEEDS = {
  dump: ["dump"],
  disassemble: ["disasm"],
  part: ["part"],
  resources: ["resources"],
  deps: ["deps"],
  checksec: ["security"],
  everythingDiff: ["diff"],
  audit: ["security", "debug"],
  signature: ["signature"],
  relocations: ["relocations"],
  init: ["init"],
  generics: ["generics"],
  panics: ["panics"],
  futures: ["futures"],
  findings: ["findings", "debug"],
  recommend: ["recommend", "debug"],
  why: ["why", "debug"],
  refs: ["refs", "debug"],
  xref: ["refs", "debug"],
  unreachable: ["refs", "debug"],
  vtables: ["refs", "debug"],
  identical: ["refs", "debug"],
  query: ["symbols", "debug"],
  types: ["types"],
  templates: ["types"],
  layout: ["types"],
  inlines: ["inlines"],
  sourcefiles: ["sourcefiles"],
  data: ["data", "debug"],
  functionsDiff: ["diff", "debug"],
  findingsDiff: ["findings", "debug"],
  typesDiff: ["types"],
  lenses: ["symbols", "debug"],
  annotations: ["annotations"],
  pdb: ["dump pdb"],
  dwarf: ["dump dwarf"],
  dotnet: ["dump dotnet"],
};

/** The tools for a file, by the `commands` hexcavator says read it, and what it is. */
function toolsOf(info) {
  const linked = info.kind === "linked";
  const debug = !linked || (!!info.debug && info.debug.kind !== "unreadable");
  const has = ([command, only]) => info.commands.includes(command) && (debug || only !== "debug");
  const some = Object.keys(NEEDS).filter((id) => has(NEEDS[id]));
  return ["report", "compare", "info", ...(info.strippable ? ["stripped"] : []), ...(info.constantsByUse ? ["constantsByUse"] : []), ...some];
}

/**
 * What hexcavator says a file supports (`hexcavator info --json`): its format, kind,
 * debug information, and `tools` (see toolsOf). Without it (hexcavator couldn't say), what
 * every file has, whatever its name or format: its size report, a
 * comparison, and what it is.
 */
function capsFallback() {
  return { format: "other", tools: ["report", "compare", "info"] };
}

/** Whether `caps` (see capsFallback) has tool `id`. */
function can(caps, id) {
  return !!caps && Array.isArray(caps.tools) && caps.tools.includes(id);
}

/**
 * The tools for an entry (a binary, or a binary and its base), in groups,
 * as `caps` (and `baseCaps`, the base's) allow: what hexcavator says the files
 * support (see capsFallback). Each tool has an `id`, a `label`, an `icon`
 * (a codicon), a `detail` (what it shows), and `run`: "panel" (a
 * webview), "text" (hexcavator's output as a document; its `args`, with `ask`
 * naming what to ask for first: "symbol", "function", "type", "inlinee",
 * "source", or "query"), or "tree" (the result shown in the sidebar).
 */
function toolsFor(entry, caps, baseCaps) {
  const file = entry.file;
  const base = entry.base;
  caps = caps || capsFallback();
  const t = (id, label, icon, detail, more) => Object.assign({ id, label, icon, detail }, more);
  const keep = (tools, has) => tools.filter((tool) => has(tool.id));
  if (base) {
    baseCaps = baseCaps || capsFallback();
    const both = (id) => id === "sizeDiff" || id === "sectionsDiff" || (can(caps, id) && can(baseCaps, id));
    return [
      {
        label: "Compare",
        icon: "diff",
        tools: keep(
          [
            t("sizeDiff", "Size Diff (Treemap)", "graph", "the change by section, compiland, and symbol, drawn", { run: "panel" }),
            t("sectionsDiff", "Sections Compared", "list-flat", "bloaty's diff by section", { run: "text", args: ["size", "-d", "sections", "-n", "0", file, "--", base] }),
            t("functionsDiff", "Functions Compared", "symbol-method", "the same, changed, renamed (same code, another name), added, and removed functions", {
              run: "text",
              args: ["diff", "--functions", "-n", "0", base, file],
            }),
            t("findingsDiff", "Findings Compared", "lightbulb", "what each build's findings gained and lost", { run: "text", args: ["findings", "-n", "0", file, "--", base] }),
            t("typesDiff", "Type Layouts Compared", "symbol-structure", "the types whose layout changed, and those added or removed", {
              run: "text",
              args: ["types", "-n", "0", file, "--", base],
            }),
            t("everythingDiff", "Everything Compared", "diff-multiple", "what differs, part by part: bytes, headers, sections, imports, exports, resources, functions", {
              run: "text",
              args: ["diff", "-n", "0", base, file],
            }),
          ],
          both
        ),
      },
    ];
  }
  const has = (id) => can(caps, id);
  const groups = [
    {
      label: "Views",
      icon: "eye",
      tools: keep(
        [
          t("report", "Size Report (Treemap)", "graph", "a nested treemap and sunburst of where the bytes go", { run: "panel" }),
          t("compare", "Compare With Another Build…", "diff", "add a diff of this binary against a base build", { run: "pick-base" }),
          t("findings", "Findings", "lightbulb", "duplicate data, wasteful virtuals, and template families", { run: "panel" }),
        ],
        has
      ),
    },
    {
      label: "Why Is It There?",
      icon: "question",
      tools: keep(
        [
          t("why", "Why Is This Here?…", "debug-step-into", "the chain of references from a root (the entry point, an export…) to a function or datum", {
            run: "tree",
            ask: "symbol",
          }),
          t("refs", "References…", "references", "what refers to a symbol and what it refers to, to explore", { run: "tree", ask: "symbol" }),
          t("xref", "Reference Summary", "type-hierarchy", "what refers to what: roots, edges, what nothing reaches", { run: "text", args: ["refs", file] }),
          t("unreachable", "Unreachable Code and Data", "circle-slash", "what no root reaches, largest first", { run: "text", args: ["refs", "--unreachable", "-n", "0", file] }),
          t("vtables", "Unreferenced Vtables", "symbol-interface", "vtables no constructor or destructor stores, and what does", { run: "text", args: ["refs", "--vtables", "-n", "0", file] }),
          t("identical", "Identical Functions", "files", "functions the linker could have folded, by saving", { run: "text", args: ["refs", "--identical", "-n", "0", file] }),
        ],
        has
      ),
    },
    {
      // (Of a program hexcavator says has Rust in it.)
      label: "Rust",
      icon: "package",
      tools: keep(
        [
          t("generics", "Generic Functions (Rust)", "symbol-class", "a Rust program's generic functions by what all their copies take, and the crates that caused them", { run: "text", args: ["generics", "-n", "0", file] }),
          t("panics", "Panics (Rust)", "warning", "what a Rust program's panics cost it: the code and data there only for them, by crate and by function", { run: "text", args: ["panics", "-n", "0", file] }),
          t("futures", "Futures (Rust)", "watch", "the futures of a Rust program's async functions, by size, and what each holds over its waits", { run: "text", args: ["futures", "-n", "0", file] }),
        ],
        has
      ),
    },
    {
      label: "Inside",
      icon: "search",
      tools: keep(
        [
          t("query", "Query Symbols…", "filter", "filter, group, and sort the symbols (name~'^std::' group by compiland)", { run: "text", ask: "query" }),
          t("types", "Type Layouts", "symbol-structure", "classes and structures by the bytes their padding wastes", { run: "text", args: ["types", "-n", "0", file] }),
          t("templates", "Function Templates", "symbol-parameter", "the templates with several instances: what folding the identical ones would save, and each instance", { run: "text", args: ["types", "--templates", "-n", "0", file] }),
          t("layout", "A Type's Layout…", "symbol-field", "each base, vfptr, member, and hole of one type", { run: "text", ask: "type" }),
          t("inlines", "Inlined Functions", "fold", "functions by the bytes their inlined copies take", { run: "text", args: ["inlines", "-n", "0", file] }),
          t("sourcefiles", "Code by Source File", "file-code", "code bytes by the source file (and line) they came from", { run: "text", args: ["sourcefiles", "-n", "0", file] }),
          t("annotations", "Annotations", "tag", "strings the code attached to addresses (__annotation)", { run: "text", args: ["annotations", file] }),
          t("disassemble", "Disassemble…", "code", "a function's code, by blocks", { run: "disassemble", ask: "function" }),
          t("checksec", "Hardening", "shield", "the exploit mitigations it was built with, and the inputs built without them", { run: "text", args: ["security", file] }),
          t("audit", "Build Options Audit", "checklist", "the compilers and options its parts were built with, and the parts that differ", { run: "text", args: ["security", "--audit", file] }),
          t("dump", "Headers", "list-tree", "the file's headers, as dumpbin, readelf, or otool show them", { run: "text", args: ["dump", "--headers", file] }),
          t("dwarf", "Debug Information", "symbol-namespace", "its DWARF: units, lines, and frames, as llvm-dwarfdump shows them", { run: "text", args: ["dump", "dwarf", "--summary", file] }),
          t("dotnet", ".NET Metadata", "symbol-class", "its metadata's tables, each row with what it names; its resources; the strings its code loads", { run: "text", args: ["dump", "dotnet", "--headers", "--tables", "--resources", "--strings", file] }),
          t("info", "File Format", "info", "what kind of file it is", { run: "text", args: ["info", file] }),
        ],
        has
      ),
    },
  ];
  return groups.filter((g) => g.tools.length > 0);
}

/**
 * A binary's items in the sidebar (not a diff's: see toolsFor): first
 * what it is (Headers, File Format, Build Information, Debug Information)
 * and the pages of
 * its contents (Symbols, Types), then Compare; and the rest, under
 * Miscellaneous Queries.
 * `caps` is what hexcavator says the file supports (`hexcavator info --json`): its
 * tools, and where its debug information is.
 */
function sidebarFor(entry, caps) {
  caps = caps || capsFallback();
  const all = toolsFor({ file: entry.file }, caps).flatMap((g) => g.tools);
  const tool = (id) => all.find((t) => t.id === id);
  const file = entry.file;
  const t = (id, label, icon, detail, more) => Object.assign({ id, label, icon, detail }, more);
  const items = [];
  if (tool("dump")) {
    items.push(Object.assign({}, tool("dump"), { label: "Headers" }));
  }
  if (tool("info")) {
    items.push(Object.assign({}, tool("info"), { label: "File Format", detail: "what kind of file it is, and its debug information" }));
  }
  if (can(caps, "deps")) {
    items.push(t("dependencies", "Dependencies", "library", "what it loads: where its loader finds each library, and what's missing", { run: "deps" }));
  }
  if (can(caps, "resources")) {
    items.push(t("resources", "Resources", "file-media", "what it holds besides its code: version, manifest, icons, dialogs, strings; Info.plist, entitlements; notes; a package's files", { run: "resources" }));
  }
  if (can(caps, "relocations")) {
    items.push(t("relocations", "Relocations", "references", "what the loader patches when it loads it: by type, section, the data each patches, and what each points to", { run: "relocations" }));
  }
  if (tool("checksec")) {
    items.push(t("buildinfo", "Build Information", "tools", "how it was built: its security options, the options its parts differ in, and each object's command line", { run: "buildinfo" }));
  }
  // (Of what has no security options of its own, as a JAR; the Build
  // Information page has the others' signatures.)
  if (can(caps, "signature") && !tool("checksec")) {
    items.push(t("signature", "Signature", "verified", "who signed it, with what, and whether it's unchanged since", { run: "signature" }));
  }
  if (tool("dotnet")) {
    items.push(tool("dotnet"));
  }
  const debug = caps.debug || null;
  if (debug && debug.kind === "pdb" && debug.path) {
    items.push(t("debuginfo", "Debug Information", "symbol-namespace", `its PDB: ${debug.path}`, { run: "text", args: ["dump", "pdb", "--summary", debug.path] }));
  } else if (debug && debug.kind === "portable-pdb" && debug.path) {
    items.push(t("debuginfo", "Debug Information", "symbol-namespace", `its portable PDB: ${debug.path}`, { run: "text", args: ["dump", "dotnet", "--headers", "--tables", debug.path] }));
  } else if (can(caps, "dwarf")) {
    items.push(t("debuginfo", "Debug Information", "symbol-namespace", "its DWARF: units, lines, and frames, as llvm-dwarfdump shows them", { run: "text", args: ["dump", "dwarf", "--summary", file] }));
  }
  if (can(caps, "init")) {
    items.push(t("initialization", "Initialization", "rocket", "what runs before main (or when it's loaded), in order, and what each function calls", { run: "init" }));
  }
  if (tool("report")) {
    items.push(t("symbols", "Symbols", "symbol-method", "every symbol, by size: grouped, filtered, as a tree or a map", { run: "panel" }));
  }
  if (can(caps, "types")) {
    items.push(t("typesPage", "Types", "symbol-structure", "every class, structure, and union, by size", { run: "types" }));
  }
  if (tool("sourcefiles")) {
    items.push(t("sourcesPage", "Sources", "file-code", "code by the source file it came from, each opening to its symbols", { run: "sources" }));
  }
  if (tool("findings")) {
    items.push(
      Object.assign({}, tool("findings"), {
        label: "Size Reduction Opportunities",
        detail: "build changes, duplicate data, wasteful virtuals, and template families: what could be smaller, and by how much",
      })
    );
  }
  if (tool("compare")) {
    items.push(tool("compare"));
  }
  // The rest: queries, and what could be smaller. (Not those the pages
  // do: Disassemble, a Type's Layout, Why Is This Here?, and
  // References from the Symbols and Types pages; Hardening and the audit
  // on the Build Information page.)
  // (Not Recommendations and type layouts by padding either: the Findings
  // and Types pages have them; nor code by source file: the Sources page.)
  // (Annotations either: few binaries have any; hexcavator annotations shows them.)
  const shown = new Set(["report", "compare", "dump", "info", "dwarf", "dotnet", "types", "disassemble", "layout", "why", "refs", "checksec", "audit", "sourcefiles", "findings", "annotations"]);
  const misc = all.filter((x) => !shown.has(x.id));
  return { items, misc };
}

/** Tools whose output (with --json) shows as tables. */
const TABLE_TOOLS = ["xref", "unreachable", "vtables", "identical", "query", "types", "templates", "layout", "inlines", "sourcefiles", "annotations", "functionsDiff", "findingsDiff", "typesDiff", "generics", "panics", "futures"];

/** Whether a tool's output shows as tables (else as text). */
function isTable(tool) {
  return TABLE_TOOLS.includes(tool.id);
}

/** A command's arguments with these options too (after its command's name). */
function withOptions(args, ...options) {
  // (A command's name is one word, or two: `dump pdb`.)
  const name = args[0] === "dump" && ["pdb", "dwarf", "ltcg", "dotnet"].includes(args[1]) ? 2 : 1;
  return [...args.slice(0, name), ...options, ...args.slice(name)];
}

/** Whether a command (its `args`) lists rows that can be had a page at a time: all of a query's. */
const isPaged = (args) => args[0] === "symbols" && args[1] === "-n" && args[2] === "0";

/** The columns of `symbols` whose rows come the largest first. */
const LARGEST_FIRST = ["file", "vm", "line", "count"];

/**
 * A paged command's arguments (see isPaged) for `n` rows of its answer from
 * row `from` (all, without them), of those with `filter` in them, in order
 * of the column `sort`, descending if `desc`.
 * @param {string[]} args
 * @param {{ from?: number, n?: number, filter?: string, sort?: string, desc?: boolean }} which
 */
function pageArgs(args, { from, n, filter, sort, desc }) {
  const options = ["-n", String(n || 0)];
  if (from) {
    options.push("--from", String(from));
  }
  if (typeof filter === "string" && filter) {
    options.push("--filter", filter);
  }
  if (typeof sort === "string" && sort) {
    options.push("--sort", sort);
    if (!!desc !== LARGEST_FIRST.includes(sort)) {
      options.push("--reverse");
    }
  }
  return [args[0], ...options, ...args.slice(3)];
}

/** A command's arguments with --json. */
function jsonArgs(args) {
  return args.includes("--json") ? args.slice() : withOptions(args, "--json");
}

/**
 * How the table page shows the answer of a command (its `args`): one of
 * media/shapes.js's, or undefined for a plain table of its JSON.
 */
function shapeOf(args) {
  const compared = args.lastIndexOf("--") === args.length - 2;
  switch (args[0]) {
    case "types":
      return compared ? (args.includes("--layout") ? "layoutDiff" : "typesDiff") : args.includes("--templates") ? "templates" : undefined;
    case "findings":
      return compared ? "findingsDiff" : undefined;
    case "about":
      return compared ? "aboutDiff" : "about";
    case "inlines":
      return args.includes("--of") ? "copies" : "inlines";
    case "part":
      return compared ? "partDiff" : "part";
    case "recommend":
    case "generics":
    case "panics":
    case "futures":
      return args[0];
    default:
      return undefined;
  }
}

/**
 * The page that answers a link's question of `file`: { title, args }.
 * `link`: { about }, all that is known of a symbol, or why it isn't there;
 * { inlinee }, each copy of an inlined function; { part, kind }, a section,
 * group, object, or library, or ({ within, withinKind }) an object's or
 * library's share of a section or group; { copiesOf }, every symbol of one
 * name; { template }, a function template's instances; { changes }, the build
 * changes that would save space; { why } a symbol is there, { refs }, what
 * refers to it, or { typeRefs }, to a type. (null: of none of these.)
 * `base`: another build, whose symbol, part, or { layoutOf } a type is
 * compared with this one's; the answer has it too, then.
 */
function asked(file, link, base) {
  const is = (s) => typeof s === "string" && s !== "";
  if (is(base) && is(link.about)) {
    return { title: `Before and After: ${link.about}`, args: ["about", file, link.about, "--", base], base };
  }
  if (is(base) && is(link.layoutOf)) {
    return { title: `Layout Before and After: ${link.layoutOf}`, args: ["types", "--layout", link.layoutOf, file, "--", base], base };
  }
  if (is(link.about)) {
    return { title: `About ${link.about}`, args: ["about", "-n", "0", file, link.about] };
  }
  if (is(link.inlinee)) {
    // (Its name as it is: the option takes a pattern too, if none is.)
    return { title: `Inlined: ${link.inlinee}`, args: ["inlines", "-n", "0", "--of", link.inlinee, file] };
  }
  if (is(link.part) && Object.prototype.hasOwnProperty.call(PARTS, link.kind)) {
    const share = is(link.within) ? ["--in", link.within, ...(PLACES.includes(link.withinKind) ? ["--in-kind", link.withinKind] : [])] : [];
    const title = `${PARTS[link.kind]}: ${baseName(link.part)}${share.length ? ` in ${link.within}` : ""}`;
    const args = ["part", "-n", "0", "--kind", link.kind, ...share, file, link.part];
    return is(base) ? { title: `Before and After: ${title}`, args: [...args, "--", base], base } : { title, args };
  }
  if (is(link.why)) {
    return { title: `Why is ${link.why} here?`, args: ["why", file, link.why] };
  }
  if (is(link.refs)) {
    return { title: `References: ${link.refs}`, args: ["refs", file, link.refs] };
  }
  if (is(link.typeRefs)) {
    return { title: `References: ${link.typeRefs} (${baseName(file)})`, args: ["types", "--refs", link.typeRefs, file] };
  }
  if (is(link.copiesOf)) {
    return { title: `Copies of ${link.copiesOf}`, args: ["symbols", "-n", "0", file, `${nameIs(link.copiesOf)} select name, kind, file, vm, rva, compiland, library`] };
  }
  if (is(link.template)) {
    return { title: `Function Templates (${baseName(file)})`, args: ["types", "--templates", "-n", "0", file], filter: link.template };
  }
  if (link.changes) {
    return { title: `Build Changes (${baseName(file)})`, args: ["recommend", "-n", "0", file] };
  }
  return null;
}

/** What a link asks (see asked), and no more of it; or null. */
function askedOf(link, base) {
  const kept = ["about", "layoutOf", "inlinee", "part", "kind", "within", "withinKind", "copiesOf", "template", "changes", "why", "refs", "typeRefs"].filter((k) => link && link[k]).map((k) => [k, link[k] === true ? true : String(link[k])]);
  const only = Object.fromEntries(kept);
  return asked("file", only, base) ? only : null;
}

/** The pages a link from outside can open, by their kinds: whether each is of a name. */
const LINKED = { report: false, findings: false, code: true, data: true, types: false, layout: true, build: false, deps: false, init: false, relocations: false, resources: false };

/** The table a tool that asks for nothing shows of `entry` (its `id`), as pages.js's openTable takes it; or null. */
function tableOf(entry, id) {
  // (Whether the file has any is for hexcavator to say.)
  const all = { format: "other", tools: TABLE_TOOLS };
  const tool = toolsFor(entry, all, all).flatMap((g) => g.tools).find((t) => t.id === id && t.run === "text" && !t.ask && isTable(t));
  return tool ? { title: titleOf(tool, entry), args: tool.args, file: entry.file, base: entry.base, tool: id } : null;
}

/** A query's table: likewise. (null: one that would be taken for an option.) */
const queryOf = (file, query) => (/^\s*-/.test(query) ? null : { title: titleOf({ label: "Query Symbols…" }, { file }), args: ["symbols", "-n", "0", file, query], file, query });

/** What a page's link says more than once: its files. */
const LISTED = ["more", "moreBases", "by"];
/** Those of them that are files. */
const FILES = ["more", "moreBases"];

/**
 * The path and query of a link (a vscode: URI) to what a page shows, or null
 * if nothing but its command says what that is. Its values are encoded
 * twice: VS Code decodes a URI's query before it is taken apart.
 */
function linkTo(kind, what) {
  const twice = (s) => encodeURIComponent(encodeURIComponent(s));
  const table = () => what.link || (what.tool ? { tool: what.tool } : what.query && queryOf(what.file, what.query) ? { query: what.query } : null);
  const page = () => ({ page: kind, name: what.name, sources: what.sources, more: what.more, moreBases: what.moreBases, ...what.given, ...shownBy(what.view) });
  // (How a Symbols page shows its report: see reports.report.)
  const shownBy = (view) => (view ? { by: view.sources, filter: view.filter, stripped: view.stripped ? "1" : undefined, constantsbyuse: view.constantsByUse ? "1" : undefined } : {});
  const of = kind === "table" ? table() : Object.prototype.hasOwnProperty.call(LINKED, kind) ? page() : null;
  if (!of || !what.file) {
    return null;
  }
  const all = Object.entries({ file: what.file, base: what.base, ...of }).flatMap(([k, v]) => (Array.isArray(v) ? v : [v]).filter(Boolean).map((one) => [k, one]));
  return `/open?${all.map(([k, v]) => `${k}=${twice(v)}`).join("&")}`;
}

/** Whether `file` is a whole path of this machine's own (a server's name would be asked for it). */
function isLocal(file, platform = process.platform) {
  return platform === "win32" ? /^[a-z]:[\\/]/i.test(file) : /^\/(?!\/)/.test(file);
}

/**
 * What a link (its `path` and `query`, decoded once) opens: { kind, what },
 * a page; { table }, a tool's or a query's (its arguments made here: a link
 * has none); or { file, base, link }, a question's (asked). Throws what is
 * wrong with it.
 */
function linked(path, query, platform = process.platform) {
  if (path !== "/open") {
    throw new Error(`a link to nothing Hexcavator has: ${path}`);
  }
  const given = {};
  for (const part of query.split("&").filter(Boolean)) {
    const at = part.indexOf("=");
    try {
      const [key, value] = at < 0 ? [part, ""] : [part.slice(0, at), decodeURIComponent(part.slice(at + 1))];
      given[key] = LISTED.includes(key) ? [...(given[key] || []), value] : value;
    } catch {
      throw new Error(`a link that isn't encoded as one: ${part}`);
    }
  }
  const { file, base, page, name } = given;
  if (!file) {
    throw new Error("a link that names no file");
  }
  const files = page === "report" ? { ...Object.fromEntries(FILES.map((k) => [k, given[k]])), given: Object.fromEntries(Object.keys(GIVEN).map((k) => [k, given[k]])) } : {};
  for (const f of [file, base, ...FILES.flatMap((k) => files[k] || []), ...Object.values(files.given || {})].filter(Boolean)) {
    if (!isLocal(f, platform)) {
      throw new Error(`a link to a file that isn't on this machine by its whole path: ${f}`);
    }
  }
  if (page === undefined) {
    const table = given.tool ? tableOf({ file, base }, given.tool) : given.query ? queryOf(file, given.query) : null;
    if (table) {
      return { table };
    }
    const link = askedOf(given, base);
    if (!link) {
      throw new Error("a link that doesn't say what to open");
    }
    return { file, ...(base ? { base } : {}), link };
  }
  if (!Object.prototype.hasOwnProperty.call(LINKED, page)) {
    throw new Error(`a link to a page Hexcavator doesn't have: ${page}`);
  }
  if (LINKED[page] && !name) {
    throw new Error(`a link to a page (${page}) that needs a name`);
  }
  const shown = page === "report" && (given.by || given.filter || given.stripped || given.constantsbyuse) ? { view: { sources: given.by, filter: given.filter, stripped: given.stripped === "1", constantsByUse: given.constantsbyuse === "1" } } : {};
  return { kind: page, what: { file, ...(LINKED[page] ? { name } : {}), ...(base ? { base } : {}), ...(page === "report" && given.sources ? { sources: true } : {}), ...files, ...shown } };
}

/** What `asked` can say of a part, by its kind. */
const PARTS = { section: "Section", group: "COFF Group", object: "Object", library: "Library" };
/** Those an object or library has a share of. */
const PLACES = ["section", "group"];

/** The shapes of what `asked` answers, whose links lead from one to another. */
const ASKED = ["about", "aboutDiff", "copies", "part", "partDiff"];

/** Whether what `args` ask replaces what `other` do on a page, when a link leads there. */
function follows(args, other) {
  const [a, b] = [shapeOf(args), shapeOf(other)];
  return a === b || (ASKED.includes(a) && ASKED.includes(b));
}

/** The arguments of a tool that asks for something, once it is given. */
function argsWith(tool, entry, answer) {
  switch (tool.id) {
    case "query":
      return ["symbols", "-n", "0", entry.file, answer];
    case "layout":
      return ["types", "--layout", answer, entry.file];
    default:
      return tool.args;
  }
}

/** A document's title for a tool's output. */
function titleOf(tool, entry, answer) {
  const name = baseName(entry.file) + (entry.base ? ` vs ${baseName(entry.base)}` : "");
  return `${tool.label.replace(/…$/, "")}${answer ? ": " + answer : ""} (${name})`;
}

/**
 * The arguments for symbols to pick from: functions, or all; those whose
 * names, source files, or objects have what is `typed`; the largest `n`
 * (the answer's `matchCount` counts them all).
 */
function symbolsArgs(file, functionsOnly, typed, n) {
  let filter = functionsOnly ? "kind=function" : "(kind=function or kind=data or kind=public or kind=string)";
  if (typed && typed.trim()) {
    const re = typedPattern(typed);
    filter += ` and (name~'${re}' or source~'${re}' or compiland~'${re}')`;
  }
  return ["symbols", "--json", file, `${filter} sort by file desc select name, kind, file, source, line, compiland limit ${n}`];
}

/**
 * The address `typed` is, as hexcavator takes one, or null: hexadecimal with
 * 0x, or eight digits or more (WinDbg's grave accent among them, or not).
 */
function typedAddress(typed) {
  const digits = typed.trim().replace(/`/g, "");
  return /^(0x[0-9a-f]{1,16}|[0-9a-f]{8,16})$/i.test(digits) ? digits : null;
}

/** The arguments for what is at an address. */
function atArgs(file, address) {
  return ["at", "--json", file, address];
}

/**
 * What is at an address (`hexcavator at --json`) to pick from: the names of
 * the symbol there, each with how far into it the address is, and its place.
 */
function atPicks(at) {
  const of = (source) => (at.ranges || []).find((r) => r.dataSource === source);
  const symbol = of("symbols");
  const into = symbol ? BigInt(at.rva || at.address) - BigInt(symbol.start) : 0n;
  const place = ["sections", "compileunits"].map(of).filter((r) => r && r.name).map((r) => baseName(r.name)).join(" · ");
  return (at.symbols || []).map((s) => ({
    label: s.name,
    description: `${into ? `+0x${into.toString(16)} · ` : ""}${s.kind}${s.folded ? ", folded" : ""}`,
    detail: `${at.address} · ${place}`,
    name: s.name,
  }));
}

/** The arguments for types to pick from: as symbolsArgs, by name. */
function typesArgs(file, typed, n) {
  return ["types", "--json", "-n", String(n), "--sort", "size", ...(typed && typed.trim() ? ["--regex", "--filter", typedPattern(typed)] : []), file];
}

/** The arguments for all the functions from source files named as `source` is (functionsByLine's rows). */
function sourceFunctionsArgs(file, source) {
  return ["symbols", "--json", file, `kind=function and source~'(?i)(^|[\\\\/])${asPattern(baseName(source))}$' select name, file, source, line limit 0`];
}

/**
 * `name` as a template family: its template arguments emptied and its
 * parameters dropped (`std::vector<>::push_back`), or null if it has none.
 */
function familyOf(name) {
  let out = "";
  let depth = 0;
  for (let i = 0; i < name.length; i++) {
    const c = name[i];
    const operator = name.slice(Math.max(0, i - 8), i) === "operator";
    if (c === "(" && depth === 0 && !operator) {
      break;
    }
    if (c === "<" && !operator) {
      if (depth === 0) {
        out += "<>";
      }
      depth++;
    } else if (c === ">" && depth > 0 && !operator) {
      depth--;
    } else if (depth === 0) {
      out += c;
    }
  }
  return out.includes("<>") ? out : null;
}

/**
 * The arguments for functions to compare `name` with, of those whose names
 * have what is `typed`: all that may be of the template `family` (the
 * caller keeps those familyOf says are), or, without one, the largest `n`.
 */
function compareArgs(file, name, typed, n, family) {
  let filter = `kind=function and not ${nameIs(name)}`;
  if (typed && typed.trim()) {
    filter += ` and name~'${typedPattern(typed)}'`;
  }
  if (family) {
    filter += ` and name~'^${family.split("<>").map(asPattern).join("<.*>")}'`;
  }
  return ["symbols", "--json", file, `${filter} sort by file desc select name, file limit ${family ? 0 : n}`];
}

/**
 * The why-chain (`hexcavator why --json`) as tree rows: the root, then each
 * step, or why there is none.
 */
function whyRows(why) {
  if (!why.reached) {
    return [{ label: "Nothing reaches it", description: why.comdat ? "(a COMDAT the linker kept)" : "(kept with its section)", icon: "circle-slash" }];
  }
  if (!why.keptBy) {
    return [{ label: "It is a root", description: "", icon: "debug-start" }];
  }
  const rows = [{ label: why.keptBy.name, description: why.keptBy.reason, icon: "debug-start", name: why.keptBy.name }];
  for (const step of why.chain || []) {
    rows.push({ label: step.name, description: step.edge.replace("-", " "), icon: step.edge.startsWith("call") ? "debug-step-into" : "arrow-right", name: step.name });
  }
  return rows;
}

/**
 * A path as compared with another: separators and (as Windows does) case
 * made the same.
 */
function samePath(p) {
  return String(p || "").replace(/\//g, "\\").toLowerCase();
}

/**
 * A recorded source path with the first prefix of `maps` (pairs of
 * [recorded, local], as the hexcavator.sourcePathMap setting gives them)
 * that it starts with replaced; else as recorded. Prefixes compare as
 * paths do here: either separator, any case.
 */
function mapSource(p, maps) {
  const s = String(p || "");
  for (const [from, to] of maps || []) {
    if (from && samePath(s).startsWith(samePath(from))) {
      return String(to) + s.slice(String(from).length);
    }
  }
  return s;
}

/** A path's parts (either separator), without empty ones. */
function pathParts(p) {
  return String(p || "")
    .split(/[\\/]+/)
    .filter((x) => x && x !== ".");
}

/**
 * How many trailing parts (directories and the file name) two paths
 * share, by samePath's comparison.
 */
function sharedTail(a, b) {
  const x = pathParts(samePath(a));
  const y = pathParts(samePath(b));
  let n = 0;
  while (n < x.length && n < y.length && x[x.length - 1 - n] === y[y.length - 1 - n]) {
    n++;
  }
  return n;
}

/**
 * Where a recorded source file is on this machine: its path as `maps`
 * maps it, if that exists; else, for a path from another machine (a
 * build server's, a fixed drive like R:), the file under one of `roots`
 * (the workspace's folders, the binary's directories) with the most of
 * its trailing directories, at least its parent's; else `null`.
 * `exists` is for testing.
 */
function localSource(recorded, maps, roots, exists = require("fs").existsSync) {
  const mapped = mapSource(recorded, maps);
  if (mapped && exists(mapped)) {
    return mapped;
  }
  const parts = pathParts(mapped);
  const path = require("path");
  for (let take = parts.length - 1; take >= 2; take--) {
    const tail = parts.slice(parts.length - take);
    for (const root of roots || []) {
      const candidate = path.join(root, ...tail);
      if (exists(candidate)) {
        return candidate;
      }
    }
  }
  return null;
}

/**
 * The functions (query rows with name, file, source, line) whose code
 * starts in the source file `here` (a samePath), by line (largest first
 * at each), skipping those with no bytes (folded). A row's source is
 * `here` if it is (as `maps` maps it); else, if no row's is, the rows
 * whose source shares the most trailing parts with `here`, at least its
 * directory and name (a binary built elsewhere, or on a mapped drive),
 * where `isElsewhere(source)` says the recorded file isn't on this
 * machine.
 */
function functionsByLine(rows, here, maps, isElsewhere) {
  const valid = (rows || []).filter((r) => r.source && r.line && r.file);
  let mine = valid.filter((r) => samePath(mapSource(r.source, maps)) === here);
  if (mine.length === 0 && isElsewhere) {
    const shared = new Map();
    for (const r of valid) {
      if (!shared.has(r.source)) {
        const n = sharedTail(mapSource(r.source, maps), here);
        shared.set(r.source, n >= 3 || (n >= 2 && pathParts(here).length >= 2) ? n : 0);
      }
    }
    const best = Math.max(0, ...shared.values());
    if (best >= 2) {
      const sources = [...shared].filter(([src, n]) => n === best && isElsewhere(mapSource(src, maps))).map(([src]) => src);
      mine = valid.filter((r) => sources.includes(r.source));
    }
  }
  const by = new Map();
  for (const r of mine) {
    if (!by.has(r.line)) {
      by.set(r.line, []);
    }
    by.get(r.line).push(r);
  }
  for (const fns of by.values()) {
    fns.sort((a, b) => b.file - a.file);
  }
  return [...by.entries()].sort((a, b) => a[0] - b[0]);
}

// (Sizes as the report prints them; the same as media/treemap.js's.)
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

function formatBytes(n) {
  return (n < 0 ? "-" : "") + Math.abs(n).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

/**
 * The hexcavator to run: `configured` (the hexcavator.path setting) if set;
 * else the one the extension's package carries (bin/, in a release
 * VSIX); else the build in the repository this extension is in (release,
 * then debug), so that F5 from the repository runs the hexcavator just built;
 * else `hexcavator` on PATH. `exists` is for testing.
 */
function hexcPath(configured, exists = require("fs").existsSync) {
  if (configured) {
    return configured;
  }
  const path = require("path");
  const exe = process.platform === "win32" ? "hexcavator.exe" : "hexcavator";
  const bundled = path.join(__dirname, "..", "bin", exe);
  if (exists(bundled)) {
    return bundled;
  }
  for (const build of ["release", "debug"]) {
    const candidate = path.join(__dirname, "..", "..", "..", "..", "target", build, exe);
    if (exists(candidate)) {
      return candidate;
    }
  }
  return "hexcavator";
}

/**
 * How to start `hexcavator serve` for the extension's settings (`get(name)`
 * reads one): its arguments (global options first: `--arch`, symbol
 * servers, the symbol cache) and the environment it adds (the symbol
 * directories, as TURBONOP_SYMBOL_PATH). Nothing is asked of a server unless
 * one is set.
 */
function serveLaunch(get) {
  const args = [];
  const arch = String(get("arch") || "").trim();
  if (arch) {
    args.push("--arch", arch);
  }
  for (const url of [].concat(get("symbolServers") || [])) {
    if (String(url).trim()) {
      args.push("--symbol-server", String(url).trim());
    }
  }
  for (const url of [].concat(get("debuginfod") || [])) {
    if (String(url).trim()) {
      args.push("--debuginfod", String(url).trim());
    }
  }
  const cache = String(get("symbolCache") || "").trim();
  if (cache) {
    args.push("--symbol-cache", cache);
  }
  args.push("serve");
  const env = {};
  const dirs = String(get("symbolPath") || "").trim();
  if (dirs) {
    env.TURBONOP_SYMBOL_PATH = dirs;
  }
  return { args, env };
}

/**
 * A command's JSON output, parsed: hexcavator serve gives it as a value when
 * asked (`"json": true`, as runHexc asks for `--json` commands), else as
 * the text it printed.
 */
function parsed(out) {
  return typeof out === "string" ? JSON.parse(out) : out;
}

module.exports = {
  withOptions,
  askedOf,
  tableOf,
  queryOf,
  isLocal,
  linkTo,
  linked,
  parsed,
  hexcPath,
  serveLaunch,
  mapSource,
  localSource,
  sharedTail,
  capsFallback,
  can,
  baseName,
  bundleBinary,
  shellOf,
  quote,
  commandLine,
  withStripped,
  withArchives,
  nameIs,
  toolsFor,
  toolsOf,
  sidebarFor,
  argsWith,
  titleOf,
  symbolsArgs,
  typedAddress,
  atArgs,
  atPicks,
  typesArgs,
  sourceFunctionsArgs,
  familyOf,
  compareArgs,
  whyRows,
  samePath,
  isTable,
  jsonArgs,
  isPaged,
  pageArgs,
  asked,
  follows,
  shapeOf,
  functionsByLine,
  formatSize,
  formatBytes,
};
