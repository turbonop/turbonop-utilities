// The extension in VS Code itself: it activates, its commands exist, and
// every kind of page, of a program in each format, draws what hexcavator
// says, with no error of a script or of the page's content policy. Run by
// run.js (VS Code's --extensionTestsPath); it writes what it found to the
// file in HEXCAVATOR_TEST_OUT, as it goes.
"use strict";

const vscode = require("vscode");
const fs = require("fs");
const path = require("path");
const { Pages } = require("./pages.js");

const DATA = process.env.HEXCAVATOR_TEST_DATA || "";
const PORT = Number(process.env.HEXCAVATOR_TEST_PORT);

/** How long a page may take to draw (ms). */
const PATIENCE = 30000;

/** The program of each format, and a build of it from before. */
const PROGRAMS = ["exe", "elf", "macho", "wasm"].map((ext) => ({
  file: path.join(DATA, "four-formats", `shop-v2.${ext}`),
  base: path.join(DATA, "four-formats", `shop.${ext}`),
}));

const later = (/** @type {number} */ ms) => new Promise((r) => setTimeout(r, ms));

let failed = 0;
const say = (/** @type {string} */ s) => fs.appendFileSync(process.env.HEXCAVATOR_TEST_OUT || "", s + "\n");
const fail = (/** @type {string} */ s) => {
  failed++;
  say("FAIL " + s);
};

/** What opens each kind of page of `file` (and `base`), and what each shows. */
function pagesOf(/** @type {{ file: string, base: string }} */ { file, base }) {
  const entry = { file, base: null };
  const run = vscode.commands.executeCommand;
  const tool = (/** @type {string} */ how, id = how) => () => run("hexcavator.runTool", { type: "tool", entry, tool: { id, label: id, run: how } });
  const row = (/** @type {string} */ command, /** @type {string} */ name, more = {}) => () => run(`hexcavator.${command}`, { file, name, ...more });
  const pe = file.endsWith(".exe");
  return [
    { name: "symbols", open: () => run("hexcavator.showReport", { type: "entry", entry }), shows: "price_table" },
    { name: "symbols compared", open: () => run("hexcavator.showReport", { type: "entry", entry: { file, base } }), shows: "shop::" },
    { name: "sources", open: tool("sources"), shows: "shop.cpp" },
    { name: "findings", open: tool("panel", "findings"), shows: "" },
    { name: "types", open: tool("types"), shows: "shop::Order" },
    { name: "build information", open: tool("buildinfo"), shows: "" },
    ...(file.endsWith(".wasm") ? [] : [{ name: "dependencies", open: tool("deps"), shows: "" }]),
    { name: "initialization", open: tool("init"), shows: "" },
    ...(pe ? [{ name: "resources", open: tool("resources"), shows: "" }, { name: "relocations", open: tool("relocations"), shows: "" }] : []),
    { name: "disassembly", open: row("row.disassemble", "run(int)"), shows: "run(int)" },
    { name: "data", open: row("row.viewData", "shop::price_table"), shows: "price_table" },
    { name: "layout", open: row("type.layout", "shop::Order"), shows: "shop::Order" },
    { name: "layout compared", open: row("type.layoutDiff", "shop::Order", { base }), shows: "shop::Order" },
    { name: "about", open: row("row.about", "run(int)"), shows: "run(int)" },
    { name: "before and after", open: row("row.beforeAfter", "run(int)", { base }), shows: "run(int)" },
    { name: "why", open: row("row.why", "shop::price_table"), shows: "price_table" },
    { name: "references", open: row("row.refs", "run(int)"), shows: "run(int)" },
  ];
}

/** Activates the extension; every command it declares is there. */
async function activated() {
  const extension = vscode.extensions.all.find((e) => e.packageJSON.name === "hexcavator-vscode");
  if (!extension) {
    throw new Error("the extension is not loaded");
  }
  await extension.activate();
  const commands = await vscode.commands.getCommands(true);
  const ours = extension.packageJSON.contributes.commands.map((/** @type {{ command: string }} */ c) => c.command);
  const missing = ours.filter((/** @type {string} */ c) => !commands.includes(c));
  if (missing.length) {
    fail("commands not registered: " + missing.join(", "));
  }
  say(`activated: ${ours.length} commands, in VS Code ${vscode.version}`);
}

/** Every page of `program`, opened, drawn, and closed. */
async function pagesDraw(/** @type {Pages} */ pages, /** @type {{ file: string, base: string }} */ program) {
  const of = path.basename(program.file);
  for (const { name, open, shows } of pagesOf(program)) {
    const from = Date.now();
    const opened = await Promise.race([open().then(() => true), later(PATIENCE).then(() => false)]);
    if (!opened) {
      fail(`${of}: ${name}: the command that opens it never ends`);
    }
    const drawn = await pages.drawn(shows, PATIENCE);
    for (const wrong of drawn.wrong) {
      fail(`${of}: ${name}: ${wrong}`);
    }
    if (!drawn.wrong.length) {
      say(`${of}: ${name}: ${drawn.text.length} characters, in ${Date.now() - from} ms`);
    }
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await pages.closed(PATIENCE);
  }
}

/** A tool's output, if it is text, is a document that starts with its command line. */
async function outputOpens(/** @type {{ file: string }} */ { file }) {
  const tool = { id: "dump", label: "Headers", run: "text", args: ["dump", "--headers", file] };
  await vscode.commands.executeCommand("hexcavator.runTool", { type: "tool", entry: { file, base: null }, tool });
  const output = () => vscode.workspace.textDocuments.find((d) => d.uri.scheme === "hexcavator-out");
  for (let waited = 0; waited < PATIENCE && !output(); waited += 100) {
    await later(100);
  }
  const document = output();
  const text = document ? document.getText() : "";
  if (!text.startsWith("$ ") || !text.includes("dump --headers") || /failed/.test(text.split("\n").slice(0, 3).join("\n"))) {
    fail(`a tool's output: ${JSON.stringify(text.slice(0, 300))}`);
  } else {
    say("a tool's output opens");
  }
  await vscode.commands.executeCommand("workbench.action.closeAllEditors");
}

async function run() {
  try {
    await activated();
    await vscode.commands.executeCommand("workbench.view.extension.hexcavator");
    const pages = new Pages(PORT);
    for (const program of PROGRAMS) {
      await vscode.commands.executeCommand("hexcavator.open", vscode.Uri.file(program.file));
      await vscode.commands.executeCommand("workbench.action.closeAllEditors");
      await pages.closed(PATIENCE);
      await pagesDraw(pages, program);
    }
    await outputOpens(PROGRAMS[0]);
  } catch (e) {
    fail(e instanceof Error ? e.stack || e.message : String(e));
  }
  if (failed) {
    throw new Error(`${failed} failed`);
  }
}

module.exports = { run };
