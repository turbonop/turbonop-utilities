// Source files that debug information names: as they are on this machine,
// or as the debug information itself has them (a portable PDB may have the
// text), or where it says they are on the Web, which only the user opens.
"use strict";

const vscode = require("vscode");
const fs = require("fs");
const { findSource } = require("./sidebar.js");
const lib = require("./lib/hexcavator.js");

/** Of the read-only documents that are source files embedded in debug information. */
const SCHEME = "hexcavator-source";
/** The largest source file read for a listing. */
const MOST = 8 << 20;

const byLine = (text) => text.split(/\r?\n/);

/** What the debug information of `binary` has of the source file `recorded`: `{ source, text, url }`. */
const recordedText = async (runHexc, recorded, binary) => lib.parsed(await runHexc(["sourcefiles", "--json", "--text", recorded, binary]));

/** The text of a file on this machine, by line; null, if there is none (or it is very large). */
async function localLines(file) {
  try {
    const stat = await fs.promises.stat(file);
    return stat.isFile() && stat.size <= MOST ? byLine(await fs.promises.readFile(file, "utf8")) : null;
  } catch {
    return null;
  }
}

/** The text of each of a listing's sources, by line; null, of one that is neither here nor in the debug information. */
async function readSources(runHexc, listing, binary) {
  const embedded = new Set(listing.embeddedSources || []);
  return Promise.all(
    (listing.sources || []).map(async (recorded) => {
      let lines = await localLines(recorded);
      if (!lines && embedded.has(recorded)) {
        try {
          lines = byLine((await recordedText(runHexc, recorded, binary)).text);
        } catch {
          // (It is a listing without that file's lines.)
        }
      }
      return { path: recorded, lines };
    })
  );
}

/** The document of a source file embedded in the debug information of `binary`. */
function uriOf(recorded, binary) {
  // (Its name, which a tab shows, and which says its language.)
  const name = recorded.split(/[\\/]/).pop() || "source";
  return vscode.Uri.from({ scheme: SCHEME, path: `/${name}`, query: new URLSearchParams({ recorded, binary }).toString() });
}

class SourceProvider {
  constructor(runHexc) {
    this.runHexc = runHexc;
  }

  async provideTextDocumentContent(uri) {
    const query = new URLSearchParams(uri.query);
    const [recorded, binary] = [query.get("recorded"), query.get("binary")];
    return (recorded && binary && (await recordedText(this.runHexc, recorded, binary)).text) || "";
  }
}

/** Opens a source file the debug information names, at `line`: this machine's, or the one in the debug information. */
async function openSource(runHexc, recorded, line, binary) {
  const show = async (uri) => {
    const doc = await vscode.workspace.openTextDocument(uri);
    const at = Math.max(0, (Number(line) || 1) - 1);
    await vscode.window.showTextDocument(doc, { viewColumn: vscode.ViewColumn.One, preview: true, selection: new vscode.Range(at, 0, at, 0) });
  };
  try {
    await show(vscode.Uri.file(findSource(recorded, binary) || recorded));
    return;
  } catch {
    // (It isn't here.)
  }
  let known = {};
  try {
    known = await recordedText(runHexc, recorded, binary);
  } catch {
    // (An older hexcavator, or a file of no debug information's: nothing is known.)
  }
  if (typeof known.text === "string") {
    await show(uriOf(known.source, binary));
    return;
  }
  const missing = `${recorded} is not on this machine.`;
  if (!/^https?:\/\//i.test(known.url || "")) {
    vscode.window.showWarningMessage(missing);
    return;
  }
  const open = "Open in Browser";
  if ((await vscode.window.showWarningMessage(`${missing} Its debug information says it is at ${known.url}`, open)) === open) {
    await vscode.env.openExternal(vscode.Uri.parse(known.url));
  }
}

module.exports = { SCHEME, SourceProvider, openSource, readSources, uriOf };
