// The web version (editors/web) runs the extension's own code on a part of
// VS Code's API, written for it: everything the extension calls is there.
"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const test = require("node:test");

const extension = path.join(__dirname, "..");
const host = path.join(extension, "..", "..", "web", "host", "vscode.js");

test("the web version has what the extension uses of VS Code's API", () => {
  const files = ["extension.js", "pages.js", "sidebar.js"].concat(
    fs.readdirSync(path.join(extension, "lib")).map((f) => path.join("lib", f)),
  );
  const used = new Set();
  for (const file of files) {
    const source = fs.readFileSync(path.join(extension, file), "utf8");
    for (const [, name] of source.matchAll(/\bvscode\.((?:[a-z]\w*\.(?:fs\.|clipboard\.)?)?\w+)/g)) {
      used.add(name);
    }
  }
  assert(used.has("window.createTreeView") && used.has("env.clipboard.writeText") && used.has("EventEmitter"));
  const source = fs.readFileSync(host, "utf8");
  const missing = [...used].filter((name) => !new RegExp(`\\b${name.split(".").pop()}\\s*[:(,]`).test(source));
  assert.deepStrictEqual(missing, []);
});
