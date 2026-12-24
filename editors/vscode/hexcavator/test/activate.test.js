// The extension activates against a stand-in `vscode` (one that takes any
// call), registering every command package.json declares, and its view:
// `node test/activate.test.js`. (A real VS Code: test/integration.)
"use strict";

const assert = require("assert");
const path = require("path");
const Module = require("module");

const registered = { commands: [], views: [], other: [] };

/** Anything: callable, constructible, and with any property. */
function anything(name) {
  const target = function () {};
  return new Proxy(target, {
    get(_, prop) {
      if (prop === Symbol.toPrimitive) {
        return () => name;
      }
      if (prop === "then") {
        return undefined;
      }
      return anything(`${name}.${String(prop)}`);
    },
    apply() {
      return anything(`${name}()`);
    },
    construct() {
      return anything(`new ${name}`);
    },
  });
}

const vscode = new Proxy(
  {
    commands: new Proxy(
      {},
      {
        get(_, prop) {
          if (prop === "registerCommand") {
            return (id, fn) => {
              assert.strictEqual(typeof fn, "function", id);
              registered.commands.push(id);
              return { dispose() {} };
            };
          }
          return anything(`commands.${String(prop)}`);
        },
      }
    ),
    window: new Proxy(
      {},
      {
        get(_, prop) {
          if (prop === "createTreeView") {
            return (id, options) => {
              assert.ok(options.treeDataProvider, id);
              registered.views.push(id);
              return anything("treeView");
            };
          }
          return anything(`window.${String(prop)}`);
        },
      }
    ),
    workspace: new Proxy(
      {},
      {
        get(_, prop) {
          if (prop === "getConfiguration") {
            return () => ({ get: (k, d) => d });
          }
          return anything(`workspace.${String(prop)}`);
        },
      }
    ),
  },
  {
    get(target, prop) {
      return prop in target ? target[prop] : anything(String(prop));
    },
  }
);

const resolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  return request === "vscode" ? "vscode" : resolve.call(this, request, ...rest);
};
require.cache.vscode = { id: "vscode", filename: "vscode", loaded: true, exports: vscode };

const root = path.join(__dirname, "..");
const ext = require(path.join(root, "extension.js"));
const memento = () => {
  const m = new Map();
  return { get: (k) => m.get(k), update: (k, v) => m.set(k, v) };
};
const context = { subscriptions: [], extensionPath: root, workspaceState: memento(), globalState: memento() };
ext.activate(context);

const pkg = require(path.join(root, "package.json"));
const declared = pkg.contributes.commands.map((c) => c.command).sort();
assert.deepStrictEqual([...new Set(registered.commands)].sort(), declared, "the commands registered are those declared");
const views = Object.values(pkg.contributes.views).flat().map((v) => v.id);
assert.deepStrictEqual(registered.views.sort(), views.sort(), "the views");
// Every command a menu or a welcome view names is declared.
for (const [menu, items] of Object.entries(pkg.contributes.menus)) {
  for (const item of items) {
    assert.ok(declared.includes(item.command), `${menu}: ${item.command}`);
  }
}
for (const w of pkg.contributes.viewsWelcome) {
  for (const m of w.contents.matchAll(/\(command:([\w.]+)/g)) {
    assert.ok(declared.includes(m[1]) || m[1].startsWith("workbench."), m[1]);
  }
}
// The walkthrough's buttons, and its pictures (in every kind of theme).
for (const step of pkg.contributes.walkthroughs.flatMap((w) => w.steps)) {
  const named = [...step.description.matchAll(/\(command:([\w.]+)/g)].map((m) => m[1]);
  for (const c of [...named, ...(step.completionEvents || []).map((e) => e.replace("onCommand:", ""))]) {
    assert.ok(declared.includes(c), `${step.id}: ${c}`);
  }
  for (const kind of ["dark", "light", "hc", "hcLight"]) {
    assert.ok(require("fs").existsSync(path.join(root, step.media.image[kind])), `${step.id}: ${kind}`);
  }
}
assert.ok(context.subscriptions.length > declared.length, "disposables kept");

// Every condition on a tree item (`viewItem`) is met by one the sidebar
// makes, and every kind of node it makes is one it draws.
const tree = require("fs").readFileSync(path.join(root, "sidebar.js"), "utf8");
const items = [...tree.matchAll(/"(hexcavator\.(?:binary|diff|tool|tool\.command|result|symbol\.pe|[\w.]*row[\w.]*|size))"/g)].map((m) => m[1]);
for (const { command, when } of pkg.contributes.menus["view/item/context"]) {
  const re = /viewItem =~ \/((?:\\.|[^/])+)\//.exec(when);
  const is = /viewItem == ([\w.]+)/.exec(when);
  assert.ok(re || is, when);
  assert.ok(items.some((i) => (re ? new RegExp(re[1]).test(i) : i === is[1])), `${command}: no tree item is ${when}`);
}
const made = new Set([...tree.matchAll(/type: "(\w+)"/g)].map((m) => m[1]));
const drawn = new Set([...tree.slice(tree.indexOf("getTreeItem(node)"), tree.indexOf("getParent()")).matchAll(/case "(\w+)"/g)].map((m) => m[1]));
assert.deepStrictEqual([...made].sort(), [...drawn].sort(), "the nodes made are those drawn");

// Every setting declared is read somewhere, and every one read is declared.
const fs = require("fs");
const code = ["extension.js", "pages.js", "sidebar.js", "lib/hexcavator.js"].map((f) => fs.readFileSync(path.join(root, f), "utf8")).join("\n");
const settings = Object.keys(pkg.contributes.configuration.properties);
for (const s of settings) {
  assert.ok(code.includes(`get("${s.replace(/^hexcavator\./, "")}"`), `${s} is read`);
}
for (const m of code.matchAll(/(?:getConfiguration\("hexcavator"\)|config)\.get\("(\w+)"/g)) {
  assert.ok(settings.includes(`hexcavator.${m[1]}`), `${m[1]} is declared`);
}

// No workspace chooses the program run; nor, until it is trusted, where
// files are read from and written, or the servers asked.
const props = pkg.contributes.configuration.properties;
assert.strictEqual(props["hexcavator.path"].scope, "machine");
const { untrustedWorkspaces, virtualWorkspaces } = pkg.capabilities;
assert.strictEqual(untrustedWorkspaces.supported, "limited");
assert.deepStrictEqual(
  settings.filter((s) => !untrustedWorkspaces.restrictedConfigurations.includes(s)).sort(),
  ["hexcavator.arch", "hexcavator.codeLens", "hexcavator.disassemblyView", "hexcavator.path"],
  "a new setting: is it safe from an untrusted workspace?"
);
assert.ok(untrustedWorkspaces.restrictedConfigurations.every((s) => settings.includes(s)));
assert.strictEqual(virtualWorkspaces.supported, false);
assert.ok(untrustedWorkspaces.description && virtualWorkspaces.description);

// An export has every row, by the page's own grouping.
assert.deepStrictEqual(ext.sizeArgs("a.exe", null, "--csv", ["sections", "symbols"]), ["size", "-d", "sections,symbols", "-n", "0", "--csv", "a.exe"]);
assert.deepStrictEqual(ext.sizeArgs("a.exe", "b.exe", "--json", ["symbols"]), ["size", "-d", "symbols", "-n", "0", "--json", "a.exe", "--", "b.exe"]);
console.log(`ok   activates: ${declared.length} commands, ${views.length} view`);
console.log("all passed");
