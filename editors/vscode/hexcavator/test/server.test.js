// The client of `hexcavator serve` (extension.js's HexcServer) against
// stand-in servers, small Node scripts: what can't be answered fails, and
// is logged; nothing waits forever. `node test/server.test.js`.
"use strict";

const assert = require("assert");
const path = require("path");
const Module = require("module");

const logged = [];
const disposable = { dispose() {} };
const vscode = {
  StatusBarAlignment: { Left: 1, Right: 2 },
  window: { createOutputChannel: () => ({ appendLine: (t) => logged.push(t), dispose() {} }) },
};
const resolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  return request === "vscode" ? "vscode" : resolve.call(this, request, ...rest);
};
/** Any other part of `vscode`: callable, and with any property. */
const any = () => new Proxy(function () {}, { get: (_, p) => (p === "then" || typeof p === "symbol" ? undefined : any()), apply: () => disposable, construct: () => any() });
const part = (o) => new Proxy(o, { get: (t, p) => (p in t ? t[p] : any()) });
vscode.window = part(vscode.window);
vscode.workspace = part({ getConfiguration: () => ({ get: (_k, d) => d }) });
require.cache.vscode = { id: "vscode", filename: "vscode", loaded: true, exports: part(vscode) };

const root = path.join(__dirname, "..");
const extension = require(path.join(root, "extension.js"));
const memento = { get: () => undefined, update() {} };
extension.activate({ subscriptions: [], extensionPath: root, workspaceState: memento, globalState: memento });

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

/** A server whose program is `body`, called with each request and `say(line)`. */
function serverOf(body) {
  const script = `
    const say = (l) => process.stdout.write(l + "\\n");
    const answer = ${body};
    require("readline").createInterface({ input: process.stdin }).on("line", (l) => answer(JSON.parse(l), say));`;
  return new extension.HexcServer(process.execPath, { args: ["-e", script], env: {} });
}

/** `promise`'s outcome; fails if it has none in ten seconds. */
async function settled(promise) {
  let timer;
  const late = new Promise((_, reject) => (timer = setTimeout(() => reject(new Error("still waiting")), 10000)));
  try {
    return await Promise.race([promise.then((value) => ({ value }), (error) => ({ error })), late]);
  } finally {
    clearTimeout(timer);
  }
}

test("requests are answered, in any order", async () => {
  const s = serverOf(`(q, say) => q.id === 2 && [2, 1].forEach((id) => say(JSON.stringify({ id, code: 0, stdout: "out" + id })))`);
  const [a, b] = await Promise.all([settled(s.run(["a"])), settled(s.run(["b"]))]);
  assert.deepStrictEqual([a.value, b.value], ["out1", "out2"]);
  s.kill();
});

test("exit status 1 is an answer, no; more is a failure", async () => {
  const answers = {
    1: { id: 1, code: 1, stdout: "they differ" },
    2: { id: 2, code: 1, json: { same: false }, stdout: "" },
    3: { id: 3, code: 1, stdout: "", stderr: "said nothing" },
    4: { id: 4, code: 3, stdout: "half", stderr: "no such file" },
  };
  const s = serverOf(`(q, say) => say(JSON.stringify(${JSON.stringify(answers)}[q.id]))`);
  const [a, b, c, d] = await Promise.all(["a", "b", "c", "d"].map((x) => settled(s.run([x]))));
  assert.deepStrictEqual([a.value, b.value], ["they differ", { same: false }]);
  assert.match(c.error.message, /said nothing/);
  assert.match(d.error.message, /no such file/);
  s.kill();
});

test("an answer that can't be read fails the request it names, and no other", async () => {
  const s = serverOf(`(q, say) => q.id === 2 && (say('{"id":1,"code":0,"stdout":"cut sh'), say('{"id":2,"code":0,"stdout":"fine"}'))`);
  const [a, b] = await Promise.all([settled(s.run(["a"])), settled(s.run(["b"]))]);
  assert.match(a.error.message, /could not be read/);
  assert.strictEqual(b.value, "fine");
  assert.strictEqual(s.pending.size, 0);
  assert.ok(logged.some((l) => l.includes("could not be read") && l.includes("cut sh")), "logged");
  s.kill();
});

test("a line that names no request fails those waiting", async () => {
  // (null: JSON, but no answer.)
  for (const line of ["Segmentation fault", "null", "[]"]) {
    const s = serverOf(`(q, say) => q.id === 2 && say(${JSON.stringify(line)})`);
    const both = await Promise.all([settled(s.run(["a"])), settled(s.run(["b"]))]);
    both.forEach((r) => assert.match(r.error.message, /could not be read/, line));
    assert.ok(logged.some((l) => l.includes(line)), "logged");
    s.kill();
  }
});

test("a line for a request already answered fails no other", async () => {
  const s = serverOf(`(q, say) => q.id === 2 && (say('{"id":99,"code"'), say('{"id":1,"code":0,"stdout":"1"}'), say('{"id":2,"code":0,"stdout":"2"}'))`);
  const both = await Promise.all([settled(s.run(["a"])), settled(s.run(["b"]))]);
  assert.deepStrictEqual(both.map((r) => r.value), ["1", "2"]);
  s.kill();
});

test("a server that ends fails what it leaves, and the next request starts another", async () => {
  const s = serverOf(`(q, say) => (q.args[0] === "die" ? process.exit(3) : say(JSON.stringify({ id: q.id, code: 0, stdout: "up" })))`);
  const dead = await settled(s.run(["die"]));
  assert.match(dead.error.message, /exited \(3\)/);
  assert.ok(dead.error.unavailable, "the program failed, not the command");
  assert.strictEqual((await settled(s.run(["again"]))).value, "up");
  s.kill();
});

test("a server stopped with a request unanswered fails it", async () => {
  const s = serverOf("() => {}");
  const waiting = s.run(["a"]);
  s.stop();
  assert.ok((await settled(waiting)).error);
});

test("a cancelled request is over at once, and the server is told", async () => {
  const s = serverOf(`(q, say) => q.cancel !== undefined
    ? (say(JSON.stringify({ id: q.cancel, error: "cancelled" })), say(JSON.stringify({ id: 2, code: 0, stdout: "told of " + q.cancel })))
    : undefined`);
  let cancel;
  const cancelled = settled(s.run(["a"], { onCancellationRequested: (f) => (cancel = f) }));
  const other = settled(s.run(["b"]));
  cancel();
  assert.ok((await cancelled).error.cancelled);
  assert.strictEqual((await other).value, "told of 1");
  s.kill();
  cancel(); // (Too late: nothing is left to tell.)
});

test("no such program", async () => {
  const s = new extension.HexcServer(path.join(__dirname, "no-such-hexcavator"));
  const r = await settled(s.run(["info"]));
  assert.match(r.error.message, /not found/);
  assert.ok(r.error.unavailable);
});

(async () => {
  let failed = 0;
  for (const [name, fn] of tests) {
    try {
      await fn();
      console.log(`ok   ${name}`);
    } catch (e) {
      failed++;
      console.log(`FAIL ${name}\n${e.stack}`);
    }
  }
  extension.deactivate();
  console.log(failed ? `${failed} failed` : "all passed");
  process.exit(failed ? 1 : 0);
})();
