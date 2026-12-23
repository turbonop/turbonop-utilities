// The client of `dump-analyzer serve` (lib/server.js), against stand-in
// servers, small Node scripts. `node --test test/*.test.js`.
"use strict";

const assert = require("assert");
const test = require("node:test");
const { Server } = require("../lib/server.js");

/** A server whose program is `body`, called with each request and `say(line)`. */
function serverOf(body) {
  return new Server(process.execPath, [
    "-e",
    `const say = (l) => process.stdout.write(l + "\\n");
    const answer = ${body};
    require("readline").createInterface({ input: process.stdin }).on("line", (l) => answer(JSON.parse(l), say));`,
  ]);
}

test("a command's JSON, or its error", { timeout: 20000 }, async () => {
  const s = serverOf('(q, say) => say(JSON.stringify(q.args[0] === "bad" ? { id: q.id, error: "no such dump" } : { id: q.id, json: { args: q.args } }))');
  assert.deepStrictEqual(await s.request(["info", "a.dmp"]), { args: ["info", "a.dmp"] });
  await assert.rejects(s.request(["bad"]), /no such dump/);
  s.dispose();
});

test("an answer that can't be read fails its request", { timeout: 20000 }, async () => {
  const s = serverOf(`(q, say) => say('{"id":1,"json":{"cut')`);
  await assert.rejects(s.request(["info"]), /could not be read/);
  s.dispose();
});

test("a server that writes many warnings still answers", { timeout: 20000 }, async () => {
  const s = serverOf('(q, say) => (require("fs").writeSync(2, "x".repeat(1000000)), say(JSON.stringify({ id: q.id, json: 1 })))');
  assert.strictEqual(await s.request(["info"]), 1);
  s.dispose();
});

test("disposed, what it was asked fails", { timeout: 20000 }, async () => {
  const s = serverOf("() => {}");
  const waiting = s.request(["info"]);
  s.dispose();
  await assert.rejects(waiting, /stopped/);
});
