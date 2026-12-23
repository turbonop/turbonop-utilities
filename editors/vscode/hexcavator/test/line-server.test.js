// The line-by-line client (lib/line-server.js) that three extensions share:
// what isn't hexcavator's own (that is server.test.js), and that the others
// have the same file. `node test/line-server.test.js`.
"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const { LineServer } = require("../lib/line-server.js");

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

const logged = [];
/** A server whose program is `body`, called with each message and `say(line)`. */
function serverOf(body, Class = LineServer) {
  const script = `
    const say = (l) => process.stdout.write(l + "\\n");
    const answer = ${body};
    require("readline").createInterface({ input: process.stdin }).on("line", (l) => answer(JSON.parse(l), say));`;
  return new Class({ program: "stand-in", exe: process.execPath, args: ["-e", script], setting: "standIn.path", log: (t) => logged.push(t) });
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

const done = (s) => s.kill(new Error("done"));

test("every extension has the same file", () => {
  const read = (extension) => fs.readFileSync(path.join(__dirname, "..", "..", extension, "lib", "line-server.js"), "utf8").replace(/\r\n/g, "\n");
  for (const other of ["dump-analyzer", "procupine"]) {
    assert.ok(read(other) === read("hexcavator"), `${other}/lib/line-server.js differs from hexcavator's: copy it`);
  }
});

test("a request's own fields are sent, and its answer is its result", async () => {
  const s = serverOf("(q, say) => say(JSON.stringify({ id: q.id, got: q }))");
  const { id, result } = s.ask({ method: "add", by: 2 });
  assert.deepStrictEqual((await settled(result)).value, { id, got: { id, method: "add", by: 2 } });
  done(s);
});

test("an answer's error fails its request, an empty one too", async () => {
  const s = serverOf('(q, say) => say(JSON.stringify({ id: q.id, error: q.why }))');
  const both = await Promise.all([settled(s.ask({ why: "no such thing" }).result), settled(s.ask({ why: "" }).result)]);
  assert.deepStrictEqual(both.map((r) => r.error && r.error.message), ["no such thing", ""]);
  done(s);
});

test("an answer in pieces, two in one, and blank lines", async () => {
  const s = serverOf(`(q) => {
    if (q.id === 1) return;
    process.stdout.write('\\n{"id":1,"te');
    setTimeout(() => process.stdout.write('xt":"\\u00e9"}\\r\\n{"id":2}\\n'), 100);
  }`);
  const [a, b] = await Promise.all([settled(s.ask({}).result), settled(s.ask({}).result)]);
  assert.deepStrictEqual([a.value, b.value], [{ id: 1, text: "\u00e9" }, { id: 2 }]);
  done(s);
});

test("events are passed on, and answer nothing", async () => {
  const seen = [];
  class Watcher extends LineServer {
    event(m) {
      return !!m.event && !!seen.push(m.event);
    }
  }
  const s = serverOf(`(q, say) => (say('{"event":"one"}'), say(JSON.stringify({ id: q.id })), say('{"event":"two"}'), say('{"id":2}'))`, Watcher);
  await Promise.all([settled(s.ask({}).result), settled(s.ask({}).result)]);
  assert.deepStrictEqual(seen.slice(0, 2), ["one", "two"]);
  done(s);
});

test("a program that says much on its error stream isn't held up", async () => {
  const s = serverOf(`(q, say) => (require("fs").writeSync(2, "x".repeat(1000000)), say(JSON.stringify({ id: q.id })))`);
  assert.ok((await settled(s.ask({}).result)).value);
  done(s);
});

test("it is told it ended only if it wasn't asked to", async () => {
  let ends = [];
  class Ending extends LineServer {
    ended(why) {
      ends.push(why.message);
    }
  }
  const s = serverOf(`(q) => q.die && process.exit(4)`, Ending);
  assert.match((await settled(s.ask({ die: true }).result)).error.message, /stand-in serve exited \(4\)/);
  assert.deepStrictEqual(ends, ["stand-in serve exited (4)"]);
  ends = [];
  const left = settled(s.ask({}).result);
  s.stop();
  assert.ok((await left).error);
  const killed = settled(s.ask({}).result);
  assert.ok(s.kill(new Error("enough")));
  assert.strictEqual((await killed).error.message, "enough");
  assert.ok(!s.kill(new Error("again")), "nothing was running");
  assert.deepStrictEqual(ends, []);
});

test("a request given up: once, and what it was asked of is told", async () => {
  const s = serverOf(`(q, say) => q.drop && say(JSON.stringify({ id: 2, dropped: q.drop }))`);
  const first = s.ask({});
  const second = s.ask({});
  const gone = settled(first.result);
  assert.ok(s.giveUp(first.id, new Error("no more"), { drop: first.id }));
  assert.ok(!s.giveUp(first.id, new Error("no more"), { drop: first.id }));
  assert.strictEqual((await gone).error.message, "no more");
  assert.strictEqual((await settled(second.result)).value.dropped, first.id);
  assert.strictEqual(s.pending.size, 0);
  done(s);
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
  console.log(failed ? `${failed} failed` : "all passed");
  process.exit(failed ? 1 : 0);
})();
