// A program kept running and asked things: one JSON object a line, each way.
// A request has an `id`, and its answer the same one; answers come in any
// order. What each program's requests and answers say is for the class made
// from this one (hexcavator's is server.js). No `vscode` dependency, so it
// is tested under Node.
//
// The hexcavator, dump-analyzer, and procupine extensions each have this
// file, the same in all three: an extension is packaged, and served for the
// web, from its own folder. Change hexcavator's, and copy it to the others'
// lib/ (hexcavator's test/line-server.test.js compares them).
"use strict";

const { spawn } = require("child_process");

/**
 * A request waiting for its answer: what was asked, when, and of which
 * process.
 * @typedef {{ resolve: (value: any) => void, reject: (why: Error) => void, message: any, started: number, child: any }} Waiting
 */

class LineServer {
  /**
   * `program`: its name; `exe`: what to run, with `args` and `env` added to
   * the environment; `setting`: the setting that says where it is; `log`
   * (text) gets what goes wrong and what the program says outside any
   * answer; `logName`: where a person finds that log, if they can.
   * @param {{ program: string, exe: string, args?: string[], env?: Record<string, string>, setting: string, log?: (text: string) => void, logName?: string }} options
   */
  constructor({ program, exe, args = ["serve"], env = {}, setting, log = () => {}, logName }) {
    this.program = program;
    this.exe = exe;
    this.args = args;
    this.env = env;
    this.setting = setting;
    this.log = log;
    this.logName = logName;
    /** The process, while it runs and hasn't been told to stop. */
    this.child = null;
    this.next = 1;
    /** @type {Map<number, Waiting>} Requests waiting for their answers, by id. */
    this.pending = new Map();
    /** Called when a request starts or ends. */
    this.onChange = () => {};
  }

  // ----------------------------------------- what each program's class says

  /**
   * What a request resolves with, of its answer; what this throws, it fails
   * with. (`waiting`: the request.)
   * @param {any} answer
   * @param {Waiting} _waiting
   */
  result(answer, _waiting) {
    if (answer.error !== undefined) {
      throw new Error(answer.error);
    }
    return answer;
  }

  /** Something it says that answers no request; whether it was understood. */
  event(_message) {
    return false;
  }

  /** It ended without being told to. */
  ended(_why) {}

  // -------------------------------------------------------------- requests

  /**
   * Asks `message` (its `id` is given here), starting the program if it
   * isn't running: the request's id, and a promise of its result.
   * @returns {{ id: number, result: Promise<any> }}
   */
  ask(message) {
    const id = this.next++;
    if (!this.child) {
      try {
        this.start();
      } catch (e) {
        // (What can't be started at all: a path that is a folder, say.)
        return { id, result: Promise.reject(Object.assign(e, { unavailable: true })) };
      }
    }
    const child = this.child;
    const result = new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, message, started: Date.now(), child });
    });
    this.onChange();
    child.stdin.write(JSON.stringify({ id, ...message }) + "\n");
    return { id, result };
  }

  /**
   * Fails request `id` with `why` now, if it is still waiting, and drops
   * its answer; the process it was asked of is sent `notice`, if given.
   * Whether it was waiting.
   */
  giveUp(id, why, notice) {
    const waiting = this.pending.get(id);
    if (!waiting) {
      return false;
    }
    this.pending.delete(id);
    if (notice && waiting.child === this.child) {
      this.child.stdin.write(JSON.stringify(notice) + "\n");
    }
    this.onChange();
    waiting.reject(why);
    return true;
  }

  /** Lets it finish what it was asked, and end: the next request starts another. */
  stop() {
    const child = this.child;
    this.child = null;
    if (child) {
      child.stdin.end();
    }
  }

  /** Ends it now, failing what it was doing with `why`; whether it was running. */
  kill(why) {
    const child = this.child;
    if (!child) {
      return false;
    }
    this.child = null;
    child.kill();
    this.fail(child, why);
    return true;
  }

  // ----------------------------------------------------------- the process

  start() {
    const child = spawn(this.exe, this.args, {
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
      env: Object.assign({}, process.env, this.env),
    });
    this.child = child;
    this.log(`started ${this.exe} ${this.args.join(" ")} (pid ${child.pid})`);
    // A line's chunks, until its end: each chunk is searched once (answers
    // run to megabytes; searching all that came before each time held the
    // extension host up for seconds).
    let parts = [];
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      let start = 0;
      let end;
      while ((end = chunk.indexOf("\n", start)) >= 0) {
        parts.push(chunk.slice(start, end));
        const line = parts.join("");
        parts = [];
        start = end + 1;
        if (line.trim()) {
          this.line(line, child);
        }
      }
      if (start < chunk.length) {
        parts.push(chunk.slice(start));
      }
    });
    // (Its own messages, outside any request: a panic's, say. Read even if
    // nobody looks: a full pipe would stop it.)
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (text) => this.log(`${this.program} serve: ${text.trimEnd()}`));
    // (Writing to a process that has just exited: its exit answers.)
    child.stdin.on("error", (e) => this.log(`${this.program} serve's input: ${e.message}`));
    // (Stopped, it finishes what it was asked first: what it leaves
    // unanswered fails here too.)
    // (`unavailable`: it is the program that failed, not a request.)
    const gone = (why) => {
      why.unavailable = true;
      const unasked = this.child === child;
      if (unasked) {
        this.child = null;
        this.log(`${this.program} serve ended: ${why.message}`);
      }
      this.fail(child, why);
      if (unasked) {
        this.ended(why);
      }
    };
    child.on("error", (/** @type {NodeJS.ErrnoException} */ e) =>
      gone(new Error(e.code === "ENOENT" ? `${this.program} was not found ("${this.exe}"); set ${this.setting}` : e.message))
    );
    child.on("exit", (code, signal) => gone(new Error(`${this.program} serve exited (${signal || code})`)));
  }

  /** Fails what `child` was asked and has not answered. */
  fail(child, why) {
    for (const [id, waiting] of [...this.pending]) {
      if (waiting.child === child) {
        this.pending.delete(id);
        waiting.reject(why);
      }
    }
    this.onChange();
  }

  /**
   * A line of `child`'s output: a request's answer, or an event. One that
   * can't be read is logged, and fails the request it names, if its id can
   * be made out; else every request waiting, as one of them was answered
   * and will not be again.
   */
  line(line, child) {
    let v;
    try {
      v = JSON.parse(line);
    } catch {
      // (Said below.)
    }
    if (!v || typeof v !== "object" || Array.isArray(v)) {
      this.log(`${this.program} serve's output could not be read (${line.length} characters): ${line.slice(0, 200)}`);
      const why = new Error(`${this.program}'s answer could not be read${this.logName ? ` (see ${this.logName})` : ""}`);
      const named = /^\s*\{\s*"id"\s*:\s*(\d+)\s*[,}]/.exec(line);
      if (named) {
        this.giveUp(Number(named[1]), why);
      } else {
        this.fail(child, why);
      }
      return;
    }
    if (this.event(v)) {
      return;
    }
    const waiting = this.pending.get(v.id);
    if (!waiting) {
      if (v.error !== undefined && (v.id === undefined || v.id === null)) {
        this.log(`${this.program} serve: ${v.error}`); // (Of no request it could name.)
      }
      return; // Given up.
    }
    this.pending.delete(v.id);
    let result;
    try {
      result = this.result(v, waiting);
    } catch (e) {
      waiting.reject(e);
      return;
    } finally {
      this.onChange();
    }
    waiting.resolve(result);
  }
}

module.exports = { LineServer };
