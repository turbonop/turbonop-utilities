// `hexcavator serve`, kept running: each command is a request to it, and
// what it reads from a binary (its model, symbols, and maps) stays in its
// memory for the next, until the binary changes. No `vscode` dependency, so
// it is tested under Node.
"use strict";

const lib = require("./hexcavator.js");
const { LineServer } = require("./line-server.js");

class HexcServer extends LineServer {
  /**
   * `launch`: its arguments and added environment (lib.serveLaunch); `log`
   * (text) gets each request, how long it took, and what goes wrong.
   */
  constructor(exe, launch = { args: ["serve"], env: {} }, log = undefined) {
    super({ program: "hexcavator", exe, args: launch.args, env: launch.env, setting: "hexcavator.path", log, logName: "Show hexcavator's Log" });
    this.key = HexcServer.keyOf(exe, launch);
  }

  /** What tells servers apart: the program, and how it is started. */
  static keyOf(exe, launch) {
    return exe + "\u0000" + JSON.stringify(launch);
  }

  /**
   * Runs hexcavator with `args`; resolves with its standard output: for a
   * `--json` command, its value (parsed once, with the answer), unless `raw`
   * (its text). `writes`: it may write the file its options name (else
   * hexcavator refuses: a name read from a binary may look like an option).
   * `cancel`: VS Code's CancellationToken, if it can be.
   */
  run(args, cancel, raw, writes) {
    const json = !raw && args.includes("--json");
    const { id, result } = this.ask({ args, ...(json ? { json } : {}), ...(writes ? { writes } : {}) });
    this.log(`#${id} ${lib.commandLine("hexcavator", args)}`);
    if (cancel) {
      // The command ends at its next step (what it has built is kept for
      // the next); its answer is dropped.
      cancel.onCancellationRequested(() => {
        if (this.giveUp(id, Object.assign(new Error("Cancelled"), { cancelled: true }), { cancel: id })) {
          this.log(`#${id} cancelled`);
        }
      });
    }
    return result;
  }

  /** An answer's output, or why there is none (its exit status, and what it said). */
  result(answer, waiting) {
    const { code, json, stdout, stderr, error } = answer;
    this.log(`#${answer.id} ${code <= 1 ? "done" : `failed (${error || code})`} in ${Date.now() - waiting.started} ms, ${(stdout || "").length} bytes`);
    super.result(answer, waiting);
    if (code !== 0 && !(code === 1 && (json !== undefined || stdout))) {
      // (1 is an answer, no: two files that differ, a file that isn't
      // signed, a library that's missing. More is a failure.)
      throw Object.assign(new Error((stderr || "").trim() || `hexcavator exited with ${code}`), { code, stdout });
    }
    // (A `--json` command's output, as a value: see run.)
    return json !== undefined ? json : stdout;
  }

  /** Ends the server now, failing what it was doing (a stuck command). */
  restart() {
    if (this.kill(new Error("hexcavator was restarted"))) {
      this.log("hexcavator serve restarted");
    }
  }
}

module.exports = { HexcServer };
