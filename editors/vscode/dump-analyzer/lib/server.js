// `dump-analyzer serve`, kept running: it keeps each dump it opens. No
// `vscode` dependency, so it is tested under Node.
"use strict";

const { LineServer } = require("./line-server.js");

class Server extends LineServer {
  /** `args`: its options, and "serve". */
  constructor(exe, args) {
    super({ program: "dump-analyzer", exe, args, setting: "dumpAnalyzer.path" });
  }

  result(answer, waiting) {
    return super.result(answer, waiting).json;
  }

  /** The JSON of the command `args`. */
  request(args) {
    return this.ask({ args }).result;
  }

  dispose() {
    this.kill(new Error("dump-analyzer was stopped"));
  }
}

module.exports = { Server };
