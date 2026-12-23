// `procupine serve`, run and spoken to: requests answered by ID, sample
// events passed on. No VS Code here, so that the tests run it in Node.
"use strict";

const path = require("path");
const fs = require("fs");
const { LineServer } = require("./line-server.js");

/**
 * The procupine to run: `configured` (the procupine.path setting) if set;
 * else the one the extension's package carries (bin/, in a release VSIX);
 * else the build in the repository this extension is in (release, then
 * debug); else `procupine` on PATH. `exists` is for testing.
 */
function procupinePath(configured, exists = fs.existsSync, platform = process.platform) {
  if (configured) {
    return configured;
  }
  const exe = platform === "win32" ? "procupine.exe" : "procupine";
  const bundled = path.join(__dirname, "..", "bin", exe);
  if (exists(bundled)) {
    return bundled;
  }
  for (const build of ["release", "debug"]) {
    const candidate = path.join(__dirname, "..", "..", "..", "..", "target", build, exe);
    if (exists(candidate)) {
      return candidate;
    }
  }
  return "procupine";
}

/** One `procupine serve`. */
class Server extends LineServer {
  /**
   * `onEvent(event)` gets each sample (and error) event; `onExit(error)`
   * is called if it ends; `log(text)` its messages.
   */
  constructor(exe, { onEvent = () => {}, onExit = () => {}, log = () => {} } = {}) {
    super({ program: "procupine", exe, setting: "procupine.path", log, logName: "Procupine: Show Log" });
    this.onEvent = onEvent;
    this.onExit = onExit;
  }

  event(message) {
    if (message.event) {
      this.onEvent(message);
    }
    return !!message.event;
  }

  ended(why) {
    this.onExit(why);
  }

  result(answer, waiting) {
    return super.result(answer, waiting).result;
  }

  /** `method` with `params`: its result. */
  request(method, params = {}) {
    return this.ask({ method, ...params }).result;
  }

  /** Ends it (the end of its input does), failing what waits at once. */
  stop() {
    const child = this.child;
    super.stop();
    if (child) {
      this.fail(child, new Error("stopped"));
    }
  }
}

module.exports = { Server, procupinePath };
