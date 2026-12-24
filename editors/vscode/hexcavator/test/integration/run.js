// Runs test/integration/index.js in a VS Code of its own (its own settings
// and extensions), on the repository's test binaries:
//   node test/integration/run.js <VS Code's executable> <hexcavator>
// VS Code's executable is Code.exe, VSCode-linux-x64/code, or
// "Visual Studio Code.app/Contents/MacOS/Electron". It opens a window: on
// Linux, `xvfb-run -a` gives it a screen of its own. (On Windows it won't
// start while an update of it is pending: restart it first.)
"use strict";

const { spawn } = require("child_process");
const fs = require("fs");
const net = require("net");
const os = require("os");
const path = require("path");

/** How long it all may take (ms). */
const LIMIT = 600000;

/** A port nothing listens on. */
function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = /** @type {net.AddressInfo} */ (server.address());
      server.close(() => resolve(port));
    });
  });
}

async function main() {
  const [code, hexcavator] = process.argv.slice(2);
  if (!code || !hexcavator) {
    throw new Error("usage: node run.js <VS Code's executable> <hexcavator>");
  }
  const extension = path.resolve(__dirname, "../..");
  const testdata = path.resolve(extension, "../../../testdata");
  // (Short: VS Code's sockets are in it, whose paths may not be long.)
  const own = fs.mkdtempSync(path.join(os.tmpdir(), "hexc-"));
  try {
    fs.mkdirSync(path.join(own, "ud", "User"), { recursive: true });
    const settings = {
      "hexcavator.path": path.resolve(hexcavator),
      "workbench.startupEditor": "none",
      "security.workspace.trust.enabled": false,
      "telemetry.telemetryLevel": "off",
      "update.mode": "none",
    };
    fs.writeFileSync(path.join(own, "ud", "User", "settings.json"), JSON.stringify(settings));
    const found = path.join(own, "out.txt");
    const port = await freePort();
    /** @type {NodeJS.ProcessEnv} */
    const env = { ...process.env, HEXCAVATOR_TEST_OUT: found, HEXCAVATOR_TEST_DATA: testdata, HEXCAVATOR_TEST_PORT: String(port) };
    delete env.ELECTRON_RUN_AS_NODE;
    const args = [
      `--user-data-dir=${path.join(own, "ud")}`,
      `--extensions-dir=${path.join(own, "ext")}`,
      `--extensionDevelopmentPath=${extension}`,
      `--extensionTestsPath=${path.join(__dirname, "index.js")}`,
      `--remote-debugging-port=${port}`,
      "--disable-updates",
      "--disable-gpu",
      "--no-sandbox",
      "--skip-welcome",
      "--skip-release-notes",
      testdata,
    ];
    const child = spawn(code, args, { env, stdio: ["ignore", "pipe", "pipe"] });
    let said = "";
    child.stdout.on("data", (d) => (said += d));
    child.stderr.on("data", (d) => (said += d));
    const status = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        child.kill();
        resolve("timed out");
      }, LIMIT);
      child.on("error", reject);
      child.on("exit", (c) => {
        clearTimeout(timer);
        resolve(c);
      });
    });
    const out = fs.existsSync(found) ? fs.readFileSync(found, "utf8") : "";
    process.stdout.write(out);
    if (!out || status !== 0 || /^FAIL/m.test(out)) {
      if (!out) {
        process.stderr.write(said);
      }
      throw new Error(`VS Code ended with ${status}`);
    }
  } finally {
    fs.rmSync(own, { recursive: true, force: true, maxRetries: 10, retryDelay: 500 });
  }
}

main().catch((e) => {
  console.error(e.message);
  process.exitCode = 1;
});
