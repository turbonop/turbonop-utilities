// The command lines shown and copied (lib/hexcavator.js's commandLine), typed
// in the shells they are written for, as this machine has them: a program
// gets exactly the names given, whatever is in them, and nothing else runs.
// `node test/quote.test.js`.
"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");
const h = require(path.join(__dirname, "..", "lib", "hexcavator.js"));

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

// Names as files and symbols have them, and as one made to do harm might.
const NAMES = [
  "main",
  "C:\\a b\\x.exe",
  "C:\\dir with space\\",
  "/usr/bin/a.out",
  "main(int, char**)",
  "std::vector<int, std::allocator<int>>::push_back(int&&)",
  "-[NSString stringWithFormat:]",
  "-a.b",
  "--",
  "--%",
  "",
  " ",
  "`string'",
  "operator\"\" _x",
  'say "hi there"',
  'a\\"b c\\\\"',
  'a\\\\"b c',
  '"',
  '" "',
  '\\" \\\\" \\\\\\',
  'x" --save here out "',
  "$(echo PWNED)",
  "`echo PWNED`",
  "$env:PATH ${HOME} $HOME",
  "'; echo PWNED; '",
  "'\\''; echo PWNED; '\\''",
  "\\'; echo PWNED; \\'",
  '"; echo PWNED; "',
  '" & echo PWNED & "',
  "a & echo PWNED",
  "a && echo PWNED | more > out",
  "%PATH%",
  "%PATH:~0,3%",
  '%PATH:;=" & echo PWNED & "%',
  '"%OS%" ^& echo PWNED',
  "100%",
  "^",
  "a^b!c!",
  "!!",
  "~",
  "*",
  "?[a-z]",
  "@args",
  "#comment",
  "a,b;c=d",
  "{1..3}",
  "0x10",
  "1kb",
  "1e3",
  "<query>",
];
// (Quotes PowerShell takes for its own; letters past ASCII.)
const UNICODE = ["\u2019; echo PWNED; \u2018", "\u201a\u201b", "\u201c x \u201d", "größe\u{1f600}"];
// (Characters a terminal acts on: Enter, Escape, the end of a paste, Ctrl+C.)
const CONTROLS = ["a\necho PWNED\n", "a\r\necho PWNED\r\n", "\x1b[201~\recho PWNED\r", "a\tb\x03\x15", "q'\n\"\\\n", "\x9b31m\x7f"];

const ECHO = "process.stdout.write(JSON.stringify(process.argv.slice(1)) + String.fromCharCode(10))";

/** What the program is given when `line` is run by `run` (its standard output, a line of JSON). */
function given(run, line) {
  const r = run(line);
  assert.ok(!r.error, r.error && r.error.message);
  const lines = String(r.stdout).split(/\r?\n/).filter((l) => l.trim());
  const json = lines.filter((l) => l.startsWith("["));
  assert.strictEqual(json.length, 1, `${line}\n${r.stdout}${r.stderr}`);
  assert.ok(!lines.some((l) => /^PWNED/.test(l.trim())), `${line}\n${r.stdout}`);
  return JSON.parse(json[0]);
}

// (A script to print its arguments, in a folder whose name needs quoting.)
const dir = fs.mkdtempSync(path.join(require("os").tmpdir(), "hexc quote "));
const echo = path.join(dir, "echo args.js");
fs.writeFileSync(echo, ECHO.replace("slice(1)", "slice(2)"));

const onPath = (name) => (process.env.PATH || "").split(path.delimiter).map((d) => path.join(d, name)).find((p) => fs.existsSync(p));
const options = { encoding: "utf8", windowsHide: true, timeout: 60000, env: Object.assign({}, process.env, { MSYS_NO_PATHCONV: "1", MSYS2_ARG_CONV_EXCL: "*" }) };
const shells = [];
if (process.platform === "win32") {
  const encoded = (exe) => (line) =>
    spawnSync(exe, ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(`$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; ${line}`, "utf16le").toString("base64")], options);
  shells.push({ name: "powershell", names: [...NAMES, ...UNICODE, ...CONTROLS], run: encoded("powershell.exe") });
  if (onPath("pwsh.exe")) {
    shells.push({ name: "pwsh", names: [...NAMES, ...UNICODE, ...CONTROLS], run: encoded("pwsh.exe") });
  }
  // (Typed at its prompt, not in a batch file, where %% is otherwise read.)
  shells.push({ name: "cmd", names: NAMES, run: (line) => spawnSync("cmd.exe", ["/d", "/q"], { ...options, input: `prompt $_\r\n${line}\r\n` }) });
}
for (const name of ["bash", "zsh", "fish"]) {
  // (Not System32's nor WindowsApps' bash, which is WSL.)
  const exe = process.platform === "win32" ? [`C:\\Program Files\\Git\\bin\\${name}.exe`].find((p) => fs.existsSync(p)) : onPath(name);
  if (exe) {
    shells.push({ name: h.shellOf(exe), exe, names: [...NAMES, ...UNICODE, ...CONTROLS], run: (line) => spawnSync(exe, [], { ...options, input: line + "\n" }) });
  }
}
// (A shell with no $'...', as dash: names with control characters are wrong
// there, and still do nothing.)
const sh = process.platform === "win32" ? "C:\\Program Files\\Git\\usr\\bin\\dash.exe" : "/bin/sh";
if (fs.existsSync(sh)) {
  // (Git's dash, by itself, finds a program by a path with slashes only.)
  const run = (line) => spawnSync(sh, [], { ...options, input: line.replace(process.execPath, process.execPath.replace(/\\/g, "/")) + "\n" });
  shells.push({ name: "sh", exe: sh, names: [...NAMES, ...UNICODE], run });
  test(`${sh}: names with control characters are one argument`, () => {
    for (const n of CONTROLS) {
      assert.strictEqual(given(run, h.commandLine(process.execPath, [echo, n, "end"], "sh")).length, 2);
    }
  });
}

for (const { name, exe, names, run } of shells) {
  test(`${exe || name}: a program is given the names as they are`, () => {
    // (All at once; then, if not so, each by itself, to say which.)
    const line = (args) => h.commandLine(process.execPath, [echo, ...args], name);
    let all;
    try {
      all = given(run, line(names));
    } catch {
      all = null;
    }
    if (JSON.stringify(all) !== JSON.stringify(names)) {
      for (const n of names) {
        assert.deepStrictEqual(given(run, line([n, "end"])), [n, "end"], line([n, "end"]));
      }
      assert.deepStrictEqual(all, names);
    }
  });
}

test("no command line holds a character the terminal would act on", () => {
  for (const shell of ["powershell", "pwsh", "cmd", "sh", "fish"]) {
    for (const n of CONTROLS) {
      const line = h.commandLine("hexcavator", ["about", "a.exe", n], shell);
      assert.doesNotMatch(line, /[\x00-\x1f\x7f-\x9f]/, `${shell}: ${JSON.stringify(line)}`);
    }
  }
  // (cmd can't be given one: a ? in its place.)
  assert.strictEqual(h.quote("a\nb & c", "cmd"), '"a?b & c"');
  if (process.platform === "win32") {
    const cmd = shells.find((s) => s.name === "cmd");
    for (const n of CONTROLS) {
      assert.deepStrictEqual(given(cmd.run, h.commandLine(process.execPath, [echo, n], "cmd")), [n.replace(/[\x00-\x1f\x7f-\x9f]/g, "?")]);
    }
  }
});

test("plain names are left plain, others read well", () => {
  for (const shell of ["powershell", "cmd"]) {
    assert.strictEqual(h.commandLine("C:\\t\\hexcavator.exe", ["refs", "-n", "0", "C:\\b\\x.exe", "--", "y.exe"], shell), "C:\\t\\hexcavator.exe refs -n 0 C:\\b\\x.exe -- y.exe");
  }
  assert.strictEqual(h.commandLine("hexcavator", ["size", "/b/x"], "sh"), "hexcavator size /b/x");
  assert.strictEqual(h.commandLine("C:\\a b\\h.exe", ["why", "a.exe", "main(int, char**)"], "powershell"), "& 'C:\\a b\\h.exe' why a.exe 'main(int, char**)'");
  assert.strictEqual(h.commandLine("C:\\a b\\h.exe", ["why", "a.exe", "main(int, char**)"], "cmd"), '"C:\\a b\\h.exe" why a.exe "main(int, char**)"');
  assert.strictEqual(h.commandLine("/a b/h", ["why", "a.exe", "`string'"], "sh"), "'/a b/h' why a.exe '`string'\\'''");
});

test("which shell the terminal's is", () => {
  const of = (s, p) => h.shellOf(s, p);
  assert.strictEqual(of("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "win32"), "powershell");
  assert.strictEqual(of("C:\\Program Files\\PowerShell\\7\\pwsh.exe", "win32"), "pwsh");
  assert.strictEqual(of("/usr/bin/pwsh", "linux"), "pwsh");
  assert.strictEqual(of("C:\\WINDOWS\\System32\\cmd.exe", "win32"), "cmd");
  assert.strictEqual(of("C:\\Program Files\\Git\\bin\\bash.exe", "win32"), "sh");
  assert.strictEqual(of("/bin/zsh", "darwin"), "sh");
  assert.strictEqual(of("/usr/bin/fish", "linux"), "fish");
  // Not known (or not said, as in the web version): the platform's.
  assert.strictEqual(of("", "win32"), "powershell");
  assert.strictEqual(of(undefined, "linux"), "sh");
});

let failed = 0;
for (const [name, fn] of tests) {
  try {
    fn();
    console.log(`ok   ${name}`);
  } catch (e) {
    failed++;
    console.log(`FAIL ${name}\n${e.stack}`);
  }
}
fs.rmSync(dir, { recursive: true, force: true });
console.log(failed ? `${failed} failed` : "all passed");
process.exit(failed ? 1 : 0);
