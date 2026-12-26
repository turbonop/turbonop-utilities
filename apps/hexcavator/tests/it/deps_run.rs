//! `hexcavator deps --run`: our own program (tools/deps/run.c) run, and what
//! it loads beside what its files say. On Windows and Linux; that a server
//! runs nothing, everywhere.

use std::io::Write as _;
use std::process::{Command, Stdio};

use serde_json::Value;

#[cfg(any(windows, target_os = "linux"))]
use crate::deps::id;
use crate::deps::{hexcavator, testdata};

/// Copies a file. On Linux, by another process: what another test starts
/// meanwhile would have this one's open file, and Linux runs no program that
/// is open to write.
#[cfg(any(windows, target_os = "linux"))]
fn copy(from: &std::path::Path, to: &std::path::Path) {
    if cfg!(unix) {
        let status = Command::new("cp").arg(from).arg(to).status().unwrap();
        assert!(status.success());
    } else {
        std::fs::copy(from, to).unwrap();
    }
}

/// The program for this machine, if there is one: a copy, which can be run
/// whatever the checkout kept of its mode.
#[cfg(any(windows, target_os = "linux"))]
struct Program {
    directory: std::path::PathBuf,
    path: String,
}

#[cfg(any(windows, target_os = "linux"))]
impl Program {
    fn new(name: &str) -> Program {
        let system = if cfg!(windows) { "windows" } else { "linux" };
        let machine = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "x64"
        };
        let from = testdata(&format!("run/{system}-{machine}"));
        let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("deps-run-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        for f in std::fs::read_dir(from).unwrap() {
            let f = f.unwrap();
            copy(&f.path(), &directory.join(f.file_name()));
        }
        let path = directory.join(if cfg!(windows) { "run.exe" } else { "run" });
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(&path, mode).unwrap();
        }
        Program {
            path: path.to_str().unwrap().into(),
            directory,
        }
    }
}

#[cfg(any(windows, target_os = "linux"))]
impl Drop for Program {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// Long: other work may leave a program little of the machine.
#[cfg(any(windows, target_os = "linux"))]
const LONG: [&str; 3] = ["--run", "--time-limit", "120"];

#[cfg(any(windows, target_os = "linux"))]
fn library(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.dll")
    } else {
        format!("lib{name}.so")
    }
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn beside_what_its_files_say() {
    let program = Program::new("beside");
    let args = [&["--json"], &LONG[..], &[&program.path]].concat();
    let (code, out, err) = hexcavator(&args);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains(&format!("running {}", program.path)), "{err}");
    let g: Value = serde_json::from_str(&out).unwrap();
    let run = &g["run"];
    assert_eq!(
        (&run["ended"], &run["exitCode"]),
        (&"exited".into(), &3.into())
    );
    assert_eq!(run["complete"], true);
    let loaded = |name: &str| {
        let all = run["loaded"].as_array().unwrap();
        all.iter().find(|l| l["name"] == library(name))
    };
    let module = |v: &Value| g["modules"][id(v)]["name"].clone();
    for name in ["linked", "plugin"] {
        let l = loaded(name).unwrap();
        assert_eq!(module(&l["module"]), library(name), "{l}");
        assert_eq!(
            (&l["elsewhere"], &l["isSystem"]),
            (&false.into(), &false.into())
        );
    }
    // Only running it finds what a name made as it runs is of.
    let computed = loaded("computed").unwrap();
    assert!(computed["module"].is_null(), "{computed}");
    assert_eq!(computed["loadedHow"], "name");
    assert_eq!(module(&computed["askedBy"]["module"]), library("plugin"));
    assert_eq!(computed["askedBy"]["certainty"], "certain");
    // Only its files show what it didn't ask for.
    let not_seen = run["notSeen"].as_array().unwrap();
    let not_seen: Vec<Value> = not_seen.iter().map(module).collect();
    assert!(not_seen.contains(&library("unused").into()), "{not_seen:?}");
    for seen in ["plugin", "absent", "linked"] {
        assert!(!not_seen.contains(&library(seen).into()), "{not_seen:?}");
    }
    let failure = |kind: &str, name: &str| {
        let all = run["failures"].as_array().unwrap();
        let found = all.iter().find(|f| f["kind"] == kind && f["name"] == name);
        found.unwrap_or_else(|| panic!("{kind} {name}: {all:?}"))
    };
    let absent = failure("load", &library("absent"));
    assert_eq!(
        module(&absent["askedBy"]["module"]),
        g["modules"][0]["name"]
    );
    let lookup = failure("lookup", "plugin_absent");
    assert_eq!(lookup["library"], library("plugin"));
    if cfg!(windows) {
        failure("initializer", "refuses.dll");
        // (The function that calls, by what its code was seen to do.)
        let call = &absent["askedBy"];
        assert!(
            call["rva"].is_string() && call["function"].is_string(),
            "{call}"
        );
    }

    // Saved, it is read again whole.
    let saved = program.directory.join("graph.json");
    std::fs::write(&saved, out).unwrap();
    let saved = saved.to_str().unwrap();
    let (_, again, err) = hexcavator(&["--json", saved]);
    let again: Value = serde_json::from_str(&again).unwrap_or_else(|e| panic!("{e}: {err}"));
    assert_eq!(&again["run"], run);
    let (_, text, _) = hexcavator(&[saved]);
    for says in [
        "exited with status 3",
        "Found only by running it:",
        "Not loaded in this run:",
        "no symbol plugin_absent",
    ] {
        assert!(text.contains(says), "{says}: {text}");
    }
    // And isn't run again; and one that is damaged is refused.
    let (code, _, err) = hexcavator(&["--run", saved]);
    assert!(code == 2 && err.contains("saved graph"), "{code}: {err}");
    let refused = |change: &dyn Fn(&mut Value), why: &str| {
        let mut v = g.clone();
        change(&mut v["run"]);
        std::fs::write(saved, v.to_string()).unwrap();
        let (code, _, err) = hexcavator(&[saved]);
        assert!(code == 3 && err.contains(why), "{why}: {code}: {err}");
    };
    refused(&|r| r["loaded"][0]["module"] = 999.into(), "no module 999");
    refused(&|r| r["notSeen"] = vec![999].into(), "no module 999");
    refused(&|r| r["ended"] = "x".into(), "way that a program ends");
    refused(&|r| r["exitCode"] = Value::Null, "way that a program ends");
    refused(
        &|r| r["loaded"][0]["loadedHow"] = "x".into(),
        "way to be loaded",
    );
    refused(
        &|r| r["failures"][0]["kind"] = "x".into(),
        "thing that fails",
    );
}

/// What follows `--` is its arguments; and it doesn't outlive its time.
#[cfg(any(windows, target_os = "linux"))]
#[test]
fn its_arguments_and_its_time() {
    let program = Program::new("arguments");
    let (code, out, err) = hexcavator(&[
        "--run",
        "--time-limit",
        "2",
        &program.path,
        "--",
        "-x",
        "wait",
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("ended after 2 seconds, still running"),
        "{out}"
    );
    let args = [&LONG[..], &[&program.path, "--", "crash"]].concat();
    let (_, out, _) = hexcavator(&args);
    assert!(out.contains("It crashed"), "{out}");
    // One that can't start is an answer of no.
    std::fs::remove_file(program.directory.join(library("linked"))).unwrap();
    let args = [&LONG[..], &[&program.path]].concat();
    let (code, out, _) = hexcavator(&args);
    assert_eq!(code, 1);
    assert!(out.contains("didn't let it start"), "{out}");
}

/// What can't be run, or can't be asked with it, isn't.
#[test]
fn what_is_not_run() {
    let file = |name: &str| testdata(name).to_str().unwrap().to_string();
    let other = if cfg!(windows) {
        "run/linux-x64/run"
    } else {
        "run/windows-x64/run.exe"
    };
    let own = if cfg!(windows) {
        "run/windows-x64/run.exe"
    } else {
        "run/linux-x64/run"
    };
    let dll = "run/windows-x64/plugin.dll";
    for (args, code, why) in [
        (
            vec!["--run".to_string(), file(other)],
            2,
            "another system's",
        ),
        (
            vec!["--run".into(), file(dll)],
            2,
            if cfg!(windows) {
                "a library"
            } else {
                "another"
            },
        ),
        (
            vec!["--run".into(), "--csv".into(), file(own)],
            2,
            "not both",
        ),
        (
            vec!["--run".into(), "--base".into(), file(own), file(own)],
            2,
            "--base",
        ),
        (
            vec!["--run".into(), "--time-limit".into(), "0".into(), file(own)],
            2,
            "seconds",
        ),
        (
            vec!["--time-limit".into(), "3".into(), file(own)],
            2,
            "is for --run",
        ),
    ] {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let (got, out, err) = hexcavator(&args);
        assert!(got == code && err.contains(why), "{args:?}: {got}: {err}");
        assert_eq!(out, "", "{args:?}");
    }
}

/// Neither server runs a program, whatever a request allows; and an agent
/// isn't told that it could ask.
#[test]
fn no_server_runs_a_program() {
    let own = if cfg!(windows) {
        "run/windows-x64/run.exe"
    } else {
        "run/linux-x64/run"
    };
    let image = testdata(own).to_str().unwrap().to_string();
    let ask = |server: &str, request: &Value| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .arg(server)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{request}").unwrap();
        String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
    };
    for run in ["--run", "-run"] {
        let request = serde_json::json!({
            "id": 1, "writes": true, "args": ["deps", run, "--json", image],
        });
        let answer: Value = serde_json::from_str(&ask("serve", &request)).unwrap();
        assert_eq!(answer["code"], 3, "{answer}");
        assert_eq!(answer["stdout"], "");
        let why = answer["stderr"].as_str().unwrap();
        assert!(why.contains("only the command line"), "{why}");
    }
    let call = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "deps", "arguments": { "image": image, "run": true } },
    });
    let answer = ask("mcp", &call);
    assert!(answer.contains("no argument is named 'run'"), "{answer}");
    let list = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let list: Value = serde_json::from_str(&ask("mcp", &list)).unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    let deps = tools
        .iter()
        .find(|t| t["name"] == "deps")
        .unwrap()
        .to_string();
    assert!(
        deps.contains("follow-dynamic") && !deps.contains("--run"),
        "{deps}"
    );
    assert!(
        !deps.contains("\"run\"") && !deps.contains("time-limit"),
        "{deps}"
    );
}
