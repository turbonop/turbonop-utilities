//! The requests `hexcavator serve` and `hexcavator mcp` are fuzzed with:
//! every command and tool is asked, and nothing outside the fixtures is.

use turbonop_global_alloc as _;

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Value, json};
use turbonop_fuzz::requests::{confined_lines, is_confined, mcp_seeds, serve_seeds};

fn parsed(seeds: &[Vec<u8>]) -> Vec<Value> {
    seeds
        .iter()
        .filter_map(|s| serde_json::from_slice(s).ok())
        .collect()
}

#[test]
fn every_command_and_tool_is_asked() {
    let seeds = serve_seeds();
    let asked: Vec<Vec<String>> = parsed(&seeds)
        .iter()
        .filter_map(|v| serde_json::from_value(v["args"].clone()).ok())
        .collect();
    for name in hexcavator::command_names() {
        let words: Vec<&str> = name.split(' ').collect();
        assert!(
            asked
                .iter()
                .any(|a| a.len() >= words.len() && a.iter().zip(&words).all(|(a, w)| a == w)),
            "{name}"
        );
    }
    // (With their options: this many at least, by the commands' help.)
    assert!(seeds.len() > 200, "{}", seeds.len());

    let asked: BTreeSet<String> = parsed(&mcp_seeds())
        .iter()
        .filter_map(|v| Some(v["params"]["name"].as_str()?.to_string()))
        .collect();
    assert!(asked.len() > 25, "{asked:?}");
}

/// Every command reads damaged files in some target (the `serve` target's
/// are whole): each is named by the targets' source.
#[test]
fn every_command_is_run_by_a_target() {
    let source = include_str!("../src/lib.rs");
    // (Those that read no file.)
    let without = ["serve", "mcp", "help", "version", "licenses", "completions"];
    for name in hexcavator::command_names().filter(|n| !without.contains(n)) {
        let name = name.replace(' ', "\", \"");
        let runs = source.contains(&format!("hexcavator(&[\"{name}\""))
            || source.contains(&format!("hexcavator(&[\n        \"{name}\""))
            || source.contains(&format!("hexcavator(&[\r\n        \"{name}\""))
            || source.contains(&format!("run(\"{name}\""))
            || source.contains(&format!("vec![\"{name}\""));
        assert!(runs, "no target runs `hexcavator {name}`");
    }
}

/// The seeds are command lines their commands take: one that is refused
/// (an option renamed, say) seeds nothing.
#[test]
fn seeds_are_used_as_their_commands_say() {
    let directory =
        std::env::temp_dir().join(format!("turbonop-fuzz-seeds-{}", std::process::id()));
    let scratch = turbonop_fuzz::Scratch {
        dir: directory.clone(),
    };
    let mut refused = Vec::new();
    // (The first three are requests that aren't, or that are cancelled.)
    for seed in serve_seeds().into_iter().skip(3) {
        for line in turbonop_fuzz::requests::sent(&seed, &scratch) {
            let answer = hexcavator::serve_in_process(&line);
            let answer: Value = serde_json::from_slice(&answer).expect("an answer");
            if answer["code"] == 2 {
                let why = answer["stderr"].as_str().unwrap_or_default();
                let why = why.lines().next().unwrap_or_default();
                let args = String::from_utf8_lossy(&seed);
                refused.push(format!("{args}: {why}"));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&directory);
    assert!(refused.is_empty(), "{}", refused.join("\n"));
}

#[test]
fn requests_name_fixtures_or_nothing() {
    let directory = std::env::temp_dir().join("turbonop-fuzz-no-such-directory");
    let there = std::env::current_exe().expect("this program's path");
    let there = there.to_string_lossy();
    let refused = |args: &[&str]| !is_confined(&json!({ "args": args }), &directory);
    assert!(refused(&["size", &there]));
    assert!(refused(&["size", &format!("--debug={there}")]));
    assert!(refused(&["size", &format!("-x:{there}")]));
    // (The directory a test runs in.)
    assert!(refused(&["size", "Cargo.toml"]));
    assert!(refused(&["batch", "-r", "."]));
    assert!(refused(&["batch", "/"]));
    assert!(refused(&["size", r"\\server\share\app.exe"]));
    assert!(refused(&["size", "//server/share/app.exe"]));
    assert!(refused(&["size", "con"]));
    assert!(refused(&["size", "a/NUL.txt"]));
    for save in ["-save", "--save", "--save=new.bin"] {
        assert!(refused(&["resources", "--show", "x", save, "new.bin"]));
    }
    assert!(refused(&["deps", "nonesuch.exe"]));
    let root = directory.to_string_lossy().replace('\\', "/");
    assert!(!refused(&["deps", "--sysroot", &root, "nonesuch.exe"]));
    assert!(refused(&[
        "deps",
        "--sysroot",
        &root,
        "--sysroot=",
        "nonesuch.exe"
    ]));
    assert!(refused(&["deps", "-L", "--sysroot", &root, "nonesuch.exe"]));
    assert!(!refused(&["size", "-json", "nonesuch.exe", "std::vector"]));
    let tool = json!({"params": {"name": "symbols", "arguments": {"image": there}}});
    assert!(!is_confined(&tool, &directory));

    let lines = |s: &str| confined_lines(s.as_bytes(), &directory);
    assert_eq!(lines("{\"args\": [\"size\", \"@shop.exe\"]}").len(), 1);
    // Out of the fixtures' directory, and back in.
    let up = "{\"args\": [\"size\", \"@files/../..\"]}";
    std::fs::create_dir_all(&directory).expect("a directory");
    let out = lines(up);
    let _ = std::fs::remove_dir(&directory);
    assert!(out.is_empty());
    // (What isn't JSON runs nothing, and is sent.)
    assert_eq!(lines("Cargo.toml\n\n@shop.exe").len(), 2);
}

#[test]
fn requests_are_answered() {
    let scratch = turbonop_fuzz::Scratch {
        dir: std::env::temp_dir().join(format!("turbonop-fuzz-requests-{}", std::process::id())),
    };
    let several = |all: Vec<Vec<u8>>| all.iter().step_by(17).cloned().collect::<Vec<_>>();
    for seed in several(serve_seeds()) {
        turbonop_fuzz::requests::serve(&seed, &scratch);
    }
    for seed in several(mcp_seeds()) {
        turbonop_fuzz::requests::mcp(&seed, &scratch);
    }
    let _ = std::fs::remove_dir_all(Path::new(&scratch.dir));
}

/// Requests and their cancellations, answered as the targets say they are.
#[test]
fn cancelled_requests_are_answered_as_the_targets_say() {
    let directory =
        std::env::temp_dir().join(format!("turbonop-fuzz-cancelled-{}", std::process::id()));
    let scratch = turbonop_fuzz::Scratch {
        dir: directory.clone(),
    };
    let is_one = |s: &&Vec<u8>| String::from_utf8_lossy(s).contains("cancel");
    let (serve, mcp) = (serve_seeds(), mcp_seeds());
    let one = serve.iter().find(is_one).expect("a seed that cancels");
    turbonop_fuzz::requests::serve(one, &scratch);
    let one = mcp.iter().find(is_one).expect("a seed that cancels");
    turbonop_fuzz::requests::mcp(one, &scratch);
    let _ = std::fs::remove_dir_all(&directory);
}
