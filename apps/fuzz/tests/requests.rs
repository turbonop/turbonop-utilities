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
    let asked: BTreeSet<String> = parsed(&seeds)
        .iter()
        .filter_map(|v| Some(v["args"][0].as_str()?.to_string()))
        .collect();
    for name in hexcavator::command_names() {
        assert!(asked.contains(name), "{name}");
    }
    // (With their options: this many at least, by the commands' help.)
    assert!(seeds.len() > 200, "{}", seeds.len());

    let asked: BTreeSet<String> = parsed(&mcp_seeds())
        .iter()
        .filter_map(|v| Some(v["params"]["name"].as_str()?.to_string()))
        .collect();
    assert!(asked.len() >= 13, "{asked:?}");
}

/// Every command reads damaged files in some target (the `serve` target's
/// are whole): each is named by the targets' source.
#[test]
fn every_command_is_run_by_a_target() {
    let source = include_str!("../src/lib.rs");
    // (Those that read no file.)
    let without = ["serve", "mcp", "help", "version", "licenses"];
    for name in hexcavator::command_names().filter(|n| !without.contains(n)) {
        let runs = source.contains(&format!("hexcavator(&[\"{name}\""))
            || source.contains(&format!("hexcavator(&[\n        \"{name}\""))
            || source.contains(&format!("hexcavator(&[\r\n        \"{name}\""))
            || source.contains(&format!("run(\"{name}\""));
        assert!(runs, "no target runs `hexcavator {name}`");
    }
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
    assert!(refused(&["resources", "-save", "x", "new.bin"]));
    assert!(refused(&["deps", "nonesuch.exe"]));
    assert!(!refused(&["size", "-json", "nonesuch.exe", "std::vector"]));
    let tool = json!({"params": {"name": "symbols", "arguments": {"path": there}}});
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
