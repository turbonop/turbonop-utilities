//! Building with cargo, and what it built.

use std::io::BufRead;
use std::process::{Command, Stdio};

use serde_json::Value;

/// Runs `cargo build` with `options`, and gives the path of the program it
/// built.
pub fn program(options: &[String]) -> Result<String, String> {
    // (Cargo says which it is, to what it runs.)
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut child = Command::new(&cargo)
        .arg("build")
        .args(options)
        // (Errors and warnings as ever; the messages are ours.)
        .arg("--message-format=json-render-diagnostics")
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", cargo.display()))?;
    let mut built = Vec::new();
    if let Some(messages) = child.stdout.take() {
        for line in std::io::BufReader::new(messages).lines() {
            let line = line.map_err(|e| format!("cargo's messages: {e}"))?;
            built.extend(artifact(&line));
        }
    }
    let status = child.wait().map_err(|e| format!("cargo: {e}"))?;
    if !status.success() {
        return Err("cargo build failed".into());
    }
    chosen(built)
}

/// A program or a dynamic library that cargo built.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Artifact {
    /// How to ask for it alone (`--bin app`).
    option: String,
    /// Whether it is a program (else a library).
    program: bool,
    path: String,
}

/// What a line of cargo's messages says was built, if it is a program or a
/// dynamic library.
fn artifact(line: &str) -> Option<Artifact> {
    let message: Value = serde_json::from_str(line).ok()?;
    if message["reason"] != "compiler-artifact" {
        return None;
    }
    let target = &message["target"];
    let name = target["name"].as_str()?;
    let kinds = || target["kind"].as_array().into_iter().flatten();
    if let Some(path) = message["executable"].as_str() {
        let kind = kinds().find_map(Value::as_str)?;
        // (A build script is only run by cargo.)
        let kind = match kind {
            "custom-build" => return None,
            "bin" | "example" | "test" | "bench" => kind,
            _ => "bin",
        };
        return Some(Artifact {
            option: format!("--{kind} {name}"),
            program: true,
            path: path.to_string(),
        });
    }
    kinds()
        .any(|k| k == "cdylib" || k == "dylib")
        .then(|| {
            let files = message["filenames"].as_array()?;
            let dynamic = [".dll", ".so", ".dylib", ".wasm"];
            files
                .iter()
                .filter_map(Value::as_str)
                .find(|f| dynamic.iter().any(|e| f.ends_with(e)))
        })
        .flatten()
        .map(|path| Artifact {
            option: format!("--package {name} --lib"),
            program: false,
            path: path.to_string(),
        })
}

/// The one asked about: the only program, or (of a package with none) the
/// last library, which is built after those it depends on.
fn chosen(built: Vec<Artifact>) -> Result<String, String> {
    let (mut programs, mut libraries): (Vec<Artifact>, Vec<Artifact>) =
        built.into_iter().partition(|a| a.program);
    if programs.len() > 1 {
        let which: Vec<String> = programs
            .iter()
            .map(|p| format!("\n  {}", p.option))
            .collect();
        return Err(format!(
            "it builds {} programs: say which:{}",
            programs.len(),
            which.concat()
        ));
    }
    programs
        .pop()
        .or_else(|| libraries.pop())
        .map(|a| a.path)
        .ok_or_else(|| {
            "it builds no program, nor a dynamic library: --bin, --example, or --package says what to build"
                .into()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: &str, name: &str, executable: Option<&str>, files: &[&str]) -> String {
        serde_json::json!({
            "reason": "compiler-artifact",
            "target": { "name": name, "kind": [kind] },
            "executable": executable,
            "filenames": files,
        })
        .to_string()
    }

    #[test]
    fn what_was_built() {
        let read = |lines: &[String]| chosen(lines.iter().filter_map(|l| artifact(l)).collect());
        let script = message(
            "custom-build",
            "build-script-build",
            Some("b.exe"),
            &["b.exe"],
        );
        let library = message("lib", "core", None, &["libcore.rlib"]);
        let dynamic = message("cdylib", "plugin", None, &["plugin.dll.lib", "plugin.dll"]);
        let app = message("bin", "app", Some("app.exe"), &["app.exe", "app.pdb"]);
        let tool = message("bin", "tool", Some("tool.exe"), &["tool.exe"]);
        let noise = [
            "{}",
            "",
            "text",
            r#"{"reason":"build-finished","success":true}"#,
        ];
        let mut lines: Vec<String> = noise.map(str::to_string).to_vec();
        lines.extend([script.clone(), library.clone(), app.clone()]);
        assert_eq!(read(&lines).as_deref(), Ok("app.exe"));
        assert_eq!(
            read(&[dynamic.clone(), app.clone()]).as_deref(),
            Ok("app.exe")
        );
        assert_eq!(
            read(&[library.clone(), dynamic]).as_deref(),
            Ok("plugin.dll")
        );
        let several = read(&[app, tool]).unwrap_err();
        assert!(
            several.ends_with("say which:\n  --bin app\n  --bin tool"),
            "{several}"
        );
        assert!(read(&[script, library]).is_err());
    }
}
