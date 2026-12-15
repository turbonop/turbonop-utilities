//! The personalities run on archives made in a scratch directory, against
//! what docs/clean-room/ar-commands.md says each tool prints, writes, and
//! returns (the cases of tools/clean-room/ar/command_experiments.py that
//! don't need the real tools: those run in WSL, `compare.py`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::run::{Env, Outcome, Stdin, run};
use super::{Flavor, flavor};

/// A scratch directory, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let p =
            std::env::temp_dir().join(format!("turbonop-lib-unix-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }

    fn write(&self, name: &str, data: &[u8]) {
        let p = self.0.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.0.join(name)).unwrap()
    }

    fn env(&self, stdin: Option<&str>) -> Env {
        let mut vars = BTreeMap::new();
        vars.insert("TZ".to_string(), "UTC".to_string());
        Env {
            cwd: self.0.clone(),
            vars,
            stdin: stdin.map_or(Stdin::None, |s| Stdin::Bytes(s.as_bytes().to_vec())),
            now: Some(1_000_000_000),
        }
    }

    /// Runs `tool` (`ar`, `ranlib`, `llvm-ar`, `llvm-ranlib`).
    fn run(&self, tool: &str, args: &[&str]) -> Outcome {
        self.run_in(tool, args, None)
    }

    fn run_in(&self, tool: &str, args: &[&str], stdin: Option<&str>) -> Outcome {
        let f = flavor(tool).unwrap();
        let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
        run(f, tool, &args, &self.env(stdin))
    }

    /// Runs and checks the status and what was printed.
    fn check(&self, tool: &str, args: &[&str], out: &str, err: &str, code: i32) {
        let o = self.run(tool, args);
        assert_eq!(
            (
                String::from_utf8_lossy(&o.stdout).as_ref(),
                o.stderr.as_str(),
                o.exit
            ),
            (out, err, code),
            "{tool} {}",
            args.join(" ")
        );
    }

    /// The member names `ar t` lists.
    fn members(&self, archive: &str) -> String {
        let o = self.run("ar", &["t", archive]);
        assert_eq!(o.exit, 0, "{}", o.stderr);
        String::from_utf8_lossy(&o.stdout)
            .trim_end()
            .replace('\n', ",")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn path_exists(d: &Dir, name: &str) -> bool {
    Path::new(&d.0.join(name)).exists()
}

/// Files `a`, `b`, `c` (each its name and a newline) and `t.a` of them.
fn abc(d: &Dir, tool: &str) {
    for n in ["a", "b", "c"] {
        d.write(n, format!("{n}\n").as_bytes());
    }
    let o = d.run(tool, &["qc", "t.a", "a", "b", "c"]);
    assert_eq!(o.exit, 0, "{}", o.stderr);
}

#[test]
fn personalities() {
    assert_eq!(flavor("ar"), Some(Flavor::GnuAr));
    assert_eq!(
        super::executable("ar"),
        Some(super::Executable::Gnu(Flavor::GnuAr))
    );
    assert_eq!(
        super::executable("llvm-ranlib.exe"),
        Some(super::Executable::Llvm)
    );
    assert_eq!(super::executable("turbonop-lib"), None);
}

/// E-TABLE, E-TV-FORMAT, E-DETERMINISTIC.
#[test]
fn tables() {
    for tool in ["ar", "llvm-ar"] {
        let d = Dir::new(&format!("table-{tool}"));
        abc(&d, tool);
        d.check(tool, &["t", "t.a"], "a\nb\nc\n", "", 0);
        d.check(tool, &["tO", "t.a"], "a 0x44\nb 0x82\nc 0xc0\n", "", 0);
        d.check(
            tool,
            &["tv", "t.a", "c"],
            "rw-r--r-- 0/0      2 Jan  1 00:00 1970 c\n",
            "",
            0,
        );
        let bytes = d.read("t.a");
        assert_eq!(&bytes[..8], b"!<arch>\n");
        assert_eq!(bytes.len(), 8 + 3 * 62);
    }
    let d = Dir::new("table-names");
    abc(&d, "ar");
    d.check(
        "ar",
        &["t", "t.a", "c", "zz", "a"],
        "c\na\n",
        "ar: warning: 'zz' was not found\n",
        0,
    );
    d.check("ar", &["dv", "t.a", "zz"], "'zz' was not found\n", "", 0);
    d.check(
        "ar",
        &["--target=bogus", "t", "t.a"],
        "",
        "ar: error: t.a: unknown target\n",
        1,
    );
    d.check(
        "ar",
        &["mv", "t.a", "zz"],
        "",
        "ar: error: 'zz' was not found in t.a\n",
        1,
    );
    d.check(
        "ranlib",
        &["-t", "t.a"],
        "",
        "ranlib: error: t.a: no symbol index to update\n",
        1,
    );
    d.check(
        "llvm-ar",
        &["t", "t.a", "c", "zz", "a"],
        "a\nc\n",
        "llvm-ar: error: 'zz' was not found\n",
        1,
    );
}

/// E-CREATE, E-NAME, E-NOT-ARCHIVE.
#[test]
fn creating_and_missing() {
    let d = Dir::new("create");
    d.write("a", b"a\n");
    d.check(
        "ar",
        &["r", "n1.a", "a"],
        "",
        "ar: warning: creating n1.a\n",
        0,
    );
    d.check(
        "ar",
        &["rv", "n2.a", "a"],
        "a - a\n",
        "ar: warning: creating n2.a\n",
        0,
    );
    d.check(
        "llvm-ar",
        &["r", "n3.a", "a"],
        "",
        "llvm-ar: warning: creating n3.a\n",
        0,
    );
    d.check(
        "ar",
        &["t", "n7.a"],
        "",
        "ar: error: unable to load 'n7.a': No such file or directory\n",
        9,
    );
    d.check(
        "ar",
        &["s", "n7.a"],
        "",
        "ar: error: unable to open 'n7.a': No such file or directory\n",
        1,
    );
    d.check(
        "llvm-ar",
        &["t", "n7.a"],
        "",
        "llvm-ar: error: unable to load 'n7.a': No such file or directory\n",
        1,
    );
    d.check(
        "ar",
        &["m", "n6.a", "a"],
        "",
        "ar: warning: creating n6.a\nar: error: 'a' was not found in n6.a\n",
        1,
    );
    d.write("junk", b"not an archive\n");
    d.check(
        "ar",
        &["t", "junk"],
        "",
        "ar: error: junk: The file was not recognized as a valid object file\n",
        1,
    );
    d.check(
        "llvm-ar",
        &["t", "junk"],
        "",
        "llvm-ar: error: unable to load 'junk': file too small to be an archive\n",
        1,
    );
    d.check(
        "ar",
        &["rc", "new.a", "a", "missing"],
        "",
        "ar: error: missing: No such file or directory\n",
        1,
    );
    assert!(!path_exists(&d, "new.a"));
    assert_eq!(d.members("n1.a"), "a");
}

/// E-POSITION, E-MOVE, E-DELETE, E-QUICK.
#[test]
fn orders() {
    for (tool, relpos_replaced) in [("ar", "a,b,d,c"), ("llvm-ar", "a,c,d,b")] {
        let d = Dir::new(&format!("order-{tool}"));
        let fresh = || {
            let _ = std::fs::remove_file(d.0.join("t.a"));
            abc(&d, tool);
            d.write("d", b"d\n");
        };
        fresh();
        assert_eq!(d.run(tool, &["ra", "a", "t.a", "d"]).exit, 0);
        assert_eq!(d.members("t.a"), "a,d,b,c");
        fresh();
        assert_eq!(d.run(tool, &["rb", "a", "t.a", "d", "c"]).exit, 0);
        assert_eq!(d.members("t.a"), "d,c,a,b");
        fresh();
        assert_eq!(d.run(tool, &["ri", "c", "t.a", "b"]).exit, 0);
        assert_eq!(d.members("t.a"), "a,b,c");
        fresh();
        assert_eq!(d.run(tool, &["ra", "b", "t.a", "b", "d"]).exit, 0);
        assert_eq!(d.members("t.a"), relpos_replaced);
        fresh();
        assert_eq!(d.run(tool, &["ma", "b", "t.a", "c", "a"]).exit, 0);
        assert_eq!(d.members("t.a"), "b,a,c");
        fresh();
        assert_eq!(d.run(tool, &["q", "t.a", "a", "a"]).exit, 0);
        assert_eq!(d.run(tool, &["d", "t.a", "a", "a"]).exit, 0);
        assert_eq!(d.members("t.a"), "b,c,a");
    }
    let d = Dir::new("order-qs");
    abc(&d, "ar");
    d.write("d", b"d\n");
    d.check("ar", &["qsv", "t.a", "a", "d"], "r - a\na - d\n", "", 0);
    assert_eq!(d.members("t.a"), "a,b,c,d");
}

/// E-PRINT, E-EXTRACT.
#[test]
fn printing_and_extracting() {
    let d = Dir::new("print");
    abc(&d, "ar");
    d.check("ar", &["p", "t.a"], "a\nb\nc\n", "", 0);
    d.check(
        "ar",
        &["pv", "t.a", "a", "c"],
        "\n<a>\n\na\n\n<c>\n\nc\n",
        "",
        0,
    );
    d.check(
        "llvm-ar",
        &["pv", "t.a", "a", "c"],
        "Printing a\na\nPrinting c\nc\n",
        "",
        0,
    );
    d.check("llvm-ar", &["p", "t.a", "c", "a"], "a\nc\n", "", 0);
    std::fs::remove_file(d.0.join("b")).unwrap();
    d.check("ar", &["xv", "t.a", "b"], "x - b\n", "", 0);
    assert_eq!(d.read("b"), b"b\n");
}

/// E-COMBO, E-DASH, E-HELP, E-VER: parse results end to end.
#[test]
fn usage() {
    let d = Dir::new("usage");
    let o = d.run("ar", &[]);
    assert_eq!(o.exit, 1);
    assert!(o.stderr.starts_with("Usage: ar [-]<operation>"));
    let o = d.run("ar", &["--help"]);
    assert!(
        String::from_utf8_lossy(&o.stdout)
            .ends_with("Report bugs to <https://github.com/turbonop/turbonop-utilities/issues>\n")
    );
    let o = d.run("llvm-ar", &["t"]);
    assert_eq!(
        (o.stderr.as_str(), o.exit),
        ("llvm-ar: error: an archive name must be specified\n", 1)
    );
    assert!(String::from_utf8_lossy(&o.stdout).starts_with("Usage: llvm-ar "));
    let o = d.run("llvm-ranlib", &["-h"]);
    assert!(String::from_utf8_lossy(&o.stdout).starts_with("Usage: llvm-ranlib "));
    // turbonop-lib's own banner, never the real tools'.
    let banner = |what: &str, tool: &str| {
        format!(
            "turbonop-lib {} (TurboNOP), {what} compatible with {tool}\n",
            env!("CARGO_PKG_VERSION")
        )
    };
    let ar = banner("an archiver", "GNU ar");
    let ranlib = banner("an archive indexer", "GNU ranlib");
    let llvm_ar = banner("an archiver", "llvm-ar");
    let llvm_ranlib = banner("an archive indexer", "llvm-ranlib");
    d.check("ar", &["--version"], &ar, "", 0);
    d.check("ar", &["tV", "x.a"], &ar, "", 0);
    d.check("ranlib", &["-v"], &ranlib, "", 0);
    d.check("llvm-ar", &["--version"], &llvm_ar, "", 0);
    d.check("llvm-ar", &["V"], &llvm_ar, "", 0);
    d.check("llvm-ranlib", &["-V"], &llvm_ranlib, "", 0);
}

/// E-RSP-SPECIAL, E-RSP-NEST.
#[test]
fn response_files() {
    for tool in ["ar", "llvm-ar"] {
        let d = Dir::new(&format!("rsp-{tool}"));
        d.write("a", b"x");
        d.write("b", b"x");
        d.write("ops", b"rc");
        assert_eq!(d.run(tool, &["@ops", "o.a", "a"]).exit, 0);
        assert_eq!(d.members("o.a"), "a");
        d.write("d1/outer", b"b @inner");
        d.write("inner", b"a");
        assert_eq!(d.run(tool, &["qc", "t.a", "@d1/outer"]).exit, 0);
        assert_eq!(d.members("t.a"), "b,a");
    }
}

/// E-MRI-GNU, E-MRI-LLVM (a few of their cases).
#[test]
fn mri_scripts() {
    let d = Dir::new("mri");
    for n in ["a", "b", "c", "d"] {
        d.write(n, format!("{n}\n").as_bytes());
    }
    let o = d.run_in(
        "ar",
        &["-M"],
        Some("create out.a\naddmod a\naddmod b\nsave\nend\n"),
    );
    assert_eq!((o.exit, o.stderr.as_str()), (0, ""));
    assert_eq!(d.members("out.a"), "b,a");
    let o = d.run_in(
        "ar",
        &["-M"],
        Some("create out.a\nfoo bar\naddmod a\nsave\n"),
    );
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        "script line 2: syntax error\nscript line 2: syntax error\n"
    );
    let o = d.run_in("ar", &["-M"], Some("addmod a\n"));
    assert_eq!(
        (o.stderr.as_str(), o.exit),
        (
            "ar: error: script line 1: no output archive has been opened\n",
            9
        )
    );
    let o = d.run_in(
        "llvm-ar",
        &["-M"],
        Some("create l.a\naddmod a\naddmod b\nsave\nend\n"),
    );
    assert_eq!((o.exit, o.stderr.as_str()), (0, ""));
    assert_eq!(d.members("l.a"), "a,b");
    let o = d.run_in("llvm-ar", &["-M"], Some("\n\n* c\ncreate x.a\nbogus\n"));
    assert_eq!(
        (o.stderr.as_str(), o.exit),
        ("llvm-ar: error: script line 5: unknown command: bogus\n", 1)
    );
    for t in std::fs::read_dir(&d.0).unwrap() {
        let n = t.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!n.starts_with("st") || n.len() != 8, "{n} left behind");
    }
}

/// E-MRI-GNU's errors, in turbonop-lib's words.
#[test]
fn gnu_mri_messages() {
    let d = Dir::new("mri-messages");
    d.write("a", b"a\n");
    assert_eq!(d.run("ar", &["qc", "out.a", "a"]).exit, 0);
    let gnu = |script: &str| {
        let o = d.run_in("ar", &["-M"], Some(script));
        (
            String::from_utf8_lossy(&o.stdout).into_owned(),
            o.stderr,
            o.exit,
        )
    };
    assert_eq!(
        gnu("open nope.a\naddmod a\nsave\n"),
        (
            String::new(),
            "ar: error: script line 1: could not open library nope.a\n".into(),
            9
        )
    );
    assert_eq!(
        gnu("create out.a\naddlib zz.a\nsave\n"),
        (
            String::new(),
            "ar: error: script line 2: could not open library zz.a: No such file or directory\n"
                .into(),
            9
        )
    );
    assert_eq!(
        gnu("open out.a\nreplace zz\nsave\n"),
        (
            String::new(),
            "ar: error: script line 2: 'zz' was not found\nar: error: script line 2: could not open zz\n"
                .into(),
            9
        )
    );
    let (out, err, code) = gnu("open out.a\nlist\nend\n");
    assert!(out.starts_with("open archive: st"), "{out}");
    assert_eq!((err.as_str(), code), ("", 0));
}

/// E-THIN (on this host's paths).
#[test]
fn thin() {
    for tool in ["ar", "llvm-ar"] {
        let d = Dir::new(&format!("thin-{tool}"));
        d.write("a", b"a\n");
        d.write("sub/s", b"s\n");
        assert_eq!(d.run(tool, &["rcT", "th.a", "a", "sub/s"]).exit, 0);
        d.check(tool, &["t", "th.a"], "a\nsub/s\n", "", 0);
        d.check(tool, &["p", "th.a", "a"], "a\n", "", 0);
        assert_eq!(&d.read("th.a")[..8], b"!<thin>\n");
        if tool == "ar" {
            d.check(
                tool,
                &["x", "th.a"],
                "",
                "ar: error: extracting from a thin archive is not supported\n",
                1,
            );
            d.check(
                tool,
                &["rc", "th.a", "a"],
                "",
                "ar: error: cannot convert the thin archive th.a to a regular one\n",
                1,
            );
        }
    }
}

/// A thin archive that is its own member is flattened to a depth, then is
/// an error, not a stack overflow.
#[test]
fn thin_archive_of_itself() {
    let d = Dir::new("thin-self");
    let mut a = b"!<thin>\n".to_vec();
    a.extend_from_slice(
        format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            "self.a/", 0, 0, 0, 644, 68
        )
        .as_bytes(),
    );
    d.write("self.a", &a);
    let o = d.run("llvm-ar", &["rcT", "out.a", "self.a"]);
    assert_eq!(o.exit, 1);
    assert!(o.stderr.contains("nested more than"), "{}", o.stderr);
}

/// `--pch=<path>` (COFF's) is taken by every personality, and changes
/// nothing for their archives: from the command line, a response file,
/// and the command line's own options.
#[test]
fn pch_is_taken_and_changes_nothing() {
    for tool in ["ar", "llvm-ar", "ranlib", "llvm-ranlib"] {
        let d = Dir::new(&format!("pch-{tool}"));
        abc(&d, if tool.ends_with("ranlib") { "ar" } else { tool });
        let want = d.read("t.a");
        // (Quoted: response files split words at spaces.)
        d.write("rsp", br#""--pch=C:/My PCHs,1/p.lib""#);
        let runs: [&[&str]; 2] = if tool.ends_with("ranlib") {
            [&[r"--pch=C:\My PCHs,1\p.lib", "t.a"], &["@rsp", "t.a"]]
        } else {
            [
                &[r"--pch=C:\My PCHs,1\p.lib", "qc", "u.a", "a", "b", "c"],
                &["@rsp", "qc", "v.a", "a", "b", "c"],
            ]
        };
        for args in runs {
            if tool == "llvm-ranlib" && args[0] == "@rsp" {
                // (llvm-ranlib reads no response files.)
                continue;
            }
            let o = d.run(tool, args);
            assert_eq!(o.exit, 0, "{tool} {args:?}: {}", o.stderr);
        }
        if !tool.ends_with("ranlib") {
            assert_eq!(d.read("u.a"), want, "{tool}");
            assert_eq!(d.read("v.a"), want, "{tool}");
        }
        let env = d.env(None);
        let f = flavor(tool).unwrap();
        let options = [
            "--compact".to_string(),
            r"--pch=C:\My PCHs,1\p.lib".to_string(),
        ];
        let args: Vec<String> = if tool.ends_with("ranlib") {
            options.into_iter().chain(["t.a".into()]).collect()
        } else {
            options
                .into_iter()
                .chain(["qc", "w.a", "a", "b", "c"].map(String::from))
                .collect()
        };
        let o = run(f, tool, &args, &env);
        assert_eq!(o.exit, 0, "{tool}: {}", o.stderr);
    }
}

/// An archive of COFF objects (a Rust `.rlib` is one, written as
/// `llvm-ar --format=coff` writes it) given `--compact` in an `ar`
/// personality: written unfolded, as without options, with one line saying
/// that the `lib` personality folds COFF; `--strict` makes that an error.
/// (It was written unfolded silently before.)
#[test]
fn compact_coff_objects_are_said_unfolded() {
    // An x64 object of no sections or symbols, and data that is no object.
    let mut coff = vec![0u8; 20];
    coff[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    for tool in ["ar", "llvm-ar"] {
        let d = Dir::new(&format!("coff-{tool}"));
        d.write("o.obj", &coff);
        d.write("lib.rmeta", b"metadata\n");
        let o = d.run(
            tool,
            &["qcD", "--format=coff", "want.a", "lib.rmeta", "o.obj"],
        );
        let o = if o.exit != 0 && tool == "ar" {
            // (GNU ar has no --format.)
            d.run(tool, &["qcD", "want.a", "lib.rmeta", "o.obj"])
        } else {
            o
        };
        assert_eq!(o.exit, 0, "{tool}: {}", o.stderr);
        let want = d.read("want.a");
        let f = flavor(tool).unwrap();
        let env = d.env(None);
        let args: Vec<String> = ["--compact", "qcD", "got.a", "lib.rmeta", "o.obj"]
            .map(String::from)
            .to_vec();
        let args: Vec<String> = if tool == "llvm-ar" {
            std::iter::once("--format=coff".to_string())
                .chain(args)
                .collect()
        } else {
            args
        };
        let o = run(f, tool, &args, &env);
        assert_eq!(o.exit, 0, "{tool}: {}", o.stderr);
        assert!(
            o.stderr.contains("got.a was written unfolded")
                && o.stderr.contains("turbonop-lib lib /TURBONOP:compact"),
            "{tool}: {:?}",
            o.stderr
        );
        assert_eq!(d.read("got.a"), want, "{tool}");
        // Without COFF objects nothing is said.
        let args: Vec<String> = ["--compact", "qcD", "data.a", "lib.rmeta"]
            .map(String::from)
            .to_vec();
        let o = run(f, tool, &args, &env);
        assert_eq!((o.exit, o.stderr.as_str()), (0, ""), "{tool}");
        let args: Vec<String> = [
            "--compact",
            "--strict",
            "qcD",
            "strict.a",
            "lib.rmeta",
            "o.obj",
        ]
        .map(String::from)
        .to_vec();
        let o = run(f, tool, &args, &env);
        assert_ne!(o.exit, 0, "{tool}");
        assert!(
            o.stderr.contains("folding failed"),
            "{tool}: {:?}",
            o.stderr
        );
        assert!(!path_exists(&d, "strict.a"), "{tool}");
    }
}
