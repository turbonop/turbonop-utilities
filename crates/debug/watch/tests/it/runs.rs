use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use turbonop_watch::{Asker, Ended, Event, How, Launch, Watched, watch};

/// Long: other work may leave a program little of the machine.
const LIMIT: Duration = Duration::from_secs(120);

/// The programs that this machine runs: of its own architecture, and 32-bit
/// x86's on x64 Windows.
fn programs() -> Vec<PathBuf> {
    let system = if cfg!(windows) { "windows" } else { "linux" };
    let own = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    let mut names = vec![format!("{system}-{own}")];
    if cfg!(all(windows, target_arch = "x86_64")) {
        names.push("windows-x86".into());
    }
    let all = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/deps/run");
    names.iter().map(|n| all.join(n)).collect()
}

/// Copies a file. On Unix, by another process: what another test starts
/// meanwhile would have this one's open file, and Linux runs no program that
/// is open to write.
fn copy(from: &Path, to: &Path) {
    if cfg!(unix) {
        let mut cp = std::process::Command::new("cp");
        assert!(cp.arg(from).arg(to).status().unwrap().success());
    } else {
        std::fs::copy(from, to).unwrap();
    }
}

/// A copy of a program's directory, removed with this.
struct Copy(PathBuf);

impl Copy {
    fn of(program: &Path, name: &str) -> Copy {
        let kind = program.file_name().unwrap().to_str().unwrap();
        let to = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("watch-{name}-{kind}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&to);
        std::fs::create_dir_all(&to).unwrap();
        for f in std::fs::read_dir(program).unwrap() {
            let f = f.unwrap();
            copy(&f.path(), &to.join(f.file_name()));
        }
        #[cfg(unix)]
        {
            // (A checkout may not have kept it.)
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(to.join("run"), mode).unwrap();
        }
        Copy(to)
    }

    fn library(&self, name: &str) -> PathBuf {
        self.0.join(library(name))
    }

    fn run(&self, arguments: &[&str], limit: Duration) -> Watched {
        let arguments: Vec<OsString> = arguments.iter().map(Into::into).collect();
        let program = if cfg!(windows) { "run.exe" } else { "run" };
        watch(&Launch {
            program: &self.0.join(program),
            arguments: &arguments,
            limit,
        })
        .unwrap()
    }
}

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A library's file.
fn library(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.dll")
    } else {
        format!("lib{name}.so")
    }
}

fn file(path: &Path) -> String {
    path.file_name().unwrap().to_string_lossy().into_owned()
}

/// Who asked: the file's name, without its extension.
fn who(by: Option<&Asker>) -> String {
    by.map_or(String::new(), |a| {
        let name = file(&a.module);
        name.split('.')
            .next()
            .unwrap()
            .trim_start_matches("lib")
            .to_string()
    })
}

/// How the library `name` was loaded, and by whom.
fn loaded(w: &Watched, name: &str) -> Option<(How, String)> {
    w.events.iter().find_map(|e| match e {
        Event::Loaded(l) if file(&l.path) == library(name) => Some((l.how, who(l.by.as_ref()))),
        _ => None,
    })
}

/// Who asked for the library `name`, which wasn't loaded, and why it wasn't.
fn failed(w: &Watched, name: &str) -> Option<(String, String)> {
    w.events.iter().find_map(|e| match e {
        Event::LoadFailed { name: n, by, why } if *n == library(name) => {
            Some((who(by.as_ref()), why.clone().unwrap_or_default()))
        }
        _ => None,
    })
}

#[test]
fn what_it_loads_and_who_asked() {
    for program in programs() {
        let copy = Copy::of(&program, "whole");
        let w = copy.run(&[], LIMIT);
        assert_eq!(w.ended, Ended::Exited(3), "{w:#?}");
        assert!(!w.more);
        let run = || "run".to_string();
        let how = if cfg!(windows) {
            How::Start
        } else {
            How::Linked
        };
        assert_eq!(loaded(&w, "linked").unwrap().0, how, "{w:#?}");
        assert_eq!(loaded(&w, "plugin"), Some((How::Name, run())), "{w:#?}");
        // By a name that is in no file; and another library asks.
        let computed = loaded(&w, "computed");
        assert_eq!(computed, Some((How::Name, "plugin".into())), "{w:#?}");
        assert_eq!(loaded(&w, "unused"), None);
        let (by, why) = failed(&w, "absent").unwrap();
        assert_eq!(by, "run");
        assert!(why.contains("not found"), "{why}");
        let lookups: Vec<_> = w
            .events
            .iter()
            .filter_map(|e| match e {
                Event::LookupFailed {
                    symbol, library, ..
                } => Some((&**symbol, library.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(lookups, [("plugin_absent", Some(library("plugin")))]);
        if cfg!(windows) {
            let refused =
                |e: &Event| matches!(e, Event::InitializerFailed(p) if p.ends_with("refuses.dll"));
            assert!(w.events.iter().any(refused), "{w:#?}");
            let (by, why) = failed(&w, "refuses").unwrap();
            assert!(by == "run" && why.contains("initializer"), "{why}");
        }
    }
}

/// A library it is linked with that is missing, or lacks what it imports: the
/// program never begins, and no dialog says so.
#[test]
fn it_does_not_start() {
    for program in programs() {
        let copy = Copy::of(&program, "missing");
        std::fs::remove_file(copy.library("linked")).unwrap();
        let w = copy.run(&[], LIMIT);
        assert!(matches!(w.ended, Ended::NotStarted(_)), "{w:#?}");
        assert!(
            failed(&w, "linked").unwrap().1.contains("not found"),
            "{w:#?}"
        );
        std::fs::copy(copy.library("computed"), copy.library("linked")).unwrap();
        let w = copy.run(&[], LIMIT);
        assert!(matches!(w.ended, Ended::NotStarted(_)), "{w:#?}");
        let lacks =
            |e: &Event| matches!(e, Event::LookupFailed { symbol, .. } if symbol == "linked_value");
        assert!(w.events.iter().any(lacks), "{w:#?}");
    }
}

#[test]
fn it_crashes() {
    for program in programs() {
        let w = Copy::of(&program, "crash").run(&["crash"], LIMIT);
        let code = if cfg!(windows) { 0xc000_0005 } else { 11 };
        assert_eq!(w.ended, Ended::Crashed(code), "{w:#?}");
    }
}

/// A program that never ends is ended when its time is up, and is gone: its
/// files can be removed.
#[test]
fn its_time_is_up() {
    for program in programs() {
        let copy = Copy::of(&program, "wait");
        let start = Instant::now();
        let w = copy.run(&["wait"], Duration::from_secs(3));
        assert_eq!(w.ended, Ended::TimeUp);
        assert!(start.elapsed() < LIMIT);
        // (Windows may take a moment to let go of a file.)
        let gone = || {
            std::thread::sleep(Duration::from_millis(100));
            std::fs::remove_dir_all(&copy.0).is_ok()
        };
        assert!((0..100).any(|_| gone()));
    }
}

#[test]
fn what_is_no_program() {
    let none = watch(&Launch {
        program: Path::new("nonesuch"),
        arguments: &[],
        limit: LIMIT,
    });
    assert!(none.is_err());
    let text = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let text = watch(&Launch {
        program: &text,
        arguments: &[],
        limit: LIMIT,
    });
    assert!(text.is_err());
}
