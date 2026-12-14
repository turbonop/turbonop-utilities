use super::*;
use turbonop_coff::{Machine, StorageClass};

fn testdata(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(rel)
}

/// A fresh directory for one test.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("turbonop-lib-run-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn w(words: &[&str]) -> Vec<String> {
    words.iter().map(ToString::to_string).collect()
}

/// What [`run`] puts first on a test's command line.
const SMALL: [&str; 2] = ["/TURBONOP:min-saving=0", "/TURBONOP:size-guard=off"];

/// [`super::run`], with `/TURBONOP:min-saving=0 /TURBONOP:size-guard=off`
/// first on the command line: the fixtures' synthesized members are small,
/// and would otherwise not be made, nor would the libraries they make
/// larger be written (`a_small_synthesized_member_isnt_made` and the size
/// guard's tests check the defaults). A test's own options come after them
/// (later on the command line, or in `_LIB_`), and win.
fn run(flavor: Flavor, args: &[String], env: &Env) -> Outcome {
    let args: Vec<String> = SMALL
        .iter()
        .map(ToString::to_string)
        .chain(args.iter().cloned())
        .collect();
    super::run(flavor, &args, env)
}

/// turbonop-lib's options, given as `--name[=value]` words (a value may be
/// double-quoted), as `_LIB_` holds them: `/TURBONOP:name[=value]`, quoted
/// where they hold spaces.
pub(super) fn lib_env(words: impl AsRef<str>) -> String {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut any = false;
    for c in words.as_ref().chars().chain(std::iter::once(' ')) {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any || !word.is_empty() {
                    let o = word.strip_prefix("--").unwrap_or(&word);
                    out.push(if o.contains(' ') {
                        format!("\"/TURBONOP:{o}\"")
                    } else {
                        format!("/TURBONOP:{o}")
                    });
                }
                word.clear();
                any = false;
            }
            c => word.push(c),
        }
    }
    out.join(" ")
}

fn env_in(cwd: &Path) -> Env {
    Env {
        lib_options: None,
        lib_path: None,
        cwd: cwd.to_path_buf(),
        ends_after: false,
    }
}

#[test]
fn list_matches_lib_exe() {
    let dir = scratch("list");
    std::fs::copy(testdata("coff/objects.lib"), dir.join("objects.lib")).unwrap();
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/list", "objects.lib"]),
        &env_in(&dir),
    );
    let expected = std::fs::read_to_string(testdata("coff/objects.lib.list.txt")).unwrap();
    assert_eq!(
        o.stdout.replace("\r\n", "\n"),
        expected.replace("\r\n", "\n")
    );
    assert_eq!(o.exit, 0);
    // To a file, and an object input before the library is skipped.
    let o = run(
        Flavor::Lib,
        &w(&[
            "/nologo",
            "/LIST:l.txt",
            "missing-is-fine.obj",
            "objects.lib",
        ]),
        &env_in(&dir),
    );
    assert_eq!(o.exit, 1181, "{o:?}");
    std::fs::copy(testdata("coff/objects.obj"), dir.join("x.obj")).unwrap();
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/LIST:l.txt", "x.obj", "objects.lib"]),
        &env_in(&dir),
    );
    assert_eq!(o.exit, 0);
    let listed = std::fs::read_to_string(dir.join("l.txt")).unwrap();
    assert_eq!(listed, expected.replace("\r\n", "\n"));
}

#[test]
fn extract() {
    let dir = scratch("extract");
    std::fs::copy(testdata("coff/objects.lib"), dir.join("objects.lib")).unwrap();
    // Without /OUT: the member's file name, here; any case.
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/EXTRACT:OBJECTS.OBJ", "objects.lib"]),
        &env_in(&dir),
    );
    assert_eq!(o.exit, 0, "{o:?}");
    let original = std::fs::read(testdata("coff/objects.obj")).unwrap();
    assert_eq!(std::fs::read(dir.join("objects.obj")).unwrap(), original);
    // With /OUT, and a missing member is a warning.
    let o = run(
        Flavor::Lib,
        &w(&[
            "/nologo",
            "/EXTRACT:objects.obj",
            "/OUT:copy.obj",
            "objects.lib",
        ]),
        &env_in(&dir),
    );
    assert_eq!(o.exit, 0);
    assert_eq!(std::fs::read(dir.join("copy.obj")).unwrap(), original);
    let o = run(
        Flavor::Lib,
        &w(&[
            "/nologo",
            "/EXTRACT:nothere.obj",
            "/OUT:x.obj",
            "objects.lib",
        ]),
        &env_in(&dir),
    );
    assert_eq!(
        o.stdout,
        "LINK : warning LNK4014: the library has no member nothere.obj\n"
    );
}

#[test]
fn banner_and_option_warnings_on_stdout() {
    let dir = scratch("banner");
    let o = run(
        Flavor::Lib,
        &w(&["/BOGUS", "/LIST", "none.lib"]),
        &env_in(&dir),
    );
    assert!(o.stdout.starts_with(&banner()), "{o:?}");
    assert!(o.stdout.contains(
        "LINK : warning LNK4044: unknown option '/BOGUS', skipped\nLINK : fatal error LNK1181: cannot open input file 'none.lib'\n"
    ));
    assert_eq!(o.exit, 1181);
    assert!(o.stderr.is_empty());
}

#[test]
fn response_files_and_lib_env() {
    let dir = scratch("rsp");
    std::fs::copy(testdata("coff/objects.lib"), dir.join("objects.lib")).unwrap();
    std::fs::write(dir.join("r.rsp"), "/nologo\r\n\"/LIST\"").unwrap();
    let mut env = env_in(&dir);
    env.lib_options = Some("objects.lib".into());
    let o = run(Flavor::Lib, &w(&["@r.rsp"]), &env);
    assert_eq!(o.stdout, "objects.obj\nobjects-big.obj\n", "{o:?}");
    // A missing response file: the banner (before /NOLOGO is read), then
    // LNK1104.
    let o = run(Flavor::Lib, &w(&["/nologo", "@nope.rsp"]), &env_in(&dir));
    assert_eq!(
        o.stdout,
        format!(
            "{}LINK : fatal error LNK1104: cannot open file 'nope.rsp'\n",
            banner()
        )
    );
    assert_eq!(o.exit, 1104);
}

#[test]
fn inputs_are_found_on_libpath_and_lib() {
    let dir = scratch("libpath");
    let sub = dir.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::copy(testdata("coff/objects.lib"), sub.join("found.lib")).unwrap();
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/LIBPATH:sub", "/LIST", "found.lib"]),
        &env_in(&dir),
    );
    assert_eq!(o.stdout, "objects.obj\nobjects-big.obj\n", "{o:?}");
    let mut env = env_in(&dir);
    env.lib_path = Some(format!("{};", sub.display()));
    let o = run(Flavor::Lib, &w(&["/nologo", "/LIST", "found.lib"]), &env);
    assert_eq!(o.stdout, "objects.obj\nobjects-big.obj\n", "{o:?}");
}

#[test]
fn no_inputs() {
    let dir = scratch("empty");
    let o = run(Flavor::Lib, &w(&["/nologo", "/OUT:e.lib"]), &env_in(&dir));
    assert_eq!(o, Outcome::default());
    assert!(!dir.join("e.lib").exists());
    let o = run(Flavor::LlvmLib, &w(&["/out:e.lib"]), &env_in(&dir));
    assert!(o.stderr.starts_with("warning: no input files"), "{o:?}");
    assert_eq!(o.exit, 0);
    let o = run(
        Flavor::LlvmLib,
        &w(&["/out:e.lib", "/ignore:emptyoutput"]),
        &env_in(&dir),
    );
    assert_eq!(o, Outcome::default());
}

#[test]
fn llvm_lib_diagnostics_on_stderr() {
    let dir = scratch("llvm");
    let o = run(
        Flavor::LlvmLib,
        &w(&["/out:x.lib", "nothere.obj"]),
        &env_in(&dir),
    );
    assert_eq!(o.stderr, "nothere.obj: no such file or directory\n");
    assert_eq!(o.exit, 1);
    assert!(o.stdout.is_empty());
}

#[test]
fn folding_writes_a_library_with_synthesized_members_last() {
    let dir = scratch("fold");
    std::fs::copy(testdata("coff/objects.obj"), dir.join("a.obj")).unwrap();
    std::fs::copy(testdata("coff/objects-big.obj"), dir.join("b.obj")).unwrap();
    let o = run(
        Flavor::Lib,
        &w(&[
            "/nologo",
            "/TURBONOP:fold=identical",
            "/TURBONOP:stats",
            "/OUT:f.lib",
            "a.obj",
            "b.obj",
        ]),
        &env_in(&dir),
    );
    assert_eq!(o.exit, 0, "{o:?}");
    assert!(o.stdout.contains("groups folded"), "{o:?}");
    let data = std::fs::read(dir.join("f.lib")).unwrap();
    let archive = turbonop_archive::Archive::parse(&data).unwrap();
    let files: Vec<_> = archive.files().collect();
    let names: Vec<String> = files.iter().map(|m| text(&m.name)).collect();
    // lib.exe's order is b.obj, a.obj; under --pull=preserve the
    // synthesized member comes last, indexed for its anchor alone.
    assert_eq!(names.len(), 3, "{names:?}");
    assert_eq!(&names[..2], ["b.obj", "a.obj"]);
    assert!(names[2].starts_with("turbonop-lib"), "{names:?}");
    let last = files[2].header_offset;
    let listed: Vec<&[u8]> = archive
        .symbols()
        .iter()
        .filter(|s| s.member == last)
        .map(|s| s.name)
        .collect();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert!(listed[0].starts_with(b"__turbonop$anchor$"));
}

/// By default (`--min-saving=4096`), a synthesized member that would save
/// less than a PDB block isn't made: the fixtures' pair folds nothing, and
/// the library is the members as they were.
#[test]
fn a_small_synthesized_member_isnt_made() {
    let dir = scratch("small");
    std::fs::copy(testdata("coff/objects.obj"), dir.join("a.obj")).unwrap();
    std::fs::copy(testdata("coff/objects-big.obj"), dir.join("b.obj")).unwrap();
    let lib = |out: &str, more: &[&str]| {
        let mut args = vec!["/nologo", "/TURBONOP:fold=identical", "/TURBONOP:stats"];
        args.extend_from_slice(more);
        let out_arg = format!("/OUT:{out}");
        args.extend([out_arg.as_str(), "a.obj", "b.obj"]);
        let o = super::run(Flavor::Lib, &w(&args), &env_in(&dir));
        assert_eq!(o.exit, 0, "{o:?}");
        let data = std::fs::read(dir.join(out)).unwrap();
        let archive = turbonop_archive::Archive::parse(&data).unwrap();
        let names: Vec<String> = archive.files().map(|m| text(&m.name)).collect();
        (o, names)
    };
    let (o, names) = lib("default.lib", &[]);
    assert_eq!(names, ["b.obj", "a.obj"], "{o:?}");
    assert!(o.stdout.contains("--min-saving"), "{o:?}");
    let (_, names) = lib("all.lib", &["/TURBONOP:min-saving=0"]);
    assert_eq!(names.len(), 3, "{names:?}");
}

/// Phase 4's modes, through the `lib` personality: each folds the
/// fixtures of tools/turbonop-lib/loose, says what it did, and makes a library
/// `turbonop-lib verify` passes with the same mode, and fails with the
/// identical, locals-keeping one where the mode did more.
#[test]
fn less_conservative_modes_verify() {
    use turbonop_verify::coff::library;
    use turbonop_verify::{Fold as VFold, Pull as VPull};
    let dir = scratch("loose");
    for m in ["a", "b", "c"] {
        std::fs::copy(
            testdata(&format!("coff/loose/msvc-od-{m}.obj")),
            dir.join(format!("{m}.obj")),
        )
        .unwrap();
    }
    let lib = |out: &str, options: &str| {
        let mut env = env_in(&dir);
        env.lib_options = Some(lib_env(options));
        let o = run(
            Flavor::Lib,
            &w(&[
                "/nologo",
                "/Brepro",
                &format!("/OUT:{out}"),
                "a.obj",
                "b.obj",
                "c.obj",
            ]),
            &env,
        );
        assert_eq!(o.exit, 0, "{o:?}");
        (o, std::fs::read(dir.join(out)).unwrap())
    };
    let (_, original) = lib("original.lib", "--fold=none");
    // Folded without preserve's conditions, refers() (which calls ext_one
    // in a and ext_two in b and c) moves, and verify under preserve finds
    // a synthesized member that refers to a name a member anchoring it
    // didn't.
    let (_, relaxed) = lib("relaxed.lib", "--fold=select-any --pull=relaxed");
    let report = library::verify(
        &original,
        &relaxed,
        &turbonop_verify::Options {
            pull: VPull::Preserve,
            fold: VFold::SelectAny,
            locals: false,
            ..turbonop_verify::Options::default()
        },
    )
    .unwrap();
    assert!(
        report
            .text()
            .contains("names a synthesized member refers to that a member anchoring it didn't"),
        "{}",
        report.text()
    );
    // --report odr alone changes nothing.
    let (o, same) = lib("odr.lib", "--fold=none --report=odr");
    assert!(
        o.stdout.contains("turbonop-lib: odr: ?variant@@YAHXZ"),
        "{o:?}"
    );
    assert_eq!(same, original);
    for (options, fold, locals, pull, says) in [
        (
            "--fold=select-any --stats",
            VFold::SelectAny,
            false,
            VPull::Preserve,
            "groups folded whose copies differ",
        ),
        (
            "--fold=select-any --pick=largest --pull=relaxed --stats",
            VFold::SelectAny,
            false,
            VPull::Relaxed,
            "groups folded whose copies differ",
        ),
        (
            "--fold=identical --locals=copy --stats",
            VFold::Identical,
            true,
            VPull::Preserve,
            "local units moved with what reaches them",
        ),
        (
            "--fold=select-any --locals=merge --pull=relaxed --stats",
            VFold::SelectAny,
            true,
            VPull::Relaxed,
            "pieces copied",
        ),
        (
            "--fold=identical --report=odr",
            VFold::Identical,
            false,
            VPull::Preserve,
            "turbonop-lib: odr: ?variant@@YAHXZ: 2 definitions",
        ),
    ] {
        let (o, folded) = lib("folded.lib", options);
        assert!(o.stdout.contains(says), "{options}: {o:?}");
        let check = |fold, locals| {
            let options = turbonop_verify::Options {
                pull,
                fold,
                locals,
                ..turbonop_verify::Options::default()
            };
            library::verify(&original, &folded, &options).unwrap()
        };
        let report = check(fold, locals);
        assert!(report.passed(), "{options}: {}", report.text());
        if fold == VFold::SelectAny || locals {
            assert!(
                !check(VFold::Identical, false).passed(),
                "{options}: verify in identical, locals=keep mode should fail"
            );
        }
    }
}

/// The fixtures `fallback_*` fold: tools/turbonop-lib/loose's three objects.
fn loose_dir(name: &str) -> PathBuf {
    let dir = scratch(name);
    for m in ["a", "b", "c"] {
        std::fs::copy(
            testdata(&format!("coff/loose/msvc-od-{m}.obj")),
            dir.join(format!("{m}.obj")),
        )
        .unwrap();
    }
    dir
}

fn lib_in(dir: &Path, out: &str, options: &str) -> Outcome {
    let mut env = env_in(dir);
    env.lib_options = Some(lib_env(options));
    run(
        Flavor::Lib,
        &w(&[
            "/nologo",
            "/Brepro",
            &format!("/OUT:{out}"),
            "a.obj",
            "b.obj",
            "c.obj",
        ]),
        &env,
    )
}

/// The files a test left beside its outputs.
fn temps_left(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp"))
        .collect()
}

/// Whatever goes wrong in folding (a panic on a worker thread, a library
/// that can't be laid out, a self-check that fails), the library is still
/// written, unfolded, byte for byte as without folding, with one warning
/// line; `strict` makes it an error that writes nothing. No file is left
/// beside the output.
#[test]
fn a_failed_fold_writes_the_unfolded_library() {
    let dir = loose_dir("fallback");
    let o = lib_in(&dir, "plain.lib", "--fold=none");
    assert_eq!(o.exit, 0, "{o:?}");
    let plain = std::fs::read(dir.join("plain.lib")).unwrap();
    // Folding does change it, and passes its own check.
    let o = lib_in(&dir, "folded.lib", "--fold=identical --precomp=library");
    assert_eq!(o.exit, 0, "{o:?}");
    assert!(!o.stdout.contains("warning"), "{o:?}");
    assert_ne!(std::fs::read(dir.join("folded.lib")).unwrap(), plain);
    for (inject, says) in [
        ("panic", "panic: injected panic at "),
        ("verify", "the self-check failed: injected failure"),
        ("layout", "injected layout failure"),
    ] {
        let options = format!("--fold=identical --precomp=library --inject-failure={inject}");
        let o = lib_in(&dir, "x.lib", &options);
        assert_eq!(o.exit, 0, "{inject}: {o:?}");
        let warnings: Vec<&str> = o.stdout.lines().filter(|l| l.contains("warning")).collect();
        assert_eq!(warnings.len(), 1, "{inject}: {o:?}");
        assert!(
            warnings[0].starts_with(
                "turbonop-lib: warning: folding x.lib failed, so it was written unfolded: "
            ),
            "{inject}: {o:?}"
        );
        assert!(warnings[0].contains(says), "{inject}: {o:?}");
        assert_eq!(std::fs::read(dir.join("x.lib")).unwrap(), plain, "{inject}");
        // /WX doesn't make it an error: it is turbonop-lib's, not lib.exe's.
        let mut env = env_in(&dir);
        env.lib_options = Some(lib_env(options.clone()));
        let o = run(
            Flavor::Lib,
            &w(&[
                "/nologo",
                "/Brepro",
                "/WX",
                "/OUT:wx.lib",
                "a.obj",
                "b.obj",
                "c.obj",
            ]),
            &env,
        );
        assert_eq!(o.exit, 0, "{inject}: {o:?}");
        assert_eq!(
            std::fs::read(dir.join("wx.lib")).unwrap(),
            plain,
            "{inject}"
        );
        // Strict: an error, and nothing written.
        let _ = std::fs::remove_file(dir.join("y.lib"));
        let o = lib_in(&dir, "y.lib", &format!("{options} --strict"));
        assert_eq!(o.exit, 1000, "{inject}: {o:?}");
        assert!(
            o.stdout
                .contains("fatal error LNK1000: turbonop-lib: folding failed: "),
            "{o:?}"
        );
        assert!(!dir.join("y.lib").exists(), "{inject}");
        // llvm-lib's flavor too (it reads no `_LIB_`: the command line).
        let args: Vec<String> = lib_env(&options)
            .split(' ')
            .map(String::from)
            .chain(w(&["/OUT:llvm.lib", "a.obj", "b.obj", "c.obj"]))
            .collect();
        let o = run(Flavor::LlvmLib, &args, &env_in(&dir));
        assert_eq!(o.exit, 0, "{inject}: {o:?}");
        assert!(
            o.stderr
                .contains("turbonop-lib: warning: folding llvm.lib failed"),
            "{o:?}"
        );
    }
    assert!(temps_left(&dir).is_empty(), "{:?}", temps_left(&dir));
    let _ = std::fs::remove_dir_all(&dir);
}

/// An output another process holds open for a moment is replaced once it
/// lets go (Windows: a sharing violation is retried); a read-only output
/// isn't replaced, and the error says why.
#[cfg(windows)]
#[test]
fn an_output_held_open_for_a_moment_is_replaced() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = loose_dir("held");
    let o = lib_in(&dir, "held.lib", "--fold=identical");
    assert_eq!(o.exit, 0, "{o:?}");
    // Open with no sharing at all, as a scanner might.
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(dir.join("held.lib"))
        .unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(400));
        drop(held);
    });
    let o = lib_in(&dir, "held.lib", "--fold=none");
    release.join().unwrap();
    assert_eq!(o.exit, 0, "{o:?}");
    let o2 = lib_in(&dir, "plain.lib", "--fold=none");
    assert_eq!(o2.exit, 0, "{o2:?}");
    assert_eq!(
        std::fs::read(dir.join("held.lib")).unwrap(),
        std::fs::read(dir.join("plain.lib")).unwrap()
    );
    // Read-only: refused at once, as lib.exe refuses it.
    let ro = dir.join("plain.lib");
    let mut p = std::fs::metadata(&ro).unwrap().permissions();
    p.set_readonly(true);
    std::fs::set_permissions(&ro, p.clone()).unwrap();
    // (Without folding, which under a loaded test run can itself take
    // seconds: the time measured is the rename's.)
    let start = std::time::Instant::now();
    let o = lib_in(&dir, "plain.lib", "--fold=none");
    assert!(
        start.elapsed() < crate::output::RETRY,
        "{:?}",
        start.elapsed()
    );
    assert_eq!(o.exit, 1104, "{o:?}");
    assert!(o.stdout.contains("cannot open file 'plain.lib'"), "{o:?}");
    #[allow(clippy::permissions_set_readonly_false)]
    p.set_readonly(false);
    std::fs::set_permissions(&ro, p).unwrap();
    assert!(temps_left(&dir).is_empty(), "{:?}", temps_left(&dir));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Paths past MAX_PATH and outside ASCII, an output that is one of the
/// inputs, and a response file in UTF-8 and UTF-16 naming them.
#[test]
fn long_and_non_ascii_paths_and_the_output_as_an_input() {
    let base = loose_dir("paths");
    let mut deep = base.clone();
    for i in 0..6 {
        deep = deep.join(format!("ünïcødé-директория-{i}-{}", "x".repeat(30)));
    }
    std::fs::create_dir_all(&deep).unwrap();
    assert!(deep.as_os_str().len() > 300, "{}", deep.display());
    for m in ["a", "b", "c"] {
        std::fs::copy(
            base.join(format!("{m}.obj")),
            deep.join(format!("{m}-é.obj")),
        )
        .unwrap();
    }
    let rsp = "/nologo /Brepro /OUT:\"out ü.lib\" a-é.obj b-é.obj\r\n";
    std::fs::write(deep.join("utf8.rsp"), rsp).unwrap();
    let mut utf16 = vec![0xFF, 0xFE];
    for u in rsp.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    std::fs::write(deep.join("utf16.rsp"), utf16).unwrap();
    let env = |options: &str| {
        let mut e = env_in(&deep);
        e.lib_options = Some(lib_env(options));
        e
    };
    let folding = "--fold=identical --precomp=library --strict";
    let o = run(Flavor::Lib, &w(&["@utf8.rsp"]), &env(folding));
    assert_eq!(o.exit, 0, "{o:?}");
    let first = std::fs::read(deep.join("out ü.lib")).unwrap();
    let o = run(Flavor::Lib, &w(&["@utf16.rsp"]), &env(folding));
    assert_eq!(o.exit, 0, "{o:?}");
    assert_eq!(std::fs::read(deep.join("out ü.lib")).unwrap(), first);
    // The output as an input: `lib x.lib c.obj` adds c.obj to x.lib, here
    // a library made without folding.
    let o = run(Flavor::Lib, &w(&["@utf8.rsp"]), &env("--fold=none"));
    assert_eq!(o.exit, 0, "{o:?}");
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/Brepro", "out ü.lib", "c-é.obj"]),
        &env(folding),
    );
    assert_eq!(o.exit, 0, "{o:?}");
    let data = std::fs::read(deep.join("out ü.lib")).unwrap();
    let archive = turbonop_archive::Archive::parse(&data).unwrap();
    let names: Vec<String> = archive.files().map(|m| text(&m.name)).collect();
    assert!(names.iter().any(|n| n == "c-é.obj"), "{names:?}");
    assert!(
        names.iter().any(|n| n.starts_with("turbonop-lib")),
        "{names:?}"
    );
    assert!(temps_left(&deep).is_empty(), "{:?}", temps_left(&deep));
    let _ = std::fs::remove_dir_all(&base);
}

/// In a process that ends with the run (`ends_after`), the output takes
/// its place before the inputs are let go; an output that is one of the
/// inputs (`lib x.lib c.obj`), after: both written, folded or not, and no
/// file left beside them. (The inputs of the first kind stay mapped in
/// this test process: its directory isn't removed.)
#[test]
fn a_run_that_ends_the_process_replaces_outputs_and_inputs() {
    let dir = loose_dir("ends-after");
    let env = |options: &str| {
        let mut e = env_in(&dir);
        e.lib_options = Some(lib_env(options));
        e.ends_after = true;
        e
    };
    let folding = "--fold=identical --precomp=library --strict";
    for options in ["--fold=none", folding] {
        let o = run(
            Flavor::Lib,
            &w(&["/nologo", "/Brepro", "/OUT:x.lib", "a.obj", "b.obj"]),
            &env(options),
        );
        assert_eq!(o.exit, 0, "{o:?}");
        let o = run(
            Flavor::Lib,
            &w(&["/nologo", "/Brepro", "x.lib", "c.obj"]),
            &env(options),
        );
        assert_eq!(o.exit, 0, "{o:?}");
        let data = std::fs::read(dir.join("x.lib")).unwrap();
        let archive = turbonop_archive::Archive::parse(&data).unwrap();
        let names: Vec<String> = archive.files().map(|m| text(&m.name)).collect();
        for m in ["a.obj", "b.obj", "c.obj"] {
            assert!(names.iter().any(|n| n == m), "{options}: {names:?}");
        }
        assert!(temps_left(&dir).is_empty(), "{:?}", temps_left(&dir));
    }
}

/// A library folded before, folded again with more members, and again
/// alone (as a build that makes libraries of libraries does): each fold is
/// kept (no fallback, under `strict`), passes `turbonop-lib verify` against
/// lib.exe's library of the same inputs, has no two members of one name
/// (the new synthesized members skip the input's names), and has nothing
/// two members define (lib.exe's LNK4006): the aliases' default is the
/// linkers' `__ImageBase`, which no member defines and the index doesn't
/// list.
#[test]
fn a_folded_library_archived_again() {
    use turbonop_verify::coff::library;
    let dir = loose_dir("again");
    let o = lib_in(&dir, "x.lib", "--fold=identical --precomp=library");
    assert_eq!(o.exit, 0, "{o:?}");
    let mut env = env_in(&dir);
    env.lib_options = Some(lib_env("--fold=identical --precomp=library --strict"));
    for (out, inputs) in [
        ("y.lib", &["x.lib", "c.obj"][..]),
        ("z.lib", &["y.lib"][..]),
    ] {
        let out_arg = format!("/OUT:{out}");
        let args = [&["/nologo", "/Brepro", &out_arg][..], inputs].concat();
        let o = run(Flavor::Lib, &w(&args), &env);
        assert_eq!(o.exit, 0, "{out}: {o:?}");
        assert!(!o.stdout.contains("LNK4006"), "{out}: {o:?}");
        let plain = format!("plain-{out}");
        let plain_arg = format!("/OUT:{plain}");
        let args = [&["/nologo", "/Brepro", &plain_arg][..], inputs].concat();
        let o = run(Flavor::Lib, &w(&args), &env_in(&dir));
        assert_eq!(o.exit, 0, "{o:?}");
        let folded = std::fs::read(dir.join(out)).unwrap();
        let original = std::fs::read(dir.join(&plain)).unwrap();
        if out == "y.lib" {
            assert_ne!(folded, original, "{out} folded");
        }
        let report =
            library::verify(&original, &folded, &turbonop_verify::Options::default()).unwrap();
        assert!(report.passed(), "{out}: {}", report.text());
        let archive = turbonop_archive::Archive::parse(&folded).unwrap();
        let mut names: Vec<String> = archive
            .files()
            .map(|m| text(&m.name).to_ascii_lowercase())
            .collect();
        let count = names.len();
        names.sort();
        names.dedup();
        assert_eq!(
            names.len(),
            count,
            "{out}: two members of one name: {names:?}"
        );
        assert_new_alias_form(&folded, out);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Each external record of `name` in the COFF members of `library`:
/// (member, defined).
fn records_of(library: &[u8], name: &[u8]) -> Vec<(String, bool)> {
    let archive = turbonop_archive::Archive::parse(library).unwrap();
    let mut out = Vec::new();
    for m in archive.files() {
        let Ok(turbonop_coff_object::File::Object(o)) = turbonop_coff_object::File::parse(m.data)
        else {
            continue;
        };
        for s in &o.symbols {
            if s.is_external() && s.name.as_bytes() == name {
                out.push((
                    text(&m.name),
                    s.section != turbonop_coff_object::SectionNumber::Undefined,
                ));
            }
        }
    }
    out
}

/// What lib.exe would warn LNK4006 about combining `library` with more:
/// names two members define strongly (`library::strong_definitions`,
/// whose exemption for the old alias default doesn't matter: it mustn't
/// be there).
fn duplicate_strong_definitions(library: &[u8]) -> Vec<String> {
    let archive = turbonop_archive::Archive::parse(library).unwrap();
    let members: Vec<_> = archive.files().collect();
    let strong: Vec<Vec<&[u8]>> = members
        .iter()
        .map(|m| crate::msvc::library::strong_definitions(m.data, None))
        .collect();
    let places: Vec<String> = members.iter().map(|m| text(&m.name)).collect();
    crate::msvc::library::duplicate_warnings(&strong, &places)
        .iter()
        .map(|d| format!("{d:?}"))
        .collect()
}

/// A folded library in the new form: no record of `__turbonop$alias`
/// anywhere (nor its name), `__ImageBase` neither defined nor indexed, each alias's
/// default `__ImageBase`, and nothing lib.exe would warn LNK4006 about.
fn assert_new_alias_form(library: &[u8], what: &str) {
    let legacy = turbonop_fold::coff::rewrite::LEGACY_ALIAS_DEFAULT;
    let default = turbonop_fold::coff::rewrite::alias_default(Machine::AMD64);
    assert_eq!(records_of(library, legacy), [], "{what}: the old default");
    assert!(
        !library.windows(legacy.len()).any(|w| w == legacy),
        "{what}: the old default's name, in a string table"
    );
    let defaults = records_of(library, default);
    assert!(!defaults.is_empty(), "{what}: no aliases");
    assert!(
        defaults.iter().all(|(_, defined)| !defined),
        "{what}: {defaults:?}"
    );
    let archive = turbonop_archive::Archive::parse(library).unwrap();
    assert!(
        archive
            .symbols()
            .iter()
            .all(|s| s.name != legacy && s.name != default),
        "{what}: the alias default is never indexed"
    );
    for m in archive.files() {
        let Ok(turbonop_coff_object::File::Object(o)) = turbonop_coff_object::File::parse(m.data)
        else {
            continue;
        };
        for s in &o.symbols {
            if let turbonop_coff_object::Aux::WeakExternal(w) = &s.aux
                && w.search == turbonop_coff::weak_search::ALIAS
            {
                assert_eq!(o.symbols[w.tag.index()].name.as_bytes(), default, "{what}");
            }
        }
    }
    let dups = duplicate_strong_definitions(library);
    assert!(dups.is_empty(), "{what}: {dups:?}");
}

/// `library` (turbonop-lib's, in the new form) in the form an earlier turbonop-lib
/// wrote, its members written to `dir`: each alias's default
/// `__turbonop$alias`, which each synthesized member defines as the
/// absolute 0. The member names, in order.
fn legacy_members(library: &[u8], dir: &Path) -> Vec<String> {
    use turbonop_coff_object::{Name, SectionNumber, Symbol};
    let legacy = turbonop_fold::coff::rewrite::LEGACY_ALIAS_DEFAULT;
    let default = turbonop_fold::coff::rewrite::alias_default(Machine::AMD64);
    let archive = turbonop_archive::Archive::parse(library).unwrap();
    let mut names = Vec::new();
    for m in archive.files() {
        let name = text(&m.name);
        let data = match turbonop_coff_object::File::parse(m.data) {
            Ok(turbonop_coff_object::File::Object(o)) => {
                let mut o = o.into_owned();
                for s in &mut o.symbols {
                    if s.is_external() && s.name.as_bytes() == default {
                        s.name = Name::new(legacy.to_vec());
                    }
                }
                if name.starts_with("turbonop-lib") {
                    o.push_symbol(Symbol::new(
                        Name::new(legacy.to_vec()),
                        0,
                        SectionNumber::Absolute,
                        0,
                        StorageClass::EXTERNAL,
                    ));
                }
                o.write().unwrap()
            }
            _ => m.data.to_vec(),
        };
        std::fs::write(dir.join(&name), data).unwrap();
        names.push(name);
    }
    names
}

/// Archives `members` (files in `dir`) unfolded, as `out`.
fn archive_unfolded(dir: &Path, out: &str, members: &[String]) {
    let mut env = env_in(dir);
    env.lib_options = Some(lib_env("--fold=none"));
    let out_arg = format!("/OUT:{out}");
    let args: Vec<&str> = ["/nologo", "/Brepro", out_arg.as_str()]
        .into_iter()
        .chain(members.iter().map(String::as_str))
        .collect();
    let o = run(Flavor::Lib, &w(&args), &env);
    assert_eq!(o.exit, 0, "{o:?}");
}

/// The fixtures folded (into more than one synthesized member, whose
/// definitions of `__turbonop$alias` in the old form made lib.exe warn
/// LNK4006 combining the library with anything else) have nothing two
/// members define; in the old form, each synthesized member defined it.
#[test]
fn a_folded_library_defines_nothing_twice() {
    let dir = loose_dir("defines-once");
    let o = lib_in(&dir, "x.lib", "--fold=identical --strict");
    assert_eq!(o.exit, 0, "{o:?}");
    let folded = std::fs::read(dir.join("x.lib")).unwrap();
    let archive = turbonop_archive::Archive::parse(&folded).unwrap();
    let synthesized = archive
        .files()
        .filter(|m| text(&m.name).starts_with("turbonop-lib"))
        .count();
    assert!(synthesized > 1, "{synthesized} synthesized members");
    assert_new_alias_form(&folded, "x.lib");
    // The old form, as lib.exe would see it archiving it again.
    let old = dir.join("old");
    std::fs::create_dir_all(&old).unwrap();
    let names = legacy_members(&folded, &old);
    archive_unfolded(&old, "old.lib", &names);
    let old_lib = std::fs::read(old.join("old.lib")).unwrap();
    let legacy = turbonop_fold::coff::rewrite::LEGACY_ALIAS_DEFAULT;
    let defined = records_of(&old_lib, legacy)
        .into_iter()
        .filter(|(_, d)| *d)
        .count();
    assert_eq!(defined, synthesized);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A library an earlier turbonop-lib folded (each alias's default the absolute
/// `__turbonop$alias` every synthesized member defined) folded again, alone
/// and with more objects: the fold is kept (under `strict`), passes
/// `turbonop-lib verify` against the unfolded library of the same inputs, and
/// is in the new form throughout.
#[test]
fn a_library_folded_in_the_old_form_folds_again() {
    use turbonop_verify::coff::library;
    let dir = loose_dir("old-form");
    let mut env = env_in(&dir);
    env.lib_options = Some(lib_env("--fold=identical --precomp=library --strict"));
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/Brepro", "/OUT:x.lib", "a.obj", "b.obj"]),
        &env,
    );
    assert_eq!(o.exit, 0, "{o:?}");
    let folded = std::fs::read(dir.join("x.lib")).unwrap();
    let old = dir.join("old");
    std::fs::create_dir_all(&old).unwrap();
    let names = legacy_members(&folded, &old);
    archive_unfolded(&old, "old.lib", &names);
    std::fs::copy(dir.join("c.obj"), old.join("more.obj")).unwrap();
    let mut env = env_in(&old);
    env.lib_options = Some(lib_env("--fold=identical --precomp=library --strict"));
    for (out, inputs) in [
        ("alone.lib", &["old.lib"][..]),
        ("more.lib", &["old.lib", "more.obj"][..]),
    ] {
        let out_arg = format!("/OUT:{out}");
        let args = [&["/nologo", "/Brepro", &out_arg][..], inputs].concat();
        let o = run(Flavor::Lib, &w(&args), &env);
        assert_eq!(o.exit, 0, "{out}: {o:?}");
        assert!(!o.stdout.contains("LNK4006"), "{out}: {o:?}");
        let plain = format!("plain-{out}");
        let inputs: Vec<String> = inputs.iter().map(ToString::to_string).collect();
        archive_unfolded(&old, &plain, &inputs);
        let folded = std::fs::read(old.join(out)).unwrap();
        let original = std::fs::read(old.join(&plain)).unwrap();
        let report =
            library::verify(&original, &folded, &turbonop_verify::Options::default()).unwrap();
        assert!(report.passed(), "{out}: {}", report.text());
        assert_new_alias_form(&folded, out);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An output that can't be written (here, its directory doesn't exist; a
/// full disk takes the same path): lib.exe's LNK1104, then the system's
/// reason, folded or not, and nothing left behind.
#[test]
fn an_output_that_cant_be_written() {
    let dir = loose_dir("unwritable");
    for options in ["--fold=none", "--fold=identical --precomp=library"] {
        let o = lib_in(&dir, "missing/x.lib", options);
        assert_eq!(o.exit, 1104, "{options}: {o:?}");
        assert!(
            o.stdout
                .contains("fatal error LNK1104: cannot open file 'missing/x.lib'"),
            "{o:?}"
        );
        assert!(o.stdout.contains("turbonop-lib: missing/x.lib: "), "{o:?}");
    }
    assert!(temps_left(&dir).is_empty(), "{:?}", temps_left(&dir));
    let _ = std::fs::remove_dir_all(&dir);
}

/// One library and nothing else: copied byte for byte, as lib.exe copies
/// it (its dates and tables kept, /Brepro or not), unless turbonop-lib folds;
/// a /REMOVE makes it write the library again.
#[test]
fn one_library_alone_is_copied() {
    let dir = loose_dir("copy");
    let o = lib_in(&dir, "x.lib", "--fold=none");
    assert_eq!(o.exit, 0, "{o:?}");
    // Not as turbonop-lib would write it: a date in each member header.
    let mut original = std::fs::read(dir.join("x.lib")).unwrap();
    let archive = turbonop_archive::Archive::parse(&original).unwrap();
    let at = usize::try_from(archive.files().last().unwrap().header_offset).unwrap() + 16;
    original[at..at + 12].copy_from_slice(b"1234567890  ");
    std::fs::write(dir.join("in.lib"), &original).unwrap();
    for words in [
        &["/nologo", "/OUT:y.lib", "in.lib"][..],
        &["/nologo", "/Brepro", "/MACHINE:X64", "/OUT:y.lib", "in.lib"][..],
    ] {
        let o = run(Flavor::Lib, &w(words), &env_in(&dir));
        assert_eq!(o.exit, 0, "{o:?}");
        assert_eq!(o.stdout, "", "{o:?}");
        assert_eq!(std::fs::read(dir.join("y.lib")).unwrap(), original);
    }
    let o = run(
        Flavor::Lib,
        &w(&[
            "/nologo",
            "/Brepro",
            "/REMOVE:none.obj",
            "/OUT:z.lib",
            "in.lib",
        ]),
        &env_in(&dir),
    );
    assert_eq!(o.exit, 0, "{o:?}");
    assert_ne!(std::fs::read(dir.join("z.lib")).unwrap(), original);
    // Folding: folded, not copied.
    let mut env = env_in(&dir);
    env.lib_options = Some(lib_env("--fold=identical"));
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/Brepro", "/OUT:f.lib", "in.lib"]),
        &env,
    );
    assert_eq!(o.exit, 0, "{o:?}");
    assert_ne!(std::fs::read(dir.join("f.lib")).unwrap(), original);
    let _ = std::fs::remove_dir_all(&dir);
}

#[path = "run_links_tests.rs"]
mod links;

#[path = "run_winrt_tests.rs"]
mod winrt;

/// Folds `objects` (of testdata/coff/tables) with the self-check under
/// `strict`, so a fold the self-check rejects fails the test; gives the
/// library's members' names.
fn fold_strictly(name: &str, objects: &[&str]) -> Vec<String> {
    let dir = scratch(name);
    let mut args = w(&["/nologo", "/Brepro", "/OUT:f.lib"]);
    for o in objects {
        let file = format!("{o}.obj");
        std::fs::copy(testdata(&format!("coff/tables/{file}")), dir.join(&file)).unwrap();
        args.push(file);
    }
    let mut env = env_in(&dir);
    env.lib_options = Some(lib_env("--fold=identical --precomp=library --strict"));
    let o = run(Flavor::Lib, &args, &env);
    assert_eq!(o.exit, 0, "{name}: {o:?}");
    assert!(!o.stdout.contains("warning"), "{name}: {o:?}");
    let data = std::fs::read(dir.join("f.lib")).unwrap();
    let archive = turbonop_archive::Archive::parse(&data).unwrap();
    let names = archive.files().map(|m| text(&m.name)).collect();
    let _ = std::fs::remove_dir_all(&dir);
    names
}

/// cl's C and C++ front ends write the same COMDATs (a `selectany`
/// constant, a floating-point constant) under their own `@comp.id` and
/// `S_COMPILE3`, as `libucrt.lib`'s members do (`_Fenv1`,
/// `__real@0000000000000000`): each language's copies fold into a
/// synthesized member of its own, which the self-check accepts (it once
/// fell back: one COMDAT held by two synthesized members).
#[test]
fn c_and_cpp_copies_of_one_comdat_fold_apart() {
    for arch in ["x64", "x86"] {
        let objects: Vec<String> = ["c", "c2", "cpp", "cpp2"]
            .iter()
            .map(|u| format!("msvc-{arch}-mixed-{u}"))
            .collect();
        let objects: Vec<&str> = objects.iter().map(String::as_str).collect();
        let names = fold_strictly(&format!("mixed-{arch}"), &objects);
        let synthesized = names
            .iter()
            .filter(|n| n.starts_with("turbonop-lib"))
            .count();
        assert_eq!(synthesized, 3, "{arch}: {names:?}");
    }
}

/// `.retplne` records (`/d2guardretpoline`) move with their code, and the
/// self-check reads them as entries, not as a section that must stay the
/// same (`BufferOverflow.lib` once fell back: `.retplne` changed).
#[test]
fn retpoline_tables_split_and_pass_the_self_check() {
    let names = fold_strictly(
        "retpoline",
        &["msvc-x64-retpoline-one", "msvc-x64-retpoline-two"],
    );
    assert!(
        names.iter().any(|n| n.starts_with("turbonop-lib")),
        "{names:?}"
    );
}

/// ARM64X, ARM64EC, ARM64 and x64 import libraries archived again (with
/// `/REMOVE` of a member that isn't there, or together): the bytes and
/// messages lib.exe 14.52 gave (tools/coff/arm64x.cmd): members of other
/// machines left out, `/<ECSYMBOLS>/` only for `/MACHINE:ARM64EC` or
/// `ARM64X`, import objects' names as lib.exe lists them when archiving,
/// LNK4006 for an import's names defined twice.
#[test]
fn arm64x_libraries_archived_again_are_lib_exes() {
    let cases: &[(&str, &[&str])] = &[
        ("nomach", &["/REMOVE:none.obj", "x.lib"]),
        ("arm64x", &["/machine:arm64x", "/REMOVE:none.obj", "x.lib"]),
        ("arm64", &["/machine:arm64", "/REMOVE:none.obj", "x.lib"]),
        (
            "arm64ec",
            &["/machine:arm64ec", "/REMOVE:none.obj", "x.lib"],
        ),
        ("ec-nomach", &["/REMOVE:none.obj", "ec.lib"]),
        (
            "ec-arm64",
            &["/machine:arm64", "/REMOVE:none.obj", "ec.lib"],
        ),
        (
            "ec-arm64ec",
            &["/machine:arm64ec", "/REMOVE:none.obj", "ec.lib"],
        ),
        ("x-x64-nomach", &["x.lib", "x64.lib"]),
        ("ec-x64-nomach", &["ec.lib", "x64.lib"]),
        ("nat-x64-nomach", &["nat.lib", "x64.lib"]),
        (
            "const-arm64x",
            &["/machine:arm64x", "/REMOVE:none.obj", "c.lib"],
        ),
        ("x64-dup", &["x64.lib", "x64b.lib"]),
    ];
    let dir = scratch("arm64x");
    for lib in ["x", "ec", "c", "x64", "x64b", "nat"] {
        let name = format!("{lib}.lib");
        std::fs::copy(testdata(&format!("coff/arm64x/{name}")), dir.join(&name)).unwrap();
    }
    for &(name, args) in cases {
        let out = format!("lib-{name}.lib");
        let mut all = w(&["/nologo", "/Brepro", &format!("/out:{out}")]);
        all.extend(w(args));
        let o = run(Flavor::Lib, &all, &env_in(&dir));
        let want =
            std::fs::read_to_string(testdata(&format!("coff/arm64x/lib-{name}.txt"))).unwrap();
        let lf = |s: &str| s.replace("\r\n", "\n").trim_end().to_string();
        assert_eq!(lf(&o.stdout), lf(&want), "{name}: {o:?}");
        let want = std::fs::read(testdata(&format!("coff/arm64x/{out}"))).unwrap();
        assert!(
            std::fs::read(dir.join(&out)).unwrap() == want,
            "{name}: not lib.exe's bytes"
        );
    }
    // Alone, with folding on: lib.exe's copy, the EC half kept.
    let mut env = env_in(&dir);
    env.lib_options = Some(lib_env("--fold=identical --precomp=library --strict"));
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/out:alone.lib", "x.lib"]),
        &env,
    );
    assert_eq!(o.exit, 0, "{o:?}");
    assert!(
        std::fs::read(dir.join("alone.lib")).unwrap()
            == std::fs::read(testdata("coff/arm64x/x.lib")).unwrap()
    );
    // x64 then ARM64 (inferred x64): lib.exe stops.
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/out:bad.lib", "x64.lib", "nat.lib"]),
        &env_in(&dir),
    );
    assert_eq!(o.exit, 1392, "{o:?}");
    assert!(
        o.stdout.contains("nat.lib(nat.dll) : fatal error LNK1392"),
        "{o:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An ARM64X library given alone and folded keeps its `/<ECSYMBOLS>/`
/// (lib.exe's library is its copy): without it, the folded library would
/// list its EC names in the linker members, and ARM64EC links couldn't
/// find them.
#[test]
fn a_lone_arm64x_library_folded_keeps_its_ec_symbols() {
    let dir = scratch("lone-arm64x");
    for o in ["msvc-arm64-cf-one", "msvc-arm64-cf-two"] {
        std::fs::copy(
            testdata(&format!("coff/tables/{o}.obj")),
            dir.join(format!("{o}.obj")),
        )
        .unwrap();
    }
    let o = run(
        Flavor::Lib,
        &w(&[
            "/nologo",
            "/machine:arm64x",
            "/out:x.lib",
            "msvc-arm64-cf-one.obj",
            "msvc-arm64-cf-two.obj",
        ]),
        &env_in(&dir),
    );
    assert_eq!(o.exit, 0, "{o:?}");
    let ec = |name: &str| {
        let data = std::fs::read(dir.join(name)).unwrap();
        turbonop_archive::Archive::parse(&data)
            .unwrap()
            .ec_symbols()
            .is_some()
    };
    assert!(ec("x.lib"));
    let mut env = env_in(&dir);
    env.lib_options = Some(lib_env("--fold=identical --precomp=library --strict"));
    let o = run(Flavor::Lib, &w(&["/nologo", "/out:f.lib", "x.lib"]), &env);
    assert_eq!(o.exit, 0, "{o:?}");
    let folded = std::fs::read(dir.join("f.lib")).unwrap();
    assert_ne!(
        folded,
        std::fs::read(dir.join("x.lib")).unwrap(),
        "nothing folded"
    );
    assert!(ec("f.lib"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The size guard: a fold that would make the library no smaller writes
/// the unfolded library instead, lib.exe's bytes (with `/Brepro`), with
/// nothing printed (but under `stats`), as a success even under `strict`;
/// `size-guard=off` (on the command line or in `_LIB_`) writes
/// the folded library anyway; and a fold that makes the library smaller
/// is written as ever.
#[test]
fn the_size_guard_writes_the_unfolded_library_when_folding_would_grow_it() {
    let dir = scratch("guard");
    for (from, to) in [
        ("coff/loose/msvc-od-a.obj", "a.obj"),
        ("coff/loose/msvc-od-b.obj", "b.obj"),
        ("coff/loose/msvc-od-c.obj", "c.obj"),
        ("coff/objects.obj", "p.obj"),
        ("coff/objects-big.obj", "q.obj"),
    ] {
        std::fs::copy(testdata(from), dir.join(to)).unwrap();
    }
    // Every member made (`--min-saving=0`): the loose fixtures' members
    // are too small to pay for themselves.
    let lib = |out: &str, inputs: &[&str], more: &[&str], env: Option<&str>| {
        let mut args = vec!["/nologo", "/Brepro"];
        args.extend_from_slice(more);
        let out_arg = format!("/OUT:{out}");
        args.push(out_arg.as_str());
        args.extend_from_slice(inputs);
        let mut e = env_in(&dir);
        e.lib_options = Some(lib_env(format!("--min-saving=0 {}", env.unwrap_or(""))));
        let o = super::run(Flavor::Lib, &w(&args), &e);
        let data = std::fs::read(dir.join(out)).unwrap_or_default();
        let synthesized = turbonop_archive::Archive::parse(&data).map_or(0, |a| {
            a.files()
                .filter(|m| m.name.starts_with(b"turbonop-lib"))
                .count()
        });
        (o, data, synthesized)
    };
    let fold = ["/TURBONOP:fold=identical"];
    let grows = ["a.obj", "b.obj", "c.obj"];
    let (plain, unfolded, _) = lib("plain.lib", &grows, &[], None);
    assert_eq!(plain.exit, 0, "{plain:?}");

    // Guarded: lib.exe's library, and nothing said.
    let (o, data, n) = lib("guarded.lib", &grows, &fold, None);
    assert_eq!((o.exit, o.stdout.as_str(), o.stderr.as_str()), (0, "", ""));
    assert_eq!(n, 0);
    assert!(data == unfolded, "not the unfolded library");
    // Under strict: the same, not a failure.
    let (o, data, _) = lib(
        "strict.lib",
        &grows,
        &["/TURBONOP:fold=identical", "/TURBONOP:strict"],
        None,
    );
    assert_eq!((o.exit, o.stdout.as_str()), (0, ""), "{o:?}");
    assert!(data == unfolded);
    // Under stats: why.
    let (o, data, _) = lib(
        "stats.lib",
        &grows,
        &["/TURBONOP:fold=identical", "/TURBONOP:stats"],
        None,
    );
    assert_eq!(o.exit, 0);
    assert!(data == unfolded);
    let line = o
        .stdout
        .lines()
        .find(|l| l.starts_with("turbonop-lib: size guard: "))
        .unwrap_or_else(|| panic!("{o:?}"));
    assert!(
        line.ends_with(&format!(
            "than the unfolded one ({} bytes), so it was written unfolded",
            unfolded.len()
        )),
        "{line}"
    );
    assert!(!o.stdout.contains("warning"), "{o:?}");

    // Forced: the folded library, larger.
    for (more, env) in [
        (
            &["/TURBONOP:fold=identical", "/TURBONOP:size-guard=off"][..],
            None,
        ),
        (&fold[..], Some("--size-guard=off")),
        // (`_LIB_` is read after the command line, as lib.exe reads it: its
        // options win.)
        (
            &[
                "/TURBONOP:fold=identical",
                "/TURBONOP:SIZE-GUARD=ON",
                "/TURBONOP:stats",
            ][..],
            Some("--size-guard=off"),
        ),
    ] {
        let (o, data, n) = lib("forced.lib", &grows, more, env);
        assert_eq!(o.exit, 0, "{o:?}");
        assert_eq!(n, 2, "{o:?}");
        assert!(
            data.len() > unfolded.len(),
            "{} {}",
            data.len(),
            unfolded.len()
        );
        if more.len() == 3 {
            assert!(o.stdout.contains("; size guard off)"), "{o:?}");
        }
    }
    // `_LIB_`'s `on` over the command line's `off`.
    let (_, data, _) = lib(
        "on.lib",
        &grows,
        &["/TURBONOP:fold=identical", "/TURBONOP:size-guard=off"],
        Some("--size-guard=on"),
    );
    assert!(data == unfolded);

    // A fold that saves: written folded, smaller, and stats say how much.
    let saves = ["p.obj", "q.obj"];
    let (_, unfolded, _) = lib("plain2.lib", &saves, &[], None);
    let (o, data, n) = lib(
        "saves.lib",
        &saves,
        &["/TURBONOP:fold=identical", "/TURBONOP:stats"],
        None,
    );
    assert_eq!((o.exit, n), (0, 1), "{o:?}");
    assert!(data.len() < unfolded.len());
    let want = format!(
        "turbonop-lib: size: {} bytes folded, {} bytes unfolded ({} saved)",
        data.len(),
        unfolded.len(),
        unfolded.len() - data.len()
    );
    assert!(o.stdout.lines().any(|l| l == want), "{want}\n{o:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `pch=<path>`: PCH objects outside the library, here an archive of them
/// at a path with a colon, a comma, and spaces, given on the command line,
/// in a response file, in `_LIB_`, and relative to the current
/// directory: the same library each time, smaller than without, and
/// without the PCH objects in it. One that can't be read is a warning (an
/// error under `strict`), and the library is what it is without it.
#[test]
fn pch_objects_outside_the_library() {
    let dir = scratch("pch");
    let objects = ["xa1.obj", "xa2.obj", "xa3.obj", "xb1.obj", "xb2.obj"];
    for o in objects {
        std::fs::copy(testdata(&format!("coff/fold/{o}")), dir.join(o)).unwrap();
    }
    let sub = dir.join("PCHs, all of them");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::copy(testdata("coff/fold/xpch.lib"), sub.join("p c h.lib")).unwrap();
    let pch = sub.join("p c h.lib").display().to_string();
    // (A colon too, where paths have drive letters.)
    assert!(pch.contains(',') && pch.contains(' '));
    assert!(!cfg!(windows) || pch.contains(':'));
    let lib = |flavor: Flavor, out: &str, extra: &[String], env: &Env| -> Vec<u8> {
        // (/Brepro: the members' dates would differ between runs; llvm-lib
        // writes none.)
        let mut a = w(&["/nologo", &format!("/OUT:{out}"), "/TURBONOP:compact"]);
        if flavor == Flavor::Lib {
            a.push("/Brepro".into());
        }
        a.extend(objects.iter().map(ToString::to_string));
        a.extend(extra.iter().cloned());
        let o = run(flavor, &a, env);
        assert_eq!(o.exit, 0, "{o:?}");
        std::fs::read(dir.join(out)).unwrap()
    };
    let env = env_in(&dir);
    let without = lib(Flavor::Lib, "without.lib", &[], &env);
    let given = lib(
        Flavor::Lib,
        "given.lib",
        &[format!("/TURBONOP:pch={pch}")],
        &env,
    );
    assert!(
        given.len() < without.len(),
        "{} {}",
        given.len(),
        without.len()
    );
    let archive = turbonop_archive::Archive::parse(&given).unwrap();
    assert!(archive.files().all(|m| !m.name.starts_with(b"xpch")));
    std::fs::write(dir.join("args.rsp"), format!("\"/TURBONOP:pch={pch}\"\r\n")).unwrap();
    assert_eq!(lib(Flavor::Lib, "rsp.lib", &w(&["@args.rsp"]), &env), given);
    let mut from_env = env_in(&dir);
    from_env.lib_options = Some(lib_env(format!("--pch=\"{pch}\"")));
    assert_eq!(lib(Flavor::Lib, "env.lib", &[], &from_env), given);
    assert_eq!(
        lib(
            Flavor::Lib,
            "relative.lib",
            &[format!(
                "/TURBONOP:pch=PCHs, all of them{}p c h.lib",
                std::path::MAIN_SEPARATOR
            )],
            &env
        ),
        given
    );
    // Twice, and with a file of no use, the same.
    assert_eq!(
        lib(
            Flavor::Lib,
            "twice.lib",
            &[
                format!("/TURBONOP:pch={pch}"),
                "/TURBONOP:pch=xa1.obj".into(),
                format!("/turbonop:PCH={pch}"),
            ],
            &env
        ),
        given
    );
    // llvm-lib's personality takes it too.
    let llvm_without = lib(Flavor::LlvmLib, "llvm-without.lib", &[], &env);
    let llvm = lib(
        Flavor::LlvmLib,
        "llvm.lib",
        &[format!("/turbonop:pch={pch}")],
        &env,
    );
    assert!(llvm.len() < llvm_without.len());
    // A path that can't be read.
    let mut a = w(&[
        "/nologo",
        "/Brepro",
        "/OUT:missing.lib",
        "/TURBONOP:compact",
    ]);
    a.extend(objects.iter().map(ToString::to_string));
    a.push("/TURBONOP:pch=no such.lib".into());
    let o = run(Flavor::Lib, &a, &env);
    assert_eq!(o.exit, 0, "{o:?}");
    assert!(o.stdout.contains("pch=no such.lib can't be read"), "{o:?}");
    assert_eq!(std::fs::read(dir.join("missing.lib")).unwrap(), without);
    a.push("/TURBONOP:strict".into());
    let o = run(Flavor::Lib, &a, &env);
    assert_ne!(o.exit, 0, "{o:?}");
}

/// The members of `library` holding a COMDAT section named `name`, by
/// member name: (member, how many such sections).
fn comdat_sections(library: &[u8], name: &[u8]) -> Vec<(String, usize)> {
    let archive = turbonop_archive::Archive::parse(library).unwrap();
    archive
        .files()
        .filter_map(|m| {
            let Ok(turbonop_coff_object::File::Object(o)) =
                turbonop_coff_object::File::parse(m.data)
            else {
                return None;
            };
            let n = o
                .sections
                .iter()
                .filter(|s| s.name.as_bytes() == name && s.characteristics & 0x1000 != 0)
                .count();
            (n > 0).then(|| (String::from_utf8_lossy(&m.name).into_owned(), n))
        })
        .collect()
}

/// `sections=` on real objects (testdata/turbonop-lib/sections, from
/// tools/turbonop-lib/sections: cl's and clang-cl's, each with an initializer
/// vector in `.myinit$*` and a registry in `.myreg$*` of its own, their
/// inline variables' entries in COMDATs associative to the variables).
/// Undeclared, the sections keep every member from folding, and `stats`
/// says which and how much. Declared, the members fold (and pass the
/// self-check, under `strict`): the registry's COMDAT entries move with
/// their variables into a synthesized member, the initializers' stay in
/// their members, in their places. cl's inline variables' dynamic
/// initializers are `static` functions in COMDATs of their own, which the
/// entries name, so they move only under `locals=copy` (clang-cl's are in
/// the variable's COMDAT). cl writes an `/INCLUDE` of each such
/// variable, which gives its member side effects; under `preserve` they
/// fold even so, the index unchanged.
#[test]
fn declared_sections_on_real_objects() {
    const DECLARED: &str = "--sections=.myinit$*:initializers,.myreg$*:data";
    for compiler in ["cl", "clang"] {
        let dir = scratch(&format!("sections-{compiler}"));
        std::fs::copy(
            testdata(&format!("turbonop-lib/sections/{compiler}.lib")),
            dir.join("in.lib"),
        )
        .unwrap();
        let fold = |options: &str| {
            let env = Env {
                lib_options: Some(lib_env(format!(
                    "--fold=identical --strict --stats {options}"
                ))),
                ..env_in(&dir)
            };
            let o = run(
                Flavor::Lib,
                &w(&["/nologo", "/out:out.lib", "in.lib"]),
                &env,
            );
            assert_eq!(o.exit, 0, "{compiler} {options}: {o:?}");
            (o.stdout, std::fs::read(dir.join("out.lib")).unwrap())
        };
        let (stats, out) = fold("--pull=relaxed");
        for line in [
            "turbonop-lib: 4 members passed through: a section of an unknown kind",
            "turbonop-lib: unknown sections: 2 names kept 4 members from folding",
            "turbonop-lib: unknown section .myinit$m: 2 members (2 with no other unknown section), ",
            "turbonop-lib: unknown section .myreg$m: 2 members (2 with no other unknown section), ",
        ] {
            assert!(stats.contains(line), "{compiler}: {line}\n{stats}");
        }
        assert!(
            comdat_sections(&out, b".myreg$m")
                .iter()
                .all(|(m, _)| !m.starts_with("turbonop-lib"))
        );
        for (pull, locals) in [
            ("preserve", "keep"),
            ("relaxed", "keep"),
            ("preserve", "copy"),
            ("relaxed", "copy"),
        ] {
            let (stats, out) = fold(&format!("--pull={pull} --locals={locals} {DECLARED}"));
            let pull = format!("{pull} {locals}");
            assert!(!stats.contains("unknown"), "{compiler} {pull}: {stats}");
            assert!(
                stats.contains("turbonop-lib: 2 copies not folded: an initializer"),
                "{compiler} {pull}: {stats}"
            );
            // The initializers' COMDAT entries stay, one in each member.
            let init = comdat_sections(&out, b".myinit$m");
            assert_eq!(init.len(), 2, "{compiler} {pull}: {init:?}");
            assert!(
                init.iter()
                    .all(|(m, n)| !m.starts_with("turbonop-lib") && *n == 1)
            );
            // The registry's moved, but cl's unless copying locals.
            let reg = comdat_sections(&out, b".myreg$m");
            let moved = reg
                .iter()
                .filter(|(m, _)| m.starts_with("turbonop-lib"))
                .count();
            let stays = compiler == "cl" && locals == "keep";
            assert_eq!(
                (moved, reg.len()),
                if stays { (0, 2) } else { (1, 1) },
                "{compiler} {pull}: {reg:?}\n{stats}"
            );
        }
    }
}

/// Each name of `library`'s index, and its member's name.
fn index_members(library: &[u8]) -> std::collections::BTreeMap<Vec<u8>, String> {
    let archive = turbonop_archive::Archive::parse(library).unwrap();
    let names: std::collections::HashMap<u64, String> = archive
        .files()
        .map(|m| {
            (
                m.header_offset,
                String::from_utf8_lossy(&m.name).into_owned(),
            )
        })
        .collect();
    archive
        .symbols()
        .into_iter()
        .map(|s| (s.name.to_vec(), names[&s.member].clone()))
        .collect()
}

/// `--pull=preserve` on real objects (testdata/turbonop-lib/preserve, from
/// tools/turbonop-lib/preserve: cl's, the first member, which the index names
/// for every shared name, with a dynamic initializer): the groups whose
/// first definer has side effects fold as under `relaxed`, and the index
/// sends every name to the member it sent it to, where `relaxed` sends the
/// folded names to synthesized members. (tools/turbonop-lib/preserve/run.py
/// links programs that reach the initializer's member only through those
/// names.)
#[test]
fn preserve_folds_a_definer_with_initializers_and_keeps_the_index() {
    let dir = scratch("preserve");
    std::fs::copy(
        testdata("turbonop-lib/preserve/preserve.lib"),
        dir.join("in.lib"),
    )
    .unwrap();
    let original = index_members(&std::fs::read(dir.join("in.lib")).unwrap());
    assert_eq!(original[&b"?get@?$Box@H@@SAHH@Z"[..]], "a_init.obj");
    let fold = |pull: &str| {
        let env = Env {
            lib_options: Some(lib_env(format!(
                "--fold=identical --strict --stats --pull={pull}"
            ))),
            ..env_in(&dir)
        };
        let o = run(
            Flavor::Lib,
            &w(&["/nologo", "/out:out.lib", "in.lib"]),
            &env,
        );
        assert_eq!(o.exit, 0, "{pull}: {o:?}");
        (o.stdout, std::fs::read(dir.join("out.lib")).unwrap())
    };
    let (relaxed, relaxed_lib) = fold("relaxed");
    let (stats, out) = fold("preserve");
    let groups = |s: &str| {
        s.lines()
            .find(|l| l.contains("groups folded"))
            .unwrap()
            .to_string()
    };
    assert_eq!(groups(&stats), groups(&relaxed), "{stats}");
    assert!(!stats.contains("side effects"), "{stats}");
    // Every name to its member, as lib.exe's index sends it; the folded
    // names' entries under relaxed to synthesized members.
    let now = index_members(&out);
    for (name, member) in &original {
        assert_eq!(
            now.get(name),
            Some(member),
            "{}",
            String::from_utf8_lossy(name)
        );
    }
    assert!(index_members(&relaxed_lib)[&b"?get@?$Box@H@@SAHH@Z"[..]].starts_with("turbonop-lib"));
    // And from outside: verify finds every index entry where it was.
    let report = turbonop_verify::coff::library::verify(
        &std::fs::read(dir.join("in.lib")).unwrap(),
        &out,
        &turbonop_verify::Options::default(),
    )
    .unwrap();
    assert!(report.passed(), "{}", report.text());
}

/// clang-cl's `??_E` (a weak alias of `??_G`) in three members
/// (testdata/turbonop-lib/defaults: `lib.exe` sends it to the last): folded
/// under `preserve`, every name, `??_E` too, stays sent where `lib.exe`'s
/// index sent it, and the fold verifies.
#[test]
fn folding_keeps_the_entries_of_aliases_in_several_members() {
    let dir = scratch("aliases");
    std::fs::copy(
        testdata("turbonop-lib/defaults/coff/lib-aliases.lib"),
        dir.join("in.lib"),
    )
    .unwrap();
    let original = std::fs::read(dir.join("in.lib")).unwrap();
    let before = index_members(&original);
    let alias = &b"??_E?$Box@H@@UEAAPEAXI@Z"[..];
    assert_eq!(before[alias], "d.obj", "the last of f, e, d");
    let env = Env {
        lib_options: Some(lib_env("--fold=identical --strict --stats")),
        ..env_in(&dir)
    };
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/out:out.lib", "in.lib"]),
        &env,
    );
    assert_eq!(o.exit, 0, "{o:?}");
    assert!(!o.stdout.contains(" 0 groups folded"), "{o:?}");
    let out = std::fs::read(dir.join("out.lib")).unwrap();
    let after = index_members(&out);
    for (name, member) in &before {
        assert_eq!(
            after.get(name),
            Some(member),
            "{}",
            String::from_utf8_lossy(name)
        );
    }
    let report = turbonop_verify::coff::library::verify(
        &original,
        &out,
        &turbonop_verify::Options::default(),
    )
    .unwrap();
    assert!(report.passed(), "{}", report.text());
}

/// A thin library at `dir/at` of the files `names` (relative to its
/// directory), as `llvm-lib /llvmlibthin` writes one: `!<thin>`, a `//`
/// table of the names (each ended `/\n`), then a header for each, its
/// file's size and no data. (No index: turbonop-lib makes its own.)
fn thin_library(dir: &Path, at: &str, names: &[&str]) {
    let lib = dir.join(at);
    let base = lib.parent().unwrap().to_path_buf();
    let mut table = String::new();
    let mut offsets = Vec::new();
    for n in names {
        offsets.push(table.len());
        table.push_str(n);
        table.push_str("/\n");
    }
    let mut out = b"!<thin>\n".to_vec();
    let size = table.len();
    out.extend(
        format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n",
            "//", "", "", "", ""
        )
        .bytes(),
    );
    out.extend(table.bytes());
    if size % 2 == 1 {
        out.push(b'\n');
    }
    for (n, at) in names.iter().zip(offsets) {
        let size = std::fs::metadata(base.join(n)).unwrap().len();
        let name = format!("/{at}");
        out.extend(
            format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n",
                "0", "0", "0", "644"
            )
            .bytes(),
        );
    }
    std::fs::write(lib, out).unwrap();
}

/// The loose objects in `dir/o`, a thin library of them in `dir/l` (its
/// members named against its own directory, `../o/a.obj`), and the regular
/// library llvm-lib makes of the same objects, so named, at
/// `dir/objects.lib`.
fn thin_dir(name: &str) -> PathBuf {
    let dir = loose_dir(name);
    std::fs::create_dir_all(dir.join("o")).unwrap();
    std::fs::create_dir_all(dir.join("l")).unwrap();
    for m in ["a", "b", "c"] {
        std::fs::rename(dir.join(format!("{m}.obj")), dir.join(format!("o/{m}.obj"))).unwrap();
    }
    let names = ["../o/a.obj", "../o/b.obj", "../o/c.obj"];
    thin_library(&dir, "l/thin.lib", &names);
    let mut words = vec!["/out:../objects.lib"];
    words.extend(names);
    let o = run(Flavor::LlvmLib, &w(&words), &env_in(&dir.join("l")));
    assert_eq!(o.exit, 0, "{o:?}");
    dir
}

/// A thin library's members are read from their files, named against the
/// library's directory (from another directory here): the library made of
/// it is the one made of its members, its index made from their symbols.
#[test]
fn a_thin_library_is_read_from_its_members_files() {
    let dir = thin_dir("thin");
    let objects = std::fs::read(dir.join("objects.lib")).unwrap();
    // llvm-lib: the same library, byte for byte.
    let o = run(
        Flavor::LlvmLib,
        &w(&["/out:from-thin.lib", "l/thin.lib"]),
        &env_in(&dir),
    );
    assert_eq!(o.exit, 0, "{o:?}");
    assert_eq!(std::fs::read(dir.join("from-thin.lib")).unwrap(), objects);
    // lib.exe's way (members in the thin library's order, llvm-lib's
    // reversed): the members (names and bytes) and the index of names.
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/Brepro", "/out:lib-from-thin.lib", "l/thin.lib"]),
        &env_in(&dir),
    );
    assert_eq!(o.exit, 0, "{o:?}");
    let out = std::fs::read(dir.join("lib-from-thin.lib")).unwrap();
    let out = turbonop_archive::Archive::parse(&out).unwrap();
    assert!(!out.is_thin());
    let regular = turbonop_archive::Archive::parse(&objects).unwrap();
    let members = |a: &turbonop_archive::Archive<'_>| -> Vec<(Vec<u8>, Vec<u8>)> {
        a.files()
            .map(|m| (m.name.to_vec(), m.data.to_vec()))
            .collect()
    };
    let mut reversed = members(&regular);
    reversed.reverse();
    assert_eq!(members(&out), reversed);
    let names = |a: &turbonop_archive::Archive<'_>| -> Vec<Vec<u8>> {
        let mut n: Vec<Vec<u8>> = a.symbols().iter().map(|s| s.name.to_vec()).collect();
        n.sort();
        n
    };
    assert!(!names(&out).is_empty());
    assert_eq!(names(&out), names(&regular));
    // /LIST and /EXTRACT too.
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/LIST", "l/thin.lib"]),
        &env_in(&dir),
    );
    assert_eq!(o.stdout, "../o/c.obj\n../o/b.obj\n../o/a.obj\n");
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/EXTRACT:../o/b.obj", "/OUT:b.obj", "l/thin.lib"]),
        &env_in(&dir),
    );
    assert_eq!(o.exit, 0, "{o:?}");
    assert_eq!(
        std::fs::read(dir.join("b.obj")).unwrap(),
        std::fs::read(dir.join("o/b.obj")).unwrap()
    );
}

/// A thin library compacted: the fold of its members, which verifies
/// against the library lib.exe's way makes of them.
#[test]
fn a_thin_library_compacted() {
    let dir = thin_dir("thin-compact");
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/Brepro", "/out:regular.lib", "l/thin.lib"]),
        &env_in(&dir),
    );
    assert_eq!(o.exit, 0, "{o:?}");
    let env = Env {
        lib_options: Some(lib_env("--compact")),
        ..env_in(&dir)
    };
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/Brepro", "/out:compact.lib", "l/thin.lib"]),
        &env,
    );
    assert_eq!(o.exit, 0, "{o:?}");
    let report = turbonop_verify::coff::library::verify(
        &std::fs::read(dir.join("regular.lib")).unwrap(),
        &std::fs::read(dir.join("compact.lib")).unwrap(),
        &turbonop_verify::Options::default(),
    )
    .unwrap();
    assert!(report.passed(), "{}", report.text());
}

/// A thin library's member whose file is gone is a missing input, as each
/// tool reports one; nothing is written.
#[test]
fn a_thin_librarys_missing_member() {
    let dir = thin_dir("thin-missing");
    std::fs::remove_file(dir.join("o/b.obj")).unwrap();
    let o = run(
        Flavor::Lib,
        &w(&["/nologo", "/out:x.lib", "l/thin.lib"]),
        &env_in(&dir),
    );
    assert_eq!(o.exit, 1181, "{o:?}");
    assert!(
        o.stdout
            .contains("fatal error LNK1181: cannot open input file '")
            && o.stdout.contains("b.obj'"),
        "{o:?}"
    );
    let o = run(
        Flavor::LlvmLib,
        &w(&["/out:x.lib", "l/thin.lib"]),
        &env_in(&dir),
    );
    assert_eq!(o.exit, 1, "{o:?}");
    assert!(
        o.stderr.ends_with("b.obj: no such file or directory\n"),
        "{o:?}"
    );
    assert!(!dir.join("x.lib").exists());
}

/// `library` with a table of type hashes after its linker members, as some
/// Windows SDKs' import libraries have.
fn with_hash_map(library: &[u8]) -> Vec<u8> {
    let archive = turbonop_archive::Archive::parse(library).unwrap();
    let tables: Vec<_> = archive.members().take(2).collect();
    let at = usize::try_from(tables[1].end()).unwrap();
    let mut member = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        "/<XFGHASHMAP>/", -1, "", "", 0, 12
    )
    .into_bytes();
    member.extend([0x1A, 3, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
    let moved = u32::try_from(member.len()).unwrap();
    let mut out = library.to_vec();
    let mut offsets = |table: usize, read: fn([u8; 4]) -> u32, write: fn(u32) -> [u8; 4]| {
        let start = usize::try_from(tables[table].data_offset).unwrap();
        let word = |out: &[u8], at: usize| read(out[at..at + 4].try_into().unwrap());
        for i in 1..=word(&out, start) as usize {
            let at = start + 4 * i;
            let offset = write(word(&out, at) + moved);
            out[at..at + 4].copy_from_slice(&offset);
        }
    };
    offsets(0, u32::from_be_bytes, u32::to_be_bytes);
    offsets(1, u32::from_le_bytes, u32::to_le_bytes);
    out.splice(at..at, member);
    out
}

/// A library's table of type hashes (`/<XFGHASHMAP>/`) isn't one of its
/// objects: not listed, and left out of a library made from it, as lib.exe
/// 14.52 does; kept in one that's only copied.
#[test]
fn a_hash_map_is_left_out() {
    let dir = scratch("hash-map");
    for (from, to) in [
        ("coff/loose/msvc-od-a.obj", "a.obj"),
        ("coff/loose/msvc-od-b.obj", "b.obj"),
        ("coff/loose/msvc-od-c.obj", "c.obj"),
    ] {
        std::fs::copy(testdata(from), dir.join(to)).unwrap();
    }
    let lib = |words: &[&str]| {
        let words: Vec<&str> = ["/nologo", "/brepro"]
            .iter()
            .chain(words)
            .copied()
            .collect();
        let o = run(Flavor::Lib, &w(&words), &env_in(&dir));
        assert_eq!(o.exit, 0, "{o:?}");
        o
    };
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    lib(&["/out:plain.lib", "a.obj", "b.obj"]);
    let mapped = with_hash_map(&read("plain.lib"));
    std::fs::write(dir.join("mapped.lib"), &mapped).unwrap();
    assert_eq!(
        lib(&["/list", "mapped.lib"]).stdout,
        lib(&["/list", "plain.lib"]).stdout
    );
    lib(&["/out:from-plain.lib", "plain.lib", "c.obj"]);
    lib(&["/out:from-mapped.lib", "mapped.lib", "c.obj"]);
    assert!(read("from-mapped.lib") == read("from-plain.lib"));
    lib(&["/out:copied.lib", "mapped.lib"]);
    assert!(read("copied.lib") == mapped);
    let _ = std::fs::remove_dir_all(&dir);
}
