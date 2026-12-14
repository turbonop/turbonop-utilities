//! The files a link writes beside its image: its manifest, its repro case,
//! and their names.

use std::path::Path;
use turbonop_linker::{args, config, link};

#[cfg(windows)]
use crate::common::{Sym, input, link_outcome, object, response_lines};
use crate::common::{
    archive, at_rva, defining, directory, link_to, run, scratch, u16_at, u32_at, write_all,
};

/// link.exe's manifest for `words`' options (an EXE's).
fn manifest_for(words: &[&str]) -> String {
    let args = args::command_line(words.iter().map(|w| (*w).to_owned()), None, None, &|p| {
        std::fs::read(p)
    })
    .unwrap();
    let mut diags = Vec::new();
    let config = config::parse(&args, &mut diags);
    String::from_utf8(turbonop_linker::manifest::xml(&config)).unwrap()
}

/// The default manifest's lines, as link.exe writes them (CRLF).
const MANIFEST_HEAD: &str = "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>\r\n\
<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>\r\n";

const MANIFEST_UAC: &str = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\r\n\
\x20   <security>\r\n\
\x20     <requestedPrivileges>\r\n\
\x20       <requestedExecutionLevel level='asInvoker' uiAccess='false' />\r\n\
\x20     </requestedPrivileges>\r\n\
\x20   </security>\r\n\
\x20 </trustInfo>\r\n";

/// The manifest's XML, as link.exe writes it: the UAC section (the
/// default, `/MANIFESTUAC`'s fragment, or none), then each dependency once.
#[test]
fn the_manifest_is_link_exes_xml() {
    let end = "</assembly>\r\n";
    assert_eq!(
        manifest_for(&["/MANIFEST"]),
        format!("{MANIFEST_HEAD}{MANIFEST_UAC}{end}")
    );
    assert_eq!(
        manifest_for(&["/MANIFEST", "/MANIFESTUAC"]),
        format!("{MANIFEST_HEAD}{MANIFEST_UAC}{end}")
    );
    assert_eq!(
        manifest_for(&["/MANIFEST", "/MANIFESTUAC:NO"]),
        format!("{MANIFEST_HEAD}{end}")
    );
    let admin = manifest_for(&[
        "/MANIFEST",
        "/MANIFESTUAC:level='requireAdministrator' uiAccess='true'",
    ]);
    assert!(admin.contains(
        "        <requestedExecutionLevel level='requireAdministrator' uiAccess='true' />\r\n"
    ));
    let dep = "/MANIFESTDEPENDENCY:type='win32' name='A.B' version='1.0.0.0'";
    let deps = manifest_for(&[
        "/MANIFEST",
        dep,
        "/MANIFESTDEPENDENCY:type='win32' name='C.D'",
        dep,
    ]);
    let block = |id: &str| {
        format!(
            "  <dependency>\r\n    <dependentAssembly>\r\n      <assemblyIdentity {id} />\r\n    </dependentAssembly>\r\n  </dependency>\r\n"
        )
    };
    assert_eq!(
        deps,
        format!(
            "{MANIFEST_HEAD}{MANIFEST_UAC}{}{}{end}",
            block("type='win32' name='A.B' version='1.0.0.0'"),
            block("type='win32' name='C.D'")
        ),
        "each dependency once, in order"
    );
}

/// The resources of an image: (type, name, language, data).
fn resources_of(d: &[u8]) -> Vec<(u32, u32, u32, Vec<u8>)> {
    let (base, _) = directory(d, 2);
    let mut out = Vec::new();
    let table = |o: u32| -> Vec<(u32, u32)> {
        let h = at_rva(d, base + o, 16);
        let n = u32::from(u16_at(h, 12)) + u32::from(u16_at(h, 14));
        let entries = at_rva(d, base + o + 16, 8 * n as usize);
        (0..n as usize)
            .map(|k| (u32_at(entries, 8 * k), u32_at(entries, 8 * k + 4)))
            .collect()
    };
    for (ty, o) in table(0) {
        for (name, o2) in table(o & 0x7FFF_FFFF) {
            for (lang, leaf) in table(o2 & 0x7FFF_FFFF) {
                let e = at_rva(d, base + leaf, 16);
                let (rva, size) = (u32_at(e, 0), u32_at(e, 4));
                out.push((ty, name, lang, at_rva(d, rva, size as usize).to_vec()));
            }
        }
    }
    out
}

/// `/MANIFEST:EMBED`: the manifest is the image's RT_MANIFEST (ID 1 for an
/// EXE, 2 for a DLL, or `ID=`'s), language 1033; `/MANIFEST` writes it
/// beside the image; a dependency alone asks for it beside the image too,
/// and `/MANIFEST:NO` for none; `/MANIFESTINPUT` without `/MANIFEST:EMBED`
/// is LNK1220.
#[test]
fn the_manifest_is_where_link_exe_puts_it() {
    let dir = scratch("manifest");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "main.obj",
    ];
    let link = |extra: &[&str]| run(&dir, &[&base[..], extra].concat());
    let xml = format!("{MANIFEST_HEAD}{MANIFEST_UAC}</assembly>\r\n").into_bytes();
    let image = link(&["/MANIFEST:EMBED"]).expect("links");
    assert_eq!(resources_of(&image), [(24, 1, 1033, xml.clone())]);
    assert!(!dir.join("out.img.manifest").exists());
    let image = link(&["/MANIFEST:EMBED,ID=5"]).expect("links");
    assert_eq!(resources_of(&image)[0].1, 5);
    let image = link(&["/MANIFEST:EMBED", "/DLL", "/NOENTRY"]).expect("links");
    assert_eq!(resources_of(&image)[0].1, 2, "a DLL's is 2");
    link(&["/MANIFEST"]).expect("links");
    assert_eq!(std::fs::read(dir.join("out.img.manifest")).unwrap(), xml);
    std::fs::remove_file(dir.join("out.img.manifest")).unwrap();
    let dep = "/MANIFESTDEPENDENCY:type='win32' name='A.B'";
    link(&[dep]).expect("links");
    assert!(
        dir.join("out.img.manifest").exists(),
        "a dependency asks for one"
    );
    std::fs::remove_file(dir.join("out.img.manifest")).unwrap();
    link(&[dep, "/MANIFEST:NO"]).expect("links");
    assert!(!dir.join("out.img.manifest").exists());
    assert_eq!(
        link(&["/MANIFEST", "/MANIFESTINPUT:x.manifest"]),
        Err(vec![1220])
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the output and the files beside it are named without `/OUT`, as
/// link.exe 14.52 names them: for the first input that isn't a library
/// (with libraries alone, LNK1159); a `.def` file's `LIBRARY` names the
/// image and the map, not the others.
#[test]
fn outputs_are_named_for_the_first_object() {
    let dir = scratch("output-names");
    write_all(
        &dir,
        &[
            ("a.obj", defining("f")),
            ("k.lib", archive(&[("g.obj", defining("g"), &["g"])])),
            ("named.def", b"LIBRARY other\r\nEXPORTS f\r\n".to_vec()),
        ],
    );
    let path = |n: &str| dir.join(n).display().to_string();
    // The errors, and the files made. (In a process of its own, whose
    // directory is `dir`: the names are in the current one.)
    let link = |words: &[&str]| -> (Vec<u32>, Vec<String>) {
        let before = files_of(&dir);
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "outputs::a_link_in_its_directory",
                "--ignored",
                "--nocapture",
            ])
            .current_dir(&dir)
            .env("TURBONOP_RULES_WORDS", words.join("\n"))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&child.stdout).into_owned();
        let codes = said
            .lines()
            .find_map(|l| l.split_once("codes=").map(|c| c.1))
            .unwrap_or_else(|| panic!("{said}"))
            .split_whitespace()
            .map(|c| c.parse().unwrap())
            .collect();
        let mut made = files_of(&dir);
        made.retain(|f| !before.contains(f));
        for f in &made {
            std::fs::remove_file(dir.join(f)).unwrap();
        }
        (codes, made)
    };
    let library = std::fs::read(path("k.lib")).unwrap();
    for (words, codes, made) in [
        (
            &["k.lib", "a.obj", "/EXPORT:f", "/DEBUG", "/MAP"][..],
            &[][..],
            &["a.dll", "a.exp", "a.lib", "a.map", "a.pdb"][..],
        ),
        (
            &["a.obj", "/DEF:named.def", "/DEBUG", "/MAP"],
            &[],
            &["a.exp", "a.lib", "a.pdb", "other.dll", "other.map"],
        ),
        (
            &["a.obj", "/DEF:named.def", "/OUT:x.dll"],
            &[],
            &["x.dll", "x.exp", "x.lib"],
        ),
        (&["k.lib", "/DEF:named.def"], &[1159], &[]),
        (&["a.obj", "/EXPORT:h"], &[2001, 1120], &[]),
        (&["a.obj", "/EXPORT:h", "/OUT:x.dll"], &[2001, 1120], &[]),
    ] {
        let (c, m) = link(words);
        assert_eq!(
            (&c[..], &m[..]),
            (
                codes,
                &made.iter().map(|&m| m.to_owned()).collect::<Vec<_>>()[..]
            ),
            "{words:?}"
        );
    }
    assert_eq!(std::fs::read(path("k.lib")).unwrap(), library);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The names of the files in `dir`, sorted.
fn files_of(dir: &Path) -> Vec<String> {
    let mut files: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();
    files
}

/// A DLL linked from the current directory, its command line
/// `TURBONOP_RULES_WORDS` (one word a line), for
/// [`outputs_are_named_for_the_first_object`]: the errors' codes, printed.
#[test]
#[ignore = "a test's link in a process of its own"]
fn a_link_in_its_directory() {
    let Ok(words) = std::env::var("TURBONOP_RULES_WORDS") else {
        return;
    };
    let argv = ["/DLL", "/NOENTRY", "/NODEFAULTLIB"]
        .into_iter()
        .chain(words.lines())
        .map(str::to_owned);
    let words = args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
    let outcome = link::link(config::parse(&words, &mut Vec::new()));
    let codes: Vec<String> = outcome
        .diagnostics
        .iter()
        .filter(|d| d.is_error() && d.number() != 0)
        .map(|d| d.number().to_string())
        .collect();
    println!("codes={}", codes.join(" "));
}

/// A repro case (`/LINKREPRO`) as link.exe 14.52 makes one: every file the
/// link read copied into the directory (a second of a name `b.2.obj`),
/// `link.rsp` (the options as written, those naming a file the case's
/// copy, `/LINKREPRO` and `/LIBPATH` dropped; then the inputs) and
/// `env.setting`; its lines said as link.exe says them. Made only for the
/// output `/LINKREPROTARGET` names; made when the link fails; LNK1144 (and
/// no link) when the directory doesn't exist.
// (Windows paths: `link.rsp` names its files `.\x`, as link.exe's.)
#[cfg(windows)]
#[test]
fn a_repro_case_is_link_exes() {
    let dir = scratch("linkrepro");
    for sub in ["sub", "out", "case", "other", "failed"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(dir.join("b.obj"), defining("b")).unwrap();
    std::fs::write(dir.join("sub").join("b.obj"), defining("c")).unwrap();
    std::fs::write(
        dir.join("x.lib"),
        archive(&[("d.obj", defining("d"), &["d"])]),
    )
    .unwrap();
    std::fs::write(dir.join("x.def"), "EXPORTS\r\n  b\r\n").unwrap();
    let at = |p: &str| dir.join(p).display().to_string();
    let words = |case: &str, more: &[&str]| -> Vec<String> {
        let mut w: Vec<String> = [
            "/DLL".to_owned(),
            "/NOENTRY".to_owned(),
            "/NODEFAULTLIB".to_owned(),
            format!("/DEF:{}", at("x.def")),
            format!("/LIBPATH:{}", at("sub")),
            format!("/MAP:{}", at(r"out\x.map")),
            format!("/LINKREPRO:{}", at(case)),
            format!("/OUT:{}", at(r"out\x.dll")),
        ]
        .into();
        w.extend(more.iter().map(|m| (*m).to_owned()));
        w
    };
    let inputs = ["b.obj", r"sub\b.obj", "x.lib"];
    let outcome = link_outcome(&dir, &words("case", &inputs));
    assert!(outcome.written, "{:?}", outcome.diagnostics);
    let case = dir.join("case");
    assert_eq!(
        response_lines(&std::fs::read(case.join("link.rsp")).unwrap()),
        [
            "/DLL",
            "/NOENTRY",
            "/NODEFAULTLIB",
            r"/def:.\x.def",
            r"/map:.\x.map",
            r"/out:.\x.dll",
            r".\b.obj",
            r".\b.2.obj",
            r".\x.lib",
        ]
    );
    let mut said = vec![
        format!("LINK : writing a LINK_REPRO case to '{}'", at("case")),
        format!("Copying: {}", at("x.def")),
    ];
    said.extend(
        inputs
            .iter()
            .map(|i| format!("Copying: {}", input(&dir, i))),
    );
    assert_eq!(outcome.messages, said);
    for (from, to) in [
        ("x.def", "x.def"),
        ("b.obj", "b.obj"),
        (r"sub\b.obj", "b.2.obj"),
        ("x.lib", "x.lib"),
    ] {
        assert_eq!(
            std::fs::read(dir.join(from)).unwrap(),
            std::fs::read(case.join(to)).unwrap(),
            "{to}"
        );
    }
    // (The environment, `NAME=value` lines; not shown: it holds secrets.)
    let env = std::fs::read(case.join("env.setting")).unwrap();
    assert!(env.ends_with(b"\r\n") && env.contains(&b'='));
    assert_eq!(std::fs::read_dir(&case).unwrap().count(), 6);

    // Only for the output /LINKREPROTARGET names: its full path, or its
    // end after a separator.
    let other = link_outcome(&dir, &words("other", &["/LINKREPROTARGET:y.dll", "b.obj"]));
    assert!(other.written && other.messages.is_empty());
    assert_eq!(std::fs::read_dir(dir.join("other")).unwrap().count(), 0);
    let named = link_outcome(
        &dir,
        &words("other", &[r"/LINKREPROTARGET:OUT\X.DLL", "b.obj"]),
    );
    assert!(named.written && !named.messages.is_empty());
    assert!(dir.join("other").join("link.rsp").is_file());

    // A failed link's case: what it read.
    std::fs::write(
        dir.join("main.obj"),
        object(
            &[0xE8, 0, 0, 0, 0, 0xC3],
            &[(1, 1, 4)],
            &[Sym("main", 1), Sym("missing", 0)],
        ),
    )
    .unwrap();
    let failed = link_outcome(&dir, &words("failed", &["main.obj"]));
    assert!(!failed.written);
    assert!(failed.diagnostics.iter().any(|d| d.number() == 1120));
    assert_eq!(
        response_lines(&std::fs::read(dir.join("failed").join("link.rsp")).unwrap())[6..],
        [r".\main.obj"]
    );
    assert!(dir.join("failed").join("main.obj").is_file());

    // A directory that doesn't exist: LNK1144, and no link.
    let _ = std::fs::remove_file(dir.join("out").join("x.dll"));
    let missing = link_outcome(&dir, &words("nowhere", &["b.obj"]));
    assert!(!missing.written);
    let codes: Vec<u32> = missing
        .diagnostics
        .iter()
        .map(turbonop_linker::diagnostic::Diagnostic::number)
        .collect();
    assert_eq!(codes, [1144]);
    assert_eq!(
        missing.diagnostics[0].line(),
        format!(
            "LINK : fatal error LNK1144: LINK_REPRO names what can't be opened: '{}'",
            std::path::absolute(dir.join("nowhere").join("link.rsp"))
                .unwrap()
                .display()
        )
    );
    assert!(!dir.join("out").join("x.dll").exists());
    // (The environments first: the directory may stay, its inputs mapped.)
    for case in ["case", "other", "failed"] {
        std::fs::remove_file(dir.join(case).join("env.setting")).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A link that fails leaves no file it wrote, whenever it fails: at its
/// symbols, at a warning `/WX` makes an error, or when its last file can't be
/// written. (A directory is in the import library's place.) What isn't its
/// own is left alone.
#[test]
fn a_failed_link_leaves_no_files() {
    let dir = scratch("no-files");
    std::fs::write(dir.join("e.obj"), defining("e")).unwrap();
    std::fs::write(dir.join("out.txt"), "mine").unwrap();
    let base = [
        "/NODEFAULTLIB",
        "/DLL",
        "/ENTRY:e",
        "/EXPORT:e,@1",
        "/DEBUG",
        "/MAP",
        "/MANIFEST",
        "e.obj",
    ];
    let link = |more: &[&str]| {
        let before = files_of(&dir);
        let words: Vec<&str> = base.iter().chain(more).copied().collect();
        // (Warned of: the entry point exported too, and `.zzz` not there.)
        let linked = link_to(&dir, &words, "out.dll").warning_only(&[4216, 4039]);
        let failed = linked.image_or_errors().err();
        let mut left = files_of(&dir);
        left.retain(|f| !before.contains(f));
        (failed.and_then(|codes| codes.last().copied()), left)
    };
    let none: Vec<String> = Vec::new();
    assert_eq!(link(&["/INCLUDE:nope"]), (Some(1120), none.clone()));
    assert_eq!(link(&["/EXPORT:e2"]), (Some(1120), none.clone()));
    let warned = ["/SECTION:.zzz,R", "/WX"];
    assert_eq!(link(&warned), (Some(1218), none.clone()));
    std::fs::create_dir(dir.join("out.lib")).unwrap();
    assert_eq!(link(&[]), (Some(1104), none));
    assert!(dir.join("out.lib").is_dir());
    std::fs::remove_dir(dir.join("out.lib")).unwrap();
    let written = ["dll", "dll.manifest", "exp", "lib", "map", "pdb"];
    let written = written.map(|e| format!("out.{e}")).to_vec();
    assert_eq!(link(&[]), (None, written));
    assert_eq!(std::fs::read(dir.join("out.txt")).unwrap(), b"mine");
    let _ = std::fs::remove_dir_all(&dir);
}
