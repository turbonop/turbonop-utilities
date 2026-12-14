//! A repro case (`/LINKREPRO`) that turbonop-link makes links again, with
//! turbonop-link, from inside it (`@link.rsp`, as link.exe's are linked
//! again): the same image, byte for byte. And `LINK_REPRO`, link.exe's
//! variable for `/LINKREPRO`, which `/NOLINKREPRO` turns off. (On
//! Windows: `link.rsp` names its files `.\x`, as link.exe's.)
#![cfg(windows)]

use std::path::Path;
use std::process::Command;

/// Runs turbonop-link in `dir` with `words` (and `LINK_REPRO` if given): its
/// exit code.
fn link(dir: &Path, words: &[&str], link_repro: Option<&str>) -> i32 {
    let mut c = Command::new(env!("CARGO_BIN_EXE_turbonop-link"));
    c.current_dir(dir).args(words).env_remove("LINK_REPRO");
    if let Some(d) = link_repro {
        c.env("LINK_REPRO", d);
    }
    let out = c.output().unwrap();
    assert!(
        out.status.code().is_some(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    out.status.code().unwrap()
}

#[test]
fn a_repro_case_links_to_the_same_image() {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/coff");
    let dir = std::env::temp_dir().join(format!("turbonop-link-repro-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["orig", "out", "case", "by-variable", "none"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    for file in ["objects-zi.obj", "objects-zi.pdb", "imports.lib"] {
        std::fs::copy(testdata.join(file), dir.join("orig").join(file)).unwrap();
    }
    let words = |out: &str, more: &[&'static str]| -> Vec<String> {
        let mut w: Vec<String> = [
            "/DLL",
            "/NOENTRY",
            "/NODEFAULTLIB",
            "/FORCE:UNRESOLVED",
            "/DEBUG",
            "/Brepro",
            "/PDBALTPATH:%_PDB%",
            r"orig\objects-zi.obj",
            r"orig\imports.lib",
        ]
        .iter()
        .map(|w| (*w).to_owned())
        .collect();
        w.push(format!(r"/OUT:out\{out}"));
        w.extend(more.iter().map(|m| (*m).to_owned()));
        w
    };
    let w = words("x.dll", &["/LINKREPRO:case"]);
    let w: Vec<&str> = w.iter().map(String::as_str).collect();
    assert_eq!(link(&dir, &w, None), 0);
    let case = dir.join("case");
    assert!(case.join("link.rsp").is_file());
    assert!(case.join("objects-zi.pdb").is_file());
    // (As link.exe's are linked again: without the environment.)
    std::fs::remove_file(case.join("env.setting")).unwrap();
    assert_eq!(link(&case, &["@link.rsp"], None), 0);
    assert_eq!(
        std::fs::read(dir.join("out").join("x.dll")).unwrap(),
        std::fs::read(case.join("x.dll")).unwrap(),
        "the image linked again"
    );

    // `LINK_REPRO`; `/NOLINKREPRO` turns it off.
    let w = words("y.dll", &[]);
    let w: Vec<&str> = w.iter().map(String::as_str).collect();
    assert_eq!(link(&dir, &w, Some("by-variable")), 0);
    assert!(dir.join("by-variable").join("link.rsp").is_file());
    std::fs::remove_file(dir.join("by-variable").join("env.setting")).unwrap();
    let w = words("z.dll", &["/NOLINKREPRO"]);
    let w: Vec<&str> = w.iter().map(String::as_str).collect();
    assert_eq!(link(&dir, &w, Some("none")), 0);
    assert_eq!(std::fs::read_dir(dir.join("none")).unwrap().count(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}
