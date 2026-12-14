//! `/WHOLEARCHIVE:lib` names one library, as link.exe 14.52 has it: with a
//! directory, the library at that path; a file name alone, the first input
//! of that name. Two libraries of one file name in different directories
//! aren't the same library.

use turbonop_linker::resolve;
use turbonop_linker::{args, config};

use crate::absolute::{Sym, object};
use crate::common::archive;

/// The members each link loads, of x\a.lib and y\a.lib (neither referred
/// to: only `/WHOLEARCHIVE` loads them), as link.exe loads them.
#[test]
fn whole_archive_names_one_library_by_its_path_or_file_name() {
    let dir = std::env::temp_dir().join(format!(
        "turbonop-link-whole-archive-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("x")).unwrap();
    std::fs::create_dir_all(dir.join("y")).unwrap();
    let main = object(&[0xC3], &[], &[Sym("main", 1, 0, 2)]);
    let from_x = object(&[0xC3], &[], &[Sym("from_x", 1, 0, 2)]);
    let from_y = object(&[0xC3], &[], &[Sym("from_y", 1, 0, 2)]);
    std::fs::write(dir.join("main.obj"), main).unwrap();
    std::fs::write(
        dir.join("x").join("a.lib"),
        archive(&[("xa.obj", &from_x, &["from_x"])]),
    )
    .unwrap();
    std::fs::write(
        dir.join("y").join("a.lib"),
        archive(&[("ya.obj", &from_y, &["from_y"])]),
    )
    .unwrap();
    let p = |f: &str| dir.join(f).display().to_string();
    let x = p("x/a.lib");
    let y = p("y/a.lib");
    let x_dotted = p("x/./a.lib");
    // (`/WHOLEARCHIVE:`'s library, the inputs: the members loaded.)
    let cases: [(&str, Vec<String>, &[&str]); 6] = [
        (&x, vec![y.clone()], &["xa.obj"]),
        ("a.lib", vec![x.clone(), y.clone()], &["xa.obj"]),
        (&x, vec![x.clone(), y.clone()], &["xa.obj"]),
        (&y, vec![x.clone(), y.clone()], &["ya.obj"]),
        ("a.lib", vec![y.clone()], &["ya.obj"]),
        (&x_dotted, vec![y.clone()], &["xa.obj"]),
    ];
    for (whole, libraries, expected) in cases {
        let argv = [
            "/ENTRY:main".to_owned(),
            "/SUBSYSTEM:CONSOLE".to_owned(),
            "/NODEFAULTLIB".to_owned(),
            format!("/WHOLEARCHIVE:{whole}"),
        ];
        let words = args::command_line(argv, None, None, &|f| std::fs::read(f)).unwrap();
        let mut diags = Vec::new();
        let mut config = config::parse(&words, &mut diags);
        config.inputs = std::iter::once(p("main.obj"))
            .chain(libraries.iter().cloned())
            .collect();
        let mut errors = Vec::new();
        let resolved =
            resolve::resolve(config, &mut errors).unwrap_or_else(|| panic!("{errors:?}"));
        assert!(errors.iter().all(|e| !e.is_error()), "{errors:?}");
        let loaded: Vec<&str> = resolved
            .files
            .iter()
            .filter_map(|f| {
                ["xa.obj", "ya.obj"]
                    .into_iter()
                    .find(|m| f.name.ends_with(&format!("({m})")))
            })
            .collect();
        assert_eq!(loaded, expected, "/WHOLEARCHIVE:{whole} with {libraries:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
