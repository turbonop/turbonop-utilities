//! `--symbol-server`: debug information that isn't here,
//! from a server on this machine.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use turbonop_image::{AnyImage, ImageView};
use turbonop_program::server::ssqp_key;

#[path = "../../../../crates/symbols/symbol-server/tests/it/local.rs"]
mod local;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(name)
}

/// `hexcavator` asked `command` of `image`, with `options`.
fn ask(options: &[&str], command: &str, image: &Path, rest: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(options)
        .arg(command)
        .arg(image)
        .args(rest)
        .env_remove("_NT_SYMBOL_PATH")
        .env_remove("TURBONOP_SYMBOL_SERVER")
        .env_remove("TURBONOP_DEBUGINFOD")
        .env_remove("TURBONOP_SYMBOL_CACHE")
        .output()
        .unwrap()
}

/// The options for a cache and servers.
fn from<'a>(cache: &'a str, servers: &[&'a str]) -> Vec<&'a str> {
    let mut options = vec!["--symbol-cache", cache];
    for s in servers {
        options.extend(["--symbol-server", s]);
    }
    options
}

#[test]
fn a_pdb_from_a_symbol_server_is_as_one_beside_the_image() {
    let dir = std::env::temp_dir().join(format!("hexcavator-server-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let image = dir.join("shop.exe");
    let bytes = std::fs::read(testdata("four-formats/shop.exe")).unwrap();
    std::fs::write(&image, &bytes).unwrap();
    let parsed = AnyImage::parse(&bytes).unwrap();
    let key = ssqp_key(&parsed.debug_ids()[0]).unwrap();
    let pdb = std::fs::read(testdata("four-formats/shop.pdb")).unwrap();
    let wrong = std::fs::read(testdata("four-formats/shop-v2.pdb")).unwrap();
    let (right, asked) = local::server(vec![(format!("/{key}"), pdb)]);
    let (wrong, _) = local::server(vec![(format!("/{key}"), wrong)]);
    let cache = dir.join("cache");
    let cache = cache.to_str().unwrap();

    // The first has another build's: said, and not used, nor kept.
    let rows = ["sort by file desc limit 20", "--json"];
    // (`types` has no answer without debug information, and says why.)
    let nothing = ask(
        &from(cache, &[&wrong, "http://127.0.0.1:9"]),
        "types",
        &image,
        &[],
    );
    let said = String::from_utf8_lossy(&nothing.stderr).into_owned();
    assert!(said.contains("(does not match)"), "{said}");
    assert!(said.contains("(not fetched: "), "{said}");
    // (These answer from the image, and say why, too.)
    for (command, extra) in [("symbols", &[][..]), ("size", &["-d", "symbols"])] {
        let servers = from(cache, &[&wrong, "http://127.0.0.1:9"]);
        let inferred = ask(&servers, command, &image, extra);
        let said = String::from_utf8_lossy(&inferred.stderr).into_owned();
        assert!(inferred.status.success(), "{said}");
        assert!(said.contains("no debug information found, but "), "{said}");
        assert!(said.contains("(does not match)"), "{said}");
        assert!(said.contains("(not fetched: "), "{said}");
        assert!(!said.contains("(not found)"), "{said}");
    }
    for _ in 0..2 {
        let found = ask(&from(cache, &[&wrong, &right]), "symbols", &image, &rows);
        let said = String::from_utf8_lossy(&found.stderr);
        assert!(found.status.success(), "{said}");
        let want = ask(&[], "symbols", &testdata("four-formats/shop.exe"), &rows);
        let rows_of = |o: &Output| {
            let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
            v["rows"].clone()
        };
        assert_eq!(rows_of(&found), rows_of(&want));
    }
    // (The second time, from the cache.)
    assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}
