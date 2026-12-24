//! Fetching, from a server on this machine.

use turbonop_global_alloc as _;

mod local;

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use turbonop_image::DebugId;
use turbonop_symbol_server::{
    ImageKey, Location, Missed, Servers, fetch, fetch_batch, image_locations, locations,
};

use local::server;

/// A directory of a test's own, removed when it ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let name = format!("turbonop-symbol-server-{name}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }

    /// Every file in it.
    fn files(&self) -> Vec<PathBuf> {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.0, &mut out);
        out.sort();
        out
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether `data` is what the tests' server has: `right`, and any length.
fn right(data: &[u8]) -> Result<usize, String> {
    let is_right = data.starts_with(b"right");
    is_right.then_some(data.len()).ok_or("not right".into())
}

/// What became of a fetch: the bytes' length, twice (as mapped, and as
/// checked).
type Got = Result<(usize, usize), Missed>;

/// `locations` fetched one by one, and in a batch, each into a directory of
/// its own: the same, but for how a failure is said.
fn both_ways(name: &str, wanted: &[(String, bool)], check: impl Fn(&[Got], &Scratch)) {
    for batch in [false, true] {
        let scratch = Scratch::new(&format!("{name}-{batch}"));
        let locations: Vec<Location> = wanted
            .iter()
            .enumerate()
            .map(|(i, (url, is_cached))| Location {
                url: url.clone(),
                cached: is_cached.then(|| scratch.0.join(i.to_string()).join("file")),
            })
            .collect();
        let got: Vec<Got> = if batch {
            let got = fetch_batch(&locations, |_, data| right(data));
            let lengths = |(map, n): (turbonop_mmap::Mmap, usize)| (map.len(), n);
            got.into_iter().map(|g| g.map(lengths)).collect()
        } else {
            let one = |at| fetch(at, right).map(|(map, n)| (map.len(), n));
            locations.iter().map(one).collect()
        };
        check(&got, &scratch);
    }
}

#[test]
fn files_are_fetched_checked_and_kept() {
    let large = [&b"right"[..], &vec![7; 3 << 20]].concat();
    let (url, _) = server(vec![
        ("/small".into(), b"right".to_vec()),
        ("/large".into(), large.clone()),
        ("/wrong".into(), b"wrong".to_vec()),
        ("/empty".into(), Vec::new()),
    ]);
    // (Each into the cache, and into memory.)
    let names = ["small", "large", "wrong", "empty", "none", "error/500"];
    let wanted: Vec<(String, bool)> = names
        .iter()
        .flat_map(|n| [true, false].map(|cached| (format!("{url}/{n}"), cached)))
        .collect();
    both_ways("kept", &wanted, |got, scratch| {
        for i in 0..2 {
            assert_eq!(got[i], Ok((5, 5)));
            assert_eq!(got[2 + i], Ok((large.len(), large.len())));
            assert_eq!(got[4 + i], Err(Missed::Wrong("not right".into())));
            assert!(matches!(got[6 + i], Err(Missed::Wrong(_))));
            assert_eq!(got[8 + i], Err(Missed::NotThere));
            let Err(Missed::Failed(why)) = &got[10 + i] else {
                panic!("{:?}", got[10 + i]);
            };
            assert!(why.contains("500"), "{why}");
        }
        // What is right is kept, and nothing else.
        let kept = [0, 2].map(|i| scratch.0.join(i.to_string()).join("file"));
        assert_eq!(scratch.files(), kept);
        assert_eq!(std::fs::read(&kept[1]).unwrap(), large);
    });
}

#[test]
fn a_server_that_cannot_be_asked_is_not_one_without_the_file() {
    let refused = ("http://127.0.0.1:9/x".to_string(), false);
    let wanted = [refused, ("ftp://127.0.0.1/x".to_string(), false)];
    both_ways("refused", &wanted, |got, _| {
        for got in got {
            let Err(missed @ Missed::Failed(_)) = got else {
                panic!("{got:?}");
            };
            assert!(missed.to_string().starts_with("not fetched: "), "{missed}");
        }
    });
}

/// One file wanted by many at once is had by each, and kept once, though
/// some have it open when others put it there.
#[test]
fn one_file_fetched_by_many_at_once_is_had_by_all() {
    let (url, _) = server(vec![("/file".into(), b"right".to_vec())]);
    let scratch = Scratch::new("many");
    let at = Location {
        url: format!("{url}/file"),
        cached: Some(scratch.0.join("file")),
    };
    std::thread::scope(|s| {
        let all: Vec<_> = (0..8).map(|_| s.spawn(|| fetch(&at, right))).collect();
        let all: Vec<_> = all.into_iter().map(|t| t.join().unwrap()).collect();
        assert!(all.iter().all(|got| matches!(got, Ok((_, 5)))), "{all:?}");
    });
    assert_eq!(scratch.files(), [scratch.0.join("file")]);
}

/// Each kind of server is asked in its own layout, and what it sends is kept
/// where the lookup finds it.
#[test]
fn each_kind_of_server_is_asked_in_its_own_layout() {
    let id = [0xAB; 20];
    let hex = "ab".repeat(20);
    let debug = format!("_.debug/elf-buildid-sym-{hex}/_.debug");
    let image = format!("app/elf-buildid-{hex}/app");
    let (ssqp, asked) = server(vec![
        (format!("/{debug}"), b"right".to_vec()),
        (format!("/{image}"), b"right".to_vec()),
    ]);
    let (debuginfod, _) = server(vec![
        (format!("/buildid/{hex}/debuginfo"), b"right".to_vec()),
        (format!("/buildid/{hex}/executable"), b"right".to_vec()),
    ]);
    let scratch = Scratch::new("layouts");
    let servers = Servers {
        symbol_servers: vec![format!("{ssqp}/")],
        debuginfod: vec![debuginfod],
        cache: Some(scratch.0.clone()),
    };
    let key = ImageKey::BuildId {
        name: "/usr/bin/app".into(),
        build_id: id.to_vec(),
    };
    let mut all = locations(&servers, &DebugId::BuildId(&id));
    all.extend(image_locations(&servers, &key));
    for got in fetch_batch(&all, |_, data| right(data)) {
        assert!(got.is_ok(), "{got:?}");
    }
    assert_eq!(asked.load(Ordering::Relaxed), 2);
    let mut kept = [
        debug,
        image,
        format!("{hex}/debuginfo"),
        format!("{hex}/executable"),
    ]
    .map(|p| p.split('/').fold(scratch.0.clone(), |d, n| d.join(n)));
    kept.sort();
    assert_eq!(scratch.files(), kept);
}
