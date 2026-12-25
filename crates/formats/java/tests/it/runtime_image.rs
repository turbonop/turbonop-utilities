//! Run-time images (`lib/modules`): those `jlink` made of modules of our own
//! (tools/java/image.py), and the machine's JDK's.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use turbonop_java::ClassFile;
use turbonop_java::runtime_image::{Resource, RuntimeImage, is_runtime_image};

use super::common::java_home;

fn testdata(name: &str) -> Vec<u8> {
    std::fs::read(super::common::testdata(name)).unwrap()
}

/// What `jimage list --verbose` says: of each file, by its path, where it is
/// after the names, its size, and what it takes, if it is compressed.
fn listed(text: &str) -> BTreeMap<String, (u64, u64, u64)> {
    let mut module = "";
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("Module: ") {
            module = name.trim();
            continue;
        }
        let mut words = line.split_whitespace();
        let numbers: Vec<u64> = words.by_ref().take(3).flat_map(str::parse).collect();
        if let [offset, size, stored] = numbers[..] {
            let rest = line.trim_start().splitn(4, char::is_whitespace);
            // (A name may have spaces: what is after the third number.)
            let name = rest.last().unwrap().trim_start();
            let name = name.trim_start_matches(|c: char| c.is_ascii_digit() || c == ' ');
            out.insert(format!("{module}/{name}"), (offset, size, stored));
        }
    }
    out
}

fn files<'i, 'd>(image: &'i RuntimeImage<'d>) -> impl Iterator<Item = &'i Resource<'d>> {
    image.resources.iter().filter(|r| !r.is_directory())
}

/// The files of an image are those `text` lists, where it says.
fn compare(image: &RuntimeImage<'_>, text: &str) {
    let of = |r: &Resource<'_>| {
        let stored = if r.is_compressed { r.stored_size } else { 0 };
        (
            r.name(),
            (r.offset - image.header.names.end, r.size, stored),
        )
    };
    let ours: BTreeMap<_, _> = files(image).map(of).collect();
    let theirs = listed(text);
    assert_eq!(ours.len(), files(image).count(), "each once");
    assert_eq!(ours.len(), theirs.len());
    for (name, place) in &theirs {
        assert_eq!(ours.get(name), Some(place), "{name}");
    }
}

/// Every byte after the header is a part's: nothing is left over but what
/// ends the file, and nothing is twice.
fn is_all_accounted_for(image: &RuntimeImage<'_>) {
    let h = &image.header;
    assert_eq!(h.displacements.end, h.offsets.start);
    assert_eq!(h.offsets.end, h.locations.start);
    assert_eq!(h.locations.end, h.names.start);
    let mut at = h.names.end;
    for r in &image.resources {
        assert_eq!(r.offset, at, "{}", r.name());
        at += r.stored_size;
    }
    assert!(h.data().len() as u64 - at < 16);
    let locations: u64 = image.resources.iter().map(|r| r.location.1).sum();
    assert!(h.locations.end - h.locations.start - locations < 8);
}

#[test]
fn images_as_jimage_lists_them() {
    let plain = testdata("image-plain");
    let plain = RuntimeImage::parse(&plain).unwrap();
    for name in ["image-plain", "image-zip", "image-compact"] {
        let data = testdata(name);
        assert!(is_runtime_image(&data));
        let image = RuntimeImage::parse(&data).unwrap();
        assert_eq!(image.header.version, (1, 0));
        let text = String::from_utf8(testdata(&format!("{name}.txt"))).unwrap();
        compare(&image, &text);
        is_all_accounted_for(&image);
        // However they are compressed, the files are the same.
        for r in files(&image) {
            let same = files(&plain).find(|p| p.name() == r.name()).unwrap();
            let data = image.read(r).unwrap();
            assert_eq!(data, plain.read(same).unwrap(), "{name}: {}", r.name());
            if r.extension == b"class" {
                ClassFile::parse(&data).unwrap();
            }
        }
    }
}

/// An image cut short, or with any byte changed, gives an error or another
/// image, never a panic.
#[test]
fn damaged_images() {
    for name in ["image-plain", "image-zip", "image-compact"] {
        let data = testdata(name);
        let all = |data: &[u8]| {
            if let Ok(image) = RuntimeImage::parse(data) {
                for r in &image.resources {
                    let _ = image.read(r);
                }
            }
        };
        for end in 0..data.len() {
            all(&data[..end]);
        }
        for at in 0..data.len() {
            for bit in [0x01, 0x80, 0xFF] {
                let mut other = data.clone();
                other[at] ^= bit;
                all(&other);
            }
        }
    }
}

/// The machine's JDK, where there is one: its own image, as its `jimage`
/// lists it; and an image of its `java.base` with each way to compress,
/// whose files are the JDK's.
#[test]
fn the_machine_s_jdk() {
    let Some(home) = java_home() else {
        return;
    };
    let modules = home.join("lib/modules");
    let tool = |name: &str| Command::new(home.join("bin").join(name));
    let list = |path: &Path| {
        let out = tool("jimage")
            .args(["list", "--verbose"])
            .arg(path)
            .output();
        String::from_utf8(out.unwrap().stdout).unwrap()
    };
    let Ok(own) = std::fs::read(&modules) else {
        return;
    };
    let jdk = RuntimeImage::parse(&own).unwrap();
    compare(&jdk, &list(&modules));
    is_all_accounted_for(&jdk);
    let own: BTreeMap<String, &Resource<'_>> = files(&jdk).map(|r| (r.name(), r)).collect();
    let work = std::env::temp_dir().join(format!("turbonop-java-image-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    for way in ["1", "zip-6"] {
        let out = work.join(way);
        let made = tool("jlink")
            .args(["--add-modules", "java.base", "--compress", way, "--output"])
            .arg(&out)
            .output()
            .unwrap();
        // (A JDK without its jmods makes none.)
        if !made.status.success() {
            continue;
        }
        let path = out.join("lib/modules");
        let data = std::fs::read(&path).unwrap();
        let image = RuntimeImage::parse(&data).unwrap();
        compare(&image, &list(&path));
        let mut same = 0;
        for r in files(&image) {
            let read = image.read(r).unwrap();
            // (Those `jlink` makes for the image are its own.)
            let theirs = own.get(&r.name()).map(|o| jdk.read(o).unwrap());
            same += usize::from(theirs.is_some_and(|t| t == read));
        }
        let count = files(&image).count();
        assert!(same * 100 > count * 98, "{way}: {same} of {count} the same");
    }
    std::fs::remove_dir_all(&work).unwrap();
}
