//! Where there's an Android SDK: the platform's own resource table and
//! compiled XML against its `aapt2`, live.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use turbonop_android::{Document, Table};
use turbonop_zip::Archive;

use crate::corrected;

/// The newest directory in `of`.
fn newest(of: &Path) -> Option<PathBuf> {
    let all = std::fs::read_dir(of).ok()?.flatten();
    all.map(|e| e.path()).filter(|p| p.is_dir()).max()
}

/// The SDK's `aapt2` and its newest platform's `android.jar`.
fn sdk() -> Option<(PathBuf, PathBuf)> {
    let places = [
        std::env::var_os("ANDROID_HOME").map(PathBuf::from),
        std::env::var_os("LOCALAPPDATA").map(|p| Path::new(&p).join("Android/Sdk")),
        std::env::var_os("ProgramFiles(x86)").map(|p| Path::new(&p).join("Android/android-sdk")),
    ];
    let sdk = places.into_iter().flatten().find(|p| p.is_dir())?;
    let tool = if cfg!(windows) { "aapt2.exe" } else { "aapt2" };
    let aapt2 = newest(&sdk.join("build-tools"))?.join(tool);
    let jar = newest(&sdk.join("platforms"))?.join("android.jar");
    (aapt2.is_file() && jar.is_file()).then_some((aapt2, jar))
}

#[test]
fn the_platform_s_resources() {
    let Some((aapt2, jar)) = sdk() else {
        eprintln!("skipped: no Android SDK");
        return;
    };
    let dump = |args: &[&str]| {
        let mut out = Command::new(&aapt2);
        out.arg("dump").args(args).arg(&jar);
        let out = out.output().unwrap().stdout;
        String::from_utf8_lossy(&out).replace('\r', "")
    };
    let data = std::fs::read(&jar).unwrap();
    let archive = Archive::parse(&data).unwrap();
    let table = archive.read_by_name("resources.arsc").unwrap().unwrap();
    let ours = Table::parse(&table).unwrap().render();
    let theirs = dump(&["resources"]);
    let (_, theirs) = theirs.split_once('\n').unwrap();
    // (Types of one name, it puts together, and those of another package
    // apart; and what is there under two names, once: so, every line it
    // has, whichever type it is under.)
    let is_heading = |l: &&str| l.starts_with("Package ") || l.starts_with("  type ");
    let mut lines: HashMap<&str, usize> = HashMap::new();
    for l in ours.lines() {
        *lines.entry(l).or_default() += 1;
    }
    let mut count = 0;
    for l in theirs.lines().filter(|l| !is_heading(l)).map(corrected) {
        let left = lines.get_mut(&*l).filter(|n| **n > 0);
        *left.unwrap_or_else(|| panic!("only aapt2 has: {l}")) -= 1;
        count += 1;
    }
    let more = ours.lines().filter(|l| !is_heading(l)).count() - count;
    assert!(
        count > 100_000 && more < count / 100,
        "{count}, {more} more"
    );
    let files = archive.entries().iter().map(|e| e.name());
    let xml = files.filter(|n| n.starts_with("res/") && n.ends_with(".xml"));
    for name in xml.step_by(1500) {
        let own = archive.read_by_name(&name).unwrap().unwrap();
        let ours = Document::parse(&own).unwrap().render();
        let theirs = dump(&["xmltree", "--file", &name]);
        let theirs = theirs.lines().map(corrected);
        assert!(ours.lines().eq(theirs), "{name}");
    }
}
