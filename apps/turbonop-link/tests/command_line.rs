//! What turbonop-link does of itself, before and around the link: its
//! command line's words, and the worker that links.

use std::process::Command;

/// A word of the command line, or a variable of the options', that isn't
/// valid Unicode is an error that names it.
#[test]
fn words_that_are_not_unicode_are_refused() {
    #[cfg(windows)]
    let word: std::ffi::OsString = {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(&[u16::from(b'a'), 0xD800])
    };
    #[cfg(not(windows))]
    let word: std::ffi::OsString = {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(vec![b'a', 0xFF])
    };
    let link = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_turbonop-link"));
        c.env_remove("LINK").env_remove("_LINK_");
        c
    };
    let mut argument = link();
    argument.arg(&word);
    let mut before = link();
    before.env("LINK", &word).arg("a.obj");
    let mut after = link();
    after.env("_LINK_", &word).arg("a.obj");
    for (mut command, said) in [
        (argument, "the argument 'a\u{FFFD}'"),
        (before, "the variable 'LINK'"),
        (after, "the variable '_LINK_'"),
    ] {
        let out = command.output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{said}");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(said), "{said}: {text}");
    }
}

/// The worker of a link that takes a while (one of many files) ends when the
/// turbonop-link that started it is gone (its input's other end is closed),
/// though it is in the middle of something: here, waiting for an order file
/// nobody writes.
#[cfg(unix)]
#[test]
fn a_worker_ends_with_its_parent() {
    let dir = std::env::temp_dir().join(format!("turbonop-link-worker-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let made = Command::new("mkfifo").arg(dir.join("order")).status();
    assert!(made.unwrap().success());
    // (x64's, with no sections.)
    let mut object = [0u8; 24];
    object[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    object[8..12].copy_from_slice(&20u32.to_le_bytes());
    object[20..].copy_from_slice(&4u32.to_le_bytes());
    let mut inputs = String::new();
    for k in 0..2500 {
        std::fs::write(dir.join(format!("{k}.obj")), object).unwrap();
        inputs.push_str(&format!("{k}.obj\n"));
    }
    std::fs::write(dir.join("inputs"), inputs).unwrap();
    let mut worker = Command::new(env!("CARGO_BIN_EXE_turbonop-link"))
        .current_dir(&dir)
        .arg("/TURBONOP:worker")
        .args(["/DLL", "/NOENTRY", "/NODEFAULTLIB", "/MACHINE:X64"])
        .args(["/OUT:a.dll", "/ORDER:@order", "@inputs"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let parent = worker.stdin.take();
    let wait = |worker: &mut std::process::Child, tries: u32| {
        (0..tries).find_map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(50));
            worker.try_wait().unwrap()
        })
    };
    assert!(wait(&mut worker, 10).is_none(), "it waits for the file");
    drop(parent);
    let ended = wait(&mut worker, 600);
    let _ = worker.kill();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(ended.and_then(|s| s.code()), Some(1));
}

/// A worker's notes (its error output: `/TIME`'s here) and messages (its
/// output) come out in the order written, as a link in this process writes
/// them, when both go to one file: they were passed on by two threads,
/// and two pipes, which kept no order between them.
#[test]
fn a_workers_notes_and_messages_keep_their_order() {
    let testdata = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/coff");
    let dir = std::env::temp_dir().join(format!("turbonop-link-order-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for file in ["objects-zi.obj", "objects-zi.pdb", "imports.lib"] {
        std::fs::copy(testdata.join(file), dir.join(file)).unwrap();
    }
    // (Both streams to one file; the times' digits left out.)
    let said = |more: &[&str]| -> String {
        let log = dir.join("said.txt");
        let file = std::fs::File::create(&log).unwrap();
        let status = Command::new(env!("CARGO_BIN_EXE_turbonop-link"))
            .current_dir(&dir)
            .args([
                "/DLL",
                "/NOENTRY",
                "/NODEFAULTLIB",
                "/FORCE:UNRESOLVED",
                "/DEBUG",
                "/TIME",
                "/BOGUS",
                "objects-zi.obj",
                "imports.lib",
                "/OUT:x.dll",
            ])
            .args(more)
            .env_remove("LINK")
            .env_remove("_LINK_")
            .stdout(file.try_clone().unwrap())
            .stderr(file)
            .status()
            .unwrap();
        assert!(status.code().is_some());
        let text = std::fs::read_to_string(&log).unwrap();
        text.chars().filter(|c| !c.is_ascii_digit()).collect()
    };
    let here = said(&["/TURBONOP:in-process"]);
    assert!(
        here.contains("LNK") && here.contains("turbonop-link: "),
        "{here}"
    );
    for _ in 0..5 {
        assert_eq!(said(&[]), here);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
