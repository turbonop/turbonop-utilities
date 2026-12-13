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

/// The worker ends when the turbonop-link that started it is gone (its
/// input's other end is closed), though it is in the middle of something:
/// here, waiting for a response file nobody writes.
#[cfg(unix)]
#[test]
fn a_worker_ends_with_its_parent() {
    let fifo = std::env::temp_dir().join(format!("turbonop-link-fifo-{}", std::process::id()));
    let _ = std::fs::remove_file(&fifo);
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let mut worker = Command::new(env!("CARGO_BIN_EXE_turbonop-link"))
        .arg("/TURBONOP:worker")
        .arg(format!("@{}", fifo.display()))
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
    let _ = std::fs::remove_file(&fifo);
    assert_eq!(ended.and_then(|s| s.code()), Some(1));
}
