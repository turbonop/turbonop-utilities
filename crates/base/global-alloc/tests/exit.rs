//! A program ends when it says so, whatever its threads are doing: Windows
//! kills them wherever they are, one perhaps in the middle of giving back a
//! block of another's.

use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use turbonop_global_alloc as _;

/// How many times the child is run (without the fix, one in some hundreds
/// never ended).
const RUNS: usize = 300;

/// Set for the child: this test's program, run again.
const CHILD: &str = "TURBONOP_TEST_EXIT_CHILD";

/// The child: threads that free what the main thread allocates, and an exit
/// in the middle of it.
fn free_until_killed() -> ! {
    let senders: Vec<_> = (0..8)
        .map(|_| {
            let (send, receive) = mpsc::sync_channel::<Vec<Vec<u8>>>(4);
            std::thread::spawn(move || receive.iter().for_each(drop));
            send
        })
        .collect();
    let end = Instant::now() + Duration::from_millis(15);
    let mut n = 0usize;
    while Instant::now() < end {
        n += 1;
        // (Eight to a page of the allocator's: every page is full, and the
        // first of its blocks freed elsewhere is told of to this thread.)
        let blocks = (0..64).map(|_| Vec::with_capacity(8 << 10)).collect();
        let _ = senders[n % senders.len()].send(blocks);
    }
    std::process::exit(0);
}

#[test]
fn a_program_ends_though_its_threads_are_freeing() {
    if std::env::var_os(CHILD).is_some() {
        free_until_killed();
    }
    let this = std::env::current_exe().unwrap();
    for run in 0..RUNS {
        let mut child = Command::new(&this)
            .env(CHILD, "1")
            .args(["--exact", "a_program_ends_though_its_threads_are_freeing"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let end = Instant::now() + Duration::from_secs(30);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > end {
                let _ = child.kill();
                panic!("run {run} didn't end");
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
