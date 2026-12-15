//! Every finding the fuzzer made that was fixed, replayed: each input under
//! testdata/fuzz/<target>/ (shrunk with `turbonop-fuzz minimize` where it
//! panicked) runs through its target in a supervised child, as `replay`
//! runs it (capped, timed), and must return.

use turbonop_global_alloc as _;

use std::path::PathBuf;
use std::process::Command;

#[test]
fn findings_stay_fixed() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/fuzz");
    let mut inputs = Vec::new();
    for target in std::fs::read_dir(&root).expect("testdata/fuzz") {
        let target = target.expect("a target's directory").path();
        let name = target
            .file_name()
            .and_then(|n| n.to_str())
            .expect("a target's name")
            .to_string();
        assert!(
            turbonop_fuzz::target(&name).is_some(),
            "testdata/fuzz/{name}: no such target"
        );
        for input in std::fs::read_dir(&target).expect("a target's inputs") {
            inputs.push((name.clone(), input.expect("an input").path()));
        }
    }
    inputs.sort();
    assert!(!inputs.is_empty(), "no findings under {}", root.display());
    // (Several at a time: each is a process.)
    let failed: Vec<String> = std::thread::scope(|s| {
        let chunks: Vec<_> = inputs.chunks(inputs.len().div_ceil(8)).collect();
        let handles: Vec<_> = chunks
            .into_iter()
            .map(|chunk| {
                s.spawn(move || {
                    let mut failed = Vec::new();
                    for (target, path) in chunk {
                        let out = Command::new(env!("CARGO_BIN_EXE_turbonop-fuzz"))
                            .arg("replay")
                            .arg(target)
                            .arg(path)
                            .output()
                            .expect("running turbonop-fuzz");
                        if !out.status.success() {
                            failed.push(format!(
                                "{target} {}: {}",
                                path.display(),
                                String::from_utf8_lossy(&out.stderr).trim()
                            ));
                        }
                    }
                    failed
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("a replaying thread"))
            .collect()
    });
    assert!(failed.is_empty(), "findings back:\n{}", failed.join("\n"));
}

#[test]
fn an_input_is_recorded_as_given() {
    let path =
        std::env::temp_dir().join(format!("turbonop-fuzz-record-{}.bin", std::process::id()));
    assert!(turbonop_fuzz::record(&path, b"one", 1));
    assert!(turbonop_fuzz::record(&path, b"two", 1));
    assert_eq!(std::fs::read(&path).expect("the recorded input"), b"two");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_sequence_gives_back_its_inputs_in_order() {
    let path =
        std::env::temp_dir().join(format!("turbonop-fuzz-sequence-{}.seq", std::process::id()));
    let mut sequence = turbonop_fuzz::Sequence::create(&path).expect("a sequence");
    assert!(sequence.add(b"one"));
    assert!(sequence.add(b""));
    assert!(sequence.add(b"three"));
    drop(sequence);
    let mut bytes = std::fs::read(&path).expect("the sequence");
    let _ = std::fs::remove_file(&path);
    let inputs: &[&[u8]] = &[b"one", b"", b"three"];
    assert_eq!(turbonop_fuzz::sequence_inputs(&bytes), inputs);
    // (One cut short, as by a child killed while adding it: the whole ones.)
    bytes.truncate(bytes.len() - 2);
    assert_eq!(turbonop_fuzz::sequence_inputs(&bytes), &inputs[..2]);
    assert!(turbonop_fuzz::sequence_inputs(&[1, 0]).is_empty());
}

#[test]
fn an_input_that_cannot_be_recorded_says_so() {
    // (A directory where the file would be: every write fails.)
    let path =
        std::env::temp_dir().join(format!("turbonop-fuzz-record-dir-{}", std::process::id()));
    std::fs::create_dir_all(&path).expect("a directory");
    assert!(!turbonop_fuzz::record(&path, b"one", 3));
    let _ = std::fs::remove_dir_all(&path);
}
