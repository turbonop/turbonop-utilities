use super::*;

/// Code of instructions of one byte each, from 0.
fn code(flows: &[(Flow, Option<u64>)]) -> Code {
    let of = |(i, &(flow, target)): (usize, &(Flow, Option<u64>))| InstructionFlow {
        address: i as u64,
        len: 1,
        flow,
        target,
    };
    Code {
        instructions: flows.iter().enumerate().map(of).collect(),
        whole: true,
    }
}

/// A function at this address only panics.
const PANIC: u64 = 0x1000;

fn read(flows: &[(Flow, Option<u64>)]) -> Paths {
    paths(&code(flows), |to| to == PANIC)
}

#[test]
fn a_check_and_its_panic() {
    // if .. { return } panic(..); trap
    let p = read(&[
        (Flow::Branch, Some(2)),
        (Flow::Return, None),
        (Flow::Next, None),
        (Flow::Call, Some(PANIC)),
        (Flow::Stop, None),
    ]);
    assert!(!p.only);
    assert_eq!(p.ranges, [(2, 5)]);
    assert_eq!(p.calls, [(3, PANIC)]);
}

/// What comes before is a panic's too, if nothing else comes of it.
#[test]
fn every_way_on_panics() {
    let p = read(&[
        (Flow::Branch, Some(2)),
        (Flow::Return, None),
        (Flow::Branch, Some(4)),
        (Flow::Jump, Some(PANIC)),
        (Flow::Call, Some(PANIC)),
    ]);
    assert!(!p.only);
    assert_eq!(p.ranges, [(2, 3), (3, 4), (4, 5)]);
    // From its start: it only panics.
    let p = read(&[
        (Flow::Branch, Some(2)),
        (Flow::Jump, Some(PANIC)),
        (Flow::Call, Some(PANIC)),
    ]);
    assert!(p.only && !p.others);
    // One that does something first.
    let p = read(&[(Flow::Call, Some(9)), (Flow::Call, Some(PANIC))]);
    assert!(p.only && p.others);
}

/// What isn't known, or may not end, isn't a panic's.
#[test]
fn what_isnt_certain() {
    // A branch out of the function; an indirect jump; a loop.
    for first in [
        (Flow::Branch, Some(0x2000)),
        (Flow::Jump, None),
        (Flow::Branch, Some(0)),
        (Flow::Return, None),
        (Flow::Stop, None),
    ] {
        let p = read(&[first, (Flow::Call, Some(PANIC))]);
        assert!(!p.only, "{first:?}");
        assert_eq!(p.ranges, [(1, 2)], "{first:?}");
    }
    // Another function's call returns.
    assert!(
        read(&[(Flow::Call, Some(1)), (Flow::Return, None)])
            .calls
            .is_empty()
    );
    assert!(!read(&[]).only);
}
