//! Mach-O images' parts, crafted.

use super::*;

fn section(addr: u64, size: u64) -> Sect<'static> {
    Sect {
        seg: b"__DATA",
        name: b"__data",
        addr,
        size,
        flags: 0,
        reserved1: 0,
        reserved2: 0,
        data: &[],
        zerofill: true,
    }
}

#[test]
fn a_section_running_past_2_to_the_64_doesnt_fit() {
    assert!(section(0x1_0000_0000, 0x1000).fits());
    assert!(section(u64::MAX - 0x10, 0x10).fits());
    // (Its stubs' and regions' ends would overflow.)
    assert!(!section(u64::MAX - 0x10, 0x11).fits());
}

#[test]
fn an_address_below_the_base_or_past_2_to_the_64_wraps() {
    let base = 0x1_0000_0000;
    assert_eq!(rva_of(base, base + 0x1234), 0x1234);
    assert_eq!(address_of(base, 0x1234), base + 0x1234);
    // (A section below `__TEXT`.)
    assert_eq!(rva_of(base, 0x1000), 0x1000);
    assert_eq!(address_of(u64::MAX, 2), 1);
}

#[test]
fn fixups_near_2_to_the_64_are_found_without_overflow() {
    let fix = |addr: u64| Fix {
        addr,
        width: 8,
        rebase: Some(0),
        bind: None,
    };
    let fixes = [fix(0x1000), fix(u64::MAX - 4)];
    assert_eq!(fixes_in(&fixes, 0x1000, 8).len(), 1);
    assert_eq!(fixes_in(&fixes, 0x1001, 8).len(), 0);
    // (A personality's GOT entry at a crafted address.)
    let found = fixes_in(&fixes, u64::MAX - 7, 8);
    assert_eq!(
        found.iter().map(|f| f.addr).collect::<Vec<_>>(),
        [u64::MAX - 4]
    );
}
