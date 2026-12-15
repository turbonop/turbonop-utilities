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
