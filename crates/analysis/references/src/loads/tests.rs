use super::follow::{Followed, Memory, Value, follow};
use turbonop_core::Arch;
use turbonop_isa_code::Mode;

/// No memory but an import's slot, at 0x2000.
struct Slot;

impl Memory for Slot {
    fn load(&self, address: u64, _: u32) -> Option<Value> {
        (address == 0x2000).then_some(Value::Import(0x2000))
    }
    fn address(&self, constant: u64) -> u64 {
        constant
    }
    fn code(&self, _: u64) -> &[u8] {
        &[]
    }
}

fn arm64(words: &[u32]) -> Followed {
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    follow(
        Arch::Arm64,
        Mode::default(),
        false,
        &code,
        0x1000,
        &[],
        &Slot,
    )
}

#[test]
fn a_constant_and_an_import() {
    // adrp x0, #0x3000; add x0, x0, #0x10; adrp x8, #0x2000; ldr x8, [x8];
    // mov w1, #2; blr x8; ret
    let f = arm64(&[
        0xD000_0000,
        0x9100_4000,
        0xB000_0008,
        0xF940_0108,
        0x5280_0041,
        0xD63F_0100,
        0xD65F_03C0,
    ]);
    println!("{f:x?}");
    assert_eq!(f.sites.len(), 1);
}
