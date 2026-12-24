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
        None,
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
    assert_eq!(f.sites.len(), 1);
    let site = &f.sites[0];
    assert_eq!((site.at, site.to), (0x1014, Value::Import(0x2000)));
    let first = site.arguments[0].unwrap();
    assert!(matches!(
        first.value,
        Value::Constant(0x3010) | Value::Address(0x3010)
    ));
    assert!(first.certain);
    assert_eq!(site.arguments[1].unwrap().value, Value::Constant(2));
    // (What the caller passed, still there.)
    assert_eq!(site.arguments[2].unwrap().value, Value::Argument(2));
    assert!(f.whole && !f.jumps);
}

/// adrp x8, #0x2000; ldr x8, [x8]: the import.
const IMPORT: [u32; 2] = [0xB000_0008, 0xF940_0108];
const CALL: u32 = 0xD63F_0100;
const RETURN: u32 = 0xD65F_03C0;

/// mov w0, #n
const fn passes(n: u32) -> u32 {
    0x5280_0000 | n << 5
}

/// The first argument of the call that both ways through a function come to,
/// each setting it.
fn two_ways(one: u32, other: u32) -> Option<Value> {
    let f = arm64(&[
        IMPORT[0],
        IMPORT[1],
        0x3400_0061, // cbz w1, the other
        passes(one),
        0x1400_0002, // b, the call
        passes(other),
        CALL,
        RETURN,
    ]);
    assert_eq!(f.sites.len(), 1);
    f.sites[0].arguments[0].map(|h| h.value)
}

#[test]
fn one_of_two_is_not_known() {
    assert_eq!(two_ways(1, 2), None);
    assert_eq!(two_ways(7, 7), Some(Value::Constant(7)));
}

/// What a call may change isn't known after it.
#[test]
fn a_call_changes_its_arguments() {
    let f = arm64(&[IMPORT[0], IMPORT[1], passes(5), CALL, CALL, RETURN]);
    let first = &f.sites[0];
    assert_eq!(first.arguments[0].unwrap().value, Value::Constant(5));
    // (Nor is what the second calls: x8 was the first's to change.)
    for site in &f.sites[1..] {
        assert_ne!(site.arguments[0].map(|h| h.value), Some(Value::Constant(5)));
        assert_eq!(site.arguments[1], None);
        assert_ne!(site.to, Value::Import(0x2000));
    }
}

/// A jump to where a register says is one this can't follow.
#[test]
fn a_table_of_jumps() {
    let f = arm64(&[IMPORT[0], IMPORT[1], passes(5), CALL, 0xD61F_0120]);
    assert!(f.jumps);
}

/// Any bytes come to an end, in every architecture.
#[test]
fn any_bytes() {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut code = vec![0_u8; 4096];
    for round in 0..64 {
        for b in &mut code {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = state.to_le_bytes()[round % 8];
        }
        for arch in [
            Arch::X86,
            Arch::X64,
            Arch::Arm64,
            Arch::RiscV64,
            Arch::LoongArch64,
        ] {
            for windows in [false, true] {
                for at in [0x1000, u64::MAX - 100] {
                    follow(
                        arch,
                        Mode::default(),
                        windows,
                        &code,
                        at,
                        &[0x1010],
                        None,
                        &Slot,
                    );
                }
            }
        }
    }
}
