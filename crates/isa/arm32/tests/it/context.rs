//! The data among code, and the jumps by tables, of clang's code: a
//! `switch` of seven cases, a function that addresses strings and
//! variables by literals, and one that loads a double's (LLVM 23's, `clang
//! -target armv7a-linux-gnueabihf -O2 -marm` and `-mthumb`, of
//!
//! ```c
//! extern int f(int), g(int), h(int), puts(const char *);
//! extern const char *names[];
//! static const char tab[] = "hello world this";
//! static int counter;
//! int sw(int x, int y) {
//!     switch (x) {
//!     case 0: return f(y);
//!     case 1: return g(y) + 1;
//!     case 2: return h(y) * 3;
//!     case 3: return y * 7;
//!     case 4: return y / 3;
//!     case 5: return f(y + 9);
//!     case 6: return g(f(y));
//!     }
//!     return -1;
//! }
//! int p(int i) { counter += i; puts(tab + i); puts(names[i]); return puts("lit"); }
//! double d(double x) { return x * 3.14159265358979; }
//! ```
//!
//! before it is linked).

use turbonop_arm32::{A32, Context, T32};
use turbonop_isa::{Assignments, Isa, Operand, Operands};

const A32_CODE: [u32; 72] = [
    0xE92D4800, 0xE3500006, 0x8A000017, 0xE28F2004, 0xE7920100, 0xE082F000, 0x0000001C, 0x0000005C,
    0x0000003C, 0x0000004C, 0x00000028, 0x0000006C, 0x00000078, 0xE1A00001, 0xE8BD4800, 0xEAFFFFFE,
    0xE3050556, 0xE3450555, 0xE750F011, 0xE0800FA0, 0xE8BD8800, 0xE1A00001, 0xEBFFFFFE, 0xE0800080,
    0xE8BD8800, 0xE0610181, 0xE8BD8800, 0xE3E00000, 0xE8BD8800, 0xE1A00001, 0xEBFFFFFE, 0xE2800001,
    0xE8BD8800, 0xE2810009, 0xE8BD4800, 0xEAFFFFFE, 0xE1A00001, 0xEBFFFFFE, 0xE8BD4800, 0xEAFFFFFE,
    0xE92D4010, 0xE1A04000, 0xE59F0040, 0xE59F1040, 0xE59F2040, 0xE08F0000, 0xE08F1001, 0xE79F2002,
    0xE0822004, 0xE5802000, 0xE0810004, 0xEBFFFFFE, 0xE59F0024, 0xE79F0000, 0xE7900104, 0xEBFFFFFE,
    0xE59F0018, 0xE08F0000, 0xE8BD4010, 0xEAFFFFFE, 0x00000034, 0x00000034, 0x00000034, 0x00000020,
    0x00000014, 0xE320F000, 0xEDDF0B02, 0xEE200B20, 0xE12FFF1E, 0xE320F000, 0x54442D11, 0x400921FB,
];

const T32_CODE: [u16; 100] = [
    0xB580, 0x2806, 0xD81C, 0xE8DF, 0xF000, 0x1E04, 0x1812, 0x2309, 0x0029, 0x4608, 0xE8BD, 0x4080,
    0xF7FF, 0xBFFE, 0xF245, 0x5056, 0xF2C5, 0x5055, 0xFB51, 0xF000, 0xEB00, 0x70D0, 0xBD80, 0x4608,
    0xF7FF, 0xFFFE, 0xEB00, 0x0040, 0xBD80, 0xEBC1, 0x00C1, 0xBD80, 0xF04F, 0x30FF, 0xBD80, 0x4608,
    0xF7FF, 0xFFFE, 0x3001, 0xBD80, 0xF101, 0x0009, 0xE8BD, 0x4080, 0xF7FF, 0xBFFE, 0x4608, 0xF7FF,
    0xFFFE, 0xE8BD, 0x4080, 0xF7FF, 0xBFFE, 0xBF00, 0xB510, 0x4604, 0x480B, 0x490C, 0x4478, 0x4479,
    0x6802, 0x4422, 0x6002, 0x1908, 0xF7FF, 0xFFFE, 0x4808, 0x4478, 0x6800, 0xF850, 0x0024, 0xF7FF,
    0xFFFE, 0x4806, 0x4478, 0xE8BD, 0x4010, 0xF7FF, 0xBFFE, 0xBF00, 0x0028, 0x0000, 0x002A, 0x0000,
    0x001E, 0x0000, 0x0014, 0x0000, 0xEDDF, 0x0B03, 0xEE20, 0x0B20, 0x4770, 0xBF00, 0xBF00, 0xBF00,
    0x2D11, 0x5444, 0x21FB, 0x4009,
];

/// The targets of the jump by a table at `at`.
fn targets<I: Isa<Context = Context>>(isa: &I, code: &[u8], at: u64) -> Vec<u64> {
    let cx = isa.context(code, 0x1000);
    let i = isa
        .decode(&cx, &code[(at - 0x1000) as usize..], at)
        .unwrap();
    let mut out = Vec::new();
    isa.table_targets(&cx, &i, at, &mut |t| out.push(t));
    out
}

#[test]
fn a32_tables_and_literals() {
    let code: Vec<u8> = A32_CODE.iter().flat_map(|w| w.to_le_bytes()).collect();
    let cx = A32.context(&code, 0x1000);
    assert_eq!(
        cx.data(),
        [(0x1018, 0x1034), (0x10F0, 0x1104), (0x1118, 0x1120)]
    );
    assert_eq!(A32.data_end(&cx, 0x1018), Some(0x1034));
    assert_eq!(A32.data_end(&cx, 0x1033), Some(0x1034));
    assert_eq!(A32.data_end(&cx, 0x1034), None);
    assert_eq!(A32.data_end(&cx, 0x1014), None);
    assert_eq!(
        targets(&A32, &code, 0x1014),
        [0x1034, 0x1040, 0x1054, 0x1064, 0x1074, 0x1084, 0x1090]
    );
    assert!(targets(&A32, &code, 0x1010).is_empty());
}

#[test]
fn t32_tables_and_literals() {
    let code: Vec<u8> = T32_CODE.iter().flat_map(|w| w.to_le_bytes()).collect();
    let cx = T32.context(&code, 0x1000);
    assert_eq!(
        cx.data(),
        [(0x100A, 0x1012), (0x10A0, 0x10B0), (0x10C0, 0x10C8)]
    );
    assert_eq!(
        targets(&T32, &code, 0x1006),
        [0x1012, 0x101C, 0x102E, 0x103A, 0x1046, 0x1050, 0x105C]
    );
    // From a Thumb address (its low bit set), the same.
    assert_eq!(T32.context(&code, 0x1001), cx);
}

/// Code cut anywhere, or read from anywhere, is read without a panic, and
/// its data is in it.
#[test]
fn any_part_of_code() {
    let code: Vec<u8> = T32_CODE.iter().flat_map(|w| w.to_le_bytes()).collect();
    for start in 0..code.len() {
        for end in [start, start + 1, start + 7, start + 40, code.len()] {
            let Some(part) = code.get(start..end) else {
                continue;
            };
            for cx in [A32.context(part, 0xFFFF_FFF0), T32.context(part, 0x2000)] {
                let _ = cx.data();
            }
            for &(from, to) in T32.context(part, 0x2000).data() {
                assert!(from < to && to <= 0x2000 + part.len() as u64);
            }
        }
    }
}

/// An instruction in an IT block computes nothing always, and names the
/// same operands.
#[test]
fn it_blocks_make_assignments_conditional() {
    // it eq; moveq r0, #1; mov r0, #1.
    let code = [0x08, 0xBF, 0x01, 0x20, 0x01, 0x20];
    let cx = T32.context(&code, 0x1000);
    let i = T32.decode(&cx, &code[2..], 0x1002).unwrap();
    assert_eq!(T32.assignments(&cx, &i, 0x1002).count(), 0);
    assert_eq!(T32.assignments(&cx, &i, 0x1004).count(), 1);
    assert_eq!(T32.possible_assignments(&cx, &i, 0x1002).count(), 1);
    assert_eq!(
        T32.operands(&cx, &i, 0x1002).collect::<Vec<_>>(),
        T32.operands(&cx, &i, 0x1004).collect::<Vec<_>>()
    );
}

/// Each kind of operand, in order.
#[test]
fn operands_in_order() {
    let kinds = |word: u32| -> String {
        let cx = Context::new();
        let i = A32.decode(&cx, &word.to_le_bytes(), 0x1000).unwrap();
        A32.operands(&cx, &i, 0x1000)
            .map(|o| match o {
                Operand::Register(r, a) => {
                    let how = match (a.may_read(), a.may_write()) {
                        (true, true) => "rw",
                        (true, false) => "r",
                        _ => "w",
                    };
                    format!("{r:?}{how} ")
                }
                Operand::Immediate(i) => format!("{} ", i.value),
                Operand::Memory(_) => "memory ".into(),
                Operand::Address(a) => format!("address {a:x} "),
                Operand::Target(a) => format!("target {a:x} "),
                _ => "other ".into(),
            })
            .collect()
    };
    // (Words as in semantics.rs.)
    assert_eq!(kinds(0xE3010234), "R(0)w 4660 ");
    assert_eq!(kinds(0xE3450678), "R(0)rw 22136 ");
    assert_eq!(kinds(0xE28F2004), "R(2)w address 100c ");
    assert_eq!(kinds(0xE7920100), "R(0)w memory ");
    assert_eq!(kinds(0xE59F3008), "R(3)w memory ");
    assert_eq!(kinds(0xE24DD020), "R(13)w R(13)r 32 ");
    assert_eq!(kinds(0xE0C420D8), "R(2)w R(3)w memory ");
    assert_eq!(kinds(0xE92D4030), "memory R(4)r R(5)r R(14)r ");
    assert_eq!(kinds(0xEB00003E), "target 1100 ");
}
