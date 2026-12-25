//! What Linux's loaders do on other machines than x86-64, as
//! docs/loader-questions.md has it (10 to 15; nothing here was seen on one):
//! over x86-64's fixtures with their headers changed.

use turbonop_deps::process::Verdict;
use turbonop_deps::{Graph, Options, Severity, Status};
use turbonop_elf::Machine;

use crate::tree::{Tree, loads};

/// Every file of the program `clean`.
const FILES: [&str; 4] = [
    "clean",
    "lib/libgood.so",
    "sysroot/lib/x86_64-linux-gnu/libc.so.6",
    "sysroot/lib64/ld-linux-x86-64.so.2",
];

const GNU_STACK: u32 = 0x6474_E551;
const INTERP: u32 = 3;
const DYNAMIC: u32 = 2;
/// A segment that no loader knows.
const NONE: u32 = 0x6FFF_FF00;

struct Program(Tree);

impl Program {
    /// The program `clean` and what it loads, all for `machine` with these
    /// flags in their headers.
    fn of(machine: Machine, flags: u32) -> Self {
        let t = Tree::new("process/elf");
        for name in FILES {
            t.put(name, &[name]);
        }
        let program = Program(t);
        for name in FILES {
            program.change(name, |d| {
                d[0x12..0x14].copy_from_slice(&machine.0.to_le_bytes());
                set_flags(d, flags);
            });
        }
        // (Its directory is another's on another machine.)
        let libc = program.0.path(FILES[2]);
        std::fs::copy(libc, program.0.path("sysroot/lib/libc.so.6")).unwrap();
        program
    }

    fn change(&self, name: &str, change: impl FnOnce(&mut Vec<u8>)) {
        let mut data = std::fs::read(self.0.path(name)).unwrap();
        change(&mut data);
        self.0.write(name, &data);
    }

    fn graph(&self) -> Graph {
        let options = Options {
            sysroot: Some(self.0.path("sysroot")),
            ..Options::default()
        };
        self.0.analyze("clean", &options)
    }
}

fn set_flags(data: &mut [u8], flags: u32) {
    data[0x30..0x34].copy_from_slice(&flags.to_le_bytes());
}

/// Makes the program header of the type `from` one of `to`, and returns
/// where it is.
fn segment(data: &mut [u8], from: u32, to: u32) -> usize {
    let table = usize::try_from(u64::from_le_bytes(data[0x20..0x28].try_into().unwrap())).unwrap();
    let count = usize::from(u16::from_le_bytes([data[0x38], data[0x39]]));
    let at = (0..count)
        .map(|i| table + i * 56)
        .find(|&at| data[at..at + 4] == from.to_le_bytes())
        .unwrap();
    data[at..at + 4].copy_from_slice(&to.to_le_bytes());
    at
}

fn verdict(g: &Graph, key: &str) -> (Verdict, String) {
    let mut all = g.process.protections.iter();
    let found = all.find(|p| p.key == key).unwrap();
    (found.verdict, found.why.clone())
}

fn errors(g: &Graph) -> Vec<&str> {
    let all = g.problems.iter();
    all.filter(|p| p.severity == Severity::Error)
        .map(|p| p.message.as_str())
        .collect()
}

/// A program, or a library, without a `PT_GNU_STACK`.
#[test]
fn stacks() {
    for (machine, of_program, of_library) in [
        (Machine::AARCH64, Verdict::Yes, Verdict::Yes),
        (Machine::RISCV, Verdict::Yes, Verdict::Yes),
        (Machine::S390, Verdict::Yes, Verdict::No),
        (Machine::ARM, Verdict::No, Verdict::No),
        (Machine::CSKY, Verdict::No, Verdict::Yes),
        (Machine::MIPS, Verdict::Unknown, Verdict::No),
        (Machine::VAX, Verdict::Unknown, Verdict::Unknown),
    ] {
        let program = Program::of(machine, 0);
        let key = "no-execute-stack";
        assert_eq!(verdict(&program.graph(), key).0, Verdict::Yes);
        let without = |d: &mut Vec<u8>| {
            segment(d, GNU_STACK, NONE);
        };
        program.change("lib/libgood.so", without);
        let found = verdict(&program.graph(), key);
        assert_eq!(found.0, of_library, "{machine:?}: {}", found.1);
        program.0.put("lib/libgood.so", &["lib/libgood.so"]);
        program.change("lib/libgood.so", |d| {
            d[0x12..0x14].copy_from_slice(&machine.0.to_le_bytes());
        });
        program.change("clean", without);
        let found = verdict(&program.graph(), key);
        assert_eq!(found.0, of_program, "{machine:?}: {}", found.1);
    }
}

/// A library of another floating-point ABI: passed over on RISC-V (as one
/// of other NaNs is on MIPS), an error on ARM.
#[test]
fn floating_point_in_the_header() {
    let status = |g: &Graph| loads(g, 0, "libgood.so").status.clone();
    for (machine, own, other, called) in [
        (Machine::RISCV, 0x4, 0x0, "soft float"),
        (Machine::MIPS, 0x0, 0x400, "2008's NaNs"),
        (Machine::MIPS, 0x0, 0x200, "FP64"),
    ] {
        let program = Program::of(machine, own);
        assert!(errors(&program.graph()).is_empty());
        program.change("lib/libgood.so", |d| set_flags(d, other));
        let found = status(&program.graph());
        assert!(
            matches!(&found, Status::WrongArch { arch, .. } if arch.contains(called)),
            "{found:?}"
        );
    }
    let (hard, soft) = (0x0500_0400, 0x0500_0200);
    let program = Program::of(Machine::ARM, hard);
    assert!(errors(&program.graph()).is_empty());
    for (flags, refused) in [(soft, true), (0x0500_0000, false), (0x0400_0200, false)] {
        program.change("lib/libgood.so", |d| set_flags(d, flags));
        let g = program.graph();
        let said = errors(&g).iter().any(|e| e.contains("soft float"));
        assert_eq!(said, refused, "{flags:#x}: {:?}", g.problems);
    }
}

/// MIPS's `PT_MIPS_ABIFLAGS`: each library is compared with all before it.
#[test]
fn floating_point_of_mips() {
    // (The segment is made of the file's start, whose byte 7 is the header's
    // OS: as good as the value.)
    let says = |value: u8| {
        move |d: &mut Vec<u8>| {
            let at = segment(d, GNU_STACK, 0x7000_0003);
            d[at + 8..at + 16].fill(0);
            d[at + 32..at + 40].copy_from_slice(&24u64.to_le_bytes());
            d[7] = value;
        }
    };
    for (own, library, refused) in [(3, 1, true), (5, 6, false), (1, 6, true), (0, 3, false)] {
        let program = Program::of(Machine::MIPS, 0);
        program.change("clean", says(own));
        program.change("lib/libgood.so", says(library));
        program.change("sysroot/lib/libc.so.6", says(0));
        let g = program.graph();
        let said = errors(&g).iter().any(|e| e.contains("glibc refuses"));
        assert_eq!(said, refused, "{own} {library}: {:?}", g.problems);
    }
}

/// No loader heeds RISC-V's marks.
#[test]
fn marks_of_riscv() {
    let g = Program::of(Machine::RISCV, 0x4).graph();
    for key in ["shadow-stacks", "landing-pads"] {
        let (found, why) = verdict(&g, key);
        assert_eq!(found, Verdict::No, "{why}");
    }
}

/// A program without a loader: Linux does for it what it does itself.
#[test]
fn statically_linked() {
    let program = Program::of(Machine::X86_64, 0);
    program.change("clean", |d| {
        segment(d, INTERP, NONE);
        segment(d, DYNAMIC, NONE);
        d[0x10] = 2;
        // (No sections, which name its libraries too.)
        d[0x28..0x30].fill(0);
        d[0x3C..0x40].fill(0);
    });
    let (found, why) = verdict(&program.graph(), "shadow-stacks");
    assert_eq!(found, Verdict::Unknown, "{why}");
    assert!(why.contains("--enable-cet"), "{why}");
    program.change("clean", |d| {
        d[0x12..0x14].copy_from_slice(&Machine::AARCH64.0.to_le_bytes());
    });
    let g = program.graph();
    // (x86's marks aren't its.)
    for key in ["guarded-control-stacks", "branch-targets"] {
        let (found, why) = verdict(&g, key);
        assert_eq!(found, Verdict::No, "{why}");
    }
}
