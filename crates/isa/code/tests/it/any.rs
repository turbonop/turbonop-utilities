//! Code through turbonop-isa-any: an architecture and bytes, disassembled
//! and assembled without naming the instruction set, for every one that
//! encodes; on testdata's binaries, the bytes come back exactly, and
//! moved, the same instructions, their branches to the code moved with it
//! and those to elsewhere where they were.

use std::path::{Path, PathBuf};

use turbonop_image::{AnyImage, ImageView, SectionFlags};
use turbonop_isa::Numeric;
use turbonop_isa_any::{AnyIsa, Config};
use turbonop_isa_code::{AnyCode, Arch, AssembleError, Mode, any::relocate, isa, sweep_in};
use turbonop_wasm_isa::code::locals;

fn testdata(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata")
        .join(path)
}

/// `bytes` (at `place`) round-trip as `arch`'s code (read as `mode` says;
/// T32's if `place` is odd): assembled where they were, exactly; moved by
/// `by`, the same instructions, each branch to the code moved with it,
/// each to elsewhere where it was. How many instructions it has.
fn round_trip(arch: Arch, mode: Mode, bytes: &[u8], place: u64, by: u64, what: &str) -> usize {
    let isa = isa(arch, mode, place).unwrap();
    let isa = &isa;
    let place = if arch == Arch::Arm { place & !1 } else { place };
    let code = AnyCode::disassemble(isa, bytes, place, 0, &Numeric);
    let same = code.assemble(isa, place, &Numeric).unwrap();
    assert_eq!(same.bytes, bytes, "{what}: exact");
    let exact = relocate(isa, bytes, place, place).unwrap();
    assert_eq!(exact.bytes, bytes, "{what}: relocated in place");
    let to = place.wrapping_add(by);
    let moved = relocate(isa, bytes, place, to)
        .unwrap_or_else(|e| panic!("{what}: moved to {to:#x}: {e}, {:?}", item(&code, e)));
    assert_eq!(moved.bytes.len(), bytes.len(), "{what}: moved");
    let thumb = u64::from(matches!(isa, AnyIsa::T32(_)));
    let (before, stop) = sweep_in(arch, mode, bytes, place | thumb);
    let (after, moved_stop) = sweep_in(arch, mode, &moved.bytes, to | thumb);
    assert_eq!(moved_stop, stop.map(|s| s.wrapping_add(by)), "{what}");
    assert_eq!(before.len(), after.len(), "{what}");
    let end = place.wrapping_add(bytes.len() as u64);
    for (b, a) in before.iter().zip(&after) {
        let target = b.target.map(|t| {
            if (place..end).contains(&t) {
                t.wrapping_add(by)
            } else {
                t
            }
        });
        assert_eq!(
            (a.address, a.len, a.flow, a.target),
            (b.address.wrapping_add(by), b.len, b.flow, target),
            "{what}: moved"
        );
    }
    instructions(&code)
}

/// The item an error is of.
fn item(code: &AnyCode, e: AssembleError) -> String {
    let AssembleError::Encode { item, .. } = e else {
        return String::new();
    };
    match code {
        AnyCode::X86(c) => format!("{:?}", c.items.get(item)),
        AnyCode::Arm64(c) => format!("{:?}", c.items.get(item)),
        AnyCode::A32(c) => format!("{:?}", c.items.get(item)),
        AnyCode::T32(c) => format!("{:?}", c.items.get(item)),
        AnyCode::RiscV(c) => format!("{:?}", c.items.get(item)),
        AnyCode::LoongArch(c) => format!("{:?}", c.items.get(item)),
        AnyCode::PowerPc(c) => format!("{:?}", c.items.get(item)),
        AnyCode::Mips(c) => format!("{:?}", c.items.get(item)),
        AnyCode::Wasm(c) => format!("{:?}", c.items.get(item)),
        AnyCode::Msil(c) => format!("{:?}", c.items.get(item)),
    }
}

fn instructions(code: &AnyCode) -> usize {
    fn count<M, F>(items: &[turbonop_isa_code::Item<M, F>]) -> usize {
        items
            .iter()
            .filter(|i| matches!(i, turbonop_isa_code::Item::Instruction(_)))
            .count()
    }
    match code {
        AnyCode::X86(c) => count(&c.items),
        AnyCode::Arm64(c) => count(&c.items),
        AnyCode::A32(c) => count(&c.items),
        AnyCode::T32(c) => count(&c.items),
        AnyCode::RiscV(c) => count(&c.items),
        AnyCode::LoongArch(c) => count(&c.items),
        AnyCode::PowerPc(c) => count(&c.items),
        AnyCode::Mips(c) => count(&c.items),
        AnyCode::Wasm(c) => count(&c.items),
        AnyCode::Msil(c) => count(&c.items),
    }
}

/// Every code section of an image, as its architecture and flags say (a
/// path's `:thumb`: T32 code); how many instructions, by instruction set.
fn image(path: &str, thumb: bool) -> (Arch, usize) {
    let data = std::fs::read(testdata(path)).unwrap();
    let image = AnyImage::parse(&data).unwrap();
    let arch = image.arch();
    let mode = Mode {
        big: image.endian() == turbonop_core::Endian::Big,
        mips_flags: image.elf().map(|e| e.header().flags),
        global_pointer: None,
        ..Mode::default()
    };
    let mut n = 0;
    for s in image.sections() {
        if !s.flags.contains(SectionFlags::EXECUTE) && !s.flags.contains(SectionFlags::CODE) {
            continue;
        }
        let Some(bytes) = image.section_data(s) else {
            continue;
        };
        // Moved by a page (RISC-V's `auipc` and LoongArch's `pcalau12i`
        // compute pages); 32-bit ARM's a little, as what is outside the
        // section, as a literal load's pool in the next, stays in reach.
        let by = if arch == Arch::Arm { 0x40 } else { 0x1000 };
        n += round_trip(arch, mode, bytes, s.address | u64::from(thumb), by, path);
    }
    (arch, n)
}

#[test]
fn every_instruction_set_in_testdata() {
    let cases: [(&str, bool, Arch); 22] = [
        ("sizebench/bin/PEParser.Tests.Dllx64.dll", false, Arch::X64),
        ("sizebench/bin/PEParser.Tests.Dllx86.dll", false, Arch::X86),
        ("elf/program-x86_64-linux-gnu", false, Arch::X64),
        ("elf/program-i386-linux-gnu", false, Arch::X86),
        ("elf/program-aarch64-linux-gnu", false, Arch::Arm64),
        ("elf/program-aarch64_be-linux-gnu", false, Arch::Arm64),
        ("elf/program-arm-linux-gnueabihf", false, Arch::Arm),
        ("elf/program-thumb-linux-gnueabihf", true, Arch::Arm),
        ("arm32/program.exe", true, Arch::Arm),
        ("elf/program-riscv32-linux-gnu", false, Arch::RiscV32),
        ("elf/program-riscv64-linux-gnu", false, Arch::RiscV64),
        (
            "elf/program-loongarch32-linux-gnu",
            false,
            Arch::LoongArch32,
        ),
        (
            "elf/program-loongarch64-linux-gnu",
            false,
            Arch::LoongArch64,
        ),
        ("elf/program-powerpc-linux-gnu", false, Arch::PowerPc),
        ("elf/program-powerpc64-linux-gnu", false, Arch::PowerPc64),
        ("elf/program-powerpc64le-linux-gnu", false, Arch::PowerPc64),
        ("elf/program-mips-linux-gnu", false, Arch::Mips),
        ("elf/program-mipsel-linux-gnu", false, Arch::Mips),
        ("elf/program-mips64el-linux-gnu", false, Arch::Mips64),
        ("elf/program-mips-micromips-linux-gnu", false, Arch::Mips),
        ("elf/program-mipsel-micromips-linux-gnu", false, Arch::Mips),
        ("elf/program-mipsel-pic-linux-gnu", false, Arch::Mips),
    ];
    for (path, thumb, want) in cases {
        let (arch, n) = image(path, thumb);
        assert_eq!(arch, want, "{path}");
        assert!(n > 20, "{path}: {n} instructions");
    }
}

/// WebAssembly's function bodies (their code after their locals), as
/// `Arch::Wasm32`'s.
#[test]
fn wasm_bodies() {
    let mut bodies = 0;
    for entry in std::fs::read_dir(testdata("wasm")).unwrap() {
        let path = entry.unwrap().path();
        if !matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("wasm" | "o")
        ) {
            continue;
        }
        let data = std::fs::read(&path).unwrap();
        let module = turbonop_wasm::Module::parse(&data).unwrap();
        for f in module.functions() {
            let Some((offset, body)) = module.body(&f) else {
                continue;
            };
            let Ok(l) = locals(body) else { continue };
            let code = &body[l.code_start..];
            let base = offset + l.code_start as u64;
            let what = path.display().to_string();
            round_trip(Arch::Wasm32, Mode::default(), code, base, 0x1_0000, &what);
            bodies += 1;
        }
    }
    assert!(bodies > 500);
}

/// MSIL's method bodies, as `Arch::Msil`'s.
#[test]
fn msil_bodies() {
    let mut bodies = 0;
    for name in ["Hello.exe", "Sample.dll", "Sample.Extra.netmodule"] {
        let data = std::fs::read(testdata("clr").join(name)).unwrap();
        let image = turbonop_clr::CliImage::parse_bytes(&data).unwrap().unwrap();
        for (_, body) in image.method_bodies() {
            let Ok(body) = body else { continue };
            round_trip(
                Arch::Msil,
                Mode::default(),
                body.code,
                0x1_0000,
                0x1000,
                name,
            );
            bodies += 1;
        }
    }
    assert!(bodies > 50);
}

/// Code is assembled only as its own instruction set.
#[test]
fn another_instruction_set_s_code() {
    let x64 = AnyIsa::new(Arch::X64, &Config::default()).unwrap();
    let arm64 = AnyIsa::new(Arch::Arm64, &Config::default()).unwrap();
    let code = AnyCode::disassemble(&x64, &[0xC3], 0, 0, &Numeric);
    assert_eq!(
        code.assemble(&arm64, 0, &Numeric),
        Err(AssembleError::InstructionSet)
    );
    // LLVM IR has no bytes, and other architectures no decoder.
    assert!(AnyIsa::new(Arch::Sparc, &Config::default()).is_none());
}

/// A T32 instruction's form depends on the IT block it's in (keyed by
/// address): code moved is assembled in the context its own bytes give
/// there.
#[test]
fn thumb_it_blocks_move() {
    let t32 = isa(Arch::Arm, Mode::default(), 1).unwrap();
    assert!(matches!(t32, AnyIsa::T32(_)));
    let bytes = [
        0x08, 0xBF, // it eq
        0x01, 0x30, // addeq r0, #1 (16 bits: not flag-setting in an IT block)
        0x01, 0x30, // adds r0, #1
        0x70, 0x47, // bx lr
    ];
    for to in [0x1000, 0x2_0000, 0x1234_5678] {
        let moved = relocate(&t32, &bytes, 0x1000, to).unwrap();
        assert_eq!(moved.bytes, bytes, "{to:x}");
    }
    // Disassembled once and assembled anywhere, from no context.
    let code = AnyCode::disassemble(&t32, &bytes, 0x1000, 0, &Numeric);
    assert_eq!(code.assemble(&t32, 0x8000, &Numeric).unwrap().bytes, bytes);
}

/// Each instruction set's canonical jump ([`AnyEncode::jump`]): to a label
/// past padding, it assembles to an unconditional direct jump there; x86's
/// is 2 bytes near and 5 far (it relaxes); those with a delay slot or no
/// layout have none.
#[test]
fn jumps() {
    use turbonop_isa::Reference;
    use turbonop_isa_code::any::{AnyEncode, VisitCode};
    use turbonop_isa_code::{Code, Flow, sweep_in};

    struct Jump(usize);
    impl VisitCode for Jump {
        type Output = Option<Vec<u8>>;
        fn visit<I: AnyEncode>(self, isa: &I) -> Option<Vec<u8>> {
            let mut code: Code<I> = Code::new(0);
            let target = code.label();
            code.push(isa.jump(Reference::to(target))?);
            code.items
                .push(turbonop_isa_code::Item::Bytes(vec![0; self.0]));
            code.bind(target);
            let cx = I::Context::default();
            let assembled = turbonop_isa_code::assemble(isa, &cx, &code, 0x1000, &Numeric).unwrap();
            assert!(assembled.relocations.is_empty());
            assert_eq!(assembled.items.len(), code.items.len());
            Some(assembled.bytes)
        }
    }
    let cases: [(Arch, bool, Option<u8>); 10] = [
        (Arch::X64, false, Some(2)),
        (Arch::X86, false, Some(2)),
        (Arch::Arm64, false, Some(4)),
        (Arch::Arm, false, Some(4)),
        (Arch::Arm, true, Some(4)),
        (Arch::RiscV64, false, Some(4)),
        (Arch::LoongArch64, false, Some(4)),
        (Arch::PowerPc64, true, Some(4)),
        (Arch::Mips, false, None),
        (Arch::Wasm32, false, None),
    ];
    for (arch, flag, near) in cases {
        let mode = Mode::endian(flag && arch == Arch::PowerPc64);
        let place = 0x1000 | u64::from(flag && arch == Arch::Arm);
        let isa = isa(arch, mode, place).unwrap();
        for padding in [8usize, 4096] {
            let bytes = turbonop_isa_code::any::visit(&isa, Jump(padding));
            let Some(near) = near else {
                assert!(bytes.is_none(), "{arch:?}: no jump");
                continue;
            };
            let bytes = bytes.unwrap_or_else(|| panic!("{arch:?}: a jump"));
            let (flows, _) = sweep_in(arch, mode, &bytes[..bytes.len() - padding], place);
            let jump = flows[0];
            let len = bytes.len() - padding;
            assert_eq!(jump.flow, Flow::Jump, "{arch:?}");
            assert_eq!(usize::from(jump.len), len, "{arch:?}");
            assert_eq!(jump.target, Some(0x1000 + bytes.len() as u64), "{arch:?}");
            if padding == 8 {
                assert_eq!(len, usize::from(near), "{arch:?}: near");
            } else if arch == Arch::X64 || arch == Arch::X86 {
                assert_eq!(len, 5, "{arch:?}: far");
            }
        }
    }
}
