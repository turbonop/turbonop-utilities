//! The integration tests, as one binary (one link, not one per file).

use turbonop_global_alloc as _;

use turbonop_core::Arch;
use turbonop_isa::{Encode, FlowKind, Numeric};
use turbonop_isa_any::{AnyField, AnyIsa, Capabilities, Config, Visit, VisitEncode};

/// The first instruction's length and how control leaves it.
struct First<'a>(&'a [u8]);

impl VisitEncode for First<'_> {
    type Output = Option<(usize, FlowKind)>;
    fn visit<I: Encode>(self, isa: &I) -> Self::Output {
        let cx = isa.context(self.0, 0x1000);
        let i = isa.decode(&cx, self.0, 0x1000).ok()?;
        Some((I::len(&i), isa.flow(&cx, &i, 0x1000).kind))
    }
}

/// How many operands the first instruction has in the common form: a
/// capability only some have.
struct Operands<'a>(&'a [u8]);

impl Visit for Operands<'_> {
    type Output = Option<usize>;
    fn visit<I: Capabilities>(self, isa: &I) -> Self::Output {
        let cx = isa.context(self.0, 0x1000);
        let i = isa.decode(&cx, self.0, 0x1000).ok()?;
        Some(isa.operands(&cx, &i, 0x1000).count())
    }
}

/// The first instruction encoded again where it was: its bytes.
struct Again<'a>(&'a [u8]);

impl VisitEncode for Again<'_> {
    type Output = Vec<u8>;
    fn visit<I: Encode>(self, isa: &I) -> Self::Output {
        let cx = isa.context(self.0, 0x1000);
        let i = isa.decode(&cx, self.0, 0x1000).unwrap();
        let m = isa.machine_instruction(&cx, &i, 0x1000, &Numeric);
        let mut out = vec![0; 64];
        let e = isa
            .encode(&cx, &m, 0x1000, &Numeric, &mut out, |_| {})
            .unwrap();
        out.truncate(I::len(&e));
        out
    }
}

/// An architecture, how its code is read, an instruction, and its length
/// and flow.
type Case<'a> = (Arch, &'a Config, &'a [u8], (usize, FlowKind));

#[test]
fn each_architecture_s_decoder() {
    let le = Config::default();
    let be = Config {
        big_endian: true,
        ..Config::default()
    };
    let thumb = Config {
        thumb: true,
        ..Config::default()
    };
    let cases: [Case; 13] = [
        (Arch::X64, &le, &[0xC3], (1, FlowKind::Return)),
        (Arch::X86, &le, &[0xE8, 0, 0, 0, 0], (5, FlowKind::Call)),
        (
            Arch::Arm64,
            &le,
            &[0xc0, 0x03, 0x5f, 0xd6],
            (4, FlowKind::Return),
        ),
        (Arch::RiscV64, &le, &[0x82, 0x80], (2, FlowKind::Return)),
        (
            Arch::LoongArch64,
            &le,
            &[0x20, 0x00, 0x00, 0x4c],
            (4, FlowKind::Return),
        ),
        (
            Arch::PowerPc64,
            &le,
            &[0x20, 0x00, 0x80, 0x4e],
            (4, FlowKind::Return),
        ),
        (
            Arch::PowerPc,
            &be,
            &[0x4e, 0x80, 0x00, 0x20],
            (4, FlowKind::Return),
        ),
        (
            Arch::Mips,
            &be,
            &[0x03, 0xe0, 0x00, 0x08],
            (4, FlowKind::Return),
        ),
        (
            Arch::Mips64,
            &le,
            &[0x08, 0x00, 0xe0, 0x03],
            (4, FlowKind::Return),
        ),
        // (bx lr: A32's, and T32's.)
        (
            Arch::Arm,
            &le,
            &[0x1e, 0xff, 0x2f, 0xe1],
            (4, FlowKind::Return),
        ),
        (Arch::Arm, &thumb, &[0x70, 0x47], (2, FlowKind::Return)),
        (Arch::Wasm32, &le, &[0x0f], (1, FlowKind::Return)),
        (Arch::Msil, &le, &[0x2a], (1, FlowKind::Return)),
    ];
    for (arch, config, bytes, want) in cases {
        let isa = AnyIsa::new(arch, config).unwrap();
        assert_eq!(isa.visit_encode(First(bytes)), Some(want), "{arch:?}");
        // Every one encodes: the bytes again.
        assert_eq!(isa.visit_encode(Again(bytes)), bytes, "{arch:?}");
        // Every capability: all but A32, T32, WebAssembly and MSIL.
        let all = !matches!(
            isa,
            AnyIsa::A32(_) | AnyIsa::T32(_) | AnyIsa::Wasm(_) | AnyIsa::Msil(_)
        );
        assert_eq!(isa.visit(Operands(bytes)).is_some(), all, "{arch:?}");
    }
    assert!(AnyIsa::new(Arch::Sparc, &le).is_none());
    // A field of any instruction set.
    let field = AnyField::Arm64(turbonop_arm64::Field::Branch26);
    assert_ne!(
        field,
        AnyField::Arm32(turbonop_arm32::Field::Move {
            high: false,
            thumb: true
        })
    );
}

/// microMIPS, as its image's flags say.
#[test]
fn mips_flags() {
    let config = Config {
        big_endian: true,
        mips_flags: Some(0x7000_0000 | 0x0200_0000),
        ..Config::default()
    };
    let isa = AnyIsa::new(Arch::Mips, &config).unwrap();
    // (jrc $ra: 16 bits.)
    assert_eq!(
        isa.visit_encode(First(&[0x45, 0xbf])),
        Some((2, FlowKind::Return))
    );
}
