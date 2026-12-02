//! The integration tests, as one binary (one link, not one per file).

use turbonop_global_alloc as _;

use turbonop_core::Arch;
use turbonop_isa::FlowKind;
use turbonop_isa_any::{AnyIsa, Capabilities, Config, Visit};

/// The first instruction's length and how control leaves it.
struct First<'a>(&'a [u8]);

impl Visit for First<'_> {
    type Output = Option<(usize, FlowKind)>;
    fn visit<I: Capabilities>(self, isa: &I) -> Self::Output {
        let cx = isa.context(self.0, 0x1000);
        let i = isa.decode(&cx, self.0, 0x1000).ok()?;
        Some((I::len(&i), isa.flow(&cx, &i, 0x1000).kind))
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
    let cases: [Case; 9] = [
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
    ];
    for (arch, config, bytes, want) in cases {
        let isa = AnyIsa::new(arch, config).unwrap();
        assert_eq!(isa.visit(First(bytes)), Some(want), "{arch:?}");
    }
    assert!(AnyIsa::new(Arch::Wasm32, &le).is_none());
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
    assert_eq!(isa.visit(First(&[0x45, 0xbf])), Some((2, FlowKind::Return)));
}
