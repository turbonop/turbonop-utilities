//! How a process's modules pass floating-point values, where a machine has
//! several ways: whether the loader takes a library of another.

use turbonop_elf::{Machine, SegmentType, header_flags};
use turbonop_elf_image::ImageFile;

use super::super::{Judge, Reason, Requirement, lacks};
use super::Seen;
use crate::Severity;
use crate::elf::CLibrary;

/// How an object passes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Float {
    /// As its header's flags say.
    Flags(&'static str),
    /// As a MIPS object's `PT_MIPS_ABIFLAGS` says (`fp_abi`); `None`, that it
    /// has none.
    Mips(Option<u8>),
}

/// What `image` says of it, if its machine has several ways and it says
/// which.
pub(super) fn of(image: &ImageFile<'_>) -> Option<Float> {
    let header = image.header();
    match header.machine {
        // (Those of another version of the EABI say nothing of it.)
        Machine::ARM
            if header.flags & header_flags::ARM_EABI_MASK == header_flags::ARM_EABI_VERSION_5 =>
        {
            if header.flags & header_flags::ARM_ABI_FLOAT_HARD != 0 {
                Some(Float::Flags("hard float"))
            } else if header.flags & header_flags::ARM_ABI_FLOAT_SOFT != 0 {
                Some(Float::Flags("soft float"))
            } else {
                None
            }
        }
        Machine::RISCV => Some(Float::Flags(header_flags::riscv_float_abi(header.flags))),
        Machine::MIPS => {
            let segment = image
                .segments()
                .iter()
                .find(|s| s.kind == SegmentType::MIPS_ABIFLAGS);
            // (`Elf_MIPS_ABIFlags_v0`: the version, the ISA's level and
            // revision, the sizes of three sets of registers, then this.)
            let value = segment.map(|s| image.segment_data(s)?.get(7).copied());
            Some(Float::Mips(match value {
                Some(value) => Some(value?),
                None => None,
            }))
        }
        _ => None,
    }
}

impl Float {
    fn name(self) -> String {
        match self {
            Float::Flags(name) => name.into(),
            Float::Mips(None) => "none said".into(),
            Float::Mips(Some(value)) => match value {
                0 => "any".into(),
                1 => "double float".into(),
                2 => "single float".into(),
                3 => "soft float".into(),
                4 => "the old 64-bit float".into(),
                5 => "double float with registers of either size (xx)".into(),
                6 => "64-bit float".into(),
                7 => "64-bit float without odd single registers (64A)".into(),
                other => format!("floating-point ABI {other}"),
            },
        }
    }

    /// Where it is said.
    fn place(self) -> &'static str {
        match self {
            Float::Flags(_) => "its header's flags",
            Float::Mips(_) => "PT_MIPS_ABIFLAGS",
        }
    }
}

/// The ways a MIPS process can compute, as bits: soft, single, the usual
/// (32-bit registers), 64-bit registers, and those with 32-bit ones pretended.
const EVERY_MODE: u8 = 0x1F;

/// Those that an object can run in.
fn modes(value: Option<u8>) -> u8 {
    const SOFT: u8 = 1;
    const SINGLE: u8 = 2;
    const USUAL: u8 = 4;
    const WIDE: u8 = 8;
    const PRETENDED: u8 = 16;
    match value {
        None => SOFT | SINGLE | USUAL | PRETENDED,
        Some(0) => EVERY_MODE,
        Some(1) => USUAL | PRETENDED,
        Some(2) => SINGLE,
        Some(3) => SOFT,
        Some(5) => USUAL | WIDE | PRETENDED,
        Some(6) => WIDE,
        Some(7) => WIDE | PRETENDED,
        Some(_) => 0,
    }
}

/// The modules that don't go with those before them.
fn others(seen: &Seen, root: Float) -> Vec<(usize, Float)> {
    let all = seen.marks.iter().filter_map(|(m, k)| Some((*m, k.float?)));
    let mut common = EVERY_MODE;
    all.filter(|(_, float)| match float {
        Float::Flags(_) => *float != root,
        Float::Mips(value) => {
            let both = common & modes(*value);
            if both != 0 {
                common = both;
            }
            both == 0
        }
    })
    .collect()
}

pub(super) fn judge(j: &mut Judge<'_, '_>, seen: &Seen) {
    let Some(root) = seen.root().and_then(|r| r.float) else {
        return;
    };
    let others = others(seen, root);
    if others.is_empty() {
        return;
    }
    let glibc = matches!(seen.library, CLibrary::Glibc(_));
    let what = match seen.library {
        CLibrary::Glibc(_) => "glibc refuses to load it",
        CLibrary::Musl => "musl doesn't check it, and calls between them go wrong",
        CLibrary::Bionic => "Android's linker doesn't check it, and calls between them go wrong",
        CLibrary::Other => "calls between them go wrong; whether the loader refuses it isn't known",
    };
    let by: Vec<Reason> = others
        .iter()
        .map(|(m, f)| lacks(*m, format!("{} ({})", f.name(), f.place())))
        .collect();
    let names = j.names(others.iter().map(|(m, _)| *m));
    for (m, float) in others.iter().filter(|(m, _)| glibc && *m != 0) {
        let message = format!(
            "{} won't load: it is {}, which doesn't go with the program and what is loaded \
             before it, and glibc refuses that",
            j.name(*m),
            float.name()
        );
        j.problem(Severity::Error, *m, message);
    }
    j.process.requirements.push(Requirement {
        key: "float-abi".into(),
        name: "Floating-point calls".into(),
        needs: root.name(),
        why: format!("{names} passes floating-point values another way: {what}"),
        by,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mips_modes() {
        let go_together = |a: Option<u8>, b: Option<u8>| modes(a) & modes(b) != 0;
        for (a, b, expected) in [
            (Some(3), Some(1), false),
            (Some(3), Some(2), false),
            (Some(2), Some(1), false),
            (Some(1), Some(6), false),
            (None, Some(6), false),
            (None, Some(3), true),
            (None, Some(2), true),
            (None, Some(1), true),
            (Some(5), Some(6), true),
            (Some(5), Some(1), true),
            (Some(0), Some(6), true),
            (Some(0), Some(4), false),
            (Some(0), Some(8), false),
        ] {
            assert_eq!(go_together(a, b), expected, "{a:?} {b:?}");
        }
    }
}
