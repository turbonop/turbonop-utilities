//! The metadata of images with code for more than one machine: ARM64EC's, and
//! CHPE's (x86 on ARM64).

use std::io::{self, Write};

use turbonop_pe_image::load_config::{arm64ec, chpe_x86};
use turbonop_pe_image::{CodeKind, HybridMetadata, ImageFile, LoadConfig};

use super::fixed;

/// CHPE metadata's fields.
const X86_FIELDS: &[(usize, &str)] = &[
    (
        chpe_x86::WOWA64_EXCEPTION_HANDLER_FUNCTION_POINTER,
        "exception handler function pointer",
    ),
    (
        chpe_x86::WOWA64_DISPATCH_CALL_FUNCTION_POINTER,
        "dispatch call function pointer",
    ),
    (
        chpe_x86::WOWA64_DISPATCH_INDIRECT_CALL_FUNCTION_POINTER,
        "dispatch indirect call function pointer",
    ),
    (
        chpe_x86::WOWA64_DISPATCH_INDIRECT_CALL_CFG_FUNCTION_POINTER,
        "dispatch indirect call function pointer (with CFG check)",
    ),
    (
        chpe_x86::WOWA64_DISPATCH_RET_FUNCTION_POINTER,
        "dispatch return function pointer",
    ),
    (
        chpe_x86::WOWA64_DISPATCH_RET_LEAF_FUNCTION_POINTER,
        "dispatch leaf return function pointer",
    ),
    (
        chpe_x86::WOWA64_DISPATCH_JUMP_FUNCTION_POINTER,
        "dispatch jump function pointer",
    ),
    (
        chpe_x86::COMPILER_IAT_POINTER,
        "auxiliary import address table pointer",
    ),
];

/// What a field of ARM64EC metadata is, with its name.
enum Arm64ec {
    Offset(&'static str),
    Count(&'static str),
    Value(&'static str),
}

/// ARM64EC metadata's fields.
const ARM64EC_FIELDS: &[(usize, Arm64ec)] = &[
    (
        arm64ec::DISPATCH_CALL_NO_REDIRECT,
        Arm64ec::Offset("dispatch call function pointer (no redirection)"),
    ),
    (
        arm64ec::DISPATCH_RET,
        Arm64ec::Offset("dispatch return function pointer"),
    ),
    (
        arm64ec::DISPATCH_ICALL,
        Arm64ec::Offset("dispatch indirect call function pointer"),
    ),
    (
        arm64ec::DISPATCH_ICALL_CFG,
        Arm64ec::Offset("dispatch indirect call function pointer (with CFG check)"),
    ),
    (
        arm64ec::ALTERNATE_ENTRY_POINT,
        Arm64ec::Offset("alternative entry point"),
    ),
    (
        arm64ec::AUXILIARY_IAT,
        Arm64ec::Offset("auxiliary import address table"),
    ),
    (
        arm64ec::CODE_RANGES_TO_ENTRY_POINTS,
        Arm64ec::Offset("x64 code ranges to entry points table"),
    ),
    (
        arm64ec::CODE_RANGES_TO_ENTRY_POINTS_COUNT,
        Arm64ec::Count("x64 code ranges to entry point table entries"),
    ),
    (
        arm64ec::REDIRECTION_METADATA,
        Arm64ec::Offset("arm64x redirection metadata table"),
    ),
    (
        arm64ec::REDIRECTION_METADATA_COUNT,
        Arm64ec::Count("arm64x redirection metadata table entries"),
    ),
    (arm64ec::EXTRA_RFE_TABLE, Arm64ec::Offset("extra RFE table")),
    (
        arm64ec::EXTRA_RFE_TABLE_SIZE,
        Arm64ec::Count("extra RFE table size"),
    ),
    (
        arm64ec::DISPATCH_FPTR,
        Arm64ec::Offset("dispatch function pointer"),
    ),
    (
        arm64ec::AUXILIARY_IAT_COPY,
        Arm64ec::Offset("copy of auxiliary import address table"),
    ),
    (
        arm64ec::AUXILIARY_DELAYLOAD_IAT,
        Arm64ec::Offset("auxiliary delayload import address table"),
    ),
    (
        arm64ec::AUXILIARY_DELAYLOAD_IAT_COPY,
        Arm64ec::Offset("auxiliary delayload import address table copy"),
    ),
    (
        arm64ec::HYBRID_IMAGE_INFO_BITFIELD,
        Arm64ec::Value("hybrid image info bitfield"),
    ),
];

/// The ARM64EC or CHPE metadata.
pub(super) fn dump(
    out: &mut dyn Write,
    file: &ImageFile<'_>,
    config: &LoadConfig<'_>,
    ptr: usize,
) -> io::Result<()> {
    let Some(h) = config.hybrid_metadata() else {
        return Ok(());
    };
    let base = file.optional_header().image_base().get();
    writeln!(out, "\n  Section contains the following hybrid metadata:\n")?;
    writeln!(out, "    {:16X} Version", h.version())?;
    if h.is_x86() {
        for &(i, name) in X86_FIELDS {
            if i < h.len() {
                writeln!(
                    out,
                    "    {} Address of WowA64 {name}",
                    fixed(u64::from(h.field(i)), ptr)
                )?;
            }
        }
    } else {
        for (i, f) in ARM64EC_FIELDS {
            if *i >= h.len() {
                continue;
            }
            let v = h.field(*i);
            match f {
                Arm64ec::Offset(name) => {
                    writeln!(out, "    {} Offset of Arm64X {name}", fixed(v.into(), 8))?;
                }
                Arm64ec::Count(name) => writeln!(out, "    {v:16X}  Count of Arm64X {name}")?,
                Arm64ec::Value(name) => writeln!(out, "    {v:16X}  Value of Arm64X {name}")?,
            }
        }
    }
    writeln!(out)?;
    let map = h.code_map_rva().get();
    let map_va = if map == 0 {
        0
    } else {
        base.wrapping_add(map.into())
    };
    writeln!(
        out,
        "    {} Hybrid code address range table",
        fixed(map_va, ptr)
    )?;
    writeln!(
        out,
        "    {:16X} Hybrid code address range count",
        h.code_map_count()
    )?;
    code_ranges(out, &h, base, ptr)
}

/// Which code is whose, by address.
fn code_ranges(
    out: &mut dyn Write,
    h: &HybridMetadata<'_>,
    base: u64,
    ptr: usize,
) -> io::Result<()> {
    writeln!(out, "\n    Hybrid Code Address Range Table\n")?;
    writeln!(out, "                Address Range")?;
    writeln!(out, "          ----------------------")?;
    for r in h.code_ranges() {
        let kind = match r.kind {
            CodeKind::X86 => "            x86  ",
            CodeKind::Arm64 => "          arm64  ",
            CodeKind::X64 => "            x64  ",
            CodeKind::Arm64ec => "        arm64ec  ",
        };
        let start = r.rva.get();
        let end = start.wrapping_add(r.size).wrapping_sub(1);
        let (vs, ve) = (
            base.wrapping_add(start.into()),
            base.wrapping_add(end.into()),
        );
        writeln!(
            out,
            "{kind}{vs:0ptr$X} - {ve:0ptr$X} ({start:08X} - {end:08X})"
        )?;
    }
    Ok(())
}
