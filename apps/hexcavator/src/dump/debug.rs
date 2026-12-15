//! The debug directory listing that `dumpbin /headers` prints after the
//! section that holds it.

use std::io::{self, Write};

use turbonop_coff::Machine;
use turbonop_pe_image::CodeView;
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::debug_type;

/// dumpbin's short name for each debug entry type.
fn type_name(kind: u32) -> Option<&'static str> {
    Some(match kind {
        debug_type::COFF => "coff",
        debug_type::CODEVIEW => "cv",
        debug_type::FPO => "fpo",
        debug_type::MISC => "misc",
        debug_type::EXCEPTION => "pdata",
        debug_type::FIXUP => "fixup",
        debug_type::OMAP_TO_SRC => "-> src",
        debug_type::OMAP_FROM_SRC => "src ->",
        debug_type::VC_FEATURE => "feat",
        debug_type::POGO => "coffgrp",
        debug_type::ILTCG => "iltcg",
        debug_type::MPX => "mpx",
        debug_type::REPRO => "repro",
        debug_type::EMBEDDED_PDB => "mpdb",
        debug_type::PDB_CHECKSUM => "pdbhash",
        debug_type::EX_DLLCHARACTERISTICS => "dllchar",
        _ => return None,
    })
}

fn guid(g: &[u8; 16]) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    )
}

fn pogo_kind(signature: u32) -> Option<&'static str> {
    Some(match &signature.to_be_bytes() {
        b"PGI\0" => "PGI",
        b"PGO\0" => "PGO",
        b"PGU\0" => "PGU",
        b"LTCG" => "LTCG",
        b"SPGO" => "SPGO",
        b"BBOP" => "BBOPT",
        _ => return None,
    })
}

pub fn directories(out: &mut dyn Write, file: &ImageFile<'_>) -> io::Result<()> {
    let entries: Vec<_> = file.debug_entries().collect();
    if entries.is_empty() {
        return Ok(());
    }
    writeln!(out, "\n  Debug Directories\n")?;
    writeln!(out, "        Time Type        Size      RVA  Pointer")?;
    writeln!(out, "    -------- ------- -------- -------- --------")?;
    for entry in &entries {
        let h = entry.header;
        let kind = match type_name(entry.kind()) {
            Some(name) => format!("{name:8}"),
            None => format!("({:4X})  ", entry.kind()),
        };
        write!(
            out,
            "    {:08X} {kind}{:8X} {:08X} {:8X}",
            h.time_date_stamp.get(),
            h.size_of_data.get(),
            h.address_of_raw_data.get(),
            h.pointer_to_raw_data.get()
        )?;
        if let Some(cv) = entry.codeview() {
            match cv {
                CodeView::Rsds { guid: g, age, path } => write!(
                    out,
                    "    Format: RSDS, {}, {age}, {}",
                    guid(&g),
                    String::from_utf8_lossy(path)
                )?,
                CodeView::Nb10 {
                    signature,
                    age,
                    path,
                    ..
                } => write!(
                    out,
                    "    Format: NB10, {signature:X}, {age}, {}",
                    String::from_utf8_lossy(path)
                )?,
                CodeView::Elf { .. } => write!(out, "    Format: LEpB")?,
                CodeView::Other { signature } => {
                    write!(out, "    Format: {}", String::from_utf8_lossy(&signature))?;
                }
            }
        } else if let Some(pogo) = entry.pogo() {
            if pogo.signature != 0 {
                write!(out, "    {:08X}", pogo.signature)?;
                if let Some(kind) = pogo_kind(pogo.signature) {
                    write!(out, " ({kind})")?;
                }
            }
        } else if let Some(counts) = entry.vc_feature() {
            const NAMES: [&str; 5] = ["Pre-VC++ 11.00", "C/C++", "/GS", "/sdl", "guardN"];
            write!(out, "    Counts:")?;
            for (i, name) in NAMES.iter().enumerate() {
                let sep = if i == 0 { "" } else { "," };
                match counts.get(i) {
                    Some(n) => write!(out, "{sep} {name}={}", n.get())?,
                    None => write!(out, "{sep} {name}=unreported")?,
                }
            }
        } else if type_name(entry.kind()).is_none() {
            // Unknown types show their first dword.
            if let Some(d) = entry.data.and_then(|d| d.get(..4)) {
                write!(out, "    {:08X}", u32::from_le_bytes(d.try_into().unwrap()))?;
            }
        } else if let Some(hash) = entry.repro_hash()
            && !hash.is_empty()
        {
            write!(out, "   ")?;
            for b in hash {
                write!(out, " {b:02X}")?;
            }
        }
        writeln!(out)?;
    }
    for entry in &entries {
        if let Some(flags) = entry.ex_dll_characteristics() {
            ex_dll_characteristics(out, file, flags)?;
        }
    }
    Ok(())
}

fn ex_dll_characteristics(out: &mut dyn Write, file: &ImageFile<'_>, flags: u32) -> io::Result<()> {
    let forward_cfi = match file.machine() {
        Machine::ARM64 | Machine::ARM64EC | Machine::ARM64X => "Branch Target Indentification",
        _ => "Indirect Branch Tracking",
    };
    use turbonop_pe_image::ex_dll_characteristics as flag;
    let names: [(u32, &str); 8] = [
        (flag::CET_COMPAT, "CET compatible"),
        (flag::CET_COMPAT_STRICT_MODE, "CET compatible strict mode"),
        (
            flag::CET_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE,
            "CET set context IP validation relaxed mode",
        ),
        (
            flag::CET_DYNAMIC_APIS_ALLOW_IN_PROC,
            "CET dynamic code APIs allow in-proc callers",
        ),
        (flag::CET_RESERVED_1, "CET reserved bit 1"),
        (flag::CET_RESERVED_2, "CET reserved bit 2"),
        (flag::FORWARD_CFI_COMPAT, forward_cfi),
        (flag::HOTPATCH_COMPATIBLE, "Hotpatch compatible"),
    ];
    writeln!(out, "\n        {flags:08X} extended DLL characteristics")?;
    for (bit, name) in names {
        if flags & bit != 0 {
            writeln!(out, "                   {name}")?;
        }
    }
    Ok(())
}

/// The POGO debug entry's COFF groups (hexcavator's own part; dumpbin
/// doesn't decode them): each group the linker laid out, by name, with its
/// address, size, and section. link.exe writes the entry for every image
/// it links (not only PGO's), so it says how link.exe laid out the image.
pub fn coff_groups(out: &mut dyn Write, file: &ImageFile<'_>) -> io::Result<()> {
    for entry in file.debug_entries() {
        let Some(pogo) = entry.pogo() else { continue };
        let groups: Vec<_> = pogo.groups().collect();
        writeln!(
            out,
            "\n  COFF Groups ({} groups{})\n",
            groups.len(),
            match pogo_kind(pogo.signature) {
                Some(kind) => format!(", {kind}"),
                None if pogo.signature != 0 => format!(", signature {:08X}", pogo.signature),
                None => String::new(),
            }
        )?;
        writeln!(out, "         RVA     Size  Section   Name")?;
        writeln!(out, "    -------- -------- --------- ----")?;
        for g in groups {
            let rva = g.rva.0;
            let section = file
                .sections()
                .iter()
                .find(|s| {
                    let start = s.virtual_address.get();
                    rva >= start
                        && rva
                            < start
                                .saturating_add(s.virtual_size.get().max(s.size_of_raw_data.get()))
                })
                .map(|s| String::from_utf8_lossy(file.section_name(s)).into_owned())
                .unwrap_or_default();
            writeln!(
                out,
                "    {rva:08X} {:8X} {section:9} {}",
                g.size,
                String::from_utf8_lossy(g.name)
            )?;
        }
    }
    Ok(())
}
