//! Identifies a file's format from its leading bytes: just enough of each
//! header is read to name it, so that a damaged file still has a name.

use turbonop_core::{Endian, U16E, U16Le, U32E, read_at};
use turbonop_mz::NewHeaderKind;

const MSF7_MAGIC: &[u8] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

/// What `data`, a file's contents, is: its format and architecture.
#[must_use]
pub fn describe(data: &[u8]) -> String {
    if data.starts_with(b"MZ") {
        return describe_mz(data);
    }
    if data.starts_with(b"\x7fELF") {
        return describe_elf(data);
    }
    if data.starts_with(MSF7_MAGIC) {
        return "PDB (MSF 7.00)".to_string();
    }
    if turbonop_clr::pdb::is_metadata_file(data) {
        let is_pdb = turbonop_clr::Metadata::parse(data).is_ok_and(|md| md.pdb().is_some());
        return if is_pdb {
            "portable PDB"
        } else {
            ".NET metadata"
        }
        .to_string();
    }
    if turbonop_archive::Archive::is_archive(data) {
        return "ar archive".to_string();
    }
    if turbonop_java::is_class(data) {
        return describe_class(data);
    }
    if let Some(desc) = describe_macho(data) {
        return desc;
    }
    if turbonop_dex::header::is_dex(data) {
        let version = String::from_utf8_lossy(&data[4..7]).into_owned();
        return format!("Android DEX file (version {version})");
    }
    if let Some(desc) = describe_bitstream(data) {
        return desc;
    }
    if turbonop_wasm::is_wasm(data) {
        let version = data
            .get(4..8)
            .map_or(0, |v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
        let object = turbonop_wasm::Module::parse(data).is_ok_and(|m| m.is_object());
        return format!(
            "WebAssembly {} (version {version})",
            if object { "object" } else { "module" }
        );
    }
    if turbonop_java::runtime_image::is_runtime_image(data) {
        return "Java runtime image".into();
    }
    if turbonop_zip::is_zip(data) {
        return describe_zip(data);
    }
    // (A COFF object's header has no magic: last, so that nothing else
    // reads as one.)
    if let Some(desc) = describe_coff(data) {
        return desc;
    }
    "unknown format".to_string()
}

/// A Java class file: its version.
fn describe_class(data: &[u8]) -> String {
    let major = u16::from_be_bytes([data[6], data[7]]);
    let minor = u16::from_be_bytes([data[4], data[5]]);
    let java = turbonop_java::java_version_name(major).map_or_else(
        || {
            format!(
                "newer than Java {}",
                turbonop_java::LATEST_MAJOR_VERSION - 44
            )
        },
        |v| format!("Java {v}"),
    );
    let preview = if minor == turbonop_java::PREVIEW_MINOR_VERSION && major >= 56 {
        ", preview features"
    } else {
        ""
    };
    format!("Java class file, version {major}.{minor} ({java}{preview})")
}

/// A ZIP archive: a JAR, an APK, ..., by what is in it.
fn describe_zip(data: &[u8]) -> String {
    match turbonop_zip::Archive::parse(data) {
        Ok(a) => {
            let kind = match turbonop_image::BytecodeKind::of(data) {
                Some(kind) => format!("{} (ZIP archive)", kind.name()),
                None => "ZIP archive".into(),
            };
            format!(
                "{kind}, {}",
                crate::summary::count(a.len(), "entry", "entries")
            )
        }
        Err(e) => format!("ZIP archive (unreadable: {e})"),
    }
}

/// LLVM bitcode (bare or in Darwin's wrapper), or another LLVM
/// bitstream with a magic of its own, if `data` is.
fn describe_bitstream(data: &[u8]) -> Option<String> {
    use turbonop_llvm_bitcode::StreamKind;
    if !turbonop_llvm_bitcode::is_bitcode(data)
        && ![b"DIAG", b"RMRK", b"CPCH"]
            .iter()
            .any(|m| data.starts_with(*m))
    {
        return None;
    }
    let s = turbonop_llvm_bitcode::Stream::new(data).ok()?;
    Some(match s.kind {
        StreamKind::LlvmIr if s.wrapper.is_some() => "LLVM bitcode (wrapped)".to_string(),
        StreamKind::LlvmIr => "LLVM bitcode".to_string(),
        StreamKind::ClangDiagnostics => "clang serialized diagnostics (bitstream)".to_string(),
        StreamKind::Remarks => "LLVM optimization remarks (bitstream)".to_string(),
        StreamKind::ClangAst => "clang precompiled header or module (bitstream)".to_string(),
        StreamKind::Unknown => "LLVM bitstream".to_string(),
    })
}

/// A COFF object (or a /bigobj one, or an import object), if `data` is.
fn describe_coff(data: &[u8]) -> Option<String> {
    if let Some(object) = turbonop_coff_object::ObjectFile::detect(data) {
        let kind = if object.is_bigobj() {
            "COFF object (bigobj)"
        } else {
            "COFF object"
        };
        return Some(format!("{kind}, {}", pe_machine(object.machine().0)));
    }
    if turbonop_coff_object::ltcg::LtcgObject::is_ltcg(data) {
        let machine = u16::from_le_bytes([data[6], data[7]]);
        return Some(format!(
            "Visual C++ LTCG object (/GL: the compiler's intermediate language), {}",
            pe_machine(machine)
        ));
    }
    // An import object: Sig1 0, Sig2 0xFFFF (as a /bigobj object's), then
    // its version (0) and machine.
    if data.len() >= 20 && data[0..6] == [0, 0, 0xFF, 0xFF, 0, 0] {
        let machine = u16::from_le_bytes([data[6], data[7]]);
        return Some(format!("COFF import object, {}", pe_machine(machine)));
    }
    None
}

fn describe_mz(data: &[u8]) -> String {
    let new_header = turbonop_mz::MzFile::parse(data)
        .ok()
        .and_then(|mz| mz.new_header());
    let e_lfanew = match new_header {
        Some(h) if h.kind == NewHeaderKind::Pe => h.offset,
        Some(h) => return format!("{} executable", h.kind.name()),
        None => return "MS-DOS executable".to_string(),
    };
    let pe = (|| {
        let machine = read_at::<U16Le>(data, e_lfanew + 4).ok()?.get();
        // The optional header follows the 4-byte signature and 20-byte file header.
        let kind = match read_at::<U16Le>(data, e_lfanew + 24).ok().map(|m| m.get()) {
            Some(turbonop_pe_image::magic::PE32) => "PE32",
            Some(turbonop_pe_image::magic::PE32_PLUS) => "PE32+",
            _ => "PE (no optional header)",
        };
        let (machine, system) = turbonop_coff::Machine(machine).of_dotnet();
        let system = system.map_or_else(String::new, |s| format!(", of a .NET for {s}"));
        Some(format!("{kind} image, {}{system}", pe_machine(machine.0)))
    })();
    pe.unwrap_or_else(|| "PE (truncated)".to_string())
}

fn pe_machine(machine: u16) -> String {
    match turbonop_coff::Machine(machine).name() {
        Some(name) => name.to_string(),
        None => format!("machine {machine:#06x}"),
    }
}

fn describe_elf(data: &[u8]) -> String {
    use turbonop_elf::identification::{EI_CLASS, EI_DATA};
    let class = match data
        .get(EI_CLASS)
        .and_then(|&b| turbonop_elf::Class::from_identification(b))
    {
        Some(turbonop_elf::Class::Elf32) => "ELF32",
        Some(turbonop_elf::Class::Elf64) => "ELF64",
        None => return "ELF (bad class)".to_string(),
    };
    let Some(endian) = data
        .get(EI_DATA)
        .and_then(|&b| turbonop_elf::endian_from_identification(b))
    else {
        return format!("{class} (bad byte order)");
    };
    let order = match endian {
        Endian::Little => "little-endian",
        Endian::Big => "big-endian",
    };
    let Ok(machine) = read_at::<U16E>(data, 18) else {
        return format!("{class} {order} (truncated)");
    };
    let machine = turbonop_elf::Machine(machine.get(endian));
    let machine = match machine {
        turbonop_elf::Machine::I386 => "x86".to_string(),
        turbonop_elf::Machine::ARM => "ARM".to_string(),
        turbonop_elf::Machine::X86_64 => "x86-64".to_string(),
        turbonop_elf::Machine::AARCH64 => "AArch64".to_string(),
        turbonop_elf::Machine::RISCV => "RISC-V".to_string(),
        turbonop_elf::Machine::LOONGARCH => "LoongArch".to_string(),
        turbonop_elf::Machine::MIPS | turbonop_elf::Machine::MIPS_RS3_LE => "MIPS".to_string(),
        turbonop_elf::Machine::PPC | turbonop_elf::Machine::PPC64 => "PowerPC".to_string(),
        // (As ELF's tables have it: EM_S390.)
        _ => match machine.name() {
            Some(name) => name.trim_start_matches("EM_").to_string(),
            None => format!("machine {}", machine.0),
        },
    };
    format!("{class} {order}, {machine}")
}

fn describe_macho(data: &[u8]) -> Option<String> {
    use turbonop_macho::CpuType;
    use turbonop_macho::magic::{FAT_MAGIC, MH_CIGAM, MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64};
    let raw = read_at::<U32E>(data, 0).ok()?;
    let (bits, endian) = match raw.get(Endian::Big) {
        MH_MAGIC => ("32-bit", Endian::Big),
        MH_MAGIC_64 => ("64-bit", Endian::Big),
        MH_CIGAM => ("32-bit", Endian::Little),
        MH_CIGAM_64 => ("64-bit", Endian::Little),
        // FAT_MAGIC is shared with Java class files (read first: a major
        // version of 45 or more), whose architecture count is small.
        FAT_MAGIC => {
            let count = read_at::<U32E>(data, 4).ok()?.get(Endian::Big);
            return (count < 45).then(|| format!("Mach-O universal binary, {count} architectures"));
        }
        _ => return None,
    };
    let cpu = CpuType(read_at::<U32E>(data, 4).ok()?.get(endian));
    let cpu = match cpu {
        CpuType::X86 => "x86".to_string(),
        CpuType::X86_64 => "x86-64".to_string(),
        CpuType::ARM => "ARM".to_string(),
        CpuType::ARM64 => "ARM64".to_string(),
        CpuType::ARM64_32 => "ARM64_32".to_string(),
        CpuType(other) => format!("cpu type {other:#x}"),
    };
    Some(format!("Mach-O {bits}, {cpu}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_headers() {
        let mut pe = vec![0u8; 0x100];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3C] = 0x80;
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&turbonop_coff::Machine::AMD64.0.to_le_bytes());
        pe[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes());
        assert_eq!(describe(&pe), "PE32+ image, x64");
        assert_eq!(describe(&pe[..0x90]), "PE (no optional header) image, x64");
        assert_eq!(describe(&pe[..0x40]), "MS-DOS executable");

        let mut elf = vec![0u8; 64];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 2;
        elf[18..20].copy_from_slice(&183u16.to_be_bytes());
        assert_eq!(describe(&elf), "ELF64 big-endian, AArch64");
        for (machine, name) in [
            (258u16, "LoongArch"),
            (8, "MIPS"),
            (21, "PowerPC"),
            (22, "S390"),
            (0xFFF0, "machine 65520"),
        ] {
            elf[18..20].copy_from_slice(&machine.to_be_bytes());
            assert_eq!(describe(&elf), format!("ELF64 big-endian, {name}"));
        }

        let mut macho = vec![0u8; 32];
        macho[..4].copy_from_slice(&turbonop_macho::magic::MH_MAGIC_64.to_le_bytes());
        macho[4..8].copy_from_slice(&turbonop_macho::CpuType::ARM64.0.to_le_bytes());
        assert_eq!(describe(&macho), "Mach-O 64-bit, ARM64");

        assert_eq!(describe(MSF7_MAGIC), "PDB (MSF 7.00)");
        assert_eq!(describe(b""), "unknown format");
    }
}
