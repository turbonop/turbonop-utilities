//! What a module's file says of it: its version, when it was linked, its
//! checksum, its subsystem, where it would be loaded, its size, and which
//! symbols it has or names.

use sha2::{Digest as _, Sha256};
use turbonop_image::{AnyImage, DebugId, ImageView};
use turbonop_macho::{LoadCommandType, version_string};
use turbonop_pe_image::version::dotted;

/// What a module's file says of it. What isn't recorded is `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// Its file's bytes (for a universal Mach-O file, its image's there).
    pub file_size: u64,
    /// Its bytes in memory.
    pub image_size: Option<u64>,
    /// The address it was linked for (0 for most libraries but PE's).
    pub preferred_base: Option<u64>,
    /// The name it gives itself: a PE export table's, `DT_SONAME`, an
    /// install name.
    pub own_name: Option<String>,
    /// Its version: a PE version resource's file version, a dylib's current
    /// version.
    pub version: Option<String>,
    pub built: Option<Built>,
    pub checksum: Option<Checksum>,
    /// A PE image's subsystem, and its version.
    pub subsystem: Option<String>,
    /// Its contents' SHA-256: two files that have the same are the same.
    pub sha256: Option<[u8; 32]>,
    /// The symbols it has, and what it says of those elsewhere.
    pub symbols: Vec<String>,
}

/// When a PE image was linked, by its header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Built {
    /// Then: seconds since 1970, UTC. (As the linker wrote it.)
    At(u32),
    /// Not recorded: the time is a hash of the contents, or what else a
    /// reproducible link (`/Brepro`) puts there.
    Reproducible(u32),
}

/// A PE image's checksum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checksum {
    /// Its header's (0: none; Windows checks a driver's, and some system
    /// DLLs').
    pub recorded: u32,
    /// Its contents'.
    pub real: u32,
}

/// What `data`, an image of a file or in one, says of it.
pub(crate) fn read(data: &[u8]) -> Option<Facts> {
    let image = AnyImage::parse(data).ok()?;
    let extent = image.extent();
    let mut out = Facts {
        file_size: data.len() as u64,
        image_size: extent.map(|(start, end)| end.saturating_sub(start)),
        preferred_base: extent.map(|(start, _)| start),
        sha256: Some(Sha256::digest(data).into()),
        ..Facts::default()
    };
    let has = |name: &[u8]| image.section_by_name(name).is_some();
    // (Each format's DWARF: ELF's and Mach-O's names, their compressed ones.)
    if [
        &b".debug_info"[..],
        b".zdebug_info",
        b"__debug_info",
        b"__zdebug_info",
    ]
    .into_iter()
    .any(has)
    {
        out.symbols.push("DWARF".into());
    }
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    if let Some(pe) = image.pe() {
        let header = pe.optional_header();
        out.own_name = pe
            .exports()
            .and_then(|e| e.dll_name())
            .map(text)
            .filter(|n| !n.is_empty());
        out.version = pe
            .version_info()
            .and_then(|v| v.fixed)
            .map(|f| dotted(f.file_version));
        let stamp = pe.file_header().time_date_stamp.get();
        out.built = match stamp {
            0 => None,
            _ if pe.is_reproducible() => Some(Built::Reproducible(stamp)),
            _ => Some(Built::At(stamp)),
        };
        let (at, _) = pe.checksum_and_directory_offsets(0);
        out.checksum = usize::try_from(at).ok().map(|at| Checksum {
            recorded: header.check_sum(),
            real: turbonop_pe_image::model::checksum(data, at),
        });
        out.subsystem = Some(format!(
            "{} {}.{}",
            turbonop_pe_image::subsystem::name(header.subsystem()),
            header.major_subsystem_version(),
            header.minor_subsystem_version()
        ));
        if pe.file_header().number_of_symbols.get() != 0 {
            out.symbols.push("COFF symbol table".into());
        }
    } else if let Some(macho) = image.macho_image() {
        out.own_name = macho.install_name().map(text);
        out.version = macho
            .own_dylib()
            .map(|d| version_string(d.current_version))
            .filter(|_| out.own_name.is_some());
        if macho
            .load_commands()
            .iter()
            .any(|c| c.cmd == LoadCommandType::SYMTAB)
        {
            out.symbols.push("symbol table".into());
        }
    } else if let Some(elf) = image.elf_image() {
        let entries = elf.dynamic();
        out.own_name = entries
            .iter()
            .find(|d| d.tag == turbonop_elf::DynamicTag::SONAME)
            .and_then(|d| elf.dynamic_string(&entries, d.value))
            .map(text);
        if has(b".symtab") {
            out.symbols.push("symbol table".into());
        }
    } else if has(b"name") {
        out.symbols.push("name section".into());
    }
    for id in image.debug_ids() {
        out.symbols.push(match id {
            DebugId::Pdb { path, .. } | DebugId::Pdb20 { path, .. } => {
                format!("PDB {}", text(path))
            }
            DebugId::BuildId(id) => format!("build ID {}", hex(id)),
            DebugId::Uuid(id) => format!("UUID {}", hex(&id)),
            DebugId::DebugLink { path, .. } => format!("debug file {}", text(path)),
            DebugId::AltLink { path, .. } => format!("shared debug file {}", text(path)),
            _ => continue,
        });
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    /// The most of an identity shown (they are 20 bytes or so).
    const MOST: usize = 64;
    bytes.iter().take(MOST).fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
