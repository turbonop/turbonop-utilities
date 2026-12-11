//! Unwind information decoded to values and encoded back, byte for byte,
//! over the files under the directories (or the files) named: x64
//! `UNWIND_INFO` ([`X64Unwind`]), ARM64 `.xdata` ([`Arm64Unwind`]), and
//! ARM64 packed unwind data ([`Arm64PackedUnwind`]), every record a
//! `.pdata` entry names in PE images, COFF objects, and libraries'
//! members (`.lib`, `.obj`, `.dll`, `.exe`). The files are checked across
//! every core; it prints what the records came to, and fails if any
//! encoded to other bytes.
//!
//! The MSVC and UCRT libraries, x64 and ARM64, at below-normal priority:
//!
//! ```text
//! cargo build --release -p turbonop-pe-image --example unwind_round_trip
//! start "" /BELOWNORMAL /B /WAIT target\release\examples\unwind_round_trip.exe
//!     "<MSVC tools>\lib\x64" "<MSVC tools>\lib\arm64"
//!     "<Windows SDK>\Lib\<version>\ucrt\x64" "<Windows SDK>\Lib\<version>\ucrt\arm64"
//! ```

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use turbonop_global_alloc as _;

use turbonop_archive::Archive;
use turbonop_coff::Machine;
use turbonop_coff_object::ObjectFile;
use turbonop_core::Rva;
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::exception::{
    Arm64PackedUnwind, Arm64Unwind, RuntimeFunction, UnwindDataError, X64Epilogs, X64Unwind,
    X64UnwindTail,
};

/// What the records came to.
#[derive(Default, Debug)]
struct Counts {
    files: usize,
    x64: usize,
    x64_version_2: usize,
    /// Version 2 records whose epilogs [`X64Epilogs::new`] lists again as
    /// they were (given the function's length), and those it doesn't.
    x64_epilogs_relisted: usize,
    x64_epilogs_listed_otherwise: Vec<String>,
    x64_chained: usize,
    x64_handlers: usize,
    arm64_xdata: usize,
    arm64_xdata_scopes: usize,
    arm64_xdata_e: usize,
    arm64_xdata_extended: usize,
    arm64_handlers: usize,
    arm64_packed: usize,
    /// Records the values don't represent, by why.
    unsupported: BTreeMap<String, usize>,
    /// Records that encoded to other bytes.
    mismatches: Vec<String>,
}

impl Counts {
    fn add(&mut self, other: Counts) {
        self.files += other.files;
        self.x64 += other.x64;
        self.x64_version_2 += other.x64_version_2;
        self.x64_epilogs_relisted += other.x64_epilogs_relisted;
        self.x64_epilogs_listed_otherwise
            .extend(other.x64_epilogs_listed_otherwise);
        self.x64_chained += other.x64_chained;
        self.x64_handlers += other.x64_handlers;
        self.arm64_xdata += other.arm64_xdata;
        self.arm64_xdata_scopes += other.arm64_xdata_scopes;
        self.arm64_xdata_e += other.arm64_xdata_e;
        self.arm64_xdata_extended += other.arm64_xdata_extended;
        self.arm64_handlers += other.arm64_handlers;
        self.arm64_packed += other.arm64_packed;
        for (k, v) in other.unsupported {
            *self.unsupported.entry(k).or_default() += v;
        }
        self.mismatches.extend(other.mismatches);
    }

    fn unsupported(&mut self, what: &str, error: UnwindDataError) {
        *self
            .unsupported
            .entry(format!("{what}: {error}"))
            .or_default() += 1;
    }

    /// An x64 record at the start of `bytes` (which may run on), of a
    /// function `function_length` bytes long if that's known.
    fn x64(&mut self, name: &str, bytes: &[u8], function_length: Option<u32>) {
        let Some(size) = X64Unwind::size(bytes) else {
            self.unsupported("x64", UnwindDataError::Truncated);
            return;
        };
        let bytes = &bytes[..size];
        let unwind = match X64Unwind::decode(bytes) {
            Ok(u) => u,
            Err(e) => {
                self.unsupported("x64", e);
                return;
            }
        };
        self.x64 += 1;
        self.x64_version_2 += usize::from(unwind.version == 2);
        match unwind.tail {
            X64UnwindTail::Chained(_) => self.x64_chained += 1,
            X64UnwindTail::Handler { .. } => self.x64_handlers += 1,
            X64UnwindTail::None => {}
        }
        let mut out = Vec::new();
        match unwind.encode(&mut out) {
            Ok(_) if out == bytes && unwind.encoded_len() == out.len() => {}
            Ok(_) => self
                .mismatches
                .push(format!("{name}: x64 {bytes:02X?} encoded as {out:02X?}")),
            Err(e) => self
                .mismatches
                .push(format!("{name}: x64 {bytes:02X?} didn't encode: {e}")),
        }
        if let (Some(epilogs), Some(length)) = (&unwind.epilogs, function_length) {
            let starts = epilogs.starts(length);
            match X64Epilogs::new(epilogs.size, length, &starts) {
                Ok(again) if again == *epilogs => self.x64_epilogs_relisted += 1,
                again => self.x64_epilogs_listed_otherwise.push(format!(
                    "{name}: {epilogs:?}, length {length:#x}: {again:?}"
                )),
            }
        }
    }

    /// An ARM64 `.xdata` record at the start of `bytes`.
    fn arm64_xdata(&mut self, name: &str, bytes: &[u8]) {
        let Some(size) = Arm64Unwind::size(bytes) else {
            self.unsupported("arm64", UnwindDataError::Truncated);
            return;
        };
        let bytes = &bytes[..size];
        let mut unwind = match Arm64Unwind::decode(bytes) {
            Ok(u) => u,
            Err(e) => {
                self.unsupported("arm64", e);
                return;
            }
        };
        self.arm64_xdata += 1;
        match &unwind.epilogs {
            turbonop_pe_image::exception::Arm64Epilogs::AtEnd { .. } => self.arm64_xdata_e += 1,
            turbonop_pe_image::exception::Arm64Epilogs::Scopes(_) => {
                self.arm64_xdata_scopes += 1;
            }
        }
        self.arm64_xdata_extended += usize::from(unwind.extended_header);
        self.arm64_handlers += usize::from(unwind.handler.is_some());
        let mut out = Vec::new();
        match unwind.encode(&mut out) {
            Ok(_) if out == bytes && unwind.encoded_len() == out.len() => {}
            Ok(_) => self
                .mismatches
                .push(format!("{name}: arm64 {bytes:02X?} encoded as {out:02X?}")),
            Err(e) => self
                .mismatches
                .push(format!("{name}: arm64 {bytes:02X?} didn't encode: {e}")),
        }
        // Setting the epilogs where they are changes nothing.
        if let Some(starts) = unwind.epilog_starts() {
            let starts: Vec<u32> = starts.iter().map(|s| s.0).collect();
            let sorted = starts.is_sorted();
            if unwind.set_epilog_start_offsets(&starts).is_ok() && sorted {
                let mut again = Vec::new();
                if unwind.encode(&mut again).is_err() || again != bytes {
                    self.mismatches.push(format!(
                        "{name}: arm64 {bytes:02X?} moved nowhere: {again:02X?}"
                    ));
                }
            }
        }
    }

    fn arm64_packed(&mut self, name: &str, word: u32) {
        let Some(packed) = Arm64PackedUnwind::decode(word) else {
            return;
        };
        self.arm64_packed += 1;
        if packed.encode() != Ok(word) {
            self.mismatches.push(format!(
                "{name}: packed {word:08X} encoded as {:?}",
                packed.encode()
            ));
        }
    }

    fn image(&mut self, name: &str, data: &[u8]) {
        let Ok(pe) = ImageFile::parse(data) else {
            return;
        };
        let supported = matches!(
            pe.machine(),
            Machine::ARM64 | Machine::ARM64EC | Machine::ARM64X | Machine::AMD64
        );
        if !supported {
            return;
        }
        self.files += 1;
        let mut seen = HashSet::new();
        for entry in pe.runtime_functions() {
            match entry.function {
                RuntimeFunction::X64 { begin, end, unwind } => {
                    // (A set low bit: an indirect entry.)
                    if unwind.get() & 1 != 0 || !seen.insert(unwind.get()) {
                        continue;
                    }
                    let Ok(header) = pe.bytes_at_rva(unwind, 4) else {
                        continue;
                    };
                    let flags = header[0] >> 3;
                    let tail = if flags & 4 != 0 {
                        12
                    } else if flags & 3 != 0 {
                        4
                    } else {
                        0
                    };
                    let len = 4 + u32::from(header[2]).div_ceil(2) * 4 + tail;
                    let Ok(bytes) = pe.bytes_at_rva(unwind, len) else {
                        continue;
                    };
                    let length = end.get().checked_sub(begin.get());
                    self.x64(name, bytes, length);
                }
                RuntimeFunction::Arm { unwind, .. } => match unwind & 3 {
                    0 => {
                        if !seen.insert(unwind) {
                            continue;
                        }
                        let Some((size, _)) =
                            turbonop_pe_image::exception::arm_xdata_extent(&pe, Rva(unwind), false)
                        else {
                            continue;
                        };
                        let Ok(bytes) = pe.bytes_at_rva(Rva(unwind), size) else {
                            continue;
                        };
                        self.arm64_xdata(name, bytes);
                    }
                    1 | 2 => self.arm64_packed(name, unwind),
                    _ => {}
                },
            }
        }
    }

    fn object(&mut self, name: &str, data: &[u8]) {
        let Ok(object) = ObjectFile::parse(data) else {
            return;
        };
        let x64 = match object.machine() {
            Machine::AMD64 => true,
            Machine::ARM64 | Machine::ARM64EC => false,
            _ => return,
        };
        let Ok(Some(symbols)) = object.symbols() else {
            return;
        };
        self.files += 1;
        let sections = object.sections();
        let mut seen = HashSet::new();
        for pdata in sections {
            if !object.section_name(pdata).starts_with(b".pdata") {
                continue;
            }
            let data = object.section_data(pdata);
            let relocations = object.relocations(pdata);
            let target = |field: usize| -> Option<(usize, usize)> {
                let r = relocations
                    .iter()
                    .find(|r| r.virtual_address.get() as usize == field)?;
                let symbol = symbols.get(r.symbol_table_index.get() as usize)?;
                let section = usize::try_from(symbol.section).ok()?.checked_sub(1)?;
                let addend = u32::from_le_bytes(data.get(field..field + 4)?.try_into().ok()?);
                let offset = symbol.value.checked_add(addend)? as usize;
                Some((section, offset))
            };
            let entry = if x64 { 12 } else { 8 };
            for at in (0..data.len() / entry).map(|i| i * entry) {
                if x64 {
                    let Some((section, offset)) = target(at + 8) else {
                        continue;
                    };
                    if !seen.insert((section, offset)) {
                        continue;
                    }
                    let Some(bytes) = sections
                        .get(section)
                        .and_then(|s| object.section_data(s).get(offset..))
                    else {
                        continue;
                    };
                    // (The function's length, when both ends are the same
                    // symbol's.)
                    let word = |i: usize| u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                    let same = relocations
                        .iter()
                        .filter(|r| matches!(r.virtual_address.get() as usize, x if x == at || x == at + 4))
                        .map(|r| r.symbol_table_index.get())
                        .collect::<Vec<_>>();
                    let length = (same.len() == 2 && same[0] == same[1])
                        .then(|| word(at + 4).checked_sub(word(at)))
                        .flatten();
                    let bytes = match X64Unwind::size(bytes) {
                        Some(size) => &bytes[..size],
                        None => bytes,
                    };
                    self.x64(name, bytes, length);
                } else {
                    match target(at + 4) {
                        Some((section, offset)) => {
                            if !seen.insert((section, offset)) {
                                continue;
                            }
                            let Some(bytes) = sections
                                .get(section)
                                .and_then(|s| object.section_data(s).get(offset..))
                            else {
                                continue;
                            };
                            let bytes = match Arm64Unwind::size(bytes) {
                                Some(size) => &bytes[..size],
                                None => bytes,
                            };
                            self.arm64_xdata(name, bytes);
                        }
                        None => {
                            let word = u32::from_le_bytes(data[at + 4..at + 8].try_into().unwrap());
                            self.arm64_packed(name, word);
                        }
                    }
                }
            }
        }
    }

    /// Any file: an image, an object, or a library of objects.
    fn file(&mut self, name: &str, data: &[u8]) {
        if data.starts_with(b"MZ") {
            self.image(name, data);
        } else if Archive::is_archive(data) {
            let Ok(archive) = Archive::parse(data) else {
                return;
            };
            for member in archive.files() {
                let member_name = format!("{name}({})", String::from_utf8_lossy(&member.name));
                self.object(&member_name, member.data);
            }
        } else {
            self.object(name, data);
        }
    }
}

/// The files under `path` (or `path`, a file) whose extension says
/// image, object, or library.
fn walk(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let Ok(entries) = std::fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            walk(&entry.path(), out);
        }
    } else if path.extension().is_some_and(|e| {
        ["lib", "obj", "dll", "exe"]
            .iter()
            .any(|wanted| e.eq_ignore_ascii_case(wanted))
    }) {
        out.push(path.to_path_buf());
    }
}

fn main() {
    let mut files = Vec::new();
    for argument in std::env::args_os().skip(1) {
        walk(Path::new(&argument), &mut files);
    }
    if files.is_empty() {
        eprintln!("usage: unwind_round_trip DIRECTORY-OR-FILE...");
        std::process::exit(2);
    }
    println!("{} files", files.len());
    let start = std::time::Instant::now();
    let parts = turbonop_par::map(&files, 1, |path| {
        let mut counts = Counts::default();
        if let Ok(data) = std::fs::read(path) {
            counts.file(&path.display().to_string(), &data);
        }
        counts
    });
    let mut counts = Counts::default();
    for part in parts {
        counts.add(part);
    }
    println!("{counts:#?}");
    println!("{:.1?}", start.elapsed());
    if !counts.mismatches.is_empty() {
        eprintln!("{} records encoded otherwise", counts.mismatches.len());
        std::process::exit(1);
    }
}
