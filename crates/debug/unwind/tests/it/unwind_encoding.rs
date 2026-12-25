//! Unwind information that `turbonop-pe-image` encodes unwinds as the
//! information it replaces, at every instruction: packed ARM64 unwind data
//! re-expressed as `.xdata`, and functions whose epilogs moved (their
//! blocks shuffled, the prolog first) with the epilogs' new offsets
//! encoded (ARM64 epilog scopes, x64 version 2's `UWOP_EPILOG`s).
//!
//! Each function is unwound at every instruction before the edit and at
//! the same instruction after it, from the same registers and stack, and
//! the caller's registers and what the unwind found must be the same. And
//! with the old information left in place, some must differ: the check
//! sees a stale epilog offset.
//!
//! (The same over any directories, such as the MSVC and UCRT libraries:
//! the `unwind_encoding_equivalence` example.)

// Synthetic test data: small values, casts are exact.
#![allow(clippy::cast_possible_truncation)]

use std::path::Path;

use turbonop_pe_image::exception::{
    Arm64PackedUnwind, Arm64Unwind, X64Epilogs, X64Frame, X64PrologOperation, X64Unwind,
    X64UnwindOperation, X64UnwindTail,
};
use turbonop_unwind::{Error, Memory, windows_arm64, windows_x64};

const BASE: u64 = 0x1_4000_0000;

/// Memory whose every byte is a hash of its address: every read succeeds,
/// and each slot holds something of its own.
struct Hashed;

impl Memory for Hashed {
    fn read(&self, address: u64, buf: &mut [u8]) -> bool {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = mix(address.wrapping_add(i as u64)) as u8;
        }
        true
    }
}

fn mix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// A seeded random sequence.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = mix(self.0);
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// An error, without the RVA it names (which an edit may move).
fn kind(error: Error) -> &'static str {
    match error {
        Error::Memory { .. } => "memory",
        Error::UnwindData { .. } => "unwind data",
        Error::ChainTooDeep => "chain too deep",
        Error::Unsupported { .. } => "unsupported",
        Error::Register { .. } => "register",
        Error::Expression => "expression",
        Error::Encoding { .. } => "encoding",
    }
}

/// The order of a function's pieces after a shuffle: `fixed` slots stay
/// first, and the rest (each epilog, `(start, slots)`, a piece, every
/// other slot one of its own) are shuffled. The new slot of each old one,
/// and each epilog's new start slot; None if the epilogs overlap each
/// other or the fixed slots, or leave the function.
fn shuffle(
    slots: u32,
    fixed: u32,
    epilogs: &[(u32, u32)],
    random: &mut Random,
) -> Option<(Vec<u32>, Vec<u32>)> {
    let mut sorted: Vec<(u32, u32)> = epilogs.to_vec();
    sorted.sort_unstable();
    let mut at = fixed;
    for &(start, len) in &sorted {
        if start < at || start.checked_add(len)? > slots {
            return None;
        }
        at = start + len;
    }
    // Pieces: (first slot, slots).
    let mut pieces = Vec::new();
    let mut s = fixed;
    let mut next = sorted.iter().peekable();
    while s < slots {
        match next.peek() {
            Some(&&(start, len)) if start == s => {
                pieces.push((s, len.max(1)));
                s += len.max(1);
                next.next();
            }
            _ => {
                pieces.push((s, 1));
                s += 1;
            }
        }
    }
    for i in (1..pieces.len()).rev() {
        let j = random.below(i + 1);
        pieces.swap(i, j);
    }
    let mut map: Vec<u32> = (0..slots).collect();
    let mut to = fixed;
    for &(from, len) in &pieces {
        for k in 0..len {
            map[(from + k) as usize] = to + k;
        }
        to += len;
    }
    let starts = epilogs
        .iter()
        .map(|&(start, _)| map[start as usize])
        .collect();
    Some((map, starts))
}

// --- ARM64 ---------------------------------------------------------------

/// Where the synthetic image puts the function (no bytes needed: ARM64
/// unwinding reads no code) and its `.xdata`.
const ARM64_BEGIN: u32 = 0x10_0000;
const XDATA: u32 = 0x1000;

/// The registers a frame starts with, at `offset` into the function.
fn arm64_context(offset: u32) -> windows_arm64::Context {
    let mut c = windows_arm64::Context {
        pc: BASE + u64::from(ARM64_BEGIN) + u64::from(offset),
        sp: 0x7FFF_0000,
        ..Default::default()
    };
    for (i, x) in c.x.iter_mut().enumerate() {
        *x = 0x5000_0000 + 0x1_0000 * i as u64;
    }
    for (i, v) in c.v.iter_mut().enumerate() {
        *v = 0xD000 + i as u128;
    }
    c
}

/// An unwind's result, comparable across an edit: the handler's data as
/// an offset from the record's end.
#[derive(Debug, PartialEq, Eq)]
enum Arm64Outcome {
    Unwound(Box<(windows_arm64::Context, windows_arm64::Frame)>),
    Failed(&'static str),
}

/// A function with this unwind word (and, for `.xdata`, its record).
struct Arm64Function {
    image: Vec<u8>,
    unwind: u32,
    /// The record's size without the handler's data.
    record: u32,
}

impl Arm64Function {
    fn packed(word: u32) -> Self {
        Arm64Function {
            image: Vec::new(),
            unwind: word,
            record: 0,
        }
    }

    fn xdata(record: &[u8]) -> Self {
        let mut image = vec![0; XDATA as usize];
        image.extend_from_slice(record);
        // (Room for a handler's data.)
        image.resize(image.len() + 64, 0);
        Arm64Function {
            image,
            unwind: XDATA,
            record: Arm64Unwind::size(record).unwrap_or(0) as u32,
        }
    }

    fn encoded(unwind: &Arm64Unwind) -> Self {
        let mut bytes = Vec::new();
        unwind.encode(&mut bytes).unwrap();
        // (A decoded value encodes back to its bytes.)
        assert_eq!(Arm64Unwind::decode(&bytes).as_ref(), Ok(unwind));
        Self::xdata(&bytes)
    }

    fn unwind_at(&self, offset: u32) -> Arm64Outcome {
        let mut context = arm64_context(offset);
        let function = windows_arm64::RuntimeFunction {
            begin: ARM64_BEGIN,
            unwind: self.unwind,
        };
        match windows_arm64::unwind(&self.image[..], BASE, function, &mut context, &Hashed) {
            Ok(mut frame) => {
                if let Some(handler) = &mut frame.handler {
                    handler.data = handler.data.wrapping_sub(XDATA + self.record);
                }
                Arm64Outcome::Unwound(Box::new((context, frame)))
            }
            Err(e) => Arm64Outcome::Failed(kind(e)),
        }
    }
}

/// What a set of functions came to.
#[derive(Debug, Default)]
struct Tally {
    functions: usize,
    instructions: usize,
    /// Functions whose epilogs were moved.
    moved: usize,
    /// Of those, the ones that unwound otherwise with the stale offsets.
    stale_differs: usize,
    /// Functions left out, by why.
    skipped: std::collections::BTreeMap<&'static str, usize>,
    differences: Vec<String>,
}

impl Tally {
    fn add(&mut self, other: Tally) {
        self.functions += other.functions;
        self.instructions += other.instructions;
        self.moved += other.moved;
        self.stale_differs += other.stale_differs;
        for (k, v) in other.skipped {
            *self.skipped.entry(k).or_default() += v;
        }
        self.differences.extend(other.differences);
    }

    fn skip(&mut self, why: &'static str) {
        *self.skipped.entry(why).or_default() += 1;
    }

    fn check(&self) {
        println!("{self:#?}");
        assert!(
            self.differences.is_empty(),
            "{} differences; the first: {:#?}",
            self.differences.len(),
            &self.differences[..self.differences.len().min(5)]
        );
    }

    /// Packed data re-expressed as `.xdata`: the same at every instruction.
    fn arm64_packed(&mut self, name: &str, word: u32) {
        let Some(packed) = Arm64PackedUnwind::decode(word) else {
            return;
        };
        let Ok(xdata) = packed.to_xdata() else {
            self.skip("packed data no code holds");
            return;
        };
        let before = Arm64Function::packed(word);
        let after = Arm64Function::encoded(&xdata);
        self.functions += 1;
        for k in 0..packed.function_length / 4 {
            self.instructions += 1;
            let (a, b) = (before.unwind_at(4 * k), after.unwind_at(4 * k));
            if a != b {
                self.differences.push(format!(
                    "{name}: packed {word:08X} as {xdata:?}, at {:#x}: {a:?} became {b:?}",
                    4 * k
                ));
                return;
            }
        }
        // And with its epilog moved.
        self.arm64_moved(name, &xdata, &after, u64::from(word));
    }

    /// An `.xdata` record: its epilogs moved.
    fn arm64_xdata(&mut self, name: &str, bytes: &[u8]) {
        let Ok(unwind) = Arm64Unwind::decode(bytes) else {
            self.skip("xdata not decoded");
            return;
        };
        self.functions += 1;
        let before = Arm64Function::xdata(bytes);
        let seed = bytes.iter().fold(0u64, |h, &b| mix(h ^ u64::from(b)));
        self.arm64_moved(name, &unwind, &before, seed);
    }

    fn arm64_moved(&mut self, name: &str, unwind: &Arm64Unwind, before: &Arm64Function, seed: u64) {
        let Some(starts) = unwind.epilog_starts() else {
            self.skip("epilogs not counted");
            return;
        };
        if starts.is_empty() {
            self.skip("no epilogs");
            return;
        }
        let slots = unwind.function_length / 4;
        let prolog = unwind.prolog_instructions();
        let mut epilogs = Vec::new();
        for &(start, index) in &starts {
            let Some(n) = unwind.epilog_instructions(usize::from(index)) else {
                self.skip("epilog not counted");
                return;
            };
            if start % 4 != 0 {
                self.skip("epilog start not an instruction's");
                return;
            }
            if n == 0 {
                self.skip("an epilog of no instructions");
                return;
            }
            epilogs.push((start / 4, n));
        }
        let mut random = Random(seed);
        let Some((map, new_starts)) = shuffle(slots, prolog, &epilogs, &mut random) else {
            self.skip("epilogs overlap or leave the function");
            return;
        };
        let mut moved = unwind.clone();
        let new_starts: Vec<u32> = new_starts.iter().map(|s| s * 4).collect();
        if moved.set_epilog_start_offsets(&new_starts).is_err() {
            self.skip("epilogs not set");
            return;
        }
        let after = Arm64Function::encoded(&moved);
        let mut stale = false;
        for k in 0..slots {
            self.instructions += 1;
            let a = before.unwind_at(4 * k);
            let b = after.unwind_at(4 * map[k as usize]);
            if a != b {
                self.differences.push(format!(
                    "{name}: {unwind:?} moved to {new_starts:x?}, at {:#x} (now {:#x}): {a:?} became {b:?}",
                    4 * k,
                    4 * map[k as usize]
                ));
                return;
            }
            stale |= before.unwind_at(4 * map[k as usize]) != b;
        }
        self.moved += 1;
        self.stale_differs += usize::from(stale);
    }
}

/// Every packed form (each RegF, RegI, H, CR, flag, and frame sizes
/// across every step the canonical prolog takes), in a function long
/// enough for its prolog and epilog with a body between, and in one too
/// short for them.
#[test]
fn packed_unwind_data_as_xdata_unwinds_alike() {
    // (Frame sizes in 16s: up to where locals pass 512 bytes, and around
    // 4080, for every save area's size; and some others.)
    let frames = (0..64u32)
        .chain(250..282)
        .chain([100, 200, 300, 400, 480, 496, 511]);
    let mut words = Vec::new();
    for flag in 1..=2u32 {
        for reg_f in 0..8u32 {
            for reg_i in 0..16u32 {
                for h in 0..2u32 {
                    for cr in 0..4u32 {
                        for frame in frames.clone() {
                            for length in [0x100u32, 0x24] {
                                words.push(
                                    flag | (length / 4) << 2
                                        | reg_f << 13
                                        | reg_i << 16
                                        | h << 20
                                        | cr << 21
                                        | frame << 23,
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    let parts = turbonop_par::map(&words, 64, |&word| {
        let mut tally = Tally::default();
        tally.arm64_packed("synthetic", word);
        tally
    });
    let mut tally = Tally::default();
    for part in parts {
        tally.add(part);
    }
    tally.check();
    assert!(tally.functions > 300_000 && tally.moved > 50_000);
    assert!(tally.stale_differs > 0);
}

/// testdata's ARM64 images', objects', and libraries' functions: packed
/// ones as `.xdata`, and each with its epilogs moved.
#[test]
fn testdata_arm64_functions_unwind_alike() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata");
    let mut files = Vec::new();
    walk(&root, &mut files);
    files.retain(|p| !p.components().any(|c| c.as_os_str() == "fuzz"));
    let parts = turbonop_par::map(&files, 1, |path| {
        let mut tally = Tally::default();
        let Ok(data) = std::fs::read(path) else {
            return tally;
        };
        let name = path.display().to_string();
        if data.starts_with(b"MZ") {
            arm64_image(&mut tally, &name, &data);
        } else if let Ok(archive) = turbonop_archive::Archive::parse(&data) {
            for member in archive.files() {
                arm64_object(&mut tally, &name, member.data);
            }
        } else {
            arm64_object(&mut tally, &name, &data);
        }
        tally
    });
    let mut tally = Tally::default();
    for part in parts {
        tally.add(part);
    }
    tally.check();
    assert!(tally.functions > 150 && tally.moved > 50 && tally.stale_differs > 0);
}

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn arm64_image(tally: &mut Tally, name: &str, data: &[u8]) {
    use turbonop_coff::Machine;
    use turbonop_pe_image::ImageFile;
    use turbonop_pe_image::exception::{RuntimeFunction, arm_xdata_extent};
    let Ok(pe) = ImageFile::parse(data) else {
        return;
    };
    if !matches!(
        pe.machine(),
        Machine::ARM64 | Machine::ARM64EC | Machine::ARM64X
    ) {
        return;
    }
    let mut seen = std::collections::HashSet::new();
    for entry in pe.runtime_functions() {
        let RuntimeFunction::Arm { unwind, .. } = entry.function else {
            continue;
        };
        if !seen.insert(unwind) {
            continue;
        }
        match unwind & 3 {
            0 => {
                let rva = turbonop_core::Rva(unwind);
                let Some((size, _)) = arm_xdata_extent(&pe, rva, false) else {
                    continue;
                };
                if let Ok(bytes) = pe.bytes_at_rva(rva, size) {
                    tally.arm64_xdata(name, bytes);
                }
            }
            1 | 2 => tally.arm64_packed(name, unwind),
            _ => {}
        }
    }
}

/// An object's (or a library member's) ARM64 functions.
fn arm64_object(tally: &mut Tally, name: &str, data: &[u8]) {
    use turbonop_coff::Machine;
    use turbonop_coff_object::ObjectFile;
    let Ok(object) = ObjectFile::parse(data) else {
        return;
    };
    if !matches!(object.machine(), Machine::ARM64 | Machine::ARM64EC) {
        return;
    }
    let Ok(Some(symbols)) = object.symbols() else {
        return;
    };
    let sections = object.sections();
    let mut seen = std::collections::HashSet::new();
    for pdata in sections {
        if !object.section_name(pdata).starts_with(b".pdata") {
            continue;
        }
        let data = object.section_data(pdata);
        let relocations = object.relocations(pdata);
        for at in (0..data.len() / 8).map(|i| i * 8 + 4) {
            let word = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
            let Some(r) = relocations
                .iter()
                .find(|r| r.virtual_address.get() as usize == at)
            else {
                if seen.insert((usize::MAX, word as usize)) {
                    tally.arm64_packed(name, word);
                }
                continue;
            };
            let Some(symbol) = symbols.get(r.symbol_table_index.get() as usize) else {
                continue;
            };
            let Some(section) = usize::try_from(symbol.section)
                .ok()
                .and_then(|s| s.checked_sub(1))
            else {
                continue;
            };
            let offset = symbol.value.wrapping_add(word) as usize;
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
                None => continue,
            };
            tally.arm64_xdata(name, bytes);
        }
    }
}

// --- x64 -----------------------------------------------------------------

/// Where the synthetic image puts the code and the unwind information.
const X64_BEGIN: u32 = 0x1000;
const X64_UNWIND: u32 = 0x8000;

/// A synthetic x64 function: its code, its pieces (the prolog's, then each
/// body instruction's and each epilog's: `(start, length, instruction
/// starts within)`), its epilogs' starts and size, and its unwind
/// information.
struct X64Function {
    code: Vec<u8>,
    pieces: Vec<(u32, u32, Vec<u32>)>,
    epilogs: Vec<u32>,
    epilog_size: u8,
    unwind: X64Unwind,
}

/// The function `random` makes: some pushes, an allocation, perhaps a frame
/// pointer; a body of `nop`s and `mov`s; and one to four epilogs, between
/// and after the body's instructions.
fn x64_function(random: &mut Random, version: u8) -> X64Function {
    const NONVOLATILE: [u8; 8] = [3, 5, 6, 7, 12, 13, 14, 15];
    let framed = random.below(2) == 1;
    let mut pushes: Vec<u8> = NONVOLATILE
        .iter()
        .copied()
        .filter(|&r| (framed && r == 5) || random.below(2) == 1)
        .collect();
    if pushes.is_empty() {
        pushes.push(3);
    }
    let allocation: u32 = [0x28, 0x58, 0x1008, 0x2_0000][random.below(4)];
    let frame_offset = 0x20;
    let mut code = Vec::new();
    let mut prolog_starts = Vec::new();
    let mut operations = Vec::new();
    let push = |code: &mut Vec<u8>, r: u8, pop: bool| {
        let base = if pop { 0x58 } else { 0x50 };
        if r >= 8 {
            code.extend([0x41, base + r - 8]);
        } else {
            code.push(base + r);
        }
    };
    for &r in &pushes {
        prolog_starts.push(code.len() as u32);
        push(&mut code, r, false);
        operations.push(X64PrologOperation {
            code_offset: code.len() as u8,
            operation: X64UnwindOperation::PushNonvolatile { register: r },
        });
    }
    prolog_starts.push(code.len() as u32);
    if allocation < 0x80 {
        code.extend([0x48, 0x83, 0xEC, allocation as u8]);
    } else {
        code.extend([0x48, 0x81, 0xEC]);
        code.extend(allocation.to_le_bytes());
    }
    operations.push(X64PrologOperation {
        code_offset: code.len() as u8,
        operation: X64UnwindOperation::allocate(allocation),
    });
    if framed {
        prolog_starts.push(code.len() as u32);
        // lea rbp, [rsp + 0x20]
        code.extend([0x48, 0x8D, 0x6C, 0x24, frame_offset as u8]);
        operations.push(X64PrologOperation {
            code_offset: code.len() as u8,
            operation: X64UnwindOperation::SetFramePointer { offset: 0 },
        });
    }
    let prolog_size = code.len() as u8;
    operations.reverse();
    let mut pieces = vec![(0, code.len() as u32, prolog_starts)];

    // The epilog: back to the pushes, the pops, `ret`.
    let mut epilog = Vec::new();
    let mut epilog_starts = vec![0];
    if framed {
        // lea rsp, [rbp + allocation - 0x20]
        let disp = allocation - frame_offset;
        if disp < 0x80 {
            epilog.extend([0x48, 0x8D, 0x65, disp as u8]);
        } else {
            epilog.extend([0x48, 0x8D, 0xA5]);
            epilog.extend(disp.to_le_bytes());
        }
    } else if allocation < 0x80 {
        epilog.extend([0x48, 0x83, 0xC4, allocation as u8]);
    } else {
        epilog.extend([0x48, 0x81, 0xC4]);
        epilog.extend(allocation.to_le_bytes());
    }
    for &r in pushes.iter().rev() {
        epilog_starts.push(epilog.len() as u32);
        push(&mut epilog, r, true);
    }
    epilog_starts.push(epilog.len() as u32);
    let epilog_size = (epilog.len() + 1) as u8;
    epilog.push(0xC3);

    let body = 3 + random.below(12);
    let epilog_count = 1 + random.below(4);
    let mut epilogs = Vec::new();
    for i in 0..body + epilog_count {
        let start = code.len() as u32;
        // (The last piece is an epilog: the function ends in one.)
        let is_epilog = i == body + epilog_count - 1
            || (epilogs.len() < epilog_count - 1 && random.below(3) == 0);
        if is_epilog {
            code.extend(&epilog);
            epilogs.push(start);
            pieces.push((start, epilog.len() as u32, epilog_starts.clone()));
        } else if random.below(2) == 0 {
            code.push(0x90);
            pieces.push((start, 1, vec![0]));
        } else {
            code.extend([0xB8, 0x01, 0x00, 0x00, 0x00]);
            pieces.push((start, 5, vec![0]));
        }
    }
    let length = code.len() as u32;
    let unwind = X64Unwind {
        version,
        prolog_size,
        frame: framed.then_some(X64Frame {
            register: 5,
            offset: frame_offset,
        }),
        epilogs: (version == 2).then(|| X64Epilogs::new(epilog_size, length, &epilogs).unwrap()),
        operations,
        padding: 0,
        tail: X64UnwindTail::None,
    };
    X64Function {
        code,
        pieces,
        epilogs,
        epilog_size,
        unwind,
    }
}

/// The image: the code, and the unwind information.
fn x64_image(code: &[u8], unwind: &X64Unwind) -> Vec<u8> {
    let mut image = vec![0xCC; X64_UNWIND as usize];
    image[X64_BEGIN as usize..X64_BEGIN as usize + code.len()].copy_from_slice(code);
    unwind.encode(&mut image).unwrap();
    image.resize(image.len() + 16, 0);
    image
}

#[derive(Debug, PartialEq, Eq)]
enum X64Outcome {
    Unwound(Box<(windows_x64::Context, windows_x64::Frame)>),
    Failed(&'static str),
}

fn x64_unwind_at(image: &[u8], length: u32, offset: u32) -> X64Outcome {
    let function = windows_x64::RuntimeFunction {
        begin: X64_BEGIN,
        end: X64_BEGIN + length,
        unwind: X64_UNWIND,
    };
    let mut context = windows_x64::Context {
        rip: BASE + u64::from(X64_BEGIN) + u64::from(offset),
        ..Default::default()
    };
    for (i, r) in context.gpr.iter_mut().enumerate() {
        *r = 0x7FFF_0000 + 0x1000 * i as u64;
    }
    match windows_x64::unwind(image, BASE, function, &mut context, &Hashed) {
        Ok(frame) => X64Outcome::Unwound(Box::new((context, frame))),
        Err(e) => X64Outcome::Failed(kind(e)),
    }
}

/// Synthetic x64 functions, versions 1 and 2, their blocks shuffled (the
/// prolog first): version 2 with its epilogs' new offsets encoded, version
/// 1 as it was (its epilogs are found from the code).
#[test]
fn x64_functions_with_moved_epilogs_unwind_alike() {
    let mut tally = Tally::default();
    let mut version_2_epilog_differences = 0;
    for seed in 0..4000u64 {
        let mut random = Random(seed);
        let version = 1 + (seed % 2) as u8;
        let f = x64_function(&mut random, version);
        let length = f.code.len() as u32;
        // Shuffle the pieces after the prolog.
        let mut order: Vec<usize> = (1..f.pieces.len()).collect();
        for i in (1..order.len()).rev() {
            let j = random.below(i + 1);
            order.swap(i, j);
        }
        let mut code = f.code[..f.pieces[0].1 as usize].to_vec();
        let mut new_start = vec![0u32; f.pieces.len()];
        for &p in &order {
            let (start, len, _) = f.pieces[p];
            new_start[p] = code.len() as u32;
            code.extend_from_slice(&f.code[start as usize..(start + len) as usize]);
        }
        let mut moved = f.unwind.clone();
        let epilogs: Vec<u32> = f
            .epilogs
            .iter()
            .map(|&e| {
                let p = f.pieces.iter().position(|piece| piece.0 == e).unwrap();
                new_start[p]
            })
            .collect();
        if version == 2 {
            moved.set_epilog_starts(length, &epilogs).unwrap();
            assert_eq!(
                moved.epilogs.as_ref().unwrap().starts(length).len(),
                epilogs.len()
            );
            assert_eq!(moved.epilogs.as_ref().unwrap().size, f.epilog_size);
        }
        let before = x64_image(&f.code, &f.unwind);
        let after = x64_image(&code, &moved);
        let stale = x64_image(&code, &f.unwind);
        let mut bytes = Vec::new();
        moved.encode(&mut bytes).unwrap();
        assert_eq!(X64Unwind::decode(&bytes).as_ref(), Ok(&moved));
        tally.functions += 1;
        let mut differs = false;
        let mut stale_differs = false;
        for (p, (start, _, instructions)) in f.pieces.iter().enumerate() {
            for &i in instructions {
                tally.instructions += 1;
                let a = x64_unwind_at(&before, length, start + i);
                let b = x64_unwind_at(&after, length, new_start[p] + i);
                if a != b && !differs {
                    differs = true;
                    tally.differences.push(format!(
                        "seed {seed} (version {version}), at {:#x} (now {:#x}): {a:?} became {b:?}",
                        start + i,
                        new_start[p] + i
                    ));
                }
                stale_differs |= x64_unwind_at(&stale, length, new_start[p] + i) != b;
            }
        }
        tally.moved += 1;
        if version == 2 && stale_differs {
            version_2_epilog_differences += 1;
        }
        tally.stale_differs += usize::from(stale_differs);
    }
    tally.check();
    println!(
        "version 2 functions whose stale epilog offsets unwind otherwise: {version_2_epilog_differences}"
    );
    assert!(version_2_epilog_differences > 100);
}

// --- x64, real functions -------------------------------------------------

/// What an x64 unwind found, its handler's data as an offset from the
/// record's end (an edit may change the record's size).
fn x64_outcome(image: &[u8], length: u32, offset: u32, record: u32) -> X64Outcome {
    match x64_unwind_at(image, length, offset) {
        X64Outcome::Unwound(mut unwound) => {
            if let Some(handler) = &mut unwound.1.handler {
                handler.data = handler.data.wrapping_sub(X64_UNWIND + record);
            }
            X64Outcome::Unwound(unwound)
        }
        failed => failed,
    }
}

impl Tally {
    /// A real version 2 function (its code, and its `UNWIND_INFO`): its
    /// blocks shuffled (each epilog one, every other instruction one; the
    /// prolog first), each epilog's jump out still reaching its target,
    /// and its epilogs' new offsets encoded.
    fn x64_version_2(&mut self, name: &str, code: &[u8], record: &[u8]) {
        let Ok(unwind) = X64Unwind::decode(record) else {
            self.skip("not decoded");
            return;
        };
        let Some(listed) = &unwind.epilogs else {
            return;
        };
        if matches!(unwind.tail, X64UnwindTail::Chained(_)) {
            self.skip("chained");
            return;
        }
        let length = code.len() as u32;
        // The instructions.
        let mut starts = Vec::new();
        let mut at = 0usize;
        while at < code.len() {
            let Ok(instruction) = turbonop_x86::decode(&code[at..], turbonop_x86::Mode::Bits64)
            else {
                self.skip("code not decoded");
                return;
            };
            starts.push(at as u32);
            at += instruction.len();
        }
        let end_of = |byte: u32| -> u32 {
            let i = starts.partition_point(|&s| s <= byte);
            starts.get(i).copied().unwrap_or(length)
        };
        let epilogs: Vec<u32> = listed.starts(length);
        let prolog = u32::from(unwind.prolog_size);
        if !starts.contains(&prolog) && prolog != length {
            self.skip("prolog not whole instructions");
            return;
        }
        // Pieces: (start, length).
        let mut pieces = vec![(0u32, prolog)];
        let mut sorted = epilogs.clone();
        sorted.sort_unstable();
        // (MSVC lists an epilog at the end twice, now and then.)
        sorted.dedup();
        let mut epilog_pieces = Vec::new();
        let mut s = prolog;
        let mut next = sorted.iter().peekable();
        for &start in &starts {
            if start < s {
                continue;
            }
            if let Some(&&e) = next.peek() {
                if e < s {
                    self.skip("epilogs overlap");
                    return;
                }
                if e == start {
                    let end = end_of(e + u32::from(listed.size) - 1);
                    epilog_pieces.push(pieces.len());
                    pieces.push((e, end - e));
                    s = end;
                    next.next();
                    continue;
                }
            }
            pieces.push((start, end_of(start) - start));
            s = end_of(start);
        }
        if next.next().is_some() {
            self.skip("epilog not at an instruction");
            return;
        }
        let mut random = Random(
            record
                .iter()
                .fold(length.into(), |h, &b| mix(h ^ u64::from(b))),
        );
        let mut order: Vec<usize> = (1..pieces.len()).collect();
        for i in (1..order.len()).rev() {
            let j = random.below(i + 1);
            order.swap(i, j);
        }
        let mut moved_code = code[..prolog as usize].to_vec();
        let mut new_start = vec![0u32; pieces.len()];
        for &p in &order {
            let (start, len) = pieces[p];
            new_start[p] = moved_code.len() as u32;
            moved_code.extend_from_slice(&code[start as usize..(start + len) as usize]);
        }
        // Epilogs ending in a relative jump: still to its target.
        for &p in &epilog_pieces {
            let (start, len) = pieces[p];
            let last = starts[starts.partition_point(|&s| s < start + len) - 1];
            let (old, new) = (last, new_start[p] + (last - start));
            let at = new as usize;
            match moved_code[at] {
                0xE9 => {
                    let disp = i32::from_le_bytes(moved_code[at + 1..at + 5].try_into().unwrap());
                    let target = i64::from(old) + 5 + i64::from(disp);
                    let disp = (target - i64::from(new) - 5) as i32;
                    moved_code[at + 1..at + 5].copy_from_slice(&disp.to_le_bytes());
                }
                0xEB => {
                    let target = i64::from(old) + 2 + i64::from(moved_code[at + 1] as i8);
                    let Ok(disp) = i8::try_from(target - i64::from(new) - 2) else {
                        self.skip("short jump out of reach");
                        return;
                    };
                    moved_code[at + 1] = disp as u8;
                }
                _ => {}
            }
        }
        let mut moved = unwind.clone();
        let new_epilogs: Vec<u32> = epilogs
            .iter()
            .map(|&e| new_start[pieces.iter().position(|piece| piece.0 == e).unwrap()])
            .collect();
        if moved.set_epilog_starts(length, &new_epilogs).is_err() {
            self.skip("epilogs not set");
            return;
        }
        let before = x64_image(code, &unwind);
        let after = x64_image(&moved_code, &moved);
        let stale = x64_image(&moved_code, &unwind);
        let (record_before, record_after) = (
            X64Unwind::size(record).unwrap() as u32 - unwind_data_len(&unwind),
            moved.encoded_len() as u32 - unwind_data_len(&moved),
        );
        self.functions += 1;
        let mut stale_differs = false;
        for (p, &(start, len)) in pieces.iter().enumerate() {
            for &i in starts.iter().filter(|&&s| s >= start && s < start + len) {
                self.instructions += 1;
                let new = new_start[p] + (i - start);
                let a = x64_outcome(&before, length, i, record_before);
                let b = x64_outcome(&after, length, new, record_after);
                if a != b {
                    self.differences.push(format!(
                        "{name}: {unwind:?} at {i:#x} (now {new:#x}): {a:?} became {b:?}"
                    ));
                    return;
                }
                stale_differs |= x64_outcome(&stale, length, new, record_before) != b;
            }
        }
        self.moved += 1;
        self.stale_differs += usize::from(stale_differs);
    }
}

/// The handler's data's length (which [`X64Unwind::size`] leaves out).
fn unwind_data_len(unwind: &X64Unwind) -> u32 {
    match &unwind.tail {
        X64UnwindTail::Handler { handler, .. } => handler.data.len() as u32,
        _ => 0,
    }
}

/// An x64 object's (or a library member's) version 2 functions.
fn x64_object(tally: &mut Tally, name: &str, data: &[u8]) {
    use turbonop_coff::Machine;
    use turbonop_coff_object::ObjectFile;
    let Ok(object) = ObjectFile::parse(data) else {
        return;
    };
    if object.machine() != Machine::AMD64 {
        return;
    }
    let Ok(Some(symbols)) = object.symbols() else {
        return;
    };
    let sections = object.sections();
    for pdata in sections {
        if !object.section_name(pdata).starts_with(b".pdata") {
            continue;
        }
        let data = object.section_data(pdata);
        let relocations = object.relocations(pdata);
        // A field's target: (section, offset).
        let target = |field: usize| -> Option<(usize, usize)> {
            let r = relocations
                .iter()
                .find(|r| r.virtual_address.get() as usize == field)?;
            let symbol = symbols.get(r.symbol_table_index.get() as usize)?;
            let section = usize::try_from(symbol.section).ok()?.checked_sub(1)?;
            let addend = u32::from_le_bytes(data.get(field..field + 4)?.try_into().ok()?);
            Some((section, symbol.value.checked_add(addend)? as usize))
        };
        for at in (0..data.len() / 12).map(|i| i * 12) {
            let (Some((text, begin)), Some((text_end, end)), Some((xdata, unwind))) =
                (target(at), target(at + 4), target(at + 8))
            else {
                continue;
            };
            let Some(record) = sections
                .get(xdata)
                .and_then(|s| object.section_data(s).get(unwind..))
            else {
                continue;
            };
            if record.first().is_none_or(|b| b & 7 != 2) {
                continue;
            }
            let Some(size) = X64Unwind::size(record) else {
                continue;
            };
            let Some(code) = (text == text_end && begin <= end)
                .then(|| {
                    sections
                        .get(text)
                        .and_then(|s| object.section_data(s).get(begin..end))
                })
                .flatten()
            else {
                continue;
            };
            tally.x64_version_2(name, code, &record[..size]);
        }
    }
}

/// An x64 image's version 2 functions.
fn x64_image_functions(tally: &mut Tally, name: &str, data: &[u8]) {
    use turbonop_core::Rva;
    use turbonop_pe_image::ImageFile;
    use turbonop_pe_image::exception::RuntimeFunction;
    let Ok(pe) = ImageFile::parse(data) else {
        return;
    };
    for entry in pe.runtime_functions() {
        let RuntimeFunction::X64 { begin, end, unwind } = entry.function else {
            continue;
        };
        let Ok(header) = pe.bytes_at_rva(unwind, 4) else {
            continue;
        };
        if header[0] & 7 != 2 {
            continue;
        }
        let size = 4
            + u32::from(header[2]).div_ceil(2) * 4
            + if header[0] >> 3 & 4 != 0 {
                12
            } else if header[0] >> 3 != 0 {
                4
            } else {
                0
            };
        let (Ok(record), Some(length)) = (
            pe.bytes_at_rva(unwind, size),
            end.get().checked_sub(begin.get()),
        ) else {
            continue;
        };
        let Ok(code) = pe.bytes_at_rva(Rva(begin.get()), length) else {
            continue;
        };
        tally.x64_version_2(name, code, record);
    }
}

/// Real version 2 functions: testdata's images', objects', and libraries'.
#[test]
fn testdata_x64_version_2_functions_unwind_alike() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata");
    let mut files = Vec::new();
    walk(&root, &mut files);
    files.retain(|p| !p.components().any(|c| c.as_os_str() == "fuzz"));
    let tally = x64_files(&files);
    tally.check();
    assert!(tally.moved >= 5);
}

fn x64_files(files: &[std::path::PathBuf]) -> Tally {
    let parts = turbonop_par::map(files, 1, |path| {
        let mut tally = Tally::default();
        let Ok(data) = std::fs::read(path) else {
            return tally;
        };
        let name = path.display().to_string();
        if let Ok(archive) = turbonop_archive::Archive::parse(&data) {
            for member in archive.files() {
                x64_object(&mut tally, &name, member.data);
            }
        } else if data.starts_with(b"MZ") {
            x64_image_functions(&mut tally, &name, &data);
        } else {
            x64_object(&mut tally, &name, &data);
        }
        tally
    });
    let mut tally = Tally::default();
    for part in parts {
        tally.add(part);
    }
    tally
}
