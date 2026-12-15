//! `check`: a shuffled image against the original, at every instruction of
//! every moved function (as the moves file says where each went):
//!
//! - **Unwinding:** from the same registers and stack, unwinding at the
//!   instruction's old address in the original and its new one in the
//!   shuffled image (with `turbonop-unwind`, through each image's own
//!   `.pdata`) gives the same caller: its registers, and whether the frame
//!   was in its prolog, body, or an epilog.
//! - **Debug information:** each image's PDB gives the instruction the
//!   same source line and the same inlined calls.
//!
//! x86 has no unwind table: its frames are described by the PDB's frame
//! data and FPO records. There, each instruction's frame record (its
//! sizes, its program, whether the instruction is in the prolog and how
//! far) must be the same in both, and unwinding by it from the same
//! registers and stack must give the same caller (`turbonop-unwind`'s
//! `windows_x86`); without PDBs, only that the instruction is the same one
//! (its mnemonic). And every absolute address in data that names a moved
//! function's code (x86's EH tables: a `try`'s catch handlers, the unwind
//! map's actions, `_except_handler3`/`4`'s filters and handlers) must name
//! the same code moved: data keeps its order, so the k-th base relocation
//! outside code in one image is the k-th in the other.
//!
//! Functions are found by the RVAs the moves file gives (an image's
//! shuffle writes them), or else in each PDB by their module (the object's
//! file name) and their procedure's name and occurrence in it. Without a
//! PDB beside each image (an image shuffled in tier C), only unwinding is
//! compared.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use turbonop_codeview::Symbol;
use turbonop_codeview::rebuild::{CodeMap, Piece};
use turbonop_pdb::Pdb;
use turbonop_pe_image::ImageFile;
use turbonop_symbolize::FunctionTable;
use turbonop_unwind::{Memory, windows_arm64, windows_x64, windows_x86};

/// Memory whose every byte is a hash of its address.
struct Hashed;

impl Memory for Hashed {
    fn read(&self, address: u64, buf: &mut [u8]) -> bool {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (mix(address.wrapping_add(i as u64)) & 0xFF) as u8;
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

/// One side: an image, its PDB, and its functions by module and name.
struct Side<'a> {
    image: ImageFile<'a>,
    /// Its PDB's functions and lines, if it has a PDB.
    table: Option<FunctionTable>,
    /// (module's file name, lowercase; procedure name) → each one's RVA,
    /// in the module's order.
    procedures: HashMap<(String, String), Vec<u32>>,
    pdata: (u32, u32),
    /// x86: its PDB's frame records, and their programs by string offset.
    frames: Option<(windows_x86::FrameTable, HashMap<u32, String>)>,
}

fn file_name(path: &[u8]) -> String {
    let s = String::from_utf8_lossy(path);
    s.rsplit(['\\', '/'])
        .next()
        .unwrap_or(&s)
        .to_ascii_lowercase()
}

impl<'a> Side<'a> {
    fn new(image: &'a [u8], pdb: Option<&[u8]>) -> Result<Self, String> {
        let file = ImageFile::parse(image).map_err(|e| e.to_string())?;
        let mut procedures: HashMap<(String, String), Vec<u32>> = HashMap::new();
        let table = match pdb {
            Some(pdb) => Some(Self::procedures(pdb, &mut procedures)?),
            None => None,
        };
        let frames = match pdb {
            Some(pdb) if file.machine() == turbonop_coff::Machine::I386 => Some(Self::frames(pdb)?),
            _ => None,
        };
        let pdata = file
            .data_directory(turbonop_pe_image::directory::EXCEPTION)
            .map_or((0, 0), |d| (d.virtual_address.get(), d.size.get()));
        Ok(Side {
            image: file,
            table,
            procedures,
            pdata,
            frames,
        })
    }

    /// x86: `pdb`'s frame data and FPO records, and the frame data's
    /// programs.
    fn frames(pdb: &[u8]) -> Result<(windows_x86::FrameTable, HashMap<u32, String>), String> {
        let parsed = Pdb::parse(pdb).map_err(|e| e.to_string())?;
        let dbi = parsed.dbi().map_err(|e| e.to_string())?;
        let stream = |which: usize| -> Result<Vec<u8>, String> {
            match dbi.debug_stream(which) {
                Some(s) => Ok(parsed
                    .msf()
                    .stream(s)
                    .map_err(|e| e.to_string())?
                    .into_owned()),
                None => Ok(Vec::new()),
            }
        };
        let data = windows_x86::FrameData::parse(&stream(turbonop_pdb::dbi::dbg_stream::NEW_FPO)?);
        let fpo = windows_x86::Fpo::parse(&stream(turbonop_pdb::dbi::dbg_stream::FPO)?);
        let mut programs = HashMap::new();
        if !data.is_empty() {
            let names = parsed.names().map_err(|e| e.to_string())?;
            for d in &data {
                if let Some(p) = names.string(d.program) {
                    programs.insert(d.program, p.to_string());
                }
            }
        }
        Ok((windows_x86::FrameTable::new(data, fpo), programs))
    }

    /// `pdb`'s procedures, by module and name, and its function table.
    fn procedures(
        pdb: &[u8],
        procedures: &mut HashMap<(String, String), Vec<u32>>,
    ) -> Result<FunctionTable, String> {
        let parsed = Pdb::parse(pdb).map_err(|e| e.to_string())?;
        let table = FunctionTable::from_pdb(pdb).map_err(|e| e.to_string())?;
        let sections = parsed.sections().map_err(|e| e.to_string())?;
        let dbi = parsed.dbi().map_err(|e| e.to_string())?;
        for m in dbi.modules() {
            let Ok(Some(stream)) = parsed.module_stream(m) else {
                continue;
            };
            let module = file_name(m.name);
            for record in stream.symbols() {
                if let Ok(Symbol::Procedure {
                    name,
                    segment,
                    offset,
                    ..
                }) = record.parse()
                    && let Some(rva) = parsed.rva(&sections, segment, offset)
                {
                    procedures
                        .entry((module.clone(), String::from_utf8_lossy(name).into_owned()))
                        .or_default()
                        .push(rva);
                }
            }
        }
        Ok(table)
    }

    fn rva(&self, module: &str, procedure: &str, occurrence: usize) -> Option<u32> {
        self.procedures
            .get(&(module.to_ascii_lowercase(), procedure.to_string()))?
            .get(occurrence)
            .copied()
    }
}

/// A unwind's result, comparable across images.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    X64(Box<windows_x64::Context>, String),
    Arm64(Box<windows_arm64::Context>, String),
    X86(Box<windows_x86::Context>, String),
    /// x86 without frame records: the instruction.
    Instruction(String),
    Failed(String),
}

fn x64_unwind(side: &Side<'_>, rva: u32) -> Outcome {
    let base = side.image.optional_header().image_base().0;
    let Some(function) = windows_x64::lookup(&side.image, side.pdata.0, side.pdata.1, rva) else {
        return Outcome::Failed("no .pdata entry".into());
    };
    let mut c = windows_x64::Context {
        rip: base + u64::from(rva),
        ..Default::default()
    };
    for (i, r) in c.gpr.iter_mut().enumerate() {
        *r = 0x5000_0000 + 0x1_0000 * i as u64;
    }
    c.gpr[windows_x64::reg::RSP] = 0x7FFF_0000;
    for (i, v) in c.xmm.iter_mut().enumerate() {
        *v = 0xD000 + i as u128;
    }
    match windows_x64::unwind(&side.image, base, function, &mut c, &Hashed) {
        Ok(frame) => Outcome::X64(
            Box::new(c),
            format!(
                "{:?} {} {}",
                frame.position,
                frame.establisher_frame,
                frame.handler.is_some()
            ),
        ),
        Err(e) => Outcome::Failed(format!("{e:?}").split(' ').next().unwrap_or("").to_string()),
    }
}

fn arm64_unwind(side: &Side<'_>, rva: u32) -> Outcome {
    let base = side.image.optional_header().image_base().0;
    let Some(function) = windows_arm64::lookup(&side.image, side.pdata.0, side.pdata.1, rva) else {
        return Outcome::Failed("no .pdata entry".into());
    };
    let mut c = windows_arm64::Context {
        pc: base + u64::from(rva),
        sp: 0x7FFF_0000,
        ..Default::default()
    };
    for (i, x) in c.x.iter_mut().enumerate() {
        *x = 0x5000_0000 + 0x1_0000 * i as u64;
    }
    for (i, v) in c.v.iter_mut().enumerate() {
        *v = 0xD000 + i as u128;
    }
    match windows_arm64::unwind(&side.image, base, function, &mut c, &Hashed) {
        Ok(frame) => Outcome::Arm64(Box::new(c), format!("{:?}", frame.position)),
        Err(e) => Outcome::Failed(format!("{e:?}").split(' ').next().unwrap_or("").to_string()),
    }
}

/// x86: the frame record at `rva` (its sizes, its program, how far into
/// its prolog the instruction is) and the unwind by it, comparable across
/// images; `None` without the PDB's records.
fn x86_unwind(side: &Side<'_>, rva: u32) -> Option<Outcome> {
    use windows_x86::Record;
    let (table, programs) = side.frames.as_ref()?;
    let record = table.find(rva);
    let (program, what) = match record {
        Some(Record::FrameData(d)) => {
            let program = programs.get(&d.program).map(String::as_str);
            let prolog = if d.is_function_start && rva - d.start < u32::from(d.prolog) {
                Some(rva - d.start)
            } else {
                None
            };
            (
                program,
                format!(
                    "frame data: locals {} params {} max stack {} saved {} seh {} eh {} prolog {prolog:?} {program:?}",
                    d.locals, d.params, d.max_stack, d.saved_regs, d.has_seh, d.has_eh
                ),
            )
        }
        Some(Record::Fpo(f)) => {
            let prolog = (rva - f.start < u32::from(f.prolog)).then_some(rva - f.start);
            (
                None,
                format!(
                    "FPO: locals {} params {} regs {} seh {} bp {} frame {} prolog {prolog:?}",
                    f.locals, f.params, f.regs, f.has_seh, f.uses_bp, f.frame
                ),
            )
        }
        None => (None, "no record".to_string()),
    };
    let base = u32::try_from(side.image.optional_header().image_base().0).unwrap_or(0);
    let mut c = windows_x86::Context {
        eip: base.wrapping_add(rva),
        esp: 0x7FF0_0000,
        ebp: 0x7FF0_0400,
        eax: 0x5000_0000,
        ebx: 0x5001_0000,
        ecx: 0x5002_0000,
        edx: 0x5003_0000,
        esi: 0x5004_0000,
        edi: 0x5005_0000,
    };
    // (Nothing on the hashed stack is taken as a return address: a search
    // stops where it starts, the same place in both.)
    let env = windows_x86::Env {
        memory: &Hashed,
        is_return_address: &|_| false,
        callee_params: 0,
        rva,
    };
    Some(
        match windows_x86::unwind(&mut c, record, program.map(str::as_bytes), &env) {
            Ok(frame) => Outcome::X86(
                Box::new(c),
                format!("{what} {:?} {}", frame.method, frame.params),
            ),
            Err(e) => Outcome::Failed(format!("{what} {e:?}")),
        },
    )
}

/// x86 without frame records: the instruction at `rva`, decoded (its
/// mnemonic: a branch may be longer moved).
fn x86_instruction(side: &Side<'_>, rva: u32) -> Outcome {
    let code = side
        .image
        .rva_to_offset(turbonop_core::Rva(rva))
        .and_then(|at| side.image.data().get(usize::try_from(at).ok()?..));
    match code.map(|c| turbonop_x86::decode(&c[..c.len().min(16)], turbonop_x86::Mode::Bits32)) {
        Some(Ok(i)) => Outcome::Instruction(i.mnemonic().name().to_string()),
        _ => Outcome::Failed("doesn't decode".into()),
    }
}

/// A moves file's line.
struct Line {
    original: String,
    shuffled: String,
    procedure: String,
    occurrence: usize,
    symbol: String,
    map: CodeMap,
    instructions: Vec<u32>,
    /// The function's old and new RVAs, if the file gives them.
    rvas: Option<(u32, u32)>,
}

fn hex(s: &str) -> Option<u32> {
    u32::from_str_radix(s, 16).ok()
}

fn parse_line(line: &str) -> Option<Line> {
    let f: Vec<&str> = line.split('\t').collect();
    if f.len() != 9 && f.len() != 11 {
        return None;
    }
    let pieces: Vec<Piece> = f[7]
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|p| {
            let mut x = p.split(':').map(hex);
            Some(Piece {
                old_start: x.next()??,
                new_start: x.next()??,
                len: x.next()??,
            })
        })
        .collect::<Option<_>>()?;
    Some(Line {
        original: f[0].to_string(),
        shuffled: f[1].to_string(),
        procedure: f[2].to_string(),
        occurrence: f[3].parse().ok()?,
        symbol: f[4].to_string(),
        map: CodeMap::new(hex(f[5])?, hex(f[6])?, pieces).ok()?,
        instructions: f[8]
            .split(',')
            .filter(|s| !s.is_empty())
            .map(hex)
            .collect::<Option<_>>()?,
        rvas: match (f.get(9), f.get(10)) {
            (Some(old), Some(new)) => Some((hex(old)?, hex(new)?)),
            _ => None,
        },
    })
}

/// The PDB beside `image`, if there is one.
fn pdb_of(image: &Path) -> Result<Option<Vec<u8>>, String> {
    let path: PathBuf = image.with_extension("pdb");
    match std::fs::read(&path) {
        Ok(data) => Ok(Some(data)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// What a check found.
#[derive(Clone, Debug, Default)]
pub struct Summary {
    /// Moved functions checked, and those not found in the images.
    pub functions: u64,
    pub absent: u64,
    /// Their instructions, those that unwound the same, and those with the
    /// same line and inline frames (with PDBs).
    pub instructions: u64,
    pub unwinds: u64,
    pub debug: u64,
    /// Whether lines and inline frames were compared (both images have a
    /// PDB).
    pub lines: bool,
    /// x86: the absolute addresses in data that name a moved function's
    /// code, found naming it moved.
    pub data_addresses: u64,
    /// Each difference.
    pub failures: Vec<String>,
}

/// The shuffled image `b` against the original `a` (each with its PDB, if
/// both have one), at every instruction of every function the moves
/// file's `text` lists; on every core if `parallel`.
pub fn compare(
    a_image: &[u8],
    b_image: &[u8],
    pdbs: Option<(&[u8], &[u8])>,
    text: &str,
    parallel: bool,
) -> Result<Summary, String> {
    let a = Side::new(a_image, pdbs.map(|p| p.0))?;
    let b = Side::new(b_image, pdbs.map(|p| p.1))?;
    let arm64 = a.image.machine() == turbonop_coff::Machine::ARM64;
    let x86 = a.image.machine() == turbonop_coff::Machine::I386;
    let lines: Vec<Line> = text.lines().filter_map(parse_line).collect();
    let one = |line: &Line| check_function(&a, &b, line, arm64, x86);
    let results = if parallel {
        turbonop_par::map_balanced(&lines, 1, one)
    } else {
        lines.iter().map(one).collect()
    };
    let mut out = Summary {
        lines: a.table.is_some(),
        ..Summary::default()
    };
    // (The unwinder searches `.pdata` by halves: out of order, it finds
    // the wrong entry, or none.)
    if is_sorted(&a.image) && !is_sorted(&b.image) {
        out.failures
            .push("the shuffled image's .pdata entries are out of order".into());
    }
    if x86 {
        out.data_addresses = data_addresses(&a.image, &b.image, &lines, &mut out.failures);
    }
    for r in results {
        match r {
            None => out.absent += 1,
            Some((n, u, d, f)) => {
                out.functions += 1;
                out.instructions += n;
                out.unwinds += u;
                out.debug += d;
                out.failures.extend(f);
            }
        }
    }
    Ok(out)
}

/// x86: every absolute address in data (a base relocation's site outside
/// code) that names a moved function's code in `a` names the same code,
/// moved, in `b` (EH tables' handlers, unwind actions, scope tables'
/// filters and handlers; vtables). Data keeps its order, so the k-th such
/// site in one image is the k-th in the other. Each one that doesn't is a
/// failure; the count of those that do.
fn data_addresses(
    a: &ImageFile<'_>,
    b: &ImageFile<'_>,
    lines: &[Line],
    failures: &mut Vec<String>,
) -> u64 {
    let sites = |image: &ImageFile<'_>| -> Vec<(u32, u32)> {
        let base = image.optional_header().image_base().0;
        let code = |rva: u32| {
            image.sections().iter().any(|s| {
                let va = s.virtual_address.get();
                s.characteristics.get() & turbonop_coff::section_characteristics::MEM_EXECUTE != 0
                    && va <= rva
                    && rva - va < s.virtual_size.get().max(s.size_of_raw_data.get())
            })
        };
        let mut out: Vec<(u32, u32)> = image
            .base_relocations()
            .filter(|r| r.kind == turbonop_pe_image::relocation::base_relocation_type::HIGHLOW)
            .map(|r| r.rva.get())
            .filter(|&site| !code(site))
            .filter_map(|site| {
                let word = image.bytes_at_rva(turbonop_core::Rva(site), 4).ok()?;
                let va = u64::from(u32::from_le_bytes(word.try_into().ok()?));
                Some((site, u32::try_from(va.checked_sub(base)?).ok()?))
            })
            .collect();
        out.sort_unstable();
        out
    };
    let (sa, sb) = (sites(a), sites(b));
    if sa.len() != sb.len() {
        failures.push(format!(
            "absolute addresses in data: {} in the original, {} shuffled",
            sa.len(),
            sb.len()
        ));
        return 0;
    }
    // The moved functions, by old RVA: (old RVA, new RVA, map).
    let mut moved: Vec<(u32, u32, &CodeMap)> = lines
        .iter()
        .filter_map(|l| l.rvas.map(|(old, new)| (old, new, &l.map)))
        .collect();
    moved.sort_unstable_by_key(|m| m.0);
    let mut checked = 0;
    for (&(site, target), &(new_site, new_target)) in sa.iter().zip(&sb) {
        let k = moved.partition_point(|m| m.0 <= target);
        let Some(&(old, new, map)) = k.checked_sub(1).and_then(|k| moved.get(k)) else {
            continue;
        };
        if target - old >= map.old_len() {
            continue;
        }
        let expected = map.new_point(target - old).map(|o| new + o);
        if expected == Some(new_target) {
            checked += 1;
        } else {
            failures.push(format!(
                "the address at {site:#x} (now {new_site:#x}) names {target:#x}, moved to {expected:x?}, but names {new_target:#x}"
            ));
        }
    }
    checked
}

/// Whether `image`'s exception directory lists its functions in order of
/// their starts.
fn is_sorted(image: &ImageFile<'_>) -> bool {
    let starts: Vec<u32> = image
        .runtime_functions()
        .filter(|e| e.in_exception_directory)
        .map(|e| e.function.begin().0)
        .collect();
    starts.is_sorted()
}

/// Runs `check <original> <shuffled> <moves>`: 0 if everything agrees.
pub fn run(args: &[String]) -> Result<i32, String> {
    let [original, shuffled, moves] = args else {
        return Err("check takes <original image> <shuffled image> <moves file>".into());
    };
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    let (a, b) = (Path::new(original), Path::new(shuffled));
    let (a_image, b_image) = (read(a)?, read(b)?);
    let (a_pdb, b_pdb) = (pdb_of(a)?, pdb_of(b)?);
    // (Lines and inline frames only where both images have a PDB.)
    let pdbs = match (&a_pdb, &b_pdb) {
        (Some(x), Some(y)) => Some((x.as_slice(), y.as_slice())),
        _ => None,
    };
    let text = std::fs::read_to_string(moves).map_err(|e| format!("{moves}: {e}"))?;
    let s = compare(&a_image, &b_image, pdbs, &text, true)?;
    let lines = if s.lines {
        format!(", {} with the same line and inline frames", s.debug)
    } else {
        String::from(" (no PDBs: lines not compared)")
    };
    let lines = if s.data_addresses > 0 {
        format!(
            "{lines}; {} addresses in data name their moved code",
            s.data_addresses
        )
    } else {
        lines
    };
    println!(
        "{} moved functions checked ({} not in the images); {} instructions: {} unwound the same{lines}; {} differences",
        s.functions,
        s.absent,
        s.instructions,
        s.unwinds,
        s.failures.len()
    );
    for f in s.failures.iter().take(40) {
        println!("  {f}");
    }
    Ok(i32::from(!s.failures.is_empty()))
}

/// Checks one function: (instructions, unwound the same, same debug
/// information, differences); `None` if it isn't in both images.
fn check_function(
    a: &Side<'_>,
    b: &Side<'_>,
    line: &Line,
    arm64: bool,
    x86: bool,
) -> Option<(u64, u64, u64, Vec<String>)> {
    let (old, new) = match line.rvas {
        Some(rvas) => rvas,
        None => {
            if line.procedure.is_empty() {
                return None;
            }
            (
                a.rva(&line.original, &line.procedure, line.occurrence)?,
                b.rva(&line.shuffled, &line.procedure, line.occurrence)?,
            )
        }
    };
    let mut failures = Vec::new();
    let (mut unwinds, mut debug) = (0, 0);
    let mut checked = 0u64;
    for &x in &line.instructions {
        // (Padding after the procedure, in the function's last block: no
        // line, and not code anything runs.)
        if let Some(table) = &a.table
            && table
                .function(u64::from(old + x))
                .is_none_or(|(start, _)| start != u64::from(old))
        {
            continue;
        }
        checked += 1;
        let Some(y) = line.map.new_offset(x) else {
            failures.push(format!("{}+{x:#x}: not in the map", line.symbol));
            continue;
        };
        let (ra, rb) = (old + x, new + y);
        let (ua, ub) = if arm64 {
            (arm64_unwind(a, ra), arm64_unwind(b, rb))
        } else if x86 {
            match (x86_unwind(a, ra), x86_unwind(b, rb)) {
                (Some(ua), Some(ub)) => (ua, ub),
                _ => (x86_instruction(a, ra), x86_instruction(b, rb)),
            }
        } else {
            (x64_unwind(a, ra), x64_unwind(b, rb))
        };
        if ua == ub {
            unwinds += 1;
        } else {
            failures.push(format!(
                "{}+{x:#x} (new +{y:#x}): unwinds otherwise: {ua:?} / {ub:?}",
                line.symbol
            ));
        }
        let (Some(ta), Some(tb)) = (&a.table, &b.table) else {
            continue;
        };
        let (la, lb) = (ta.line(u64::from(ra)), tb.line(u64::from(rb)));
        let names = |t: &FunctionTable, r: u32| -> Vec<String> {
            t.inlines(u64::from(r))
                .into_iter()
                .map(|(_, n)| n.to_string())
                .collect()
        };
        let (ia, ib) = (names(ta, ra), names(tb, rb));
        if la == lb && ia == ib {
            debug += 1;
        } else {
            failures.push(format!(
                "{}+{x:#x} (new +{y:#x}): line {la:?} / {lb:?}, inlines {ia:?} / {ib:?}",
                line.symbol
            ));
        }
    }
    Some((checked, unwinds, debug, failures))
}
