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
//! Functions are found in each PDB by their module (the object's file
//! name) and their procedure's name and occurrence in it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use turbonop_codeview::Symbol;
use turbonop_codeview::rebuild::{CodeMap, Piece};
use turbonop_pdb::Pdb;
use turbonop_pe_image::ImageFile;
use turbonop_symbolize::FunctionTable;
use turbonop_unwind::{Memory, windows_arm64, windows_x64};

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
    table: FunctionTable,
    /// (module's file name, lowercase; procedure name) → each one's RVA,
    /// in the module's order.
    procedures: HashMap<(String, String), Vec<u32>>,
    pdata: (u32, u32),
}

fn file_name(path: &[u8]) -> String {
    let s = String::from_utf8_lossy(path);
    s.rsplit(['\\', '/'])
        .next()
        .unwrap_or(&s)
        .to_ascii_lowercase()
}

impl<'a> Side<'a> {
    fn new(image: &'a [u8], pdb: &[u8]) -> Result<Self, String> {
        let file = ImageFile::parse(image).map_err(|e| e.to_string())?;
        let parsed = Pdb::parse(pdb).map_err(|e| e.to_string())?;
        let table = FunctionTable::from_pdb(pdb).map_err(|e| e.to_string())?;
        let sections = parsed.sections().map_err(|e| e.to_string())?;
        let dbi = parsed.dbi().map_err(|e| e.to_string())?;
        let mut procedures: HashMap<(String, String), Vec<u32>> = HashMap::new();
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
        let pdata = file
            .data_directory(turbonop_pe_image::directory::EXCEPTION)
            .map_or((0, 0), |d| (d.virtual_address.get(), d.size.get()));
        Ok(Side {
            image: file,
            table,
            procedures,
            pdata,
        })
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

/// A moves file's line.
struct Line {
    original: String,
    shuffled: String,
    procedure: String,
    occurrence: usize,
    symbol: String,
    map: CodeMap,
    instructions: Vec<u32>,
}

fn hex(s: &str) -> Option<u32> {
    u32::from_str_radix(s, 16).ok()
}

fn parse_line(line: &str) -> Option<Line> {
    let f: Vec<&str> = line.split('\t').collect();
    if f.len() != 9 {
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
    })
}

fn pdb_of(image: &Path) -> PathBuf {
    image.with_extension("pdb")
}

/// Runs `check <original> <shuffled> <moves>`: 0 if everything agrees.
pub fn run(args: &[String]) -> Result<i32, String> {
    let [original, shuffled, moves] = args else {
        return Err("check takes <original image> <shuffled image> <moves file>".into());
    };
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    let (a, b) = (Path::new(original), Path::new(shuffled));
    let (a_image, b_image) = (read(a)?, read(b)?);
    let (a_pdb, b_pdb) = (read(&pdb_of(a))?, read(&pdb_of(b))?);
    let a = Side::new(&a_image, &a_pdb)?;
    let b = Side::new(&b_image, &b_pdb)?;
    let arm64 = a.image.machine() == turbonop_coff::Machine::ARM64;
    let text = std::fs::read_to_string(moves).map_err(|e| format!("{moves}: {e}"))?;
    let lines: Vec<Line> = text.lines().filter_map(parse_line).collect();

    let results = turbonop_par::map_balanced(&lines, 1, |line| check_function(&a, &b, line, arm64));
    let (mut functions, mut absent, mut instructions, mut unwinds, mut debug) =
        (0, 0, 0u64, 0u64, 0u64);
    let mut failures: Vec<String> = Vec::new();
    for r in results {
        match r {
            None => absent += 1,
            Some((n, u, d, f)) => {
                functions += 1;
                instructions += n;
                unwinds += u;
                debug += d;
                failures.extend(f);
            }
        }
    }
    println!(
        "{functions} moved functions checked ({absent} not in the images); {instructions} instructions: {unwinds} unwound the same, {debug} with the same line and inline frames; {} differences",
        failures.len()
    );
    for f in failures.iter().take(40) {
        println!("  {f}");
    }
    Ok(i32::from(!failures.is_empty()))
}

/// Checks one function: (instructions, unwound the same, same debug
/// information, differences); `None` if it isn't in both images.
fn check_function(
    a: &Side<'_>,
    b: &Side<'_>,
    line: &Line,
    arm64: bool,
) -> Option<(u64, u64, u64, Vec<String>)> {
    if line.procedure.is_empty() {
        return None;
    }
    let old = a.rva(&line.original, &line.procedure, line.occurrence)?;
    let new = b.rva(&line.shuffled, &line.procedure, line.occurrence)?;
    let mut failures = Vec::new();
    let (mut unwinds, mut debug) = (0, 0);
    let mut checked = 0u64;
    for &x in &line.instructions {
        // (Padding after the procedure, in the function's last block: no
        // line, and not code anything runs.)
        if a.table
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
        let (la, lb) = (a.table.line(u64::from(ra)), b.table.line(u64::from(rb)));
        let names = |t: &FunctionTable, r: u32| -> Vec<String> {
            t.inlines(u64::from(r))
                .into_iter()
                .map(|(_, n)| n.to_string())
                .collect()
        };
        let (ia, ib) = (names(&a.table, ra), names(&b.table, rb));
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
