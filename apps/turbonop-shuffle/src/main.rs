//! turbonop-shuffle: shuffles the basic blocks of every function in a
//! program's objects and relinks it, as a test of raising and lowering
//! (docs/raising.md, *The test program*).
//!
//! Each object (and, with `--libraries`, each library member) is raised to
//! functions of blocks; each function's blocks are put in a random order,
//! the same for the same seed (the entry first, prologs and epilogs
//! whole); and the object is lowered with jumps added where a block no
//! longer falls through, and with its `.pdata`, `.xdata`, exception
//! tables, and `.debug$S` regenerated. Seed 0 (`--identity`) changes no
//! order, and gives the same bytes. Objects are shuffled across every
//! core.
//!
//! `link` runs a link (link.exe, turbonop-link, ...) with its own command
//! line, the objects in it (and libraries named by path) replaced by
//! shuffled copies. `check` compares a shuffled image with the original:
//! unwinding from every moved instruction, and its lines and inline
//! frames.

use turbonop_global_alloc as _;

mod check;
mod image;
mod shuffle;
mod survey;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use shuffle::Shuffled;

const USAGE: &str = "\
usage: turbonop-shuffle [options] --out <dir> <object or library>...
       turbonop-shuffle [options] --out <dir> <image> [--pdb <its PDB>] [--tier A|B|C]
       turbonop-shuffle link [options] --out <dir> -- <linker> <its arguments>...
       turbonop-shuffle check <original image> <shuffled image> <moves file>
       turbonop-shuffle survey [--seed N] [--trust-likely] [--list] [--max-mb N]
                [--budget-mb N] [--reserve-mb N] [--part K/N] <directory>...

Shuffles the basic blocks of each function of the objects, regenerating
their unwind, exception-handling and debug information, and writes the
shuffled copies to <dir> (as NNNN-<name>; libraries rebuilt).

An image (.exe, .dll) is raised from its PDB (by default the image's
name with .pdb, if there is one): from its FIXUP stream
(/DEBUGTYPE:CV,FIXUP) in tier A, where anything may move; without one,
from references inferred from the image and the PDB (tier B), or from the
image alone (tier C, with no PDB), where data and the code that something
inferred may name keep their places. Its functions are shuffled as the
objects it was linked from would be (the same function, the same order),
and the image and its PDB (tiers A and B), rewritten for the new layout,
are written to <dir> under their names.

link: shuffles the objects the linker's command line names (and its
libraries named by path, with --libraries), and runs it with them
instead (a response file in <dir>). Its exit code is the linker's.

check: unwinds from every instruction of every moved function of the
shuffled image and of the original (with turbonop-unwind) and compares
the callers' registers; and compares each instruction's line and inline
frames, from the images' PDBs (where both have one). Exit code 1 if
anything differs.

survey: shuffles every image under the directories in memory, in tier C,
one image per core, checks each as check does, and prints how many
shuffled, how much moved, and how many passed. Nothing is written or run.
Images over --max-mb (default 16) are counted and skipped; those being
shuffled at once total at most --budget-mb (default 64) unless one alone
is larger, and while less memory than --reserve-mb (default 6144) is
available, no image starts but the first. --part K/N surveys every Nth
image by size from the Kth (from 0): N processes, one per part, keep
more cores busy than one, whose page faults are served one at a time.

options:
  --seed N       the seed (default 1); 0 shuffles nothing
  --identity     the same as --seed 0: the output must be the input's bytes
  --libraries    shuffle libraries' members too
  --moves FILE   write where each moved function's code went (for check)
  --pdb FILE     an image's PDB
  --tier T       raise an image in tier A, B, or C (default: the best its
                 PDB allows)
  --trust-likely tiers B and C: move code that likely references (and
                 one of two at a boundary) name, as certain ones' (by
                 default, it keeps its place)
  -j N           use N threads (default: one per core)
  -v             list the functions kept in their order, and why; for an
                 image, each step's time, CPU time, page faults, and
                 working set
";

struct Options {
    seed: u64,
    out: Option<PathBuf>,
    libraries: bool,
    moves: Option<PathBuf>,
    pdb: Option<PathBuf>,
    tier: Option<image::Tier>,
    trust: turbonop_raise::pe::Trust,
    verbose: bool,
    rest: Vec<String>,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut o = Options {
        seed: 1,
        out: None,
        libraries: false,
        moves: None,
        pdb: None,
        tier: None,
        trust: turbonop_raise::pe::Trust::Certain,
        verbose: false,
        rest: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let mut value = || {
            i += 1;
            args.get(i).cloned().ok_or(format!("{a} needs a value"))
        };
        match a.as_str() {
            "--seed" => o.seed = value()?.parse().map_err(|_| "--seed needs a number")?,
            "--identity" => o.seed = 0,
            "--libraries" => o.libraries = true,
            "--out" => o.out = Some(PathBuf::from(value()?)),
            "--moves" => o.moves = Some(PathBuf::from(value()?)),
            "--pdb" => o.pdb = Some(PathBuf::from(value()?)),
            "--tier" => {
                o.tier = Some(image::Tier::parse(&value()?).ok_or("--tier takes A, B, or C")?);
            }
            "--trust-likely" => o.trust = turbonop_raise::pe::Trust::Likely,
            "-j" => {
                let n: usize = value()?.parse().map_err(|_| "-j needs a number")?;
                turbonop_par::set_threads(n);
            }
            "-v" => o.verbose = true,
            "--" => {
                o.rest.extend(args[i + 1..].iter().cloned());
                break;
            }
            _ if a.starts_with("--") => return Err(format!("unknown option {a}")),
            _ => o.rest.push(a.clone()),
        }
        i += 1;
    }
    Ok(o)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        None | Some("-h" | "--help" | "help") => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some("check") => check::run(&args[1..]),
        Some("survey") => survey::run(&args[1..]),
        Some("link") => parse(&args[1..]).and_then(|o| link(&o)),
        Some(_) => parse(&args).and_then(|o| {
            let inputs: Vec<PathBuf> = o.rest.iter().map(PathBuf::from).collect();
            match inputs.as_slice() {
                [one] if is_image(one) => shuffle_image(&o, one).map(|()| 0),
                _ => shuffle_files(&o, &inputs, true).map(|_| 0),
            }
        }),
    };
    match result {
        Ok(0) => ExitCode::SUCCESS,
        Ok(code) => ExitCode::from(u8::try_from(code.clamp(1, 255)).unwrap_or(1)),
        Err(e) => {
            eprintln!("turbonop-shuffle: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The warning for an Authenticode-signed image lowered changed: its
/// signature no longer holds, so its certificate was dropped. (Not for one
/// only raised, or lowered unchanged: seed 0's.)
fn signed_warning(input: &Path) -> String {
    format!(
        "turbonop-shuffle: warning: {} was Authenticode-signed; its signature would be invalid for the shuffled image, so its certificate was dropped (sign the new image again)",
        input.display()
    )
}

/// Whether the file at `path` is an image (it starts as one does: `MZ`).
fn is_image(path: &Path) -> bool {
    use std::io::Read;
    let mut magic = [0u8; 2];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok()
        && magic == *b"MZ"
}

/// Shuffles the image `input` into `--out`: the image under its name, its
/// PDB under the image's name with `.pdb`.
fn shuffle_image(o: &Options, input: &Path) -> Result<(), String> {
    let out = o.out.as_ref().ok_or("--out is needed")?;
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    let data = read(input)?;
    // (The PDB named, or the one beside the image if there is one; none in
    // tier C.)
    let pdb = match (&o.pdb, o.tier) {
        (_, Some(image::Tier::C)) => None,
        (Some(p), _) => Some(read(p)?),
        (None, _) => {
            let beside = input.with_extension("pdb");
            match std::fs::read(&beside) {
                Ok(d) => Some(d),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("{}: {e}", beside.display())),
            }
        }
    };
    let started = std::time::Instant::now();
    let r = image::image(&data, pdb.as_deref(), o.seed, o.tier, o.trust, o.verbose)
        .map_err(|e| format!("{}: {e}", input.display()))?;
    let elapsed = started.elapsed();
    let name = input.file_name().ok_or("the image has no name")?;
    let image_path = out.join(name);
    let pdb_out = image_path.with_extension("pdb");
    // (Every output is made before any is written: an error leaves none.)
    let moves = o.moves.as_ref().map(|_| {
        let mut text = String::new();
        for mv in &r.moves {
            let module = mv.module.as_deref().unwrap_or("");
            text.push_str(&mv.line(module, module));
            text.push('\n');
        }
        text
    });
    // (After an error, none of the outputs stay.)
    let mut outputs: Vec<(&Path, &[u8])> = vec![(&image_path, &r.image)];
    if let Some(p) = &r.pdb {
        outputs.push((&pdb_out, p));
    }
    if let (Some(m), Some(text)) = (&o.moves, &moves) {
        outputs.push((m, text.as_bytes()));
    }
    let written = |n: usize| {
        for (path, _) in &outputs[..n] {
            let _ = std::fs::remove_file(path);
        }
    };
    for (i, (path, bytes)) in outputs.iter().enumerate() {
        if let Err(e) = std::fs::write(path, bytes) {
            written(i);
            return Err(format!("{}: {e}", path.display()));
        }
    }
    if r.pdb.is_none() {
        // (A PDB left from an earlier shuffle would describe another
        // layout.)
        match std::fs::remove_file(&pdb_out) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                written(outputs.len());
                return Err(format!("{}: {e}", pdb_out.display()));
            }
        }
    }
    if r.certificate_dropped {
        eprintln!("{}", signed_warning(input));
    }
    let mb = data.len() as f64 / 1e6;
    eprintln!(
        "turbonop-shuffle: seed {}: {}: tier {}: {} functions, {} moved; {} lexical blocks widened; {mb:.1} MB in {:.2} s ({:.1} MB/s)",
        o.seed,
        input.display(),
        r.tier.name(),
        r.functions,
        r.moved,
        r.widenings,
        elapsed.as_secs_f64(),
        mb / elapsed.as_secs_f64().max(1e-9),
    );
    if let Some(f) = &r.freedom {
        for line in freedom_lines(f) {
            eprintln!("  {line}");
        }
    }
    if let Some((pieces, by)) = &r.pinned {
        let pinned: usize = by.iter().map(|b| b.1).sum();
        eprintln!("  pieces of code: {pieces}, {pinned} pinned");
        for (reason, n) in by {
            eprintln!("    {n}: {reason}");
        }
    }
    if o.verbose {
        eprintln!("  the functions lowered {} times", r.passes);
        for step in &r.times {
            eprintln!("  {step}");
        }
    }
    let mut kept: BTreeMap<&str, u64> = BTreeMap::new();
    for (name, reason) in &r.kept {
        *kept.entry(reason).or_default() += 1;
        if o.verbose {
            eprintln!("  {name}: kept: {reason}");
        }
    }
    for (reason, n) in &kept {
        eprintln!("  kept in order: {n}: {reason}");
    }
    Ok(())
}

/// A share in percent.
fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        100.0 * part as f64 / whole as f64
    }
}

/// How free a shuffle was, said in two lines (`tools/shuffle/tiers.py`
/// reads them).
fn freedom_lines(f: &turbonop_raise::pe::Freedom) -> [String; 2] {
    [
        format!(
            "free to move: {:.1}% of code bytes ({} of {}), {:.1}% of blocks ({} of {}), {:.1}% of functions ({} of {})",
            percent(f.free_bytes, f.code_bytes),
            f.free_bytes,
            f.code_bytes,
            percent(f.free_blocks, f.blocks),
            f.free_blocks,
            f.blocks,
            percent(f.free_functions, f.functions),
            f.free_functions,
            f.functions,
        ),
        format!(
            "reorderable functions: {}, {} free, {} reordered ({:.1}% of the reorderable, {:.1}% of the free)",
            f.reorderable,
            f.free_reorderable,
            f.reordered,
            percent(f.reordered, f.reorderable),
            percent(f.reordered, f.free_reorderable),
        ),
    ]
}

/// The base name of a path (either separator).
fn base_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// What a file is: an archive, or an object.
fn is_library(data: &[u8]) -> bool {
    turbonop_archive::Archive::is_archive(data)
}

/// Shuffles `inputs` into `--out`: each file's new path, in order.
fn shuffle_files(
    o: &Options,
    inputs: &[PathBuf],
    all_libraries: bool,
) -> Result<Vec<PathBuf>, String> {
    let out = o.out.as_ref().ok_or("--out is needed")?;
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let mut files = Vec::with_capacity(inputs.len());
    for p in inputs {
        files.push(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?);
    }
    // Every object, and every member to shuffle: (file, member, name).
    let archives: Vec<Option<turbonop_archive::Archive<'_>>> = files
        .iter()
        .map(|d| {
            if is_library(d) && (o.libraries || all_libraries) {
                turbonop_archive::Archive::parse(d).ok()
            } else {
                None
            }
        })
        .collect();
    let mut jobs: Vec<(usize, Option<usize>, &[u8])> = Vec::new();
    for (k, data) in files.iter().enumerate() {
        match &archives[k] {
            Some(a) => {
                for (m, member) in a.files().enumerate() {
                    jobs.push((k, Some(m), member.data));
                }
            }
            None if !is_library(data) => jobs.push((k, None, data)),
            None => {}
        }
    }
    let seed = o.seed;
    let results: Vec<Shuffled> =
        turbonop_par::map_balanced(&jobs, 1, |&(_, _, data)| shuffle::object(data, seed));

    // Write: objects, and libraries rebuilt.
    let mut paths = Vec::with_capacity(inputs.len());
    let mut by_file: BTreeMap<usize, Vec<(usize, &Shuffled)>> = BTreeMap::new();
    for ((k, m, _), r) in jobs.iter().zip(&results) {
        if let Some(m) = m {
            by_file.entry(*k).or_default().push((*m, r));
        }
    }
    let mut moves = String::new();
    for (k, input) in inputs.iter().enumerate() {
        let original = input.to_string_lossy().into_owned();
        let name = format!("{k:04}-{}", base_name(&original));
        let path = out.join(&name);
        let bytes: Vec<u8> = match &archives[k] {
            Some(a) => {
                let mut contents = turbonop_archive::coff::Contents::read(a)
                    .map_err(|e| format!("{original}: can't rebuild: {e}"))?;
                let shuffled = by_file.remove(&k).unwrap_or_default();
                let names: Vec<String> = a
                    .files()
                    .map(|m| String::from_utf8_lossy(&m.name).into_owned())
                    .collect();
                // (Members in archive order, as `files` gives them.)
                let mut member = 0;
                for new in &mut contents.members {
                    if new.name.first() == Some(&b'/') && new.name.len() <= 2 {
                        continue;
                    }
                    if let Some((_, r)) = shuffled.iter().find(|(m, _)| *m == member)
                        && let Some(b) = &r.bytes
                    {
                        new.data = b;
                        let n = names.get(member).map_or("", |s| base_name(s));
                        for mv in &r.moves {
                            moves.push_str(&mv.line(n, n));
                            moves.push('\n');
                        }
                    }
                    member += 1;
                }
                contents
                    .write(turbonop_archive::coff::SizeLimit::default())
                    .map_err(|e| format!("{original}: can't rebuild: {e:?}"))?
            }
            None => {
                let r = jobs
                    .iter()
                    .zip(&results)
                    .find(|((j, m, _), _)| *j == k && m.is_none())
                    .map(|(_, r)| r);
                match r.and_then(|r| r.bytes.as_ref().map(|b| (r, b))) {
                    Some((r, b)) => {
                        for mv in &r.moves {
                            moves.push_str(&mv.line(base_name(&original), &name));
                            moves.push('\n');
                        }
                        b.clone()
                    }
                    None => files[k].clone(),
                }
            }
        };
        std::fs::write(&path, &bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        paths.push(path);
    }
    if let Some(m) = &o.moves {
        std::fs::write(m, moves).map_err(|e| format!("{}: {e}", m.display()))?;
    }
    report(o, &jobs, &results, inputs);
    Ok(paths)
}

/// Says what became of the objects.
fn report(
    o: &Options,
    jobs: &[(usize, Option<usize>, &[u8])],
    results: &[Shuffled],
    inputs: &[PathBuf],
) {
    let (mut shuffled, mut functions, mut moved, mut widenings) = (0u64, 0u64, 0u64, 0u64);
    let mut kept: BTreeMap<&str, u64> = BTreeMap::new();
    let mut skipped: BTreeMap<String, u64> = BTreeMap::new();
    for ((k, m, _), r) in jobs.iter().zip(results) {
        functions += r.functions;
        moved += r.moved;
        widenings += r.widenings;
        if r.bytes.is_some() {
            shuffled += 1;
        }
        if let Some(s) = &r.skipped {
            // (Import objects and the like are many: by kind only.)
            let kind = s.split(':').next().unwrap_or(s).to_string();
            *skipped.entry(kind).or_default() += 1;
            if o.verbose {
                eprintln!("  {} {m:?}: not shuffled: {s}", inputs[*k].display());
            }
        }
        for (name, reason) in &r.kept {
            *kept.entry(reason).or_default() += 1;
            if o.verbose {
                eprintln!("  {} {m:?}: {name}: kept: {reason}", inputs[*k].display());
            }
        }
    }
    eprintln!(
        "turbonop-shuffle: seed {}: {} objects, {shuffled} shuffled; {functions} functions, {moved} moved; {widenings} lexical blocks widened",
        o.seed,
        jobs.len()
    );
    for (reason, n) in &kept {
        eprintln!("  kept in order: {n}: {reason}");
    }
    for (reason, n) in &skipped {
        eprintln!("  not shuffled: {n}: {reason}");
    }
}

/// The arguments of `args`, response files (`@file`) read in.
fn expand(args: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for a in args {
        if let Some(file) = a.strip_prefix('@') {
            let bytes = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            // (UTF-16 with a BOM, as cargo and MSBuild may write them.)
            let text = if bytes.starts_with(&[0xFF, 0xFE]) {
                let units: Vec<u16> = bytes[2..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&c| u16::from_le_bytes(c))
                    .collect();
                String::from_utf16_lossy(&units)
            } else {
                String::from_utf8_lossy(bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes))
                    .into_owned()
            };
            out.extend(split_command_line(&text));
        } else {
            out.push(a.clone());
        }
    }
    Ok(out)
}

/// Splits a response file's text as the CRT splits a command line:
/// whitespace between arguments, quotes around them, `\"` a quote.
fn split_command_line(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut any = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let mut n = 1;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    n += 1;
                }
                if chars.peek() == Some(&'"') {
                    current.extend(std::iter::repeat_n('\\', n / 2));
                    if n % 2 == 1 {
                        chars.next();
                        current.push('"');
                    }
                } else {
                    current.extend(std::iter::repeat_n('\\', n));
                }
                any = true;
            }
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    out.push(std::mem::take(&mut current));
                    any = false;
                }
            }
            c => {
                current.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(current);
    }
    out
}

/// An argument quoted for a response file.
fn quote(a: &str) -> String {
    let mut s = String::from("\"");
    let mut backslashes = 0;
    for c in a.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                s.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                s.push('"');
                backslashes = 0;
                continue;
            }
            _ => {}
        }
        if c != '\\' {
            s.extend(std::iter::repeat_n('\\', backslashes));
            backslashes = 0;
            s.push(c);
        }
    }
    s.extend(std::iter::repeat_n('\\', backslashes * 2));
    s.push('"');
    s
}

/// Whether a linker argument names an input file to shuffle: an object,
/// or (with `--libraries`) a library, by a path that exists.
fn is_input(a: &str, libraries: bool) -> bool {
    if a.starts_with('/') || a.starts_with('-') {
        return false;
    }
    let lower = a.to_ascii_lowercase();
    let object = lower.ends_with(".obj") || lower.ends_with(".o");
    let library = lower.ends_with(".lib") || lower.ends_with(".rlib") || lower.ends_with(".a");
    (object || (library && libraries)) && Path::new(a).is_file()
}

/// Runs the linker with its inputs shuffled.
fn link(o: &Options) -> Result<i32, String> {
    let (linker, args) = o
        .rest
        .split_first()
        .ok_or("link needs a linker and its arguments")?;
    let args = expand(args)?;
    let inputs: Vec<(usize, PathBuf)> = args
        .iter()
        .enumerate()
        .filter(|(_, a)| is_input(a, o.libraries))
        .map(|(k, a)| (k, PathBuf::from(a)))
        .collect();
    let files: Vec<PathBuf> = inputs.iter().map(|(_, p)| p.clone()).collect();
    let paths = shuffle_files(o, &files, false)?;
    let mut args = args;
    for ((k, _), p) in inputs.iter().zip(paths) {
        args[*k] = p.to_string_lossy().into_owned();
    }
    let out = o.out.as_ref().ok_or("--out is needed")?;
    let rsp = out.join("link.rsp");
    let text: Vec<String> = args.iter().map(|a| quote(a)).collect();
    std::fs::write(&rsp, text.join("\n")).map_err(|e| format!("{}: {e}", rsp.display()))?;
    let status = std::process::Command::new(linker)
        .arg(format!("@{}", rsp.display()))
        .status()
        .map_err(|e| format!("{linker}: {e}"))?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    fn read(name: &str) -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata")
            .join(name);
        std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    /// `data` with a (fake) Authenticode certificate after its end: a
    /// `WIN_CERTIFICATE`, and the security directory pointing at it.
    fn signed(mut data: Vec<u8>) -> Vec<u8> {
        while !data.len().is_multiple_of(8) {
            data.push(0);
        }
        let at = u32::try_from(data.len()).unwrap();
        // dwLength, wRevision (2.0), wCertificateType (PKCS #7), and bytes.
        data.extend_from_slice(&16u32.to_le_bytes());
        data.extend_from_slice(&0x0200u16.to_le_bytes());
        data.extend_from_slice(&0x0002u16.to_le_bytes());
        data.extend_from_slice(&[0x30, 0x82, 0, 0, 0, 0, 0, 0]);
        // (PE32+: the data directories at the optional header's 112; the
        // security directory is the fifth.)
        let directory = security_directory(&data);
        data[directory..directory + 4].copy_from_slice(&at.to_le_bytes());
        data[directory + 4..directory + 8].copy_from_slice(&16u32.to_le_bytes());
        data
    }

    /// Where a PE32+ image's security directory is.
    fn security_directory(data: &[u8]) -> usize {
        let pe = u32::from_le_bytes(data[0x3c..0x40].try_into().unwrap()) as usize;
        pe + 24 + 112 + 4 * 8
    }

    /// A PE32+ image's security directory.
    fn security(data: &[u8]) -> [u8; 8] {
        let at = security_directory(data);
        data[at..at + 8].try_into().unwrap()
    }

    /// A signed image shuffled drops its certificate (and the driver
    /// warns), in every tier; seed 0, which changes nothing, keeps it.
    #[test]
    fn a_signed_image_shuffled_drops_its_certificate() {
        use crate::image::Tier;
        use turbonop_raise::pe::Trust;
        let data = signed(read("raise-image/image-arm64.dll"));
        let pdb = read("raise-image/image-arm64.pdb");
        for tier in [Tier::A, Tier::B, Tier::C] {
            let same = crate::image::image(&data, Some(&pdb), 0, Some(tier), Trust::Certain, false)
                .unwrap();
            assert!(!same.certificate_dropped);
            assert!(same.image == data);
            let shuffled =
                crate::image::image(&data, Some(&pdb), 1, Some(tier), Trust::Certain, false)
                    .unwrap();
            assert!(shuffled.moved > 0);
            assert!(shuffled.certificate_dropped);
            assert_eq!(security(&shuffled.image), [0; 8]);
            assert_ne!(security(&data), [0; 8]);
        }
        let warning = super::signed_warning(std::path::Path::new("signed.dll"));
        assert!(warning.contains("signed.dll was Authenticode-signed"));
        assert!(warning.contains("signature would be invalid"));
    }
}
