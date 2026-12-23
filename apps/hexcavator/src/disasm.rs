//! `hexcavator disasm`: a function's instructions, of any format; two
//! functions' compared; and where a function is defined.

use std::path::{Path, PathBuf};

use turbonop_image::{AnyImage, ImageView as _};
use turbonop_mmap::Mmap;

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
A function's disassembly (PE images with their PDBs, ELF and Mach-O: x86,
x86-64, ARM32, ARM64, RISC-V; WebAssembly; .NET's CIL), its name as the debug
information, symbol table, or name section has it, or shorter if just one
answers to it. Labels are Bloaty's (0:, >0 ahead, <0 behind), unless by
block.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::flag(
        &["blocks"],
        "by basic block, each set apart and labeled L1, L2, ... on the line before it",
    ),
    options::value(
        &["compare"],
        "<function>",
        "its code compared with another function's, line by line, without \
         addresses: what tells two instances of a template apart, and how alike they are",
    ),
    options::flag(
        &["definition"],
        "where it is defined instead: the source file and line",
    ),
    options::flag(
        &["json"],
        "as JSON: the instructions (bytes, text, label, how control leaves each, its target), the \
         basic blocks and the edges between them, each instruction's source file and line, and the function's \
         variables",
    ),
];

struct Options {
    image: PathBuf,
    pdb: Option<PathBuf>,
    json: bool,
}

pub(crate) fn run(args: &Arguments, slice: turbonop_macho::SliceChoice) -> Outcome {
    let (image, function) = args.image_with("function")?;
    let o = Options {
        image,
        pdb: args.path("debug"),
        json: args.has("json"),
    };
    let text = if args.has("definition") {
        definition(&o, function, slice)?
    } else if let Some(other) = args.value("compare") {
        compare_functions(&o, function, other, slice)?
    } else {
        let style = if o.json {
            Style::Json
        } else if args.has("blocks") {
            Style::Blocks
        } else {
            Style::Bloaty
        };
        disassemble(&o.image, function, o.pdb.as_deref(), style, slice)?
    };
    say_if_inferred(&o, slice);
    Ok(crate::out::print(text.as_bytes()))
}

/// Says so if the image's functions are what it shows without debug
/// information. (A managed one's metadata names its own.)
fn say_if_inferred(o: &Options, slice: turbonop_macho::SliceChoice) {
    if !Mmap::open(&o.image).is_ok_and(|d| turbonop_size::clr::is_managed(&d)) {
        // (What can't be opened as a program, an archive, was read without.)
        let _ = crate::commands::open_or_infer(&o.image, o.pdb.as_deref(), slice);
    }
}

/// How [`disassemble`] writes a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Style {
    /// bloaty's listing.
    Bloaty,
    /// By basic block (`--blocks`).
    Blocks,
    /// As JSON.
    Json,
}

/// `--definition`: where a function is defined: DWARF's declaration of it
/// (`DW_AT_decl_file`, `DW_AT_decl_line`), else the line tables' row its
/// code starts at (a PDB's: its signature's line). A function found by its
/// name as the
/// symbols give it, or without its parameters if just one has it; else, in
/// an ELF or Mach-O image, as [`disassemble`] finds it).
fn definition(
    options: &Options,
    name: &str,
    slice: turbonop_macho::SliceChoice,
) -> Result<String, String> {
    let path = &options.image;
    let opened = turbonop_program::Opened::open_with(path, options.pdb.as_deref(), slice)?;
    let program = opened.program()?;
    let syms = program.symbols()?;
    let live = || {
        syms.iter()
            .filter(|s| !s.folded && s.size.vm.max(s.size.file) > 0)
    };
    let extent = |s: &turbonop_size::symbols::Symbol| (s.addr, s.size.vm.max(s.size.file));
    let mut addr = live().find(|s| s.name == name).map(extent);
    if addr.is_none() {
        let bare = |n: &str| n.split('(').next().unwrap_or(n).trim().to_string();
        let mut found = live().filter(|s| bare(&s.name) == name);
        if let (Some(one), None) = (found.next(), found.next()) {
            addr = Some(extent(one));
        }
    }
    if addr.is_none() {
        let data = Mmap::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let f = if turbonop_size::macho::is_macho_input(&data) {
            turbonop_size::macho::function(&data, name).ok()
        } else if turbonop_size::elf::is_elf_input(&data) {
            turbonop_size::elf::function(&data, name).ok()
        } else {
            None
        };
        addr = f.map(|f| (f.address, f.code.len() as u64));
    }
    let (addr, _) = addr.ok_or_else(|| format!("no function '{name}'"))?;
    let files = [path.as_path()];
    let lines = turbonop_program::cache::remember(&files, slice, "source lines", || {
        program.debug.source_lines()
    })
    .map_err(|e| e.to_string())?;
    let i = lines.spans.partition_point(|s| s.addr <= addr);
    let span = i
        .checked_sub(1)
        .map(|j| &lines.spans[j])
        .filter(|s| addr < s.addr.saturating_add(s.size.max(1)))
        .ok_or_else(|| format!("{name}: the line tables don't cover its code"))?;
    let mut file = lines
        .files
        .get(span.file as usize)
        .cloned()
        .unwrap_or_default();
    let mut line = span.line;
    // DWARF: the function's own declaration (an optimized function's first
    // row may be its body's), its DIE the symbol's reference.
    if matches!(program.debug, turbonop_debuginfo::DebugInfo::Dwarf(_))
        && let Ok(all) = program.debug.symbols()
    {
        let decl = all
            .iter()
            .find(|s| {
                s.addr == addr
                    && s.kind == turbonop_debuginfo::SymbolKind::Function
                    && s.type_index != 0
            })
            .and_then(|s| {
                program
                    .debug
                    .type_definition(turbonop_debuginfo::TypeRef(s.type_index))
            });
        if let Some((f, l)) = decl {
            file = f;
            line = l;
        }
    }
    Ok(if options.json {
        let mut s = serde_json::to_string_pretty(
            &serde_json::json!({ "name": name, "file": file, "line": line }),
        )
        .unwrap_or_default();
        s.push('\n');
        s
    } else {
        format!("{file}:{line}\n")
    })
}

/// `--compare`: the two functions' code, line by line,
/// without their addresses: what is the same and what differs, and the
/// share of lines alike.
fn compare_functions(
    options: &Options,
    a: &str,
    b: &str,
    slice: turbonop_macho::SliceChoice,
) -> Result<String, String> {
    let pdb = options.pdb.as_deref();
    let (one, two) = (
        disassemble(&options.image, a, pdb, Style::Bloaty, slice)?,
        disassemble(&options.image, b, pdb, Style::Bloaty, slice)?,
    );
    // The name (the listing's first line), and the instructions without
    // their addresses (their labels kept: branches name them, not
    // addresses).
    let split = |text: &str| -> (String, Vec<String>) {
        let mut lines = text.lines();
        let name = lines.next().unwrap_or("").trim_end_matches(':').to_string();
        let body = lines
            .map(|l| {
                let t = l.trim_start();
                match t.split_once(' ') {
                    Some((addr, rest))
                        if addr.len() >= 4 && addr.bytes().all(|c| c.is_ascii_hexdigit()) =>
                    {
                        rest.trim_start_matches(' ').to_string()
                    }
                    _ => t.to_string(),
                }
            })
            .collect();
        (name, body)
    };
    let ((name_a, lines_a), (name_b, lines_b)) = (split(&one), split(&two));
    let ra: Vec<&str> = lines_a.iter().map(String::as_str).collect();
    let rb: Vec<&str> = lines_b.iter().map(String::as_str).collect();
    let d = turbonop_size::linediff::diff(&ra, &rb);
    let similarity = turbonop_size::linediff::similarity(&d);
    use turbonop_size::linediff::Line;
    if options.json {
        let lines: Vec<serde_json::Value> = d
            .iter()
            .map(|l| match l {
                Line::Same(t) => serde_json::json!([" ", t]),
                Line::Removed(t) => serde_json::json!(["-", t]),
                Line::Added(t) => serde_json::json!(["+", t]),
            })
            .collect();
        let mut s = serde_json::to_string_pretty(&serde_json::json!({
            "a": name_a,
            "b": name_b,
            "a_lines": ra.len(),
            "b_lines": rb.len(),
            // Three decimals are all that mean anything.
            "similarity": (similarity * 1000.0).round() / 1000.0,
            "lines": lines,
        }))
        .unwrap_or_default();
        s.push('\n');
        return Ok(s);
    }
    let mut out = format!(
        "- {name_a} ({} instructions)\n+ {name_b} ({} instructions)\n{:.0}% of their lines alike\n\n",
        ra.len(),
        rb.len(),
        similarity * 100.0
    );
    for l in &d {
        let (mark, t) = match l {
            Line::Same(t) => (' ', t),
            Line::Removed(t) => ('-', t),
            Line::Added(t) => ('+', t),
        };
        out.push(mark);
        out.push(' ');
        out.push_str(t);
        out.push('\n');
    }
    Ok(out)
}

/// A function's listing, by its name as [`listing_of`] finds it; else as
/// the debug information has it (an ELF symbol table's `total(Order
/// const&)` is DWARF's `total(const Order&)`).
fn disassemble(
    path: &Path,
    function: &str,
    pdb: Option<&Path>,
    style: Style,
    slice: turbonop_macho::SliceChoice,
) -> Result<String, String> {
    let why = match listing_of(path, function, pdb, style, slice) {
        Ok(text) => return Ok(text),
        Err(why) => why,
    };
    let raw = || -> Option<String> {
        let opened = turbonop_program::Opened::open_with(path, pdb, slice).ok()?;
        let program = opened.program().ok()?;
        let found = turbonop_explore::about::find(program.symbols().ok()?, function).ok()?;
        turbonop_explore::symbol_diff::raw_name(&program.image, found.first()?.addr)
    };
    match raw() {
        Some(raw) => listing_of(path, &raw, pdb, style, slice).map_err(|_| why),
        None => Err(why),
    }
}

fn listing_of(
    path: &Path,
    function: &str,
    pdb: Option<&Path>,
    style: Style,
    slice: turbonop_macho::SliceChoice,
) -> Result<String, String> {
    let data = Mmap::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if turbonop_size::wasm::is_wasm_input(&data) {
        let text = turbonop_size::wasm::listing(&data, function)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        // (A module's code is structured already: no blocks to find.)
        return Ok(if style == Style::Json {
            let name = text
                .lines()
                .next()
                .unwrap_or(function)
                .trim_end_matches(':');
            let mut s = serde_json::to_string_pretty(&serde_json::json!({
                "name": name,
                "isa": "wasm",
                "text": text,
            }))
            .unwrap_or_default();
            s.push('\n');
            s
        } else {
            text
        });
    }
    if turbonop_size::clr::is_managed(&data) {
        let text = turbonop_size::clr::listing(&data, function)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        return Ok(if style == Style::Json {
            let name = text
                .lines()
                .next()
                .unwrap_or(function)
                .trim_end_matches(':');
            let mut s = serde_json::to_string_pretty(&serde_json::json!({
                "name": name,
                "isa": "cil",
                "text": text,
            }))
            .unwrap_or_default();
            s.push('\n');
            s
        } else {
            text
        });
    }
    if data.starts_with(b"MZ") {
        return pe_listing(path, &data, function, pdb, style, slice);
    }
    let f = if turbonop_size::macho::is_macho_input(&data) {
        turbonop_size::macho::function(&data, function)
    } else if turbonop_size::elf::is_elf_input(&data) {
        turbonop_size::elf::function(&data, function)
    } else {
        Err("disasm reads PE images, ELF and Mach-O files, and WebAssembly modules".into())
    }
    .map_err(|e| format!("{}: {e}", path.display()))?;
    if style == Style::Json {
        // With its source lines and variables, as a PE image's, if its
        // debug information is found.
        if let Ok(opened) = turbonop_program::Opened::open_with(path, pdb, slice)
            && let Ok(program) = opened.program()
        {
            let compiland = program.symbols().ok().and_then(|syms| {
                syms.iter()
                    .find(|s| s.addr == f.address && !s.folded)
                    .and_then(|s| s.compiland)
            });
            return with_debug(&program, &f, compiland);
        }
    }
    Ok(render(&f, style, None))
}

/// A function's listing as JSON, with each instruction's source line and
/// the function's parameters and locals (where each lives), from the
/// program's debug information.
fn with_debug(
    program: &turbonop_program::Program<'_>,
    f: &turbonop_size::disasm::Function<'_>,
    compiland: Option<u32>,
) -> Result<String, String> {
    let base = program.image.image_base();
    let lines = program
        .debug
        .source_lines()
        .map_err(|e| format!("{}: {e}", program.debug_path.display()))?;
    let source = |address: u64| -> Option<(String, u32)> {
        let rva = address.checked_sub(base)?;
        let i = lines
            .spans
            .partition_point(|s| s.addr <= rva)
            .checked_sub(1)?;
        let span = &lines.spans[i];
        if rva - span.addr >= span.size.max(1) {
            return None;
        }
        Some((lines.files.get(span.file as usize)?.clone(), span.line))
    };
    let text = render(f, Style::Json, Some(&source));
    let mut json: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let at = f.address.wrapping_sub(base);
    json["variables"] = variables_json(&program.variables(compiland, at, f.isa));
    let mut s = serde_json::to_string_pretty(&json).unwrap_or_default();
    s.push('\n');
    Ok(s)
}

/// A function's listing, in `style`, with its lines' sources if known.
fn render(
    f: &turbonop_size::disasm::Function<'_>,
    style: Style,
    sources: Option<&dyn Fn(u64) -> Option<(String, u32)>>,
) -> String {
    use std::fmt::Write as _;
    use turbonop_size::disasm::{self, Arch, Edge, Flow, Labels};
    let labels = if style == Style::Bloaty {
        Labels::Bloaty
    } else {
        Labels::Blocks
    };
    let l = disasm::decode(f, labels);
    match style {
        Style::Bloaty => disasm::text(&l),
        Style::Blocks => {
            let mut out = String::new();
            let _ = writeln!(out, "{}:", l.name);
            for b in &l.blocks {
                out.push('\n');
                let first = &l.lines[b.first];
                if let Some(n) = first.label {
                    let _ = writeln!(out, "{}:", l.label_name(n));
                }
                for line in &l.lines[b.first..b.first + b.count] {
                    let _ = writeln!(out, " {:>16x}    {}", line.address, line.text);
                }
            }
            if let Some((at, bytes)) = &l.rest {
                let bytes: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
                let _ = writeln!(
                    out,
                    "\n {at:>16x}    (not instructions) {}",
                    bytes.join(" ")
                );
            }
            out
        }
        Style::Json => {
            use serde_json::{Value, json};
            let hex = |a: u64| format!("{a:#x}");
            let bytes = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
            // The source files, each once.
            let mut files: Vec<String> = Vec::new();
            let mut file_index: std::collections::HashMap<String, usize> =
                std::collections::HashMap::new();
            let mut lines = Vec::with_capacity(l.lines.len());
            for line in &l.lines {
                let mut o = json!({
                    "address": hex(line.address),
                    "bytes": bytes(&line.bytes),
                    "text": line.text,
                    "flow": match line.flow {
                        Flow::Next => "next",
                        Flow::Call => "call",
                        Flow::Jump => "jump",
                        Flow::Branch => "branch",
                        Flow::Return => "return",
                        Flow::Stop => "stop",
                    },
                });
                if let Some(n) = line.label {
                    o["label"] = Value::from(l.label_name(n));
                }
                if let Some(t) = line.target {
                    o["target"] = Value::from(hex(t));
                }
                if let Some((file, number)) = sources.and_then(|s| s(line.address)) {
                    let index = *file_index.entry(file).or_insert_with_key(|f| {
                        files.push(f.clone());
                        files.len() - 1
                    });
                    o["source"] = json!([index, number]);
                }
                lines.push(o);
            }
            let blocks: Vec<Value> = l
                .blocks
                .iter()
                .map(|b| {
                    json!({
                        "label": l.lines[b.first].label.map(|n| l.label_name(n)),
                        "first": b.first,
                        "count": b.count,
                        "successors": b.successors.iter().map(|&(to, edge)| json!({
                            "block": to,
                            "edge": match edge {
                                Edge::Next => "next",
                                Edge::Taken => "taken",
                                Edge::NotTaken => "not-taken",
                                Edge::Jump => "jump",
                            },
                        })).collect::<Vec<_>>(),
                    })
                })
                .collect();
            let mut s = serde_json::to_string_pretty(&json!({
                "name": l.name,
                "isa": match f.isa {
                    Arch::X64 => "x86-64",
                    other => other.name(),
                },
                "address": hex(f.address),
                "size": f.code.len(),
                "files": files,
                "lines": lines,
                "blocks": blocks,
                "rest": l.rest.as_ref().map(|(at, b)| json!({ "address": hex(*at), "bytes": bytes(b) })),
            }))
            .unwrap_or_default();
            s.push('\n');
            s
        }
    }
}

/// `-disassemble` for a PE image: the function from its PDB's symbols (by
/// the name they give it, or that name without its parameters), its code
/// from the image, and every symbol's address for its calls' names.
fn pe_listing(
    path: &Path,
    data: &[u8],
    function: &str,
    pdb: Option<&Path>,
    style: Style,
    slice: turbonop_macho::SliceChoice,
) -> Result<String, String> {
    use turbonop_coff::Machine;
    use turbonop_size::disasm::{Arch, Function};
    use turbonop_size::symbols::SymbolKind;
    let image =
        AnyImage::parse_with(data, slice).map_err(|e| format!("{}: {e}", path.display()))?;
    let file = image
        .pe()
        .ok_or_else(|| format!("{}: not a PE image", path.display()))?;
    let isa = match file.machine() {
        Machine::AMD64 => Arch::X64,
        Machine::I386 | Machine::CHPE_X86 => Arch::X86,
        Machine::ARM64 | Machine::ARM64EC | Machine::ARM64X => Arch::Arm64,
        Machine::ARMNT | Machine::THUMB => Arch::Arm,
        m => {
            return Err(format!(
                "{}: no disassembler for machine {m:#06x}",
                path.display()
            ));
        }
    };
    let opened = turbonop_program::Opened::open_or_infer(path, pdb, slice)?;
    let program = opened.program()?;
    let syms = program.symbols()?;
    // (Without debug information, a name the image gives is a public's.)
    let public = program.debug.is_none();
    let executable = |at: u64| {
        image
            .sections()
            .iter()
            .any(|s| s.contains(at) && s.flags.contains(turbonop_image::SectionFlags::CODE))
    };
    let code = |k: SymbolKind| {
        matches!(
            k,
            SymbolKind::Function
                | SymbolKind::Inferred
                | SymbolKind::PrimaryBlock
                | SymbolKind::SeparatedBlock
                | SymbolKind::Thunk
        )
    };
    let candidates: Vec<&turbonop_size::symbols::Symbol> = syms
        .iter()
        .filter(|s| code(s.kind) || (public && s.kind == SymbolKind::Public && executable(s.addr)))
        .filter(|s| !s.folded && s.size.file > 0)
        .collect();
    // The name as given, else the one that answers to it.
    let target = candidates.iter().find(|s| s.name == function).copied();
    let target = match target {
        Some(t) => t,
        None => {
            let mut alone = turbonop_size::lookup::Lookup::new(function);
            for s in &candidates {
                alone.offer(s.addr, &s.name, || *s);
            }
            alone
                .take()
                .map_err(|e| format!("{}: {}", path.display(), e.describe("function")))?
        }
    };
    let rva = u32::try_from(target.addr).map_err(|_| format!("{}: bad address", path.display()))?;
    let size =
        u32::try_from(target.size.file).map_err(|_| format!("{}: bad size", path.display()))?;
    let bytes = file
        .bytes_at_rva(turbonop_core::Rva(rva), size)
        .map_err(|e| format!("{}: {}: {e}", path.display(), target.name))?;
    let base = image.image_base();
    let mut names: Vec<(u64, String)> = syms
        .iter()
        .filter(|s| !s.folded)
        .map(|s| (base.wrapping_add(s.addr), s.name.clone()))
        .collect();
    names.sort_by_key(|a| a.0);
    names.dedup_by_key(|n| n.0);
    let f = Function {
        name: target.name.clone(),
        isa,
        // (Windows on ARM: Thumb code only.)
        thumb: isa == Arch::Arm,
        data: None,
        address: base.wrapping_add(target.addr),
        code: bytes,
        symbols: names,
        riscv_arch: None,
        big_endian: false,
        mips_flags: 0,
    };
    if style != Style::Json {
        return Ok(render(&f, style, None));
    }
    with_debug(&program, &f, target.compiland)
}

/// A function's parameters and locals as JSON: each one's name, type,
/// size, fields and its pointee's fields, and where it lives over which
/// addresses.
fn variables_json(vars: &[turbonop_program::variables::Variable]) -> serde_json::Value {
    use serde_json::{Value, json};
    use turbonop_program::variables::Where;
    let fields = |f: &[turbonop_debuginfo::layout::FlatField]| {
        f.iter()
            .map(|f| json!({ "name": f.name, "offset": f.offset, "size": f.size }))
            .collect::<Vec<_>>()
    };
    let hex = |a: u64| format!("{a:#x}");
    Value::Array(
        vars.iter()
            .map(|v| {
                let ranges: Vec<Value> = v
                    .locations
                    .iter()
                    .filter_map(|l| {
                        let mut o = json!({
                            "start": hex(l.start),
                            "end": hex(l.end),
                            "gaps": l.gaps.iter().map(|&(at, n)| json!([hex(at), n])).collect::<Vec<_>>(),
                        });
                        match &l.place {
                            Where::Register(r) => o["register"] = Value::from(r.as_str()),
                            Where::Memory { base, offset } => {
                                o["base"] = Value::from(base.as_str());
                                o["offset"] = Value::from(*offset);
                            }
                            Where::Field { register, field } => {
                                o["register"] = Value::from(register.as_str());
                                o["field"] = Value::from(*field);
                            }
                            _ => return None,
                        }
                        Some(o)
                    })
                    .collect();
                json!({
                    "name": v.name,
                    "type": v.type_name,
                    "size": v.size,
                    "param": v.param,
                    "inlined": v.inlined,
                    "fields": fields(&v.fields),
                    "pointee": fields(&v.pointee),
                    "ranges": ranges,
                })
            })
            .collect(),
    )
}
