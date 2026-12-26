//! The fuzzer's targets: each takes an input's bytes and runs everything
//! that reads that kind of input. File formats run every `hexcavator` command
//! that reads them (in-process, on a scratch file); the rest (demanglers,
//! decoders, text formats) are called directly.
//!
//! A target must return for every input: a panic, a hang, a stack
//! overflow, or a runaway allocation is a finding (see `main.rs`).

#![warn(missing_docs)]

use std::path::{Path, PathBuf};
use turbonop_image::ImageView;

mod android;
pub mod link;

mod models;

pub mod requests;

/// One target: what it reads, where its seeds come from, and how to run
/// an input.
pub struct Target {
    /// Its name (`pe`, `pdb`, `demangle`, ...).
    pub name: &'static str,
    /// What it reads, in a phrase.
    pub about: &'static str,
    /// Which of the corpus's files seed it.
    pub seeds: fn(&Path, &[u8]) -> bool,
    /// Runs an input.
    pub run: fn(&[u8], &Scratch),
}

/// Where file targets write their input.
pub struct Scratch {
    /// The directory.
    pub dir: PathBuf,
}

impl Scratch {
    /// Writes `data` as the scratch file named `name`, and its path.
    fn file(&self, name: &str, data: &[u8]) -> String {
        let path = self.dir.join(name);
        std::fs::write(&path, data).expect("writing the scratch file");
        path.to_string_lossy().into_owned()
    }
}

/// Runs `hexcavator` with `args`, as the command line would (its output goes
/// to the child's standard output, which the supervisor discards), but
/// freeing what it is done with: a command left for the exit would keep
/// the scratch file mapped, and the next input couldn't be written to it.
/// (A command line that it refuses, a command renamed, say, would run
/// nothing: that is a finding too, of the target's own.)
fn hexcavator(args: &[&str]) {
    let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let code = hexcavator::run_in_process(&args);
    assert_ne!(
        code,
        std::process::ExitCode::from(2),
        "not a command line hexcavator takes: {args:?}"
    );
}

fn starts(data: &[u8], magic: &[u8]) -> bool {
    data.starts_with(magic)
}

fn is_pe(_: &Path, d: &[u8]) -> bool {
    starts(d, b"MZ")
}
fn is_coff_object(p: &Path, d: &[u8]) -> bool {
    p.extension().is_some_and(|e| e == "obj") && !starts(d, b"MZ")
}
fn is_ltcg(_: &Path, d: &[u8]) -> bool {
    turbonop_coff_object::ltcg::LtcgObject::is_ltcg(d)
}
fn is_archive(_: &Path, d: &[u8]) -> bool {
    starts(d, b"!<arch>\n") || starts(d, b"!<thin>\n")
}
fn is_elf(_: &Path, d: &[u8]) -> bool {
    starts(d, b"\x7fELF")
}
fn is_macho(_: &Path, d: &[u8]) -> bool {
    [
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xfe\xed\xfa\xce",
        b"\xca\xfe\xba\xbe",
    ]
    .iter()
    .any(|m| starts(d, *m))
}
fn is_minidump(_: &Path, d: &[u8]) -> bool {
    starts(d, b"MDMP")
}
fn is_core(_: &Path, d: &[u8]) -> bool {
    // ET_CORE, either byte order.
    starts(d, b"\x7fELF") && (d.get(16..18) == Some(&[4, 0]) || d.get(16..18) == Some(&[0, 4]))
}
fn is_clr(_: &Path, d: &[u8]) -> bool {
    // Managed PE images (a CLI header), portable PDBs, applications in one
    // file, and programs compiled ahead of time.
    starts(d, b"BSJB")
        || turbonop_image::AnyImage::parse(d)
            .is_ok_and(|image| turbonop_native_aot::NativeAot::find(&image).is_some())
        || bundle_of(d).is_some()
        || (starts(d, b"MZ")
            && turbonop_pe_image::ImageFile::parse(d).is_ok_and(|pe| pe.clr().is_some()))
}
/// The .NET application in the file of its host that `d` is.
fn bundle_of(d: &[u8]) -> Option<turbonop_clr::bundle::Bundle> {
    let everywhere = 0..d.len() as u64;
    turbonop_clr::bundle::find(d, Some(everywhere))
}
fn is_dex(_: &Path, d: &[u8]) -> bool {
    turbonop_dex::header::is_dex(d)
}
fn is_java(_: &Path, d: &[u8]) -> bool {
    turbonop_java::is_class(d)
}
fn is_zip(_: &Path, d: &[u8]) -> bool {
    turbonop_zip::is_zip(d)
}
fn is_wasm(_: &Path, d: &[u8]) -> bool {
    starts(d, b"\0asm")
}
fn is_bitcode(p: &Path, d: &[u8]) -> bool {
    turbonop_llvm_bitcode::is_bitcode(d)
        || starts(d, b"DIAG")
        || starts(d, b"RMRK")
        // Objects and archives with bitcode in them.
        || (p.components().any(|c| c.as_os_str() == "llvm-bitcode") && !turbonop_llvm_bitcode_embedded::find(d).is_empty())
}
fn is_legacy(_: &Path, d: &[u8]) -> bool {
    turbonop_mz::MzFile::parse(d)
        .ok()
        .and_then(|m| m.new_header())
        .is_some_and(|h| h.kind != turbonop_mz::NewHeaderKind::Pe)
}
fn is_split_dwarf(p: &Path, d: &[u8]) -> bool {
    is_elf(p, d) && p.extension().is_some_and(|e| e == "dwo" || e == "dwp")
}
fn is_pdb(_: &Path, d: &[u8]) -> bool {
    starts(d, b"Microsoft C/C++ MSF 7.00")
}
fn is_text(p: &Path, _: &[u8]) -> bool {
    p.extension()
        .is_some_and(|e| e == "txt" || e == "map" || e == "log")
}
fn is_code(_: &Path, d: &[u8]) -> bool {
    // Any binary: its bytes are a stream of instructions as good as any.
    !d.is_empty() && d.len() < (8 << 20)
}
fn is_etl(p: &Path, _: &[u8]) -> bool {
    p.extension().is_some_and(|e| e == "etl")
}
fn is_hxtrace(p: &Path, _: &[u8]) -> bool {
    p.extension().is_some_and(|e| e == "hxtrace")
}
fn is_xml(p: &Path, _: &[u8]) -> bool {
    p.extension().is_some_and(|e| e == "xml")
}
fn is_object(p: &Path, d: &[u8]) -> bool {
    is_coff_object(p, d) || is_elf(p, d) || is_macho(p, d) || is_archive(p, d) || is_bitcode(p, d)
}
fn is_image(p: &Path, d: &[u8]) -> bool {
    is_pe(p, d) || is_elf(p, d) || is_macho(p, d) || is_wasm(p, d)
}
fn is_pe_or_coff(p: &Path, d: &[u8]) -> bool {
    is_pe(p, d) || is_coff_object(p, d)
}
fn is_coff_or_archive(p: &Path, d: &[u8]) -> bool {
    is_coff_object(p, d) || is_archive(p, d)
}
fn is_elf_or_archive(p: &Path, d: &[u8]) -> bool {
    is_elf(p, d) || is_archive(p, d)
}
fn is_macho_or_archive(p: &Path, d: &[u8]) -> bool {
    is_macho(p, d) || is_archive(p, d)
}
fn is_archive_or_text(p: &Path, d: &[u8]) -> bool {
    is_archive(p, d) || is_text(p, d)
}
fn is_def(p: &Path, _: &[u8]) -> bool {
    p.extension().is_some_and(|e| e == "def")
}
/// (The target's own inputs, not a file format's.)
fn is_never(_: &Path, _: &[u8]) -> bool {
    false
}
fn is_any(_: &Path, _: &[u8]) -> bool {
    true
}
fn is_saved_graph(p: &Path, d: &[u8]) -> bool {
    p.extension().is_some_and(|e| e == "json")
        && starts(d, b"{\"schemaVersion\":1,\"graphVersion\"")
}
fn is_search_order(p: &Path, _: &[u8]) -> bool {
    p.file_name().is_some_and(|n| n == "search-order.txt")
}

/// A graph of dependencies saved (JSON): read, shown each way, and compared
/// with itself. (One that is no graph's is an error, not a file to look for
/// libraries of: it starts as JSON does.)
fn saved_graph(data: &[u8], s: &Scratch) {
    if !data.trim_ascii_start().starts_with(b"{") {
        return;
    }
    let f = s.file("input-graph.json", data);
    hexcavator(&["deps", "-imports", &f]);
    hexcavator(&["deps", "-modules", &f]);
    hexcavator(&["deps", "-json", &f]);
    hexcavator(&["deps", "-csv", &f]);
    hexcavator(&["deps", "-csv", "-imports", &f]);
    hexcavator(&["deps", &f, "--", &f]);
}

fn is_dotnet_configuration(p: &Path, _: &[u8]) -> bool {
    p.file_name().is_some_and(|n| {
        let name = n.to_string_lossy();
        name.ends_with(".deps.json") || name.ends_with(".runtimeconfig.json")
    }) || p.extension().is_some_and(|e| e == "config")
}

/// What stands beside a .NET program: as its `.runtimeconfig.json`, its
/// `.deps.json`, and .NET Framework's configuration file.
fn dotnet_configuration(data: &[u8], s: &Scratch) {
    const CORE: &[u8] = include_bytes!("../../../testdata/deps/dotnet/app.dll");
    const FRAMEWORK: &[u8] = include_bytes!("../../../testdata/deps/dotnet/signed.exe");
    let core = s.file("app.dll", CORE);
    let framework = s.file("signed.exe", FRAMEWORK);
    // (No system but this directory.)
    let root = s.dir.to_string_lossy().into_owned();
    let given = ["deps", "--json", "--sysroot", &root, "--dotnet-root", &root];
    for name in ["app.runtimeconfig.json", "app.deps.json"] {
        let file = s.file(name, data);
        hexcavator(&[&given[..], &[&core]].concat());
        // (The second alone, too: a program without a configuration.)
        std::fs::remove_file(file).ok();
    }
    s.file("signed.exe.config", data);
    hexcavator(&[&given[..], &[&framework]].concat());
}

/// A search order's text: what is one is written and read again the same.
fn search_order(data: &[u8], _: &Scratch) {
    use turbonop_deps::order::Order;
    let text = String::from_utf8_lossy(data);
    if let Ok(order) = Order::parse(&text, Path::new("")) {
        let lines = order.lines();
        let again = Order::parse(&lines.join("\n"), Path::new(""));
        assert_eq!(again.map(|o| o.lines()), Ok(lines));
    }
}

fn is_der(p: &Path, d: &[u8]) -> bool {
    starts(d, &[0x30, 0x82])
        && p.extension()
            .is_some_and(|e| e == "cer" || e == "der" || e == "p7b")
}

/// DER from a signature: as a certificate, a CMS SignedData (and its
/// signers' checks), and a code requirement.
fn der(data: &[u8], _: &Scratch) {
    use turbonop_signature::{cms, verify, x509};
    if let Ok(c) = x509::Certificate::from_der(data) {
        let _ = verify::CertInfo::of(&c);
        let _ = (
            c.extended_key_usage(),
            c.key_usage(),
            c.is_ca(),
            c.subject_key_id(),
            c.authority_key_id(),
        );
    }
    if let Ok(sd) = cms::SignedData::from_der(data) {
        let content = sd.content.as_ref().map(|c| c.digested().into_owned());
        let roots = turbonop_signature::Roots::default();
        for s in &sd.signers {
            let mut signer = verify::signer(&sd, s, content.as_deref(), &roots);
            let stamps = verify::timestamps(&sd, s, &roots);
            let (at, what) = verify::judged_at(&stamps);
            verify::finish(
                &mut signer,
                at,
                what,
                turbonop_signature::oid::EKU_CODE_SIGNING,
            );
        }
        if let Some(c) = &sd.content {
            let _ = cms::IndirectData::parse(c.tlv);
            let _ = cms::TstInfo::parse(&c.digested());
        }
    }
    let _ = turbonop_signature::requirement::decode(data);
    let _ = turbonop_signature::requirement::decode_set(data);
}

const SIZE_SOURCES: &str = "sections,segments,symbols,rawsymbols,fullsymbols,compileunits,armembers,inputfiles,inlines,archs";

/// The format-independent view: everything it reads.
fn image(data: &[u8]) {
    let Ok(image) = turbonop_image::AnyImage::parse(data) else {
        return;
    };
    let _ = (
        image.arch(),
        image.kind(),
        image.hybrid(),
        image.debug_ids(),
        image.symbols(),
        image.extent(),
    );
    for s in image.sections() {
        // Its start, its whole extent, and one past it.
        let _ = image.bytes_at(s.address, s.vm_size.min(1 << 20));
        let _ = image.bytes_at(s.address.saturating_add(s.vm_size), 1);
    }
}

fn pe(data: &[u8], s: &Scratch) {
    image(data);
    let f = s.file("input-pe.bin", data);
    hexcavator(&["dump", "/all", "/nopdb", &f]);
    hexcavator(&["dump", "--json", &f]);
    hexcavator(&["size", "-d", "sections,segments", "-n", "0", &f]);
    hexcavator(&["info", &f]);
    hexcavator(&["batch", &f]);
    hexcavator(&["security", "-json", &f]);
    hexcavator(&["resources", "-all", &f]);
    hexcavator(&["resources", "-all", "-json", &f]);
    hexcavator(&["signature", "-json", &f]);
    hexcavator(&["signature", &f]);
    hexcavator(&["deps", "-json", "-imports", &f]);
    hexcavator(&[
        "symbolize",
        &f,
        "0x1000",
        "0x140001000",
        &format!("{}+0x10", "input-pe"),
    ]);
}

fn coff(data: &[u8], s: &Scratch) {
    image(data);
    // (Its CodeView, as the PDB a linker would write of it.)
    if let Some(pdb) = turbonop_debuginfo::coff_object::pdb_of(data) {
        debug_info(&pdb);
    }
    let f = s.file("input-coff.bin", data);
    hexcavator(&["dump", "/all", &f]);
    hexcavator(&["dump", "--json", &f]);
    hexcavator(&["size", "-d", "sections,symbols,armembers", "-n", "0", &f]);
    hexcavator(&["symbols", &f, "kind!=public"]);
}

fn ltcg(data: &[u8], s: &Scratch) {
    if let Ok(o) = turbonop_coff_object::ltcg::LtcgObject::parse(data) {
        let _ = o.backend_args();
        let _ = o.compiler();
        let _ = o.globals();
        let _ = o.types();
    }
    let f = s.file("input-ltcg.bin", data);
    hexcavator(&["dump", "ltcg", "-all", &f]);
    hexcavator(&["dump", "/all", &f]);
    hexcavator(&["dump", "--json", &f]);
    hexcavator(&["info", &f]);
}

fn archive(data: &[u8], s: &Scratch) {
    let f = s.file("input-archive.bin", data);
    hexcavator(&["dump", "/all", &f]);
    hexcavator(&["dump", "--json", &f]);
    hexcavator(&["size", "-d", "armembers,sections,symbols", "-n", "0", &f]);
    // (As one an image's libraries may have come from.)
    let program = s.file("archives-program", ARCHIVES_PROGRAM);
    hexcavator(&["size", "-d", "libraries", "--archive", &f, &program]);
}

/// An image and a library in it, of testdata/archives: one of them
/// stands still while the other is an input.
const ARCHIVES_PROGRAM: &[u8] = include_bytes!("../../../testdata/archives/elf-x64/program");
const ARCHIVES_LIBRARY: &[u8] = include_bytes!("../../../testdata/archives/elf-x64/libwords.a");

fn unix(name: &str, data: &[u8], s: &Scratch) {
    image(data);
    debug_info(data);
    let f = s.file(name, data);
    hexcavator(&["size", "-d", SIZE_SOURCES, "-n", "0", &f]);
    hexcavator(&["size", "-d", "symbols", "-n", "0", "-csv", &f]);
    for bitcode in [".llvmbc", "__LLVM,__bitcode", "arm64"] {
        hexcavator(&["info", &format!("{f}!/{bitcode}")]);
    }
    let library = s.file("archives-library.a", ARCHIVES_LIBRARY);
    hexcavator(&["size", "-d", "libraries", "--archive", &library, &f]);
    hexcavator(&["info", &f]);
    hexcavator(&["info", "-json", &f]);
    hexcavator(&["security", "-audit", &f]);
    hexcavator(&["dump", "-all", &f]);
    hexcavator(&["dump", "--json", &f]);
    hexcavator(&["security", "-json", &f]);
    hexcavator(&["signature", "-json", &f]);
    hexcavator(&["dump", "dwarf", "-all", &f]);
    hexcavator(&["dump", "dwarf", "-lookup", "0x1000", &f]);
    hexcavator(&["dump", "dwarf", "-find", "main", &f]);
    hexcavator(&["deps", "-json", &f]);
    hexcavator(&[
        "symbolize",
        "-json",
        &f,
        "0x1000",
        "0x401000",
        "0x100000f00",
        "0x10",
    ]);
    hexcavator(&["init", "-json", &f]);
    hexcavator(&["init", "-depth", "8", &f]);
    hexcavator(&["resources", "-all", &f]);
    hexcavator(&["resources", "-all", "-json", &f]);
    // Each function's code, by the names its symbols give.
    for name in ["main", "compute", "jumps", "_main", "add", "square"] {
        hexcavator(&["disasm", &f, name]);
        hexcavator(&["disasm", "-json", &f, name]);
    }
}

/// An image with DWARF of its own: what the analyses need of an input that
/// is one file.
fn is_self_described(p: &Path, d: &[u8]) -> bool {
    (is_elf(p, d) || is_macho(p, d) || is_wasm(p, d))
        && turbonop_debuginfo::DebugInfo::parse(d).is_ok()
}

/// Rules for `hexcavator budget`: of a size, and of growth.
const BUDGET: &[u8] = br#"{"rules": [
    {"source": "compileunits", "sum": true, "maxVm": "1 KiB"},
    {"source": "symbols", "maxFileGrowth": 0}
]}"#;

/// The commands that analyze a whole program: the image at `f`, with the
/// debug information `debug` gives (`-debug` and a path; or nothing, for
/// its own).
fn analyses(f: &str, debug: &[&str], s: &Scratch) {
    let run = |command: &str, options: &[&str], after: &[&str]| {
        let mut args = vec![command];
        args.extend(debug);
        args.extend(options);
        args.push(f);
        args.extend(after);
        hexcavator(&args);
    };
    for json in [&[][..], &["-json"]] {
        run("recommend", json, &[]);
        run("relocations", json, &[]);
        run("vtables", json, &[]);
        run("futures", json, &[]);
        run("generics", json, &[]);
        run("panics", json, &[]);
        run("annotations", json, &[]);
        run("inlines", json, &[]);
        run("sourcefiles", json, &[]);
        run("refs", json, &[]);
        run("symbols", json, &[]);
        run("at", json, &["0x1000"]);
        run("symbols", json, &["kind=function sort by file desc"]);
        run("types", json, &[]);
        run("part", json, &[".text"]);
        run("init", json, &[]);
        run("findings", json, &["--", f]);
    }
    let budget = s.file("budget.json", BUDGET);
    let mut limits = vec!["budget", &budget, f];
    limits.extend(debug);
    limits.extend(["--", f]);
    hexcavator(&limits);
    run("relocations", &["-list"], &[]);
    run("refs", &["-identical"], &[]);
    run("export", &[], &[]);
    run("refs", &["-vtables"], &[]);
    // (Itself for a base: every function is matched.)
    let mut functions = vec!["diff", "-functions", "-json", f, f];
    functions.extend(debug);
    hexcavator(&functions);
    // (Its own names, as they come: the symbols of a small program.)
    for name in ["main", "_main", "DllMain", "compute", "add", "square"] {
        run("about", &[], &[name]);
        let mut compared = vec!["about"];
        compared.extend(debug);
        compared.extend([f, name, "--", f]);
        hexcavator(&compared);
        run("data", &[], &[name]);
        run("why", &[], &[name]);
        run("refs", &[], &[name]);
    }
}

/// An ELF, Mach-O, or WebAssembly image, and its DWARF: every analysis.
fn program(data: &[u8], s: &Scratch) {
    let f = s.file("input-program.bin", data);
    analyses(&f, &[], s);
    hexcavator(&["diff", &f, &f]);
}

/// The program [`pe_program`] and [`pdb_program`] damage a file of: a
/// small one of SizeBench's tests.
const PE_PROGRAM: (&[u8], &[u8]) = (
    include_bytes!("../../../testdata/sizebench/bin/CppTestCases_BasicDiffObjectsBefore.dll"),
    include_bytes!("../../../testdata/sizebench/bin/CppTestCases_BasicDiffObjectsBefore.pdb"),
);

fn is_pe_program(_: &Path, d: &[u8]) -> bool {
    d == PE_PROGRAM.0
}

fn is_pdb_program(_: &Path, d: &[u8]) -> bool {
    d == PE_PROGRAM.1
}

/// A PE image damaged, with its PDB whole: every analysis.
fn pe_program(data: &[u8], s: &Scratch) {
    let f = s.file("input-program.dll", data);
    let whole = s.file("whole-program.dll", PE_PROGRAM.0);
    let pdb = s.file("whole-program.pdb", PE_PROGRAM.1);
    analyses(&f, &["-debug", &pdb], s);
    hexcavator(&["diff", &whole, &f]);
}

/// A PDB damaged, with its image whole: every analysis.
fn pdb_program(data: &[u8], s: &Scratch) {
    let f = s.file("whole-program.dll", PE_PROGRAM.0);
    let pdb = s.file("input-program.pdb", data);
    let whole = s.file("whole-program.pdb", PE_PROGRAM.1);
    analyses(&f, &["-debug", &pdb], s);
    hexcavator(&["diff", &whole, &pdb]);
}

fn is_msdelta(_: &Path, d: &[u8]) -> bool {
    starts(d, turbonop_msdelta::MAGIC) || starts(d, turbonop_msdelta::MANIFEST_MAGIC)
}

fn msdelta(data: &[u8], _: &Scratch) {
    // (Any source will do: what matters is where the copies reach.)
    let source: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    let delta = data
        .strip_prefix(turbonop_msdelta::MANIFEST_MAGIC)
        .unwrap_or(data);
    if let Ok(d) = turbonop_msdelta::Delta::parse(delta) {
        let _ = (d.apply(&source, 1 << 22), d.apply(&[], 1 << 22));
    }
}

fn is_xz(_: &Path, d: &[u8]) -> bool {
    starts(d, b"\xFD7zXZ\0")
}

fn xz(data: &[u8], _: &Scratch) {
    // (A small limit: what matters is that damage is refused cleanly.)
    let _ = turbonop_debuginfo::decompress::xz(data, 1 << 24);
}

fn elf(data: &[u8], s: &Scratch) {
    unix("input-elf.bin", data, s);
}

fn macho(data: &[u8], s: &Scratch) {
    if let Ok(m) = turbonop_macho_image::ImageFile::parse(data) {
        let _ = (m.objc(), m.fixups(), m.exports());
        let _ = (m.function_starts(), m.unwind_info(), m.code_signature());
        let _ = m.debug_map();
    }
    unix("input-macho.bin", data, s);
}

fn wasm(data: &[u8], s: &Scratch) {
    if let Ok(m) = turbonop_wasm::Module::parse(data) {
        let _ = (
            m.imports(),
            m.linking_symbols(),
            m.segment_info(),
            m.relocations(),
        );
    }
    unix("input-wasm.bin", data, s);
}

/// Java class files: the constant pool and every lookup, attributes,
/// signatures and descriptors, bytecode, javap's text; `info`, `dump`.
fn java(data: &[u8], s: &Scratch) {
    java_class(data);
    let f = s.file("input-java.bin", data);
    hexcavator(&["info", &f]);
    hexcavator(&["dump", "/all", &f]);
    hexcavator(&["dump", "--json", &f]);
}

fn java_class(data: &[u8]) {
    use turbonop_java::attributes::AttributeValue;
    use turbonop_java::types::{
        parse_any_signature, parse_field_descriptor, parse_method_descriptor,
    };
    let Ok(cf) = turbonop_java::ClassFile::parse(data) else {
        return;
    };
    let cp = &cf.constant_pool;
    let _ = (
        cf.name(),
        cf.super_name(),
        cf.interface_names(),
        cf.source_file(),
    );
    for i in 0..u16::try_from(cp.count()).unwrap_or(u16::MAX) {
        let _ = (
            cp.utf8(i),
            cp.class_name(i),
            cp.member_ref(i),
            cp.name_and_type(i),
        );
    }
    for m in cf.methods.iter().chain(&cf.fields) {
        if let Ok(d) = m.descriptor(cp) {
            let _ = (parse_method_descriptor(&d), parse_field_descriptor(&d));
        }
        for a in &m.attributes {
            match &a.value {
                AttributeValue::Signature(i) => {
                    if let Ok(s) = cp.utf8(*i) {
                        let _ = parse_any_signature(&s);
                    }
                }
                AttributeValue::Code(c) => {
                    let _ = turbonop_java::bytecode::decode(c.code).count();
                }
                _ => {}
            }
        }
    }
    let _ = turbonop_java::javap::render(&cf, &turbonop_java::javap::Options::default());
}

/// ZIP archives and JARs: every entry's headers, extra fields, data
/// (inflated, CRC checked); a JAR's manifest, layout, and classes; `info`,
/// `dump`.
fn zip(data: &[u8], s: &Scratch) {
    if let Ok(a) = turbonop_zip::Archive::parse(data) {
        for e in a.entries() {
            let _ = (
                e.name(),
                e.comment(),
                e.unix_modified(),
                e.extra_fields().count(),
            );
            let _ = (a.extent(e), a.data_descriptor(e));
        }
        let jar = turbonop_java::Jar::from_archive(a);
        let _ = (jar.releases(), jar.signature_files(), jar.package_sizes());
        let _ = jar.classes_for_release(21);
        jar.par_map_classes(|_, d| {
            if let Ok(d) = d {
                java_class(&d);
            }
        });
    }
    let f = s.file("input-zip.bin", data);
    hexcavator(&["info", &f]);
    hexcavator(&["dump", "/all", &f]);
    hexcavator(&["dump", "--json", &f]);
}

fn bitcode(data: &[u8], s: &Scratch) {
    use turbonop_llvm_bitcode::dump::{DumpOptions, analyze};
    use turbonop_llvm_ir::text::{ModuleText, Style};
    let mut out = Vec::new();
    let _ = analyze(data, &DumpOptions::default(), Some("input"), &mut out);
    let opts = DumpOptions {
        symbolic: false,
        blockinfo: true,
        binary_blobs: true,
        ..DumpOptions::default()
    };
    let _ = analyze(data, &opts, None, &mut out);
    let module = |data: &[u8]| {
        let Ok(bc) = turbonop_llvm_module::Bitcode::parse(data) else {
            return;
        };
        for m in &bc.modules {
            let _ = (m.metadata.compile_units(), m.metadata.subprograms());
            for t in 0..u32::try_from(m.types.len().min(1 << 12)).unwrap_or(0) {
                let _ = (m.types.name(t), m.types.body(t));
            }
            for f in &m.functions {
                let _ = (m.ir_name(f.value), m.attribute_list(f.attributes));
            }
            for b in &m.bodies {
                let _ = (b.subprogram(m), b.callees(), b.metadata(m).files());
                for (n, i) in b.instructions.iter().enumerate() {
                    let _ = (b.operands_of(i), i.ty.map(|t| b.type_name(m, t)));
                    let _ = (turbonop_llvm_ir::flow(b, n), b.successors(n).count());
                }
            }
        }
        let _ = turbonop_llvm_module::layout::regions(&bc);
        for module in 0..bc.modules.len().min(2) {
            for style in [Style::Assembly, Style::Names, Style::Shapes] {
                if let Some(text) = ModuleText::new(&bc, module, style) {
                    text.write("input", &mut |_| ());
                }
            }
        }
        if let Some(st) = bc.files.first().and_then(|f| f.symtab) {
            let _ = (st.symbols(), st.comdats(), st.dependent_libraries());
        }
    };
    module(data);
    if let Ok(info) = turbonop_debuginfo::bitcode_backend::BitcodeInfo::parse(data) {
        let total: u64 = info.contents().parts.iter().map(|p| p.size).sum();
        assert_eq!(total, data.len() as u64);
        let _ = (info.references(), info.has_debug_information());
        if let Ok(debug) = turbonop_debuginfo::DebugInfo::parse(data) {
            let _ = (debug.source_lines(), debug.inline_sites());
        }
    }
    for e in turbonop_llvm_bitcode_embedded::find(data) {
        module(e.data);
    }
    let _ = s;
}

/// .NET metadata: every table, heap, name, signature, method body and its
/// IL, custom attribute, resource, and portable PDB record.
/// What a portable PDB says besides documents and lines.
fn portable_pdb(md: &turbonop_clr::Metadata<'_>) {
    use turbonop_clr::pdb::constants::Constant;
    use turbonop_clr::pdb::custom::{Custom, Value};
    use turbonop_clr::pdb::imports::imports;
    use turbonop_clr::tables::{ImportScopeRow, LocalConstantRow};
    for (_, row) in md.tables().iter::<LocalConstantRow>() {
        // (Of itself, whose types it may name: any will do.)
        if let Ok(c) = Constant::parse(md, Some(md), row.signature) {
            let _ = (c.type_name(Some(md)), c.value.to_string());
        }
    }
    for (_, row) in md.tables().iter::<ImportScopeRow>() {
        for import in md.blob(row.imports).and_then(imports).into_iter().flatten() {
            let _ = import.text(md, Some(md));
        }
    }
    for rid in 1..=md
        .tables()
        .rows(turbonop_clr::TableId::CustomDebugInformation)
    {
        if let Some(custom) = Custom::of_row(md, rid)
            && let Some(kind) = custom.kind
        {
            let _ = Value::parse(kind, custom.blob);
        }
    }
}

/// Unpacks each file of the application in one file that `data` may be.
fn bundled(data: &[u8]) {
    let Some(bundle) = bundle_of(data) else {
        return;
    };
    let _ = (bundle.range(), bundle.find("app.dll").is_some());
    for file in bundle.files.iter().take(16) {
        let _ = file.range();
        if let Some(stored) = file.stored(data)
            && file.compressed.is_some()
        {
            let _ = turbonop_zip::inflate(stored, file.size, file.offset);
        }
    }
}

fn clr(data: &[u8], s: &Scratch) {
    use turbonop_clr::{CliImage, Metadata, TableId, Token, attributes, pdb, signature};
    use turbonop_isa::{Format, Isa};
    bundled(data);
    fn metadata(md: &Metadata<'_>) {
        let enums = attributes::EnumTypes::of(md);
        let _ = (md.strings().iter().count(), md.blobs().iter().count());
        for (_, u) in md.user_strings().iter() {
            let _ = u.to_string_lossy();
        }
        let rows = |t: TableId| md.tables().rows(t);
        for rid in 1..=rows(TableId::TypeRef) {
            let _ = md.type_ref_name(rid);
        }
        for rid in 1..=rows(TableId::TypeDef) {
            let _ = (md.type_def_name(rid), attributes::serialized_name(md, rid));
            let _ = (md.type_fields(rid).count(), md.type_methods(rid).count());
            let _ = (
                md.type_events(rid),
                md.type_properties(rid),
                md.nested_types(rid),
            );
            for g in md.generic_params(Token::new(TableId::TypeDef, rid)) {
                let _ = md.generic_param_constraints(g);
            }
        }
        for (table, n) in md.row_counts() {
            for rid in 1..=n {
                let token = Token::new(table, rid);
                let _ = md.member_name(token);
                let _ = md.type_token_name(token);
                let _ = md.custom_attributes(token);
            }
        }
        for rid in 1..=rows(TableId::MethodDef) {
            let _ = md.method_params(rid).count();
        }
        for rid in 1..=rows(TableId::CustomAttribute) {
            let _ = md.custom_attribute_value(rid, &enums);
        }
        for (_, r) in md.tables().iter::<turbonop_clr::tables::StandAloneSigRow>() {
            if let Ok(b) = md.blob(r.signature) {
                let _ = signature::parse_standalone_sig(b);
            }
        }
        for (_, r) in md.tables().iter::<turbonop_clr::tables::DeclSecurityRow>() {
            if let Ok(b) = md.blob(r.permission_set) {
                let _ = attributes::decode_permission_set(b, &enums);
            }
        }
        for (_, r) in md.tables().iter::<turbonop_clr::tables::FieldMarshalRow>() {
            if let Ok(b) = md.blob(r.native_type) {
                let _ = attributes::decode_marshal(b);
            }
        }
        for rid in 1..=rows(TableId::Document) {
            let _ = pdb::document_row_name(md, rid);
        }
        for rid in 1..=rows(TableId::MethodDebugInformation) {
            let _ = pdb::method_sequence_points(md, rid);
        }
        for rid in 1..=rows(TableId::MethodDef) {
            let _ = (md.state_machine_of(rid), md.state_machine_in(rid));
        }
        portable_pdb(md);
    }
    if starts(data, b"BSJB") {
        if let Ok(md) = Metadata::parse(data) {
            metadata(&md);
        }
        let f = s.file("input-clr.pdb", data);
        hexcavator(&["dump", "dotnet", "--all", &f]);
        hexcavator(&["info", &f]);
        return;
    }
    if let Ok(image) = turbonop_image::AnyImage::parse(data)
        && let Some(program) = turbonop_native_aot::NativeAot::find(&image)
    {
        program.walk();
        let f = s.file("input-aot.bin", data);
        hexcavator(&["info", &f]);
        hexcavator(&["dump", "dotnet", "--all", &f]);
        hexcavator(&["symbols", "--limit", "0", &f]);
        hexcavator(&["size", "--by", "libraries,namespaces", &f]);
        hexcavator(&["refs", &f, "Main"]);
        hexcavator(&["vtables", &f]);
    }
    if let Ok(Some(cli)) = CliImage::parse_bytes(data) {
        metadata(cli.metadata());
        for (_, b) in cli.method_bodies() {
            if let Ok(b) = b {
                let (msil, names) = (
                    turbonop_msil::Msil,
                    turbonop_msil::MetadataNames(cli.metadata()),
                );
                let cx = msil.context(b.code, 0);
                for (offset, i) in turbonop_msil::instructions(b.code).flatten() {
                    let mut text = String::new();
                    let syntax = turbonop_msil::Syntax::Il;
                    msil.format(&cx, &i, u64::from(offset), syntax, &names, &mut text);
                    let mut targets = 0;
                    msil.table_targets(&cx, &i, u64::from(offset), &mut |_| targets += 1);
                    let _ = (msil.flow(&cx, &i, u64::from(offset)), targets);
                }
            }
        }
        for r in cli.embedded_resources().into_iter().flatten() {
            if let Ok(set) = turbonop_clr::resources::parse_resources(r.data) {
                for e in &set.entries {
                    let _ = e.value();
                }
            }
        }
        let _ = (
            cli.strong_name_signature(),
            cli.ready_to_run(),
            cli.vtable_fixups(),
        );
        let _ = cli.compiler_identifier();
        ready_to_run(&cli);
        let f = s.file("input-clr.bin", data);
        hexcavator(&["info", &f]);
        hexcavator(&["dump", "dotnet", "--all", &f]);
        hexcavator(&["recommend", &f]);
    }
}

/// A ReadyToRun image's native tables: each method, its name, its fixups,
/// and its code's IL; and each import cell.
fn ready_to_run(cli: &turbonop_clr::CliImage<'_>) {
    use turbonop_clr::r2r::{debug, exceptions, inlining, names::Namer, variables};
    let Ok(Some(image)) = cli.native_image() else {
        return;
    };
    let namer = Namer::new(&image, Some(cli.metadata()));
    for m in image.methods() {
        let _ = (namer.native_method(m), image.fixups(m));
        let _ = debug::bounds(&image, m.functions.start);
        let _ = variables::locations(&image, m.functions.start);
        for c in exceptions::clauses(&image, m).unwrap_or_default() {
            let _ = namer.handled(&m.method, c.kind);
        }
        for f in image.functions_of(m) {
            let _ = f.end.map(|end| end - f.start);
        }
    }
    for c in image.cells() {
        let _ = c.fixup.map(|f| namer.fixup(&f));
    }
    for i in inlining::inlined(&image).unwrap_or_default() {
        let _ = namer.method(&i.inlinee);
        for m in &i.inliners {
            let _ = namer.method(m);
        }
    }
    let _ = image.owner();
}

/// Android DEX files: every id, class's data, code item and its
/// instructions (rendered), payload, debug information, annotation,
/// encoded value, hidden-API flag, call site, and method handle; sizes;
/// `info`, `dump`.
fn dex(data: &[u8], s: &Scratch) {
    use turbonop_dex::text::{self, Style};
    use turbonop_dex::{Dex, annotations, debug::DebugInfoItem, insn, size};
    fn one(d: &Dex<'_>) {
        let _ = (d.verify(), d.map());
        for i in 0..d.string_count() {
            let _ = d.string(i);
        }
        for i in 0..d.type_count() {
            let _ = d.type_name(i);
        }
        let mut t = Vec::new();
        for i in 0..d.proto_count() {
            text::proto_signature(d, i, Style::Unicode, &mut t);
        }
        for i in 0..d.field_count() {
            text::field_ref(d, i, Style::Dexdump, &mut t);
        }
        for i in 0..d.method_count() {
            text::method_ref(d, i, Style::Unicode, &mut t);
        }
        for i in 0..d.method_handle_count() {
            let _ = d.method_handle(i);
        }
        for i in 0..d.call_site_count() {
            for v in d.call_site(i).unwrap_or_default() {
                text::encoded_value(d, &v, Style::Unicode, &mut t);
            }
        }
        let hidden = d.hiddenapi().ok().flatten();
        for i in 0..d.class_def_count() {
            let Ok(c) = d.class_def(i) else { continue };
            let _ = d.interfaces(&c);
            for v in d.static_values(&c).unwrap_or_default() {
                text::encoded_value(d, &v, Style::Dexdump, &mut t);
            }
            if let Ok(dir) = annotations::AnnotationsDirectory::parse(d.data(), c.annotations_off) {
                let mut sets = vec![dir.class_annotations_off];
                sets.extend(dir.fields.iter().chain(&dir.methods).map(|x| x.1));
                for &(_, off) in &dir.parameters {
                    sets.extend(
                        annotations::annotation_set_ref_list(d.data(), off).unwrap_or_default(),
                    );
                }
                for s in sets {
                    for a in annotations::annotations_of_set(d.data(), s).unwrap_or_default() {
                        let v = turbonop_dex::EncodedValue::Annotation(a.annotation);
                        text::encoded_value(d, &v, Style::Unicode, &mut t);
                    }
                }
            }
            let Ok(Some(cd)) = d.class_data(&c) else {
                continue;
            };
            if let Some(h) = &hidden {
                let _ = h.class_flags(i, &cd);
            }
            for m in cd.methods() {
                let Ok(code) = d.code_item(m.code_off) else {
                    continue;
                };
                for i in insn::decode(code.insns).flatten() {
                    let _ = text::instruction(d, &i, Style::Dexdump);
                    let _ = (
                        insn::payload_of(code.insns, &i),
                        insn::payload(code.insns, &i),
                    );
                }
                if let Ok(debug) = DebugInfoItem::parse(d.data(), code.debug_info_off) {
                    let _ = debug.positions();
                    let _ = debug.locals(
                        d,
                        m.method_idx,
                        m.access_flags & 8 != 0,
                        code.registers_size,
                        code.ins_size,
                        code.insns_size(),
                    );
                }
            }
        }
        let _ = size::class_sizes(d);
        t.clear();
    }
    match Dex::parse_all(data) {
        Ok(all) => all.iter().for_each(one),
        Err(_) => {
            if let Ok(d) = Dex::parse(data) {
                one(&d);
            }
        }
    }
    let f = s.file("input-dex.bin", data);
    hexcavator(&["info", &f]);
    hexcavator(&["dump", "/all", &f]);
    hexcavator(&["dump", "--json", &f]);
    hexcavator(&["dump", "/symbols", &f]);
}

fn pdb(data: &[u8], s: &Scratch) {
    let f = s.file("input-pdb.bin", data);
    hexcavator(&["dump", "pdb", "-all", &f]);
    hexcavator(&["types", "-n", "0", &f]);
    debug_info(data);
}

/// A 16-bit NE or linear (LE/LX) executable: every table, and hexcavator info.
fn legacy(data: &[u8], s: &Scratch) {
    if let Ok(ne) = turbonop_ne::NeFile::parse(data) {
        for seg in ne.segments() {
            let _ = (ne.segment_data(&seg), ne.relocations(&seg));
        }
        for r in ne.resources() {
            let _ = ne.resource_data(&r);
        }
        let _ = (
            ne.resident_names(),
            ne.nonresident_names(),
            ne.modules(),
            ne.entries(),
        );
    }
    if let Ok(lx) = turbonop_lx::LxFile::parse(data) {
        let _ = (
            lx.objects(),
            lx.resources(),
            lx.entries(),
            lx.import_modules(),
        );
        let _ = (lx.resident_names(), lx.nonresident_names());
        for (i, p) in (0u32..).zip(lx.pages().iter().take(4096)) {
            let _ = (lx.page_data(p), lx.fixups(i));
        }
    }
    let f = s.file("input-legacy.bin", data);
    hexcavator(&["info", &f]);
    hexcavator(&["dump", &f]);
}

/// A split DWARF file (a `.dwo`, or a `.dwp`), read with the skeletons of
/// the programs it was split from (tools/elf/split.cmd), DWARF 4 and 5.
fn split_dwarf(data: &[u8], _: &Scratch) {
    static IMAGES: [&[u8]; 2] = [
        include_bytes!("../../../testdata/elf/split-dwarf4"),
        include_bytes!("../../../testdata/elf/split-dwarf5"),
    ];
    for image in IMAGES {
        let Ok(mut debug) = turbonop_debuginfo::DebugInfo::parse(image) else {
            continue;
        };
        if let Some(d) = debug.dwarf_mut()
            && d.add_split(data).is_ok()
        {
            queries(&debug);
        }
    }
}

/// A Mach-O object file of a debug map, read as each object of the
/// debug maps of testdata/macho/oso's images (its addresses moved to the
/// image's by that object's map), and each query asked.
fn debug_map_object(data: &[u8], _: &Scratch) {
    use turbonop_debuginfo::dwarf_backend::DwarfInfo;
    static IMAGES: [&[u8]; 2] = [
        include_bytes!("../../../testdata/macho/oso/oso-arm64"),
        include_bytes!("../../../testdata/macho/oso/oso-x86_64"),
    ];
    for image in IMAGES {
        let Ok(m) = turbonop_macho_image::ImageFile::parse(image) else {
            continue;
        };
        for o in m.debug_map() {
            let Ok(mut d) = DwarfInfo::from_debug_map(image) else {
                continue;
            };
            if d.add_object(data, &o.symbols, "", "").is_ok() {
                queries(&turbonop_debuginfo::DebugInfo::Dwarf(Box::new(d)));
            }
        }
    }
}

/// The debug information's every query (a PDB's, or DWARF's).
fn debug_info(data: &[u8]) {
    if let Ok(debug) = turbonop_debuginfo::DebugInfo::parse(data) {
        queries(&debug);
    }
}

fn queries(debug: &turbonop_debuginfo::DebugInfo<'_>) {
    let _ = debug.compilands();
    let _ = debug.contributions();
    let _ = debug.inline_sites();
    let _ = debug.source_lines();
    let _ = debug.annotations();
    let _ = debug.groups();
    let _ = (debug.classes(), debug.program_classes());
    let _ = debug.linker_info();
    // Frames: at symbols' addresses and inside them, and anywhere.
    let mut locator = debug.locator();
    for addr in [0, 1, 0x1000, 0x1_0000, u64::from(u32::MAX), u64::MAX] {
        let _ = locator.frames(addr);
    }
    if let Ok(symbols) = debug.symbols() {
        for sym in symbols.iter().take(256) {
            let _ = locator.frames(sym.addr);
            let _ = locator.frames(sym.addr.saturating_add(sym.size.unwrap_or(1) / 2));
        }
    }
    if let Ok(symbols) = debug.symbols() {
        for sym in symbols.iter().take(64) {
            let _ = debug.variables(sym.compiland, sym.addr);
            if sym.type_index != 0 {
                let ty = turbonop_debuginfo::TypeRef(sym.type_index);
                let _ = (
                    debug.type_size(ty),
                    debug.type_shape(ty),
                    debug.type_name(ty),
                );
                let _ = (debug.enumerators(ty), debug.layout(ty));
                let _ = turbonop_debuginfo::value::read(
                    debug,
                    ty,
                    &[0xA5; 256],
                    turbonop_debuginfo::value::Limits::default(),
                );
            }
        }
    }
    if let Ok(layouts) = debug.layouts() {
        for l in layouts.iter().take(256) {
            let _ = debug.layout(l.ty);
            let _ = turbonop_debuginfo::layout::flat_fields(debug, l.ty);
            let _ = turbonop_debuginfo::value::read(
                debug,
                l.ty,
                &[0xA5; 256],
                turbonop_debuginfo::value::Limits::default(),
            );
        }
    }
}

fn text(data: &[u8], s: &Scratch) {
    let text = String::from_utf8_lossy(data);
    let _ = turbonop_linkmap::parse(&text);
    let _ = turbonop_linkerlog::parse(&text);
    let f = s.file("input-text.bin", data);
    hexcavator(&["linkerlog", &f]);
}

/// Everything a target says, and its whole address space read.
fn examine(t: &dyn turbonop_target::Target) {
    let _ = (t.arch(), t.os(), t.abi(), t.snapshot(), t.capabilities());
    for th in t.threads() {
        let _ = th.registers.to_unwind();
    }
    let _ = t.exception();
    let mut images = Vec::new();
    for m in t.modules() {
        let _ = (m.file_name(), t.module_at(m.base));
        images.push(m.base);
    }
    let space = turbonop_target::AddressSpace::new(t.memory(), Vec::new());
    for th in t.threads() {
        if let Some(stack) = &th.stack {
            let _ = space.runs(stack.start, (stack.end - stack.start).min(1 << 20));
        }
    }
    for base in images {
        let _ = turbonop_target::build_id::elf_in_memory(t.memory(), base);
        let _ = space.runs(base, 1 << 16);
    }
}

fn minidump(data: &[u8], _: &Scratch) {
    if let Ok(t) = turbonop_target::MinidumpTarget::new(data) {
        examine(&t);
    }
}

fn macho_core(data: &[u8], _: &Scratch) {
    // (Any Mach-O file, made a core: its type changed.)
    let mut d = data.to_vec();
    if d.len() >= 16 && d.starts_with(&[0xCF, 0xFA, 0xED, 0xFE]) {
        d[12..16].copy_from_slice(&4u32.to_le_bytes());
    }
    if let Ok(t) = turbonop_target::MachCoreTarget::new(&d) {
        examine(&t);
        let _ = t.addressable_bits();
    }
}

fn core(data: &[u8], _: &Scratch) {
    if let Ok(t) = turbonop_target::CoreTarget::new(data) {
        examine(&t);
        let c = t.core();
        let _ = (
            c.process_info(),
            c.siginfo(),
            c.auxv(),
            c.files(),
            c.pac_masks(),
        );
        for th in c.threads() {
            let _ = th.note(turbonop_elf::note_type::PRFPREG);
        }
    }
}

fn etl(data: &[u8], _: &Scratch) {
    let Ok(etl) = turbonop_etl::Etl::parse(data) else {
        return;
    };
    for buffer in etl.buffers() {
        let Ok(buffer) = buffer else { break };
        if let Ok(records) = buffer.records() {
            for event in records.flatten() {
                for _ in event.extended_data() {}
            }
        }
    }
    if let Ok(mut cursor) = etl.events() {
        while let Some(event) = cursor.next() {
            if let Ok(event) = event {
                for _ in event.extended_data() {}
            }
        }
    }
}

fn etl_import(data: &[u8], _: &Scratch) {
    if let Ok(etl) = turbonop_etl::Etl::parse(data) {
        let _ = turbonop_trace::etw::import(&etl);
    }
}

fn hxtrace(data: &[u8], _: &Scratch) {
    let Ok(trace) = turbonop_trace::index::read(data, None) else {
        return;
    };
    for s in trace.samples.stack.iter().chain(&trace.switches.stack) {
        let _ = trace.stacks.frames(*s).count();
    }
}

fn manifest(data: &[u8], _: &Scratch) {
    use turbonop_etw::manifest::{Manifest, decode, wevt_template};
    // The resource of an image, or the input as a resource itself.
    let wevt = wevt_template(data).unwrap_or(data);
    if let Ok(m) = Manifest::parse(wevt) {
        for p in &m.providers {
            for e in &p.events {
                if let Some(t) = p.template(e) {
                    let _ = decode(t, data, 8);
                }
            }
        }
    }
}

fn stacktags(data: &[u8], _: &Scratch) {
    let text = String::from_utf8_lossy(data);
    if let Ok(tags) = turbonop_trace_analysis::StackTags::from_xml(&text) {
        let _ = tags.frame_tag("ntdll.dll", Some("RtlAllocateHeap"));
    }
    if let Ok(folds) = turbonop_trace_analysis::Folds::from_text(&text) {
        let _ = folds.frame_rule("ntdll.dll", None);
    }
}

fn demangle(data: &[u8], _: &Scratch) {
    let name = String::from_utf8_lossy(data);
    let _ = turbonop_demangle::msvc::demangle(&name, 0);
    let _ = turbonop_demangle::itanium::demangle(&name);
    let mut out = String::new();
    let _ = turbonop_demangle::rust::demangle_into(&name, &mut out);
    // Swift: as is, and as a Swift name whatever its start (most inputs
    // would stop at the prefix check), in both printings.
    let mut swift = turbonop_demangle::swift::Demangler::new();
    for name in [name.to_string(), format!("$s{name}"), format!("_T{name}")] {
        out.clear();
        let _ = swift.demangle_into(&name, &mut out);
        let _ = swift.demangle_short_into(&name, &mut out);
    }
    let mut tree = turbonop_demangle::swift::Tree::default();
    let _ = turbonop_demangle::swift::demangle_type_as_node(&mut tree, &name);
}

fn x86(data: &[u8], _: &Scratch) {
    for mode in [
        turbonop_x86::Mode::Bits16,
        turbonop_x86::Mode::Bits32,
        turbonop_x86::Mode::Bits64,
    ] {
        let mut at = 0;
        while at < data.len().min(1 << 16) {
            match turbonop_x86::decode(&data[at..], mode) {
                Ok(i) => {
                    let _ = turbonop_x86::format::format(&i, at as u64);
                    // (And what the traits ask of it.)
                    let _ = (
                        i.flow(at as u64),
                        i.attributes(),
                        i.register_accesses().count(),
                    );
                    let _ = i.memory_accesses(at as u64).count();
                    // Its machine instruction encodes back to it, exactly;
                    // edited (its last operand given the next bytes as an
                    // immediate), it encodes or says why.
                    use turbonop_isa::Encode as _;
                    let x86 = turbonop_x86::X86::with_default_features(mode);
                    let place = at as u64;
                    let mut m = x86.machine_instruction(&(), &i, place, &turbonop_isa::Numeric);
                    let mut out = [0u8; 15];
                    let encoded =
                        x86.encode(&(), &m, place, &turbonop_isa::Numeric, &mut out, |_| {});
                    let len = i.len();
                    assert!(
                        encoded.is_ok_and(|e| e.len() == len) && out[..len] == data[at..at + len],
                        "{mode:?} {:02x?}: encoded {encoded:?}",
                        &data[at..at + len]
                    );
                    if let Some(n) = data.get(at + len..at + len + 8)
                        && let Some(k) = m.operand_count().checked_sub(1)
                    {
                        let value =
                            i64::from_le_bytes([n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7]]);
                        let edited = turbonop_x86::ImmediateOperand::new(value, n[0] & 0x0F);
                        if m.set_operand(k, edited.into()).is_ok() {
                            let _ = x86.encode(
                                &(),
                                &m,
                                place,
                                &turbonop_isa::Unresolved,
                                &mut out,
                                |_| {},
                            );
                            let _ = x86.lengths(&(), &m);
                        }
                    }
                    at += len.max(1);
                }
                Err(_) => at += 1,
            }
        }
    }
}

fn arm64(data: &[u8], _: &Scratch) {
    for (i, w) in data.as_chunks::<4>().0.iter().take(1 << 14).enumerate() {
        let word = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        if let Ok(inst) = turbonop_arm64::decode(word) {
            let at = i as u64 * 4;
            let _ = turbonop_arm64::format(&inst, at);
            // (And what the traits ask of it.)
            let _ = (
                inst.flow(at),
                inst.attributes(),
                inst.register_accesses().count(),
            );
            let _ = (
                inst.memory_accesses(at).count(),
                turbonop_isa::Operands::operands(&turbonop_arm64::Arm64, &(), &inst, at).count(),
                inst.detailed_operands(at).len(),
            );
            // Its machine instruction encodes back to it, exactly; edited
            // (its first operand given the next word's bits as an
            // immediate), it encodes or says why.
            use turbonop_isa::Encode as _;
            let arm64 = turbonop_arm64::Arm64;
            let mut m = arm64.machine_instruction(&(), &inst, at, &turbonop_isa::Numeric);
            let mut out = [0u8; 4];
            let encoded = arm64.encode(&(), &m, at, &turbonop_isa::Numeric, &mut out, |_| {});
            assert!(
                encoded.is_ok() && out == *w,
                "{word:08x}: encoded {encoded:?} {out:02x?}"
            );
            if let Some(n) = data.get(4 * i + 4..4 * i + 8)
                && m.set_operand(
                    0,
                    turbonop_arm64::MachineOperand::Immediate(i64::from(i32::from_le_bytes([
                        n[0], n[1], n[2], n[3],
                    ]))),
                )
                .is_ok()
            {
                let _ = arm64.encode(&(), &m, at, &turbonop_isa::Numeric, &mut out, |_| {});
            }
        }
        let _ = turbonop_arm64::explain(word);
        let _ = turbonop_arm64::explain_encoding(word);
    }
}

/// The A32 and T32 encoders: every instruction that decodes (A32 at each
/// word, T32 at each halfword, in the IT blocks the bytes have) encodes
/// back to its bytes, and canonically to bytes that decode to itself;
/// moved, unresolved, and edited (its first operand given the next
/// word's bits as an immediate), it encodes or says why.
#[allow(clippy::cast_possible_truncation)]
fn arm32_encode(data: &[u8], _: &Scratch) {
    use turbonop_arm32::{A32, Encoding, MachineInstruction, MachineOperand, T32};
    use turbonop_isa::{Encode, Numeric, Unresolved};
    fn check<I: Encode<MachineInstruction = MachineInstruction>>(
        isa: &I,
        cx: &I::Context,
        bytes: &[u8],
        at: u64,
        next: Option<&[u8]>,
    ) {
        let Ok(i) = isa.decode(cx, bytes, at) else {
            return;
        };
        let m = isa.machine_instruction(cx, &i, at, &Numeric);
        let mut out = [0u8; 4];
        let e = isa
            .encode(cx, &m, at, &Numeric, &mut out, |_| {})
            .unwrap_or_else(|e| panic!("{:02x?} doesn't encode back: {e}", I::bytes(&i)));
        assert_eq!(I::bytes(&e), I::bytes(&i), "{m:?} encodes to other bytes");
        let mut plain = m;
        plain.set_encoding(Encoding::default());
        let e = isa
            .encode(cx, &plain, at, &Numeric, &mut out, |_| {})
            .unwrap_or_else(|e| panic!("{plain:?} doesn't encode canonically: {e}"));
        let back = isa
            .decode(cx, I::bytes(&e), at)
            .map(|j| isa.machine_instruction(cx, &j, at, &Numeric));
        assert_eq!(
            back.ok(),
            Some(plain),
            "{plain:?}: canonically, another instruction"
        );
        let _ = isa.encode(
            cx,
            &m,
            at.wrapping_add(0x10_0000),
            &Numeric,
            &mut out,
            |_| {},
        );
        let _ = isa.encode(cx, &m, at, &Unresolved, &mut out, |_| {});
        let _ = isa.lengths(cx, &m);
        let mut edited = m;
        if let Some(n) = next.and_then(|n| n.first_chunk::<4>()) {
            let v = i64::from(i32::from_le_bytes(*n));
            if edited.set_operand(0, MachineOperand::Immediate(v)).is_ok() {
                let _ = isa.encode(cx, &edited, at, &Numeric, &mut out, |_| {});
            }
        }
    }
    let data = &data[..data.len().min(1 << 15)];
    let outside = turbonop_arm32::Context::new();
    for (k, w) in data.as_chunks::<4>().0.iter().enumerate() {
        let at = 0x1000_0000 + k as u64 * 4;
        check(&A32, &outside, w, at, data.get(4 * k + 4..));
    }
    let cx = turbonop_isa::Isa::context(&T32, data, 0x2000_0000);
    for k in (0..data.len()).step_by(2) {
        let at = 0x2000_0000 + k as u64;
        check(&T32, &cx, &data[k..], at, data.get(k + 4..));
    }
}

/// A32 and T32 (and Thumb functions' IT blocks): decoded and written,
/// with branch targets at the top of the address space.
#[allow(clippy::cast_possible_truncation)]
fn arm32(data: &[u8], _: &Scratch) {
    use turbonop_arm32::format::{Targets, format, format_in_it};
    for (i, w) in data.as_chunks::<4>().0.iter().take(1 << 14).enumerate() {
        let word = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        let at = u64::from(u32::MAX).wrapping_sub(i as u64 * 4);
        if let Some(inst) = turbonop_arm32::decode_a32(word) {
            let _ = format(&inst, at, Targets::Addresses);
        }
        let first = (word >> 16) as u16;
        if let Some(inst) = turbonop_arm32::decode_t32(first, Some(word as u16)) {
            let mut s = String::new();
            format_in_it(&inst, at, Targets::Offsets, Some(word & 15), &mut s);
            let _ = turbonop_arm32::format::branch_target(&inst, at);
        }
    }
    // What the traits ask of each, in the context the code gives (its IT
    // blocks, literals, and jump tables); and its control flow.
    use turbonop_isa::Isa;
    let data = &data[..data.len().min(1 << 15)];
    let (a32, t32) = (turbonop_arm32::A32, turbonop_arm32::T32);
    let top = 0xFFFF_FF00;
    let (words, halves) = (a32.context(data, top), t32.context(data, top));
    for k in (0..data.len()).step_by(2) {
        let at = top + k as u64;
        if k % 4 == 0
            && let Ok(i) = a32.decode(&words, &data[k..], at)
        {
            traits(&a32, &words, &i, at);
            computes(&a32, &words, &i, at);
        }
        if let Ok(i) = t32.decode(&halves, &data[k..], at) {
            traits(&t32, &halves, &i, at);
            computes(&t32, &halves, &i, at);
        }
    }
    for address in [0, 1] {
        for big in [false, true] {
            let mode = turbonop_isa_code::Mode {
                big,
                arm_big_code: big,
                ..turbonop_isa_code::Mode::default()
            };
            let arm = turbonop_isa_code::Arch::Arm;
            let _ = turbonop_isa_code::sweep_in(arm, mode, data, address);
            let mut refs = Vec::new();
            turbonop_xref::scan_image(arm, mode, data, address, None, &mut refs);
        }
    }
}

/// What `i` computes, and what it may.
fn computes<I: turbonop_isa::Assignments>(
    isa: &I,
    cx: &I::Context,
    i: &I::EncodedInstruction,
    address: u64,
) {
    let _ = isa.assignments(cx, i, address).count();
    let _ = isa.possible_assignments(cx, i, address).count();
    isa.table_targets(cx, i, address, &mut |_| {});
}

/// What `turbonop_isa`'s traits ask of `i` (at `address`), as `isa`
/// decoded it.
fn traits<I: turbonop_isa::Operands + turbonop_isa::Memory>(
    isa: &I,
    cx: &I::Context,
    i: &I::EncodedInstruction,
    address: u64,
) {
    let _ = (isa.flow(cx, i, address), isa.attributes(i));
    let _ = isa.register_sets(cx, i, address);
    let _ = isa.memory_accesses(cx, i, address).count();
    let _ = isa.operands(cx, i, address).count();
}

/// The decoders generated from LLVM's TableGen records (RISC-V,
/// LoongArch, PowerPC, MIPS and microMIPS), each in its configurations,
/// with their formatters and what the traits ask; and code read as each,
/// its control flow.
fn tablegen(data: &[u8], _: &Scratch) {
    let data = &data[..data.len().min(1 << 15)];
    // Each decoder over every offset (a halfword's: RISC-V's compressed
    // instructions, microMIPS's), each instruction written at an address
    // near the top of memory.
    let at = |k: usize| u64::MAX.wrapping_sub(k as u64 * 2);
    for rv64 in [false, true] {
        let f = turbonop_riscv::Features::standard(rv64);
        let isa = turbonop_riscv::RiscV {
            features: f.clone(),
        };
        for k in (0..data.len()).step_by(2) {
            if let Ok(i) = turbonop_riscv::decode(&data[k..], &f) {
                let _ = turbonop_riscv::format::format(&i, at(k), &f);
                traits(&isa, &(), &i, at(k));
            }
        }
    }
    for f in [
        turbonop_loongarch::Features::standard(true),
        turbonop_loongarch::Features::standard(false),
    ] {
        let isa = turbonop_loongarch::LoongArch {
            features: f.clone(),
        };
        for k in (0..data.len()).step_by(4) {
            if let Ok(i) = turbonop_loongarch::decode(&data[k..], &f) {
                let _ = turbonop_loongarch::format::format(&i, at(k), &f);
                traits(&isa, &(), &i, at(k));
            }
        }
    }
    for (ppc64, big) in [(true, true), (true, false), (false, true)] {
        let f = turbonop_powerpc::Features::standard(ppc64);
        let isa = turbonop_powerpc::PowerPc {
            features: f.clone(),
            big_endian: big,
        };
        for k in (0..data.len()).step_by(4) {
            if let Ok(i) = turbonop_powerpc::decode(&data[k..], big, &f) {
                let _ = turbonop_powerpc::format::format(&i, at(k), &f);
                traits(&isa, &(), &i, at(k));
            }
        }
    }
    // MIPS: R2, R6, 64-bit, Octeon; microMIPS R2 and R6.
    for (flags, mips64, step) in [
        (0x7000_0000, false, 4),
        (0x9000_0000, false, 4),
        (0x8000_0000, true, 4),
        (0x808B_0000, true, 4),
        (0x7200_0000, false, 2),
        (0x9200_0000, false, 2),
    ] {
        let f = turbonop_mips::Features::from_elf(flags, mips64);
        for big in [true, false] {
            let isa = turbonop_mips::Mips {
                features: f.clone(),
                big_endian: big,
            };
            for k in (0..data.len()).step_by(step) {
                if let Ok(i) = turbonop_mips::decode(&data[k..], big, &f) {
                    let _ = turbonop_mips::format::format(&i, at(k), &f);
                    traits(&isa, &(), &i, at(k));
                }
            }
        }
    }
    // Their code's flow, as each reads it.
    use turbonop_isa_code::{Arch, Mode};
    for (arch, mode) in [
        (Arch::RiscV64, Mode::default()),
        (Arch::LoongArch64, Mode::default()),
        (Arch::PowerPc64, Mode::endian(true)),
        (
            Arch::Mips,
            Mode {
                mips_flags: Some(0x7200_0000),
                ..Mode::endian(true)
            },
        ),
        (Arch::Mips64, Mode::endian(false)),
    ] {
        let _ = turbonop_isa_code::sweep_in(arch, mode, data, 0x1000);
    }
}

/// Bytes that decode encode back to themselves (exactly, at the same place,
/// addresses as numbers), and encode elsewhere without panicking.
fn round_trip<I: turbonop_isa::Encode<Context = ()>>(isa: &I, bytes: &[u8], at: u64) {
    use turbonop_isa::Numeric;
    let Ok(i) = isa.decode(&(), bytes, at) else {
        return;
    };
    let m = isa.machine_instruction(&(), &i, at, &Numeric);
    let mut out = [0u8; 16];
    let e = isa
        .encode(&(), &m, at, &Numeric, &mut out, |_| {})
        .unwrap_or_else(|e| panic!("{:02x?} doesn't encode back: {e}", I::bytes(&i)));
    assert_eq!(I::bytes(&e), I::bytes(&i), "{m:?} encodes to other bytes");
    let _ = isa.encode(
        &(),
        &m,
        at.wrapping_add(0x10_0000),
        &Numeric,
        &mut out,
        |_| {},
    );
    let _ = isa.encode(&(), &m, at, &turbonop_isa::Unresolved, &mut out, |_| {});
}

/// Code's instructions, each with its place: decoded from the start of
/// `data` (at most 64 KiB of it) as far as they decode.
fn walk<I: turbonop_isa::Isa>(
    isa: &I,
    cx: &I::Context,
    data: &[u8],
    base: u64,
    mut f: impl FnMut(&I::EncodedInstruction, &[u8], u64),
) {
    let data = &data[..data.len().min(64 << 10)];
    let mut at = 0;
    while at < data.len() {
        let place = base.wrapping_add(at as u64);
        let Ok(i) = isa.decode(cx, &data[at..], place) else {
            at += 1;
            continue;
        };
        let len = I::len(&i).max(1);
        f(&i, &data[at..at + len.min(data.len() - at)], place);
        at += len;
    }
}

/// WebAssembly's encoder: every instruction of the bytes as a function's
/// code encodes back to its bytes (its LEB128s at their widths), elsewhere
/// and unresolved too; built again from its operands, it encodes
/// canonically and decodes back to them.
fn wasm_encode(data: &[u8], _: &Scratch) {
    use turbonop_isa::{Encode, Isa, Numeric, Unresolved};
    use turbonop_wasm_isa::{MachineInstruction, Wasm};
    let base = 0x1000;
    let cx = Wasm.context(&data[..data.len().min(64 << 10)], base);
    let mut out = Vec::new();
    walk(&Wasm, &cx, data, base, |i, bytes, place| {
        if cx.bytes(i, place).is_none() {
            // A long instruction the scan didn't reach (past the end, or
            // a byte that didn't decode): its head only, which doesn't
            // encode.
            return;
        }
        let m = Wasm.machine_instruction(&cx, i, place, &Numeric);
        out.clear();
        out.resize(m.len().max(Wasm::MAX_LENGTH), 0);
        let e = Wasm
            .encode(&cx, &m, place, &Numeric, &mut out, |_| {})
            .unwrap_or_else(|e| panic!("{bytes:02x?} doesn't encode back: {e}"));
        assert_eq!(&out[..e.len()], bytes, "{m:?} encodes to other bytes");
        let _ = Wasm.encode(
            &cx,
            &m,
            place.wrapping_add(0x10_0000),
            &Numeric,
            &mut out,
            |_| {},
        );
        let _ = Wasm.encode(&cx, &m, place, &Unresolved, &mut out, |_| {});
        let operands = m.operands();
        let c = MachineInstruction::new(m.opcode(), &operands)
            .unwrap_or_else(|e| panic!("{m:?} doesn't build again: {e}"));
        assert_eq!(c.operands(), operands, "{m:?}");
        assert!(c.len() <= m.len(), "{m:?}: canonical {c:?} longer");
        let mut back = c.clone();
        back.set_encoding(&m.encoding());
        assert_eq!(back.bytes(), m.bytes(), "{m:?}: its encoding chosen again");
    });
}

/// Unwind information decoded to values and encoded back: x64
/// `UNWIND_INFO` and ARM64 `.xdata` at every word of the input's first 64
/// KB (and, in a PE image, every record its `.pdata` names), and every word
/// as ARM64 packed unwind data. Each that decodes encodes back to its
/// bytes; edited (epilogs moved, packed data as `.xdata`), each encodes and
/// decodes to itself, or is refused.
fn unwind_encode(data: &[u8], _: &Scratch) {
    use turbonop_pe_image::exception::{
        Arm64PackedUnwind, Arm64Unwind, RuntimeFunction, X64Unwind,
    };
    // (A record's bytes: up to 1 KB, its handler's data the rest.)
    let record = |at: usize| &data[at..data.len().min(at + 1024)];
    let mut x64 = Vec::new();
    let mut arm64 = Vec::new();
    for at in (0..data.len().min(64 << 10)).step_by(4) {
        x64.push(at);
        arm64.push(at);
    }
    if let Ok(pe) = turbonop_pe_image::ImageFile::parse(data) {
        for entry in pe.runtime_functions().take(1 << 16) {
            let (rva, x) = match entry.function {
                RuntimeFunction::X64 { unwind, .. } => (unwind, true),
                RuntimeFunction::Arm { unwind, .. } if unwind & 3 == 0 => {
                    (turbonop_core::Rva(unwind), false)
                }
                RuntimeFunction::Arm { .. } => continue,
            };
            if let Some(at) = pe
                .rva_to_offset(rva)
                .and_then(|o| usize::try_from(o).ok())
                .filter(|&o| o < data.len())
            {
                if x { x64.push(at) } else { arm64.push(at) }
            }
        }
    }
    let mut out = Vec::new();
    for at in x64 {
        let bytes = record(at);
        let Ok(mut unwind) = X64Unwind::decode(bytes) else {
            continue;
        };
        out.clear();
        unwind
            .encode(&mut out)
            .unwrap_or_else(|e| panic!("x64 {bytes:02x?} doesn't encode back: {e}"));
        assert_eq!(
            Some(&out[..]),
            bytes.get(..out.len()),
            "x64 {unwind:?} encodes to other bytes"
        );
        // Its epilogs moved (version 2).
        if let Some(epilogs) = &unwind.epilogs {
            let length = 0x1000;
            let starts: Vec<u32> = epilogs
                .starts(length)
                .iter()
                .map(|s| s.wrapping_mul(7) % length)
                .collect();
            if unwind.set_epilog_starts(length, &starts).is_ok() {
                out.clear();
                if unwind.encode(&mut out).is_ok() {
                    assert_eq!(X64Unwind::decode(&out).as_ref(), Ok(&unwind), "x64 moved");
                }
            }
        }
    }
    for at in arm64 {
        let bytes = record(at);
        let Ok(mut unwind) = Arm64Unwind::decode(bytes) else {
            continue;
        };
        out.clear();
        unwind
            .encode(&mut out)
            .unwrap_or_else(|e| panic!("arm64 {bytes:02x?} doesn't encode back: {e}"));
        assert_eq!(
            Some(&out[..]),
            bytes.get(..out.len()),
            "arm64 {unwind:?} encodes to other bytes"
        );
        let _ = unwind.prolog_instructions();
        // Its epilogs moved, and packed back into E where they can be.
        if let Some(starts) = unwind.epilog_starts() {
            let starts: Vec<u32> = starts
                .iter()
                .map(|s| s.0.wrapping_mul(3) & 0xF_FFFC)
                .collect();
            if unwind.set_epilog_start_offsets(&starts).is_ok() {
                let _ = unwind.pack_single_epilog();
                unwind.complete_layout();
                out.clear();
                if unwind.encode(&mut out).is_ok() {
                    assert_eq!(
                        Arm64Unwind::decode(&out).as_ref(),
                        Ok(&unwind),
                        "arm64 moved"
                    );
                }
            }
        }
    }
    for word in data.as_chunks::<4>().0.iter().take(1 << 16) {
        let word = u32::from_le_bytes(*word);
        let Some(packed) = Arm64PackedUnwind::decode(word) else {
            continue;
        };
        assert_eq!(packed.encode(), Ok(word), "{packed:?}");
        if let Ok(xdata) = packed.to_xdata() {
            out.clear();
            xdata
                .encode(&mut out)
                .unwrap_or_else(|e| panic!("{packed:?} as {xdata:?} doesn't encode: {e}"));
            assert_eq!(
                Arm64Unwind::decode(&out).as_ref(),
                Ok(&xdata),
                "{packed:?} as .xdata"
            );
        }
    }
}

/// MSIL's encoder: every instruction of the bytes as a method's code
/// encodes back to its bytes (a `switch` its targets too), elsewhere and
/// unresolved too; built again from its operand, it is the same.
fn msil_encode(data: &[u8], _: &Scratch) {
    use turbonop_isa::{Encode, Isa, Numeric, Unresolved};
    use turbonop_msil::{MachineInstruction, Msil, OperandKind};
    let base = 0x1000;
    let cx = Msil.context(&data[..data.len().min(64 << 10)], base);
    let mut out = Vec::new();
    walk(&Msil, &cx, data, base, |i, bytes, place| {
        if i.opcode().operand() == OperandKind::Switch && cx.switch_targets(place).is_none() {
            // A switch the scan didn't find (out of its step): its targets
            // unknown, it doesn't encode.
            return;
        }
        let m = Msil.machine_instruction(&cx, i, place, &Numeric);
        out.clear();
        out.resize(bytes.len().max(Msil::MAX_LENGTH), 0);
        let e = Msil
            .encode(&cx, &m, place, &Numeric, &mut out, |_| {})
            .unwrap_or_else(|e| panic!("{bytes:02x?} doesn't encode back: {e}"));
        assert_eq!(
            &out[..e.len() as usize],
            bytes,
            "{m:?} encodes to other bytes"
        );
        let _ = Msil.encode(
            &cx,
            &m,
            place.wrapping_add(0x10_0000),
            &Numeric,
            &mut out,
            |_| {},
        );
        let _ = Msil.encode(&cx, &m, place, &Unresolved, &mut out, |_| {});
        let c = if m.opcode().operand() == OperandKind::Switch {
            MachineInstruction::switch(m.targets())
        } else {
            MachineInstruction::new(m.opcode(), m.operand())
                .unwrap_or_else(|e| panic!("{m:?} doesn't build again: {e}"))
        };
        assert_eq!(c, m, "built again");
    });
}

/// The TableGen family's encoders: every instruction that decodes (in each
/// configuration, at every offset) encodes back to its bytes; and machine
/// instructions built from the bytes (an opcode, then operands) don't panic
/// the encoder, and where they encode, decode back.
fn tablegen_encode(data: &[u8], _: &Scratch) {
    use turbonop_isa::{Encode, Numeric};
    let data = &data[..data.len().min(1 << 14)];
    let at = |k: usize| 0x1000_0000u64.wrapping_add(k as u64);
    for rv64 in [false, true] {
        let isa = turbonop_riscv::RiscV {
            features: turbonop_riscv::Features::standard(rv64),
        };
        for k in (0..data.len()).step_by(2) {
            round_trip(&isa, &data[k..], at(k));
        }
    }
    for la64 in [false, true] {
        let isa = turbonop_loongarch::LoongArch {
            features: turbonop_loongarch::Features::standard(la64),
        };
        for k in (0..data.len()).step_by(4) {
            round_trip(&isa, &data[k..], at(k));
        }
    }
    for (ppc64, big) in [(true, true), (true, false), (false, true)] {
        let isa = turbonop_powerpc::PowerPc {
            features: turbonop_powerpc::Features::standard(ppc64),
            big_endian: big,
        };
        for k in (0..data.len()).step_by(4) {
            round_trip(&isa, &data[k..], at(k));
        }
    }
    for (flags, mips64, step) in [
        (0x7000_0000, false, 4),
        (0x9000_0000, false, 4),
        (0x808B_0000, true, 4),
        (0x7200_0000, false, 2),
        (0x9200_0000, false, 2),
    ] {
        for big in [true, false] {
            let isa = turbonop_mips::Mips {
                features: turbonop_mips::Features::from_elf(flags, mips64),
                big_endian: big,
            };
            for k in (0..data.len()).step_by(step) {
                round_trip(&isa, &data[k..], at(k));
            }
        }
    }
    // Machine instructions from the bytes: 2 for the opcode, then 9 per
    // operand (a kind, and 8 for its value).
    use turbonop_riscv::MachineOperand;
    let isa = turbonop_riscv::RiscV {
        features: turbonop_riscv::Features::standard(true),
    };
    for chunk in data.chunks(2 + 9 * 4) {
        let Some((opcode, rest)) = chunk.split_first_chunk::<2>() else {
            continue;
        };
        let Some(o) = turbonop_riscv::Opcode::from_index(u16::from_le_bytes(*opcode) % 2048) else {
            continue;
        };
        let ops: Vec<turbonop_riscv::MachineOperand> = rest
            .as_chunks::<9>()
            .0
            .iter()
            .map(|c| {
                let v = i64::from_le_bytes([c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8]]);
                match c[0] % 4 {
                    0 => turbonop_riscv::MachineOperand::Register(turbonop_riscv::Reg::new(
                        c[1] % 4,
                        c[2] % 40,
                    )),
                    1 => turbonop_riscv::MachineOperand::Immediate(v % 4096),
                    2 => turbonop_riscv::MachineOperand::Immediate(v),
                    _ => {
                        turbonop_riscv::MachineOperand::Reference(turbonop_isa::Reference::address(
                            turbonop_isa::Referent::Image,
                            0x1000_0000 + v % 0x1000,
                        ))
                    }
                }
            })
            .collect();
        let Ok(m) = turbonop_riscv::MachineInstruction::new(o, &ops) else {
            continue;
        };
        let mut out = [0u8; 4];
        if let Ok(e) = isa.encode(&(), &m, 0x1000_0000, &Numeric, &mut out, |_| {}) {
            let back = isa.machine_instruction(&(), &e, 0x1000_0000, &Numeric);
            // (A distance given as a number comes back as what it reaches.)
            let same = |(b, o): (&MachineOperand, &MachineOperand)| {
                b == o
                    || matches!(
                        (b, o),
                        (MachineOperand::Reference(_), MachineOperand::Immediate(_))
                    )
            };
            let (b, o) = (back.operands(), m.operands());
            assert!(
                back.opcode() == m.opcode()
                    && b.len() == o.len()
                    && b.iter().zip(o.iter()).all(same),
                "{m:?} decodes back as {back:?}"
            );
            let mut again = [0u8; 4];
            let e = isa.encode(&(), &back, 0x1000_0000, &Numeric, &mut again, |_| {});
            assert!(
                e.is_ok() && again == out,
                "{m:?}, {out:02x?}, decodes back as {back:?}, which encodes to {e:?}, {again:02x?}"
            );
        }
        let _ = m.with_operand(
            usize::from(chunk[0] % 4),
            turbonop_riscv::MachineOperand::Immediate(1),
        );
    }
}

fn query(data: &[u8], _: &Scratch) {
    let text = String::from_utf8_lossy(data);
    let _ = turbonop_query::parse(&text, &turbonop_program_model::table::COLUMNS);
}

fn sourcemap(data: &[u8], _: &Scratch) {
    let _ = turbonop_size::sourcemap::parse(data);
}

/// Exception-handling tables decoded to values and encoded back: at every
/// byte of the input's first 16 KB, an FH3 `FuncInfo` and records, an FH4
/// `FuncInfo4` and each FH4 table, and an SEH scope table; in a PE image,
/// every function's tables its `.pdata` reaches, read whole. Each that
/// decodes encodes back to its bytes. The bytes as code ranges and as
/// scopes' pieces: a rebuilt IP-to-state map gives each range its state,
/// and a rebuilt scope table puts each piece in its scope.
fn eh_encode(data: &[u8], _: &Scratch) {
    use turbonop_pe_image::eh_tables::{
        EhReference, EhSource as _, EhTableError, Fh3CatchHandler, Fh3FuncInfo, Fh3IpState,
        Fh3Tables, Fh3TryBlock, Fh4CatchHandler, Fh4FuncInfo, Fh4IpState, Fh4IpToState, Fh4Segment,
        Fh4Tables, Fh4TryBlock, Fh4UnwindEntry, PlacedScope, ScopeTable, StateRange,
        decode_fh3_records, encode_fh3_records, ip_to_state_transitions, state_at,
    };
    use turbonop_pe_image::exception::RuntimeFunction;

    type Decode<T> = fn(&[u8]) -> Result<(T, usize), EhTableError>;
    type Encode<'a> = &'a dyn Fn(&mut Vec<u8>) -> Result<Vec<EhReference>, EhTableError>;

    fn same(bytes: &[u8], out: &[u8], what: &str) {
        assert_eq!(
            Some(out),
            bytes.get(..out.len()),
            "{what} {bytes:02x?} encodes to other bytes"
        );
    }
    /// A table decoded with `decode` encodes back with `encode`.
    fn table<T>(
        bytes: &[u8],
        what: &str,
        decode: Decode<T>,
        encode: fn(&T, &mut Vec<u8>) -> Result<Vec<EhReference>, EhTableError>,
    ) {
        if let Ok((value, len)) = decode(bytes) {
            let mut out = Vec::new();
            encode(&value, &mut out).unwrap_or_else(|e| panic!("{what} doesn't encode: {e}"));
            assert_eq!(out.len(), len, "{what}'s length");
            same(bytes, &out, what);
        }
    }
    let mut out = Vec::new();
    for at in 0..data.len().min(16 << 10) {
        let bytes = &data[at..data.len().min(at + 4096)];
        if let Ok(info) = Fh3FuncInfo::decode(bytes) {
            out.clear();
            info.encode(&mut out).expect("a FuncInfo encodes");
            same(bytes, &out, "FuncInfo");
        }
        if let Ok(info) = Fh4FuncInfo::decode(bytes) {
            out.clear();
            info.encode(&mut out);
            assert_eq!(out.len(), info.encoded_len());
            same(bytes, &out, "FuncInfo4");
        }
        if let Ok(scopes) = ScopeTable::decode(bytes) {
            out.clear();
            scopes.encode(&mut out).expect("a scope table encodes");
            same(bytes, &out, "a scope table");
        }
        table(
            bytes,
            "an FH4 unwind map",
            Fh4UnwindEntry::decode_map,
            |v, o| Fh4UnwindEntry::encode_map(v, o),
        );
        table(
            bytes,
            "an FH4 try block map",
            Fh4TryBlock::decode_map,
            |v, o| Fh4TryBlock::encode_map(v, o),
        );
        table(
            bytes,
            "an FH4 handler array",
            Fh4CatchHandler::decode_array,
            |v, o| Fh4CatchHandler::encode_array(v, o),
        );
        table(
            bytes,
            "an FH4 IP-to-state map",
            Fh4IpState::decode_map,
            |v, o| Fh4IpState::encode_map(v, o).map(|()| Vec::new()),
        );
        table(
            bytes,
            "an FH4 segment map",
            Fh4Segment::decode_map,
            |v, o| Fh4Segment::encode_map(v, o),
        );
        // FH3 records, as many as the first byte's low bits say.
        if let Some((&n, rest)) = bytes.split_first() {
            let n = u32::from(n & 7);
            if let Ok(blocks) = decode_fh3_records::<Fh3TryBlock>(rest, n) {
                out.clear();
                encode_fh3_records(&blocks, &mut out).expect("try blocks encode");
                same(rest, &out, "try blocks");
            }
            if let Ok(catches) = decode_fh3_records::<Fh3CatchHandler>(rest, n) {
                out.clear();
                encode_fh3_records(&catches, &mut out).expect("catches encode");
                same(rest, &out, "catches");
            }
        }
    }

    // An image's functions' tables, read whole through `.pdata`.
    if let Ok(pe) = turbonop_pe_image::ImageFile::parse(data) {
        let word = |rva: u32| {
            pe.bytes(turbonop_core::Rva(rva))
                .and_then(|b| b.get(..4))
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        };
        let check = |place: turbonop_core::Rva, encode: Encode<'_>| {
            let mut out = Vec::new();
            encode(&mut out).unwrap_or_else(|e| panic!("a table at {place:?} doesn't encode: {e}"));
            same(pe.bytes(place).unwrap_or(&[]), &out, "a table read whole");
        };
        for entry in pe.runtime_functions().take(1 << 14) {
            let RuntimeFunction::X64 { unwind, .. } = entry.function else {
                continue;
            };
            let Some(info) = pe.x64_unwind_info(unwind) else {
                continue;
            };
            let Some(handler_data) = info.handler_data() else {
                continue;
            };
            if let Some(b) = pe.bytes(handler_data)
                && let Ok(scopes) = ScopeTable::decode(b)
            {
                check(handler_data, &|o| scopes.encode(o));
            }
            let Some(at) = word(handler_data.get()) else {
                continue;
            };
            let at = turbonop_core::Rva(at);
            if let Ok(t) = Fh3Tables::read(&pe, at) {
                check(at, &|o| t.func_info.value.encode(o));
                if let Some(m) = &t.unwind_map {
                    check(m.place, &|o| encode_fh3_records(&m.value, o));
                }
                if let Some(m) = &t.try_block_map {
                    check(m.place, &|o| encode_fh3_records(&m.value, o));
                }
                for m in t.handler_arrays.iter().flatten() {
                    check(m.place, &|o| encode_fh3_records(&m.value, o));
                }
                if let Some(m) = &t.ip_to_state_map {
                    check(m.place, &|o| encode_fh3_records::<Fh3IpState>(&m.value, o));
                }
                if let Some(m) = &t.exception_specification_types {
                    check(m.place, &|o| encode_fh3_records(&m.value, o));
                }
            }
            if let Ok(t) = Fh4Tables::read(&pe, at) {
                check(at, &|o| Ok(t.func_info.value.encode(o)));
                if let Some(m) = &t.unwind_map {
                    check(m.place, &|o| Fh4UnwindEntry::encode_map(&m.value, o));
                }
                if let Some(m) = &t.try_block_map {
                    check(m.place, &|o| Fh4TryBlock::encode_map(&m.value, o));
                }
                for m in &t.handler_arrays {
                    check(m.place, &|o| Fh4CatchHandler::encode_array(&m.value, o));
                }
                let maps = match &t.ip_to_state {
                    Fh4IpToState::Map(m) => std::slice::from_ref(m),
                    Fh4IpToState::Separated { segment_map, maps } => {
                        check(segment_map.place, &|o| {
                            Fh4Segment::encode_map(&segment_map.value, o)
                        });
                        &maps[..]
                    }
                };
                for m in maps {
                    check(m.place, &|o| {
                        Fh4IpState::encode_map(&m.value, o).map(|()| Vec::new())
                    });
                }
            }
        }
    }

    // The bytes as ranges of code and their states.
    let ranges: Vec<StateRange> = data
        .as_chunks::<4>()
        .0
        .iter()
        .take(4096)
        .map(|&[a, b, length, state]| {
            let start = u32::from(u16::from_le_bytes([a, b]));
            StateRange {
                start,
                end: start + u32::from(length),
                state: i32::from(state as i8),
            }
        })
        .collect();
    if let Ok(transitions) = ip_to_state_transitions(&ranges) {
        assert!(
            transitions
                .windows(2)
                .all(|w| w[0].0 < w[1].0 && w[0].1 != w[1].1),
            "{transitions:?}"
        );
        for r in ranges.iter().filter(|r| r.start < r.end) {
            for at in [r.start, r.end - 1] {
                assert_eq!(state_at(transitions.iter().copied(), at), r.state, "{r:?}");
            }
        }
    }
    // And as scopes' pieces: each scope's handler is found in each of its
    // pieces, behind only the scopes before it.
    let scopes: Vec<PlacedScope> = ranges
        .chunks(4)
        .take(64)
        .enumerate()
        .map(|(i, pieces)| PlacedScope {
            pieces: pieces.iter().map(|r| r.start..r.end).collect(),
            handler: u32::try_from(i).unwrap_or(0),
            jump_target: 0,
        })
        .collect();
    let table = ScopeTable::from_pieces(&scopes).expect("a scope table");
    for scope in &scopes {
        for piece in scope.pieces.iter().filter(|p| p.start < p.end) {
            assert!(
                table
                    .scopes_at(piece.start)
                    .any(|s| s.handler == scope.handler),
                "{piece:?} of {scope:?} in {table:?}"
            );
        }
    }
}

/// The harness's own check (`turbonop-fuzz selftest`): an input's first
/// byte says what to do wrong: panic, overflow the stack, allocate too
/// much, or never return.
fn selftest(data: &[u8], _: &Scratch) {
    fn deep(n: u64) -> u64 {
        let pad = [n; 64];
        if n == u64::MAX {
            0
        } else {
            std::hint::black_box(deep(n + 1)) + pad[0]
        }
    }
    match data.first() {
        Some(b'P') => panic!("selftest: a panic"),
        Some(b'S') => {
            std::hint::black_box(deep(0));
        }
        Some(b'A') => {
            // (A terabyte on 64-bit hosts: past any cap. Written so that it
            // still compiles for 32-bit targets, which never run it.)
            let v: Vec<u8> = vec![1; 1 << (usize::BITS - 24)];
            std::hint::black_box(v);
        }
        Some(b'L') => loop {
            std::hint::black_box(0);
        },
        _ => {}
    }
}

/// Runs `each` on `data`, or, for an archive, on each of its first
/// members (the model targets' seeds include testdata's libraries).
fn members_too(data: &[u8], s: &Scratch, each: fn(&[u8], &Scratch)) {
    if turbonop_archive::Archive::is_archive(data) {
        if let Ok(a) = turbonop_archive::Archive::parse(data) {
            for m in a.files().take(256) {
                each(m.data, s);
            }
        }
    } else {
        each(data, s);
    }
}

fn coff_model(data: &[u8], s: &Scratch) {
    members_too(data, s, models::coff_model);
}
fn raise(data: &[u8], s: &Scratch) {
    members_too(data, s, models::raise);
}
fn elf_model(data: &[u8], s: &Scratch) {
    members_too(data, s, models::elf_model);
}
fn macho_model(data: &[u8], s: &Scratch) {
    members_too(data, s, models::macho_model);
}
fn object_view(data: &[u8], s: &Scratch) {
    members_too(data, s, models::object_view);
}

/// Each `.debug$S` of a COFF object rebuilt over its functions' code
/// moved: with every function's code where it was, and with seeded random
/// permutations (each address taken as in its function's code). Neither
/// may panic, and what is rebuilt must read again.
fn codeview_rebuild_object(data: &[u8], _: &Scratch) {
    use turbonop_codeview::c13;
    use turbonop_codeview::lines::subsection;
    use turbonop_codeview::rebuild::{self, CodeMap, MovedFunction, Piece};
    use turbonop_codeview::symbols::kind as sk;
    let Ok(object) = turbonop_coff_object::ObjectFile::parse(data) else {
        return;
    };
    let secrel_kind = turbonop_coff::relocation::Types::of(object.machine())
        .map(turbonop_coff::relocation::Types::secrel);
    // Inlinees' files: clang lists them once, in the object's first
    // `.debug$S`.
    let mut inlinee_files: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
    for section in object.sections().iter().take(64) {
        let at = section.pointer_to_raw_data.get() as usize;
        let size = section.size_of_raw_data.get() as usize;
        if object.section_name(section) != b".debug$S" {
            continue;
        }
        let Some(Ok(subsections)) = data
            .get(at..at.saturating_add(size))
            .map(c13::section_subsections)
        else {
            continue;
        };
        for s in subsections {
            if s.kind == subsection::DEBUG_S_INLINEELINES
                && let Ok(l) = c13::InlineeLines::parse(s.data)
            {
                for e in l.entries {
                    inlinee_files.entry(e.inlinee).or_insert(e.file);
                }
            }
        }
    }
    // (A xorshift generator, from the input.)
    let mut state = data.iter().fold(0xCBF2_9CE4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01B3)
    }) | 1;
    let mut below = |n: u32| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        if n == 0 {
            0
        } else {
            u32::try_from(state % u64::from(n)).unwrap_or(0)
        }
    };
    for section in object.sections().iter().take(64) {
        if object.section_name(section) != b".debug$S" {
            continue;
        }
        let at = section.pointer_to_raw_data.get() as usize;
        let size = section.size_of_raw_data.get() as usize;
        let Some(bytes) = data.get(at..at.saturating_add(size)) else {
            continue;
        };
        let Ok(subsections) = c13::section_subsections(bytes) else {
            continue;
        };
        // SECREL relocations: the symbol each field is against.
        let secrel: std::collections::HashMap<u32, u32> = object
            .relocations(section)
            .iter()
            .filter(|r| secrel_kind == Some(r.kind.get()))
            .map(|r| (r.virtual_address.get(), r.symbol_table_index.get()))
            .collect();
        // The procedures (their offsets, lengths, ends, and symbols), and
        // the line tables (their offsets, code sizes, and symbols), in
        // order.
        let mut procedures: Vec<(u32, u32, u32, Option<u32>)> = Vec::new();
        let mut lines: Vec<(u32, u32, Option<u32>)> = Vec::new();
        let mut pos = 4u32;
        for s in &subsections {
            let data_at = pos.saturating_add(8);
            match s.kind {
                subsection::DEBUG_S_SYMBOLS => {
                    if let Ok(records) = c13::symbol_records(s.data) {
                        for (i, r) in records.iter().enumerate() {
                            let procedure = matches!(
                                r.kind,
                                sk::S_GPROC32 | sk::S_LPROC32 | sk::S_GPROC32_ID | sk::S_LPROC32_ID
                            );
                            if procedure
                                && let Some(end) = rebuild::function_end(&records, i)
                                && let Some(last) = records.get(end - 1)
                                && let Some(len) = turbonop_core::u32_le_at(r.data, 12)
                            {
                                let at = data_at.saturating_add(r.offset);
                                let end = data_at
                                    .saturating_add(last.offset)
                                    .saturating_add(4)
                                    .saturating_add(
                                        u32::try_from(last.data.len()).unwrap_or(u32::MAX),
                                    );
                                procedures.push((
                                    at,
                                    len,
                                    end,
                                    secrel.get(&at.saturating_add(32)).copied(),
                                ));
                            }
                        }
                    }
                }
                subsection::DEBUG_S_LINES => {
                    if let Ok(l) = c13::Lines::parse(s.data) {
                        lines.push((pos, l.code_size, secrel.get(&data_at).copied()));
                    }
                }
                _ => {}
            }
            let len = u32::try_from(s.data.len()).unwrap_or(u32::MAX);
            pos = data_at
                .saturating_add(len)
                .saturating_add(len.wrapping_neg() & 3);
        }
        procedures.truncate(64);
        // Each procedure takes the line table of its symbol, else the next
        // of its length.
        let mut taken = vec![false; lines.len()];
        let lines_of: Vec<Option<u32>> = procedures
            .iter()
            .map(|&(_, len, _, symbol)| {
                let k = (0..lines.len())
                    .find(|&k| !taken[k] && symbol.is_some() && lines[k].2 == symbol)
                    .or_else(|| (0..lines.len()).find(|&k| !taken[k] && lines[k].1 == len))?;
                taken[k] = true;
                Some(lines[k].0)
            })
            .collect();
        for round in 0..3 {
            let maps: Vec<CodeMap> = procedures
                .iter()
                .map(|&(_, len, _, _)| {
                    if round == 0 || len == 0 || len > 1 << 20 {
                        return CodeMap::identity(len);
                    }
                    let mut cuts: Vec<u32> = (0..below(6)).map(|_| below(len)).collect();
                    cuts.extend([0, len]);
                    cuts.sort_unstable();
                    cuts.dedup();
                    let mut order: Vec<(u32, u32)> =
                        cuts.windows(2).map(|w| (w[0], w[1])).collect();
                    for i in (2..order.len()).rev() {
                        let j = 1 + below(u32::try_from(i).unwrap_or(u32::MAX)) as usize;
                        order.swap(i, j);
                    }
                    let mut new = 0u32;
                    let mut pieces = Vec::new();
                    for (s, e) in order {
                        pieces.push(Piece {
                            old_start: s,
                            new_start: new,
                            len: e - s,
                        });
                        new += e - s + below(3);
                    }
                    CodeMap::new(len, new, pieces).unwrap_or_else(|_| CodeMap::identity(len))
                })
                .collect();
            let functions: Vec<MovedFunction<'_>> = procedures
                .iter()
                .zip(&lines_of)
                .zip(&maps)
                .map(|((&(procedure, ..), &lines), map)| MovedFunction {
                    procedure,
                    lines,
                    map,
                })
                .collect();
            // An address is in its function's code if it is relocated against
            // the function's symbol.
            let in_code = |at: u32| {
                procedures
                    .iter()
                    .find(|p| (p.0..p.2).contains(&at))
                    .is_some_and(|p| p.3.is_some() && secrel.get(&at).copied() == p.3)
            };
            let result = rebuild::rebuild_debug_s(bytes, &functions, in_code, |inlinee| {
                inlinee_files.get(&inlinee).copied()
            });
            if let Ok(rebuilt) = result {
                assert!(
                    c13::section_subsections(&rebuilt.bytes).is_ok(),
                    "a rebuilt .debug$S that doesn't read"
                );
            }
        }
    }
}

fn codeview_rebuild(data: &[u8], s: &Scratch) {
    members_too(data, s, codeview_rebuild_object);
}

/// The harness's self-test target (not in [`TARGETS`]).
pub const SELFTEST: Target = Target {
    name: "selftest",
    about: "the harness's own check",
    seeds: is_any,
    run: selftest,
};

/// Every target.
pub const TARGETS: &[Target] = &[
    Target {
        name: "pe",
        about: "PE images: every dump, size by sections, info, batch",
        seeds: is_pe,
        run: pe,
    },
    Target {
        name: "coff",
        about: "COFF objects: dump, size",
        seeds: is_coff_object,
        run: coff,
    },
    Target {
        name: "ltcg",
        about: "LTCG (/GL) objects: hexcavator dump ltcg, dump, info",
        seeds: is_ltcg,
        run: ltcg,
    },
    Target {
        name: "archive",
        about: "archives (.lib, .a): dump, size by member",
        seeds: is_archive,
        run: archive,
    },
    Target {
        name: "elf",
        about: "ELF files: size by every source, disassembly",
        seeds: is_elf,
        run: elf,
    },
    Target {
        name: "macho",
        about: "Mach-O files: size by every source, disassembly",
        seeds: is_macho,
        run: macho,
    },
    Target {
        name: "wasm",
        about: "WebAssembly modules: size by every source, disassembly",
        seeds: is_wasm,
        run: wasm,
    },
    Target {
        name: "program",
        about: "ELF, Mach-O, and WebAssembly images with DWARF: every analysis of a whole program",
        seeds: is_self_described,
        run: program,
    },
    Target {
        name: "pe-program",
        about: "a PE image, with its PDB whole: every analysis of a whole program",
        seeds: is_pe_program,
        run: pe_program,
    },
    Target {
        name: "pdb-program",
        about: "a PDB, with its image whole: every analysis of a whole program",
        seeds: is_pdb_program,
        run: pdb_program,
    },
    Target {
        name: "serve",
        about: "hexcavator serve's requests: every command and option, answered once each",
        seeds: is_never,
        run: requests::serve,
    },
    Target {
        name: "mcp",
        about: "hexcavator mcp's messages: every tool and argument, answered once each",
        seeds: is_never,
        run: requests::mcp,
    },
    Target {
        name: "llvm-bitcode",
        about: "LLVM bitcode and other bitstreams: the dump, every module and body, embedded bitcode",
        seeds: is_bitcode,
        run: bitcode,
    },
    Target {
        name: "java",
        about: "Java class files: constant pool, attributes, signatures, bytecode, javap text",
        seeds: is_java,
        run: java,
    },
    Target {
        name: "zip",
        about: "ZIP archives and JARs: entries, extra fields, inflate, manifests, classes",
        seeds: is_zip,
        run: zip,
    },
    Target {
        name: "android",
        about: "APKs and other archives of bytecode: compiled XML, resource tables, signing blocks, every byte's part",
        seeds: android::is_package,
        run: android::android,
    },
    Target {
        name: "clr",
        about: ".NET assemblies and portable PDBs: metadata, signatures, IL, attributes, resources; Native AOT programs",
        seeds: is_clr,
        run: clr,
    },
    Target {
        name: "dex",
        about: "Android DEX files: ids, class data, code and its instructions, debug information, annotations, hidden-API flags",
        seeds: is_dex,
        run: dex,
    },
    Target {
        name: "pdb",
        about: "PDBs: the whole dump, types, and every debug-information query",
        seeds: is_pdb,
        run: pdb,
    },
    Target {
        name: "minidump",
        about: "minidumps as targets: threads, contexts, modules and identities, maps, memory",
        seeds: is_minidump,
        run: minidump,
    },
    Target {
        name: "core",
        about: "ELF core files as targets: notes, registers, mapped files, build IDs in memory",
        seeds: is_core,
        run: core,
    },
    Target {
        name: "macho-core",
        about: "Mach-O core files as targets: thread states, exception states, notes, images",
        seeds: is_macho,
        run: macho_core,
    },
    Target {
        name: "etl",
        about: "event trace logs: buffers, records, decompression, the merge",
        seeds: is_etl,
        run: etl,
    },
    Target {
        name: "etl-import",
        about: "trace import from ETL: kernel event decoding, stack matching, the model",
        seeds: is_etl,
        run: etl_import,
    },
    Target {
        name: "hxtrace",
        about: "trace index files",
        seeds: is_hxtrace,
        run: hxtrace,
    },
    Target {
        name: "manifest",
        about: "instrumentation manifests (WEVT_TEMPLATE) and payloads decoded by them",
        seeds: is_pe,
        run: manifest,
    },
    Target {
        name: "stacktags",
        about: "stack tag XML and folding rules",
        seeds: is_xml,
        run: stacktags,
    },
    Target {
        name: "legacy",
        about: "16-bit NE and linear (LE/LX) executables: every table, info, dump",
        seeds: is_legacy,
        run: legacy,
    },
    Target {
        name: "dwo",
        about: "split DWARF (.dwo files, .dwp packages), with their skeletons",
        seeds: is_split_dwarf,
        run: split_dwarf,
    },
    Target {
        name: "debugmap",
        about: "Mach-O objects of a debug map (no dSYM): their DWARF, addresses moved to the image's",
        seeds: is_macho,
        run: debug_map_object,
    },
    Target {
        name: "text",
        about: "link maps and linker logs",
        seeds: is_text,
        run: text,
    },
    Target {
        name: "demangle",
        about: "the MSVC, Itanium, Rust, and Swift demanglers",
        seeds: is_text,
        run: demangle,
    },
    Target {
        name: "x86",
        about: "the x86 decoder, formatter, and encoder, in 16-, 32-, and 64-bit modes",
        seeds: is_code,
        run: x86,
    },
    Target {
        name: "tablegen",
        about: "the RISC-V, LoongArch, PowerPC, MIPS, and microMIPS decoders and formatters, and their code's flow",
        seeds: is_code,
        run: tablegen,
    },
    Target {
        name: "tablegen-encode",
        about: "the RISC-V, LoongArch, PowerPC, MIPS, and microMIPS encoders: exact round trips, and machine instructions from bytes",
        seeds: is_code,
        run: tablegen_encode,
    },
    Target {
        name: "wasm-encode",
        about: "the WebAssembly encoder: exact round trips, canonical encodings, encoding choices",
        seeds: is_code,
        run: wasm_encode,
    },
    Target {
        name: "msil-encode",
        about: "the MSIL encoder: exact round trips (switch tables too), machine instructions built again",
        seeds: is_code,
        run: msil_encode,
    },
    Target {
        name: "unwind-encode",
        about: "x64 and ARM64 unwind information (and packed data): decoded and encoded back the same, edited and encoded",
        seeds: is_pe_or_coff,
        run: unwind_encode,
    },
    Target {
        name: "arm64",
        about: "the ARM64 decoder, formatter, and explainer",
        seeds: is_code,
        run: arm64,
    },
    Target {
        name: "arm32",
        about: "the AArch32 (A32 and T32) decoder and formatter",
        seeds: is_code,
        run: arm32,
    },
    Target {
        name: "arm32-encode",
        about: "the AArch32 (A32 and T32) encoders: exact and canonical round trips; machine instructions moved, unresolved, and edited",
        seeds: is_code,
        run: arm32_encode,
    },
    Target {
        name: "eh-encode",
        about: "C++ EH (FH3, FH4) and SEH tables: decoded and encoded back the same; IP-to-state maps and scope tables rebuilt from ranges",
        seeds: |p, d| is_pe(p, d) || is_coff_object(p, d),
        run: eh_encode,
    },
    Target {
        name: "query",
        about: "the query language's parser",
        seeds: is_any,
        run: query,
    },
    Target {
        name: "sourcemap",
        about: "source maps (JSON)",
        seeds: is_any,
        run: sourcemap,
    },
    Target {
        name: "saved-graph",
        about: "a saved graph of dependencies (deps --save): shown each way, compared",
        seeds: is_saved_graph,
        run: saved_graph,
    },
    Target {
        name: "dotnet-configuration",
        about: "the files beside a .NET program that say what it loads (.runtimeconfig.json, .deps.json, .config)",
        seeds: is_dotnet_configuration,
        run: dotnet_configuration,
    },
    Target {
        name: "search-order",
        about: "a search order's text (deps --order), written and read again",
        seeds: is_search_order,
        run: search_order,
    },
    Target {
        name: "der",
        about: "DER from signatures: certificates, CMS SignedData (checked), code requirements",
        seeds: is_der,
        run: der,
    },
    Target {
        name: "coff-model",
        about: "the COFF object model and import objects: read, written back the same, laid out afresh, converted",
        seeds: is_coff_or_archive,
        run: coff_model,
    },
    Target {
        name: "pe-model",
        about: "the editable PE image: written back the same, laid out afresh, read back, laid out again the same",
        seeds: is_pe,
        run: models::pe_model,
    },
    Target {
        name: "image-raise",
        about: "x64 images raised into turbonop-raise's module from a FIXUP stream of their base relocations, and lowered",
        seeds: is_pe,
        run: models::image_raise,
    },
    Target {
        name: "image-infer",
        about: "x64 and ARM64 images raised without a FIXUP stream or a PDB (tier C: references inferred, data pinned), and lowered",
        seeds: is_pe,
        run: models::image_infer,
    },
    Target {
        name: "raise",
        about: "COFF objects raised into turbonop-raise's module, and lowered back the same",
        seeds: is_coff_or_archive,
        run: raise,
    },
    Target {
        name: "codeview-rebuild",
        about: "CodeView rebuilt over moved code: each .debug$S, its functions' code in place and permuted",
        seeds: is_coff_or_archive,
        run: codeview_rebuild,
    },
    Target {
        name: "elf-model",
        about: "the ELF object model: read, written back the same (as parts too), relocations encoded again, laid out afresh",
        seeds: is_elf_or_archive,
        run: elf_model,
    },
    Target {
        name: "macho-model",
        about: "the Mach-O object model: read, written back the same, laid out afresh, given LLVM's addresses",
        seeds: is_macho_or_archive,
        run: macho_model,
    },
    Target {
        name: "object-view",
        about: "the common object view, in place and of each model (which must agree), and AnyModel",
        seeds: is_object,
        run: object_view,
    },
    Target {
        name: "images",
        about: "PE, ELF, and Mach-O images and WebAssembly modules, by their own readers: every table",
        seeds: is_image,
        run: models::images,
    },
    Target {
        name: "archive-write",
        about: "the archive writers: archives read and written again, and built (every dialect) and read back",
        seeds: is_archive_or_text,
        run: models::archive_write,
    },
    Target {
        name: "moduledef",
        about: ".def files (lib.exe's and llvm-lib's grammars), their import libraries read back, export files",
        seeds: is_def,
        run: models::moduledef,
    },
    Target {
        name: "link",
        about: "turbonop-link: a COFF object or library linked, with and without its debug information and /GUARD's tables",
        seeds: is_coff_or_archive,
        run: link::link,
    },
    Target {
        name: "link-options",
        about: "turbonop-link's command line and objects' directives: read, not linked",
        seeds: is_text,
        run: link::options,
    },
    Target {
        name: "link-def",
        about: "turbonop-link: a DLL linked with a module-definition file",
        seeds: is_def,
        run: link::definitions,
    },
    Target {
        name: "link-directives",
        about: "turbonop-link: an object's directives, linked",
        seeds: is_never,
        run: link::directives,
    },
    Target {
        name: "link-relink",
        about: "turbonop-link: a program relinked from damaged incremental state and a damaged PDB",
        seeds: is_never,
        run: link::relink,
    },
    Target {
        name: "msdelta",
        about: "Windows' binary deltas (PA30) and compressed manifests (DCM), applied to a small source",
        seeds: is_msdelta,
        run: msdelta,
    },
    Target {
        name: "xz",
        about: "xz streams (ELF MiniDebugInfo's container) and their LZMA2 data",
        seeds: is_xz,
        run: xz,
    },
];

/// The target named `name`.
pub fn target(name: &str) -> Option<&'static Target> {
    if name == SELFTEST.name {
        return Some(&SELFTEST);
    }
    TARGETS.iter().find(|t| t.name == name)
}

/// How many times an input's file is written before it is given up on (a
/// file just written can be held a while, by a virus scanner say, on a busy
/// machine).
pub const RECORD_TRIES: u32 = 1000;

/// Writes `data` to `current`, trying `tries` times: whether it was. An
/// input that isn't recorded isn't run, so that a finding's file is always
/// its own input, never the one before it.
pub fn record(current: &Path, data: &[u8], tries: u32) -> bool {
    for k in 0..tries.max(1) {
        if k > 0 {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        if std::fs::write(current, data).is_ok() {
            return true;
        }
    }
    false
}

/// The inputs a child has run, in order: a finding that needs those before
/// it (state they leave in the process: a file left mapped, a cache) is
/// replayed from them. Each is its length (four bytes, little-endian) and
/// its bytes, written before it runs.
pub struct Sequence {
    file: std::fs::File,
}

impl Sequence {
    /// A new, empty sequence at `path`.
    pub fn create(path: &Path) -> std::io::Result<Self> {
        Ok(Self {
            file: std::fs::File::create(path)?,
        })
    }

    /// Adds `data`: whether it was (an input that isn't added isn't run).
    pub fn add(&mut self, data: &[u8]) -> bool {
        use std::io::Write;
        let Ok(len) = u32::try_from(data.len()) else {
            return false;
        };
        let mut record = Vec::with_capacity(4 + data.len());
        record.extend_from_slice(&len.to_le_bytes());
        record.extend_from_slice(data);
        self.file.write_all(&record).is_ok()
    }
}

/// The inputs of a sequence's file, as many as are whole.
pub fn sequence_inputs(bytes: &[u8]) -> Vec<&[u8]> {
    let mut inputs = Vec::new();
    let mut rest = bytes;
    while let Some((len, after)) = rest.split_first_chunk::<4>() {
        let len = u32::from_le_bytes(*len) as usize;
        let Some((input, after)) = after.split_at_checked(len) else {
            break;
        };
        inputs.push(input);
        rest = after;
    }
    inputs
}
