//! What the link did, from its options or from what it left.

use super::*;

/// What a link did, from its command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Link {
    /// `/OPT:REF`: unreferenced COMDATs dropped.
    pub opt_ref: bool,
    /// `/OPT:ICF`: identical COMDATs folded.
    pub opt_icf: bool,
}

impl Link {
    /// A link whose options aren't recorded: what it dropped and folded
    /// is judged from the image (nothing it could have dropped or folded
    /// is there if it did).
    pub fn judged() -> Link {
        Link {
            opt_ref: false,
            opt_icf: false,
        }
    }

    /// A link whose options aren't recorded, judged from what it left
    /// (`image`, and `debug`'s [`turbonop_debuginfo::DiscardedFunctions`]):
    /// it folded identical functions if functions of different names from
    /// different compilands are at one address, or a function it dropped
    /// still has its symbol (folded symbols are the kept one's); it
    /// collected unreferenced ones if a function it dropped has no symbol.
    /// (Without a symbol table to tell, dropped functions say neither.)
    ///
    /// Mach-O: functions of different names at one address in its symbol
    /// table were folded (ld64.lld's ICF keeps each one's symbol; a
    /// Mach-O compiler makes no aliases). And Apple's ld folds them unless
    /// given `-no_deduplicate`, which clang gives it when it links at
    /// `-O0` or `-O1`: it's taken to have, unless every object whose
    /// options are recorded was compiled so (`compiled`).
    pub fn evidence(
        image: &turbonop_image::AnyImage<'_>,
        debug: &turbonop_debuginfo::DebugInfo<'_>,
        compiled: &turbonop_references::compiled::Compiled,
    ) -> Link {
        let mut link = Link::judged();
        if let Ok(Some(d)) = debug.discarded_functions() {
            // (A dropped function kept code calls was folded: mold keeps no
            // symbol of it, as it keeps none of what it collects.)
            let defined = defined_functions(image, debug);
            link.opt_icf = d.shared || calls_folded(&d, defined.as_ref());
            if let Some(defined) = defined {
                link.judge_dropped(&d, &defined);
            }
        }
        if image.macho().is_some() {
            link.opt_icf |= macho_folded(image);
            // (rustc's objects don't say, nor how clang was given to link.)
            if Toolchain::of(image, Some(debug)) == Toolchain::AppleLd
                && !compiled.unoptimized()
                && !compiled.only_rust()
            {
                link.opt_icf = true;
            }
        }
        link
    }

    /// Whether it folded or collected the functions it dropped, by the names
    /// its symbol table has (`defined`; see [`Link::evidence`]).
    pub(super) fn judge_dropped(
        &mut self,
        d: &turbonop_debuginfo::DiscardedFunctions,
        defined: &rustc_hash::FxHashSet<Vec<u8>>,
    ) {
        for name in d.dropped.iter().filter(|n| !d.called.contains(n)) {
            if !defined.contains(name.as_bytes()) {
                self.opt_ref = true;
            } else if !turbonop_demangle::rust::is_rust(name) {
                // (rustc merges a unit's identical functions itself, leaving
                // their names: no sign of the linker's doing so.)
                self.opt_icf = true;
            }
        }
    }

    /// The options `command` (the linker's arguments) gives, with the
    /// linker's defaults: `/OPT:REF` and `/OPT:ICF` without `/DEBUG`, and
    /// neither with it; `/OPT:REF` (or `/OPT:ICF`) given explicitly, and
    /// `/OPT:ICF` along with `/OPT:REF` unless `NOICF`.
    pub fn from_command_line(command: &str) -> Link {
        let mut debug = false;
        let (mut opt_ref, mut opt_icf) = (None, None);
        for arg in split_args(command) {
            let Some(arg) = arg.strip_prefix(['/', '-']) else {
                continue;
            };
            let upper = arg.to_ascii_uppercase();
            if upper == "DEBUG" || upper.starts_with("DEBUG:") {
                debug = upper != "DEBUG:NONE";
            } else if let Some(opts) = upper.strip_prefix("OPT:") {
                for o in opts.split(',') {
                    match o {
                        "REF" => {
                            opt_ref = Some(true);
                            opt_icf.get_or_insert(true);
                        }
                        "NOREF" => opt_ref = Some(false),
                        "NOICF" => opt_icf = Some(false),
                        o if o == "ICF" || o.starts_with("ICF=") => opt_icf = Some(true),
                        _ => {}
                    }
                }
            }
        }
        Link {
            opt_ref: opt_ref.unwrap_or(!debug),
            opt_icf: opt_icf.unwrap_or(!debug),
        }
    }
}

/// Whether kept code calls a function that was dropped, by the names the
/// symbol table has (`defined`, if there is one), other than by a copy the
/// compiler made of it (`f.part.0`, `f.isra.0`), which the DWARF doesn't
/// describe.
pub(super) fn calls_folded(
    d: &turbonop_debuginfo::DiscardedFunctions,
    defined: Option<&rustc_hash::FxHashSet<Vec<u8>>>,
) -> bool {
    if d.called.is_empty() {
        return false;
    }
    let copied: rustc_hash::FxHashSet<&[u8]> = defined
        .into_iter()
        .flatten()
        .filter_map(|n| {
            n.split(|&c| c == b'.')
                .next()
                .filter(|of| of.len() < n.len())
        })
        .collect();
    d.called.iter().any(|n| !copied.contains(n.as_bytes()))
}

/// Whether a Mach-O image's symbol table has functions of different names
/// at one address (ICF folded them).
pub(super) fn macho_folded(image: &turbonop_image::AnyImage<'_>) -> bool {
    use turbonop_image::{SymbolKind, SymbolSource};
    let mut at: rustc_hash::FxHashMap<u64, &[u8]> = rustc_hash::FxHashMap::default();
    for s in image.symbols() {
        if s.kind != SymbolKind::Function || s.source != SymbolSource::SymbolTable {
            continue;
        }
        match at.entry(s.address) {
            std::collections::hash_map::Entry::Occupied(e) if *e.get() != s.name => return true,
            std::collections::hash_map::Entry::Occupied(_) => {}
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(s.name);
            }
        }
    }
    false
}

/// The names of the functions an image's full symbol table defines (its
/// own, or its debug file's if it has none; a Mach-O image's less the `_`
/// prefix C names take), if it has one: of any format (see
/// [`turbonop_image::AnyImage::symbols`]).
pub(super) fn defined_functions(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
) -> Option<rustc_hash::FxHashSet<Vec<u8>>> {
    use turbonop_image::{SymbolKind, SymbolSource};
    let of = |image: &turbonop_image::AnyImage<'_>| -> Option<rustc_hash::FxHashSet<Vec<u8>>> {
        // (A C name as its source has it: a Mach-O one less its `_`, and
        // a Mach-O name without one isn't C's.)
        let c_prefix = image.symbol_prefix().as_bytes();
        let names: rustc_hash::FxHashSet<Vec<u8>> = image
            .symbols()
            .into_iter()
            .filter(|s| {
                s.kind == SymbolKind::Function
                    && matches!(s.source, SymbolSource::SymbolTable | SymbolSource::Names)
            })
            .filter_map(|s| s.name.strip_prefix(c_prefix))
            .filter(|n| !n.is_empty())
            .map(<[u8]>::to_vec)
            .collect();
        (!names.is_empty()).then_some(names)
    };
    of(image).or_else(|| {
        // (A stripped ELF image: its debug file's symbol table.)
        let data = debug.dwarf()?.file_data();
        of(&turbonop_image::AnyImage::parse(data).ok()?)
    })
}

/// Splits a command line into arguments: by spaces, but not inside quotes.
pub(super) fn split_args(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut arg = String::new();
    let mut quoted = false;
    for c in command.chars() {
        match c {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => {
                if !arg.is_empty() {
                    out.push(std::mem::take(&mut arg));
                }
            }
            c => arg.push(c),
        }
    }
    if !arg.is_empty() {
        out.push(arg);
    }
    out
}

/// Whether `library` (a library, or an object or source file) is one of
/// the toolset's, the system's, or the SDK's: its objects aren't rebuilt
/// with other options. MSVC's and the Windows SDK's; a Unix system's C
/// library and startup files, the compiler's runtime (libgcc,
/// compiler-rt) and C++ library (libstdc++, libc++), Apple's SDK, and
/// Rust's standard library, by their libraries' names or their sources'
/// paths (as DWARF names them).
pub(crate) fn system_library(library: &str) -> bool {
    let lower = library.to_ascii_lowercase().replace('\\', "/");
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    // (A library member, `libc.a(printf.o)`: the library's.)
    let file = file.split('(').next().unwrap_or(file);
    const NAMES: [&str; 14] = [
        "msvcrt.lib",
        "msvcrtd.lib",
        "libcmt.lib",
        "libcmtd.lib",
        "vcruntime.lib",
        "vcruntimed.lib",
        "libvcruntime.lib",
        "libvcruntimed.lib",
        "ucrt.lib",
        "ucrtd.lib",
        "libucrt.lib",
        "libucrtd.lib",
        "msvcprt.lib",
        "libcpmt.lib",
    ];
    // A Unix system's: startup files, and libraries by their names' stems.
    const STARTUP: [&str; 10] = [
        "crt1.o",
        "scrt1.o",
        "rcrt1.o",
        "gcrt1.o",
        "crti.o",
        "crtn.o",
        "crtbegin.o",
        "crtend.o",
        "crtbegins.o",
        "crtends.o",
    ];
    const LIBRARIES: [&str; 18] = [
        "libc",
        "libm",
        "libpthread",
        "libdl",
        "librt",
        "libc_nonshared",
        "libgcc",
        "libgcc_eh",
        "libgcc_s",
        "libstdc++",
        "libsupc++",
        "libc++",
        "libc++abi",
        "libunwind",
        "libcompiler_rt",
        "libssp_nonshared",
        "libatomic",
        "libsystem",
    ];
    let stem = file.split('.').next().unwrap_or(file);
    NAMES.contains(&file)
        || STARTUP.contains(&file)
        || LIBRARIES.contains(&stem)
        || stem.starts_with("libclang_rt")
        || lower.contains("/microsoft visual studio/")
        || lower.contains("/windows kits/")
        || lower.contains("/vctools/")
        || lower.starts_with("import:")
        // Sources' paths: glibc's (sysdeps/, csu/), musl's, compiler-rt's,
        // libc++'s, libstdc++'s, Apple's SDK's, Rust's library (/rustc/).
        || ["/sysdeps/", "/csu/", "/musl/", "/compiler-rt/", "/libcxx/", "/libcxxabi/", "/libstdc++-v3/", "/libgcc/", "/rustc/", "/rustlib/", "/com.apple.xbs/", ".sdk/usr/"]
            .iter()
            .any(|p| lower.contains(p))
        || lower.starts_with("sysdeps/")
        || lower.starts_with("csu/")
}
