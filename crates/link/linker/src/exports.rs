//! A DLL's exports: what `/EXPORT`, objects' `/EXPORT` directives, and a
//! `.def` file's `EXPORTS` ask for; their ordinals; and the export
//! directory (`.edata`) that lists them.

use crate::address::Rva;
use crate::diagnostic::{Code, Diagnostic};
use crate::index::GlobalId;
use turbonop_coff_object::import_object::ImportNameType;

use crate::config::{Config, Export};

/// A `.def` file, read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DefFile {
    /// `LIBRARY name` or `NAME name`: the name, its directory taken away.
    pub name: Option<String>,
    /// The name with the extension it is given if it has none (`.dll` for
    /// `LIBRARY`, `.exe` for `NAME`).
    pub output: Option<String>,
    /// Whether the statement was `LIBRARY` (a DLL).
    pub library: bool,
    /// `LIBRARY name BASE=n`.
    pub base: Option<u64>,
    /// `WINDOWAPI` (Windows) or `WINDOWCOMPAT` (Console): the image's
    /// subsystem, unless `/SUBSYSTEM` says.
    pub subsystem: Option<crate::config::Subsystem>,
    /// `EXPORTS`: each name once, the first given.
    pub exports: Vec<Export>,
    /// The ordinals of exports given again (dropped): they count in the
    /// ordinals' range (see [`finish`]).
    pub dropped_ordinals: Vec<u16>,
    /// `HEAPSIZE [reserve][,commit]`, the first.
    pub heap: Option<(Option<u64>, Option<u64>)>,
    /// `STACKSIZE [reserve][,commit]`, the first.
    pub stack: Option<(Option<u64>, Option<u64>)>,
    /// `VERSION major[.minor]`, the last.
    pub version: Option<(u16, u16)>,
    /// `SECTIONS`: each section given attributes, as `/SECTION` gives
    /// them.
    pub sections: Vec<crate::config::SectionAttributes>,
    /// What the statements but `EXPORTS` ask for, as options, each after a
    /// space, in their order (` /STACK:65536 /DLL /OUT:x.dll`): the export
    /// object's directives.
    pub directives: String,
}

/// Reads a `.def` file's text (`shown`, its name in messages) as link.exe
/// 14.52 reads it, which is as lib.exe does (measured, on every case of
/// `turbonop-moduledef`'s grammar): [`turbonop_moduledef::parse_reporting`].
/// Its messages, in order: warnings (LNK4017 for a statement it doesn't
/// support, LNK4275 for a second `LIBRARY` or `NAME`, LNK4093 for a
/// name's directory, LNK4087 for `CONSTANT`, LNK4197 for an export given
/// again otherwise), then, if the file can't be read, the error that ends
/// it (LNK1118 for a syntax error, LNK1119 for an ordinal, LNK1229 for a
/// commit larger than the reserve), about `shown(line)`. Two exports with
/// one ordinal are left to [`finish`] (LNK1121, with the command line's).
pub fn parse_def(text: &str, shown: &str) -> (DefFile, Vec<Diagnostic>) {
    use turbonop_moduledef::{ParseError, Statement, Warning};
    let (read, error) = turbonop_moduledef::parse_reporting(text.as_bytes());
    let string = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let at = |line: usize| format!("{shown}({line})");
    let mut messages: Vec<Diagnostic> = read
        .warnings
        .iter()
        .map(|w| match *w {
            Warning::Ignored { line, statement } => Diagnostic::warning(
                Code::STATEMENT_NOT_FOR_MACHINE,
                format!(
                    "{} means nothing for this machine; skipped",
                    string(statement)
                ),
            )
            .about_as_given(&at(line)),
            Warning::SecondModule { line } => Diagnostic::warning(
                Code::STATEMENT_OUT_OF_ORDER,
                "a second LIBRARY or NAME; skipped",
            )
            .about_as_given(&at(line)),
            Warning::DirectoryIgnored { line } => Diagnostic::warning(
                Code::DIRECTORY_IN_NAME,
                "only the file name counts in a module's name; its path is dropped",
            )
            .about_as_given(&at(line)),
            Warning::Constant { line } => Diagnostic::warning(
                Code::CONSTANT_IS_OLD,
                "CONSTANT is an old spelling; write DATA",
            )
            .about_as_given(&at(line)),
            Warning::DuplicateExport { name, .. } => {
                Diagnostic::warning(Code::EXPORTED_TWICE, repeated_message(&string(name)))
                    .about_as_given(shown)
            }
        })
        .collect();
    let syntax = |line: usize, word: &[u8]| {
        Diagnostic::error(
            Code::STATEMENT_SYNTAX,
            format!("syntax error in '{}' statement", string(word)),
        )
        .about_as_given(&at(line))
    };
    match error {
        None | Some(ParseError::DuplicateOrdinal { .. }) => {}
        Some(ParseError::Syntax { line, word }) => messages.push(syntax(line, word)),
        Some(ParseError::InvalidOrdinal { line, text }) => messages.push(
            Diagnostic::error(
                Code::BAD_ORDINAL,
                format!("not an export ordinal: '{}'", string(text)),
            )
            .about_as_given(&at(line)),
        ),
        Some(ParseError::CommitAboveReserve { line }) => {
            let word = read.statements.last().map_or("STACKSIZE", |s| match s {
                Statement::Heap(_) => "HEAPSIZE",
                _ => "STACKSIZE",
            });
            messages.push(
                Diagnostic::error(
                    Code::COMMIT_ABOVE_RESERVE,
                    format!("more memory committed than reserved by '{word}'"),
                )
                .about_as_given(&at(line)),
            );
        }
    }
    // (A commit alone, above the default reserve: link.exe refuses the
    // `/STACK` or `/HEAP` it makes of it, LNK1229, after writing the import
    // library; refused here as the file is read.)
    if error.is_none()
        && let Some(word) = read.statements.iter().find_map(|st| match st {
            Statement::Heap(h) if commit_above_default(h) => Some("HEAPSIZE"),
            Statement::Stack(h) if commit_above_default(h) => Some("STACKSIZE"),
            _ => None,
        })
    {
        messages.push(
            Diagnostic::error(
                Code::COMMIT_ABOVE_RESERVE,
                format!("more memory committed than reserved by '{word}'"),
            )
            .about_as_given(shown),
        );
    }
    let mut def = DefFile::default();
    if let Some(m) = &read.module {
        def.library = m.kind == turbonop_moduledef::ModuleKind::Library;
        def.base = m.base;
        def.name = m.name.as_deref().map(string);
        def.output = m.name.as_ref().map(|_| string(&m.file_name(b"")));
        def.subsystem = if m.windowapi {
            Some(crate::config::Subsystem::Windows)
        } else if m.windowcompat {
            Some(crate::config::Subsystem::Console)
        } else {
            None
        };
    }
    // Each name's first entry; the ordinals of the others count in the
    // range.
    let mut first: turbonop_hash::Set<&[u8]> = turbonop_hash::Set::default();
    for e in &read.entries {
        if !first.insert(e.name) {
            def.dropped_ordinals.extend(e.ordinal);
            continue;
        }
        def.exports.push(Export {
            name: string(e.name),
            // (`a=` exports `a`.)
            internal: e.internal.filter(|i| !i.is_empty()).map(string),
            ordinal: e.ordinal,
            noname: e.noname,
            data: e.kind == turbonop_moduledef::ExportKind::Data,
            constant: e.kind == turbonop_moduledef::ExportKind::Constant,
            private: e.private,
            export_as: e.export_as.map(string),
            symbol: None,
            as_symbol: false,
        });
    }
    // The first HEAPSIZE and STACKSIZE count (measured), the last VERSION.
    for st in &read.statements {
        match st {
            Statement::Heap(h) if def.heap.is_none() => def.heap = Some((h.reserve, h.commit)),
            Statement::Stack(h) if def.stack.is_none() => {
                def.stack = Some((h.reserve, h.commit));
            }
            _ => {}
        }
    }
    def.version = read.version.map(|v| (v.major, v.minor));
    for section in &read.sections {
        let letters = section.letters();
        if letters.is_empty() {
            continue;
        }
        let option = format!("{},{}", string(section.name), string(&letters));
        if let Ok(a) = crate::config::SectionAttributes::parse(&option) {
            def.sections.push(a);
        }
    }
    def.directives = string(&turbonop_moduledef::exp::directives(&read, b""));
    (def, messages)
}

/// Whether `HEAPSIZE`'s or `STACKSIZE`'s `sizes` commit more than the
/// default reserve, giving no reserve.
fn commit_above_default(sizes: &turbonop_moduledef::Sizes) -> bool {
    sizes.reserve.is_none()
        && sizes
            .commit
            .is_some_and(|c| c > crate::config::DEFAULT_RESERVE)
}

/// Applies a `.def` file to the configuration (the command line's options
/// win where both say, but for exports: see [`settle`]). `LIBRARY`'s name
/// without an extension is a `.dll`'s, `NAME`'s an `.exe`'s: the DLL's
/// name in the export directory, the export object's `/OUT`, and the
/// output's without `/OUT`.
pub fn apply_def(c: &mut Config, def: &DefFile) {
    c.exports.splice(0..0, def.exports.iter().cloned());
    c.def_file.exports += def.exports.len();
    c.def_file.dropped_ordinals.extend(&def.dropped_ordinals);
    if def.library {
        c.dll = true;
    }
    if !def.directives.is_empty() {
        c.def_file.directives = Some(def.directives.clone());
    }
    if let Some(output) = &def.output {
        c.def_file.library_name = Some(output.clone());
        if c.out.is_none() {
            c.found.image = Some(output.into());
        }
    }
    if c.base.is_none() {
        c.base = def.base;
    }
    if c.subsystem.is_none() {
        c.subsystem = def.subsystem;
    }
    let default =
        |s: (u64, Option<u64>), d: (Option<u64>, Option<u64>)| (d.0.unwrap_or(s.0), d.1.or(s.1));
    if let Some(h) = def.heap
        && !c.heap_given
    {
        c.heap = default(c.heap, h);
    }
    if let Some(s) = def.stack
        && !c.stack_given
    {
        c.stack = default(c.stack, s);
    }
    if let Some(v) = def.version
        && c.version == (0, 0)
    {
        c.version = v;
    }
    c.sections.extend(def.sections.iter().cloned());
}

/// The first ordinal given twice (link.exe's LNK1121), of the exports
/// merged as [`finish`] merges them.
pub fn repeated_ordinal(exports: &[Export]) -> Option<u16> {
    let mut seen = turbonop_hash::Set::default();
    let mut used = turbonop_hash::Set::default();
    for e in exports {
        if seen.insert(e.name.as_str())
            && let Some(o) = e.ordinal
            && !used.insert(o)
        {
            return Some(o);
        }
    }
    None
}

/// The exports, merged (the first of each name wins, as link.exe keeps
/// the first and warns, LNK4197: by the name, not what `EXPORTAS` exports
/// it as) and given ordinals: explicit ones kept, the others, in their
/// imports' symbols' order ([`import_symbol`]), the free ones from the
/// smallest given (with `reserved`, the `.def`'s dropped repeats'
/// ordinals; 1 if none) up, as link.exe numbers them.
pub fn finish(exports: &[Export], reserved: &[u16]) -> Result<Vec<Export>, Diagnostic> {
    if let Some(o) = repeated_ordinal(exports) {
        return Err(Diagnostic::error(
            Code::ORDINAL_TWICE,
            format!("two exports have ordinal {o}"),
        ));
    }
    let mut seen = turbonop_hash::Set::default();
    let mut out: Vec<Export> = Vec::new();
    for e in exports {
        if seen.insert(e.name.clone()) {
            out.push(e.clone());
        }
    }
    let mut used: turbonop_hash::Set<u16> = out.iter().filter_map(|e| e.ordinal).collect();
    let mut next = out
        .iter()
        .filter_map(|e| e.ordinal)
        .chain(reserved.iter().copied())
        .min()
        .unwrap_or(1);
    let mut unnumbered: Vec<usize> = (0..out.len())
        .filter(|&i| out[i].ordinal.is_none())
        .collect();
    // (Too few free from there up to 65535: from as far below as makes
    // enough, as link.exe 14.52 numbers them.)
    let mut free = (next..=u16::MAX).filter(|o| !used.contains(o)).count();
    while free < unnumbered.len() && next > 1 {
        next -= 1;
        free += usize::from(!used.contains(&next));
    }
    // (By their imports' symbols, decorated as found: x86's `@f@8`,
    // `g@@4`, `_a@8`, `_c` in that order.)
    let symbols: Vec<String> = out.iter().map(import_symbol).collect();
    unnumbered.sort_by(|&a, &b| symbols[a].cmp(&symbols[b]));
    for i in unnumbered {
        while used.contains(&next) {
            next = next.checked_add(1).ok_or_else(too_many)?;
        }
        out[i].ordinal = Some(next);
        used.insert(next);
    }
    Ok(out)
}

/// Whether the import library would have more objects than it can, three and
/// one for each export: past 65,535 link.exe fails (LNK1189), even with
/// /NOIMPLIB, and writes no image.
pub(crate) fn are_too_many(table: &ExportTable) -> bool {
    let exports = &table.directory.exports;
    3 + exports.iter().filter(|e| !e.private).count() > 0xFFFF
}

/// More exports than there are ordinals, or than an import library has room
/// for (LNK1189).
pub(crate) fn too_many() -> Diagnostic {
    Diagnostic::error(
        Code::TOO_MANY_LIBRARY_OBJECTS,
        "an import library can't hold more than 65535 objects",
    )
}

/// LNK4197's message (link.exe keeps the first of an export's names).
pub fn repeated_message(name: &str) -> String {
    format!("'{name}' is exported more than once; the first export counts")
}

/// Whether an object's export (a directive's, `later`) says otherwise than
/// the first of its name, as link.exe 14.52 sees it (LNK4197): it gives
/// another ordinal, adds `NONAME` or `PRIVATE`, differs in `DATA`, or
/// names another symbol as written (`f` and `f=f` differ); `EXPORTAS` only
/// against a `.def`'s or the command line's (`first_given`), never
/// against another object's.
pub fn directive_differs(first: &Export, later: &Export, first_given: bool) -> bool {
    later.ordinal.is_some_and(|o| first.ordinal != Some(o))
        || (later.noname && !first.noname)
        || (later.private && !first.private)
        || later.data != first.data
        || later.internal != first.internal
        || (first_given && later.export_as != first.export_as)
}

/// The export of the `.def` file's or the command line's (the first
/// `given` of `exports`) that an object's export `read` is, by its
/// undecorated name ([`crate::resolve::undecorated`]), when no export has
/// its name as written: x86's `/EXPORT:_f` is `.def`'s `f`, `_g@4` and
/// `@g@4` are `g`, and on every machine `?h@@YAHH@Z` is `h`. link.exe
/// 14.52 keeps the given export as it is, says nothing (not LNK4197, even
/// when the two differ), and counts the object's ordinal in the ordinals'
/// range, as a `.def` file's repeat's (measured). Objects' exports aren't
/// matched so with each other.
pub fn given_by_undecorated_name(
    names: &mut ExportNames,
    exports: &[Export],
    given: usize,
    read: &Export,
    x86: bool,
) -> Option<usize> {
    // (Most links give none, or names undecorated: nothing to look up.)
    if given == 0 {
        return None;
    }
    let undecorated = crate::resolve::undecorated(read.name.as_bytes(), x86);
    if undecorated == read.name.as_bytes() {
        return None;
    }
    let undecorated = std::str::from_utf8(undecorated).ok()?;
    names
        .first(exports, undecorated)
        .filter(|&first| first < given)
}

/// The exports' names, for finding the first of a name as objects'
/// directives add exports (the index grows with the list; exports are
/// only ever added after it, never removed from what it covers).
#[derive(Default)]
pub struct ExportNames {
    first: turbonop_hash::Map<String, usize>,
    covered: usize,
}

impl ExportNames {
    /// The first export in `exports` named `name`.
    pub fn first(&mut self, exports: &[Export], name: &str) -> Option<usize> {
        for (i, e) in exports.iter().enumerate().skip(self.covered) {
            self.first.entry(e.name.clone()).or_insert(i);
        }
        self.covered = self.covered.max(exports.len());
        self.first.get(name).copied()
    }
}

/// Drops each export from `from` on whose name an earlier one exports
/// (link.exe keeps the first): LNK4197 for each that differs at all, about
/// `source` (the `.def` file; `None`: the command line). The dropped ones'
/// ordinals go to `dropped_ordinals`.
pub fn drop_repeated(
    exports: &mut Vec<Export>,
    from: usize,
    source: Option<&str>,
    dropped_ordinals: &mut Vec<u16>,
) -> Vec<Diagnostic> {
    let mut seen: turbonop_hash::Map<String, usize> = exports[..from]
        .iter()
        .enumerate()
        .map(|(i, e)| (e.name.clone(), i))
        .collect();
    let mut warnings = Vec::new();
    for e in exports.split_off(from) {
        match seen.get(&e.name) {
            Some(&first) => {
                dropped_ordinals.extend(e.ordinal);
                if exports[first] != e {
                    let w = Diagnostic::warning(Code::EXPORTED_TWICE, repeated_message(&e.name));
                    warnings.push(match source {
                        Some(s) => w.about_as_given(s),
                        None => w,
                    });
                }
            }
            None => {
                seen.insert(e.name.clone(), exports.len());
                exports.push(e);
            }
        }
    }
    warnings
}

/// link.exe's LNK4102 for an export named for a deleting destructor
/// (`??_G`, `??_E`): the program that imports it would free the memory with
/// this image's `operator delete`.
pub fn deleting_destructor(e: &Export) -> Option<Diagnostic> {
    if !e.name.starts_with("??_G") && !e.name.starts_with("??_E") {
        return None;
    }
    let shown = turbonop_demangle::Demangler::new()
        .demangle(&e.name, 0)
        .unwrap_or_else(|| e.name.clone());
    Some(Diagnostic::warning(
        Code::DELETING_DESTRUCTOR_EXPORTED,
        format!(
            "'{shown}' is a deleting destructor: exporting it can make callers free memory from the wrong heap"
        ),
    ))
}

/// The exports as link.exe takes them, before the objects': the `.def`
/// file's (`def_exports`, about `def`), then the command line's
/// (`Found::option_exports`), each name once ([`drop_repeated`]): the `.def`
/// file's warnings and the command line's.
pub fn settle(c: &mut Config, def: Option<&str>) -> (Vec<Diagnostic>, Vec<Diagnostic>) {
    let options = c.exports.split_off(c.def_file.exports);
    let mut dropped = Vec::new();
    let mut def_warnings = drop_repeated(&mut c.exports, 0, def, &mut dropped);
    def_warnings.extend(c.exports.iter().filter_map(|e| {
        let w = deleting_destructor(e)?;
        Some(match def {
            Some(def) => w.about_as_given(def),
            None => w,
        })
    }));
    c.def_file.dropped_ordinals.extend(dropped);
    c.def_file.exports = c.exports.len();
    c.exports.extend(options);
    // (The command line's dropped ordinals count for nothing.)
    let mut option_warnings =
        drop_repeated(&mut c.exports, c.def_file.exports, None, &mut Vec::new());
    option_warnings.extend(
        c.exports[c.def_file.exports..]
            .iter()
            .filter_map(deleting_destructor),
    );
    c.found.option_exports = c.exports.len() - c.def_file.exports;
    (def_warnings, option_warnings)
}

/// The symbol a forwarder (`f=other.g`) needs defined, in an object or in a
/// library (no member is loaded for it), as link.exe does:
/// what follows its last `.` (`g`), or for one by ordinal (`other.#5`)
/// the export's own name. `None` for an export that isn't one.
pub fn forwarded_symbol(e: &Export) -> Option<&str> {
    let (_, after) = e.internal.as_deref()?.rsplit_once('.')?;
    Some(if after.starts_with('#') {
        &e.name
    } else {
        after
    })
}

/// The name an export is exported by: `EXPORTAS`'s, or its name (but
/// for an undecorated match's, the import's name, its name to its first
/// `@`: `/EXPORT:f@4=g`, `g` found as `_g@4`, exports `f`, as link.exe
/// exports it; an x86 directive's `_f`, `f`).
pub fn exported_name(e: &Export) -> &str {
    match &e.export_as {
        Some(a) => a,
        None => match name_type(e) {
            ImportNameType::Undecorate if !e.as_symbol => {
                e.name.split('@').next().unwrap_or_default()
            }
            ImportNameType::NoPrefix if e.as_symbol => &e.name[1..],
            _ => &e.name,
        },
    }
}

/// The symbol an export is looked up by: what it exports
/// (`name=internal`'s `internal`), or its name.
pub fn given(e: &Export) -> &str {
    e.internal.as_deref().unwrap_or(&e.name)
}

/// The symbol an export is: as found ([`Export::symbol`]), else as given
/// (a forwarder's target, which is none of this image's).
pub fn target(e: &Export) -> &str {
    e.symbol
        .as_deref()
        .filter(|_| forwarded_symbol(e).is_none())
        .unwrap_or_else(|| given(e))
}

/// Whether a name given for an export is decorated (has an `@`: `_f@4`,
/// `@f@4`, `?f@@YAXXZ`, `f@@4`), and so is looked up as it is, on every
/// machine; an undecorated one (`f`) is x86's `_f`, or else the one
/// symbol whose undecorated name it is (see
/// [`crate::resolve::undecorated`]), as link.exe finds it.
pub fn decorated(name: &str) -> bool {
    name.contains('@')
}

/// What is before and after the name given in the symbol found
/// ([`Export::symbol`]), when that isn't it: a prefix (`_`, `@`, `?`, or
/// none) and a suffix (from the `@` after the name, `@4`, `@@YAXXZ`). A
/// forwarder's are its target's: `/EXPORT:f=other.g` with `_g@4` in a
/// library is `_f@4`.
fn decoration(e: &Export) -> Option<(&str, &str)> {
    let given = forwarded_symbol(e).unwrap_or_else(|| given(e));
    let symbol = e.symbol.as_deref()?;
    if symbol == given {
        return None;
    }
    let (prefix, rest) = symbol.split_at_checked(usize::from(!symbol.starts_with(given)))?;
    Some((prefix, rest.strip_prefix(given)?))
}

/// The import library's name type for an export imported by name (see
/// [`import_symbol`]): the symbol's name is the name it imports
/// (`Name`), without its first character (`NoPrefix`: `_f`, `f`),
/// without its first character if `_`, `@` or `?` and to the first `@`
/// after it (`Undecorate`: `_f@4`, `@f@4`, `?f@@YAXXZ`, `f`), or the name
/// `EXPORTAS` gives (`ExportAs`).
pub fn name_type(e: &Export) -> ImportNameType {
    if e.export_as.is_some() {
        return ImportNameType::ExportAs;
    }
    if e.as_symbol {
        return if e.name.starts_with('_') && !decorated(&e.name) {
            ImportNameType::NoPrefix
        } else {
            ImportNameType::Name
        };
    }
    match decoration(e) {
        None => ImportNameType::Name,
        Some((prefix, suffix)) => {
            if !suffix.is_empty() || matches!(prefix, "@" | "?") {
                ImportNameType::Undecorate
            } else if !prefix.is_empty() {
                ImportNameType::NoPrefix
            } else {
                ImportNameType::Name
            }
        }
    }
}

/// The symbol an export's import is (`__imp_` and it): its name, with the
/// decoration of the symbol it was found as when that isn't the name
/// given, as link.exe names it (`/EXPORT:f` found as `_f@4`: `_f@4`;
/// `/EXPORT:g=f`, `_g@4`; `/EXPORT:g=_f@4`, decorated: `g`).
pub fn import_symbol(e: &Export) -> String {
    if e.as_symbol {
        return e.name.clone();
    }
    match decoration(e) {
        None => e.name.clone(),
        Some((prefix, suffix)) => format!("{prefix}{}{suffix}", e.name),
    }
}

/// A forwarder's target (`/EXPORT:f=other.g` names `other.g`, a function
/// of another DLL, even if `other.g` is a symbol too).
pub fn forwarder(e: &Export) -> Option<&str> {
    e.internal.as_deref().filter(|target| target.contains('.'))
}

/// The export directory's layout: its size, and where each part is.
#[derive(Clone, Debug)]
pub struct Directory {
    /// The exports, in ordinal order.
    pub exports: Vec<Export>,
    /// The lowest ordinal.
    pub base: u16,
    /// Address table entries (highest ordinal - base + 1).
    pub functions: u32,
    /// Named exports, sorted by name: (name, index in `exports`).
    pub names: Vec<(String, usize)>,
    /// The size of the directory and everything it holds.
    pub size: u32,
    /// Per export: its forwarder string, if it is one.
    pub forwarders: Vec<Option<String>>,
}

/// Plans the export directory for `exports` (from [`finish`]), with
/// `forwarders[i]` the forwarder string of export `i`, if it is one; the
/// ordinals' range takes in `reserved` too (the `.def`'s dropped repeats'
/// ordinals, as link.exe's: empty slots).
pub fn plan(
    exports: Vec<Export>,
    dll_name: &str,
    forwarders: &[Option<String>],
    reserved: &[u16],
) -> Directory {
    let ordinals = || {
        exports
            .iter()
            .filter_map(|e| e.ordinal)
            .chain(reserved.iter().copied())
    };
    let base = ordinals().min().unwrap_or(1);
    let max = ordinals().max().unwrap_or(0);
    let functions = u32::from(max.saturating_sub(base)) + u32::from(!exports.is_empty());
    let mut names: Vec<(String, usize)> = exports
        .iter()
        .enumerate()
        .filter(|(_, e)| !e.noname)
        .map(|(i, e)| (exported_name(e).to_owned(), i))
        .collect();
    names.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut size = 40 + functions * 4 + crate::n32(names.len()) * 6;
    size += crate::n32(dll_name.len()) + 1;
    for (n, _) in &names {
        size += crate::n32(n.len()) + 1;
    }
    for f in forwarders.iter().flatten() {
        size += crate::n32(f.len()) + 1;
    }
    Directory {
        exports,
        base,
        functions,
        names,
        size,
        forwarders: forwarders.to_vec(),
    }
}

impl Directory {
    /// Where each export's strings are: its name (if it has one) and its
    /// forwarder's (if it is one), offsets in the directory. As link.exe
    /// lays them out: after the DLL's name, by export in the order of
    /// their names (not what `EXPORTAS` exports them as; decorated as
    /// their imports' symbols, [`import_symbol`]: x86's `@f@8` before
    /// `_a@4`), each's name then its forwarder.
    fn strings(&self, dll_name: &str) -> (Vec<Option<u32>>, Vec<Option<u32>>) {
        let names_at = 40 + self.functions * 4;
        let ordinals_at = names_at + crate::n32(self.names.len()) * 4;
        let mut at =
            ordinals_at + crate::n32(self.names.len()) * 2 + crate::n32(dll_name.len()) + 1;
        let mut order: Vec<usize> = (0..self.exports.len()).collect();
        order.sort_by_cached_key(|&i| import_symbol(&self.exports[i]));
        let mut name_at = vec![None; self.exports.len()];
        let mut forwarder_at = vec![None; self.exports.len()];
        for i in order {
            let e = &self.exports[i];
            if !e.noname {
                name_at[i] = Some(at);
                at += crate::n32(exported_name(e).len()) + 1;
            }
            if let Some(f) = &self.forwarders[i] {
                forwarder_at[i] = Some(at);
                at += crate::n32(f.len()) + 1;
            }
        }
        (name_at, forwarder_at)
    }

    /// The forwarders' strings' offsets in the directory, by export.
    pub fn forwarder_offsets(&self, dll_name: &str) -> Vec<Option<u32>> {
        self.strings(dll_name).1
    }

    /// The export object's symbols (link.exe's `.exp`, which it links into
    /// the image) and their offsets in the directory: the section, the
    /// address table (`rgpv`), the name pointers (`rgszName`), the
    /// ordinals (`rgwOrd`), the DLL's name (`szName`), each name's string
    /// (`$N` and its export's ordinal, five digits), and each forwarder's
    /// (named as its export). With no export by name, no `rgszName` or
    /// `rgwOrd`, as link.exe's.
    pub fn symbols(&self, dll_name: &str) -> Vec<(String, u32)> {
        let functions_at = 40u32;
        let names_at = functions_at + self.functions * 4;
        let ordinals_at = names_at + crate::n32(self.names.len()) * 4;
        let strings_at = ordinals_at + crate::n32(self.names.len()) * 2;
        let mut out = vec![(".edata".to_owned(), 0)];
        // (No exports (a `/DEF` of none): the DLL's name alone.)
        if self.functions > 0 {
            out.push(("rgpv".to_owned(), functions_at));
        }
        if !self.names.is_empty() {
            out.push(("rgszName".to_owned(), names_at));
            out.push(("rgwOrd".to_owned(), ordinals_at));
        }
        out.push(("szName".to_owned(), strings_at));
        let (name_at, forwarder_at) = self.strings(dll_name);
        for (_, i) in &self.names {
            let ordinal = self.exports[*i].ordinal.unwrap_or(self.base);
            out.push((format!("$N{ordinal:05}"), name_at[*i].unwrap_or(0)));
        }
        for (e, at) in self.exports.iter().zip(forwarder_at) {
            if let Some(at) = at {
                out.push((import_symbol(e), at));
            }
        }
        out
    }

    /// Writes the directory at `rva` into `out`: `address(i)` is export
    /// `i`'s address (unused for forwarders).
    pub fn write(
        &self,
        out: &mut [u8],
        rva: Rva,
        dll_name: &str,
        timestamp: u32,
        address: impl Fn(usize) -> Rva,
    ) {
        let functions_at = 40u32;
        let names_at = functions_at + self.functions * 4;
        let ordinals_at = names_at + crate::n32(self.names.len()) * 4;
        let strings_at = ordinals_at + crate::n32(self.names.len()) * 2;
        let put32 = |out: &mut [u8], at: u32, v: u32| {
            out[at as usize..at as usize + 4].copy_from_slice(&v.to_le_bytes());
        };
        // (Where what is at `place` in the directory is.)
        let put_address = |out: &mut [u8], at: u32, place: u32| put32(out, at, (rva + place).raw());
        let put_string = |out: &mut [u8], at: u32, s: &str| {
            out[at as usize..at as usize + s.len()].copy_from_slice(s.as_bytes());
        };
        put_string(out, strings_at, dll_name);
        put32(out, 4, timestamp);
        put_address(out, 12, strings_at);
        put32(out, 16, u32::from(self.base));
        put32(out, 20, self.functions);
        put32(out, 24, crate::n32(self.names.len()));
        // (No exports at all, no function table; no export by name, no
        // name tables: their addresses 0, as link.exe's.)
        if self.functions > 0 {
            put_address(out, 28, functions_at);
        }
        if !self.names.is_empty() {
            put_address(out, 32, names_at);
            put_address(out, 36, ordinals_at);
        }
        let (name_at, forwarder_at) = self.strings(dll_name);
        for (k, (name, i)) in self.names.iter().enumerate() {
            let at = name_at[*i].unwrap_or(0);
            put_string(out, at, name);
            put_address(out, names_at + crate::n32(k) * 4, at);
            let ord = self.exports[*i].ordinal.unwrap_or(self.base) - self.base;
            let o = (ordinals_at + crate::n32(k) * 2) as usize;
            out[o..o + 2].copy_from_slice(&ord.to_le_bytes());
        }
        for (i, e) in self.exports.iter().enumerate() {
            let slot = u32::from(e.ordinal.unwrap_or(self.base) - self.base);
            let target = match (&self.forwarders[i], forwarder_at[i]) {
                (Some(f), Some(at)) => {
                    put_string(out, at, f);
                    rva + at
                }
                _ => address(i),
            };
            put32(out, functions_at + slot * 4, target.raw());
        }
    }
}

/// What the image's export directory needs: the directory, each
/// export's global, and the DLL's name.
#[derive(Clone, Debug)]
pub struct ExportTable {
    /// The directory.
    pub directory: Directory,
    /// Per export: its global (none for a forwarder).
    pub targets: Vec<Option<GlobalId>>,
    /// The DLL's name.
    pub dll_name: String,
}

#[cfg(test)]
#[path = "exports_tests.rs"]
mod tests;
