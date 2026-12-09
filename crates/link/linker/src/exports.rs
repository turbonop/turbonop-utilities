//! A DLL's exports: what `/EXPORT`, objects' `/EXPORT` directives, and a
//! `.def` file's `EXPORTS` ask for; their ordinals; and the export
//! directory (`.edata`) that lists them.

use crate::config::{Config, Export};

/// A `.def` file, read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DefFile {
    /// `LIBRARY name` (or `NAME name`, for an EXE).
    pub name: Option<String>,
    /// Whether it says `LIBRARY` (a DLL).
    pub library: bool,
    /// `LIBRARY name BASE=n`.
    pub base: Option<u64>,
    /// `EXPORTS`.
    pub exports: Vec<Export>,
    /// `HEAPSIZE reserve[,commit]`.
    pub heap: Option<(u64, Option<u64>)>,
    /// `STACKSIZE reserve[,commit]`.
    pub stack: Option<(u64, Option<u64>)>,
    /// `VERSION major[.minor]`.
    pub version: Option<(u16, u16)>,
    /// `SECTIONS`: names and attributes, as `/SECTION` takes them.
    pub sections: Vec<String>,
}

/// Reads a `.def` file's text. Keywords are in any case; `;` starts a
/// comment; names may be quoted.
pub fn parse_def(text: &str) -> Result<DefFile, String> {
    let mut def = DefFile::default();
    // The words, by line (a statement's arguments are on its line, or on
    // the lines after, for EXPORTS and SECTIONS).
    #[derive(PartialEq)]
    enum In {
        Top,
        Exports,
        Sections,
    }
    let mut state = In::Top;
    for raw in text.lines() {
        let line = raw.split(';').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let words = crate::args::split_words(line);
        let Some(first) = words.first() else { continue };
        // (In `EXPORTS`, a statement only as written in capitals, and not
        // `DATA`, `CODE`, `STUB`, `DESCRIPTION` or `EXETYPE`: a line of
        // those, or of a word in other case, is an export, as link.exe
        // reads it.)
        let statement = state != In::Exports
            || matches!(
                first.as_str(),
                "LIBRARY"
                    | "NAME"
                    | "EXPORTS"
                    | "SECTIONS"
                    | "SEGMENTS"
                    | "HEAPSIZE"
                    | "STACKSIZE"
                    | "VERSION"
            );
        let keyword = if statement {
            first.to_ascii_uppercase()
        } else {
            String::new()
        };
        match keyword.as_str() {
            "LIBRARY" | "NAME" => {
                state = In::Top;
                def.library = keyword == "LIBRARY";
                for w in &words[1..] {
                    if let Some(b) = w.to_ascii_uppercase().strip_prefix("BASE=") {
                        def.base = Some(
                            crate::config::parse_number(b)
                                .ok_or_else(|| format!("bad BASE '{w}'"))?,
                        );
                    } else if def.name.is_none() {
                        def.name = Some(w.clone());
                    }
                }
                continue;
            }
            "EXPORTS" => {
                state = In::Exports;
                if words.len() > 1 {
                    def.exports.push(def_export(&words[1..])?);
                }
                continue;
            }
            "SECTIONS" | "SEGMENTS" => {
                state = In::Sections;
                if words.len() > 1 {
                    def.sections.push(words[1..].join(","));
                }
                continue;
            }
            "HEAPSIZE" | "STACKSIZE" => {
                state = In::Top;
                let v = words
                    .get(1)
                    .ok_or_else(|| format!("{keyword} needs a size"))?;
                let mut parts = v.split(',');
                let reserve = crate::config::parse_number(parts.next().unwrap_or_default())
                    .ok_or_else(|| format!("bad {keyword} '{v}'"))?;
                let commit = parts.next().and_then(crate::config::parse_number);
                if keyword == "HEAPSIZE" {
                    def.heap = Some((reserve, commit));
                } else {
                    def.stack = Some((reserve, commit));
                }
                continue;
            }
            "VERSION" => {
                state = In::Top;
                let v = words.get(1).ok_or("VERSION needs a version")?;
                let (a, b) = v.split_once('.').unwrap_or((v, "0"));
                def.version = Some((
                    a.parse().map_err(|_| format!("bad VERSION '{v}'"))?,
                    b.parse().map_err(|_| format!("bad VERSION '{v}'"))?,
                ));
                continue;
            }
            // Ignored by link.exe too (or meaningless for Win32).
            "DESCRIPTION" | "STUB" | "CODE" | "DATA" | "EXETYPE" | "HEAPSIZE_" => {
                state = In::Top;
                continue;
            }
            _ => {}
        }
        match state {
            In::Exports => def.exports.push(def_export(&words)?),
            In::Sections => def.sections.push(words.join(",")),
            In::Top => return Err(format!("unknown statement '{first}'")),
        }
    }
    Ok(def)
}

/// One `EXPORTS` entry: `name[=internal] [@ordinal [NONAME]] [DATA]
/// [PRIVATE] [EXPORTAS name]`.
fn def_export(words: &[String]) -> Result<Export, String> {
    let head = &words[0];
    // `name = internal` may be written with spaces.
    let mut rest = &words[1..];
    let mut spec = head.clone();
    if rest.first().is_some_and(|w| w == "=") && rest.len() > 1 {
        spec = format!("{head}={}", rest[1]);
        rest = &rest[2..];
    } else if let Some(r) = rest.first().and_then(|w| w.strip_prefix('=')) {
        spec = format!("{head}={r}");
        rest = &rest[1..];
    }
    let mut e = Export::parse(&spec)?;
    let mut it = rest.iter();
    while let Some(w) = it.next() {
        if let Some(o) = w.strip_prefix('@') {
            // `@ 5` is allowed too.
            let o = if o.is_empty() {
                it.next().map_or("", String::as_str)
            } else {
                o
            };
            e.ordinal = Some(
                crate::config::parse_number(o)
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|&n| n != 0)
                    .ok_or_else(|| format!("bad ordinal '{w}'"))?,
            );
            continue;
        }
        match w.to_ascii_uppercase().as_str() {
            "NONAME" => e.noname = true,
            "DATA" | "CONSTANT" => e.data = true,
            "PRIVATE" => e.private = true,
            "EXPORTAS" => {
                e.export_as = Some(it.next().ok_or("EXPORTAS needs a name")?.clone());
            }
            _ => return Err(format!("unknown export attribute '{w}'")),
        }
    }
    Ok(e)
}

/// Applies a `.def` file to the configuration (the command line's options
/// win where both say, but for exports: see [`settle`]).
pub fn apply_def(c: &mut Config, def: &DefFile) {
    c.exports.splice(0..0, def.exports.iter().cloned());
    c.def_exports += def.exports.len();
    if def.library {
        c.dll = true;
    }
    if def.library
        && let Some(n) = &def.name
    {
        let mut p = std::path::PathBuf::from(n);
        if p.extension().is_none() {
            p.set_extension("dll");
        }
        c.library_name = Some(p.to_string_lossy().into_owned());
    }
    if let Some(n) = &def.name {
        let mut p = std::path::PathBuf::from(n);
        if p.extension().is_none() {
            p.set_extension(if def.library { "dll" } else { "exe" });
        }
        let dll = if def.library { " /DLL" } else { "" };
        c.def_directives = Some(format!("{dll} /OUT:{}", p.display()));
    }
    if c.out.is_none()
        && let Some(n) = &def.name
    {
        let mut p = std::path::PathBuf::from(n);
        if p.extension().is_none() {
            p.set_extension(if def.library { "dll" } else { "exe" });
        }
        c.out = Some(p);
    }
    if c.base.is_none() {
        c.base = def.base;
    }
    if let Some(h) = def.heap {
        c.heap = h;
    }
    if let Some(s) = def.stack {
        c.stack = s;
    }
    if let Some(v) = def.version
        && c.version == (0, 0)
    {
        c.version = v;
    }
    for s in &def.sections {
        if let Ok(a) = crate::config::SectionAttributes::parse(s) {
            c.sections.push(a);
        }
    }
}

/// The exports, merged (the first of each name wins, as link.exe keeps
/// the first and warns, LNK4197: by the name, not what `EXPORTAS` exports
/// it as) and given ordinals: explicit ones kept, the others, in their
/// imports' symbols' order ([`import_symbol`]), the free ones from the
/// smallest given (with `reserved`, the `.def`'s dropped repeats'
/// ordinals; 1 if none) up, as link.exe numbers them.
pub fn finish(exports: &[Export], reserved: &[u16]) -> Result<Vec<Export>, String> {
    let mut seen = turbonop_hash::Set::default();
    let mut out: Vec<Export> = Vec::new();
    for e in exports {
        if seen.insert(e.name.clone()) {
            out.push(e.clone());
        }
    }
    let mut used = turbonop_hash::Set::default();
    for e in &out {
        if let Some(o) = e.ordinal
            && !used.insert(o)
        {
            return Err(format!("ordinal {o} is exported twice"));
        }
    }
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
            next = next.checked_add(1).ok_or("more than 65535 exports")?;
        }
        out[i].ordinal = Some(next);
        used.insert(next);
    }
    Ok(out)
}

/// LNK4197's message (link.exe keeps the first of an export's names).
pub fn repeated_message(name: &str) -> String {
    format!("export '{name}' specified multiple times; using first specification")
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
) -> Vec<crate::resolve::LinkError> {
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
                    let w = crate::resolve::LinkError::warning(4197, repeated_message(&e.name));
                    warnings.push(match source {
                        Some(s) => w.about(s),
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

/// The exports as link.exe takes them, before the objects': the `.def`
/// file's (`def_exports`, about `def`), then the command line's
/// (`option_exports`), each name once ([`drop_repeated`]): the `.def`
/// file's warnings and the command line's.
pub fn settle(
    c: &mut Config,
    def: Option<&str>,
) -> (
    Vec<crate::resolve::LinkError>,
    Vec<crate::resolve::LinkError>,
) {
    let options = c.exports.split_off(c.def_exports);
    let mut dropped = Vec::new();
    let def_warnings = drop_repeated(&mut c.exports, 0, def, &mut dropped);
    c.def_dropped_ordinals = dropped;
    c.def_exports = c.exports.len();
    c.exports.extend(options);
    // (The command line's dropped ordinals count for nothing.)
    let option_warnings = drop_repeated(&mut c.exports, c.def_exports, None, &mut Vec::new());
    c.option_exports = c.exports.len() - c.def_exports;
    (def_warnings, option_warnings)
}

/// The symbol a forwarder (`f=other.g`) needs defined, as link.exe does:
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
            UNDECORATE if !e.as_symbol => e.name.split('@').next().unwrap_or_default(),
            NO_PREFIX if e.as_symbol => &e.name[1..],
            _ => &e.name,
        },
    }
}

/// The symbol an export is looked up by: what it exports
/// (`name=internal`'s `internal`), or its name.
pub fn given(e: &Export) -> &str {
    e.internal.as_deref().unwrap_or(&e.name)
}

/// The symbol an export is: as found ([`Export::symbol`]), else as given.
pub fn target(e: &Export) -> &str {
    e.symbol.as_deref().unwrap_or_else(|| given(e))
}

/// Whether a name given for an export is decorated (has an `@`: `_f@4`,
/// `@f@4`, `?f@@YAXXZ`, `f@@4`), and so is looked up as it is, on every
/// machine; an undecorated one (`f`) is x86's `_f`, or else the one
/// symbol whose undecorated name it is (see
/// [`crate::resolve::undecorated`]), as link.exe finds it.
pub fn decorated(name: &str) -> bool {
    name.contains('@')
}

/// An import's name types (the import object's): the symbol's name is
/// the name it imports, ...
pub const NAME: u16 = 1;
/// ... without its first character (`_f`: `f`), ...
pub const NO_PREFIX: u16 = 2;
/// ... without its first character if `_`, `@` or `?`, and to the first
/// `@` after it (`_f@4`, `@f@4`, `?f@@YAXXZ`: `f`), ...
pub const UNDECORATE: u16 = 3;
/// ... or the name `EXPORTAS` gives.
pub const EXPORT_AS: u16 = 4;

/// Where the name given is in the symbol found ([`target`]), when that
/// isn't it: the symbol's prefix's length (`_`, `@`, `?`: 1, or 0) and its
/// suffix's (from the `@` after the name, `@4`, `@@YAXXZ`).
fn decoration(e: &Export) -> Option<(usize, usize)> {
    let (given, target) = (given(e), target(e));
    if target == given {
        return None;
    }
    let prefix = usize::from(!target.starts_with(given));
    target
        .get(prefix..)
        .filter(|rest| rest.starts_with(given))
        .map(|rest| (prefix, rest.len() - given.len()))
}

/// The import library's name type for an export (see [`import_symbol`]).
pub fn name_type(e: &Export) -> u16 {
    if e.export_as.is_some() {
        return EXPORT_AS;
    }
    if e.as_symbol {
        return if e.name.starts_with('_') && !decorated(&e.name) {
            NO_PREFIX
        } else {
            NAME
        };
    }
    match decoration(e) {
        None => NAME,
        Some((prefix, suffix)) => {
            let first = target(e).as_bytes().first().copied();
            if suffix > 0 || (prefix == 1 && matches!(first, Some(b'@' | b'?'))) {
                UNDECORATE
            } else if prefix == 1 {
                NO_PREFIX
            } else {
                NAME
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
        Some((prefix, suffix)) => {
            let target = target(e);
            format!(
                "{}{}{}",
                &target[..prefix],
                e.name,
                &target[target.len() - suffix..]
            )
        }
    }
}

/// A forwarder's target (`/EXPORT:f=other.g` names `other.g`, a function
/// of another DLL, when `other.g` isn't a symbol).
pub fn forwarder(e: &Export, defined: impl Fn(&str) -> bool) -> Option<&str> {
    let target = e.internal.as_deref()?;
    (target.contains('.') && !defined(target)).then_some(target)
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
    /// ordinals (`rgwOrd`), the DLL's name (`szName`), and each name's
    /// string (`$N` and its export's ordinal, five digits). With no export
    /// by name, no `rgszName` or `rgwOrd`, as link.exe's.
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
        let (name_at, _) = self.strings(dll_name);
        for (_, i) in &self.names {
            let ordinal = self.exports[*i].ordinal.unwrap_or(self.base);
            out.push((format!("$N{ordinal:05}"), name_at[*i].unwrap_or(0)));
        }
        out
    }

    /// Writes the directory at `rva` into `out`: `address(i)` is export
    /// `i`'s address (unused for forwarders).
    pub fn write(
        &self,
        out: &mut [u8],
        rva: u32,
        dll_name: &str,
        timestamp: u32,
        address: impl Fn(usize) -> u32,
    ) {
        let functions_at = 40u32;
        let names_at = functions_at + self.functions * 4;
        let ordinals_at = names_at + crate::n32(self.names.len()) * 4;
        let strings_at = ordinals_at + crate::n32(self.names.len()) * 2;
        let put32 = |out: &mut [u8], at: u32, v: u32| {
            out[at as usize..at as usize + 4].copy_from_slice(&v.to_le_bytes());
        };
        let put_string = |out: &mut [u8], at: u32, s: &str| {
            out[at as usize..at as usize + s.len()].copy_from_slice(s.as_bytes());
        };
        put_string(out, strings_at, dll_name);
        put32(out, 4, timestamp);
        put32(out, 12, rva + strings_at);
        put32(out, 16, u32::from(self.base));
        put32(out, 20, self.functions);
        put32(out, 24, crate::n32(self.names.len()));
        // (No exports at all, no function table; no export by name, no
        // name tables: their addresses 0, as link.exe's.)
        if self.functions > 0 {
            put32(out, 28, rva + functions_at);
        }
        if !self.names.is_empty() {
            put32(out, 32, rva + names_at);
            put32(out, 36, rva + ordinals_at);
        }
        let (name_at, forwarder_at) = self.strings(dll_name);
        for (k, (name, i)) in self.names.iter().enumerate() {
            let at = name_at[*i].unwrap_or(0);
            put_string(out, at, name);
            put32(out, names_at + crate::n32(k) * 4, rva + at);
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
            put32(out, functions_at + slot * 4, target);
        }
    }
}

/// What the image's export directory needs: the directory, each
/// export's forwarder string (if it is one) and global (if not), and the
/// DLL's name.
#[derive(Clone, Debug)]
pub struct ExportTable {
    /// The directory.
    pub directory: Directory,
    /// Per export: its forwarder.
    pub forwarders: Vec<Option<String>>,
    /// Per export: its global (`u32::MAX` for a forwarder).
    pub targets: Vec<u32>,
    /// The DLL's name.
    pub dll_name: String,
}

#[cfg(test)]
#[path = "exports_tests.rs"]
mod tests;
