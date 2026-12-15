//! A DLL's exports: what `/EXPORT`, objects' `/EXPORT` directives, and a
//! `.def` file's `EXPORTS` ask for; their ordinals; and the export
//! directory (`.edata`) that lists them.

use crate::address::Rva;
use crate::diagnostic::{Code, Diagnostic};
use crate::index::GlobalId;
use std::fmt::Write as _;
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
/// 14.52 reads it, line by line: `;` starts a comment; words are
/// separated by spaces and tabs. A line begins a
/// statement if its first word is `NAME`, `LIBRARY`, `EXPORTS`,
/// `SECTIONS`, `STACKSIZE`, `HEAPSIZE` or `VERSION` (in upper case only);
/// any other word is an export's or a section's name in `EXPORTS` or
/// `SECTIONS`, and elsewhere a statement not supported. Its messages, in
/// order: warnings (LNK4017 for a statement it doesn't support, LNK4275
/// for a second `LIBRARY` or `NAME`, LNK4093 for a name's directory,
/// LNK4087 for `CONSTANT`, LNK4197 for an export given again otherwise),
/// then, if the file can't be read, the error that ends it (LNK1118
/// "syntax error in 'x' statement", LNK1119 for an ordinal, LNK1229 for a
/// commit larger than the reserve), about `shown(line)`.
pub fn parse_def(text: &str, shown: &str) -> (DefFile, Vec<Diagnostic>) {
    use Diagnostic;
    #[derive(PartialEq)]
    enum In {
        Top,
        Exports,
        Sections,
    }
    let mut def = DefFile::default();
    let mut messages = Vec::new();
    let mut state = In::Top;
    let mut named = false;
    // (Each export's name, where it is in `def.exports`.)
    let mut first: turbonop_hash::Map<String, usize> = turbonop_hash::Map::default();
    for (n, raw) in text.lines().enumerate() {
        let at = format!("{shown}({})", n + 1);
        let syntax = |w: &str| {
            Diagnostic::error(
                Code::STATEMENT_SYNTAX,
                format!("syntax error in '{w}' statement"),
            )
            .about_as_given(&at)
        };
        let line = without_comment(raw);
        let words: Vec<&str> = line.split([' ', '\t']).filter(|w| !w.is_empty()).collect();
        let Some(&head) = words.first() else { continue };
        let rest = &words[1..];
        match head {
            "NAME" | "LIBRARY" => {
                state = In::Top;
                if named {
                    messages.push(
                        Diagnostic::warning(
                            Code::STATEMENT_OUT_OF_ORDER,
                            format!("'{head}' must come before LIBRARY and NAME; skipped"),
                        )
                        .about_as_given(&at),
                    );
                    continue;
                }
                named = true;
                def.library = head == "LIBRARY";
                // (The name: the first word, or what double quotes hold;
                // then `BASE=n`, a bad one 'NAME''s error.)
                let after = line.trim_start()[head.len()..].trim_start_matches([' ', '\t']);
                let (name, others): (Option<&str>, Vec<&str>) =
                    if let Some(q) = after.strip_prefix('"') {
                        let (inside, tail) = q.split_once('"').unwrap_or((q, ""));
                        (
                            Some(inside),
                            tail.split([' ', '\t']).filter(|w| !w.is_empty()).collect(),
                        )
                    } else {
                        (
                            rest.first().copied(),
                            rest.iter().skip(1).copied().collect(),
                        )
                    };
                match others.as_slice() {
                    [] => {}
                    [b, ..] if b.starts_with("BASE") => {
                        match b
                            .strip_prefix("BASE=")
                            .and_then(crate::config::parse_number)
                        {
                            Some(v) if others.len() == 1 => def.base = Some(v),
                            _ => {
                                messages.push(syntax("NAME"));
                                return (def, messages);
                            }
                        }
                    }
                    _ => {
                        messages.push(syntax(head));
                        return (def, messages);
                    }
                }
                if let Some(name) = name {
                    let file = name.rsplit(['\\', '/', ':']).next().unwrap_or(name);
                    if file.len() != name.len() {
                        messages.push(
                            Diagnostic::warning(
                                Code::DIRECTORY_IN_NAME,
                                format!(
                                    "only the file name counts in '{head}'; its path is dropped"
                                ),
                            )
                            .about_as_given(&at),
                        );
                    }
                    let mut output = std::path::PathBuf::from(file);
                    if output.extension().is_none() {
                        output.set_extension(if def.library { "dll" } else { "exe" });
                    }
                    let output = output.to_string_lossy().into_owned();
                    let dll = if def.library { " /DLL" } else { "" };
                    let _ = write!(def.directives, "{dll} /OUT:{output}");
                    def.name = Some(file.to_owned());
                    def.output = Some(output);
                }
                if let Some(base) = def.base {
                    let _ = write!(def.directives, " /BASE:{base:#x}");
                }
            }
            "EXPORTS" => {
                state = In::Exports;
                if !rest.is_empty() {
                    match def_export(rest, &at, &mut messages) {
                        Ok(e) => keep_export(&mut def, &mut first, e, shown, &mut messages),
                        Err(e) => {
                            messages.push(e);
                            return (def, messages);
                        }
                    }
                }
            }
            "SECTIONS" => {
                state = In::Sections;
                if !rest.is_empty()
                    && let Err(e) = def_section(&mut def, rest, &at)
                {
                    messages.push(e);
                    return (def, messages);
                }
            }
            "STACKSIZE" | "HEAPSIZE" => {
                state = In::Top;
                let sizes = match rest {
                    [v] => def_sizes(v),
                    _ => None,
                };
                let Some((reserve, commit)) = sizes else {
                    messages.push(syntax(head));
                    return (def, messages);
                };
                if let Some(c) = commit
                    && c > reserve.unwrap_or(crate::config::DEFAULT_RESERVE)
                {
                    messages.push(
                        Diagnostic::error(
                            Code::COMMIT_ABOVE_RESERVE,
                            format!("more memory committed than reserved by '{head}'"),
                        )
                        .about_as_given(&at),
                    );
                    return (def, messages);
                }
                let (option, slot) = if head == "STACKSIZE" {
                    ("STACK", &mut def.stack)
                } else {
                    ("HEAP", &mut def.heap)
                };
                let number = |n: Option<u64>| n.map_or(String::new(), |n| n.to_string());
                let _ = write!(def.directives, " /{option}:{}", number(reserve));
                if commit.is_some() {
                    let _ = write!(def.directives, ",{}", number(commit));
                }
                if slot.is_none() {
                    *slot = Some((reserve, commit));
                }
            }
            "VERSION" => {
                state = In::Top;
                let version = match rest {
                    [v] => def_version(v),
                    _ => None,
                };
                let Some(v) = version else {
                    messages.push(syntax(head));
                    return (def, messages);
                };
                let _ = write!(def.directives, " /VERSION:{}.{}", v.0, v.1);
                def.version = Some(v);
            }
            _ => match state {
                In::Exports => match def_export(&words, &at, &mut messages) {
                    Ok(e) => keep_export(&mut def, &mut first, e, shown, &mut messages),
                    Err(e) => {
                        messages.push(e);
                        return (def, messages);
                    }
                },
                In::Sections => {
                    if let Err(e) = def_section(&mut def, &words, &at) {
                        messages.push(e);
                        return (def, messages);
                    }
                }
                In::Top => messages.push(
                    Diagnostic::warning(
                        Code::STATEMENT_NOT_FOR_MACHINE,
                        format!("{head} means nothing for this machine; skipped"),
                    )
                    .about_as_given(&at),
                ),
            },
        }
    }
    (def, messages)
}

/// `line` without its comment: from a `;`, in double quotes too
/// (`LIBRARY "x;y"` names `x`).
fn without_comment(line: &str) -> &str {
    line.split_once(';').map_or(line, |(code, _)| code)
}

/// An export read, kept if its name is new; otherwise dropped (its
/// ordinal counting in the range), LNK4197 about the file if it says
/// anything otherwise than the first.
fn keep_export(
    def: &mut DefFile,
    first: &mut turbonop_hash::Map<String, usize>,
    e: Export,
    shown: &str,
    messages: &mut Vec<Diagnostic>,
) {
    match first.get(&e.name) {
        Some(&i) => {
            def.dropped_ordinals.extend(e.ordinal);
            if def.exports[i] != e {
                messages.push(
                    Diagnostic::warning(Code::EXPORTED_TWICE, repeated_message(&e.name))
                        .about_as_given(shown),
                );
            }
        }
        None => {
            first.insert(e.name.clone(), def.exports.len());
            def.exports.push(e);
        }
    }
}

/// One `EXPORTS` line's words: `name[=internal]` (`name = internal`,
/// `name =internal`, `name= internal` too; `name=` none), then in this
/// order `@ordinal` (or `@ ordinal`) and `NONAME`, `DATA` or `CONSTANT`
/// (LNK4087), `PRIVATE` or `EXPORTAS name`, in any case; another word is
/// LNK1118 for it. Double quotes are a name's own. An ordinal is decimal
/// digits after an optional sign, as many as there are, in 32 bits that
/// wrap (`@3x` is 3); outside 1..=65535, LNK1119 quoting it.
fn def_export(
    words: &[&str],
    at: &str,
    messages: &mut Vec<Diagnostic>,
) -> Result<Export, Diagnostic> {
    use Diagnostic;
    let syntax = |w: &str| {
        Diagnostic::error(
            Code::STATEMENT_SYNTAX,
            format!("syntax error in '{w}' statement"),
        )
        .about_as_given(at)
    };
    let mut i = 1;
    let (name, mut internal) = match words[0].split_once('=') {
        Some((n, inner)) => (n, Some(inner.to_owned())),
        None => (words[0], None),
    };
    if internal.as_deref() == Some("") {
        internal = None;
        if let Some(w) = words.get(1) {
            internal = Some((*w).to_owned());
            i = 2;
        }
    } else if internal.is_none() {
        match words.get(1) {
            Some(&"=") => {
                internal = words.get(2).map(|w| (*w).to_owned());
                i = 3.min(words.len());
            }
            Some(w) if w.starts_with('=') => {
                internal = Some(w[1..].to_owned());
                i = 2;
            }
            _ => {}
        }
    }
    let mut e = Export {
        name: name.to_owned(),
        internal,
        ordinal: None,
        noname: false,
        data: false,
        constant: false,
        private: false,
        export_as: None,
        symbol: None,
        as_symbol: false,
    };
    // (How far along the order: 1 after the ordinal, 2 NONAME, 3 DATA or
    // CONSTANT, 4 PRIVATE or EXPORTAS.)
    let mut done = 0;
    while let Some(&w) = words.get(i) {
        i += 1;
        let upper = w.to_ascii_uppercase();
        if let Some(o) = w.strip_prefix('@')
            && done < 1
        {
            let text = if o.is_empty() {
                i += 1;
                words.get(i - 1).copied().unwrap_or_default()
            } else {
                o
            };
            let n = ordinal_prefix(text);
            e.ordinal = Some(u16::try_from(n).ok().filter(|&n| n != 0).ok_or_else(|| {
                Diagnostic::error(
                    Code::BAD_ORDINAL,
                    format!("not an export ordinal: '{text}'"),
                )
                .about_as_given(at)
            })?);
            done = 1;
        } else if upper == "NONAME" && done == 1 {
            e.noname = true;
            done = 2;
        } else if (upper == "DATA" || upper == "CONSTANT") && done < 3 {
            if upper == "CONSTANT" {
                messages.push(
                    Diagnostic::warning(
                        Code::CONSTANT_IS_OLD,
                        "CONSTANT is an old spelling; write DATA",
                    )
                    .about_as_given(at),
                );
                e.constant = true;
            } else {
                e.data = true;
            }
            done = 3;
        } else if upper == "PRIVATE" && done < 4 {
            e.private = true;
            done = 4;
        } else if upper == "EXPORTAS" && done < 4 {
            let Some(&a) = words.get(i) else {
                return Err(syntax(w));
            };
            i += 1;
            e.export_as = Some(a.to_owned());
            done = 4;
        } else {
            return Err(syntax(w));
        }
    }
    Ok(e)
}

/// An ordinal's digits as link.exe reads them: an optional sign, then
/// decimal digits as many as there are, in 32 bits that wrap.
fn ordinal_prefix(text: &str) -> u32 {
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let n = digits
        .bytes()
        .take_while(u8::is_ascii_digit)
        .fold(0u32, |n, d| {
            n.wrapping_mul(10).wrapping_add(u32::from(d - b'0'))
        });
    if negative { n.wrapping_neg() } else { n }
}

/// One `SECTIONS` line's words: a section's name, then its attributes
/// (`READ`, `WRITE`, `EXECUTE`, `SHARED`, `DISCARDABLE`, in any case: as
/// `/SECTION`'s R, W, E, S, D), none a line that does nothing; another
/// word is LNK1118 for `SECTIONS`.
fn def_section(def: &mut DefFile, words: &[&str], at: &str) -> Result<(), Diagnostic> {
    let mut letters = String::new();
    for w in &words[1..] {
        letters.push(match w.to_ascii_uppercase().as_str() {
            "READ" => 'R',
            "WRITE" => 'W',
            "EXECUTE" => 'E',
            "SHARED" => 'S',
            "DISCARDABLE" => 'D',
            _ => {
                return Err(Diagnostic::error(
                    Code::STATEMENT_SYNTAX,
                    "syntax error in 'SECTIONS' statement",
                )
                .about_as_given(at));
            }
        });
    }
    if !letters.is_empty()
        && let Ok(a) = crate::config::SectionAttributes::parse(&format!("{},{letters}", words[0]))
    {
        def.sections.push(a);
        // (Each letter once, in the alphabet's order.)
        let mut letters: Vec<char> = letters.chars().collect();
        letters.sort_unstable();
        letters.dedup();
        let letters: String = letters.into_iter().collect();
        let _ = write!(def.directives, " /SECTION:{},{letters}", words[0]);
    }
    Ok(())
}

/// `STACKSIZE`'s or `HEAPSIZE`'s value: `[reserve][,commit]`, the reserve
/// a number whole (`strtoul`'s: decimal, `0x` hexadecimal, `0` octal),
/// the commit its number's digits (what follows them is ignored: `1,2,3`
/// commits 2).
fn def_sizes(v: &str) -> Option<(Option<u64>, Option<u64>)> {
    let (reserve, commit) = match v.split_once(',') {
        Some((r, c)) => (r, Some(c)),
        None => (v, None),
    };
    let reserve = if reserve.is_empty() {
        None
    } else {
        Some(crate::config::parse_number(reserve)?)
    };
    let commit = match commit {
        None => None,
        Some(c) => Some(number_prefix(c)?),
    };
    Some((reserve, commit))
}

/// `strtoul(s, 0)` of a number's leading characters, if there are any.
fn number_prefix(s: &str) -> Option<u64> {
    let (radix, digits) = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (16, h)
    } else if s.len() > 1 && s.starts_with('0') {
        (8, &s[1..])
    } else {
        (10, s)
    };
    let end = digits
        .find(|c: char| !c.is_digit(radix))
        .unwrap_or(digits.len());
    if end == 0 {
        return (radix == 8).then_some(0);
    }
    u64::from_str_radix(&digits[..end], radix).ok()
}

/// `VERSION`'s value: `major[.minor]`, each decimal digits up to 65535.
fn def_version(v: &str) -> Option<(u16, u16)> {
    let (a, b) = v.split_once('.').map_or((v, None), |(a, b)| (a, Some(b)));
    let part = |s: &str| {
        (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
            .then(|| s.parse::<u16>().ok())
            .flatten()
    };
    Some((part(a)?, b.map_or(Some(0), part)?))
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
