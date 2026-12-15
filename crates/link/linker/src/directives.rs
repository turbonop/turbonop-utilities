//! What an object's directives (`.drectve`) do: which options they may
//! give, and what counts when the command line or another object says
//! otherwise (as link.exe 14.52 has it).

use crate::args::Arg;
use crate::config::{Config, Entry, OptionProblem, apply};
use crate::diagnostic::Code;
use crate::exports::ExportNames;
use crate::options::LinkOption;
use std::path::{Path, PathBuf};

/// What the directives read so far leave for the next object's.
#[derive(Default)]
pub struct Directives {
    /// The exports' names.
    pub exports: ExportNames,
    /// The objects' exports dropped as given ones by their undecorated
    /// names ([`crate::exports::given_by_undecorated_name`]), by their
    /// names: a later export of one's name is a repeat of it, as of an
    /// export kept (LNK4197 if it says otherwise; its ordinal not counted).
    merged: turbonop_hash::Map<String, crate::config::Export>,
    /// Whether an object gave `/EDITANDCONTINUE` already: its warning is
    /// said once.
    edit_and_continue: bool,
}

impl Directives {
    /// Applies an object's directives, `args`, to `c`: only the options a
    /// directive may give (others are LNK4229). Most count as the command
    /// line's would, in the order read, the last of `/ALIGN`, `/SUBSYSTEM`
    /// and `/VERSION` over the command line's. But:
    ///
    /// - `/BASE`, `/HEAP` and `/STACK`: the first counts, the command
    ///   line's before any.
    /// - `/ENTRY`: likewise ([`apply_entry`]).
    /// - `/OUT` names the image if the command line doesn't
    ///   ([`apply_out`]).
    /// - An export whose name an earlier one exports is dropped as it is
    ///   read, LNK4197 if it says otherwise
    ///   ([`crate::exports::directive_differs`]), among [`crate::config::Unsaid`]'s in
    ///   order with the exports' other messages; one that a `.def` file's
    ///   or the command line's export is by its undecorated name (x86's
    ///   `_f`, `.def`'s `f`) is dropped without a word
    ///   ([`crate::exports::given_by_undecorated_name`]).
    pub fn apply(&mut self, c: &mut Config, args: &[Arg], diags: &mut Vec<OptionProblem>) {
        for a in args {
            if let Arg::Option { name, value, .. } = a
                && let Some(option) = name.known()
                && option.in_directives()
            {
                self.apply_one(c, option, value.as_deref(), a, diags);
            } else {
                diags.push(OptionProblem::Bad(format!(
                    "skipped a directive this linker doesn't know: '{a}'"
                )));
            }
        }
    }

    fn apply_one(
        &mut self,
        c: &mut Config,
        option: LinkOption,
        value: Option<&str>,
        arg: &Arg,
        diags: &mut Vec<OptionProblem>,
    ) {
        match option {
            LinkOption::Entry => apply_entry(c, value, arg, diags),
            LinkOption::Out => apply_out(c, value, arg, diags),
            LinkOption::Base => {
                let given = (c.base, c.base_max, c.base_file.clone());
                apply(c, option, value, arg, diags);
                if given.0.is_some() || given.2.is_some() {
                    (c.base, c.base_max, c.base_file) = given;
                }
            }
            LinkOption::Stack => {
                let given = c.stack_given.then_some(c.stack);
                apply(c, option, value, arg, diags);
                c.stack = given.unwrap_or(c.stack);
            }
            LinkOption::Heap => {
                let given = c.heap_given.then_some(c.heap);
                apply(c, option, value, arg, diags);
                c.heap = given.unwrap_or(c.heap);
            }
            LinkOption::EditAndContinue => {
                apply(c, option, value, arg, diags);
                if !std::mem::replace(&mut self.edit_and_continue, true)
                    && let Some(reason) = no_edit_and_continue(c)
                {
                    diags.push(OptionProblem::warning(
                        Code::OPTION_WITHOUT_EFFECT,
                        format!("'/EDITANDCONTINUE' has no effect together with '{reason}'"),
                    ));
                }
            }
            LinkOption::Export => {
                let before = c.exports.len();
                apply(c, option, value, arg, diags);
                self.drop_repeated_export(c, before);
            }
            _ => apply(c, option, value, arg, diags),
        }
    }

    /// Drops the last of `c`'s exports, if it was just read (there were
    /// `before`) and an earlier one exports its name (LNK4197 if it says
    /// otherwise), or a given one its undecorated name (its ordinal kept
    /// in the ordinals' range, its place in the import library's index).
    fn drop_repeated_export(&mut self, c: &mut Config, before: usize) {
        let Some((earlier, [read])) = c.exports.split_at_checked(before) else {
            return;
        };
        let first = match self.exports.first(earlier, &read.name) {
            Some(first) => {
                let given = first < c.exports_given();
                earlier.get(first).map(|e| (e, given))
            }
            // (None, in most links: no hashing then.)
            None if self.merged.is_empty() => None,
            None => self.merged.get(&read.name).map(|e| (e, false)),
        };
        if let Some((first, given)) = first {
            if crate::exports::directive_differs(first, read, given) {
                c.unsaid
                    .exports
                    .push(crate::diagnostic::Diagnostic::warning(
                        Code::EXPORTED_TWICE,
                        crate::exports::repeated_message(&read.name),
                    ));
            }
            c.exports.truncate(before);
            return;
        }
        let x86 = c.target_machine().is_x86();
        let given = c.exports_given();
        if crate::exports::given_by_undecorated_name(&mut self.exports, earlier, given, read, x86)
            .is_some()
        {
            c.def_file.dropped_ordinals.extend(read.ordinal);
            if !read.private {
                c.found.export_holes.push(before);
            }
            if let Some(read) = c.exports.pop() {
                self.merged.insert(read.name.clone(), read);
            }
            return;
        }
        c.unsaid
            .exports
            .extend(crate::exports::deleting_destructor(read));
    }
}

/// An `/ENTRY` directive: it counts if nothing gave `/ENTRY` or
/// `/NOENTRY` before; another name than what counts is LNK4258.
fn apply_entry(c: &mut Config, value: Option<&str>, arg: &Arg, diags: &mut Vec<OptionProblem>) {
    let before = c.entry.clone();
    apply(c, LinkOption::Entry, value, arg, diags);
    let counts = match &before {
        Entry::Inferred => return,
        Entry::None => "/NOENTRY".to_owned(),
        Entry::Named(name) => format!("/ENTRY:{name}"),
    };
    if c.entry != before {
        diags.push(OptionProblem::warning(
            Code::DIRECTIVE_CONFLICTS,
            format!("skipped the directive '{arg}', which conflicts with '{counts}'"),
        ));
        c.entry = before;
    }
}

/// An `/OUT` directive: without an `/OUT` before, it names the image, and
/// so the files named for it but for the PDB and the `.ilk`, which stay the
/// first object's. Another name than what counts is LNK4070.
fn apply_out(c: &mut Config, value: Option<&str>, arg: &Arg, diags: &mut Vec<OptionProblem>) {
    let before = c.out.clone();
    apply(c, LinkOption::Out, value, arg, diags);
    let (Some(out), Some(value)) = (c.out.clone(), value) else {
        return;
    };
    match before {
        Some(before) => {
            let shown = before.display().to_string();
            if !shown.eq_ignore_ascii_case(value) {
                diags.push(OptionProblem::warning(Code::OTHER_OUTPUT_NAME,
                    format!(
                        "the export file was made for {value}, but the output is '{shown}'; its /OUT is not followed"
                    ),
                ));
            }
            c.out = Some(before);
        }
        None => {
            if let Some(beside) = &c.found.image {
                let file =
                    |extension: &str| -> PathBuf { Path::new(beside).with_extension(extension) };
                let (pdb, ilk) = (file("pdb"), file("ilk"));
                c.pdb.get_or_insert(pdb);
                c.ilk.get_or_insert(ilk);
            }
            if std::mem::take(&mut c.found.implib_inferred) {
                c.implib = None;
            }
            c.found.image = Some(out);
        }
    }
}

/// The option that rules out `/EDITANDCONTINUE`, if one does, as link.exe
/// names it.
fn no_edit_and_continue(c: &Config) -> Option<&'static str> {
    if c.link_exe_incremental() {
        return None;
    }
    let folds = c.opt_icf.unwrap_or(!c.profile && c.gc_sections());
    [
        (folds, "/OPT:ICF"),
        (c.gc_sections(), "/OPT:REF"),
        (c.driver.is_some(), "/DRIVER"),
        (c.incremental == Some(false), "/INCREMENTAL:NO"),
    ]
    .into_iter()
    .find_map(|(rules_out, option)| rules_out.then_some(option))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args;

    /// The configuration of `line` (a command line), then each of
    /// `objects`' directives, and what those said.
    fn after(line: &str, objects: &[&str]) -> (Config, Vec<OptionProblem>) {
        let words: Vec<Arg> = args::split_words(line)
            .iter()
            .map(|w| Arg::parse(w))
            .collect();
        let mut c = crate::config::parse(&words, &mut Vec::new());
        let mut directives = Directives::default();
        let mut said = Vec::new();
        for text in objects {
            directives.apply(&mut c, &args::directives(text.as_bytes()), &mut said);
        }
        (c, said)
    }

    fn warning(code: Code, message: &str) -> Vec<OptionProblem> {
        vec![OptionProblem::warning(code, message)]
    }

    /// Of `/BASE`, `/HEAP`, `/STACK`: the command line's, then the first
    /// directive's; of `/ALIGN`, `/VERSION`: the last read.
    #[test]
    fn which_of_several_counts() {
        let two = [
            "/stack:0x200000 /heap:0x300000 /base:0x150000000 /align:8192 /version:1.2",
            "/stack:0x400000 /heap:0x500000 /base:0x170000000 /align:16384 /version:5.6",
        ];
        let values = |c: &Config| (c.stack.0, c.heap.0, c.base, c.align, c.version);
        let (c, said) = after("", &two);
        assert_eq!(
            values(&c),
            (
                0x20_0000,
                0x30_0000,
                Some(0x1_5000_0000),
                Some(16384),
                (5, 6)
            )
        );
        assert!(said.is_empty());
        let (c, _) = after(
            "/STACK:0x110000 /HEAP:0x120000 /BASE:0x160000000 /ALIGN:4096 /VERSION:9.9",
            &two[..1],
        );
        assert_eq!(
            values(&c),
            (
                0x11_0000,
                0x12_0000,
                Some(0x1_6000_0000),
                Some(8192),
                (1, 2)
            )
        );
        let (c, _) = after("/BASE:@b.txt,key", &two[..1]);
        assert_eq!((c.base, c.base_file.is_some()), (None, true));
        assert!(after("", &["/dll"]).0.dll);
    }

    /// The first `/ENTRY` counts, the command line's (or `/NOENTRY`)
    /// before any; another name is LNK4258, as written.
    #[test]
    fn the_first_entry_counts() {
        let named = |n: &str| Entry::Named(n.to_owned());
        let (c, said) = after("", &["/entry:a", "/entry:a /Entry:b"]);
        assert_eq!(c.entry, named("a"));
        assert_eq!(
            said,
            warning(
                Code::DIRECTIVE_CONFLICTS,
                "skipped the directive '/Entry:b', which conflicts with '/ENTRY:a'"
            )
        );
        let (c, said) = after("/ENTRY:main", &["-entry:a"]);
        assert_eq!((c.entry, said.len()), (named("main"), 1));
        let (c, said) = after("/DLL /NOENTRY", &["/entry:a"]);
        assert_eq!(c.entry, Entry::None);
        assert_eq!(
            said,
            warning(
                Code::DIRECTIVE_CONFLICTS,
                "skipped the directive '/entry:a', which conflicts with '/NOENTRY'"
            )
        );
    }

    /// `/OUT` names the image if nothing did before (the PDB stays the first
    /// object's); another name is LNK4070.
    #[test]
    fn an_out_directive_names_the_image() {
        let mut c = Config::default();
        c.found.image = Some("a.exe".into());
        let mut said = Vec::new();
        let mut directives = Directives::default();
        for text in [&b"/out:d/z.dll"[..], b"/OUT:D/Z.DLL"] {
            directives.apply(&mut c, &args::directives(text), &mut said);
        }
        assert!(said.is_empty());
        assert_eq!(crate::output_paths::output_path(&c), Some("d/z.dll".into()));
        assert_eq!(c.pdb, Some("a.pdb".into()));
        // (And the import library, but one /IMPLIB names.)
        for (inferred, implib) in [(true, None), (false, Some("a.lib".into()))] {
            let mut c = Config::default();
            c.found.image = Some("a.exe".into());
            (c.implib, c.found.implib_inferred) = (Some("a.lib".into()), inferred);
            Directives::default().apply(&mut c, &args::directives(b"/out:z.dll"), &mut said);
            assert_eq!(c.implib, implib);
        }
        let (c, said) = after("/OUT:n.exe", &["/out:z.exe"]);
        assert_eq!(c.out, Some("n.exe".into()));
        assert_eq!(
            said,
            warning(
                Code::OTHER_OUTPUT_NAME,
                "the export file was made for z.exe, but the output is 'n.exe'; its /OUT is not followed"
            )
        );
    }

    /// `/EDITANDCONTINUE` (an object's compiled with `/ZI`) is LNK4075,
    /// once, if an option rules it out.
    #[test]
    fn edit_and_continue_is_ruled_out() {
        for (line, reason) in [
            ("", Some("/OPT:ICF")),
            ("/OPT:NOICF", Some("/OPT:REF")),
            ("/OPT:NOREF", None),
            ("/DEBUG", None),
            ("/DEBUG /INCREMENTAL:NO", Some("/INCREMENTAL:NO")),
            ("/DEBUG /DRIVER", Some("/DRIVER")),
            ("/DEBUG /PROFILE", Some("/OPT:REF")),
            ("/DEBUG /RELEASE", None),
        ] {
            let (_, mut said) = after(line, &["/EDITANDCONTINUE", "/editandcontinue"]);
            // (That turbonop-link has no use for it: not said of a
            // directive.)
            said.retain(|d| !matches!(d, OptionProblem::Ignored(_)));
            let want = reason.map(|r| {
                let message = format!("'/EDITANDCONTINUE' has no effect together with '{r}'");
                OptionProblem::warning(Code::OPTION_WITHOUT_EFFECT, message)
            });
            assert_eq!(said, want.into_iter().collect::<Vec<_>>(), "{line}");
        }
    }

    /// The configuration of `line`'s exports (as the `.def` file's and the
    /// command line's are settled), then each of `objects`' directives.
    fn exported(line: &str, objects: &[&str]) -> Config {
        let words: Vec<Arg> = args::split_words(line)
            .iter()
            .map(|w| Arg::parse(w))
            .collect();
        let mut c = crate::config::parse(&words, &mut Vec::new());
        crate::exports::settle(&mut c, None);
        let mut directives = Directives::default();
        for text in objects {
            directives.apply(&mut c, &args::directives(text.as_bytes()), &mut Vec::new());
        }
        c
    }

    fn names(c: &Config) -> Vec<&str> {
        c.exports.iter().map(|e| e.name.as_str()).collect()
    }

    fn codes(c: &Config) -> Vec<u32> {
        c.unsaid
            .exports
            .iter()
            .map(crate::diagnostic::Diagnostic::number)
            .collect()
    }

    /// An object's export that a given one (the `.def` file's, the command
    /// line's) is by its undecorated name is dropped without a word, as
    /// link.exe 14.52 drops it (x86's `/EXPORT:_f` is `.def`'s `f`): its
    /// ordinal counts in the range, it has an empty place in the import
    /// library's index (but a `PRIVATE` one), and a later export of its
    /// name is its repeat.
    #[test]
    fn an_objects_export_is_a_given_one_by_its_undecorated_name() {
        let c = exported(
            "/MACHINE:X86 /EXPORT:f /EXPORT:a",
            &[
                "/EXPORT:_f,@9 /EXPORT:_z",
                "/EXPORT:_f /EXPORT:_f,DATA /EXPORT:_a,PRIVATE",
            ],
        );
        assert_eq!(names(&c), ["f", "a", "_z"]);
        assert_eq!(c.exports[0].ordinal, None);
        assert_eq!(c.def_file.dropped_ordinals, [9]);
        assert_eq!(c.found.export_holes, [2]);
        // (`_f,DATA` says otherwise than the first `_f`, dropped.)
        assert_eq!(codes(&c), [4197]);
        // Decorated names too: `_s@4` and `@q@4` are `s` and `q`.
        let c = exported(
            "/MACHINE:X86 /EXPORT:s /EXPORT:q",
            &["/EXPORT:_s@4,@5 /EXPORT:@q@4"],
        );
        assert_eq!(names(&c), ["s", "q"]);
        assert_eq!(c.def_file.dropped_ordinals, [5]);
        assert_eq!(c.found.export_holes, [2, 2]);
        assert!(codes(&c).is_empty());
        // On x64 a C++ name is its function's (`_f` is `_f`).
        let c = exported(
            "/MACHINE:X64 /EXPORT:h /EXPORT:_f",
            &["/EXPORT:?h@@YAHH@Z,@5 /EXPORT:f"],
        );
        assert_eq!(names(&c), ["h", "_f", "f"]);
        assert_eq!(c.found.export_holes, [2]);
        // An object's are never another's so, nor a given one's by another
        // name than its undecorated one (`__f` is `_f`).
        let c = exported(
            "/MACHINE:X86 /EXPORT:f",
            &["/EXPORT:_g /EXPORT:__f", "/EXPORT:g"],
        );
        assert_eq!(names(&c), ["f", "_g", "__f", "g"]);
        assert!(c.found.export_holes.is_empty() && c.def_file.dropped_ordinals.is_empty());
    }

    /// What isn't a directive is LNK4229, as written; an option that needs a
    /// value says so.
    #[test]
    fn what_a_directive_may_not_give() {
        for option in ["/release", "/DependentLoadFlag:0x800", "/ltcgout:x"] {
            let (c, said) = after("", &[option]);
            let message = format!("skipped a directive this linker doesn't know: '{option}'");
            assert_eq!(said, [OptionProblem::Bad(message)]);
            assert_eq!((c.release, c.dependent_load_flag), (false, None));
        }
        let (_, said) = after("", &["/Align"]);
        assert_eq!(said, [OptionProblem::Missing("/Align".into())]);
    }
}
