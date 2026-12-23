//! The commands: one table, which dispatch, `help`, `<command> --help`, and
//! the suggestion for a mistyped name all come from.

use std::fmt::Write as _;
use std::process::ExitCode;

use turbonop_macho::SliceChoice;

use crate::out;

/// What a command is for: the headings `hexcavator help` lists them under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Group {
    Look,
    Size,
    Contents,
    Compare,
    Load,
    Build,
    Serve,
    Hexcavator,
}

impl Group {
    const ALL: [Group; 8] = [
        Group::Look,
        Group::Size,
        Group::Contents,
        Group::Compare,
        Group::Load,
        Group::Build,
        Group::Serve,
        Group::Hexcavator,
    ];

    fn title(self) -> &'static str {
        match self {
            Group::Look => "What a file is, and what is in it",
            Group::Size => "Where the bytes go",
            Group::Contents => "Code and data, by name",
            Group::Compare => "Two builds",
            Group::Load => "Loading and running",
            Group::Build => "How it was built",
            Group::Serve => "For other programs",
            Group::Hexcavator => "Hexcavator itself",
        }
    }
}

/// A command.
pub(crate) struct Command {
    name: &'static str,
    /// Its other names.
    aliases: &'static [&'static str],
    group: Group,
    /// What it takes, in `help`'s list.
    arguments: &'static str,
    /// What it does, in `help`'s list: a line.
    summary: &'static str,
    /// Its own help: `usage: ...`, what it does, its options.
    usage: &'static str,
    run: fn(&[String], SliceChoice) -> ExitCode,
}

/// Every command, in the order `help` lists them.
static COMMANDS: &[Command] = &[
    Command {
        name: "info",
        aliases: &[],
        group: Group::Look,
        arguments: "<file>...",
        summary: "what kind of file each is, and what it holds",
        usage: crate::info::USAGE,
        run: crate::info::run,
    },
    Command {
        name: "dump",
        aliases: &[],
        group: Group::Look,
        arguments: "[options] <file>...",
        summary: "its headers, tables, and code, as dumpbin or readelf show them",
        usage: crate::dump::USAGE,
        run: |args, _| crate::dump::run(args),
    },
    Command {
        name: "pdb",
        aliases: &[],
        group: Group::Look,
        arguments: "[options] <file>",
        summary: "a PDB's contents, or those of an image's PDB",
        usage: crate::pdb::USAGE,
        run: crate::pdb::run,
    },
    Command {
        name: "dwarf",
        aliases: &[],
        group: Group::Look,
        arguments: "[options] <file>",
        summary: "its DWARF, as llvm-dwarfdump shows it",
        usage: crate::dwarf::USAGE,
        run: crate::dwarf::run,
    },
    Command {
        name: "ltcg",
        aliases: &[],
        group: Group::Look,
        arguments: "[options] <file>...",
        summary: "Visual C++ LTCG (/GL) objects, and libraries of them",
        usage: crate::ltcg::USAGE,
        run: |args, _| crate::ltcg::run(args),
    },
    Command {
        name: "resources",
        aliases: &[],
        group: Group::Look,
        arguments: "[options] <image>",
        summary: "version, manifest, icons, dialogs, Info.plist, notes",
        usage: crate::resources::USAGE,
        run: crate::resources::run,
    },
    Command {
        name: "size",
        aliases: &[],
        group: Group::Size,
        arguments: "[options] <file>...",
        summary: "by section, library, compiland, symbol, and more",
        usage: crate::size::USAGE,
        run: crate::size::run,
    },
    Command {
        name: "inlines",
        aliases: &[],
        group: Group::Size,
        arguments: "[options] <image>",
        summary: "by the functions inlined into its code",
        usage: crate::lines::INLINES_USAGE,
        run: crate::lines::run_inlines,
    },
    Command {
        name: "sourcefiles",
        aliases: &[],
        group: Group::Size,
        arguments: "[options] <image>",
        summary: "by source file, and line",
        usage: crate::lines::SOURCEFILES_USAGE,
        run: crate::lines::run_sourcefiles,
    },
    Command {
        name: "recommend",
        aliases: &[],
        group: Group::Size,
        arguments: "[options] <image>",
        summary: "what would make it smaller, measured",
        usage: crate::recommend::USAGE,
        run: crate::recommend::run,
    },
    Command {
        name: "query",
        aliases: &[],
        group: Group::Contents,
        arguments: "<image> <query>",
        summary: "its symbols, filtered, grouped, and sorted",
        usage: crate::query::USAGE,
        run: crate::query::run,
    },
    Command {
        name: "about",
        aliases: &[],
        group: Group::Contents,
        arguments: "<image> <name>",
        summary: "everything known of a function or datum, or why it isn't there",
        usage: crate::about::USAGE,
        run: crate::about::run,
    },
    Command {
        name: "xref",
        aliases: &[],
        group: Group::Contents,
        arguments: "[options] <image>",
        summary: "what refers to what, and why each function and datum is there",
        usage: crate::xref::USAGE,
        run: crate::xref::run,
    },
    Command {
        name: "data",
        aliases: &[],
        group: Group::Contents,
        arguments: "<image> <name>",
        summary: "a datum's bytes, and its value read as its type",
        usage: crate::data::USAGE,
        run: crate::data::run,
    },
    Command {
        name: "types",
        aliases: &[],
        group: Group::Contents,
        arguments: "[options] <image>",
        summary: "the layouts of its types, and their padding",
        usage: crate::types::USAGE,
        run: crate::types::run,
    },
    Command {
        name: "vtables",
        aliases: &[],
        group: Group::Contents,
        arguments: "[options] <image>",
        summary: "its virtual function tables, each slot named",
        usage: crate::vtables::USAGE,
        run: crate::vtables::run,
    },
    Command {
        name: "annotations",
        aliases: &[],
        group: Group::Contents,
        arguments: "<image>",
        summary: "the strings code attached to addresses (__annotation)",
        usage: crate::lines::ANNOTATIONS_USAGE,
        run: crate::lines::run_annotations,
    },
    Command {
        name: "diff",
        aliases: &[],
        group: Group::Compare,
        arguments: "[options] <a> <b>",
        summary: "what differs between two images, or two PDBs, and why",
        usage: crate::diff::USAGE,
        run: crate::diff::run,
    },
    Command {
        name: "deps",
        aliases: &[],
        group: Group::Load,
        arguments: "[options] <image>",
        summary: "what it loads, as its loader finds it, and what is missing",
        usage: crate::deps::USAGE,
        run: crate::deps::run,
    },
    Command {
        name: "init",
        aliases: &[],
        group: Group::Load,
        arguments: "[options] <image>",
        summary: "what runs before main, or when a library loads",
        usage: crate::init::USAGE,
        run: crate::init::run,
    },
    Command {
        name: "relocations",
        aliases: &["relocs"],
        group: Group::Load,
        arguments: "[options] <image>",
        summary: "what its loader patches, and what that costs",
        usage: crate::relocations::USAGE,
        run: crate::relocations::run,
    },
    Command {
        name: "symbolize",
        aliases: &[],
        group: Group::Load,
        arguments: "<image> [<address>...]",
        summary: "the function and line at each address, or in a log",
        usage: crate::symbolize::USAGE,
        run: crate::symbolize::run,
    },
    Command {
        name: "checksec",
        aliases: &[],
        group: Group::Build,
        arguments: "[-audit] <image>",
        summary: "its exploit mitigations; -audit: how each object was compiled",
        usage: crate::checksec::USAGE,
        run: crate::checksec::run,
    },
    Command {
        name: "signature",
        aliases: &[],
        group: Group::Build,
        arguments: "<image>",
        summary: "its code signatures (Authenticode, Apple), verified anywhere",
        usage: crate::signature::USAGE,
        run: |args, _| crate::signature::run(args),
    },
    Command {
        name: "linkerlog",
        aliases: &[],
        group: Group::Build,
        arguments: "[options] <log>",
        summary: "why each library member was linked, from /VERBOSE",
        usage: crate::linkerlog::USAGE,
        run: crate::linkerlog::run,
    },
    Command {
        name: "batch",
        aliases: &[],
        group: Group::Build,
        arguments: "<files or dirs>...",
        summary: "a line of JSON for each image: sections, libraries, and more",
        usage: crate::batch::USAGE,
        run: crate::batch::run,
    },
    Command {
        name: "serve",
        aliases: &[],
        group: Group::Serve,
        arguments: "",
        summary: "commands for an editor, keeping what they read in memory",
        usage: crate::serve::USAGE,
        run: crate::serve::run,
    },
    Command {
        name: "mcp",
        aliases: &[],
        group: Group::Serve,
        arguments: "",
        summary: "tools for AI agents (the Model Context Protocol, on stdio)",
        usage: crate::mcp::USAGE,
        run: crate::mcp::run,
    },
    Command {
        name: "help",
        aliases: &["-h", "-help", "--help", "/?", "-?"],
        group: Group::Hexcavator,
        arguments: "[<command>]",
        summary: "this list, or a command's options",
        usage: HELP_USAGE,
        run: help,
    },
    Command {
        name: "version",
        aliases: &["-V", "-version", "--version"],
        group: Group::Hexcavator,
        arguments: "",
        summary: "its version",
        usage: VERSION_USAGE,
        run: version,
    },
    Command {
        name: "licenses",
        aliases: &[],
        group: Group::Hexcavator,
        arguments: "",
        summary: "its license, and those of the code it includes",
        usage: LICENSES_USAGE,
        run: licenses,
    },
];

/// What every command takes, in `help`.
const COMMON: &str = "\
options:
  --cache <path>             keep an index of each image's symbols, so that the
                             next command on it needn't build them: in <path>
                             if it is a file, or in the directory <path> (as
                             app.exe.<hash>.turbonop-index); '--cache .' keeps them
                             in the current directory
  --arch <name>              the image of universal (fat) Mach-O files to read
                             (arm64, x86_64, ...; default: this machine's, else
                             the first)

Every command reads any format (PE, ELF, Mach-O, WebAssembly) with its
debug information (a PDB, or DWARF: in the image, a separate debug file, a
dSYM), which -debug <path> gives (-pdb is another name for it). Debug
information is otherwise looked for beside the image, then in the symbol
directories (TURBONOP_SYMBOL_PATH; _NT_SYMBOL_PATH's local directories and
caches; debuginfod's cache), then on symbol servers, if given (nothing is
asked of a server otherwise; files are fetched with curl):
  --symbol-server <url>      a server with Microsoft's layout (SSQP), such as
                             https://msdl.microsoft.com/download/symbols
                             (TURBONOP_SYMBOL_SERVER: URLs separated by ';')
  --debuginfod <url>         a debuginfod server (TURBONOP_DEBUGINFOD: URLs
                             separated by spaces)
  --symbol-cache <dir>       where to keep what is fetched (TURBONOP_SYMBOL_CACHE;
                             else it is kept in memory only)

A Mach-O image with no dSYM found has its DWARF read from the object files
its debug map names (as the linker left them: relative to the image, or
where the linker ran; archive members too).";

const HELP_USAGE: &str = "\
usage: hexcavator help [<command>]

Lists the commands, or gives one's options (as `hexcavator <command> --help`
does).";

const VERSION_USAGE: &str = "\
usage: hexcavator version

Shows Hexcavator's version.";

const LICENSES_USAGE: &str = "\
usage: hexcavator licenses

Shows Hexcavator's license, and those of the code it includes.";

/// `hexcavator help`: every command, by what it is for.
fn overview() -> String {
    let mut out = String::from(
        "Hexcavator: explore executables, objects, and libraries, and their debug
information. PE, ELF, Mach-O, and WebAssembly alike.

usage: hexcavator <command> [options] ...
",
    );
    for group in Group::ALL {
        let _ = writeln!(out, "\n{}:", group.title());
        for c in COMMANDS.iter().filter(|c| c.group == group) {
            let left = format!("{} {}", c.name, c.arguments);
            let _ = writeln!(out, "  {:<32} {}", left.trim_end(), c.summary);
        }
    }
    let _ = write!(
        out,
        "\n`hexcavator help <command>` gives a command's options.\n\n{COMMON}\n"
    );
    out
}

/// The command `name` names.
fn find(name: &str) -> Option<&'static Command> {
    COMMANDS
        .iter()
        .find(|c| c.name == name || c.aliases.contains(&name))
}

/// The command a mistyped `name` most likely meant: the one a few letters
/// away, or the only one it begins.
fn closest(name: &str) -> Option<&'static str> {
    let name = name.to_ascii_lowercase();
    let near = COMMANDS
        .iter()
        .flat_map(|c| std::iter::once(&c.name).chain(c.aliases))
        .filter(|n| !n.starts_with(['-', '/']))
        .map(|&n| (distance(&name, n), n))
        .min()
        // (Of a short name, one letter: `size` is not `site`'s only reading,
        // but any two letters are anything's.)
        .filter(|&(d, n)| d <= if n.len() < 6 { 1 } else { 2 });
    if let Some((_, n)) = near {
        return Some(n);
    }
    let mut begun = COMMANDS
        .iter()
        .filter(|c| name.len() >= 2 && c.name.starts_with(&name));
    match (begun.next(), begun.next()) {
        (Some(c), None) => Some(c.name),
        _ => None,
    }
}

/// How many letters added, dropped, changed, or swapped with the next make
/// `a` into `b`.
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().take(64).collect(), b.chars().collect());
    // The last two rows of the table, and the one being made.
    let mut before: Vec<usize> = Vec::new();
    let mut last: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.iter().enumerate() {
        let mut row = vec![i + 1];
        for (j, y) in b.iter().enumerate() {
            let mut d = (last[j] + usize::from(x != y))
                .min(last[j + 1] + 1)
                .min(row[j] + 1);
            if i > 0 && j > 0 && *x == b[j - 1] && a[i - 1] == *y {
                d = d.min(before[j - 1] + 1);
            }
            row.push(d);
        }
        before = std::mem::replace(&mut last, row);
    }
    last[b.len()]
}

/// Says there is no command `name`.
fn unknown(name: &str) -> ExitCode {
    let meant = closest(name).map_or_else(String::new, |n| format!(" (did you mean '{n}'?)"));
    ereport!(
        "hexcavator: unknown command '{name}'{meant}\n\n`hexcavator help` lists the commands."
    );
    ExitCode::from(2)
}

/// The program at `path` with its debug information, or, if none is found
/// for it, as its image shows it: said on standard error, once.
pub(crate) fn open_or_infer(
    command: &str,
    path: &std::path::Path,
    debug: Option<&std::path::Path>,
    slice: turbonop_macho::SliceChoice,
) -> Result<turbonop_program::Opened, String> {
    let opened = turbonop_program::Opened::open_or_infer(path, debug, slice)?;
    if opened.missing_debug().is_some() {
        ereport!(
            "hexcavator {command}: {}",
            turbonop_program::inferred_note(path)
        );
    }
    Ok(opened)
}

/// Says what was wrong with the arguments `command` was given, how it is
/// used, and where its options are.
pub(crate) fn misused(command: &str, message: &str) {
    let usage = find(command).map_or("", |c| c.usage);
    // (Its `usage:` lines, up to the first blank one.)
    let usage = usage.split("\n\n").next().unwrap_or_default();
    ereport!(
        "hexcavator {command}: {message}\n\n{usage}\n\n`hexcavator help {command}` gives its options."
    );
}

/// Whether `args` ask for a command's help.
fn asks_for_help(args: &[String]) -> bool {
    args.iter().take_while(|a| *a != "--").any(|a| {
        matches!(
            a.as_str(),
            "--help" | "-help" | "/help" | "-h" | "/?" | "-?"
        )
    })
}

/// Runs the command `args` names. `serving`: for a server, which doesn't
/// run another.
pub(crate) fn run(args: &[String], slice: SliceChoice, serving: bool) -> ExitCode {
    let Some((name, rest)) = args.split_first() else {
        ereport!("{}", overview().trim_end());
        return ExitCode::from(2);
    };
    match find(name) {
        Some(c) if serving && c.group == Group::Serve => unknown(name),
        Some(c) if asks_for_help(rest) => out::print(format!("{}\n", c.usage).as_bytes()),
        Some(c) => (c.run)(rest, slice),
        None => unknown(name),
    }
}

/// Whether `args` name a server.
pub(crate) fn is_server(args: &[String]) -> bool {
    args.first()
        .and_then(|a| find(a))
        .is_some_and(|c| c.group == Group::Serve)
}

fn help(args: &[String], _: SliceChoice) -> ExitCode {
    let Some(name) = args.first() else {
        return out::print(overview().as_bytes());
    };
    match find(name) {
        Some(c) => out::print(format!("{}\n", c.usage).as_bytes()),
        None => unknown(name),
    }
}

fn version(_: &[String], _: SliceChoice) -> ExitCode {
    out::print(format!("hexcavator {}\n", env!("CARGO_PKG_VERSION")).as_bytes())
}

fn licenses(_: &[String], _: SliceChoice) -> ExitCode {
    // THIRD_PARTY_NOTICES.txt (generated by the licenses test from the
    // crates linked in), compressed by build.rs: 247 KB of license texts,
    // most of them alike, in 17 KB.
    let packed = include_bytes!(concat!(env!("OUT_DIR"), "/notices.deflate"));
    match miniz_oxide::inflate::decompress_to_vec(packed) {
        Ok(notices) => out::print(&notices),
        Err(e) => {
            ereport!("hexcavator licenses: {e:?}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_string()).collect()
    }

    /// What a command prints, and its code.
    fn ran(a: &[&str]) -> (ExitCode, String, String) {
        let (code, out) = out::capture(|| run(&args(a), SliceChoice::Host, false));
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (code, text(out.stdout), text(out.stderr))
    }

    #[test]
    fn every_command_is_described_once() {
        for (i, c) in COMMANDS.iter().enumerate() {
            let start = format!("usage: hexcavator {}", c.name);
            assert!(c.usage.starts_with(&start), "{}: {}", c.name, c.usage);
            assert!(!c.summary.is_empty() && !c.summary.ends_with('.'));
            for n in std::iter::once(&c.name).chain(c.aliases) {
                let named = |d: &Command| d.name == *n || d.aliases.contains(n);
                assert_eq!(COMMANDS.iter().position(named), Some(i), "{n}");
            }
        }
        let overview = overview();
        for c in COMMANDS {
            assert_eq!(overview.matches(c.summary).count(), 1, "{}", c.name);
        }
        for line in overview.lines() {
            assert!(line.len() <= 100, "{line}");
        }
    }

    #[test]
    fn help_is_a_success_on_standard_output() {
        for c in COMMANDS {
            for ask in [
                &["help", c.name][..],
                &[c.name, "--help"],
                &[c.name, "-h"],
                &[c.name, "nonesuch.exe", "/?"],
            ] {
                let (code, out, err) = ran(ask);
                assert_eq!(code, ExitCode::SUCCESS, "{ask:?}");
                assert_eq!(out, format!("{}\n", c.usage), "{ask:?}");
                assert_eq!(err, "", "{ask:?}");
            }
        }
        for ask in ["help", "-h", "--help", "/?"] {
            assert_eq!(ran(&[ask]), (ExitCode::SUCCESS, overview(), String::new()));
        }
    }

    #[test]
    fn a_mistyped_command_gets_a_suggestion() {
        for (typed, meant) in [
            ("sizes", Some("size")),
            ("szie", Some("size")),
            ("simbolize", Some("symbolize")),
            ("symb", Some("symbolize")),
            ("Diff", Some("diff")),
            ("relocation", Some("relocations")),
            ("nonesuch", None),
            ("s", None),
            ("app.exe", None),
        ] {
            assert_eq!(closest(typed), meant, "{typed}");
        }
        let (code, out, err) = ran(&["szie", "app.exe"]);
        assert_eq!((code, out.as_str()), (ExitCode::from(2), ""));
        assert_eq!(
            err,
            "hexcavator: unknown command 'szie' (did you mean 'size'?)\n\n\
             `hexcavator help` lists the commands.\n"
        );
        assert_eq!(ran(&["help", "szie"]).0, ExitCode::from(2));
    }

    #[test]
    fn a_misused_command_says_how_it_is_used() {
        let (code, out, err) = ran(&["about", "app.exe"]);
        assert_eq!((code, out.as_str()), (ExitCode::from(2), ""));
        assert!(err.contains("\n\nusage: hexcavator about"), "{err}");
        assert!(err.ends_with("`hexcavator help about` gives its options.\n"));
        // (Not all its options, which would hide what was wrong.)
        assert!(err.lines().count() <= 8, "{err}");
    }

    #[test]
    fn a_server_runs_no_server() {
        for name in ["serve", "mcp"] {
            let (code, _) = out::capture(|| run(&args(&[name]), SliceChoice::Host, true));
            assert_eq!(code, ExitCode::from(2));
            assert!(is_server(&args(&[name])));
        }
        assert!(!is_server(&args(&["size"])));
    }
}
