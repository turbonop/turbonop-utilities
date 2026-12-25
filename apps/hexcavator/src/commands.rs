//! The commands: one table, which dispatch, `help`, `<command> --help`, and
//! the suggestion for a mistyped name all come from.

mod completions;

use std::fmt::Write as _;
use std::process::ExitCode;

use turbonop_explore::Session;

use serde_json::{Map, Value};

use crate::options::{self, Arguments, Failure, Operand, OptionSpec, Outcome, operand};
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
    /// Its name: one word, or (`dump pdb`) two.
    name: &'static str,
    group: Group,
    /// What it takes, besides its options.
    operands: &'static [Operand],
    /// What it does, in `help`'s list: a line.
    summary: &'static str,
    /// What it does, in its own help.
    about: &'static str,
    options: &'static [OptionSpec],
    /// Whether what follows `--` is a base to compare with.
    compares: bool,
    run: Run,
}

/// Who runs a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Caller {
    /// Whoever typed it.
    CommandLine,
    /// A server, which runs no other; and whether its request may write a
    /// file.
    Server { writes: bool },
}

/// What runs a command.
enum Run {
    /// Given its arguments as its options read them.
    Parsed(fn(&Arguments, &Session) -> Outcome),
    /// Given them as they are: it has another tool's options.
    Raw(fn(&[String], &Session) -> Outcome),
}

impl Command {
    /// `usage: ...`: how it is used.
    fn synopsis(&self) -> String {
        let mut out = format!("usage: hexcavator {}", self.name);
        if !self.options.is_empty() || matches!(self.run, Run::Raw(_)) {
            out.push_str(" [options]");
        }
        for o in self.operands {
            let _ = write!(out, " {o}");
        }
        if self.compares {
            out.push_str(" [-- <base>]");
        }
        out
    }

    /// Its own help.
    fn usage(&self) -> String {
        let mut out = format!("{}\n\n{}\n", self.synopsis(), self.about);
        let options = self.options();
        if !options.is_empty() {
            let _ = write!(out, "\noptions:\n{}", options::describe(&options));
        }
        out
    }

    /// Its options: those it lists, and what whatever answers in JSON takes.
    fn options(&self) -> Vec<OptionSpec> {
        let mut out = self.options.to_vec();
        if self.compares {
            out.insert(0, options::BASE);
        }
        // (`batch` has a line of JSON for each image: no one answer.)
        let json = out.iter().position(|o| o.names[0] == "json");
        if let Some(i) = json.filter(|_| self.name != "batch") {
            out.insert(i + 1, options::XLSX);
        }
        out
    }

    /// Runs it with `args`, by `run`: as a workbook, if one is asked for.
    fn parsed(
        &self,
        run: fn(&Arguments, &Session) -> Outcome,
        args: Arguments,
        session: &Session,
        caller: Caller,
    ) -> Outcome {
        let writes = |o: &&OptionSpec| o.writes && args.has(o.names[0]);
        if caller == (Caller::Server { writes: false })
            && let Some(o) = self.options().iter().find(writes)
        {
            return Err(Failure::Failed(format!(
                "{} writes a file, which the request doesn't allow (\"writes\": true)",
                o.typed()
            )));
        }
        // (No request can allow this: names in it may come from a file, and
        // a page's reader hasn't been asked.)
        let runs = |o: &&OptionSpec| o.runs && args.has(o.names[0]);
        if caller != Caller::CommandLine
            && let Some(o) = self.options().iter().find(runs)
        {
            return Err(Failure::Failed(format!(
                "{} runs the program, which only the command line can ask for",
                o.typed()
            )));
        }
        let Some(path) = args.path("xlsx") else {
            return run(&args, session);
        };
        let lists = self.options.iter().any(|o| o.names[0] == "limit");
        let args = match lists && !args.has("limit") {
            true => args.with("limit", "0"),
            false => args,
        };
        let args = args.with("json", "");
        crate::export::as_workbook(&path, || run(&args, session))
    }

    pub(crate) fn name(&self) -> &'static str {
        self.name
    }

    /// Whether it answers questions about files: not a server, nor about
    /// hexcavator itself.
    pub(crate) fn reads_files(&self) -> bool {
        // (Nor is a whole image's contents an answer.)
        !matches!(self.group, Group::Serve | Group::Hexcavator) && self.name != "export"
    }

    /// What it does, for a program that would run it.
    pub(crate) fn description(&self) -> String {
        format!("{}.\n\n{}", capitalized(self.summary), self.about)
    }

    /// What it takes, by name, as JSON Schema's properties; and which of
    /// them it needs. (Not what would write a file, or run the program.)
    pub(crate) fn schema(&self) -> (Map<String, Value>, Vec<&'static str>) {
        let mut properties = Map::new();
        for o in self.operands {
            properties.insert(o.name.into(), o.schema());
        }
        if self.compares {
            let base = "another build of it, to compare it with";
            properties.insert("base".into(), options::schema("string", base));
        }
        if matches!(self.run, Run::Raw(_)) {
            let options = "its options, each as it is typed (above)";
            properties.insert("options".into(), options::strings(options));
        }
        for o in self.options.iter().filter(|o| o.is_offered()) {
            properties.insert(o.names[0].into(), o.schema());
        }
        let required = self.operands.iter().filter(|o| o.required);
        (properties, required.map(|o| o.name).collect())
    }

    /// Runs it with `arguments`, by name (see [`Command::schema`]).
    pub(crate) fn answer(&self, arguments: &Map<String, Value>, session: &Session) -> Outcome {
        match self.run {
            Run::Parsed(run) => {
                let args = Arguments::named(arguments, self.operands, self.options, self.compares)?;
                run(&args, session)
            }
            Run::Raw(run) => {
                let raw = [options::flag(&["options"], "")];
                let args = Arguments::named(arguments, self.operands, &raw, false)?;
                let mut all: Vec<String> = args.values("options").map(str::to_string).collect();
                all.extend(args.rest);
                run(&all, session)
            }
        }
    }

    /// Runs it, and says what went wrong, if anything did.
    fn run(&self, args: &[String], session: &Session, caller: Caller) -> ExitCode {
        let outcome = match self.run {
            Run::Parsed(run) => Arguments::parse(args, &self.options(), self.compares)
                .and_then(|a| self.parsed(run, a, session, caller)),
            Run::Raw(run) => run(args, session),
        };
        let name = self.name;
        let failure = match outcome {
            Ok(code) => return code,
            Err(failure) => failure,
        };
        match &failure {
            Failure::Misused(message) => ereport!(
                "hexcavator {name}: {message}\n\n{}\n\n`hexcavator help {name}` gives its options.",
                self.synopsis()
            ),
            Failure::Failed(e) => ereport!("hexcavator {name}: {e}"),
            Failure::Said => {}
        }
        failure.code()
    }
}

/// `text`, its first letter a capital.
fn capitalized(text: &str) -> String {
    let mut letters = text.chars();
    let first = letters.next().map(|c| c.to_uppercase().to_string());
    first.unwrap_or_default() + letters.as_str()
}

/// What most commands read.
const IMAGE: Operand = operand(
    "image",
    "the path of an executable or shared library (PE, ELF, Mach-O, WebAssembly)",
);
const FILE: Operand = operand(
    "file",
    "the path of an executable, shared library, object, or static library",
);
const IMAGE_AT: Operand = operand(
    "image",
    "the path of an executable or shared library; path@base, if it was loaded at base",
);
const NAME: Operand = operand("name", "a function's or variable's name");

/// Every command, in the order `help` lists them.
static COMMANDS: &[Command] = &[
    Command {
        name: "info",
        group: Group::Look,
        operands: &[FILE.many()],
        summary: "what kind of file each is, and what it holds",
        about: crate::info::ABOUT,
        options: crate::info::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::info::run),
    },
    Command {
        name: "dump",
        group: Group::Look,
        operands: &[FILE.many()],
        summary: "its headers, tables, and code, as dumpbin or readelf has them",
        about: crate::dump::ABOUT,
        options: &[],
        compares: false,
        run: Run::Raw(crate::dump::run),
    },
    Command {
        name: "dump pdb",
        group: Group::Look,
        operands: &[FILE],
        summary: "a PDB's contents, or those of an image's PDB",
        about: crate::pdb::ABOUT,
        options: crate::pdb::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::pdb::run),
    },
    Command {
        name: "dump dwarf",
        group: Group::Look,
        operands: &[FILE],
        summary: "its DWARF, as llvm-dwarfdump shows it",
        about: crate::dwarf::ABOUT,
        options: crate::dwarf::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::dwarf::run),
    },
    Command {
        name: "dump ltcg",
        group: Group::Look,
        operands: &[FILE.many()],
        summary: "Visual C++ LTCG (/GL) objects, and libraries of them",
        about: crate::ltcg::ABOUT,
        options: crate::ltcg::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::ltcg::run),
    },
    Command {
        name: "dump dotnet",
        group: Group::Look,
        operands: &[FILE.many()],
        summary: ".NET metadata, IL, resources, native code, and portable PDBs",
        about: crate::dotnet::ABOUT,
        options: crate::dotnet::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::dotnet::run),
    },
    Command {
        name: "resources",
        group: Group::Look,
        operands: &[IMAGE],
        summary: "version, manifest, icons, dialogs, Info.plist, notes",
        about: crate::resources::ABOUT,
        options: crate::resources::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::resources::run),
    },
    Command {
        name: "signature",
        group: Group::Look,
        operands: &[IMAGE.many()],
        summary: "its code signatures (Authenticode, Apple), verified anywhere",
        about: crate::signature::ABOUT,
        options: crate::signature::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::signature::run),
    },
    Command {
        name: "size",
        group: Group::Size,
        operands: &[FILE.many()],
        summary: "by section, library, compiland, symbol, and more",
        about: crate::size::ABOUT,
        options: crate::size::OPTIONS,
        compares: true,
        run: Run::Parsed(crate::size::run),
    },
    Command {
        name: "generics",
        group: Group::Size,
        operands: &[IMAGE],
        summary: "by a Rust program's generic functions, and who used them",
        about: crate::generics::ABOUT,
        options: crate::generics::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::generics::run),
    },
    Command {
        name: "panics",
        group: Group::Size,
        operands: &[IMAGE],
        summary: "by what a Rust program's panics cost it, and whose they are",
        about: crate::panics::ABOUT,
        options: crate::panics::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::panics::run),
    },
    Command {
        name: "futures",
        group: Group::Size,
        operands: &[IMAGE],
        summary: "by the sizes of a Rust program's async functions' futures",
        about: crate::futures::ABOUT,
        options: crate::futures::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::futures::run),
    },
    Command {
        name: "inlines",
        group: Group::Size,
        operands: &[IMAGE],
        summary: "by the functions inlined into its code",
        about: crate::lines::INLINES_ABOUT,
        options: crate::lines::INLINES_OPTIONS,
        compares: false,
        run: Run::Parsed(crate::lines::run_inlines),
    },
    Command {
        name: "sourcefiles",
        group: Group::Size,
        operands: &[IMAGE],
        summary: "by source file, and line",
        about: crate::lines::SOURCEFILES_ABOUT,
        options: crate::lines::SOURCEFILES_OPTIONS,
        compares: false,
        run: Run::Parsed(crate::lines::run_sourcefiles),
    },
    Command {
        name: "findings",
        group: Group::Size,
        operands: &[IMAGE],
        summary: "what wastes space in it, with advice",
        about: crate::findings::ABOUT,
        options: crate::findings::OPTIONS,
        compares: true,
        run: Run::Parsed(crate::findings::run),
    },
    Command {
        name: "recommend",
        group: Group::Size,
        operands: &[IMAGE],
        summary: "what would make it smaller, measured",
        about: crate::recommend::ABOUT,
        options: crate::recommend::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::recommend::run),
    },
    Command {
        name: "budget",
        group: Group::Size,
        operands: &[operand("budget", "the limits (JSON: see above)"), IMAGE],
        summary: "whether it keeps to limits on its size, and its growth",
        about: crate::budget::ABOUT,
        options: crate::budget::OPTIONS,
        compares: true,
        run: Run::Parsed(crate::budget::run),
    },
    Command {
        name: "symbols",
        group: Group::Contents,
        operands: &[
            IMAGE,
            operand("query", "which symbols, and what of them (above)").optional(),
        ],
        summary: "its symbols, filtered, grouped, and sorted",
        about: crate::symbols::ABOUT,
        options: crate::symbols::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::symbols::run),
    },
    Command {
        name: "export",
        group: Group::Contents,
        operands: &[IMAGE],
        summary: "all of it as tables, for SQLite or Excel",
        about: crate::export::ABOUT,
        options: crate::export::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::export::run),
    },
    Command {
        name: "about",
        group: Group::Contents,
        operands: &[IMAGE, NAME],
        summary: "everything known of a function or datum, or why it isn't there",
        about: crate::about::ABOUT,
        options: crate::about::OPTIONS,
        compares: true,
        run: Run::Parsed(crate::about::run),
    },
    Command {
        name: "part",
        group: Group::Contents,
        operands: &[
            IMAGE,
            operand("name", "a library, object, section, or COFF group"),
        ],
        summary: "one library, object, or section: its symbols, and its build",
        about: crate::part::ABOUT,
        options: crate::part::OPTIONS,
        compares: true,
        run: Run::Parsed(crate::part::run),
    },
    Command {
        name: "at",
        group: Group::Contents,
        operands: &[
            IMAGE,
            operand(
                "address",
                "a hexadecimal address, or (with --file) an offset",
            ),
        ],
        summary: "what is at an address, or at an offset in the file",
        about: crate::at::ABOUT,
        options: crate::at::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::at::run),
    },
    Command {
        name: "disasm",
        group: Group::Contents,
        operands: &[
            IMAGE,
            operand(
                "function|0xaddress",
                "the function's name, or an address in it",
            ),
        ],
        summary: "a function's instructions, or two functions' compared",
        about: crate::disasm::ABOUT,
        options: crate::disasm::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::disasm::run),
    },
    Command {
        name: "data",
        group: Group::Contents,
        operands: &[
            IMAGE,
            operand("name|0xaddress", "a variable's name, or an address"),
        ],
        summary: "a datum's bytes and value, by its name or an address",
        about: crate::data::ABOUT,
        options: crate::data::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::data::run),
    },
    Command {
        name: "types",
        group: Group::Contents,
        operands: &[IMAGE],
        summary: "the layouts of its types, and their padding",
        about: crate::types::ABOUT,
        options: crate::types::OPTIONS,
        compares: true,
        run: Run::Parsed(crate::types::run),
    },
    Command {
        name: "vtables",
        group: Group::Contents,
        operands: &[IMAGE],
        summary: "its virtual function tables, each slot named",
        about: crate::vtables::ABOUT,
        options: crate::vtables::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::vtables::run),
    },
    Command {
        name: "why",
        group: Group::Contents,
        operands: &[IMAGE, NAME],
        summary: "why a function or datum is there: what keeps it",
        about: crate::refs::WHY_ABOUT,
        options: crate::refs::WHY_OPTIONS,
        compares: false,
        run: Run::Parsed(crate::refs::run_why),
    },
    Command {
        name: "refs",
        group: Group::Contents,
        operands: &[IMAGE, NAME.optional()],
        summary: "what refers to what, and what nothing refers to",
        about: crate::refs::ABOUT,
        options: crate::refs::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::refs::run),
    },
    Command {
        name: "annotations",
        group: Group::Contents,
        operands: &[IMAGE],
        summary: "the strings code attached to addresses (__annotation)",
        about: crate::lines::ANNOTATIONS_ABOUT,
        options: crate::lines::ANNOTATIONS_OPTIONS,
        compares: false,
        run: Run::Parsed(crate::lines::run_annotations),
    },
    Command {
        name: "diff",
        group: Group::Compare,
        operands: &[
            operand("old", "the file before"),
            operand("new", "the file after"),
        ],
        summary: "what differs between two images, or two PDBs, and why",
        about: crate::diff::ABOUT,
        options: crate::diff::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::diff::run),
    },
    Command {
        name: "deps",
        group: Group::Load,
        operands: &[IMAGE],
        summary: "what it loads, as its loader finds it, and what is missing",
        about: crate::deps::ABOUT,
        options: crate::deps::OPTIONS,
        compares: true,
        run: Run::Parsed(crate::deps::run),
    },
    Command {
        name: "init",
        group: Group::Load,
        operands: &[IMAGE],
        summary: "what runs before main, or when a library loads",
        about: crate::init::ABOUT,
        options: crate::init::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::init::run),
    },
    Command {
        name: "relocations",
        group: Group::Load,
        operands: &[IMAGE],
        summary: "what its loader patches, and what that costs",
        about: crate::relocations::ABOUT,
        options: crate::relocations::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::relocations::run),
    },
    Command {
        name: "symbolize",
        group: Group::Load,
        operands: &[
            IMAGE_AT.many(),
            operand(
                "address",
                "an address: a hexadecimal number, or name+0x<offset>",
            )
            .optional()
            .many(),
        ],
        summary: "the function and line at each address, or in a log",
        about: crate::symbolize::ABOUT,
        options: crate::symbolize::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::symbolize::run),
    },
    Command {
        name: "security",
        group: Group::Build,
        operands: &[IMAGE.many()],
        summary: "its exploit mitigations; --audit: how each object was compiled",
        about: crate::security::ABOUT,
        options: crate::security::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::security::run),
    },
    Command {
        name: "linkerlog",
        group: Group::Build,
        operands: &[operand("log", "the linker's log")],
        summary: "why each library member was linked, from /VERBOSE",
        about: crate::linkerlog::ABOUT,
        options: crate::linkerlog::OPTIONS,
        compares: true,
        run: Run::Parsed(crate::linkerlog::run),
    },
    Command {
        name: "batch",
        group: Group::Build,
        operands: &[operand("path", "a file, or a directory of them").many()],
        summary: "a line of JSON for each image: sections, libraries, and more",
        about: crate::batch::ABOUT,
        options: crate::batch::OPTIONS,
        compares: false,
        run: Run::Parsed(crate::batch::run),
    },
    Command {
        name: "serve",
        group: Group::Serve,
        operands: &[],
        summary: "commands for an editor, keeping what they read in memory",
        about: crate::serve::ABOUT,
        options: &[],
        compares: false,
        run: Run::Parsed(crate::serve::run),
    },
    Command {
        name: "mcp",
        group: Group::Serve,
        operands: &[],
        summary: "tools for AI agents (the Model Context Protocol, on stdio)",
        about: crate::mcp::ABOUT,
        options: &[],
        compares: false,
        run: Run::Parsed(crate::mcp::run),
    },
    Command {
        name: "help",
        group: Group::Hexcavator,
        operands: &[operand("command", "a command's name").optional()],
        summary: "this list, or a command's options",
        about: HELP_ABOUT,
        options: &[],
        compares: false,
        run: Run::Parsed(help),
    },
    Command {
        name: "completions",
        group: Group::Hexcavator,
        operands: &[operand("shell", "bash, zsh, fish, or powershell")],
        summary: "a script for a shell to complete commands and options",
        about: completions::ABOUT,
        options: &[],
        compares: false,
        run: Run::Parsed(completions::run),
    },
    Command {
        name: "version",
        group: Group::Hexcavator,
        operands: &[],
        summary: "its version",
        about: VERSION_ABOUT,
        options: &[],
        compares: false,
        run: Run::Parsed(version),
    },
    Command {
        name: "licenses",
        group: Group::Hexcavator,
        operands: &[],
        summary: "its license, and those of the code it includes",
        about: LICENSES_ABOUT,
        options: &[],
        compares: false,
        run: Run::Parsed(licenses),
    },
];

/// What every command takes, in `help`.
const COMMON: &str = "\
options:
  --cache <path>             keep an index of each image's symbols, so that the
                             next command on it needn't build them: in <path>
                             if it is a file, or in the directory <path> (as
                             app.exe.<hash>.turbonop-index); '--cache .'
                             keeps them in the current directory
  --arch <name>              the image of universal (fat) Mach-O files to read
                             (arm64, x86_64, ...; default: this machine's, else
                             the first)

Exit status: 0, done; 1, the answer is no (two files that differ, a budget
exceeded, a signature that doesn't verify); 2, a mistake in the command
line; 3, it couldn't be done.

Every command reads any format (PE, ELF, Mach-O, WebAssembly) with its
debug information (a PDB, or DWARF: in the image, a separate debug file, a
dSYM), which --debug <path> gives (--pdb is another name for it). Debug
information is otherwise looked for beside the image, then in the symbol
directories (TURBONOP_SYMBOL_PATH; _NT_SYMBOL_PATH's local directories and
caches; debuginfod's cache), then on symbol servers, if given (nothing is
asked of a server otherwise; files are fetched with curl):
  --symbol-server <url>      a server with Microsoft's layout (SSQP), such as
                             https://msdl.microsoft.com/download/symbols
                             (TURBONOP_SYMBOL_SERVER: URLs separated by ';')
  --debuginfod <url>         a debuginfod server (TURBONOP_DEBUGINFOD: URLs
                             separated by spaces)
  --symbol-cache <dir>       where to keep what is fetched
                             (TURBONOP_SYMBOL_CACHE; else it is kept in memory
                             only)

A Mach-O image with no dSYM found has its DWARF read from the object files
its debug map names (as the linker left them: relative to the image, or
where the linker ran; archive members too).";

const HELP_ABOUT: &str = "\
Lists the commands, or gives one's options (as `hexcavator <command> --help`
does).";

const VERSION_ABOUT: &str = "\
Shows Hexcavator's version.";

const LICENSES_ABOUT: &str = "\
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
            let _ = writeln!(out, "  {:<12} {}", c.name, c.summary);
        }
    }
    let _ = write!(
        out,
        "\n`hexcavator help <command>` gives a command's options.\n\n{COMMON}\n"
    );
    out
}

/// See [`crate::program_place`].
pub(crate) fn program_place(args: &[String]) -> Option<Option<crate::ProgramPlace>> {
    let (command, rest) = find(args)?;
    if command.group == Group::Hexcavator {
        return Some(None);
    }
    let program = |o: &Operand| ["image", "file", "new"].contains(&o.name);
    let place = match command.operands.iter().position(program)? {
        0 => crate::ProgramPlace::First(args.len() - rest.len()),
        _ => crate::ProgramPlace::Last,
    };
    Some(Some(place))
}

/// Every command's name.
pub(crate) fn names() -> impl Iterator<Item = &'static str> {
    COMMANDS.iter().map(|c| c.name)
}

pub(crate) fn all() -> impl Iterator<Item = &'static Command> {
    COMMANDS.iter()
}

/// The command that `args` begin with the name of, and what follows it.
fn find(args: &[String]) -> Option<(&'static Command, &[String])> {
    let first = args.first()?;
    // (As other programs have them.)
    let first = match first.as_str() {
        "-h" | "-help" | "--help" | "/?" | "-?" => "help",
        "-V" | "-version" | "--version" => "version",
        name => name,
    };
    let words = |c: &Command| match c.name.split_once(' ') {
        Some((a, b)) => (a == first && args.get(1).is_some_and(|x| x == b)).then_some(2),
        None => (c.name == first).then_some(1),
    };
    // (The longest name: `dump pdb` is not `dump` of a file named pdb.)
    COMMANDS
        .iter()
        .filter_map(|c| Some((words(c)?, c)))
        .max_by_key(|&(n, _)| n)
        .map(|(n, c)| (c, &args[n..]))
}

/// Which of `names` a mistyped `name` most likely meant: the one a few
/// letters away, or the only one it begins.
pub(crate) fn nearest<'a>(
    name: &str,
    names: impl Iterator<Item = &'a str> + Clone,
) -> Option<&'a str> {
    let name = name.to_ascii_lowercase();
    let near = names
        .clone()
        .map(|n| (distance(&name, n), n))
        .min()
        // (Of a short name, one letter: `size` is not `site`'s only reading,
        // but any two letters are anything's; and nothing is a letter's.)
        .filter(|&(d, n)| n.len() > 2 && d <= if n.len() < 6 { 1 } else { 2 });
    if let Some((_, n)) = near {
        return Some(n);
    }
    let mut begun = names.filter(|n| name.len() >= 2 && n.starts_with(&name));
    match (begun.next(), begun.next()) {
        (Some(n), None) => Some(n),
        _ => None,
    }
}

/// The command a mistyped `name` most likely meant.
fn closest(name: &str) -> Option<&'static str> {
    nearest(
        name,
        COMMANDS.iter().map(|c| c.name).filter(|n| !n.contains(' ')),
    )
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
    ExitCode::from(options::MISUSED)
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

/// Runs the command `args` names, for `caller`.
pub(crate) fn run(args: &[String], session: &Session, caller: Caller) -> ExitCode {
    let Some(name) = args.first() else {
        ereport!("{}", overview().trim_end());
        return ExitCode::from(options::MISUSED);
    };
    match find(args) {
        Some((c, _)) if caller != Caller::CommandLine && c.group == Group::Serve => unknown(name),
        Some((c, rest)) if asks_for_help(rest) => out::print(c.usage().as_bytes()),
        Some((c, rest)) => c.run(rest, session, caller),
        None => unknown(name),
    }
}

/// Whether `args` name a server.
pub(crate) fn is_server(args: &[String]) -> bool {
    find(args).is_some_and(|(c, _)| c.group == Group::Serve)
}

fn help(args: &Arguments, _: &Session) -> Outcome {
    let Some(name) = args.rest.first() else {
        return Ok(out::print(overview().as_bytes()));
    };
    Ok(match find(&args.rest) {
        Some((c, [])) => out::print(c.usage().as_bytes()),
        Some((_, [extra, ..])) => {
            return Err(options::misused(format!("unexpected argument '{extra}'")));
        }
        None => unknown(name),
    })
}

fn version(args: &Arguments, _: &Session) -> Outcome {
    args.none()?;
    let text = format!("hexcavator {}\n", env!("CARGO_PKG_VERSION"));
    Ok(out::print(text.as_bytes()))
}

fn licenses(args: &Arguments, _: &Session) -> Outcome {
    args.none()?;
    // THIRD_PARTY_NOTICES.txt (generated by the licenses test from the
    // crates linked in), compressed by build.rs: 247 KB of license texts,
    // most of them alike, in 17 KB.
    let packed = include_bytes!(concat!(env!("OUT_DIR"), "/notices.deflate"));
    let notices = miniz_oxide::inflate::decompress_to_vec(packed).map_err(|e| format!("{e:?}"))?;
    Ok(out::print(&notices))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_string()).collect()
    }

    /// What a command prints, and its code.
    fn ran(a: &[&str]) -> (ExitCode, String, String) {
        let (code, out) = out::capture(|| run(&args(a), &Session::default(), Caller::CommandLine));
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (code, text(out.stdout), text(out.stderr))
    }

    #[test]
    fn every_command_is_described_once() {
        for (i, c) in COMMANDS.iter().enumerate() {
            assert!(!c.summary.is_empty() && !c.summary.ends_with('.'));
            assert!(!c.about.is_empty() && !c.about.starts_with("usage:"));
            assert_eq!(
                COMMANDS.iter().position(|d| d.name == c.name),
                Some(i),
                "{}",
                c.name
            );
            // An option is declared once, by names of its own.
            let names: Vec<&str> = c.options.iter().flat_map(|o| o.names).copied().collect();
            for (k, n) in names.iter().enumerate() {
                assert!(!names[..k].contains(n), "{}: --{n}", c.name);
            }
            // Its options are described once (but `dump`'s, which are other
            // tools'), and its help fits a terminal.
            if matches!(c.run, Run::Parsed(_)) {
                let listed = c.about.lines().any(|l| {
                    let l = l.trim_start();
                    l.starts_with("-debug ") || l.starts_with("-json ")
                });
                assert!(!listed, "{}", c.name);
            }
            for line in c.usage().lines() {
                assert!(line.chars().count() <= 80, "{}: {line}", c.name);
            }
        }
        let overview = overview();
        for c in COMMANDS {
            assert_eq!(overview.matches(c.summary).count(), 1, "{}", c.name);
        }
        for line in overview.lines() {
            assert!(line.len() <= 80, "{line}");
        }
    }

    #[test]
    fn help_is_a_success_on_standard_output() {
        for c in COMMANDS {
            for ask in [&["help"][..], &["--help"], &["-h"], &["nonesuch.exe", "/?"]] {
                let mut ask = ask.to_vec();
                let at = usize::from(ask == ["help"]);
                ask.splice(at..at, c.name.split(' '));
                let ask = &ask[..];
                let (code, out, err) = ran(ask);
                assert_eq!(code, ExitCode::SUCCESS, "{ask:?}");
                assert_eq!(out, c.usage(), "{ask:?}");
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
            ("symb", None),
            ("linker", Some("linkerlog")),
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

    /// A name in a file that looks like an option writes nothing.
    #[test]
    fn a_server_writes_only_if_asked_to() {
        for line in [
            &["about", "nonesuch.exe", "--xlsx=written"][..],
            &["export", "nonesuch.exe", "-o", "written"],
            &[
                "resources",
                "nonesuch.exe",
                "-show",
                "1",
                "-save",
                "written",
            ],
        ] {
            let ran = |writes| {
                let server = Caller::Server { writes };
                let (_, out) = out::capture(|| run(&args(line), &Session::default(), server));
                String::from_utf8(out.stderr).unwrap()
            };
            assert!(ran(false).contains("doesn't allow"), "{line:?}");
            assert!(!ran(true).contains("doesn't allow"), "{line:?}");
        }
    }

    #[test]
    fn a_server_runs_no_server() {
        for name in ["serve", "mcp"] {
            let server = Caller::Server { writes: true };
            let (code, _) = out::capture(|| run(&args(&[name]), &Session::default(), server));
            assert_eq!(code, ExitCode::from(2));
            assert!(is_server(&args(&[name])));
        }
        assert!(!is_server(&args(&["size"])));
    }
}
