//! What commands take: their options, declared once, from which the parser,
//! the help, and shell completions all come.
//!
//! Options are written `--name`, `--name value`, or `--name=value`; one dash
//! does as well as two (as Microsoft's tools and Bloaty's short options
//! have it). `--` ends them: what follows is a base image, for a command
//! that compares, or else more arguments.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;

use serde_json::{Map, Value, json};

/// An option.
#[derive(Clone, Copy)]
pub(crate) struct OptionSpec {
    /// Its name, then its other names.
    pub(crate) names: &'static [&'static str],
    /// What it takes, as help shows it (`<path>`), or nothing (a flag).
    pub(crate) value: &'static str,
    pub(crate) help: &'static str,
    /// Whether it names a file to write.
    pub(crate) writes: bool,
    /// Whether it can be given more than once, each value counting.
    pub(crate) repeats: bool,
    /// Whether it has the program itself run: only for whoever typed the
    /// command, never for a server.
    pub(crate) runs: bool,
}

impl OptionSpec {
    /// The same, that can be given more than once.
    pub(crate) const fn repeated(self) -> OptionSpec {
        OptionSpec {
            repeats: true,
            ..self
        }
    }

    /// The same, that has the program run.
    pub(crate) const fn running(self) -> OptionSpec {
        OptionSpec { runs: true, ..self }
    }

    /// Whether it is one that a program that asks by name can give
    /// ([`Arguments::named`]): not what writes a file, or runs the program.
    pub(crate) fn is_offered(&self) -> bool {
        !self.writes && !self.runs
    }

    /// Whether its value is an address, or an offset: hexadecimal, as text.
    fn is_address(&self) -> bool {
        matches!(self.value, "<address>" | "<addr>" | "<offset>")
    }

    /// Its first name, as it is typed.
    pub(crate) fn typed(&self) -> String {
        let name = self.names[0];
        format!("{}{name}", if name.len() == 1 { "-" } else { "--" })
    }

    /// Its value, as JSON Schema.
    pub(crate) fn schema(&self) -> Value {
        let inner = self.value.trim_matches(['<', '>']);
        match inner {
            "" => schema("boolean", self.help),
            "n" => schema("integer", self.help),
            _ if inner.contains('|') => {
                let mut v = schema("string", self.help);
                v["enum"] = inner.split('|').collect();
                v
            }
            _ if self.repeats => strings(self.help),
            _ => schema("string", self.help),
        }
    }
}

/// A flag.
pub(crate) const fn flag(names: &'static [&'static str], help: &'static str) -> OptionSpec {
    OptionSpec {
        names,
        value: "",
        help,
        writes: false,
        repeats: false,
        runs: false,
    }
}

/// An option with a value.
pub(crate) const fn value(
    names: &'static [&'static str],
    value: &'static str,
    help: &'static str,
) -> OptionSpec {
    OptionSpec {
        names,
        value,
        help,
        writes: false,
        repeats: false,
        runs: false,
    }
}

/// An option that names a file to write.
pub(crate) const fn output(names: &'static [&'static str], help: &'static str) -> OptionSpec {
    OptionSpec {
        names,
        value: "<file>",
        help,
        writes: true,
        repeats: false,
        runs: false,
    }
}

/// What a command takes that isn't an option.
#[derive(Clone, Copy)]
pub(crate) struct Operand {
    /// Its name, as usage shows it (`<image>`).
    pub(crate) name: &'static str,
    pub(crate) help: &'static str,
    /// Whether there must be one.
    pub(crate) required: bool,
    /// Whether there can be several.
    pub(crate) several: bool,
}

/// One that there must be one of.
pub(crate) const fn operand(name: &'static str, help: &'static str) -> Operand {
    Operand {
        name,
        help,
        required: true,
        several: false,
    }
}

impl Operand {
    pub(crate) const fn optional(self) -> Operand {
        Operand {
            required: false,
            ..self
        }
    }

    pub(crate) const fn many(self) -> Operand {
        Operand {
            several: true,
            ..self
        }
    }

    pub(crate) fn schema(&self) -> Value {
        if self.several {
            strings(self.help)
        } else {
            schema("string", self.help)
        }
    }
}

impl std::fmt::Display for Operand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = self.name;
        let more = if self.several { "..." } else { "" };
        if self.required {
            write!(f, "<{name}>{more}")
        } else {
            write!(f, "[<{name}>{more}]")
        }
    }
}

/// JSON Schema for a value of this type.
pub(crate) fn schema(kind: &str, description: &str) -> Value {
    json!({ "type": kind, "description": description })
}

/// JSON Schema for one or more strings.
pub(crate) fn strings(description: &str) -> Value {
    json!({
        "type": ["array", "string"],
        "items": { "type": "string" },
        "description": description,
    })
}

/// What every command that lists or reports takes, spelled alike.
pub(crate) const DEBUG: OptionSpec = value(
    &["debug", "pdb"],
    "<path>",
    "its debug information: a PDB, or a file with its DWARF (default: its own, or what it names, \
     found)",
);
/// What every command that names libraries takes.
pub(crate) const ARCHIVE: OptionSpec = value(
    &["archive"],
    "<path>",
    "a static library (an archive: .a, .lib) it may have been linked with: where neither the \
     image nor its debug information says which library an object came from, its code and data \
     are compared with each given; what is found so is likely or possible, not certain",
)
.repeated();
/// What every command that compares takes: what follows `--`, as an option.
pub(crate) const BASE: OptionSpec = value(
    &["base"],
    "<path>",
    "another build of it, to compare it with (as after --)",
)
.repeated();
pub(crate) const BASE_DEBUG: OptionSpec = value(
    &["base-debug", "base-pdb"],
    "<path>",
    "the base image's debug information",
);
pub(crate) const LIMIT: OptionSpec = value(
    &["limit", "n"],
    "<n>",
    "how many of each list to give (default 20; 0: all)",
);
/// What every command that lists what can be told by a part of its name
/// takes.
pub(crate) const FILTER: OptionSpec = value(
    &["filter"],
    "<text>",
    "only those whose names have it, in any case",
);
pub(crate) const JSON: OptionSpec = flag(&["json"], "as JSON");
/// What every command that has [`JSON`] takes too.
pub(crate) const XLSX: OptionSpec = output(
    &["xlsx"],
    "write it all to a file as an Excel workbook, a sheet for each list",
);

/// Why a command didn't do what it was asked.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// Its arguments are wrong.
    Misused(String),
    /// It couldn't be done.
    Failed(String),
    /// It couldn't be done, and has said why.
    Said,
}

impl Failure {
    /// Its exit status.
    pub(crate) fn code(&self) -> ExitCode {
        match self {
            Failure::Misused(_) => ExitCode::from(MISUSED),
            Failure::Failed(_) | Failure::Said => ExitCode::from(FAILED),
        }
    }
}

/// The answer is no: a budget exceeded, two files that differ, a signature
/// that doesn't verify.
pub(crate) const NO: u8 = 1;
/// The arguments are wrong.
pub(crate) const MISUSED: u8 = 2;
/// It couldn't be done.
pub(crate) const FAILED: u8 = 3;

impl From<turbonop_explore::Error> for Failure {
    fn from(e: turbonop_explore::Error) -> Failure {
        match e {
            turbonop_explore::Error::Request(why) => Failure::Misused(why),
            e => Failure::Failed(e.to_string()),
        }
    }
}

impl From<String> for Failure {
    fn from(e: String) -> Self {
        Failure::Failed(e)
    }
}

impl From<turbonop_program::Error> for Failure {
    fn from(e: turbonop_program::Error) -> Self {
        Failure::Failed(e.to_string())
    }
}

/// How a command ends.
pub(crate) type Outcome = Result<ExitCode, Failure>;

/// Arguments that are wrong, for `Err(misused(...))`.
pub(crate) fn misused(message: impl Into<String>) -> Failure {
    Failure::Misused(message.into())
}

/// A command's arguments, read as its options say.
#[derive(Clone, Debug, Default)]
pub(crate) struct Arguments {
    /// Each option given, by its (first) name, with its value.
    options: Vec<(&'static str, String)>,
    /// What isn't an option.
    pub(crate) rest: Vec<String>,
    /// What follows `--`, or `--base` gives: the base to compare with.
    pub(crate) base: Vec<String>,
    /// How many of `rest` came before a `--`, if one did; of a command that
    /// takes a base, how many of `base`.
    pub(crate) dashes: Option<usize>,
}

impl Arguments {
    /// Reads `args`, which may have `options`. `compares`: `--` begins base
    /// images.
    pub(crate) fn parse(
        args: &[String],
        options: &[OptionSpec],
        compares: bool,
    ) -> Result<Arguments, Failure> {
        let mut out = Arguments::default();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if a == "--" {
                let after = it.by_ref().cloned();
                if compares {
                    out.dashes = Some(out.base.len());
                    out.base.extend(after);
                    if out.base.is_empty() {
                        return Err(misused("-- needs a base image"));
                    }
                } else {
                    out.dashes = Some(out.rest.len());
                    out.rest.extend(after);
                }
                break;
            }
            let Some(name) = option_name(a) else {
                out.rest.push(a.clone());
                continue;
            };
            let find = |n: &str| options.iter().find(|o| o.names.contains(&n));
            let (spec, inline) = match find(name) {
                Some(o) => (Some(o), None),
                None => match name.split_once('=') {
                    Some((n, v)) => (find(n), Some(v)),
                    None => (None, None),
                },
            };
            let Some(spec) = spec else {
                let meant = crate::commands::nearest(
                    name.split('=').next().unwrap_or(name),
                    options.iter().flat_map(|o| o.names).copied(),
                );
                let meant = meant.map_or_else(String::new, |n| format!(" (did you mean '--{n}'?)"));
                return Err(misused(format!("unknown option '{a}'{meant}")));
            };
            let first = spec.names[0];
            let value = match (spec.value.is_empty(), inline) {
                (true, None) => String::new(),
                (true, Some(_)) => return Err(misused(format!("--{first} takes no value"))),
                (false, Some(v)) => v.to_string(),
                (false, None) => it
                    .next()
                    .ok_or_else(|| misused(format!("--{first} needs {}", spec.value)))?
                    .clone(),
            };
            if first == BASE.names[0] {
                if value.is_empty() {
                    return Err(misused("--base needs <path>"));
                }
                out.base.push(value);
            } else {
                out.options.push((first, value));
            }
        }
        Ok(out)
    }

    /// Reads `given`, values by the names of what a command takes.
    pub(crate) fn named(
        given: &Map<String, Value>,
        operands: &[Operand],
        options: &[OptionSpec],
        compares: bool,
    ) -> Result<Arguments, Failure> {
        let mut out = Arguments::default();
        let mut by_operand: Vec<Vec<String>> = vec![Vec::new(); operands.len()];
        for (name, value) in given {
            let known = |n: &str| {
                options
                    .iter()
                    .find(|o| o.is_offered() && o.names.contains(&n))
            };
            if let Some(i) = operands.iter().position(|o| o.name == name) {
                by_operand[i] = texts(name, value, name == "address")?;
                if by_operand[i].len() > 1 && !operands[i].several {
                    return Err(misused(format!("`{name}` is one, not several")));
                }
            } else if compares && name == "base" {
                out.base = texts(name, value, false)?;
            } else if let Some(o) = known(name) {
                match value {
                    Value::Bool(false) | Value::Null => {}
                    Value::Bool(true) if o.value.is_empty() => {
                        out.options.push((o.names[0], String::new()));
                    }
                    Value::Bool(true) => {
                        return Err(misused(format!("`{name}` needs {}", o.value)));
                    }
                    _ if o.value.is_empty() => {
                        return Err(misused(format!("`{name}` is true or false")));
                    }
                    _ => {
                        let values = texts(name, value, o.is_address())?;
                        if values.len() > 1 && !o.repeats {
                            return Err(misused(format!("`{name}` is one, not several")));
                        }
                        out.options
                            .extend(values.into_iter().map(|v| (o.names[0], v)));
                    }
                }
            } else {
                let names = operands.iter().map(|o| o.name);
                let options = options.iter().filter(|o| o.is_offered());
                let names = names.chain(options.flat_map(|o| o.names).copied());
                let meant = crate::commands::nearest(name, names);
                let meant = meant.map_or_else(String::new, |n| format!(" (did you mean '{n}'?)"));
                return Err(misused(format!("no argument is named '{name}'{meant}")));
            }
        }
        for (o, values) in operands.iter().zip(by_operand) {
            if o.required && values.is_empty() {
                return Err(misused(format!("`{}` is needed: {}", o.name, o.help)));
            }
            out.rest.extend(values);
        }
        Ok(out)
    }

    /// Whether the option `name` was given.
    pub(crate) fn has(&self, name: &str) -> bool {
        self.options.iter().any(|o| o.0 == name)
    }

    /// The option's value: the last given.
    pub(crate) fn value(&self, name: &str) -> Option<&str> {
        self.values(name).next_back()
    }

    /// Every value given for the option.
    pub(crate) fn values(&self, name: &str) -> impl DoubleEndedIterator<Item = &str> {
        self.options
            .iter()
            .filter(move |o| o.0 == name)
            .map(|o| o.1.as_str())
    }

    /// The option's value, as text of one's own.
    pub(crate) fn text(&self, name: &str) -> Option<String> {
        self.value(name).map(str::to_string)
    }

    /// These, with the option `name` (its first name) as if given `value`
    /// too.
    pub(crate) fn with(mut self, name: &'static str, value: &str) -> Arguments {
        self.options.push((name, value.to_string()));
        self
    }

    /// The debug information given ([`DEBUG`]).
    pub(crate) fn debug(&self) -> Option<&Path> {
        self.value("debug").map(Path::new)
    }

    /// The option's value, as a path.
    pub(crate) fn path(&self, name: &str) -> Option<PathBuf> {
        self.value(name).map(PathBuf::from)
    }

    /// The option's value, as a number.
    pub(crate) fn number<N: FromStr>(&self, name: &str) -> Result<Option<N>, Failure> {
        self.value(name)
            .map(|v| {
                v.parse()
                    .map_err(|_| misused(format!("--{name} needs a number, not '{v}'")))
            })
            .transpose()
    }

    /// `--limit`: how many to list (0, all, as the largest number).
    pub(crate) fn limit(&self) -> Result<usize, Failure> {
        Ok(match self.number("limit")? {
            None => 20,
            Some(0) => usize::MAX,
            Some(n) => n,
        })
    }

    /// The option `name`'s size (`4096`, `64k`, `1M`): none, if it isn't
    /// given; 0, of what may be all, as the largest number.
    pub(crate) fn size(&self, name: &str) -> Result<Option<usize>, Failure> {
        use turbonop_size::rollup::Threshold;
        let Some(v) = self.value(name) else {
            return Ok(None);
        };
        match Threshold::parse(v) {
            Some(Threshold::Bytes(b)) if b >= 0 => Ok(Some(match b {
                0 => usize::MAX,
                b => usize::try_from(b).unwrap_or(usize::MAX),
            })),
            _ => Err(misused(format!(
                "--{name} needs a size (4096, 64k, 1M), not '{v}'"
            ))),
        }
    }

    /// That there are no arguments.
    pub(crate) fn none(&self) -> Result<(), Failure> {
        match self.rest.first() {
            None => Ok(()),
            Some(extra) => Err(misused(format!("unexpected argument '{extra}'"))),
        }
    }

    /// These options, of `image` compared with `base`.
    pub(crate) fn comparing(&self, image: &str, base: &str) -> Arguments {
        Arguments {
            options: self.options.clone(),
            rest: vec![image.to_string()],
            base: vec![base.to_string()],
            dashes: None,
        }
    }

    /// The one argument, `what`.
    pub(crate) fn one(&self, what: &str) -> Result<&str, Failure> {
        match &self.rest[..] {
            [one] => Ok(one),
            [] => Err(misused(format!("no {what} given"))),
            [_, extra, ..] => Err(misused(format!("unexpected argument '{extra}'"))),
        }
    }

    /// The image, and what follows it, `what`, if it is given.
    pub(crate) fn image_and(&self, what: &str) -> Result<(PathBuf, Option<&str>), Failure> {
        match &self.rest[..] {
            [] => Err(misused("no image given")),
            [image] => Ok((image.into(), None)),
            [image, x] => Ok((image.into(), Some(x))),
            [_, _, extra, ..] => Err(misused(format!(
                "unexpected argument '{extra}' (quote {what} that has spaces)"
            ))),
        }
    }

    /// The image, and `what`, which must follow it.
    pub(crate) fn image_with(&self, what: &str) -> Result<(PathBuf, &str), Failure> {
        let (image, x) = self.image_and(what)?;
        Ok((
            image,
            x.ok_or_else(|| misused(format!("no {what} given (after the image)")))?,
        ))
    }

    /// The WebAssembly modules' source maps given with `--source-map
    /// <id>=<path>`: each module's ID, and its map.
    pub(crate) fn source_maps(&self) -> Result<Vec<(String, PathBuf)>, Failure> {
        self.values("source-map")
            .map(|given| match given.split_once('=') {
                Some((id, path)) => Ok((id.to_string(), PathBuf::from(path))),
                None => Err(misused(format!(
                    "--source-map needs <id>=<path>, not '{given}'"
                ))),
            })
            .collect()
    }

    /// The base image after `--`, if one is given: one at most.
    pub(crate) fn one_base(&self) -> Result<Option<PathBuf>, Failure> {
        match &self.base[..] {
            [] => Ok(None),
            [one] => Ok(Some(one.into())),
            [_, extra, ..] => Err(misused(format!("unexpected argument '{extra}'"))),
        }
    }
}

/// The strings `value` has: it, or each of a list's. A number is as it would
/// be typed: an address (`hexadecimal`), with its 0x.
fn texts(name: &str, value: &Value, hexadecimal: bool) -> Result<Vec<String>, Failure> {
    let one = |v: &Value| match v {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(match n.as_u64() {
            Some(n) if hexadecimal => format!("{n:#x}"),
            _ => n.to_string(),
        }),
        _ => Err(misused(format!("`{name}` must be a string, or several"))),
    };
    match value {
        Value::Null => Ok(Vec::new()),
        Value::Array(all) => all.iter().map(one).collect(),
        v => Ok(vec![one(v)?]),
    }
}

/// The name of the option `a` is, if it is one: not `-` (standard input),
/// nor an Objective-C method (`-[NSString length]`), nor a number.
fn option_name(a: &str) -> Option<&str> {
    let name = a.strip_prefix("--").or_else(|| a.strip_prefix('-'))?;
    name.starts_with(|c: char| c.is_ascii_alphabetic())
        .then_some(name)
}

/// `text` as lines no wider than `width`, all of them indented by `indent`.
pub(crate) fn wrapped(text: &str, indent: usize, width: usize) -> String {
    let mut out = String::new();
    let mut line = " ".repeat(indent);
    for word in text.split_whitespace() {
        let empty = line.len() == indent;
        if !empty && line.chars().count() + 1 + word.chars().count() > width {
            out.push_str(&line);
            out.push('\n');
            line = " ".repeat(indent);
        }
        if line.len() > indent {
            line.push(' ');
        }
        line.push_str(word);
    }
    out.push_str(&line);
    out.push('\n');
    out
}

/// `options`, as help lists them.
pub(crate) fn describe(options: &[OptionSpec]) -> String {
    /// Where their descriptions begin, and where lines end.
    const COLUMN: usize = 24;
    const WIDTH: usize = 80;
    let mut out = String::new();
    for o in options {
        let mut left = format!("  {}", o.typed());
        for n in &o.names[1..] {
            // (Its short names: the others are for those who know them.)
            if n.len() == 1 {
                let _ = write!(left, ", -{n}");
            }
        }
        if !o.value.is_empty() {
            let _ = write!(left, " {}", o.value);
        }
        if left.len() + 2 > COLUMN {
            let _ = writeln!(out, "{left}");
            left.clear();
        }
        let mut line = format!("{left:<COLUMN$}");
        let mut empty = true;
        for word in o.help.split_whitespace() {
            if !empty && line.chars().count() + 1 + word.chars().count() > WIDTH {
                let _ = writeln!(out, "{line}");
                line = " ".repeat(COLUMN);
                empty = true;
            }
            if !empty {
                line.push(' ');
            }
            line.push_str(word);
            empty = false;
        }
        let _ = writeln!(out, "{}", line.trim_end());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPTIONS: &[OptionSpec] = &[DEBUG, LIMIT, JSON, value(&["root"], "<cert>", "a root")];

    fn parse(args: &[&str], compares: bool) -> Result<Arguments, String> {
        let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
        Arguments::parse(&args, OPTIONS, compares).map_err(|e| match e {
            Failure::Misused(m) => m,
            e => panic!("{e:?}"),
        })
    }

    #[test]
    fn options_in_every_spelling() {
        for spelled in [
            &["a.exe", "--debug", "x.pdb", "--limit", "5", "--json"][..],
            &["-pdb", "x.pdb", "-n", "5", "a.exe", "-json"],
            &["--debug=x.pdb", "-limit=5", "--json", "a.exe"],
        ] {
            let a = parse(spelled, false).unwrap();
            assert_eq!(a.value("debug"), Some("x.pdb"), "{spelled:?}");
            assert_eq!(a.limit(), Ok(5));
            assert!(a.has("json"));
            assert_eq!(a.one("image"), Ok("a.exe"));
        }
        let a = parse(&["--root", "a", "x", "--root=b=c", "-n", "0"], false).unwrap();
        assert_eq!(a.values("root").collect::<Vec<_>>(), ["a", "b=c"]);
        assert_eq!(a.limit(), Ok(usize::MAX));
        assert_eq!(parse(&[], false).unwrap().limit(), Ok(20));
    }

    #[test]
    fn what_is_not_an_option() {
        let a = parse(&["-", "-[NSString length]", "-1", "--", "-json"], false).unwrap();
        assert_eq!(a.rest, ["-", "-[NSString length]", "-1", "-json"]);
        let a = parse(&["a", "--", "b", "-x"], true).unwrap();
        assert_eq!(
            (a.rest, a.base),
            (vec!["a".into()], vec!["b".into(), "-x".into()])
        );
    }

    #[test]
    fn what_is_wrong_is_said() {
        for (args, compares, says) in [
            (
                &["--jsn"][..],
                false,
                "unknown option '--jsn' (did you mean '--json'?)",
            ),
            (&["-nonesuch=5"], false, "unknown option '-nonesuch=5'"),
            (&["--json=yes"], false, "--json takes no value"),
            (&["a", "--debug"], false, "--debug needs <path>"),
            (&["a", "--"], true, "-- needs a base image"),
        ] {
            assert_eq!(parse(args, compares).unwrap_err(), says);
        }
        let a = parse(&["-n", "many", "x", "y"], false).unwrap();
        assert_eq!(
            a.limit(),
            Err(misused("--limit needs a number, not 'many'"))
        );
        assert_eq!(a.one("image"), Err(misused("unexpected argument 'y'")));
        assert_eq!(a.image_with("name"), Ok(("x".into(), "y")));
        assert_eq!(
            parse(&["x"], false).unwrap().image_with("name"),
            Err(misused("no name given (after the image)"))
        );
    }

    /// Arguments by name, as a program gives them.
    #[test]
    fn named_arguments() {
        const OPERANDS: &[Operand] = &[
            operand("image", "an image"),
            operand("address", "an address").optional().many(),
        ];
        const NAMED: &[OptionSpec] = &[
            DEBUG,
            JSON,
            value(&["root"], "<cert>", "a root").repeated(),
            value(&["lookup"], "<address>", "an address"),
            output(&["save"], "a file"),
        ];
        let named = |v: Value| {
            let given = v.as_object().unwrap();
            Arguments::named(given, OPERANDS, NAMED, true).map_err(|e| match e {
                Failure::Misused(m) => m,
                e => panic!("{e:?}"),
            })
        };
        // (A number is the number it is, where digits would be hexadecimal.)
        let a = named(json!({
            "address": ["10", 4096], "image": "-x.exe", "json": true, "debug": null,
            "root": ["a", "b"], "base": "y", "lookup": 32,
        }));
        let a = a.unwrap();
        assert_eq!(a.rest, ["-x.exe", "10", "0x1000"]);
        assert_eq!(a.base, ["y"]);
        assert!(a.has("json") && !a.has("debug"));
        assert_eq!(a.values("root").collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(a.value("lookup"), Some("0x20"));
        assert!(
            !named(json!({"image": "x", "json": false}))
                .unwrap()
                .has("json")
        );
        for (given, says) in [
            (json!({}), "`image` is needed: an image"),
            (json!({"image": []}), "`image` is needed: an image"),
            (json!({"image": ["a", "b"]}), "`image` is one, not several"),
            (json!({"image": {}}), "`image` must be a string, or several"),
            (
                json!({"image": "x", "debug": ["a", "b"]}),
                "`debug` is one, not several",
            ),
            (json!({"image": "x", "debug": true}), "`debug` needs <path>"),
            (
                json!({"image": "x", "json": "yes"}),
                "`json` is true or false",
            ),
            (
                json!({"image": "x", "jsn": true}),
                "no argument is named 'jsn' (did you mean 'json'?)",
            ),
            (
                json!({"image": "x", "save": "f"}),
                "no argument is named 'save'",
            ),
        ] {
            assert_eq!(named(given).unwrap_err(), says);
        }
    }

    #[test]
    fn help_is_aligned_and_within_eighty_columns() {
        let text = describe(OPTIONS);
        assert!(text.starts_with("  --debug <path>        its debug information: a PDB"));
        assert!(text.contains("\n  --limit, -n <n>       how many of each list"));
        assert!(text.lines().all(|l| l.len() <= 80), "{text}");
    }
}
