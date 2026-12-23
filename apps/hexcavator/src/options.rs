//! What commands take: their options, declared once, from which the parser,
//! the help, and shell completions all come.
//!
//! Options are written `--name`, `--name value`, or `--name=value`; one dash
//! does as well as two (as Microsoft's tools and Bloaty's short options
//! have it). `--` ends them: what follows is a base image, for a command
//! that compares, or else more arguments.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

/// An option.
pub(crate) struct OptionSpec {
    /// Its name, then its other names.
    pub(crate) names: &'static [&'static str],
    /// What it takes, as help shows it (`<path>`), or nothing (a flag).
    pub(crate) value: &'static str,
    pub(crate) help: &'static str,
}

impl OptionSpec {
    /// Its first name, as it is typed.
    pub(crate) fn typed(&self) -> String {
        let name = self.names[0];
        format!("{}{name}", if name.len() == 1 { "-" } else { "--" })
    }
}

/// A flag.
pub(crate) const fn flag(names: &'static [&'static str], help: &'static str) -> OptionSpec {
    OptionSpec {
        names,
        value: "",
        help,
    }
}

/// An option with a value.
pub(crate) const fn value(
    names: &'static [&'static str],
    value: &'static str,
    help: &'static str,
) -> OptionSpec {
    OptionSpec { names, value, help }
}

/// What every command that lists or reports takes, spelled alike.
pub(crate) const DEBUG: OptionSpec = value(
    &["debug", "pdb"],
    "<path>",
    "its debug information: a PDB, or a file with its DWARF (default: its own, or what it names, \
     found)",
);
pub(crate) const BASE_DEBUG: OptionSpec = value(
    &["base-debug", "base-pdb"],
    "<path>",
    "the base image's debug information",
);
pub(crate) const LIMIT: OptionSpec = value(
    &["limit", "n"],
    "<n>",
    "how many to list (default 20; 0: all)",
);
pub(crate) const JSON: OptionSpec = flag(&["json"], "as JSON");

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
#[derive(Debug, Default)]
pub(crate) struct Arguments {
    /// Each option given, by its (first) name, with its value.
    options: Vec<(&'static str, String)>,
    /// What isn't an option.
    pub(crate) rest: Vec<String>,
    /// What follows `--`.
    pub(crate) base: Vec<String>,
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
                    out.base.extend(after);
                    if out.base.is_empty() {
                        return Err(misused("-- needs a base image"));
                    }
                } else {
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
            out.options.push((first, value));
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

    /// The base image after `--`, if one is given: one at most.
    pub(crate) fn one_base(&self) -> Result<Option<PathBuf>, Failure> {
        match &self.base[..] {
            [] => Ok(None),
            [one] => Ok(Some(one.into())),
            [_, extra, ..] => Err(misused(format!("unexpected argument '{extra}'"))),
        }
    }
}

/// The name of the option `a` is, if it is one: not `-` (standard input),
/// nor an Objective-C method (`-[NSString length]`), nor a number.
fn option_name(a: &str) -> Option<&str> {
    let name = a.strip_prefix("--").or_else(|| a.strip_prefix('-'))?;
    name.starts_with(|c: char| c.is_ascii_alphabetic())
        .then_some(name)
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

    #[test]
    fn help_is_aligned_and_within_eighty_columns() {
        let text = describe(OPTIONS);
        assert!(text.starts_with("  --debug <path>        its debug information: a PDB"));
        assert!(text.contains("\n  --limit, -n <n>       how many to list"));
        assert!(text.lines().all(|l| l.len() <= 80), "{text}");
    }
}
