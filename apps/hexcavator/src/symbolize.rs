//! `hexcavator symbolize`: the function, source line, and inlined functions at
//! addresses of images; or the same added to the addresses in text (a log,
//! a stack trace).

use crate::options::{self, Arguments, OptionSpec, Outcome};
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use turbonop_explore::Session;

use turbonop_explore::symbolize::{self, Answered, Outcome as Found, Request, Response};
use turbonop_program::addresses::{self, Frame, ImageAt, Symbolizer};

pub(crate) const ABOUT: &str = "\
The function, source line, and inlined functions at each address, from the
image's debug information (or, without any, its own symbols: exports and
symbol tables; or the functions its unwind data and calls show, named
sub_<address>):

  hexcavator symbolize app.exe 0x140001043
  hexcavator symbolize app.exe@0x7ff6a1b20000 0x7ff6a1b21043
  hexcavator symbolize libfoo.so libfoo.so+0x1a2b

Without addresses, it reads text (a log, a stack trace) from standard input
and writes it out with where each address in it is added after it:

  hexcavator symbolize app.exe@0x7ff6a1b20000 dep.dll@0x7ffb10c40000 < log.txt

An address is hexadecimal (0x optional), as the image's tools show it (a PE
image's with its preferred base added); with @<base>, as loaded at <base>.
<name>+0x<offset> is an offset from the start of the image named <name>
(its file name, with or without the extension). In text, a number counts as
an address if it is in an image (as loaded); so does one followed by an
image's name and less than its size (an offset: Android's `pc 4a7b8
libc.so`); and so do name+0x<offset> and name(+0x<offset>) (glibc's).";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::flag(
        &["offset"],
        "addresses are offsets from the (first) image's start",
    ),
    options::flag(
        &["return"],
        "addresses are return addresses: where the call before each is (the address less one, \
         looked up)",
    ),
    options::value(
        &["input"],
        "<file>",
        "the text to read, instead of standard input",
    ),
    options::value(
        &["text"],
        "<text>",
        "the text itself, instead of a file or standard input",
    ),
    options::DEBUG,
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let o = asked(args)?;
    if !o.addresses.is_empty() {
        return answers(args, &o, session);
    }
    let debug = o.debug.as_deref();
    addresses::with_symbolizer(&o.images, debug, session.slice(), |symbolizer| {
        text(&o, symbolizer)
    })
    .map_err(turbonop_explore::Error::from)?
}

struct Options {
    images: Vec<ImageAt>,
    addresses: Vec<String>,
    offset: bool,
    returned: bool,
    input: Option<PathBuf>,
    text: Option<String>,
    debug: Option<PathBuf>,
}

/// What `args` ask for.
fn asked(args: &Arguments) -> Result<Options, options::Failure> {
    let mut o = Options {
        images: Vec::new(),
        addresses: Vec::new(),
        offset: args.has("offset"),
        returned: args.has("return"),
        input: args.path("input"),
        text: args.text("text"),
        debug: args.path("debug"),
    };
    for a in &args.rest {
        // The first is an image; after it, addresses are addresses
        // (images aren't named like them).
        if !o.images.is_empty() && addresses::is_address(a) {
            o.addresses.push(a.clone());
        } else {
            o.images
                .push(ImageAt::parse(a).map_err(|why| options::misused(why.to_string()))?);
        }
    }
    if o.images.is_empty() {
        return Err(options::misused("no image given"));
    }
    if args.has("json") && o.addresses.is_empty() {
        return Err(options::misused(
            "--json needs addresses (text read is written as text)",
        ));
    }
    let ways = [!o.addresses.is_empty(), o.input.is_some(), o.text.is_some()];
    if ways.iter().filter(|w| **w).count() > 1 {
        return Err(options::misused(
            "give addresses, --input, or --text: one of them",
        ));
    }
    Ok(o)
}

/// Copies text, from a file or standard input (not a server's: it is its
/// requests), with where each address in it is.
fn text(o: &Options, symbolizer: &mut Symbolizer<'_>) -> Outcome {
    let mut out = io::BufWriter::new(crate::out::stdout());
    let result = match (&o.text, &o.input) {
        (Some(text), _) => symbolizer.annotate(text.as_bytes(), &mut out, o.returned),
        (None, Some(path)) => {
            let input =
                std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
            symbolizer.annotate(io::BufReader::new(input), &mut out, o.returned)
        }
        (None, None) if crate::out::capturing() => {
            return Err(options::misused("no addresses, --input, or --text given"));
        }
        (None, None) => symbolizer.annotate(io::stdin().lock(), &mut out, o.returned),
    };
    match result.and_then(|()| out.flush()) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(ExitCode::SUCCESS),
        Err(e) => Err(options::Failure::Failed(e.to_string())),
    }
}

/// Answers the address arguments.
fn answers(args: &Arguments, o: &Options, session: &Session) -> Outcome {
    let request = Request {
        images: &o.images,
        debug: o.debug.as_deref(),
        addresses: &o.addresses,
        offsets: o.offset,
        returned: o.returned,
    };
    let found = symbolize::compute(session, &request)?;
    let mut failed = false;
    for a in &found.addresses {
        if let Found::Failed { error } = &a.outcome {
            ereport!("hexcavator symbolize: {error}");
            failed = true;
        }
    }
    let printed = crate::out::answer(args, found, |found| shown(found, o.images.len() > 1))?;
    Ok(if failed {
        options::Failure::Said.code()
    } else {
        printed
    })
}

/// What is at each address; with its module, if there are `several`.
fn shown(found: &Response, several: bool) -> String {
    let mut text = String::new();
    for Answered { asked, outcome } in &found.addresses {
        let Found::Found {
            image: module,
            frames,
        } = outcome
        else {
            continue;
        };
        let prefix = |s: &Frame| {
            if several && !s.inlined {
                format!("{}!{}", module, s.function())
            } else {
                s.function()
            }
        };
        if frames.is_empty() {
            let _ = writeln!(text, "{asked}  ?? (nothing in {module} there)");
            continue;
        }
        let width = frames
            .iter()
            .map(|s| prefix(s).chars().count())
            .max()
            .unwrap_or(0);
        for (i, s) in frames.iter().enumerate() {
            let lead = if i == 0 { asked.as_str() } else { "" };
            let mut line = format!("{lead:<w$}  {:<width$}", prefix(s), w = asked.len());
            if let Some(p) = s.source() {
                let _ = write!(line, "  {p}");
            }
            if s.inlined {
                line.push_str("  (inlined)");
            }
            if s.inferred {
                line.push_str("  (inferred: nothing names it)");
            }
            let _ = writeln!(text, "{}", line.trim_end());
        }
    }
    text
}
