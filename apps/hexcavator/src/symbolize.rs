//! `hexcavator symbolize`: the function, source line, and inlined functions at
//! addresses of images; or the same added to the addresses in text (a log,
//! a stack trace).

use crate::options::{self, Arguments, OptionSpec, Outcome};
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::{Value, json};
use turbonop_program::addresses::{self, Frame, ImageAt, Symbolizer};

pub(crate) const ABOUT: &str = "\
The function, source line, and inlined functions at each address, from the
image's debug information (or, without any, its own symbols: exports and
symbol tables):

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
    options::DEBUG,
    options::flag(&["json"], "each address and its frames as JSON"),
];

pub(crate) fn run(args: &Arguments, slice: turbonop_macho::SliceChoice) -> Outcome {
    let o = asked(args)?;
    addresses::with_symbolizer(&o.images, o.debug.as_deref(), slice, |symbolizer| {
        if o.addresses.is_empty() {
            text(&o, symbolizer)
        } else {
            answers(&o, symbolizer)
        }
    })?
}

struct Options {
    images: Vec<ImageAt>,
    addresses: Vec<String>,
    offset: bool,
    returned: bool,
    json: bool,
    input: Option<PathBuf>,
    debug: Option<PathBuf>,
}

/// What `args` ask for.
fn asked(args: &Arguments) -> Result<Options, options::Failure> {
    let mut o = Options {
        images: Vec::new(),
        addresses: Vec::new(),
        offset: args.has("offset"),
        returned: args.has("return"),
        json: args.has("json"),
        input: args.path("input"),
        debug: args.path("debug"),
    };
    for a in &args.rest {
        // The first is an image; after it, addresses are addresses
        // (images aren't named like them).
        if !o.images.is_empty() && addresses::is_address(a) {
            o.addresses.push(a.clone());
        } else {
            o.images.push(ImageAt::parse(a).map_err(options::misused)?);
        }
    }
    if o.images.is_empty() {
        return Err(options::misused("no image given"));
    }
    if o.json && o.addresses.is_empty() {
        return Err(options::misused(
            "--json needs addresses (text read is written as text)",
        ));
    }
    if !o.addresses.is_empty() && o.input.is_some() {
        return Err(options::misused("give addresses or --input, not both"));
    }
    Ok(o)
}

/// Copies text, from a file or standard input (not a server's: it is its
/// requests), with where each address in it is.
fn text(o: &Options, symbolizer: &mut Symbolizer<'_>) -> Outcome {
    let mut out = io::BufWriter::new(crate::out::stdout());
    let result = match &o.input {
        Some(path) => {
            let input =
                std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
            symbolizer.annotate(io::BufReader::new(input), &mut out, o.returned)
        }
        None if crate::out::capturing() => {
            return Err(options::misused("no addresses or --input given"));
        }
        None => symbolizer.annotate(io::stdin().lock(), &mut out, o.returned),
    };
    match result.and_then(|()| out.flush()) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(ExitCode::SUCCESS),
        Err(e) => Err(options::Failure::Failed(e.to_string())),
    }
}

/// `text` (a log, a stack trace) with where each address in it is added
/// after it, in the images `images` (paths, each `path@base` if loaded at
/// a base): what `hexcavator symbolize` without addresses writes.
pub(crate) fn annotate_text(
    images: &[String],
    text: &str,
    slice: turbonop_macho::SliceChoice,
) -> Result<String, String> {
    let images: Vec<ImageAt> = images
        .iter()
        .map(|i| ImageAt::parse(i))
        .collect::<Result<_, _>>()?;
    if images.is_empty() {
        return Err("no image given".into());
    }
    let mut out = Vec::new();
    addresses::with_symbolizer(&images, None, slice, |symbolizer| {
        symbolizer.annotate(text.as_bytes(), &mut out, false)
    })?
    .map_err(|e| e.to_string())?;
    String::from_utf8(out).map_err(|e| e.to_string())
}

/// Answers the address arguments.
fn answers(o: &Options, symbolizer: &mut Symbolizer<'_>) -> Outcome {
    let several = symbolizer.images() > 1;
    let mut text = String::new();
    let mut all = Vec::new();
    let mut status = ExitCode::SUCCESS;
    // Looked up in address order (each module or unit read once, however
    // many addresses are in it), shown in the order given.
    let mut places = Vec::with_capacity(o.addresses.len());
    for (i, arg) in o.addresses.iter().enumerate() {
        match symbolizer.resolve(arg, o.offset) {
            Ok(place) => places.push((i, place)),
            Err(e) => {
                ereport!("hexcavator symbolize: {e}");
                status = ExitCode::from(options::FAILED);
            }
        }
    }
    places.sort_unstable_by_key(|&(i, place)| (symbolizer.order(place), i));
    let mut answers: Vec<_> = places
        .into_iter()
        .map(|(i, place)| (i, place, symbolizer.frames(place, o.returned)))
        .collect();
    answers.sort_unstable_by_key(|a| a.0);
    for (i, place, shown) in answers {
        let arg = &o.addresses[i];
        let module = symbolizer.image_name(place);
        if o.json {
            all.push(json!({
                "address": arg,
                "module": module,
                "frames": shown.iter().map(|s| json!({
                    "function": s.name,
                    "offset": s.offset,
                    "file": s.file,
                    "line": (s.line > 0).then_some(s.line),
                    "inlined": s.inlined,
                })).collect::<Vec<Value>>(),
            }));
            continue;
        }
        let prefix = |s: &Frame| {
            if several && !s.inlined {
                format!("{}!{}", module, s.function())
            } else {
                s.function()
            }
        };
        if shown.is_empty() {
            let _ = writeln!(text, "{arg}  ?? (nothing in {module} there)");
            continue;
        }
        let width = shown
            .iter()
            .map(|s| prefix(s).chars().count())
            .max()
            .unwrap_or(0);
        for (i, s) in shown.iter().enumerate() {
            let lead = if i == 0 { arg.as_str() } else { "" };
            let mut line = format!("{lead:<w$}  {:<width$}", prefix(s), w = arg.len());
            if let Some(p) = s.source() {
                let _ = write!(line, "  {p}");
            }
            if s.inlined {
                line.push_str("  (inlined)");
            }
            let _ = writeln!(text, "{}", line.trim_end());
        }
    }
    if o.json {
        text = format!(
            "{}\n",
            serde_json::to_string_pretty(&Value::Array(all)).unwrap_or_default()
        );
    }
    if !crate::out::printed(text.as_bytes()) {
        return Err(options::Failure::Said);
    }
    Ok(status)
}
