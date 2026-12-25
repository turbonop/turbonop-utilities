//! `hexcavator export`: an image's sections, objects, symbols, and inlined
//! copies as tables, for a database or a spreadsheet; and `--xlsx`: any
//! command's answer as a workbook.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufWriter, Cursor};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use turbonop_explore::Session;
use turbonop_explore::export::{self, Format, Request, Response};
use turbonop_explore::workbook;

use crate::options::{self, Arguments, Failure, OptionSpec, Outcome};
use crate::out;

pub(crate) const ABOUT: &str = "\
Everything of an image's contents, as tables to ask one's own questions of:
its sections, COFF groups, libraries, objects (with what built them),
symbols, and the copies of its inlined functions; written as SQL for
SQLite, or as an Excel workbook, as the output's name ends in .sql or .xlsx:

  hexcavator export app.exe -o app.sql
  sqlite3 app.db \".read app.sql\"
  sqlite3 app.db \"select library, sum(file) from symbols
                  group by library order by 2 desc limit 20\"
  hexcavator export app.exe -o app.xlsx

Without an output it writes SQL to standard output (`hexcavator export
app.exe | sqlite3 app.db`). The SQL replaces those tables where a database
has them, all of them or none: a database is for one image (`attach` has
SQLite read two). Sizes are bytes in the file (file) and in memory (vm);
an address is text (0x140001000), and address_number the same as a number,
to compare and sort by. Every row is written. (Another command's answer, as
a workbook: its --xlsx.)";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::ARCHIVE,
    options::output(&["output", "o"], "the file to write (.sql or .xlsx)"),
    options::value(
        &["format"],
        "<sql|xlsx>",
        "as what (default: as the output's name ends; else sql)",
    ),
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let image = args.one("image")?;
    let output = args.path("output");
    let ending = output
        .as_deref()
        .and_then(Path::extension)
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let format = match (args.value("format"), ending.as_deref()) {
        (Some("sql"), _) | (None, Some("sql")) => Format::Sql,
        (Some("xlsx"), _) | (None, Some("xlsx")) => Format::Xlsx,
        (Some(other), _) => {
            return Err(options::misused(format!(
                "--format {other}: not sql, or xlsx"
            )));
        }
        (None, None) if output.is_none() => Format::Sql,
        (None, _) => {
            return Err(options::misused(
                "--output needs a name that ends in .sql or .xlsx (or give --format)",
            ));
        }
    };
    let request = Request {
        image: Path::new(image),
        debug: args.debug(),
        format,
    };
    let Some(output) = output else {
        if format == Format::Xlsx {
            return Err(options::misused("a workbook needs a file: --output <file>"));
        }
        let (response, sql) = to_memory(session, &request)?;
        out::notes(&response.notes);
        return Ok(out::print(&sql));
    };
    let response = saved(&output, |new| export::write(session, &request, new))?;
    out::notes(&response.notes);
    let mut text = format!("{}:\n", output.display());
    for t in &response.tables {
        let _ = writeln!(text, "  {:<14} {:>10} rows", t.name, t.rows);
    }
    text.push_str(&cut(response.cut));
    Ok(out::print(text.as_bytes()))
}

/// The tables, in memory: standard output can't be written out of order,
/// as a workbook is, nor `serve`'s written at all.
fn to_memory(session: &Session, request: &Request<'_>) -> Result<(Response, Vec<u8>), Failure> {
    let mut bytes = Vec::new();
    let response = export::write(session, request, || Ok(Cursor::new(&mut bytes)))?;
    Ok((response, bytes))
}

/// What is said of `cells` whose text was cut.
fn cut(cells: usize) -> String {
    match cells {
        0 => String::new(),
        n => format!("  ({n} cells' text cut to the 32,767 characters that Excel's hold)\n"),
    }
}

/// Has `write` write a new file, which takes the place of `path` when it
/// is whole: what was there stays as it was if it can't be.
fn saved<T>(
    path: &Path,
    write: impl FnOnce(&dyn Fn() -> io::Result<BufWriter<File>>) -> Result<T, turbonop_explore::Error>,
) -> Result<T, Failure> {
    let name = path
        .file_name()
        .ok_or_else(|| options::misused(format!("{} is not a file's name", path.display())))?;
    let mut partial = name.to_os_string();
    partial.push(format!(".{}.partial", std::process::id()));
    let partial: PathBuf = path.with_file_name(partial);
    let why = |e: io::Error| Failure::Failed(format!("{}: {e}", path.display()));
    let done = write(&|| {
        Ok(BufWriter::with_capacity(
            1 << 20,
            File::create_new(&partial)?,
        ))
    });
    let done = match done {
        Ok(done) => std::fs::rename(&partial, path).map(|()| done).map_err(why),
        Err(turbonop_explore::Error::Write(e)) => Err(why(e)),
        Err(e) => Err(e.into()),
    };
    if done.is_err() {
        // (There may be none: it may not have come to that.)
        let _ = std::fs::remove_file(&partial);
    }
    done
}

/// Runs a command that `run` runs with `--json`, and writes its answer to
/// `path` as a workbook.
pub(crate) fn as_workbook(path: &Path, run: impl FnOnce() -> Outcome) -> Outcome {
    let (outcome, said) = out::capture(run);
    let errors = String::from_utf8_lossy(&said.stderr);
    if !errors.is_empty() {
        out::stderr_line(errors.trim_end());
    }
    let code = outcome?;
    if said.stdout.is_empty() {
        return Ok(code);
    }
    let contents = saved(path, |new| {
        let file = new().map_err(turbonop_explore::Error::Write)?;
        workbook::write(&said.stdout, file)
            .and_then(|(mut file, contents)| io::Write::flush(&mut file).map(|()| contents))
            .map_err(turbonop_explore::Error::Write)
    })?;
    let text = format!(
        "{}: {} sheets, {} rows\n{}",
        path.display(),
        contents.sheets,
        contents.rows,
        cut(contents.cut)
    );
    Ok(match out::print(text.as_bytes()) {
        ExitCode::SUCCESS => code,
        failed => failed,
    })
}
