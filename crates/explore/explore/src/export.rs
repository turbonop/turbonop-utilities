//! What is known of an image as tables to ask one's own questions of: its
//! sections, COFF groups, libraries, objects, symbols, and inlined copies,
//! as the text of a SQL program that SQLite runs, or as an Excel workbook.

mod sql;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::{self, Seek, Write};
use std::path::Path;

use serde::Serialize;
use turbonop_debuginfo::CompileOptions;
use turbonop_image::{AnyImage, ImageView as _};
use turbonop_program::Program;
use turbonop_program_model::symbols::Symbol;
use turbonop_program_model::table::{COLUMNS, SymbolTable};
use turbonop_program_model::{Model, Size, Totals};
use turbonop_query::{Kind, Table as _, Value};
use turbonop_xlsx::{Cell, Workbook};

use self::sql::Sql;
use crate::inlines::{Around, Inlined, function_names};
use crate::part::library;
use crate::{Address, Error, Session};

/// Which image, and as what.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// As what.
    pub format: Format,
}

/// What tables are written as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// The text of a SQL program, for SQLite: it creates the tables (in
    /// place of any of their names) and fills them, all of it or nothing.
    Sql,
    /// An Excel workbook, a sheet for each table (several, for one longer
    /// than a sheet).
    Xlsx,
}

/// What was written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Response {
    /// The tables.
    pub tables: Vec<Written>,
    /// How many cells' text was cut to what Excel's hold.
    pub cut: usize,
    /// That no debug information was found, and what the tables rest on
    /// instead, if so.
    pub notes: Vec<String>,
}

/// A table that was written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Written {
    /// Its name.
    pub name: &'static str,
    /// How many rows it has.
    pub rows: usize,
}

/// A column: its name, and what it has.
type Column = (&'static str, Kind);

/// What tables are written to.
enum Tables<W> {
    Sql(Sql<W>),
    Xlsx(Workbook<W>),
}

/// An image's addresses, as the tables have them.
#[derive(Clone, Copy)]
struct Addresses<'a, 'i>(&'a AnyImage<'i>);

impl Addresses<'_, '_> {
    /// One as a number, to compare and to sort by.
    fn number(self, address: u64) -> Cell<'static> {
        Cell::Whole(self.0.shown_address(address))
    }

    /// One as text, as every tool shows it.
    fn text(self, address: u64) -> Cell<'static> {
        Address(self.0.shown_address(address)).into()
    }
}

/// The tables being written, and those that were.
struct Export<W> {
    to: Tables<W>,
    written: Vec<Written>,
}

impl<W: Write + Seek> Export<W> {
    /// Writes a table of `rows` rows, each made by `row`, on every core.
    fn table<'a>(
        &mut self,
        name: &'static str,
        columns: &[Column],
        rows: usize,
        row: impl Fn(usize, &mut Vec<Cell<'a>>) + Sync,
    ) -> Result<(), Error> {
        match &mut self.to {
            Tables::Sql(sql) => sql.table(name, columns, rows, row),
            Tables::Xlsx(book) => {
                let names: Vec<&str> = columns.iter().map(|c| c.0).collect();
                book.table(name, &names, rows, row)
            }
        }
        .map_err(Error::Write)?;
        self.written.push(Written { name, rows });
        Ok(())
    }

    /// [`Export::table`], of rows already made.
    fn rows(
        &mut self,
        name: &'static str,
        columns: &[Column],
        rows: &[Vec<Cell<'_>>],
    ) -> Result<(), Error> {
        self.table(name, columns, rows.len(), |i, cells| {
            cells.extend(rows[i].iter().cloned());
        })
    }

    /// What is true of the whole image.
    fn about(
        &mut self,
        program: &Program<'_>,
        model: &Model,
        notes: &[String],
    ) -> Result<(), Error> {
        let mut about: Vec<Vec<Cell<'_>>> = Vec::new();
        let mut say =
            |name: &'static str, value: Cell<'static>| about.push(vec![name.into(), value]);
        let all = |sizes: fn(&Size) -> u64| {
            // (A damaged image's can be any.)
            let each = model.sections.iter().map(|s| sizes(&s.size));
            each.fold(0, u64::saturating_add)
        };
        say("path", program.path.display().to_string().into());
        say("format", program.image.format().name().into());
        say("architecture", program.image.arch().to_string().into());
        say("sections_file", all(|s| s.file).into());
        say("sections_vm", all(|s| s.vm).into());
        if notes.is_empty() {
            let debug = program.debug_path.display().to_string();
            say("debug_information", debug.into());
        }
        say("note", notes.first().cloned().into());
        self.rows(
            "image",
            &[("name", Kind::Str), ("value", Kind::Str)],
            &about,
        )
    }

    /// The sections.
    fn sections(&mut self, model: &Model, at: Addresses<'_, '_>) -> Result<(), Error> {
        let rows: Vec<Vec<Cell<'_>>> = (model.sections.iter())
            .map(|s| {
                let mut row = vec![named(&s.name), at.text(s.addr), at.number(s.addr)];
                row.extend(sizes(s.size));
                row.extend([s.executable().into(), s.writable().into()]);
                row
            })
            .collect();
        let columns: [Column; 7] = [
            ("name", Kind::Str),
            ("address", Kind::Str),
            ("address_number", Kind::Int),
            FILE,
            VM,
            ("executable", Kind::Bool),
            ("writable", Kind::Bool),
        ];
        self.rows("sections", &columns, &rows)
    }

    /// The COFF groups.
    fn coff_groups(&mut self, model: &Model, at: Addresses<'_, '_>) -> Result<(), Error> {
        let rows: Vec<Vec<Cell<'_>>> = (model.groups.iter())
            .map(|g| {
                let section = model.sections.get(g.section as usize);
                let section = section.map(|s| s.name.as_str());
                let mut row = vec![
                    named(&g.name),
                    section.into(),
                    at.text(g.addr),
                    at.number(g.addr),
                ];
                row.extend(sizes(g.size));
                row
            })
            .collect();
        let columns: [Column; 6] = [
            ("name", Kind::Str),
            ("section", Kind::Str),
            ("address", Kind::Str),
            ("address_number", Kind::Int),
            FILE,
            VM,
        ];
        self.rows("coff_groups", &columns, &rows)
    }

    /// The libraries `objects` are from.
    fn libraries(&mut self, objects: &[Object<'_>]) -> Result<(), Error> {
        let mut libraries: BTreeMap<&str, (Size, u64)> = BTreeMap::new();
        for o in objects {
            if let Some(library) = o.library {
                let of = libraries.entry(library).or_default();
                of.0 += o.size;
                of.1 += 1;
            }
        }
        let rows: Vec<Vec<Cell<'_>>> = libraries
            .iter()
            .map(|(name, (size, count))| {
                let mut row = vec![Cell::from(*name)];
                row.extend(sizes(*size));
                row.push((*count).into());
                row
            })
            .collect();
        let columns: [Column; 4] = [("name", Kind::Str), FILE, VM, ("objects", Kind::Int)];
        self.rows("libraries", &columns, &rows)
    }

    /// The objects, and how each was built.
    fn objects(&mut self, objects: &[Object<'_>], options: &[CompileOptions]) -> Result<(), Error> {
        let rows: Vec<Vec<Cell<'_>>> = objects
            .iter()
            .map(|o| {
                let built = o.module.and_then(|m| options.get(m));
                let said = |of: fn(&CompileOptions) -> &String| {
                    Cell::from(built.map(|b| of(b).trim()).filter(|s| !s.is_empty()))
                };
                let mut row = vec![o.name.into(), o.library.into()];
                row.extend(sizes(o.size));
                row.extend([
                    said(|b| &b.compiler),
                    said(|b| &b.language),
                    said(|b| &b.source),
                    said(|b| &b.directory),
                ]);
                row
            })
            .collect();
        let columns: [Column; 8] = [
            ("name", Kind::Str),
            ("library", Kind::Str),
            FILE,
            VM,
            ("compiler", Kind::Str),
            ("language", Kind::Str),
            ("source", Kind::Str),
            ("directory", Kind::Str),
        ];
        self.rows("objects", &columns, &rows)
    }

    /// The symbols: what `symbols` has of each, after its address.
    fn symbols(
        &mut self,
        table: &SymbolTable<'_>,
        symbols: &[Symbol],
        at: Addresses<'_, '_>,
    ) -> Result<(), Error> {
        let kept: Vec<usize> = (0..COLUMNS.len())
            .filter(|&c| COLUMNS[c].name != "address")
            .collect();
        let columns: Vec<Column> = [("address", Kind::Str)]
            .into_iter()
            .chain(kept.iter().map(|&c| match COLUMNS[c].name {
                // (As the other tables have them; and a word of SQL's.)
                "group" => ("coff_group", COLUMNS[c].kind),
                "compiland" => ("object", COLUMNS[c].kind),
                "rva" => ("address_number", Kind::Int),
                name => (name, COLUMNS[c].kind),
            }))
            .collect();
        self.table("symbols", &columns, symbols.len(), |i, cells| {
            cells.push(at.text(symbols[i].addr));
            cells.extend(kept.iter().map(|&c| match table.cell(i, c) {
                Value::Null => Cell::Empty,
                Value::Int(n) => Cell::Whole(n),
                Value::Address(a) => at.number(a),
                Value::Bool(b) => Cell::Flag(b),
                Value::Str(s) => Cell::Text(s),
            }));
        })
    }

    /// The inlined copies of functions.
    fn inline_sites(
        &mut self,
        found: &Inlined,
        symbols: &[Symbol],
        at: Addresses<'_, '_>,
    ) -> Result<(), Error> {
        let sites = found.copies();
        let names = function_names(symbols, |_| true);
        let around = Around::new(sites.iter().copied());
        let inlinee = |i: u32| found.found().inlinees.get(i as usize).map(String::as_str);
        let columns: [Column; 9] = [
            ("inlinee", Kind::Str),
            ("function", Kind::Str),
            ("function_address", Kind::Str),
            ("through", Kind::Str),
            ("depth", Kind::Int),
            ("address", Kind::Str),
            ("bytes", Kind::Int),
            ("whole", Kind::Int),
            ("ranges", Kind::Int),
        ];
        self.table("inline_sites", &columns, sites.len(), |i, cells| {
            let (site, own) = sites[i];
            // (Where a copy is, and its bytes, may not be recorded.)
            let known = |n: u64| match found.found().unplaced {
                Some(_) => Cell::Empty,
                None => n.into(),
            };
            cells.extend([
                inlinee(site.inlinee).into(),
                names.get(&site.function).copied().into(),
                at.text(site.function),
                around.inlinee(site).and_then(inlinee).into(),
                known(u64::from(site.depth)),
                site.ranges.first().map_or(Cell::Empty, |r| at.text(r.0)),
                known(own),
                known(site.size()),
                known(site.ranges.len() as u64),
            ]);
        })
    }

    /// Ends what is being written.
    fn finish(self, notes: Vec<String>) -> Result<Response, Error> {
        let (mut out, cut) = match self.to {
            Tables::Sql(sql) => (sql.finish().map_err(Error::Write)?, 0),
            Tables::Xlsx(book) => {
                let done = book.finish().map_err(Error::Write)?;
                (done.out, done.cut)
            }
        };
        out.flush().map_err(Error::Write)?;
        Ok(Response {
            tables: self.written,
            cut,
            notes,
        })
    }
}

/// Writes the tables of an image to what `open` gives (which is asked for
/// only when there is something to write).
///
/// # Errors
///
/// If the image or its debug information can't be read, `session` was
/// cancelled, or ([`Error::Write`]) it can't be written.
pub fn write<W: Write + Seek>(
    session: &Session,
    request: &Request<'_>,
    open: impl FnOnce() -> io::Result<W>,
) -> Result<Response, Error> {
    let opened = session.open_or_infer(request.image, request.debug)?;
    let program = opened.program()?;
    let model = program.model()?;
    let symbols = program.symbols()?;
    session.check()?;
    let unread = Error::unread(&opened);
    let modules = program.debug.compilands().map_err(unread)?;
    let modules = turbonop_program_model::libraries::with_libraries(modules, program.model()?);
    let lines = program.source_lines()?;
    // (Where nothing records what was inlined there is no such table, rather
    // than an empty one.)
    let records = opened.missing_debug().is_none() && program.debug.recorded().functions;
    let inlined = match records {
        true => Some(Inlined::read(&program)?),
        false => None,
    };
    session.check()?;
    let notes = crate::session::notes(&opened);
    let at = Addresses(&program.image);

    let out = open().map_err(Error::Write)?;
    let mut export = Export {
        to: match request.format {
            Format::Sql => Tables::Sql(Sql::new(out).map_err(Error::Write)?),
            Format::Xlsx => Tables::Xlsx(Workbook::new(out)),
        },
        written: Vec::new(),
    };

    export.about(&program, model, &notes)?;
    export.sections(model, at)?;
    // (A PE image's alone.)
    if program.image.pe().is_some() {
        export.coff_groups(model, at)?;
    }
    let objects = objects(model, &modules);
    export.libraries(&objects)?;
    let options = program.debug.compile_options().unwrap_or_default();
    export.objects(&objects, &options)?;
    session.check()?;
    let table = SymbolTable::new(model, symbols, &modules).with_lines(&lines);
    export.symbols(&table, symbols, at)?;
    session.check()?;
    if let Some(found) = &inlined {
        export.inline_sites(found, symbols, at)?;
    }
    export.finish(notes)
}

const FILE: Column = ("file", Kind::Int);
const VM: Column = ("vm", Kind::Int);

fn sizes(size: Size) -> [Cell<'static>; 2] {
    [size.file.into(), size.vm.into()]
}

fn named(name: &str) -> Cell<'_> {
    Cell::from(Some(name).filter(|n| !n.is_empty()))
}

impl From<Address> for Cell<'_> {
    fn from(address: Address) -> Self {
        address.to_string().into()
    }
}

/// An object, and the library it came from.
struct Object<'a> {
    name: &'a str,
    library: Option<&'a str>,
    size: Size,
    /// Which of the debug information's compilands it is, if just one has
    /// its name (a PE image's model has only those that contribute, so
    /// that its indexes are others).
    module: Option<usize>,
}

/// Every object: those with bytes in the image, then those the debug
/// information has that have none left.
fn objects<'a>(model: &'a Model, modules: &'a [turbonop_debuginfo::Compiland]) -> Vec<Object<'a>> {
    let mut by_name: HashMap<&str, Option<usize>> = HashMap::new();
    for (i, m) in modules.iter().enumerate() {
        (by_name.entry(&m.name))
            .and_modify(|one| *one = None)
            .or_insert(Some(i));
    }
    let mut sizes: BTreeMap<u32, Totals> = model.totals(|p| Some(p.compiland));
    let mut out: Vec<Object<'_>> = (0u32..)
        .zip(&model.compilands)
        .filter(|(_, c)| !c.name.is_empty())
        .map(|(i, c)| Object {
            name: &c.name,
            library: library(model, i),
            size: sizes.remove(&i).unwrap_or_default().size,
            module: match modules.get(i as usize) {
                Some(m) if modules.len() == model.compilands.len() && m.name == c.name => {
                    Some(i as usize)
                }
                _ => by_name.get(c.name.as_str()).copied().flatten(),
            },
        })
        .collect();
    let there: std::collections::HashSet<&str> = out.iter().map(|o| o.name).collect();
    let gone = (modules.iter().enumerate())
        .filter(|(_, m)| !m.name.is_empty() && !there.contains(m.name.as_str()))
        .map(|(i, m)| Object {
            name: &m.name,
            library: Some(m.library.as_str()).filter(|l| !l.is_empty() && *l != m.name),
            size: Size::default(),
            module: Some(i),
        });
    let gone: Vec<Object<'_>> = gone.collect();
    out.extend(gone);
    out
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Format::Sql => "sql",
            Format::Xlsx => "xlsx",
        })
    }
}
