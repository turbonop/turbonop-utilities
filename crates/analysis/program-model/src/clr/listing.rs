//! The listing of a method's IL as text, and the method a name or an
//! address is.

use turbonop_clr::tables::{MethodDefRow, TableId};
use turbonop_clr::{CliImage, Metadata, signature};
use turbonop_core::Error;
use turbonop_debuginfo::clr_backend::Names;
use turbonop_isa::{Format as _, Isa as _};
use turbonop_msil::{MetadataNames, Msil, Syntax};

/// Why a method's IL couldn't be listed.
#[derive(Debug)]
#[non_exhaustive]
pub enum Unlisted {
    /// The image has no managed code.
    NotManaged,
    /// Its metadata, or the method's body, couldn't be read.
    Unread(Error),
    /// No method has the name.
    NoMethod(String),
    /// Several methods have the name.
    Several {
        /// The name.
        name: String,
        /// Each method's whole name.
        methods: Vec<String>,
    },
}

impl std::fmt::Display for Unlisted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        /// The most methods named in a message.
        const NAMED: usize = 10;
        match self {
            Unlisted::NotManaged => f.write_str("not a managed image"),
            Unlisted::Unread(error) => error.fmt(f),
            Unlisted::NoMethod(name) => write!(f, "no method named {name}"),
            Unlisted::Several { name, methods } => write!(
                f,
                "{} methods are named {name}: {}{}",
                methods.len(),
                methods[..methods.len().min(NAMED)].join("; "),
                if methods.len() > NAMED { "; ..." } else { "" }
            ),
        }
    }
}

impl std::error::Error for Unlisted {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Unlisted::Unread(error) => Some(error),
            _ => None,
        }
    }
}

/// `-disassemble` for a managed image: the method named `function` (as the
/// symbols name it, `Ns.Type::Name(int32)`; or without its parameters, or
/// as `Type::Name` or `Name`, if just one method is), its IL listed: its
/// header, its exception clauses, and each instruction with tokens named.
///
/// # Errors
///
/// If the image isn't managed or can't be read, or not just one method has
/// the name.
pub fn listing(data: &[u8], function: &str) -> std::result::Result<String, Unlisted> {
    let cli = CliImage::parse_bytes(data)
        .map_err(Unlisted::Unread)?
        .ok_or(Unlisted::NotManaged)?;
    let names = Names::of(cli.metadata());
    let (m, name) = method_named(&names, function)?;
    let said = match cli.method_body(m).map_err(Unlisted::Unread)? {
        Some(body) => heading(&cli, &names, m, &body),
        None => Vec::new(),
    };
    listing_of(&cli, m, &name, &said)
}

/// The IL of the method whose row is `m`, and whose name `name`, as
/// [`listing`] has it, under what is `said` of it ([`heading`]'s lines).
///
/// # Errors
///
/// If its body can't be read.
pub fn listing_of(
    cli: &CliImage<'_>,
    m: u32,
    name: &str,
    said: &[String],
) -> std::result::Result<String, Unlisted> {
    use std::fmt::Write as _;
    let md = cli.metadata();
    let mut out = format!("{name}:\n");
    let Some(body) = cli.method_body(m).map_err(Unlisted::Unread)? else {
        let _ = writeln!(out, "  // {NO_BODY}");
        return Ok(out);
    };
    for l in said {
        // (What isn't a clause is a comment.)
        let comment = if l.starts_with(CLAUSE) { "" } else { "// " };
        let _ = writeln!(out, "  {comment}{l}");
    }
    let token_names = MetadataNames(md);
    let context = Msil.context(body.code, 0);
    for i in turbonop_msil::instructions(body.code) {
        match i {
            Ok((offset, i)) => {
                let _ = write!(out, "  IL_{offset:04x}: ");
                let at = u64::from(offset);
                Msil.format(&context, &i, at, Syntax::Il, &token_names, &mut out);
                out.push('\n');
            }
            Err(turbonop_msil::Error::Unknown { offset, value }) => {
                let _ = writeln!(out, "  IL_{offset:04x}: (unknown opcode {value:#x})");
            }
            Err(turbonop_msil::Error::Truncated { offset, .. }) => {
                let _ = writeln!(out, "  IL_{offset:04x}: (truncated)");
            }
        }
    }
    Ok(out)
}

/// What is said of a method with no IL.
pub const NO_BODY: &str = "no IL body (abstract, extern, native, or runtime-implemented)";

/// The method `function` names (all of its name, or the end of it without
/// its parameters, if just one's is that; and without its type parameters):
/// its row, and its name.
///
/// # Errors
///
/// If none has the name, or several do.
pub fn method_named(names: &Names, function: &str) -> std::result::Result<(u32, String), Unlisted> {
    let all = || (1u32..).zip(&names.methods);
    let answers = |n: &str| {
        let ends = |name: &str| {
            name == function
                || name
                    .strip_suffix(function)
                    .is_some_and(|before| before.ends_with(['.', ':', '/']))
        };
        let bare = n.split('(').next().unwrap_or(n);
        // (`Same<T>`: a name that starts with `<` is a compiler's.)
        let plain = bare.strip_suffix('>').and_then(|_| {
            let (before, _) = bare.rsplit_once('<')?;
            (!before.ends_with(['.', ':', '/'])).then_some(before)
        });
        ends(bare) || plain.is_some_and(ends)
    };
    let mut found: Vec<(u32, &String)> = all().filter(|(_, n)| *n == function).collect();
    if found.is_empty() {
        found = all().filter(|(_, n)| answers(n)).collect();
    }
    match found[..] {
        [(m, name)] => Ok((m, name.clone())),
        [] => Err(Unlisted::NoMethod(function.to_string())),
        _ => Err(Unlisted::Several {
            name: function.to_string(),
            methods: found.into_iter().map(|(_, n)| n.clone()).collect(),
        }),
    }
}

/// The method whose body is at `rva`: its row, and its name.
pub fn method_at(md: &Metadata<'_>, names: &Names, rva: u64) -> Option<(u32, String)> {
    (1u32..)
        .zip(&names.methods)
        .find(|&(m, _)| {
            md.row::<MethodDefRow>(m)
                .is_some_and(|r| r.rva != 0 && u64::from(r.rva) == rva)
        })
        .map(|(m, name)| (m, name.clone()))
}

/// The types of the locals of `body`, as IL names them.
fn locals(md: &Metadata<'_>, body: &turbonop_clr::body::MethodBody<'_>) -> Option<Vec<String>> {
    if body.local_var_sig.table() != Some(TableId::StandAloneSig) {
        return None;
    }
    let row = md.row::<turbonop_clr::tables::StandAloneSigRow>(body.local_var_sig.rid())?;
    let locals = signature::parse_local_sig(md.blob(row.signature).ok()?).ok()?;
    let name = |t| md.type_sig_name(t).unwrap_or_else(|_| "?".into());
    Some(locals.iter().map(name).collect())
}

/// How a protected region's line starts.
pub const CLAUSE: &str = ".try ";

/// What there is to say of the method `m`'s body besides its instructions,
/// a line each: its size and header, its locals' types if it has any, the
/// state machine it is of, and its protected regions with their handlers.
/// (`names`: the image's.)
pub fn heading(
    cli: &CliImage<'_>,
    names: &Names,
    m: u32,
    body: &turbonop_clr::body::MethodBody<'_>,
) -> Vec<String> {
    let md = cli.metadata();
    let row: Option<MethodDefRow> = md.row(m);
    let mut out = vec![format!(
        "RVA {:#x}: {} bytes ({} header, {} code), {} header, max stack {}{}",
        row.map_or(0, |r| r.rva),
        body.size,
        body.header_size,
        body.code.len(),
        if body.fat { "fat" } else { "tiny" },
        body.max_stack,
        if body.init_locals() {
            ", locals zeroed"
        } else {
            ""
        }
    )];
    out.extend(locals(md, body).map(|l| format!("locals ({})", l.join(", "))));
    let named = |rid| names.method(rid).unwrap_or("?");
    if let Some(machine) = md.state_machine_of(m) {
        let (kind, code) = (machine.kind.name(), named(machine.move_next));
        out.push(format!("{kind}: this starts it; its code is in {code}"));
    }
    if let Some(machine) = md.state_machine_in(m) {
        let (kind, of) = (machine.kind.name(), named(machine.kickoff));
        out.push(format!("the code of the {kind} {of}"));
    }
    out.extend(body.clauses.iter().map(|c| {
        use turbonop_clr::body::ClauseKind;
        let what = match c.kind {
            ClauseKind::Catch(t) => format!("catch {}", md.type_token_name(t)),
            ClauseKind::Filter(f) => format!("filter IL_{f:04x}"),
            ClauseKind::Finally => "finally".into(),
            ClauseKind::Fault => "fault".into(),
            ClauseKind::Unknown(f) => format!("flags {f:#x}"),
        };
        format!(
            "{CLAUSE}IL_{:04x} to IL_{:04x}, handler IL_{:04x} to IL_{:04x}: {what}",
            c.try_offset,
            c.try_offset.saturating_add(c.try_length),
            c.handler_offset,
            c.handler_offset.saturating_add(c.handler_length)
        )
    }));
    out
}
