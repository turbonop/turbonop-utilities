//! A static library's objects, one after another, and what an import
//! library imports. As `dumpbin` shows them, but that each object is named
//! (dumpbin doesn't say whose headers it shows).

use std::io::{self, Write};

use turbonop_archive::{Archive, MemberKind};
use turbonop_coff_object::import_object::{ImportNameType, ImportObject, ImportType};

use super::{Options, Summary, dump_contents};
use crate::Error;

/// Dumps the library `data`, named `path`. (An object that can't be read is
/// a note, and the others are shown.)
pub(super) fn dump(
    out: &mut dyn Write,
    options: &Options,
    path: &str,
    data: &[u8],
    summary: &mut Summary,
) -> io::Result<Result<(), Error>> {
    let library = match Archive::parse(data) {
        Ok(library) => library,
        Err(e) => return Ok(Err(Error::damaged(path)(e))),
    };
    writeln!(out, "File Type: LIBRARY")?;
    let files = || library.members().filter(|m| m.kind == MemberKind::File);
    for member in files() {
        let name = format!("{path}({})", String::from_utf8_lossy(&member.name));
        if let Ok(import) = ImportObject::parse(member.data) {
            if options.headers {
                writeln!(out, "\nMember: {name}\n")?;
                import_header(out, &import)?;
            }
            continue;
        }
        writeln!(out, "\nMember: {name}\n")?;
        if let Err(e) = dump_contents(out, options, &name, member.data, summary)? {
            summary.notes.push(e.to_string());
        }
    }
    if options.exports {
        let mut imports = files().filter_map(|m| ImportObject::parse(m.data).ok());
        exports(out, &mut imports)?;
    }
    Ok(Ok(()))
}

fn shown(name: &[u8]) -> String {
    let name = String::from_utf8_lossy(name);
    match super::undecorate(&name) {
        Some(plain) => format!("{name} ({plain})"),
        None => name.into_owned(),
    }
}

/// An import object's header, and its names.
fn import_header(out: &mut dyn Write, import: &ImportObject<'_>) -> io::Result<()> {
    let mut line = |what: &str, value: String| writeln!(out, "  {what:<13}: {value}");
    let machine = import.machine.name().unwrap_or("Unknown");
    line("Version", import.version.to_string())?;
    line("Machine", format!("{:X} ({machine})", import.machine.0))?;
    line("TimeDateStamp", format!("{:08X}", import.time_date_stamp))?;
    line("SizeOfData", format!("{:08X}", import.size_of_data))?;
    line("DLL name", String::from_utf8_lossy(import.dll).into_owned())?;
    line("Symbol name", shown(import.symbol))?;
    let kind = match import.kind {
        ImportType::Code => "code".to_string(),
        ImportType::Data => "data".to_string(),
        ImportType::Const => "const".to_string(),
        ImportType::Unknown(k) => format!("unknown ({k})"),
    };
    line("Type", kind)?;
    let name_type = match import.name_type {
        ImportNameType::Ordinal => "ordinal".to_string(),
        ImportNameType::Name => "name".to_string(),
        ImportNameType::NoPrefix => "no prefix".to_string(),
        ImportNameType::Undecorate => "undecorate".to_string(),
        ImportNameType::ExportAs => "exportas".to_string(),
        ImportNameType::Unknown(k) => format!("unknown ({k})"),
    };
    line("Name type", name_type)?;
    if import.name_type == ImportNameType::Ordinal {
        return line("Ordinal", import.ordinal_or_hint.to_string());
    }
    line("Hint", import.ordinal_or_hint.to_string())?;
    match import.import_name() {
        Some(name) => line("Name", String::from_utf8_lossy(name).into_owned()),
        None => Ok(()),
    }
}

/// What the import objects import: each symbol, and its ordinal if it is
/// imported by one.
fn exports(
    out: &mut dyn Write,
    imports: &mut dyn Iterator<Item = ImportObject<'_>>,
) -> io::Result<()> {
    let mut is_first = true;
    for import in imports {
        if std::mem::take(&mut is_first) {
            writeln!(out, "\n     Exports\n\n       ordinal    name\n")?;
        }
        let ordinal = match import.name_type {
            ImportNameType::Ordinal => import.ordinal_or_hint.to_string(),
            _ => String::new(),
        };
        let line = format!("{ordinal:>14}    {}", shown(import.symbol));
        writeln!(out, "{line}")?;
    }
    Ok(())
}
