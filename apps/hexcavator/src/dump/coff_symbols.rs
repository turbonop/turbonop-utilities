//! `/symbols`: a COFF symbol table (an object's, or an image's: MinGW's
//! linker keeps one), as dumpbin shows it. Each symbol in a line (its
//! index, value, section, type, storage class, and name, undecorated if
//! it's a C++ name), and its auxiliary records under it: a section's
//! definition, a weak external's default, a function's size, a file's
//! name.

use std::io::{self, Write};

use turbonop_coff::section_characteristics as scn;
use turbonop_coff::{Coff, CoffSymbol, ComdatSelection, StorageClass, SymbolTable};

/// The symbol table, if the file has one (nothing, if it hasn't).
pub fn dump(out: &mut dyn Write, file: &Coff<'_>) -> io::Result<()> {
    let table = match file.symbols() {
        Ok(Some(t)) => t,
        Ok(None) => return Ok(()),
        Err(e) => {
            writeln!(out, "\nCOFF SYMBOL TABLE\n  (error: {e})")?;
            return Ok(());
        }
    };
    writeln!(out, "\nCOFF SYMBOL TABLE")?;
    for symbol in table.iter() {
        line(out, file, &table, &symbol)?;
    }
    writeln!(
        out,
        "\nString Table Size = 0x{:X} bytes",
        table.strings().size()
    )
}

fn line(
    out: &mut dyn Write,
    file: &Coff<'_>,
    table: &SymbolTable<'_>,
    s: &CoffSymbol<'_>,
) -> io::Result<()> {
    let section = match s.section {
        0 => "UNDEF".to_string(),
        -1 => "ABS".to_string(),
        -2 => "DEBUG".to_string(),
        n => format!("SECT{n:X}"),
    };
    let name = table.name(s).unwrap_or_default();
    let name = String::from_utf8_lossy(name);
    let shown = match super::undecorate(&name) {
        Some(u) => format!("{name} ({u})"),
        None => name.to_string(),
    };
    writeln!(
        out,
        "{:03X} {:08X} {section:<6} {:<12} {:<12} | {shown}",
        s.index,
        s.value,
        type_name(s.kind),
        class_name(s.storage_class, &name),
    )?;
    aux(out, file, s, &name)
}

/// A symbol's type: its base type, and what's derived from it (`()`, a
/// function; `*`, a pointer; `[]`, an array).
fn type_name(kind: u16) -> String {
    const BASE: [&str; 16] = [
        "notype", "void", "char", "short", "int", "long", "float", "double", "struct", "union",
        "enum", "moe", "byte", "word", "uint", "dword",
    ];
    let mut out = BASE[usize::from(kind & 0xF)].to_string();
    match (kind >> 4) & 0x3 {
        1 => out.push_str(" *"),
        2 => out.push_str(" ()"),
        3 => out.push_str(" []"),
        _ => {}
    }
    out
}

fn class_name(c: StorageClass, name: &str) -> &'static str {
    match c {
        StorageClass::END_OF_FUNCTION => "EndOfFunction",
        StorageClass::NULL => "NoClass",
        StorageClass::AUTOMATIC => "AutoVar",
        StorageClass::EXTERNAL => "External",
        StorageClass::STATIC => "Static",
        StorageClass::REGISTER => "RegisterVar",
        StorageClass::EXTERNAL_DEF => "ExternalDef",
        StorageClass::LABEL => "Label",
        StorageClass::UNDEFINED_LABEL => "UndefinedLabel",
        StorageClass::MEMBER_OF_STRUCT => "MemberOfStruct",
        StorageClass::ARGUMENT => "FunctionArg",
        StorageClass::STRUCT_TAG => "StructTag",
        StorageClass::MEMBER_OF_UNION => "MemberOfUnion",
        StorageClass::UNION_TAG => "UnionTag",
        StorageClass::TYPE_DEFINITION => "TypeDefinition",
        StorageClass::UNDEFINED_STATIC => "UndefinedStatic",
        StorageClass::ENUM_TAG => "EnumTag",
        StorageClass::MEMBER_OF_ENUM => "MemberOfEnum",
        StorageClass::REGISTER_PARAM => "RegisterParam",
        StorageClass::BIT_FIELD => "BitField",
        StorageClass::FAR_EXTERNAL => "Far External",
        StorageClass::BLOCK => match name {
            ".bb" => "BeginBlock",
            ".eb" => "EndBlock",
            _ => ".bb or.eb",
        },
        StorageClass::FUNCTION => match name {
            ".bf" => "BeginFunction",
            ".ef" => "EndFunction",
            _ => ".bf or.ef",
        },
        StorageClass::END_OF_STRUCT => "EndOfStruct",
        StorageClass::FILE => "Filename",
        StorageClass::SECTION => "Section",
        StorageClass::WEAK_EXTERNAL => "WeakExternal",
        StorageClass::CLR_TOKEN => "clr Token",
        _ => "UNKNOWN SYMBOL CLASS",
    }
}

/// The little-endian `u16` at `a[o..]`, or 0 past the end.
fn u16_at(a: &[u8], o: usize) -> u16 {
    turbonop_core::u16_le_at(a, o).unwrap_or(0)
}

/// The little-endian `u32` at `a[o..]`, or 0 past the end.
fn u32_at(a: &[u8], o: usize) -> u32 {
    turbonop_core::u32_le_at(a, o).unwrap_or(0)
}

/// The symbol's auxiliary records, as their kind is.
fn aux(out: &mut dyn Write, file: &Coff<'_>, s: &CoffSymbol<'_>, name: &str) -> io::Result<()> {
    if s.aux_count() == 0 {
        return Ok(());
    }
    // A file's name, across its records (to its NUL).
    if s.storage_class == StorageClass::FILE {
        let bytes: Vec<u8> = s.aux().flatten().copied().collect();
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        return writeln!(out, "    {}", String::from_utf8_lossy(&bytes[..end]));
    }
    if let Some(d) = s.section_definition() {
        write!(
            out,
            "    Section length {:4X}, #relocs {:4X}, #linenums {:4X}, checksum {:8X}",
            d.length, d.relocations, d.line_numbers, d.checksum
        )?;
        let comdat = usize::try_from(s.section - 1)
            .ok()
            .and_then(|i| file.sections().get(i))
            .is_some_and(|h| h.characteristics.get() & scn::LNK_COMDAT != 0);
        if comdat {
            write!(out, ", selection {:4X}", d.selection)?;
            match d.selection {
                ComdatSelection::ASSOCIATIVE => {
                    write!(out, " (pick associative Section 0x{:X})", d.number)?;
                }
                n => {
                    let how = match n {
                        ComdatSelection::NODUPLICATES => "no duplicates",
                        ComdatSelection::ANY => "any",
                        ComdatSelection::SAME_SIZE => "same size",
                        ComdatSelection::EXACT_MATCH => "exact match",
                        ComdatSelection::LARGEST => "largest",
                        ComdatSelection::NEWEST => "newest",
                        _ => "unknown",
                    };
                    write!(out, " (pick {how})")?;
                }
            }
        }
        return writeln!(out);
    }
    for a in s.aux() {
        match s.storage_class {
            StorageClass::WEAK_EXTERNAL => {
                let how = match u32_at(a, 4) {
                    1 => "No library search",
                    2 => "Library search",
                    3 => "Alias record",
                    4 => "Anti dependency",
                    _ => "Unknown",
                };
                writeln!(out, "    Default index {:8X} {how}", u32_at(a, 0))?;
            }
            StorageClass::FUNCTION => {
                // (.bf's: its line, and the next function's .bf; .ef's: its
                // line.)
                write!(out, "    line# {:04x}", u16_at(a, 4))?;
                if name == ".bf" {
                    write!(out, " end {:08X}", u32_at(a, 12))?;
                }
                writeln!(out)?;
            }
            StorageClass::CLR_TOKEN => writeln!(out, "    Symbol index {:8X}", u32_at(a, 4))?,
            // A function's definition: its .bf's index, and its size.
            StorageClass::EXTERNAL | StorageClass::STATIC if (s.kind >> 4) & 0x3 == 2 => {
                writeln!(
                    out,
                    "    tag index {:08X} size {:08X}",
                    u32_at(a, 0),
                    u32_at(a, 4)
                )?;
            }
            _ => {
                let hex: Vec<String> = a.iter().map(|b| format!("{b:02X}")).collect();
                writeln!(out, "    {}", hex.join(" "))?;
            }
        }
    }
    Ok(())
}
