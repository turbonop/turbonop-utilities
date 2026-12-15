//! Damage to an object file that link.exe looks for before it reads the
//! object, each kind with its own error.

use turbonop_coff::ANONYMOUS_SIGNATURE;
use turbonop_coff::raw::{
    BIGOBJ_SYMBOL_SIZE, BigObjHeader, FileHeader, SYMBOL_SIZE, SectionHeader,
};
use turbonop_core::{U32Le, read_at};

use super::BadObject;
use crate::diagnostic::Code;

/// Refuses an object whose headers or symbols aren't all in the file, as
/// link.exe 14.52 refuses it.
pub(super) fn check(data: &[u8]) -> Result<(), BadObject> {
    if data.is_empty() {
        return Err(BadObject::corrupt(String::new()));
    }
    let cut_off = || BadObject::cannot_read(data.len() as u64);
    let header: &FileHeader = read_at(data, 0).map_err(|_| cut_off())?;
    // (The header of a `/bigobj` object.)
    if data.starts_with(&ANONYMOUS_SIGNATURE) {
        let header: &BigObjHeader = read_at(data, 0).map_err(|_| cut_off())?;
        let symbols = Symbols {
            at: header.pointer_to_symbol_table.get().into(),
            count: header.number_of_symbols.get().into(),
            size: BIGOBJ_SYMBOL_SIZE as u64,
        };
        symbols.check(data)?;
        let sections = u64::from(header.number_of_sections.get());
        check_section_table(data, size_of::<BigObjHeader>() as u64, sections)
    } else {
        let at = size_of::<FileHeader>() as u64 + u64::from(header.size_of_optional_header.get());
        check_section_table(data, at, header.number_of_sections.get().into())?;
        let symbols = Symbols {
            at: header.pointer_to_symbol_table.get().into(),
            count: header.number_of_symbols.get().into(),
            size: SYMBOL_SIZE as u64,
        };
        symbols.check(data)
    }
}

fn check_section_table(data: &[u8], at: u64, count: u64) -> Result<(), BadObject> {
    if at + count * size_of::<SectionHeader>() as u64 > data.len() as u64 {
        return Err(BadObject::cannot_read(data.len() as u64));
    }
    Ok(())
}

/// Where a header says the symbol table is, and its records' size.
struct Symbols {
    at: u64,
    count: u64,
    size: u64,
}

impl Symbols {
    /// The symbol table is in the file, and the string table after it.
    fn check(&self, data: &[u8]) -> Result<(), BadObject> {
        if self.at == 0 {
            return if self.count == 0 {
                Ok(())
            } else {
                Err(BadObject::symbol_table())
            };
        }
        let strings = self.at + self.count * self.size;
        if strings > data.len() as u64 {
            return Err(BadObject::symbol_table());
        }
        // (The string table's size, which counts itself.)
        let size = read_at(data, strings).map_or(4, |size: &U32Le| size.get().max(4));
        let end = strings + u64::from(size);
        if end > data.len() as u64 {
            return Err(BadObject {
                code: Code::DAMAGED_FILE,
                message: format!(
                    "the file is damaged: its symbol table would start past the end, at 0x{end:X}"
                ),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::check;

    /// A file header for one section and `count` symbols at `at`, the
    /// section's header, and `rest`.
    fn file(at: u32, count: u32, rest: &[u8]) -> Vec<u8> {
        let mut f = vec![0x64, 0x86, 1, 0, 0, 0, 0, 0];
        f.extend(at.to_le_bytes());
        f.extend(count.to_le_bytes());
        f.extend([0; 4 + 40]);
        f.extend(rest);
        f
    }

    /// link.exe 14.52's error for each.
    #[test]
    fn damaged_objects_are_refused_as_link_exe_refuses_them() {
        let said = |data: &[u8]| check(data).err().map(|e| (e.code.number(), e.message));
        let some = |code, message: &str| Some((code, message.to_owned()));
        assert_eq!(
            said(&[]),
            some(1136, "not a file of a known kind, or a damaged one")
        );
        let whole = file(60, 1, &[&[0; 18][..], &[4, 0, 0, 0]].concat());
        assert_eq!(said(&whole), None);
        assert_eq!(said(&file(0, 0, &[])), None);
        for size in [7, 30, 59] {
            let message = format!("the file is damaged: it ends before 0x{size:X}");
            assert_eq!(said(&whole[..size]), some(1107, &message));
        }
        let symbols = some(1235, "the object's symbol table is damaged");
        assert_eq!(said(&whole[..70]), symbols);
        assert_eq!(said(&file(0, 1, &[])), symbols);
        assert_eq!(said(&file(0x1000_0000, 1, &[])), symbols);
        // (Without a string table, and with one that ends past the file.)
        let seek = |to: &str| {
            some(
                1106,
                &format!("the file is damaged: its symbol table would start past the end, at {to}"),
            )
        };
        assert_eq!(said(&whole[..78]), seek("0x52"));
        assert_eq!(said(&whole[..80]), seek("0x52"));
        let long = file(60, 1, &[&[0; 18][..], &[5, 0, 0, 0]].concat());
        assert_eq!(said(&long), seek("0x53"));
    }
}
