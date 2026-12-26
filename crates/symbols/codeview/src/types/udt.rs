//! What a class, structure, union, or enumeration's record says.

use super::{TypeIndex, TypeRecord, leaf, prop, read_numeric, read_type_index};

/// The most digits of the hash that is a Rust type's unique name (128 bits,
/// in hexadecimal).
const RUST_HASH_DIGITS: usize = 32;

/// A class, structure, interface, union, or enum.
#[derive(Clone, Copy, Debug)]
pub struct Udt<'a> {
    /// Its record's kind.
    pub kind: u16,
    /// How many members its field list has.
    pub count: u16,
    /// Its properties ([`prop`]; the 32-bit field's low 16 bits).
    pub properties: u16,
    /// Its members (`LF_FIELDLIST`).
    pub field_list: TypeIndex,
    /// The classes derived from it (`LF_DERIVED`), if listed.
    pub derived: TypeIndex,
    /// Its virtual function table's shape (`LF_VTSHAPE`).
    pub vshape: TypeIndex,
    /// For enums: the underlying type.
    pub underlying: TypeIndex,
    /// Its size in bytes (0 for enums).
    pub size: u64,
    /// Its name.
    pub name: &'a [u8],
    /// Its unique (decorated) name, if it has one.
    pub unique_name: Option<&'a [u8]>,
}

impl Udt<'_> {
    /// Whether it is a forward reference, not a definition.
    pub fn is_forward_ref(&self) -> bool {
        self.properties & prop::FWDREF != 0
    }

    /// Whether rustc described it: its unique name is then a hash in
    /// hexadecimal (a C++ compiler's is a decorated name, `.?AU...`).
    pub fn is_rust(&self) -> bool {
        self.unique_name.is_some_and(|name| {
            (1..=RUST_HASH_DIGITS).contains(&name.len())
                && name.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    }
}

impl<'a> TypeRecord<'a> {
    /// The class, structure, interface, union, or enum the record is, if
    /// it is one and reads.
    pub fn udt(&self) -> Option<Udt<'a>> {
        let mut r = self.reader();
        let mut udt = Udt {
            kind: self.kind,
            count: 0,
            properties: 0,
            field_list: TypeIndex(0),
            derived: TypeIndex(0),
            vshape: TypeIndex(0),
            underlying: TypeIndex(0),
            size: 0,
            name: &[],
            unique_name: None,
        };
        match self.kind {
            leaf::LF_CLASS | leaf::LF_STRUCTURE | leaf::LF_INTERFACE => {
                udt.count = r.u16_le().ok()?;
                udt.properties = r.u16_le().ok()?;
                udt.field_list = read_type_index(&mut r).ok()?;
                udt.derived = read_type_index(&mut r).ok()?;
                udt.vshape = read_type_index(&mut r).ok()?;
                udt.size = read_numeric(&mut r).ok()?.as_u64();
            }
            leaf::LF_UNION => {
                udt.count = r.u16_le().ok()?;
                udt.properties = r.u16_le().ok()?;
                udt.field_list = read_type_index(&mut r).ok()?;
                udt.size = read_numeric(&mut r).ok()?.as_u64();
            }
            // The 32-bit property field's flags that matter here are all
            // in its low 16 bits.
            leaf::LF_CLASS2 | leaf::LF_STRUCTURE2 | leaf::LF_INTERFACE2 => {
                udt.properties = r.u32_le().ok()? as u16;
                udt.field_list = read_type_index(&mut r).ok()?;
                udt.derived = read_type_index(&mut r).ok()?;
                udt.vshape = read_type_index(&mut r).ok()?;
                udt.count = r.u16_le().ok()?;
                udt.size = read_numeric(&mut r).ok()?.as_u64();
            }
            leaf::LF_UNION2 => {
                udt.properties = r.u32_le().ok()? as u16;
                udt.field_list = read_type_index(&mut r).ok()?;
                udt.count = r.u16_le().ok()?;
                udt.size = read_numeric(&mut r).ok()?.as_u64();
            }
            leaf::LF_ENUM => {
                udt.count = r.u16_le().ok()?;
                udt.properties = r.u16_le().ok()?;
                udt.underlying = read_type_index(&mut r).ok()?;
                udt.field_list = read_type_index(&mut r).ok()?;
            }
            _ => return None,
        }
        udt.name = r.cstr().ok()?;
        if udt.properties & prop::HAS_UNIQUE_NAME != 0 {
            udt.unique_name = r.cstr().ok();
        }
        Some(udt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class2_forward_reference() {
        // An LF_STRUCTURE2 forward reference from a PDB written by MSVC 17.x.
        let mut data = vec![0x80, 0x02, 0, 0]; // property: fwdref, has unique name
        data.extend_from_slice(&[0; 12]); // field list, derived, vshape
        data.extend_from_slice(&[0, 0]); // count
        data.extend_from_slice(&[0, 0]); // size (numeric 0)
        data.extend_from_slice(b"HINSTANCE__\0.?AUHINSTANCE__@@\0");
        let rec = TypeRecord {
            kind: leaf::LF_STRUCTURE2,
            data: &data,
        };
        let u = rec.udt().unwrap();
        assert_eq!(u.name, b"HINSTANCE__");
        assert_eq!(u.unique_name, Some(&b".?AUHINSTANCE__@@"[..]));
        assert!(u.is_forward_ref());
        assert_eq!(u.size, 0);
        assert_eq!(rec.name(), Some(&b"HINSTANCE__"[..]));
    }

    #[test]
    fn class2_definition() {
        let mut data = vec![0x00, 0x02, 0, 0]; // has unique name
        data.extend_from_slice(&0x1234u32.to_le_bytes()); // field list
        data.extend_from_slice(&0u32.to_le_bytes()); // derived
        data.extend_from_slice(&0x1300u32.to_le_bytes()); // vshape
        data.extend_from_slice(&3u16.to_le_bytes()); // count
        data.extend_from_slice(&[0x02, 0x80, 0x00, 0x01]); // LF_USHORT 256
        data.extend_from_slice(b"Big\0.?AVBig@@\0");
        let rec = TypeRecord {
            kind: leaf::LF_CLASS2,
            data: &data,
        };
        let u = rec.udt().unwrap();
        assert_eq!((u.name, u.size, u.count), (&b"Big"[..], 256, 3));
        assert_eq!(u.field_list, TypeIndex(0x1234));
        assert_eq!(u.vshape, TypeIndex(0x1300));
        assert!(!u.is_forward_ref());
        // Truncated anywhere: no UDT, no panic.
        for len in 0..data.len() - 1 {
            let rec = TypeRecord {
                kind: leaf::LF_CLASS2,
                data: &data[..len],
            };
            let _ = rec.udt();
        }
    }

    #[test]
    fn udt_families() {
        assert!(leaf::same_udt_family(leaf::LF_CLASS, leaf::LF_CLASS2));
        assert!(leaf::same_udt_family(
            leaf::LF_STRUCTURE2,
            leaf::LF_STRUCTURE
        ));
        assert!(leaf::same_udt_family(leaf::LF_UNION, leaf::LF_UNION2));
        assert!(!leaf::same_udt_family(leaf::LF_CLASS, leaf::LF_STRUCTURE));
        assert!(!leaf::same_udt_family(leaf::LF_POINTER, leaf::LF_POINTER));
        assert!(leaf::is_class(leaf::LF_INTERFACE2) && !leaf::is_class(leaf::LF_UNION2));
    }
}
