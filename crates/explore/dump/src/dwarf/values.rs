//! An attribute's value, as each form and attribute is written.

use super::*;

impl<'d> Dumper<'d, '_> {
    pub(super) fn address(&self, u: &Ready<'d>, a: &Attr<'d>) -> Option<u64> {
        match a.value {
            Value::Addr(v) => Some(v),
            Value::AddrIndex(i) => u.unit.indexed_address(i),
            _ => None,
        }
    }

    /// An attribute's value, as llvm-dwarfdump prints it, written to `text`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn value_into(
        &self,
        ui: usize,
        u: &Ready<'d>,
        types: &Types<'_, 'd>,
        a: &Attr<'d>,
        low_pc: Option<u64>,
        indent: usize,
        text: &mut String,
    ) {
        let unit = &u.unit;
        if matches!(
            a.value,
            Value::Str(_) | Value::StrOffset(..) | Value::StrIndex(_)
        ) {
            string_into(unit, a, text);
            return;
        }
        if is_reference(a.form) {
            self.reference_into(ui, types, a, text);
            return;
        }
        // Addresses, as wide as the unit's (16 digits, or 8 for 32-bit).
        let width = usize::from(unit.address_size) * 2;
        if let Some(addr) = self.address(u, a) {
            address_into(unit, a, addr, width, text);
            return;
        }
        // DW_AT_high_pc as an offset from DW_AT_low_pc.
        if a.name == DW_AT_HIGH_PC
            && let (Some(lo), Some(off)) = (low_pc, unit.uint(&a.value))
        {
            // (Dead code's: the offset alone.)
            let _ = if lo == unit.max_address() {
                write!(text, "0x{off:0width$x}")
            } else {
                write!(text, "0x{:0width$x}", lo.wrapping_add(off))
            };
            return;
        }
        // Expressions and blocks.
        if let Value::Block(b) = a.value {
            if is_exprloc(a.form) || is_location(a.name) {
                text.push_str(&self.expression(unit, b));
            } else {
                text.push_str(&block(b));
            }
            return;
        }
        // Location and range lists.
        if is_location(a.name)
            && (a.form == DW_FORM_SEC_OFFSET
                || a.form == DW_FORM_LOCLISTX
                || (unit.version < 4 && matches!(a.form, DW_FORM_DATA4 | DW_FORM_DATA8)))
        {
            text.push_str(&self.location_list(u, a, indent));
            return;
        }
        if matches!(a.name, DW_AT_RANGES | DW_AT_START_SCOPE)
            && (a.form == DW_FORM_SEC_OFFSET || a.form == DW_FORM_RNGLISTX || unit.version < 4)
        {
            text.push_str(&self.range_list(u, a, indent));
            return;
        }
        if a.form == DW_FORM_FLAG_PRESENT {
            text.push_str("true");
            return;
        }
        if a.form == DW_FORM_FLAG {
            text.push_str(if unit.uint(&a.value).unwrap_or(0) != 0 {
                "true"
            } else {
                "false"
            });
            return;
        }
        let v = match a.value {
            Value::Uint(v) => v,
            Value::Data(d) if d.len() <= 8 => match unit.uint(&a.value) {
                Some(v) => v,
                None => {
                    text.push_str(&block(d));
                    return;
                }
            },
            // (Signed forms: their bits, printed signed below.)
            Value::Sint(v) => v as u64,
            Value::Data(d) => {
                text.push_str(&block(d));
                return;
            }
            _ => {
                text.push_str("<unknown>");
                return;
            }
        };
        if a.name == 0x3feb && v != 0 {
            property_into(a.form, v, text);
            return;
        }
        if let Some(n) = enumerated(a.name, v) {
            text.push_str(n);
            return;
        }
        if matches!(a.name, DW_AT_DECL_FILE | DW_AT_CALL_FILE) && self.file_into(ui, u, v, text) {
            return;
        }
        if matches!(
            a.name,
            DW_AT_DECL_LINE | DW_AT_CALL_LINE | DW_AT_DECL_COLUMN | DW_AT_CALL_COLUMN
        ) {
            let _ = write!(text, "{v}");
            return;
        }
        number_into(unit, a.form, v, text);
    }

    /// A reference: the offset of the DIE it names, and that DIE's name (a
    /// type's, as written).
    fn reference_into(&self, ui: usize, types: &Types<'_, 'd>, a: &Attr<'d>, text: &mut String) {
        let Some((tu, target)) = self.index.resolve(ui, a) else {
            let _ = match a.value {
                Value::Uint(v) if a.form == DW_FORM_REF_SIG8 => write!(text, "0x{v:016x}"),
                Value::Uint(v) => write!(text, "0x{v:08x}"),
                _ => write!(text, "<invalid reference>"),
            };
            return;
        };
        // (DW_FORM_ref_addr's offsets, as LLVM prints them: 16 digits.)
        let _ = if a.form == DW_FORM_REF_ADDR {
            write!(text, "0x{target:016x}")
        } else {
            write!(text, "0x{target:08x}")
        };
        // (As llvm-dwarfdump: types by their qualified names; the DIEs
        // a few attributes name, by their linkage names, else names.)
        if matches!(a.name, DW_AT_TYPE | DW_AT_CONTAINING_TYPE) {
            let name = types.name(tu, target);
            if !name.is_empty() {
                let _ = write!(text, " \"{name}\"");
            }
        } else if matches!(
            a.name,
            DW_AT_SPECIFICATION | DW_AT_ABSTRACT_ORIGIN | DW_AT_CALL_ORIGIN | DW_AT_IMPORT | 0x3e14
        ) && let Some(name) = self.linkage_or_name(tu, target, 0)
            && !name.is_empty()
        {
            let _ = write!(text, " \"{name}\"");
        }
    }

    /// The path of a unit's file number `v`, by its line table (each worked
    /// out once per unit: DIEs name the same few). Whether there is one.
    fn file_into(&self, ui: usize, u: &Ready<'d>, v: u64, text: &mut String) -> bool {
        let mut paths = self.paths.borrow_mut();
        if paths.0 != ui {
            *paths = (ui, std::collections::HashMap::new());
        }
        let p = paths
            .1
            .entry(v)
            .or_insert_with(|| u.line.as_ref().and_then(|l| l.path(v, &u.comp_dir)));
        if let Some(p) = p {
            let _ = write!(text, "\"{p}\"");
            return true;
        }
        false
    }
}

/// A string, in quotes.
fn string_into(unit: &Unit<'_>, a: &Attr<'_>, text: &mut String) {
    match unit.string(&a.value) {
        Some(s) => {
            text.push('"');
            llvm_escaped_into(text, s.bytes);
            text.push('"');
        }
        None => text.push_str("<invalid string>"),
    }
}

/// An address, `width` digits wide.
fn address_into(unit: &Unit<'_>, a: &Attr<'_>, addr: u64, width: usize, text: &mut String) {
    // (A dead function's code, as linkers mark it.)
    if a.name == DW_AT_LOW_PC && addr == unit.max_address() {
        text.push_str("dead code");
        return;
    }
    let _ = if matches!(a.value, Value::AddrIndex(_))
        && a.name != DW_AT_LOW_PC
        && a.name != DW_AT_HIGH_PC
        && a.name != DW_AT_CALL_RETURN_PC
        && a.name != DW_AT_CALL_PC
        && a.name != DW_AT_ENTRY_PC
    {
        write!(
            text,
            "indexed (0x{:08x}) address = 0x{addr:0w$x}",
            index_of(&a.value),
            w = width
        )
    } else {
        write!(text, "0x{addr:0width$x}")
    };
}

/// Objective-C property attributes: the value, and each bit's name.
fn property_into(form: u16, v: u64, text: &mut String) {
    let mut names = Vec::new();
    let mut rest = v;
    while rest != 0 {
        let bit = 1u64 << rest.trailing_zeros();
        names.push(
            spelling::apple_property(bit)
                .map_or_else(|| format!("DW_APPLE_PROPERTY_{bit:x}"), str::to_string),
        );
        rest ^= bit;
    }
    let shown = match form {
        DW_FORM_DATA1 => format!("0x{v:02x}"),
        DW_FORM_DATA2 => format!("0x{v:04x}"),
        DW_FORM_DATA4 => format!("0x{v:08x}"),
        DW_FORM_DATA8 => format!("0x{v:016x}"),
        _ => format!("0x{v:x}"),
    };
    let _ = write!(text, "{shown} ({})", names.join(", "));
}

/// The name of an enumerated attribute's value.
fn enumerated(name: u16, v: u64) -> Option<&'static str> {
    match name {
        DW_AT_LANGUAGE | 0x3fe6 => spelling::language(v),
        DW_AT_ENCODING => spelling::encoding(v),
        DW_AT_INLINE => spelling::inline(v),
        DW_AT_ACCESSIBILITY => spelling::accessibility(v),
        DW_AT_VISIBILITY => spelling::visibility(v),
        DW_AT_VIRTUALITY => spelling::virtuality(v),
        DW_AT_CALLING_CONVENTION => spelling::calling_convention(v),
        DW_AT_IDENTIFIER_CASE => spelling::identifier_case(v),
        DW_AT_ORDERING => spelling::array_ordering(v),
        DW_AT_ENDIANITY => spelling::endianity(v),
        DW_AT_DEFAULTED => spelling::defaulted(v),
        _ => None,
    }
}

/// A number, as its form is written.
fn number_into(unit: &Unit<'_>, form: u16, v: u64, text: &mut String) {
    let _ = match form {
        DW_FORM_DATA1 | DW_FORM_REF1 => write!(text, "0x{v:02x}"),
        DW_FORM_DATA2 | DW_FORM_REF2 => write!(text, "0x{v:04x}"),
        DW_FORM_DATA4 | DW_FORM_REF4 => write!(text, "0x{v:08x}"),
        DW_FORM_DATA8 | DW_FORM_REF8 => write!(text, "0x{v:016x}"),
        DW_FORM_SEC_OFFSET | DW_FORM_STRP | DW_FORM_LINE_STRP => {
            if unit.dwarf64 {
                write!(text, "0x{v:016x}")
            } else {
                write!(text, "0x{v:08x}")
            }
        }
        DW_FORM_SDATA | DW_FORM_IMPLICIT_CONST => write!(text, "{}", v as i64),
        // (As LLVM's DWARFFormValue: udata in decimal.)
        DW_FORM_UDATA => write!(text, "{v}"),
        _ => write!(text, "0x{v:x}"),
    };
}

pub(super) fn index_of(v: &Value<'_>) -> u64 {
    match *v {
        Value::AddrIndex(i) | Value::ListIndex(i) | Value::StrIndex(i) => i,
        _ => 0,
    }
}

pub(super) fn is_reference(form: u16) -> bool {
    matches!(
        form,
        DW_FORM_REF1
            | DW_FORM_REF2
            | DW_FORM_REF4
            | DW_FORM_REF8
            | DW_FORM_REF_UDATA
            | DW_FORM_REF_ADDR
            | DW_FORM_REF_SIG8
    )
}

pub(super) fn is_exprloc(form: u16) -> bool {
    form == DW_FORM_EXPRLOC
}

/// Attributes whose blocks are expressions, and whose offsets are
/// location lists.
pub(super) fn is_location(name: u16) -> bool {
    matches!(
        name,
        DW_AT_LOCATION
            | DW_AT_FRAME_BASE
            | DW_AT_DATA_MEMBER_LOCATION
            | DW_AT_USE_LOCATION
            | DW_AT_VTABLE_ELEM_LOCATION
            | DW_AT_STRING_LENGTH
            | DW_AT_RETURN_ADDR
            | DW_AT_STATIC_LINK
            | DW_AT_CALL_VALUE
            | DW_AT_CALL_TARGET
            | DW_AT_CALL_DATA_LOCATION
            | DW_AT_CALL_DATA_VALUE
            | DW_AT_DATA_LOCATION
            | DW_AT_GNU_CALL_SITE_VALUE
            | DW_AT_GNU_CALL_SITE_TARGET
    )
}
