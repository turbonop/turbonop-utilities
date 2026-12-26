//! A symbol, a type, or a member of one, in a line.

use turbonop_codeview::TypeIndex;
use turbonop_codeview::symbols::{Symbol, kind};
use turbonop_codeview::types::{Field, TypeFormatter, leaf};

use super::s;

/// A symbol: its kind, then what its record says.
pub(super) fn describe(
    rec: &turbonop_codeview::SymbolRecord<'_>,
    tf: &TypeFormatter<'_>,
) -> String {
    let name = kind::name(rec.kind);
    match rec.parse() {
        Ok(Symbol::Public {
            flags,
            offset,
            segment,
            name: n,
        }) => format!(
            "{name} [{segment:04X}:{offset:08X}] flags {flags:X} {}",
            s(n)
        ),
        Ok(Symbol::Procedure {
            offset,
            segment,
            len,
            ty,
            name: n,
            ..
        }) => {
            format!(
                "{name} [{segment:04X}:{offset:08X}] len {len:X} {} type {}",
                s(n),
                tf.name(ty)
            )
        }
        Ok(Symbol::ManagedProcedure {
            offset,
            segment,
            len,
            token,
            name: n,
            ..
        }) => format!(
            "{name} [{segment:04X}:{offset:08X}] len {len:X} {} token {token:08X}",
            s(n)
        ),
        Ok(Symbol::ManagedSlot {
            slot,
            token,
            flags,
            name: n,
            ..
        }) => format!("{name} {slot} {} type {token:08X} flags {flags:X}", s(n)),
        Ok(Symbol::Data {
            offset,
            segment,
            ty,
            name: n,
            ..
        }) => {
            format!(
                "{name} [{segment:04X}:{offset:08X}] {} : {}",
                s(n),
                tf.name(ty)
            )
        }
        Ok(Symbol::Udt { ty, name: n }) => format!("{name} {} = {}", s(n), tf.name(ty)),
        Ok(Symbol::Constant { ty, value, name: n }) => {
            format!("{name} {} = {value} : {}", s(n), tf.name(ty))
        }
        Ok(Symbol::Reference {
            symbol_offset,
            module,
            name: n,
            ..
        }) => {
            format!(
                "{name} {} (module {module}, offset {symbol_offset:X})",
                s(n)
            )
        }
        Ok(Symbol::RegisterRelative {
            offset,
            ty,
            register,
            name: n,
        }) => {
            format!(
                "{name} {} : {} at reg {register}{offset:+#x}",
                s(n),
                tf.name(ty)
            )
        }
        Ok(Symbol::Local { ty, flags, name: n }) => {
            format!("{name} {} : {} flags {flags:X}", s(n), tf.name(ty))
        }
        Ok(Symbol::Block {
            offset,
            segment,
            len,
            ..
        }) => format!("{name} [{segment:04X}:{offset:08X}] len {len:X}"),
        Ok(Symbol::Label {
            offset,
            segment,
            name: n,
            ..
        }) => format!("{name} [{segment:04X}:{offset:08X}] {}", s(n)),
        Ok(Symbol::Thunk {
            offset,
            segment,
            len,
            name: n,
            ..
        }) => format!("{name} [{segment:04X}:{offset:08X}] len {len:X} {}", s(n)),
        Ok(Symbol::ObjName { name: n, .. }) => format!("{name} {}", s(n)),
        Ok(Symbol::Compile3 {
            machine,
            frontend,
            backend,
            version,
            flags,
        }) => format!(
            "{name} machine {machine:#x} lang {} fe {}.{}.{}.{} be {}.{}.{}.{} {}",
            flags & turbonop_codeview::symbols::COMPILE3_LANGUAGE_MASK,
            frontend[0],
            frontend[1],
            frontend[2],
            frontend[3],
            backend[0],
            backend[1],
            backend[2],
            backend[3],
            s(version)
        ),
        Ok(Symbol::FrameProc {
            frame_size,
            callee_saved_size,
            flags,
            ..
        }) => {
            format!("{name} frame {frame_size:X} saved {callee_saved_size:X} flags {flags:X}")
        }
        Ok(Symbol::Section {
            section,
            rva,
            size,
            name: n,
            ..
        }) => format!("{name} {section} rva {rva:X} size {size:X} {}", s(n)),
        Ok(Symbol::CoffGroup {
            offset,
            segment,
            size,
            name: n,
            ..
        }) => {
            format!("{name} [{segment:04X}:{offset:08X}] size {size:X} {}", s(n))
        }
        Ok(Symbol::InlineSite { inlinee, .. }) => format!("{name} inlinee {:#x}", inlinee.0),
        Ok(Symbol::BuildInfo { id }) => format!("{name} {:#x}", id.0),
        Ok(Symbol::Register {
            ty,
            register,
            name: n,
        }) => format!("{name} {} : {} reg {register}", s(n), tf.name(ty)),
        Ok(Symbol::BpRelative {
            offset,
            ty,
            name: n,
        }) => format!("{name} {} : {} bp{offset:+#x}", s(n), tf.name(ty)),
        Ok(_) if name == "S_???" => format!("S_??? ({:#06x})", rec.kind),
        Ok(_) => name.to_string(),
        Err(e) => format!("{name} <{e}>"),
    }
}

/// What a type's record says, its kind aside.
pub(crate) fn describe_type(
    ti: TypeIndex,
    rec: &turbonop_codeview::TypeRecord<'_>,
    tf: &TypeFormatter<'_>,
) -> String {
    if let Some(u) = rec.udt() {
        let fwd = if u.is_forward_ref() { " (forward)" } else { "" };
        return format!("{} size {}{fwd}", s(u.name), u.size);
    }
    match rec.kind {
        leaf::LF_FIELDLIST => format!("{} fields", rec.fields().count()),
        leaf::LF_POINTER
        | leaf::LF_MODIFIER
        | leaf::LF_ARRAY
        | leaf::LF_PROCEDURE
        | leaf::LF_MFUNCTION
        | leaf::LF_ARGLIST
        | leaf::LF_BITFIELD => tf.name(ti),
        _ => String::new(),
    }
}

/// A member of a class or enumeration.
pub(super) fn describe_field(f: &Field<'_>, tf: &TypeFormatter<'_>) -> String {
    match f {
        Field::BaseClass { ty, offset, .. } => format!("base {} at {offset}", tf.name(*ty)),
        Field::VirtualBaseClass { ty, .. } => format!("virtual base {}", tf.name(*ty)),
        Field::Member {
            ty, offset, name, ..
        } => format!("+{offset:#x} {} : {}", s(name), tf.name(*ty)),
        Field::StaticMember { ty, name, .. } => format!("static {} : {}", s(name), tf.name(*ty)),
        Field::Method { count, name, .. } => format!("method {} ({count} overloads)", s(name)),
        Field::OneMethod {
            name,
            vtable_offset,
            ..
        } => match vtable_offset {
            Some(v) => format!("method {} (vtable +{v:#x})", s(name)),
            None => format!("method {}", s(name)),
        },
        Field::NestedType { ty, name } => format!("nested {} = {}", s(name), tf.name(*ty)),
        Field::Enumerate { value, name, .. } => format!("{} = {value}", s(name)),
        Field::VFuncTab { ty } => format!("vftable {}", tf.name(*ty)),
        Field::Index { ty } => format!("continued in {:#x}", ty.0),
        Field::Unknown { kind } => format!("<field {kind:#x}>"),
    }
}
