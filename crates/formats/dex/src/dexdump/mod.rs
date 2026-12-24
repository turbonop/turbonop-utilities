//! A DEX file as `dexdump` writes it (its plain layout): the file header,
//! each class's header, annotations, fields (static values included), and
//! methods (code, disassembly, catches, positions, locals), then the method
//! handles and call sites.
//!
//! What can't be read is left out, or is `?`, as it is there.

mod code;

use std::io::Write as _;

use crate::annotations::{self, AnnotationsDirectory};
use crate::names::{AccessFor, access_flags_text};
use crate::text::{self, Style};
use crate::value::EncodedValue;
use crate::{ClassDef, Dex, EncodedField, EncodedMethod, MethodHandleKind};

const S: Style = Style::Dexdump;

/// What to write besides the classes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// The annotations (`-a`).
    pub annotations: bool,
    /// The methods' instructions (`-d`).
    pub disassembly: bool,
    /// The file header (`-f`).
    pub file_header: bool,
    /// Each class's header, and each method's index (`-h`).
    pub class_headers: bool,
}

impl Options {
    /// All of it: `dexdump -a -d -f -h`.
    pub const ALL: Self = Self {
        annotations: true,
        disassembly: true,
        file_header: true,
        class_headers: true,
    };
}

/// A string's bytes, or what printf writes for a null pointer.
fn string(dex: &Dex<'_>, idx: u32) -> Vec<u8> {
    dex.string_bytes(idx)
        .map_or_else(|_| b"(null)".to_vec(), <[u8]>::to_vec)
}

fn descriptor(dex: &Dex<'_>, idx: u32) -> Vec<u8> {
    dex.type_descriptor(idx)
        .map_or_else(|_| b"(null)".to_vec(), <[u8]>::to_vec)
}

fn file_header(dex: &Dex<'_>, out: &mut Vec<u8>) {
    let h = dex.header();
    out.extend_from_slice(b"DEX file header:\n");
    out.extend_from_slice(b"magic               : '");
    for &c in &h.magic {
        match c {
            b'\n' => out.extend_from_slice(b"\\n"),
            0 => out.extend_from_slice(b"\\0"),
            c if c.is_ascii_graphic() || c == b' ' => out.push(c),
            c => {
                let _ = write!(out, "\\x{c:02x}");
            }
        }
    }
    out.extend_from_slice(b"'\n");
    let _ = writeln!(out, "checksum            : {:08x}", h.checksum);
    let s = h.signature;
    let _ = writeln!(
        out,
        "signature           : {:02x}{:02x}...{:02x}{:02x}",
        s[0], s[1], s[18], s[19]
    );
    if let Some(c) = h.container_size {
        let _ = writeln!(out, "container_size      : {}", c.cast_signed());
    }
    let _ = writeln!(out, "file_size           : {}", h.file_size.cast_signed());
    let _ = writeln!(out, "header_size         : {}", h.header_size.cast_signed());
    if let Some(o) = h.header_offset {
        let _ = writeln!(out, "header_off          : {} (0x{o:06x})", o.cast_signed());
    }
    let _ = writeln!(out, "link_size           : {}", h.link_size.cast_signed());
    let pair = |out: &mut Vec<u8>, name: &str, size: u32, off: u32| {
        let _ = writeln!(
            out,
            "{name}_size{:pad$}: {}",
            "",
            size.cast_signed(),
            pad = 15 - name.len()
        );
        let _ = writeln!(
            out,
            "{name}_off{:pad$}: {} (0x{off:06x})",
            "",
            off.cast_signed(),
            pad = 16 - name.len()
        );
    };
    let _ = writeln!(
        out,
        "link_off            : {} (0x{:06x})",
        h.link_off.cast_signed(),
        h.link_off
    );
    pair(out, "string_ids", h.string_ids_size, h.string_ids_off);
    pair(out, "type_ids", h.type_ids_size, h.type_ids_off);
    pair(out, "proto_ids", h.proto_ids_size, h.proto_ids_off);
    pair(out, "field_ids", h.field_ids_size, h.field_ids_off);
    pair(out, "method_ids", h.method_ids_size, h.method_ids_off);
    pair(out, "class_defs", h.class_defs_size, h.class_defs_off);
    pair(out, "data", h.data_size, h.data_off);
    out.push(b'\n');
}

fn class_header(dex: &Dex<'_>, i: u32, c: &ClassDef, out: &mut Vec<u8>) {
    let cd = dex.class_data(c).ok().flatten().unwrap_or_default();
    let _ = writeln!(out, "Class #{i} header:");
    let _ = writeln!(out, "class_idx           : {}", c.class_idx & 0xFFFF);
    let _ = writeln!(
        out,
        "access_flags        : {} (0x{:04x})",
        c.access_flags.cast_signed(),
        c.access_flags
    );
    let _ = writeln!(out, "superclass_idx      : {}", c.superclass_idx & 0xFFFF);
    let _ = writeln!(
        out,
        "interfaces_off      : {} (0x{:06x})",
        c.interfaces_off.cast_signed(),
        c.interfaces_off
    );
    let _ = writeln!(
        out,
        "source_file_idx     : {}",
        c.source_file_idx.cast_signed()
    );
    let _ = writeln!(
        out,
        "annotations_off     : {} (0x{:06x})",
        c.annotations_off.cast_signed(),
        c.annotations_off
    );
    let _ = writeln!(
        out,
        "class_data_off      : {} (0x{:06x})",
        c.class_data_off.cast_signed(),
        c.class_data_off
    );
    let _ = writeln!(out, "static_fields_size  : {}", cd.static_fields.len());
    let _ = writeln!(out, "instance_fields_size: {}", cd.instance_fields.len());
    let _ = writeln!(out, "direct_methods_size : {}", cd.direct_methods.len());
    let _ = writeln!(out, "virtual_methods_size: {}", cd.virtual_methods.len());
    out.push(b'\n');
}

fn annotation_set(dex: &Dex<'_>, off: u32, out: &mut Vec<u8>) {
    let set = if off == 0 {
        Vec::new()
    } else {
        annotations::annotation_set(dex.data(), off).unwrap_or_default()
    };
    if set.is_empty() {
        out.extend_from_slice(b"  empty-annotation-set\n");
        return;
    }
    for a in set {
        let Ok(item) = annotations::annotation_item(dex.data(), a) else {
            continue;
        };
        out.extend_from_slice(b"  ");
        out.extend_from_slice(annotations::visibility_name(item.visibility).as_bytes());
        out.push(b' ');
        text::encoded_value(dex, &EncodedValue::Annotation(item.annotation), S, out);
        out.push(b'\n');
    }
}

fn class_annotations(dex: &Dex<'_>, i: u32, c: &ClassDef, out: &mut Vec<u8>) {
    if c.annotations_off == 0 {
        return;
    }
    let Ok(dir) = AnnotationsDirectory::parse(dex.data(), c.annotations_off) else {
        return;
    };
    let _ = writeln!(out, "Class #{i} annotations:");
    if dir.class_annotations_off != 0 {
        out.extend_from_slice(b"Annotations on class\n");
        annotation_set(dex, dir.class_annotations_off, out);
    }
    for &(f, off) in &dir.fields {
        let name = dex
            .field(f)
            .map(|f| string(dex, f.name_idx))
            .unwrap_or_default();
        let _ = write!(out, "Annotations on field #{f} '");
        out.extend_from_slice(&name);
        out.extend_from_slice(b"'\n");
        annotation_set(dex, off, out);
    }
    for &(m, off) in &dir.methods {
        let name = dex
            .method(m)
            .map(|m| string(dex, m.name_idx))
            .unwrap_or_default();
        let _ = write!(out, "Annotations on method #{m} '");
        out.extend_from_slice(&name);
        out.extend_from_slice(b"'\n");
        annotation_set(dex, off, out);
    }
    for &(m, off) in &dir.parameters {
        let name = dex
            .method(m)
            .map(|m| string(dex, m.name_idx))
            .unwrap_or_default();
        let _ = write!(out, "Annotations on method #{m} '");
        out.extend_from_slice(&name);
        out.extend_from_slice(b"' parameters\n");
        if off != 0 {
            for (j, s) in annotations::annotation_set_ref_list(dex.data(), off)
                .unwrap_or_default()
                .into_iter()
                .enumerate()
            {
                let _ = writeln!(out, "#{j}");
                annotation_set(dex, s, out);
            }
        }
    }
    out.push(b'\n');
}

/// dexdump's names for the flags: as ART's, but values 8 to 14 as
/// `UNSUPPORTED`, and bits above the domains not at all.
fn hiddenapi_line(flags: Option<u32>, out: &mut Vec<u8>) {
    if let Some(f) = flags.filter(|&f| f != 0) {
        let value = match f & 0xF {
            8..=14 => 1,
            v => v,
        };
        let names = crate::hiddenapi::flag_names(value | (f & 0x30)).to_uppercase();
        let _ = writeln!(out, "      hiddenapi     : 0x{f:04x} ({names})");
    }
}

fn field(
    dex: &Dex<'_>,
    i: usize,
    f: &EncodedField,
    value: Option<&EncodedValue>,
    hidden: Option<u32>,
    out: &mut Vec<u8>,
) {
    let id = dex.field(f.field_idx).ok();
    let _ = write!(out, "    #{i}              : (in ");
    out.extend_from_slice(
        &id.map(|id| descriptor(dex, u32::from(id.class_idx)))
            .unwrap_or_default(),
    );
    out.extend_from_slice(b")\n      name          : '");
    out.extend_from_slice(&id.map(|id| string(dex, id.name_idx)).unwrap_or_default());
    out.extend_from_slice(b"'\n      type          : '");
    out.extend_from_slice(
        &id.map(|id| descriptor(dex, u32::from(id.type_idx)))
            .unwrap_or_default(),
    );
    let _ = writeln!(
        out,
        "'\n      access        : 0x{:04x} ({})",
        f.access_flags,
        access_flags_text(f.access_flags, AccessFor::Field)
    );
    hiddenapi_line(hidden, out);
    if let Some(v) = value {
        out.extend_from_slice(b"      value         : ");
        text::encoded_value(dex, v, S, out);
        out.push(b'\n');
    }
}

fn method(
    dex: &Dex<'_>,
    i: usize,
    m: &EncodedMethod,
    hidden: Option<u32>,
    options: &Options,
    out: &mut Vec<u8>,
) {
    let id = dex.method(m.method_idx).ok();
    let _ = write!(out, "    #{i}              : (in ");
    out.extend_from_slice(
        &id.map(|id| descriptor(dex, u32::from(id.class_idx)))
            .unwrap_or_default(),
    );
    out.extend_from_slice(b")\n      name          : '");
    out.extend_from_slice(&id.map(|id| string(dex, id.name_idx)).unwrap_or_default());
    out.extend_from_slice(b"'\n      type          : '");
    if let Some(id) = id {
        text::proto_signature(dex, u32::from(id.proto_idx), S, out);
    }
    let _ = writeln!(
        out,
        "'\n      access        : 0x{:04x} ({})",
        m.access_flags,
        access_flags_text(m.access_flags, AccessFor::Method)
    );
    if options.class_headers {
        let _ = writeln!(out, "      method_idx    : {}", m.method_idx);
    }
    hiddenapi_line(hidden, out);
    match (m.code_off != 0).then(|| dex.code_item(m.code_off)) {
        None => out.extend_from_slice(b"      code          : (none)\n"),
        Some(Ok(item)) => {
            out.extend_from_slice(b"      code          -\n");
            code::code(dex, m, &item, options.disassembly, out);
        }
        Some(Err(_)) => out.extend_from_slice(b"      code          -\n"),
    }
    if options.disassembly {
        out.push(b'\n');
    }
}

/// Writes the class whose definition is the `i`th to `out`.
pub fn class(dex: &Dex<'_>, i: u32, options: &Options, out: &mut Vec<u8>) {
    let Ok(c) = &dex.class_def(i) else {
        let _ = writeln!(out, "Class #{i}: unreadable\n");
        return;
    };
    if options.class_headers {
        class_header(dex, i, c, out);
    }
    if options.annotations {
        class_annotations(dex, i, c, out);
    }
    let _ = writeln!(out, "Class #{i}            -");
    out.extend_from_slice(b"  Class descriptor  : '");
    out.extend_from_slice(&descriptor(dex, c.class_idx));
    let _ = writeln!(
        out,
        "'\n  Access flags      : 0x{:04x} ({})",
        c.access_flags,
        access_flags_text(c.access_flags, AccessFor::Class)
    );
    if c.superclass_idx & 0xFFFF != 0xFFFF {
        out.extend_from_slice(b"  Superclass        : '");
        out.extend_from_slice(&descriptor(dex, c.superclass_idx & 0xFFFF));
        out.extend_from_slice(b"'\n");
    }
    out.extend_from_slice(b"  Interfaces        -\n");
    for (j, t) in dex.interfaces(c).unwrap_or_default().iter().enumerate() {
        let _ = write!(out, "    #{j}              : '");
        out.extend_from_slice(&descriptor(dex, u32::from(t)));
        out.extend_from_slice(b"'\n");
    }
    let cd = dex.class_data(c).ok().flatten().unwrap_or_default();
    let values = dex.static_values(c).unwrap_or_default();
    let hidden = dex
        .hiddenapi()
        .ok()
        .flatten()
        .and_then(|h| h.class_flags(i, &cd).ok().flatten());
    let flag = |k: usize| hidden.as_ref().and_then(|h| h.get(k).copied());
    let mut k = 0;
    out.extend_from_slice(b"  Static fields     -\n");
    for (j, f) in cd.static_fields.iter().enumerate() {
        field(dex, j, f, values.get(j), flag(k), out);
        k += 1;
    }
    out.extend_from_slice(b"  Instance fields   -\n");
    for (j, f) in cd.instance_fields.iter().enumerate() {
        field(dex, j, f, None, flag(k), out);
        k += 1;
    }
    out.extend_from_slice(b"  Direct methods    -\n");
    for (j, m) in cd.direct_methods.iter().enumerate() {
        method(dex, j, m, flag(k), options, out);
        k += 1;
    }
    out.extend_from_slice(b"  Virtual methods   -\n");
    for (j, m) in cd.virtual_methods.iter().enumerate() {
        method(dex, j, m, flag(k), options, out);
        k += 1;
    }
    let _ = write!(
        out,
        "  source_file_idx   : {} (",
        c.source_file_idx.cast_signed()
    );
    if c.source_file_idx == crate::NO_INDEX {
        out.extend_from_slice(b"unknown");
    } else {
        out.extend_from_slice(&string(dex, c.source_file_idx));
    }
    out.extend_from_slice(b")\n\n");
}

fn method_handle(dex: &Dex<'_>, i: u32, out: &mut Vec<u8>) {
    let Ok(mh) = dex.method_handle(i) else {
        return;
    };
    let (ty, class, member, mut member_type);
    match MethodHandleKind::from_u16(mh.kind) {
        Some(kind) => {
            ty = kind.name().as_bytes().to_vec();
            let idx = u32::from(mh.field_or_method_idx);
            let is_instance = !matches!(
                kind,
                MethodHandleKind::StaticPut
                    | MethodHandleKind::StaticGet
                    | MethodHandleKind::InvokeStatic
            );
            if kind.is_field() {
                let Ok(f) = dex.field(idx) else { return };
                class = descriptor(dex, u32::from(f.class_idx));
                member = string(dex, f.name_idx);
                member_type = descriptor(dex, u32::from(f.type_idx));
            } else {
                let Ok(m) = dex.method(idx) else { return };
                class = descriptor(dex, u32::from(m.class_idx));
                member = string(dex, m.name_idx);
                member_type = Vec::new();
                text::proto_signature(dex, u32::from(m.proto_idx), S, &mut member_type);
            }
            if is_instance {
                let mut t = b"(".to_vec();
                t.extend_from_slice(&class);
                t.extend_from_slice(member_type.get(1..).unwrap_or_default());
                member_type = t;
            }
        }
        None => {
            ty = b"?".to_vec();
            class = b"?".to_vec();
            member = b"?".to_vec();
            member_type = b"?".to_vec();
        }
    }
    let _ = writeln!(out, "Method handle #{i}:");
    out.extend_from_slice(b"  type        : ");
    out.extend_from_slice(&ty);
    out.extend_from_slice(b"\n  target      : ");
    out.extend_from_slice(&class);
    out.push(b' ');
    out.extend_from_slice(&member);
    out.extend_from_slice(b"\n  target_type : ");
    out.extend_from_slice(&member_type);
    out.push(b'\n');
}

fn call_site(dex: &Dex<'_>, i: u32, out: &mut Vec<u8>) {
    let Ok(values) = dex.call_site(i) else {
        return;
    };
    if values.len() < 3 {
        return;
    }
    let idx = |v: &EncodedValue| match v {
        EncodedValue::MethodHandle(x)
        | EncodedValue::String(x)
        | EncodedValue::MethodType(x)
        | EncodedValue::Type(x) => *x,
        _ => 0,
    };
    let _ = writeln!(
        out,
        "Call site #{i}: // offset {}",
        dex.call_site_offset(i).unwrap_or(0)
    );
    let _ = writeln!(
        out,
        "  link_argument[0] : {} (MethodHandle)",
        idx(&values[0])
    );
    out.extend_from_slice(b"  link_argument[1] : ");
    out.extend_from_slice(&string(dex, idx(&values[1])));
    out.extend_from_slice(b" (String)\n  link_argument[2] : ");
    text::proto_signature(dex, idx(&values[2]), S, out);
    out.extend_from_slice(b" (MethodType)\n");
    for (j, v) in values.iter().enumerate().skip(3) {
        let (value, ty): (Vec<u8>, &str) = match v {
            EncodedValue::Byte(x) => (
                format!("{}", i32::from(*x).cast_unsigned()).into_bytes(),
                "byte",
            ),
            EncodedValue::Short(x) => (format!("{x}").into_bytes(), "short"),
            EncodedValue::Char(x) => (format!("{x}").into_bytes(), "char"),
            EncodedValue::Int(x) => (format!("{x}").into_bytes(), "int"),
            EncodedValue::Long(x) => (format!("{x}").into_bytes(), "long"),
            EncodedValue::Float(x) => (text::format_g(f64::from(*x)).into_bytes(), "float"),
            EncodedValue::Double(x) => (text::format_g(*x).into_bytes(), "double"),
            EncodedValue::MethodType(p) => {
                let mut s = Vec::new();
                text::proto_signature(dex, *p, S, &mut s);
                (s, "MethodType")
            }
            EncodedValue::MethodHandle(h) => (format!("{h}").into_bytes(), "MethodHandle"),
            EncodedValue::String(s) => {
                let mut e = Vec::new();
                text::escape(&string(dex, *s), &mut e);
                (e, "String")
            }
            EncodedValue::Type(t) => (descriptor(dex, *t), "Class"),
            EncodedValue::Null => (b"null".to_vec(), "Null"),
            EncodedValue::Boolean(b) => (
                if *b {
                    b"true".to_vec()
                } else {
                    b"false".to_vec()
                },
                "boolean",
            ),
            _ => (b"?".to_vec(), "?"),
        };
        let _ = write!(out, "  link_argument[{j}] : ");
        out.extend_from_slice(&value);
        let _ = writeln!(out, " ({ty})");
    }
}

/// Writes what is before the classes of `dex`, the `index`th of `count` in
/// the file `name`: which it is, and its header.
pub fn start(name: &str, dex: &Dex<'_>, index: usize, count: usize, options: &Options) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = write!(out, "Opened '{name}");
    if count > 1 {
        if index == 0 {
            out.extend_from_slice(b":classes.dex");
        } else {
            let _ = write!(out, ":classes{}.dex", index + 1);
        }
    }
    let _ = writeln!(out, "', DEX version '{}'", dex.header().version_str());
    if options.file_header {
        file_header(dex, &mut out);
    }
    out
}

/// Writes what is after the classes of `dex`: its method handles, and its
/// call sites.
pub fn end(dex: &Dex<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..dex.method_handle_count() {
        method_handle(dex, i, &mut out);
    }
    for i in 0..dex.call_site_count() {
        call_site(dex, i, &mut out);
    }
    out
}

/// `data` (named `name`), whole.
///
/// # Errors
///
/// If it isn't a DEX file, or its header is damaged.
pub fn render(name: &str, data: &[u8], options: &Options) -> turbonop_core::Result<Vec<u8>> {
    let all = Dex::parse_all(data)?;
    let mut out = format!("Processing '{name}'...\n").into_bytes();
    for (k, dex) in all.iter().enumerate() {
        out.extend(start(name, dex, k, all.len(), options));
        for i in 0..dex.class_def_count() {
            class(dex, i, options, &mut out);
        }
        out.extend(end(dex));
    }
    Ok(out)
}
