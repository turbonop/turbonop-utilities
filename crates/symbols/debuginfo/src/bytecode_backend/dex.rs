//! DEX files.

use turbonop_dex::annotations::{
    AnnotationsDirectory, annotation_item, annotation_set, annotation_set_ref_list,
};
use turbonop_dex::debug::DebugInfoItem;
use turbonop_dex::insn::{self, IndexType, Kind, Payload};
use turbonop_dex::value::{EncodedValue, parse_array_sized};
use turbonop_dex::{ClassDef, Dex, MapItemType, NO_INDEX, mutf8, reader, text};

use super::contents::{Class, Contents, DEX_GROUP, Field, Method, Other, Owner};
use super::dex_users;
use super::units::{Found, Stored, Unit};
use super::{
    At, Body, Charge, Control, Handler, Instruction, Line, Local, Named, Reference, index,
    java_type, method_name, package_of, source_path,
};

/// `AccessFlags`' `ACC_STATIC`.
const STATIC: u32 = 0x8;

/// What the DEX files of `data` (one, or a container's) hold.
///
/// # Errors
///
/// If it isn't one, or is damaged.
pub(super) fn found(data: &[u8], charge: Charge) -> turbonop_core::Result<Found> {
    let all = Dex::parse_all(data)?;
    let len = data.len() as u64;
    let unit = |dex: &Dex<'_>| Unit {
        stored: Stored {
            blob: 0,
            start: 0,
            end: data.len(),
            packing: None,
        },
        dex: Some(dex.offset()),
        packed: len,
        whole: len,
    };
    Ok(Found {
        units: all.iter().map(unit).collect(),
        contents: contents(&all, data, charge),
        ..Found::default()
    })
}

/// What `all`, the DEX files of `data`, hold.
///
/// What several classes share (an annotation, a method's debug information)
/// is the first's that refers to it, in class definition order, as
/// `turbonop_dex::size::class_sizes` counts it.
fn contents(all: &[Dex<'_>], data: &[u8], charge: Charge) -> Contents {
    let mut c = Contents::default();
    let mut seen = turbonop_hash::Set::default();
    let mut members = dex_users::Members::default();
    for (unit, dex) in all.iter().enumerate() {
        for (i, class) in dex.class_defs().enumerate() {
            let at = u64::from(dex.header().class_defs_off) + 32 * i as u64;
            let id = index(c.classes.len());
            members.classes.insert((index(unit), index(i)), id);
            if let Err(e) = add_class(
                &mut c,
                dex,
                index(unit),
                &class,
                at,
                &mut seen,
                &mut members,
            ) {
                let name = descriptor(dex, class.class_idx);
                c.unread.push(format!("{}: {e}", java_type(&name)));
            }
        }
    }
    // (Of which the tables' ids and strings are added already.)
    let charged = match charge {
        Charge::ToTables => vec![false; all.len()],
        Charge::ToUsers => dex_users::charge(&mut c, all, &members),
    };
    let mut kinds: Vec<(u64, MapItemType)> = Vec::new();
    for (dex, is_charged) in all.iter().zip(charged) {
        tables(&mut c, dex, &mut kinds, is_charged);
    }
    kinds.sort_by_key(|k| k.0);
    let len = data.len() as u64;
    c.settle(len, |start, end| rest(data, &kinds, start, end));
    c
}

/// What no item has, from `start` to `end`: zeros up to the next item's
/// alignment, or what nothing refers to.
fn rest(data: &[u8], kinds: &[(u64, MapItemType)], start: u64, end: u64) -> Vec<(u64, u64, Other)> {
    let other = |name: String| Other {
        name,
        group: DEX_GROUP,
    };
    let zeros = usize::try_from(start)
        .ok()
        .zip(usize::try_from(end).ok())
        .and_then(|(s, e)| data.get(s..e))
        .is_some_and(|b| b.iter().all(|&b| b == 0));
    if end - start < 4 && zeros {
        return vec![(start, end, other("[padding]".into()))];
    }
    // (By the map's kinds: a run may be of several.)
    let mut out = Vec::new();
    let mut at = start;
    let mut i = kinds.partition_point(|k| k.0 <= start);
    while at < end {
        let next = kinds.get(i).map_or(end, |k| k.0.min(end));
        let kind = i.checked_sub(1).map(|i| kinds[i].1);
        let name = kind.map_or("[in no part the map lists]".to_string(), |k| {
            format!("[{} nothing refers to]", plural(k))
        });
        if next > at {
            out.push((at, next, other(name)));
        }
        at = next;
        i += 1;
    }
    out
}

/// What a part of the map holds.
pub(super) fn plural(kind: MapItemType) -> &'static str {
    use MapItemType as I;
    match kind {
        I::HeaderItem => "header",
        I::StringIdItem => "string ids",
        I::TypeIdItem => "type ids",
        I::ProtoIdItem => "prototype ids",
        I::FieldIdItem => "field ids",
        I::MethodIdItem => "method ids",
        I::ClassDefItem => "class definitions",
        I::CallSiteIdItem => "call site ids",
        I::MethodHandleItem => "method handles",
        I::MapList => "map",
        I::TypeList => "type lists",
        I::AnnotationSetRefList => "annotation set lists",
        I::AnnotationSetItem => "annotation sets",
        I::ClassDataItem => "class data",
        I::CodeItem => "code",
        I::StringDataItem => "string data",
        I::DebugInfoItem => "debug information",
        I::AnnotationItem => "annotations",
        I::EncodedArrayItem => "encoded arrays",
        I::AnnotationsDirectoryItem => "annotation directories",
        I::HiddenapiClassDataItem => "hidden API flags",
        I::Unknown(_) => "data of an unknown kind",
    }
}

/// The parts of `dex` that are no class's: its header, its tables of ids,
/// its strings, its map. (Of the ids and what they name, nothing, if they
/// were charged to what uses them.)
fn tables(c: &mut Contents, dex: &Dex<'_>, kinds: &mut Vec<(u64, MapItemType)>, is_charged: bool) {
    use MapItemType as I;
    let add = |c: &mut Contents, at: u64, size: u64, kind: I| {
        let owner = c.other(DEX_GROUP, &format!("[{}]", plural(kind)));
        c.part(at, size, owner);
    };
    let h = dex.header();
    add(
        c,
        dex.offset() as u64,
        u64::from(h.header_size),
        I::HeaderItem,
    );
    if h.link_size > 0 {
        let owner = c.other(DEX_GROUP, "[link data]");
        c.part(u64::from(h.link_off), u64::from(h.link_size), owner);
    }
    for i in dex.map().unwrap_or_default() {
        kinds.push((u64::from(i.offset), i.kind));
        let count = u64::from(i.size);
        let size = match i.kind {
            I::CallSiteIdItem if !is_charged => count * 4,
            I::MethodHandleItem if !is_charged => count * 8,
            I::MapList => dex.map().map_or(0, |m| 4 + 12 * m.len() as u64),
            I::HiddenapiClassDataItem => {
                let at = i.offset as usize;
                let size = dex.data().get(at..).and_then(|d| d.first_chunk::<4>());
                size.map_or(0, |s| u64::from(u32::from_le_bytes(*s)))
            }
            _ => continue,
        };
        add(c, u64::from(i.offset), size, i.kind);
    }
    if is_charged {
        return;
    }
    for (at, count, size, kind) in [
        (h.string_ids_off, h.string_ids_size, 4, I::StringIdItem),
        (h.type_ids_off, h.type_ids_size, 4, I::TypeIdItem),
        (h.proto_ids_off, h.proto_ids_size, 12, I::ProtoIdItem),
        (h.field_ids_off, h.field_ids_size, 8, I::FieldIdItem),
        (h.method_ids_off, h.method_ids_size, 8, I::MethodIdItem),
    ] {
        add(c, u64::from(at), u64::from(count) * size, kind);
    }
    // The strings: one run, most often.
    let mut strings: Vec<(u64, u64)> = (0..dex.string_count())
        .filter_map(|i| dex_users::string_data(dex, i))
        .collect();
    strings.sort_unstable();
    strings.dedup();
    let mut run: Option<(u64, u64)> = None;
    for (at, size) in strings {
        match &mut run {
            Some(r) if at <= r.1 => r.1 = r.1.max(at + size),
            _ => {
                if let Some((s, e)) = run.replace((at, at + size)) {
                    add(c, s, e - s, I::StringDataItem);
                }
            }
        }
    }
    if let Some((s, e)) = run {
        add(c, s, e - s, I::StringDataItem);
    }
    for i in 0..dex.proto_count() {
        if let Ok(p) = dex.proto(i)
            && p.parameters_off != 0
            && let Ok(list) = dex.type_list(p.parameters_off)
        {
            let size = list.byte_size() as u64;
            add(c, u64::from(p.parameters_off), size, I::TypeList);
        }
    }
    for i in 0..dex.call_site_count() {
        if let Ok(at) = dex.call_site_offset(i)
            && let Ok((_, size)) = parse_array_sized(dex.data(), at)
        {
            add(c, u64::from(at), u64::from(size), I::EncodedArrayItem);
        }
    }
}

fn descriptor(dex: &Dex<'_>, ty: u32) -> String {
    dex.type_descriptor(ty)
        .map_or_else(|_| "?".into(), mutf8::decode_lossy)
}

/// `Ljava/lang/String;` as `java/lang/String`.
fn internal(descriptor: &str) -> &str {
    descriptor
        .strip_prefix('L')
        .and_then(|d| d.strip_suffix(';'))
        .unwrap_or(descriptor)
}

/// A prototype's descriptor.
fn prototype(dex: &Dex<'_>, proto: u32) -> String {
    let mut out = String::from("(");
    if let Ok(params) = dex.proto_parameters(proto) {
        for p in params.iter() {
            out.push_str(&descriptor(dex, u32::from(p)));
        }
    }
    out.push(')');
    if let Ok(p) = dex.proto(proto) {
        out.push_str(&descriptor(dex, p.return_type_idx));
    }
    out
}

/// Where each LEB128 number of a class's data starts, from `at`.
struct Numbers<'d> {
    data: &'d [u8],
    at: usize,
}

impl Numbers<'_> {
    /// The run `count` numbers take.
    fn run(&mut self, count: usize) -> (u64, u64) {
        let start = self.at;
        for _ in 0..count {
            let rest = self.data.get(self.at..).unwrap_or_default();
            self.at += reader::decode_uleb128(rest).map_or(0, |(_, n)| n);
        }
        (start as u64, (self.at - start) as u64)
    }
}

/// Adds a class, whose definition is at `at`. (Items are shared by their
/// offsets: `seen` has those that are some class's.)
fn add_class(
    c: &mut Contents,
    dex: &Dex<'_>,
    unit: u32,
    class: &ClassDef,
    at: u64,
    seen: &mut turbonop_hash::Set<u32>,
    members: &mut dex_users::Members,
) -> turbonop_core::Result<()> {
    let data = dex.data();
    let own = descriptor(dex, class.class_idx);
    let own_internal = internal(&own).to_string();
    let name = java_type(&own);
    let id = index(c.classes.len());
    let superclass = (class.superclass_idx != NO_INDEX)
        .then(|| internal(&descriptor(dex, class.superclass_idx)).to_string());
    let interfaces = dex.interfaces(class);
    let source = (class.source_file_idx != NO_INDEX)
        .then(|| dex.string(class.source_file_idx).ok())
        .flatten()
        .filter(|s| !s.is_empty());
    let implemented = interfaces.iter().flat_map(|l| {
        l.iter()
            .map(|t| internal(&descriptor(dex, u32::from(t))).to_string())
    });
    c.classes.push(Class {
        package: package_of(&own_internal),
        source: source.map(|s| source_path(&own_internal, &s)),
        supers: superclass.into_iter().chain(implemented).collect(),
        internal: own_internal,
        name: name.clone(),
        access: class.access_flags,
        unit,
        release: None,
        origin: None,
    });
    let owner = Owner::Class(id);
    c.part(at, 32, owner);
    if let Ok(list) = interfaces
        && !list.is_empty()
        && seen.insert(class.interfaces_off)
    {
        let size = list.byte_size() as u64;
        c.part(u64::from(class.interfaces_off), size, owner);
    }
    if let Some(cd) = dex.class_data(class)? {
        let mut numbers = Numbers {
            data,
            at: cd.offset as usize,
        };
        let (head, size) = numbers.run(4);
        c.part(head, size, owner);
        for f in cd.fields() {
            let (addr, size) = numbers.run(2);
            let found = dex.field(f.field_idx).ok();
            let simple = found
                .and_then(|r| dex.string(r.name_idx).ok())
                .unwrap_or_else(|| "?".into());
            let ty = found.map_or_else(|| "?".into(), |r| descriptor(dex, u32::from(r.type_idx)));
            let i = index(c.fields.len());
            members.fields.insert((id, f.field_idx), i);
            c.fields.push(Field {
                name: format!("{name}.{simple}"),
                simple,
                descriptor: ty,
                class: id,
                access: f.access_flags,
                addr,
                size,
            });
            c.part(addr, size, Owner::Field(i));
        }
        for m in cd.methods() {
            let (addr, size) = numbers.run(3);
            let found = dex.method(m.method_idx).ok();
            let simple = found
                .and_then(|r| dex.string(r.name_idx).ok())
                .unwrap_or_else(|| "?".into());
            let proto =
                found.map_or_else(|| "()?".into(), |r| prototype(dex, u32::from(r.proto_idx)));
            let i = index(c.methods.len());
            members.methods.insert((id, m.method_idx), i);
            let mut method = Method {
                name: method_name(&name, &simple, &proto),
                simple,
                descriptor: proto,
                class: id,
                access: m.access_flags,
                addr,
                size,
                unit,
                index: m.method_idx,
                ..Method::default()
            };
            c.part(addr, size, Owner::Method(i));
            if m.code_off != 0 {
                match dex.code_item(m.code_off) {
                    Ok(code) => {
                        method.has_code = true;
                        method.addr = u64::from(m.code_off);
                        method.size = u64::from(code.size);
                        method.code = u64::from(code.insns_offset());
                        method.code_size = index(code.insns.len());
                        method.code_off = m.code_off;
                        if seen.insert(m.code_off) {
                            c.part(method.addr, method.size, Owner::Code(i));
                        }
                        if code.debug_info_off != 0 && !seen.contains(&code.debug_info_off) {
                            match DebugInfoItem::parse(data, code.debug_info_off) {
                                Ok(d) => {
                                    seen.insert(d.offset);
                                    let at = u64::from(d.offset);
                                    let size = u64::from(d.size);
                                    c.part(at, size, Owner::Method(i));
                                }
                                Err(e) => c.unread.push(format!("{}: {e}", method.name)),
                            }
                        }
                    }
                    Err(e) => c.unread.push(format!("{}: {e}", method.name)),
                }
            }
            c.methods.push(method);
        }
    }
    if class.static_values_off != 0 {
        let (_, size) = parse_array_sized(data, class.static_values_off)?;
        if seen.insert(class.static_values_off) {
            let at = u64::from(class.static_values_off);
            c.part(at, u64::from(size), owner);
        }
    }
    if class.annotations_off != 0 {
        let of_method = |m: u32| {
            members
                .methods
                .get(&(id, m))
                .map_or(owner, |&i| Owner::Method(i))
        };
        let of_field = |f: u32| {
            members
                .fields
                .get(&(id, f))
                .map_or(owner, |&i| Owner::Field(i))
        };
        annotations(
            c,
            data,
            class.annotations_off,
            owner,
            &of_method,
            &of_field,
            seen,
        )?;
    }
    Ok(())
}

/// A class's annotations, each its member's if it is on one.
fn annotations(
    c: &mut Contents,
    data: &[u8],
    at: u32,
    owner: Owner,
    of_method: &dyn Fn(u32) -> Owner,
    of_field: &dyn Fn(u32) -> Owner,
    seen: &mut turbonop_hash::Set<u32>,
) -> turbonop_core::Result<()> {
    let dir = AnnotationsDirectory::parse(data, at)?;
    if seen.insert(dir.offset) {
        c.part(u64::from(dir.offset), u64::from(dir.size), owner);
    }
    let mut set = |c: &mut Contents, off: u32, owner: Owner| -> turbonop_core::Result<()> {
        if off == 0 {
            return Ok(());
        }
        let items = annotation_set(data, off)?;
        if seen.insert(off) {
            c.part(u64::from(off), 4 + 4 * items.len() as u64, owner);
        }
        for a in items {
            let item = annotation_item(data, a)?;
            if seen.insert(a) {
                c.part(u64::from(a), u64::from(item.size), owner);
            }
        }
        Ok(())
    };
    set(c, dir.class_annotations_off, owner)?;
    for &(f, off) in &dir.fields {
        set(c, off, of_field(f))?;
    }
    for &(m, off) in &dir.methods {
        set(c, off, of_method(m))?;
    }
    let mut lists = Vec::new();
    for &(m, off) in &dir.parameters {
        let list = annotation_set_ref_list(data, off)?;
        lists.push((off, list.len() as u64, of_method(m)));
        for s in list {
            set(c, s, of_method(m))?;
        }
    }
    for (off, count, owner) in lists {
        if seen.insert(off) {
            c.part(u64::from(off), 4 + 4 * count, owner);
        }
    }
    Ok(())
}

/// An address in code units as an offset in bytes.
pub(super) fn bytes(units: u32) -> u32 {
    units.saturating_mul(2)
}

/// How control goes on from `i`.
fn control(i: &insn::Instruction) -> Control {
    if i.kind != Kind::Op {
        return Control::Data;
    }
    let name = i.info().name;
    if name.starts_with("invoke") {
        Control::Call
    } else if name.starts_with("return") {
        Control::Return
    } else if name.starts_with("throw") {
        Control::Throw
    } else if name.starts_with("goto") {
        Control::Jump
    } else if name.starts_with("if-") {
        Control::Branch
    } else if name.ends_with("-switch") {
        Control::Switch { falls: true }
    } else {
        Control::Next
    }
}

/// `method`'s code.
pub(super) fn body(dex: &Dex<'_>, method: &Method) -> Option<Body> {
    let code = dex.code_item(method.code_off).ok()?;
    let mut instructions = Vec::new();
    for i in insn::decode(code.insns) {
        let Ok(i) = i else { break };
        let control = control(&i);
        let (mut targets, mut keys) = (Vec::new(), Vec::new());
        let mut shown = text::instruction_string(dex, &i);
        let own = |t: i32| bytes(i.address.wrapping_add_signed(t));
        match control {
            Control::Jump | Control::Branch => targets.extend(i.target().map(bytes)),
            Control::Switch { .. } => match insn::payload_of(code.insns, &i) {
                Ok(Payload::PackedSwitch {
                    first_key,
                    targets: to,
                }) => {
                    keys = (0..to.len())
                        .map(|k| first_key.wrapping_add_unsigned(index(k)))
                        .collect();
                    targets = to.into_iter().map(own).collect();
                }
                Ok(Payload::SparseSwitch {
                    keys: k,
                    targets: to,
                }) => {
                    keys = k;
                    targets = to.into_iter().map(own).collect();
                }
                _ => {}
            },
            _ => {}
        }
        if !targets.is_empty() {
            shown = without_target(&i);
        }
        instructions.push(Instruction {
            offset: bytes(i.address),
            size: bytes(i.width),
            text: shown,
            control,
            targets,
            keys,
        });
    }
    let mut handlers = Vec::new();
    for t in &code.tries {
        let Some(h) = code.handler(t.handler_off) else {
            continue;
        };
        let end = t.start_addr.saturating_add(u32::from(t.insn_count));
        let one = |at: u32, catches| Handler {
            start: bytes(t.start_addr),
            end: bytes(end),
            handler: bytes(at),
            catches,
        };
        handlers.extend(
            h.handlers
                .iter()
                .map(|&(ty, at)| one(at, Some(java_type(&descriptor(dex, ty))))),
        );
        handlers.extend(h.catch_all.map(|at| one(at, None)));
    }
    let (mut lines, mut locals) = (Vec::new(), Vec::new());
    if code.debug_info_off != 0
        && let Ok(debug) = DebugInfoItem::parse(dex.data(), code.debug_info_off)
    {
        let positions = debug.positions();
        for (i, p) in positions.iter().enumerate() {
            let end = positions
                .get(i + 1)
                .map_or(code.insns_size(), |n| n.address)
                .min(code.insns_size());
            if end > p.address {
                lines.push(Line {
                    offset: bytes(p.address),
                    size: bytes(end - p.address),
                    line: p.line,
                    file: p.source_file_idx.and_then(|f| dex.string(f).ok()),
                });
            }
        }
        let is_static = method.access & STATIC != 0;
        let (found, _) = debug.locals(
            dex,
            method.index,
            is_static,
            code.registers_size,
            code.ins_size,
            code.insns_size(),
        );
        let first = code.registers_size.saturating_sub(code.ins_size);
        locals = found
            .into_iter()
            .filter(|l| l.end > l.start)
            .map(|l| Local {
                name: if l.is_this {
                    "this".into()
                } else {
                    l.name_idx
                        .and_then(|n| dex.string(n).ok())
                        .unwrap_or_else(|| format!("v{}", l.reg))
                },
                type_name: l
                    .type_idx
                    .map_or_else(|| "?".into(), |t| java_type(&descriptor(dex, t))),
                slot: u32::from(l.reg),
                param: l.start == 0 && l.reg >= first,
                start: bytes(l.start),
                end: bytes(l.end),
            })
            .collect();
    }
    Some(Body {
        bytes: code.insns.to_vec(),
        instructions,
        handlers,
        lines,
        frame: format!(
            "{}: {} of parameters; {} for calls' arguments",
            super::counted(u32::from(code.registers_size), "register"),
            code.ins_size,
            code.outs_size
        ),
        start: u64::from(code.insns_offset()),
        locals,
    })
}

/// A branch or a switch, but for where it goes.
fn without_target(i: &insn::Instruction) -> String {
    use turbonop_dex::insn::Format as F;
    let name = i.info().name;
    match i.format() {
        F::F21t | F::F31t => format!("{name} v{}", i.a),
        F::F22t => format!("{name} v{}, v{}", i.a, i.b32()),
        _ => name.to_string(),
    }
}

/// What `f` makes of what the method reference `method` names.
pub(super) fn named<T>(dex: &Dex<'_>, method: u32, f: impl FnOnce(&Named<'_>) -> T) -> Option<T> {
    let r = dex.method(method).ok()?;
    Some(f(&Named {
        class: internal(&descriptor(dex, u32::from(r.class_idx))),
        name: &dex.string(r.name_idx).ok()?,
        descriptor: &prototype(dex, u32::from(r.proto_idx)),
    }))
}

/// What `method`'s instructions refer to.
pub(super) fn references(
    dex: &Dex<'_>,
    method: &Method,
    address: &At<'_>,
    resolve: &dyn Fn(&Method, &Named<'_>) -> Option<u64>,
) -> Vec<Reference> {
    let Ok(code) = dex.code_item(method.code_off) else {
        return Vec::new();
    };
    let to_method = |m: u32| named(dex, m, |named| resolve(method, named))?;
    let to_field = |f: u32| {
        let r = dex.field(f).ok()?;
        resolve(
            method,
            &Named {
                class: internal(&descriptor(dex, u32::from(r.class_idx))),
                name: &dex.string(r.name_idx).ok()?,
                descriptor: &descriptor(dex, u32::from(r.type_idx)),
            },
        )
    };
    let to_handle = |h: u32| {
        let h = dex.method_handle(h).ok()?;
        let is_field = turbonop_dex::MethodHandleKind::from_u16(h.kind)?.is_field();
        let at = u32::from(h.field_or_method_idx);
        if is_field {
            to_field(at)
        } else {
            to_method(at)
        }
    };
    let mut out = Vec::new();
    for i in insn::decode(code.insns).flatten() {
        let from = address(method, bytes(i.address));
        let Some(at) = i.index() else { continue };
        let mut add = |to: Option<u64>, call| {
            out.extend(to.map(|to| Reference { from, to, call }));
        };
        match i.info().index {
            IndexType::Method | IndexType::MethodAndProto => add(to_method(at), true),
            IndexType::Field => add(to_field(at), false),
            IndexType::MethodHandle => add(to_handle(at), false),
            // (A lambda's method is an argument of its bootstrap's.)
            IndexType::CallSite => {
                for v in dex.call_site(at).unwrap_or_default() {
                    if let EncodedValue::MethodHandle(h) = v {
                        add(to_handle(h), false);
                    }
                }
            }
            _ => {}
        }
    }
    out
}
