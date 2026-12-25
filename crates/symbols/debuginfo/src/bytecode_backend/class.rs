//! Java's class files, alone and in JARs.

use turbonop_java::attributes::{Attribute, AttributeValue, AttributesExt as _, Code};
use turbonop_java::bytecode::{self, Operand, array_type_name};
use turbonop_java::constant_pool::Constant;
use turbonop_java::types::java_name;
use turbonop_java::users::{User, constant_users};
use turbonop_java::{ClassFile, ConstantPool};

use super::contents::{Class, Contents, Field, Method, Other, Owner};
use super::units::{Found, Place, Stored, Unit};
use super::{
    At, Body, Charge, Control, Handler, Instruction, Line, Local, Named, Reference, index,
    java_type, method_name, package_of, source_path,
};

/// What the class file `data` holds.
pub(super) fn found(data: &[u8], charge: Charge) -> Found {
    let mut found = Found::default();
    let c = &mut found.contents;
    let len = data.len() as u64;
    match ClassFile::parse(data) {
        Ok(file) => {
            add_class(c, &file, &Place::whole(len), None, charge);
            found.units.push(Unit {
                stored: Stored {
                    blob: 0,
                    start: 0,
                    end: data.len(),
                    packing: None,
                },
                dex: None,
                packed: len,
                whole: len,
            });
        }
        Err(e) => c.unread.push(e.to_string()),
    }
    c.settle(len, |start, end| {
        let other = Other {
            name: "[not read]".into(),
            group: "[class file]",
        };
        vec![(start, end, other)]
    });
    found
}

/// Adds the class `file` is, at `place`: for `release`, in a multi-release
/// JAR.
pub(super) fn add_class(
    c: &mut Contents,
    file: &ClassFile<'_>,
    place: &Place,
    release: Option<u32>,
    charge: Charge,
) {
    let cp = &file.constant_pool;
    let internal = file
        .name()
        .map_or_else(|_| "?".into(), std::borrow::Cow::into_owned);
    let mut name = java_name(&internal);
    if let Some(release) = release {
        name = format!("{name} [release {release}]");
    }
    let id = index(c.classes.len());
    let superclass = file.super_name().ok().flatten();
    let interfaces = file.interface_names().unwrap_or_default();
    c.classes.push(Class {
        package: package_of(&internal),
        source: file.source_file().map(|s| source_path(&internal, &s)),
        supers: superclass
            .into_iter()
            .chain(interfaces)
            .map(std::borrow::Cow::into_owned)
            .collect(),
        internal,
        name: name.clone(),
        access: u32::from(file.access_flags),
        unit: 0,
        release,
        origin: None,
    });
    let owner = Owner::Class(id);
    let l = file.layout();
    let own = |c: &mut Contents, from: u64, to: u64| {
        let (at, size) = place.run(from, to.saturating_sub(from));
        c.part(at, size, owner);
    };
    own(c, l.header.start, l.header.end);
    own(c, l.declaration.start, l.declaration.end);
    // (The counts before the fields and the methods.)
    own(c, l.fields.start, l.fields.start + 2);
    own(c, l.methods.start, l.methods.start + 2);
    own(c, l.attributes.start, l.attributes.end);
    let users = match charge {
        Charge::ToTables => None,
        Charge::ToUsers => constant_users(file),
    };
    if charge == Charge::ToUsers && users.is_none() {
        c.uncharged
            .push(format!("{name}: code or an attribute that isn't known"));
    }
    match users {
        Some(users) => constants(c, file, place, id, &users),
        None => own(c, l.constant_pool.start, l.constant_pool.end),
    }
    let text = |s: turbonop_core::Result<std::borrow::Cow<'_, str>>| {
        s.map_or_else(|_| "?".into(), std::borrow::Cow::into_owned)
    };
    for f in &file.fields {
        let simple = text(f.name(cp));
        let i = index(c.fields.len());
        let (addr, size) = place.run(f.offset, f.size);
        c.fields.push(Field {
            name: format!("{name}.{simple}"),
            simple,
            descriptor: text(f.descriptor(cp)),
            class: id,
            access: u32::from(f.access_flags),
            addr,
            size,
        });
        c.part(addr, size, Owner::Field(i));
    }
    for (n, m) in file.methods.iter().enumerate() {
        let simple = text(m.name(cp));
        let descriptor = text(m.descriptor(cp));
        let i = index(c.methods.len());
        let (addr, size) = place.run(m.offset, m.size);
        let code = m.code();
        c.methods.push(Method {
            name: method_name(&name, &simple, &descriptor),
            simple,
            descriptor,
            class: id,
            access: u32::from(m.access_flags),
            addr,
            size,
            has_code: code.is_some(),
            code: code.map_or(addr, |c| place.of(c.code_offset)),
            code_size: code.map_or(0, |c| index(c.code.len())),
            unit: 0,
            index: index(n),
            code_off: 0,
        });
        let owner = match code {
            Some(_) => Owner::Code(i),
            None => Owner::Method(i),
        };
        c.part(addr, size, owner);
    }
}

/// The parts of `file`'s constant pool: each constant its user's, of which
/// `users` has the members' own indices (they're added after).
fn constants(c: &mut Contents, file: &ClassFile<'_>, place: &Place, class: u32, users: &[User]) {
    let pool = file.layout().constant_pool.clone();
    let (fields, methods) = (index(c.fields.len()), index(c.methods.len()));
    let owner = |user: User| match user {
        User::Field(f) => Owner::Field(fields.saturating_add(u32::from(f))),
        User::Method(m) => Owner::Method(methods.saturating_add(u32::from(m))),
        User::Class | User::None => Owner::Class(class),
    };
    // (Side by side, those of one owner are one part.)
    let mut run = (pool.start, Owner::Class(class));
    for (i, user) in (0u16..).zip(users) {
        let owner = owner(*user);
        // (No constant: what a long or double takes besides its own index.)
        if file.constant_pool.get(i).is_none() {
            continue;
        }
        let Some(at) = file.constant_pool.offset(i) else {
            continue;
        };
        if owner != run.1 {
            let (addr, size) = place.run(run.0, at.saturating_sub(run.0));
            c.part(addr, size, run.1);
            run = (at, owner);
        }
    }
    let (addr, size) = place.run(run.0, pool.end.saturating_sub(run.0));
    c.part(addr, size, run.1);
}

/// How control goes on from `i`.
fn control(i: &bytecode::Instruction) -> Control {
    let name = i.opcode.name;
    match i.operand {
        Operand::TableSwitch { .. } | Operand::LookupSwitch { .. } => {
            Control::Switch { falls: false }
        }
        // (A subroutine's call, before Java 7: it comes back.)
        Operand::Branch(_) if name.starts_with("jsr") => Control::Branch,
        Operand::Branch(_) if name.starts_with("goto") => Control::Jump,
        Operand::Branch(_) => Control::Branch,
        _ if name.starts_with("invoke") => Control::Call,
        _ if name.ends_with("return") || name == "ret" => Control::Return,
        _ if name == "athrow" => Control::Throw,
        _ => Control::Next,
    }
}

/// A constant, as a listing has it.
fn constant(cp: &ConstantPool<'_>, at: u16) -> String {
    let named = |name_and_type: u16| {
        cp.name_and_type(name_and_type)
            .map_or_else(|_| "?".into(), |(n, d)| member("", &n, &d))
    };
    let found = match cp.get(at) {
        Some(Constant::Integer(v)) => Some(v.to_string()),
        Some(Constant::Float(v)) => Some(format!("{:?}f", f32::from_bits(*v))),
        Some(Constant::Long(v)) => Some(format!("{v}L")),
        Some(Constant::Double(v)) => Some(format!("{:?}d", f64::from_bits(*v))),
        Some(Constant::String { string }) => cp.utf8(*string).ok().map(|s| format!("{s:?}")),
        Some(Constant::Class { .. }) => cp.class_name(at).ok().map(|n| class_name(&n)),
        Some(
            Constant::Fieldref { .. }
            | Constant::Methodref { .. }
            | Constant::InterfaceMethodref { .. },
        ) => cp
            .member_ref(at)
            .ok()
            .map(|m| member(&class_name(&m.class), &m.name, &m.descriptor)),
        Some(Constant::MethodType { descriptor }) => {
            cp.utf8(*descriptor).ok().map(|d| member("", "", &d))
        }
        Some(Constant::MethodHandle { reference, .. }) => cp
            .member_ref(*reference)
            .ok()
            .map(|m| member(&class_name(&m.class), &m.name, &m.descriptor)),
        Some(Constant::InvokeDynamic { name_and_type, .. }) => {
            Some(format!("{} (by a bootstrap method)", named(*name_and_type)))
        }
        Some(Constant::Dynamic { name_and_type, .. }) => {
            Some(format!("{} (by a bootstrap method)", named(*name_and_type)))
        }
        _ => None,
    };
    found.unwrap_or_else(|| format!("#{at}"))
}

/// A Class constant's name (an array's is its descriptor) as Java writes it.
fn class_name(name: &str) -> String {
    if name.starts_with('[') {
        java_type(name)
    } else {
        java_name(name)
    }
}

/// `a.b.C.name(int): long`, or `a.b.C.name: int`.
fn member(class: &str, name: &str, descriptor: &str) -> String {
    let whole = if class.is_empty() {
        name.to_string()
    } else {
        format!("{class}.{name}")
    };
    match descriptor.rsplit_once(')') {
        Some((_, result)) => {
            let named = method_name("", "", descriptor);
            let params = named.strip_prefix('.').unwrap_or(&named);
            format!("{whole}{params}: {}", java_type(result))
        }
        None => format!("{whole}: {}", java_type(descriptor)),
    }
}

/// An instruction, but for where it goes.
fn text(cp: &ConstantPool<'_>, i: &bytecode::Instruction) -> String {
    let name = i.mnemonic();
    match &i.operand {
        Operand::None | Operand::Branch(_) => name,
        Operand::TableSwitch { .. } | Operand::LookupSwitch { .. } => name,
        Operand::Value(v) => format!("{name} {v}"),
        Operand::Constant(c) | Operand::InvokeDynamic { index: c } => {
            format!("{name} {}", constant(cp, *c))
        }
        Operand::InvokeInterface { index, .. } => format!("{name} {}", constant(cp, *index)),
        Operand::Local(l) => format!("{name} {l}"),
        Operand::Iinc { index, delta } => format!("{name} {index}, {delta}"),
        Operand::NewArray(t) => match array_type_name(*t) {
            Some(t) => format!("{name} {t}"),
            None => format!("{name} [type {t}]"),
        },
        Operand::MultiANewArray { index, dims } => {
            format!("{name} {}, {dims}", constant(cp, *index))
        }
    }
}

/// `method`'s code, in the class file `file`.
pub(super) fn body(file: &ClassFile<'_>, method: &Method) -> Option<Body> {
    let cp = &file.constant_pool;
    let code = file.methods.get(method.index as usize)?.code()?;
    let mut instructions = Vec::new();
    for i in bytecode::decode(code.code) {
        let Ok(i) = i else { break };
        let targets = i
            .targets()
            .into_iter()
            .map(|t| u32::try_from(t).unwrap_or(u32::MAX));
        let keys = match &i.operand {
            Operand::TableSwitch { low, offsets, .. } => (0..offsets.len())
                .map(|k| low.wrapping_add_unsigned(index(k)))
                .collect(),
            Operand::LookupSwitch { pairs, .. } => pairs.iter().map(|p| p.0).collect(),
            _ => Vec::new(),
        };
        instructions.push(Instruction {
            offset: i.pc,
            size: i.length,
            text: text(cp, &i),
            control: control(&i),
            targets: targets.collect(),
            keys,
        });
    }
    let handlers = code.exception_table.iter().map(|h| Handler {
        start: u32::from(h.start_pc),
        end: u32::from(h.end_pc),
        handler: u32::from(h.handler_pc),
        catches: (h.catch_type != 0).then(|| constant(cp, h.catch_type)),
    });
    let is_static = method.access & u32::from(turbonop_java::access::STATIC) != 0;
    Some(Body {
        bytes: code.code.to_vec(),
        instructions,
        handlers: handlers.collect(),
        lines: lines(code),
        frame: format!(
            "{} of parameters and locals; at most {} on the stack",
            super::counted(u32::from(code.max_locals), "slot"),
            code.max_stack
        ),
        start: code.code_offset,
        locals: locals(cp, code, &method.descriptor, is_static),
    })
}

/// The lines of `code`'s tables (it may have several).
fn lines(code: &Code<'_>) -> Vec<Line> {
    let size = index(code.code.len());
    let mut starts: Vec<(u32, u32)> = attributes(&code.attributes, |v| match v {
        AttributeValue::LineNumberTable(t) => Some(t),
        _ => None,
    })
    .map(|l| (u32::from(l.start_pc), u32::from(l.line)))
    .collect();
    // (A table needn't be in order; of two lines at one place, the last.)
    starts.sort_by_key(|l| l.0);
    let ends: Vec<u32> = starts.iter().skip(1).map(|l| l.0).chain([size]).collect();
    starts
        .into_iter()
        .zip(ends)
        .filter(|((start, _), end)| start < end)
        .map(|((offset, line), end)| Line {
            offset,
            size: end - offset,
            line,
            file: None,
        })
        .collect()
}

/// The entries of every attribute that `of` finds a table in.
fn attributes<'a, 'd: 'a, T: 'a>(
    all: &'a [Attribute<'d>],
    of: impl Fn(&'a AttributeValue<'d>) -> Option<&'a Vec<T>>,
) -> impl Iterator<Item = &'a T> {
    all.iter().filter_map(move |a| of(&a.value)).flatten()
}

fn locals(cp: &ConstantPool<'_>, code: &Code<'_>, descriptor: &str, is_static: bool) -> Vec<Local> {
    let params = turbonop_java::types::parse_method_descriptor(descriptor)
        .map_or(0, |d| d.param_slots())
        + u32::from(!is_static);
    attributes(&code.attributes, |v| match v {
        AttributeValue::LocalVariableTable(t) => Some(t),
        _ => None,
    })
    .filter_map(|v| {
        let start = u32::from(v.start_pc);
        Some(Local {
            name: cp.utf8(v.name).ok()?.into_owned(),
            type_name: java_type(&cp.utf8(v.descriptor).ok()?),
            slot: u32::from(v.index),
            param: start == 0 && u32::from(v.index) < params,
            start,
            end: start + u32::from(v.length),
        })
    })
    .collect()
}

/// What `methods`, all of the class file `data`, refer to.
pub(super) fn references<'m>(
    data: &[u8],
    methods: impl IntoIterator<Item = &'m Method>,
    address: &At<'_>,
    resolve: &dyn Fn(&Method, &Named<'_>) -> Option<u64>,
) -> Vec<Reference> {
    let Ok(file) = ClassFile::parse(data) else {
        return Vec::new();
    };
    let cp = &file.constant_pool;
    let bootstraps = file.attributes.find_map(|v| match v {
        AttributeValue::BootstrapMethods(b) => Some(b),
        _ => None,
    });
    let mut out = Vec::new();
    for m in methods {
        let Some(code) = file
            .methods
            .get(m.index as usize)
            .and_then(turbonop_java::Member::code)
        else {
            continue;
        };
        let to = |at: u16| {
            let r = cp.member_ref(at).ok()?;
            resolve(
                m,
                &Named {
                    class: &r.class,
                    name: &r.name,
                    descriptor: &r.descriptor,
                },
            )
        };
        for i in bytecode::decode(code.code).flatten() {
            let from = address(m, i.pc);
            let mut add = |to: Option<u64>, call| {
                out.extend(to.map(|to| Reference { from, to, call }));
            };
            let at = match i.operand {
                Operand::Constant(c) => c,
                Operand::InvokeInterface { index, .. } | Operand::InvokeDynamic { index } => index,
                _ => continue,
            };
            match cp.get(at) {
                Some(Constant::Methodref { .. } | Constant::InterfaceMethodref { .. }) => {
                    add(to(at), true);
                }
                Some(Constant::Fieldref { .. }) => add(to(at), false),
                Some(Constant::MethodHandle { reference, .. }) => add(to(*reference), false),
                // (A lambda's method is an argument of its bootstrap's.)
                Some(
                    Constant::InvokeDynamic { bootstrap, .. } | Constant::Dynamic { bootstrap, .. },
                ) => {
                    let found = bootstraps.and_then(|b| b.get(usize::from(*bootstrap)));
                    for &a in found.map_or(&[][..], |b| &b.arguments) {
                        if let Some(Constant::MethodHandle { reference, .. }) = cp.get(a) {
                            add(to(*reference), false);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}
