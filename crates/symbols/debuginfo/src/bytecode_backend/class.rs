//! Java's class files, alone and in JARs.

use turbonop_java::attributes::{Attribute, AttributeValue, AttributesExt as _, Code};
use turbonop_java::bytecode::{self, Operand, array_type_name};
use turbonop_java::constant_pool::Constant;
use turbonop_java::types::java_name;
use turbonop_java::{ClassFile, ConstantPool, Jar};
use turbonop_zip::{CENTRAL_HEADER_SIZE, Entry};

use super::{
    Body, Class, Contents, Control, Field, Handler, Instruction, Line, Local, META_INF_GROUP,
    Method, Named, Other, Owner, Part, RESOURCES_GROUP, Reference, ZIP_GROUP, index, java_type,
    method_name, package_of, share, source_path,
};

/// Where a class file is in the file read.
struct Place {
    /// Where its (compressed) data starts.
    start: u64,
    /// The data's size there, and the class file's.
    packed: u64,
    whole: u64,
    unit: u32,
    release: Option<u32>,
}

impl Place {
    /// Where the class file's `offset` is.
    fn of(&self, offset: u64) -> u64 {
        self.start + share(offset.min(self.whole), self.packed, self.whole)
    }

    /// Where the `size` bytes at the class file's `offset` are: the runs of
    /// a class file laid end to end are laid so here too.
    fn run(&self, offset: u64, size: u64) -> (u64, u64) {
        let start = self.of(offset);
        (start, self.of(offset.saturating_add(size)) - start)
    }
}

/// What the class file `data` holds.
pub(super) fn contents_of_class(data: &[u8]) -> Contents {
    let mut c = Contents::default();
    let len = data.len() as u64;
    let place = Place {
        start: 0,
        packed: len,
        whole: len,
        unit: 0,
        release: None,
    };
    match ClassFile::parse(data) {
        Ok(file) => add_class(&mut c, &file, &place),
        Err(e) => c.unread.push(e.to_string()),
    }
    c.order();
    c.tell_apart();
    c.settle(len, |start, end| {
        let other = Other {
            name: "[not read]".into(),
            group: "[class file]",
        };
        vec![(start, end, other)]
    });
    c
}

/// The largest class file read out of a JAR: far more than a compiler
/// writes (a method's code is at most 64 KB), and little enough for every
/// core to hold one.
const LARGEST_CLASS: u64 = 64 << 20;

/// Which of `entries` aren't read, and why: no more is than an archive of
/// `length` bytes whose entries each have their own data can hold (many
/// entries of the same data would be inflated again for each).
fn not_read(entries: &[Entry<'_>], length: u64) -> Vec<Option<&'static str>> {
    let mut packed = 0u64;
    entries
        .iter()
        .map(|e| {
            packed = packed.saturating_add(e.compressed_size);
            if packed > length {
                Some("not read: the archive's entries say they hold more than it does")
            } else if e.uncompressed_size > LARGEST_CLASS {
                Some("not read: too large for a class file")
            } else {
                None
            }
        })
        .collect()
}

/// What the JAR `jar` holds: its classes, and its other files.
pub(super) fn contents_of_jar(jar: &Jar<'_>) -> Contents {
    let archive = jar.archive();
    let entries = archive.entries();
    let classes: turbonop_hash::Map<usize, Option<u32>> = jar
        .classes()
        .into_iter()
        .map(|c| (c.index, c.release))
        .collect();
    let not_read = not_read(entries, archive.data().len() as u64);
    // Each class file read on its own, on every core; then all put together,
    // in the archive's order.
    let each = turbonop_par::map_range(entries.len(), 8, |i| {
        let entry = &entries[i];
        let mut c = Contents::default();
        let extent = archive.extent(entry).ok();
        let path = entry.name();
        let mut owner = None;
        if let Some(&release) = classes.get(&i)
            && let Some(extent) = &extent
        {
            let data = match not_read[i] {
                Some(why) => Err(why.to_string()),
                None => archive.read(entry).map_err(|e| e.to_string()),
            };
            match data {
                Ok(data) => match ClassFile::parse(&data) {
                    Ok(file) => {
                        let place = Place {
                            start: extent.data.start,
                            packed: extent.data.end - extent.data.start,
                            whole: data.len() as u64,
                            unit: index(i),
                            release,
                        };
                        add_class(&mut c, &file, &place);
                        owner = Some(Owner::Class(0));
                    }
                    Err(e) => c.unread.push(format!("{path}: {e}")),
                },
                Err(e) => c.unread.push(format!("{path}: {e}")),
            }
        }
        let owner = owner.unwrap_or_else(|| {
            let group = if entry.is_dir() {
                ZIP_GROUP
            } else if path.starts_with("META-INF/") {
                META_INF_GROUP
            } else {
                RESOURCES_GROUP
            };
            let owner = c.other(group, &path);
            if let Some(x) = &extent {
                c.part(x.data.start, x.data.end - x.data.start, owner);
            }
            owner
        });
        let zip = |c: &mut Contents, at: u64, size: u64| {
            c.parts.push(Part {
                addr: at,
                size,
                owner,
                is_zip: true,
            });
        };
        if let Some(x) = extent {
            let header = x.local_header;
            zip(&mut c, header.start, header.end - header.start);
            if let Some(d) = x.descriptor {
                zip(&mut c, d.start, d.end - d.start);
            }
        }
        let central = CENTRAL_HEADER_SIZE
            + entry.raw_name.len()
            + entry.extra.len()
            + entry.raw_comment.len();
        let at = entry.central_offset;
        zip(&mut c, at, central as u64);
        c
    });
    let mut all = Contents::default();
    for c in each {
        append(&mut all, c);
    }
    all.order();
    all.tell_apart();
    let directory = archive.central_directory();
    all.settle(archive.data().len() as u64, |start, end| {
        // (Past the directory's entries: its end's record, and ZIP64's.)
        let name = if start >= directory.end {
            "[end of central directory]"
        } else {
            "[between entries]"
        };
        let other = Other {
            name: name.into(),
            group: ZIP_GROUP,
        };
        vec![(start, end, other)]
    });
    all
}

/// Adds what one entry holds to `all`.
fn append(all: &mut Contents, one: Contents) {
    let classes = index(all.classes.len());
    let methods = index(all.methods.len());
    let fields = index(all.fields.len());
    let others = index(all.others.len());
    all.classes.extend(one.classes);
    all.methods.extend(one.methods.into_iter().map(|mut m| {
        m.class += classes;
        m
    }));
    all.fields.extend(one.fields.into_iter().map(|mut f| {
        f.class += classes;
        f
    }));
    all.others.extend(one.others);
    all.unread.extend(one.unread);
    all.parts.extend(one.parts.into_iter().map(|mut p| {
        p.owner = match p.owner {
            Owner::Class(i) => Owner::Class(i + classes),
            Owner::Code(i) => Owner::Code(i + methods),
            Owner::Method(i) => Owner::Method(i + methods),
            Owner::Field(i) => Owner::Field(i + fields),
            Owner::Other(i) => Owner::Other(i + others),
        };
        p
    }));
}

fn add_class(c: &mut Contents, file: &ClassFile<'_>, place: &Place) {
    let cp = &file.constant_pool;
    let internal = file
        .name()
        .map_or_else(|_| "?".into(), std::borrow::Cow::into_owned);
    let mut name = java_name(&internal);
    if let Some(release) = place.release {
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
        unit: place.unit,
        release: place.release,
    });
    let owner = Owner::Class(id);
    let l = file.layout();
    let own = |c: &mut Contents, from: u64, to: u64| {
        let (at, size) = place.run(from, to.saturating_sub(from));
        c.part(at, size, owner);
    };
    own(c, l.header.start, l.header.end);
    own(c, l.constant_pool.start, l.constant_pool.end);
    own(c, l.declaration.start, l.declaration.end);
    // (The counts before the fields and the methods.)
    own(c, l.fields.start, l.fields.start + 2);
    own(c, l.methods.start, l.methods.start + 2);
    own(c, l.attributes.start, l.attributes.end);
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
            unit: place.unit,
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
pub(super) fn references(
    data: &[u8],
    methods: &[&Method],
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
    for &m in methods {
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
            // (Within the method, wherever its share of a compressed class
            // puts it.)
            let at = share(u64::from(i.pc), m.size, m_size(&file, m));
            let last = m.addr.saturating_add(m.size.saturating_sub(1));
            let from = m.code.saturating_add(at).clamp(m.addr, last);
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

/// The size of `m` in its class file.
fn m_size(file: &ClassFile<'_>, m: &Method) -> u64 {
    file.methods.get(m.index as usize).map_or(0, |m| m.size)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Entries that share their data, or are too large for a class, aren't
    /// inflated.
    #[test]
    fn what_is_not_read_of_a_jar() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/java/mr.jar");
        let data = std::fs::read(root).unwrap();
        let jar = Jar::parse(&data).unwrap();
        let mut entries = jar.archive().entries().to_vec();
        let length = data.len() as u64;
        assert!(not_read(&entries, length).iter().all(Option::is_none));
        let shared = entries[1];
        let packed = shared.compressed_size.max(1);
        let many = usize::try_from(length / packed).unwrap() + 1;
        entries.resize(entries.len() + many, shared);
        let why = not_read(&entries, length);
        assert!(why[0].is_none() && why[why.len() - 1].unwrap().contains("hold more"));
        entries.truncate(1);
        entries[0].uncompressed_size = LARGEST_CLASS + 1;
        assert!(not_read(&entries, length)[0].unwrap().contains("too large"));
    }
}
