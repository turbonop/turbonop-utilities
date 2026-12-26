//! A file of Java's or Android's bytecode (a class file, a DEX file, a JAR,
//! an APK, and the like) as debug information: its classes are its compilands, their packages its
//! libraries, its methods its functions, and its line number tables (or
//! debug information items) its source lines.
//!
//! The file says all of this itself, so it is its own debug information. An
//! address is an offset into it (see [`turbonop_image::BytecodeFile`]).
//! Every byte is a [`Part`]'s, once: a class's, a method's, a field's, or
//! that of something no class owns (a DEX file's tables, a JAR's directory
//! and resources).
//!
//! A JAR's classes are most often compressed, each as a whole: what one of
//! its methods takes in the JAR isn't recorded, nor is it a fact. A class's
//! compressed size is shared out over its parts by their sizes in the class
//! file: an apportionment, not a measurement, but one whose sums are what
//! the classes take. So too with a DEX file compressed in an APK, or an
//! archive in another: there the classes' sizes are shares
//! ([`BytecodeInfo::shares`] says which are).
//!
//! An archive's archives (a web application's JARs, an AAR's `classes.jar`)
//! are read as it is: their classes are its classes, and their other files
//! its files, each named by its path in the one that it is in.
//!
//! A source file is named as its class's package's directory and the name
//! the class records (`java/util/Map.java`): only the name is recorded, and
//! many packages have a file of one name.

mod archive;
mod class;
mod contents;
mod dex;
mod dex_users;
mod overrides;
mod passed;
mod runtime_image;
mod units;

pub use contents::{
    ASSETS_GROUP, Class, Contents, DEX_GROUP, Field, META_INF_GROUP, Method, NATIVE_GROUP,
    NativeLibrary, Other, Owner, Part, RESOURCES_GROUP, RUNTIME_IMAGE_GROUP, ZIP_GROUP,
};

pub use overrides::Override;
pub use passed::{Callee, Passed, Wanted};

use std::sync::OnceLock;

use turbonop_core::{Error, ErrorKind, Result};
use turbonop_dex::Dex;
use turbonop_hash::Map as HashMap;
use turbonop_image::BytecodeKind;
use turbonop_java::ClassFile;
use turbonop_java::runtime_image::Header;
use turbonop_zip::Archive;

use crate::{
    Compiland, Contribution, Frame, FunctionVariables, LineSpan, Place, Recorded, SourceLines,
    Symbol, SymbolKind, VarRange, Variable,
};
use units::Found;

/// The library of classes in no package.
pub const DEFAULT_PACKAGE: &str = "[default package]";

fn index(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

/// `1 slot`, `2 slots`.
fn counted(n: u32, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// A type's descriptor as Java writes the type.
fn java_type(descriptor: &str) -> String {
    turbonop_dex::names::descriptor_to_java(descriptor)
}

/// `a.b.C.name(int, long)`.
fn method_name(class: &str, name: &str, descriptor: &str) -> String {
    let params = turbonop_dex::names::split_method_descriptor(descriptor).map_or_else(
        || descriptor.to_string(),
        |(params, _)| {
            let params: Vec<String> = params.into_iter().map(java_type).collect();
            format!("({})", params.join(", "))
        },
    );
    format!("{class}.{name}{params}")
}

/// The source file `file` of a class of `package`, as a path.
fn source_path(internal: &str, file: &str) -> String {
    match internal.rsplit_once('/') {
        Some((package, _)) if !file.contains(['/', '\\']) => format!("{package}/{file}"),
        _ => file.to_string(),
    }
}

fn package_of(internal: &str) -> String {
    internal
        .rsplit_once('/')
        .map_or_else(|| DEFAULT_PACKAGE.to_string(), |(p, _)| p.replace('/', "."))
}

/// How control goes on from an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Control {
    /// To the next.
    Next,
    /// To the next, after a call.
    Call,
    /// To its target.
    Jump,
    /// To its target, or the next.
    Branch,
    /// To one of its targets: the next too, if `falls` (Dalvik's switches
    /// fall through when no case is met; Java's have a default).
    Switch {
        /// Whether to the next too.
        falls: bool,
    },
    /// Out of the method.
    Return,
    /// To a handler, if one takes what is thrown.
    Throw,
    /// Nowhere: it is a table that instructions read (Dalvik's switches'
    /// and arrays' data, which are among them).
    Data,
}

/// An instruction of a method.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    /// Its offset in the method's instructions, in bytes.
    pub offset: u32,
    /// Its size.
    pub size: u32,
    /// Its mnemonic and operands, but for where it goes.
    pub text: String,
    /// How control goes on.
    pub control: Control,
    /// Where it goes: offsets as `offset` is. A switch's, its default
    /// first if it has one.
    pub targets: Vec<u32>,
    /// A switch's keys, one for each target but the default.
    pub keys: Vec<i32>,
}

/// What a method's instructions refer to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reference {
    /// The instruction's address.
    pub from: u64,
    /// The method's or field's.
    pub to: u64,
    /// Whether it calls it (else it reads or writes the field, or makes a
    /// reference to the method).
    pub call: bool,
}

/// What a method or field is found by: its class, name, and descriptor.
struct Named<'s> {
    class: &'s str,
    name: &'s str,
    descriptor: &'s str,
}

/// A method's code.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Body {
    /// Its instructions' bytes, as the class file or DEX file has them (not
    /// compressed).
    pub bytes: Vec<u8>,
    /// Its instructions, up to one that doesn't decode.
    pub instructions: Vec<Instruction>,
    /// Its exception handlers, in the order they are tried.
    pub handlers: Vec<Handler>,
    /// Its source lines: where each starts, its size, and the line; in its
    /// class's source file, or the one named.
    pub lines: Vec<Line>,
    /// What there is to say of its frame: its registers, or stack.
    pub frame: String,
    /// Its instructions' offset in the file, or in the class file (which
    /// of a JAR's is most often compressed there).
    pub start: u64,
    /// Its parameters and locals.
    pub locals: Vec<Local>,
}

/// What takes the exceptions thrown in a run of a method's code (offsets in
/// its instructions, in bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handler {
    /// Where the run starts.
    pub start: u32,
    /// The offset past it.
    pub end: u32,
    /// Where the handler starts.
    pub handler: u32,
    /// The class it takes, as Java writes it; none, if any.
    pub catches: Option<String>,
}

/// A run of a method's code and its line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// Its offset in the instructions, in bytes.
    pub offset: u32,
    /// Its size.
    pub size: u32,
    /// Its line.
    pub line: u32,
    /// Its source file, if not its class's.
    pub file: Option<String>,
}

/// A parameter or local variable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Local {
    /// Its name.
    pub name: String,
    /// Its type, as Java writes it.
    pub type_name: String,
    /// Its register, or its slot.
    pub slot: u32,
    /// Whether it is a parameter.
    pub param: bool,
    /// Where it lives: offsets in the instructions, in bytes.
    pub start: u32,
    /// The offset past it.
    pub end: u32,
}

/// Where an offset in a method's instructions is in the file.
type At<'a> = dyn Fn(&Method, u32) -> u64 + Sync + 'a;

/// Which sizes in a file are shares of compressed sizes, by the sizes of
/// what was compressed, not what is recorded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Shares {
    /// None: nothing with classes in it is compressed.
    #[default]
    None,
    /// Methods' and fields': class files are compressed, each as a whole.
    Members,
    /// Classes' too: some are in a DEX file or an archive that is
    /// compressed as a whole.
    Classes,
}

/// Whose the constants of a class file are, and the strings, ids, and lists
/// of types of a DEX file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Charge {
    /// The class's, and the DEX file's tables': where they are.
    #[default]
    ToTables,
    /// The field's or method's that alone uses each, or the class's of which
    /// several do; in a DEX file, the table's still if several classes do.
    /// (What uses one is what names it, and what uses what names it.)
    ToUsers,
}

/// A file of bytecode, as debug information.
pub struct BytecodeInfo<'data> {
    data: &'data [u8],
    kind: BytecodeKind,
    charge: Charge,
    found: OnceLock<Found>,
    /// Each class by its name in the file.
    by_name: OnceLock<HashMap<String, Vec<u32>>>,
    /// Each method and field of each class by its name and descriptor.
    members: OnceLock<HashMap<(u32, String), Member>>,
}

#[derive(Clone, Copy)]
enum Member {
    Method(u32),
    Field(u32),
}

impl<'data> BytecodeInfo<'data> {
    /// Reads `data`, if it is a file of bytecode.
    ///
    /// # Errors
    ///
    /// If it isn't, or is damaged.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        let kind = BytecodeKind::of(data).ok_or(Error::new(
            ErrorKind::BadMagic,
            0,
            "a file of Java's or Android's bytecode",
        ))?;
        match kind {
            BytecodeKind::Dex => _ = Dex::parse_all(data)?,
            BytecodeKind::Class => _ = ClassFile::parse(data)?,
            BytecodeKind::RuntimeImage => _ = Header::parse(data)?,
            _ => _ = Archive::parse(data)?,
        }
        Ok(Self {
            data,
            kind,
            charge: Charge::default(),
            found: OnceLock::new(),
            by_name: OnceLock::new(),
            members: OnceLock::new(),
        })
    }

    /// This file, whose constants, strings, and ids are to be `charge`d
    /// so.
    #[must_use]
    pub fn charging(self, charge: Charge) -> Self {
        Self {
            charge,
            found: OnceLock::new(),
            by_name: OnceLock::new(),
            members: OnceLock::new(),
            ..self
        }
    }

    /// Which kind of file it is.
    pub fn kind(&self) -> BytecodeKind {
        self.kind
    }

    /// What it holds.
    pub fn contents(&self) -> &Contents {
        &self.found().contents
    }

    fn found(&self) -> &Found {
        if let Some(known) = self.found.get() {
            return known;
        }
        // (Read on every core, so not within the lock: a thread that waits
        // for its part may take up another task, which may ask for this.)
        let mut found = match self.kind {
            // (It was read once already.)
            BytecodeKind::Dex => dex::found(self.data, self.charge).unwrap_or_default(),
            BytecodeKind::Class => class::found(self.data, self.charge),
            BytecodeKind::RuntimeImage => runtime_image::found(self.data, self.charge),
            _ => archive::found(self.data, self.charge),
        };
        found.contents.order();
        found.contents.tell_apart();
        self.found.get_or_init(|| found)
    }

    /// Which of its sizes are shares of compressed ones.
    pub fn shares(&self) -> Shares {
        let found = self.found();
        if found.shares_classes {
            Shares::Classes
        } else if found.units.iter().any(|u| u.packed != u.whole) {
            Shares::Members
        } else {
            Shares::None
        }
    }

    /// An instruction's `text` (of `method`) without the number of what it
    /// names, which is only its place in a DEX file's table.
    pub fn unnumbered<'t>(&self, method: &Method, text: &'t str) -> &'t str {
        if !self.is_of_dex(method) {
            return text;
        }
        text.rsplit_once(" // ").map_or(text, |(text, _)| text)
    }

    /// Whether `method` is of a DEX file, not a class file.
    pub fn is_of_dex(&self, method: &Method) -> bool {
        let unit = self.found().units.get(method.unit as usize);
        unit.is_some_and(|u| u.dex.is_some())
    }

    /// What `f` makes of the class file or DEX file `unit`, unpacked if it
    /// is compressed: of its bytes, and its place in them if it is a DEX
    /// file.
    fn of_unit<T>(&self, unit: u32, f: impl FnOnce(&[u8], Option<usize>) -> T) -> Option<T> {
        let (data, unit) = self.found().data(self.data, unit)?;
        Some(f(&data, unit.dex))
    }

    /// `method`'s code, if it has any that reads.
    pub fn body(&self, method: &Method) -> Option<Body> {
        if !method.has_code {
            return None;
        }
        self.of_unit(method.unit, |data, dex| match dex {
            Some(at) => dex::body(&Dex::parse_at(data, at).ok()?, method),
            None => class::body(&ClassFile::parse(data).ok()?, method),
        })?
    }

    /// What `f` makes of each method that has code, and its code, in the
    /// order of [`Contents::methods`]: each class file is read once, on
    /// every core.
    pub fn each_body<T: Send>(&self, f: impl Fn(&Method, Body) -> T + Sync) -> Vec<T> {
        /// The most methods of a class file or a DEX file that are one
        /// core's work.
        const TOGETHER: usize = 256;
        let methods = &self.contents().methods;
        // (A class's methods are side by side.)
        let of_one = methods
            .chunk_by(|a, b| a.unit == b.unit)
            .flat_map(|c| c.chunks(TOGETHER));
        let of_one: Vec<&[Method]> = of_one.collect();
        let found = turbonop_par::map_balanced(&of_one, 4, |methods| {
            let unit = methods.first().map_or(0, |m| m.unit);
            let of = |data: &[u8], dex: Option<usize>| -> Vec<T> {
                let with_code = methods.iter().filter(|m| m.has_code);
                match dex {
                    Some(at) => Dex::parse_at(data, at).map_or_else(
                        |_| Vec::new(),
                        |dex| {
                            with_code
                                .filter_map(|m| Some(f(m, dex::body(&dex, m)?)))
                                .collect()
                        },
                    ),
                    None => ClassFile::parse(data).map_or_else(
                        |_| Vec::new(),
                        |file| {
                            with_code
                                .filter_map(|m| Some(f(m, class::body(&file, m)?)))
                                .collect()
                        },
                    ),
                }
            };
            self.of_unit(unit, of).unwrap_or_default()
        });
        found.into_iter().flatten().collect()
    }

    /// The method whose code `addr` is in.
    pub fn method_at(&self, addr: u64) -> Option<&Method> {
        let all = &self.contents().methods;
        let mut i = all.partition_point(|m| m.addr <= addr);
        // (Those of no size, of a tiny class compressed well, are skipped.)
        while i > 0 {
            let m = &all[i - 1];
            if m.has_code && addr - m.addr < m.size {
                return Some(m);
            }
            if m.size > 0 {
                return None;
            }
            i -= 1;
        }
        None
    }

    /// What each method's instructions refer to of the file's own methods
    /// and fields, by address: the one named, or the superclass's or
    /// interface's it is inherited from (a call of a virtual one may be of
    /// one that overrides it: see [`Self::overrides`]).
    pub fn references(&self) -> Vec<Reference> {
        let resolve = |from: &Method, named: &Named<'_>| self.resolve(from.class, named);
        let address = |m: &Method, offset: u32| self.code_address(m, offset);
        let mut found = self.each_unit(|data, dex, methods| match dex {
            Some(at) => Dex::parse_at(data, at).map_or_else(
                |_| Vec::new(),
                |dex| {
                    let of = |m: &(u32, &Method)| dex::references(&dex, m.1, &address, &resolve);
                    methods.iter().flat_map(of).collect()
                },
            ),
            None => class::references(data, methods.iter().map(|m| m.1), &address, &resolve),
        });
        found.sort_by_key(|r| (r.from, r.to));
        found
    }

    /// What `f` finds in each class file or DEX file, on every core: of its
    /// bytes, its place in them if it is a DEX file, and its methods that
    /// have code (some of them at a time, if it has many), each with its
    /// index.
    fn each_unit<T: Send>(
        &self,
        f: impl Fn(&[u8], Option<usize>, &[(u32, &Method)]) -> Vec<T> + Sync,
    ) -> Vec<T> {
        /// The most methods of a class file or a DEX file that are one
        /// core's work.
        const TOGETHER: usize = 256;
        // (By class file: each is read once.)
        let mut by_unit: Vec<Vec<(u32, &Method)>> = vec![Vec::new(); self.found().units.len()];
        for (i, m) in self.contents().methods.iter().enumerate() {
            if m.has_code
                && let Some(of) = by_unit.get_mut(m.unit as usize)
            {
                of.push((index(i), m));
            }
        }
        let of_one: Vec<&[(u32, &Method)]> =
            by_unit.iter().flat_map(|l| l.chunks(TOGETHER)).collect();
        let found = turbonop_par::map_balanced(&of_one, 4, |methods| {
            let unit = methods.first().map_or(0, |m| m.1.unit);
            self.of_unit(unit, |data, dex| f(data, dex, methods))
                .unwrap_or_default()
        });
        found.into_iter().flatten().collect()
    }

    /// The methods of the file that `method`'s instructions call: each by the
    /// instruction's offset in the code, in bytes, and as
    /// [`BytecodeInfo::references`] says which.
    pub fn calls(&self, method: &Method) -> Vec<(u32, &Method)> {
        let methods = &self.contents().methods;
        let resolve = |from: &Method, named: &Named<'_>| match self.member(from.class, named)? {
            Member::Method(m) => Some(u64::from(m)),
            Member::Field(_) => None,
        };
        let offset = |_: &Method, offset: u32| u64::from(offset);
        let of = |data: &[u8], dex: Option<usize>| match dex {
            Some(at) => Dex::parse_at(data, at).map_or_else(
                |_| Vec::new(),
                |dex| dex::references(&dex, method, &offset, &resolve),
            ),
            None => class::references(data, [method], &offset, &resolve),
        };
        let found = self.of_unit(method.unit, of).unwrap_or_default();
        let calls = found.into_iter().filter(|r| r.call).filter_map(|r| {
            let to = methods.get(usize::try_from(r.to).ok()?)?;
            Some((u32::try_from(r.from).ok()?, to))
        });
        calls.collect()
    }

    /// Where what `named` names is, for the class `from`.
    fn resolve(&self, from: u32, named: &Named<'_>) -> Option<u64> {
        let contents = self.contents();
        Some(match self.member(from, named)? {
            Member::Method(m) => contents.methods[m as usize].addr,
            Member::Field(f) => contents.fields[f as usize].addr,
        })
    }

    /// What `named` names, for the class `from`: declared there, or
    /// inherited (its superclasses' first, then its interfaces').
    fn member(&self, from: u32, named: &Named<'_>) -> Option<Member> {
        /// How many classes are looked in at most (a hostile file's have no
        /// end).
        const MOST: usize = 256;
        let contents = self.contents();
        let key = format!("{}{}", named.name, separated(named.descriptor));
        let from = contents.classes.get(from as usize)?;
        let mut queue = vec![named.class.to_string()];
        let mut at = 0;
        while at < queue.len().min(MOST) {
            if let Some(c) = self.class_named(&queue[at], from) {
                if let Some(m) = self.members().get(&(c, key.clone())) {
                    return Some(*m);
                }
                for s in &contents.classes[c as usize].supers {
                    if !queue.contains(s) {
                        queue.push(s.clone());
                    }
                }
            }
            at += 1;
        }
        None
    }

    /// The class `internal` names to `from`: in its own release of a
    /// multi-release JAR, else the base's; and in the DEX file or archive
    /// that it is in, else the first.
    fn class_named(&self, internal: &str, from: &Class) -> Option<u32> {
        let classes = &self.contents().classes;
        let by_name = self.by_name.get_or_init(|| {
            let mut all: HashMap<String, Vec<u32>> = HashMap::default();
            for (i, c) in classes.iter().enumerate() {
                all.entry(c.internal.clone()).or_default().push(index(i));
            }
            all
        });
        let all = by_name.get(internal)?;
        all.iter().copied().min_by_key(|&c| {
            let c = &classes[c as usize];
            let release = match c.release {
                r if r == from.release => 0,
                None => 1,
                Some(_) => 2,
            };
            (c.origin != from.origin, release)
        })
    }

    fn members(&self) -> &HashMap<(u32, String), Member> {
        self.members.get_or_init(|| {
            let contents = self.contents();
            let mut all = HashMap::default();
            for (i, m) in contents.methods.iter().enumerate() {
                let key = format!("{}{}", m.simple, m.descriptor);
                all.entry((m.class, key))
                    .or_insert(Member::Method(index(i)));
            }
            for (i, f) in contents.fields.iter().enumerate() {
                let key = format!("{}:{}", f.simple, f.descriptor);
                all.entry((f.class, key)).or_insert(Member::Field(index(i)));
            }
            all
        })
    }

    pub(crate) fn recorded(&self) -> Recorded {
        Recorded {
            functions: true,
            lines: true,
            types: false,
            overriding: false,
        }
    }

    /// Its classes, then what is no class's.
    pub(crate) fn compilands(&self) -> Vec<Compiland> {
        let contents = self.contents();
        let classes = contents.classes.iter().map(|c| Compiland {
            name: c.name.clone(),
            library: c.package.clone(),
        });
        let others = contents.others.iter().map(|o| Compiland {
            name: o.name.clone(),
            library: o.group.into(),
        });
        classes.chain(others).collect()
    }

    /// The compiland `owner` is of.
    pub fn compiland(&self, owner: Owner) -> Option<u32> {
        let contents = self.contents();
        match owner {
            Owner::Other(o) => Some(index(contents.classes.len()).saturating_add(o)),
            of => contents.class_of(of),
        }
    }

    /// Every byte, by whose it is.
    pub(crate) fn contributions(&self) -> Vec<Contribution> {
        self.contents()
            .parts
            .iter()
            .filter_map(|p| {
                Some(Contribution {
                    addr: p.addr,
                    size: p.size,
                    compiland: self.compiland(p.owner)?,
                    characteristics: 0,
                })
            })
            .collect()
    }

    /// Its methods with code, and its fields.
    pub(crate) fn symbols(&self) -> Vec<Symbol> {
        let contents = self.contents();
        let symbol = |kind, addr, size, name: &str, class| Symbol {
            kind,
            addr,
            size: Some(size),
            name: name.to_string(),
            compiland: Some(class),
            global: true,
            thread_local: false,
            parent: None,
            function: None,
            type_index: 0,
            flags: 0,
        };
        let methods = contents.methods.iter().filter(|m| m.has_code);
        let mut out: Vec<Symbol> = methods
            .map(|m| symbol(SymbolKind::Function, m.addr, m.size, &m.name, m.class))
            .chain(
                contents
                    .fields
                    .iter()
                    .map(|f| symbol(SymbolKind::Data, f.addr, f.size, &f.name, f.class)),
            )
            .collect();
        out.sort_by(|a, b| (a.addr, a.kind, &a.name).cmp(&(b.addr, b.kind, &b.name)));
        out
    }

    /// Where `offset` of `method`'s instructions is in the file (as near as
    /// an apportioned one is, but within the method).
    pub fn code_address(&self, method: &Method, offset: u32) -> u64 {
        let unit = self.found().units.get(method.unit as usize);
        let (packed, whole) = unit.map_or((1, 1), |u| (u.packed, u.whole));
        let at = share(u64::from(offset), packed, whole);
        let at = method.code.saturating_add(at);
        // (Where it ends may be where the method does.)
        let is_end = offset >= method.code_size;
        let last = method.size.saturating_sub(u64::from(!is_end));
        at.clamp(method.addr, method.addr.saturating_add(last))
    }

    pub(crate) fn source_lines(&self) -> SourceLines {
        let contents = self.contents();
        let per = self.each_body(|m, body| {
            let source = contents.classes[m.class as usize].source.clone();
            body.lines
                .into_iter()
                .filter_map(|l| {
                    let start = self.code_address(m, l.offset);
                    let end = self.code_address(m, l.offset.saturating_add(l.size));
                    let file = l.file.or_else(|| source.clone())?;
                    (end > start).then_some((start, end - start, file, l.line, m.class))
                })
                .collect::<Vec<_>>()
        });
        let mut files: Vec<String> = Vec::new();
        let mut known: HashMap<String, u32> = HashMap::default();
        let mut spans = Vec::new();
        for (addr, size, file, line, compiland) in per.into_iter().flatten() {
            let file = *known.entry(file).or_insert_with_key(|f| {
                files.push(f.clone());
                index(files.len() - 1)
            });
            spans.push(LineSpan {
                addr,
                size,
                file,
                line,
                compiland,
            });
        }
        spans.sort_by_key(|s| s.addr);
        SourceLines {
            files,
            spans,
            shared: Vec::new(),
            openings: Vec::new(),
        }
    }

    pub(crate) fn frames(&self, addr: u64) -> Vec<Frame> {
        let Some(method) = self.method_at(addr) else {
            return Vec::new();
        };
        let line = self.body(method).and_then(|b| {
            b.lines.into_iter().rfind(|l| {
                let start = self.code_address(method, l.offset);
                start <= addr && addr < self.code_address(method, l.offset + l.size)
            })
        });
        let source = &self.contents().classes[method.class as usize].source;
        let place = line.and_then(|l| Some((l.file.or_else(|| source.clone())?, l.line)));
        let (file, line) = place.unzip();
        vec![Frame {
            function: method.name.clone(),
            decorated: false,
            start: Some(method.addr),
            file,
            line: line.unwrap_or(0),
            inlined: false,
        }]
    }

    /// The parameters and locals of the method at `addr`, where its debug
    /// information says: each in its register or slot.
    pub(crate) fn variables(&self, addr: u64) -> Option<FunctionVariables> {
        let m = self.method_at(addr).filter(|m| m.addr == addr)?;
        let variables = self.body(m)?.locals.into_iter().map(|l| Variable {
            name: l.name,
            type_index: 0,
            type_name: Some(l.type_name),
            param: l.param,
            inlined: false,
            ranges: vec![VarRange {
                start: self.code_address(m, l.start),
                end: self.code_address(m, l.end),
                gaps: Vec::new(),
                place: Place::Slot {
                    slot: l.slot,
                    param: l.param,
                },
            }],
        });
        Some(FunctionVariables {
            start: m.addr,
            end: m.addr + m.size,
            variables: variables.collect(),
            ..FunctionVariables::default()
        })
    }
}

/// A field's descriptor is told from its name by a colon (a method's starts
/// with a parenthesis).
fn separated(descriptor: &str) -> String {
    if descriptor.starts_with('(') {
        descriptor.to_string()
    } else {
        format!(":{descriptor}")
    }
}

/// What `at` of `whole` bytes comes to of `packed`.
fn share(at: u64, packed: u64, whole: u64) -> u64 {
    if packed == whole || whole == 0 {
        return at;
    }
    let share = u128::from(at) * u128::from(packed) / u128::from(whole);
    u64::try_from(share).unwrap_or(packed)
}
