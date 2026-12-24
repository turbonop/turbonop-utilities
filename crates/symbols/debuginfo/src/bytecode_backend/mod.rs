//! A file of Java's or Android's bytecode (a class file, a JAR, a DEX file)
//! as debug information: its classes are its compilands, their packages its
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
//! file ([`BytecodeInfo::is_apportioned`] says whether any was): an
//! apportionment, not a measurement, but one whose sums are what the
//! classes take.
//!
//! A source file is named as its class's package's directory and the name
//! the class records (`java/util/Map.java`): only the name is recorded, and
//! many packages have a file of one name.

mod class;
mod dex;

use std::sync::OnceLock;

use turbonop_core::{Error, ErrorKind, Result};
use turbonop_dex::Dex;
use turbonop_hash::Map as HashMap;
use turbonop_image::BytecodeKind;
use turbonop_java::{ClassFile, Jar};

use crate::{
    Compiland, Contribution, Frame, FunctionVariables, LineSpan, Place, Recorded, SourceLines,
    Symbol, SymbolKind, VarRange, Variable,
};

/// The library of classes in no package.
pub const DEFAULT_PACKAGE: &str = "[default package]";

/// A class (or interface, enumeration, annotation type, module) defined.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Class {
    /// Its name as Java writes it: `java.util.Map$Entry` (with the release
    /// it is for, if it is one of several in a multi-release JAR:
    /// `a.B [release 17]`).
    pub name: String,
    /// Its name in the file: `java/util/Map$Entry`.
    pub internal: String,
    /// Its package, or [`DEFAULT_PACKAGE`].
    pub package: String,
    /// Its source file, if it is recorded.
    pub source: Option<String>,
    /// Its access flags.
    pub access: u32,
    /// Its superclass and then its interfaces, as `internal`.
    pub supers: Vec<String>,
    /// Which DEX file of a container, or which class file of a JAR, it is
    /// in.
    unit: u32,
    /// The release it is for, in a multi-release JAR.
    pub release: Option<u32>,
}

/// A method a class declares.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Method {
    /// `a.b.C.name(int, java.lang.String[])`; with its result's type
    /// (`: int`) if the class has another that differs only in that.
    pub name: String,
    /// Its name alone, and its descriptor.
    pub simple: String,
    /// `(I[Ljava/lang/String;)V`.
    pub descriptor: String,
    /// Its class.
    pub class: u32,
    /// Its access flags.
    pub access: u32,
    /// Where it is: its code item in a DEX file; its `method_info`, with all
    /// its attributes, in a class file. Without code, where it is declared.
    pub addr: u64,
    /// The size of that.
    pub size: u64,
    /// Whether it has code (it is neither abstract nor native).
    pub has_code: bool,
    /// Its instructions' address (in a compressed class of a JAR, as near
    /// as an apportioned one is), and their size, not compressed.
    pub code: u64,
    /// See `code`.
    pub code_size: u32,
    unit: u32,
    /// Its index: a DEX method reference's; in a class file, among its
    /// methods.
    index: u32,
    /// Where its code item is (a DEX file's).
    code_off: u32,
}

/// A field a class declares.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Field {
    /// `a.b.C.name`.
    pub name: String,
    /// Its name alone.
    pub simple: String,
    /// Its type's descriptor.
    pub descriptor: String,
    /// Its class.
    pub class: u32,
    /// Its access flags.
    pub access: u32,
    /// Where it is declared: its entry in the class's data (a DEX file's),
    /// or its `field_info`, with its attributes.
    pub addr: u64,
    /// The size of that.
    pub size: u64,
}

/// Whose a part of the file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Owner {
    /// A class's (an index into [`Contents::classes`]).
    Class(u32),
    /// A method's: its code.
    Code(u32),
    /// A method's, besides its code: its declaration, its debug
    /// information.
    Method(u32),
    /// A field's.
    Field(u32),
    /// No class's (an index into [`Contents::others`]).
    Other(u32),
}

/// A run of the file's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    /// Where it is.
    pub addr: u64,
    /// Its size.
    pub size: u64,
    /// Whose it is.
    pub owner: Owner,
    /// Whether it is what a ZIP archive spends on the entry its owner is (or
    /// is in), and not the entry's data: its headers, its name.
    pub is_zip: bool,
}

/// Something in the file that is no class's.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Other {
    /// Its name: a resource's path, a table's.
    pub name: String,
    /// What it is one of: `[DEX]`, `[resources]`, `[META-INF]`, `[ZIP]`.
    pub group: &'static str,
}

/// What no class of a DEX file owns.
pub const DEX_GROUP: &str = "[DEX]";
/// A JAR's files that are neither classes nor in `META-INF`.
pub const RESOURCES_GROUP: &str = "[resources]";
/// A JAR's `META-INF`: its manifest, signatures, services.
pub const META_INF_GROUP: &str = "[META-INF]";
/// The archive's own: its directory's end, its directories' entries.
pub const ZIP_GROUP: &str = "[ZIP]";

/// What a file of bytecode holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Contents {
    /// Its classes, in the file's order.
    pub classes: Vec<Class>,
    /// Their methods, by address.
    pub methods: Vec<Method>,
    /// Their fields, by address.
    pub fields: Vec<Field>,
    /// What is no class's.
    pub others: Vec<Other>,
    /// Every byte of the file, by address, each once.
    pub parts: Vec<Part>,
    /// What couldn't be read, and why.
    pub unread: Vec<String>,
}

impl Contents {
    fn other(&mut self, group: &'static str, name: &str) -> Owner {
        // (What repeats, a table's padding, was most often just added.)
        let last = self.others.len().saturating_sub(64);
        let found = self.others[last..]
            .iter()
            .position(|o| o.group == group && o.name == name)
            .map(|i| last + i);
        let i = found.unwrap_or_else(|| {
            self.others.push(Other {
                name: name.to_string(),
                group,
            });
            self.others.len() - 1
        });
        Owner::Other(index(i))
    }

    fn part(&mut self, addr: u64, size: u64, owner: Owner) {
        if size > 0 {
            self.parts.push(Part {
                addr,
                size,
                owner,
                is_zip: false,
            });
        }
    }

    /// Methods of a class that differ only in what they return (a bridge
    /// and what it is for) are named with it.
    fn tell_apart(&mut self) {
        let mut count: HashMap<String, u32> = HashMap::default();
        for m in &self.methods {
            *count.entry(m.name.clone()).or_default() += 1;
        }
        for m in &mut self.methods {
            if count.get(&m.name).is_some_and(|&n| n > 1)
                && let Some((_, result)) = m.descriptor.rsplit_once(')')
            {
                m.name = format!("{}: {}", m.name, java_type(result));
            }
        }
    }

    /// Orders everything by address, each byte its first part's (of a
    /// damaged file's that overlap), and what no part has `rest`'s.
    fn settle(&mut self, len: u64, rest: impl Fn(u64, u64) -> Vec<(u64, u64, Other)>) {
        let sort = |parts: &mut Vec<Part>| {
            parts.sort_by_key(|p| (p.addr, std::cmp::Reverse(p.size)));
        };
        sort(&mut self.parts);
        let mut kept: Vec<Part> = Vec::with_capacity(self.parts.len());
        let mut gaps = Vec::new();
        let mut at = 0u64;
        for mut p in std::mem::take(&mut self.parts) {
            let end = p.addr.saturating_add(p.size).min(len);
            p.addr = p.addr.max(at);
            if p.addr >= end {
                continue;
            }
            p.size = end - p.addr;
            if p.addr > at {
                gaps.push((at, p.addr));
            }
            at = end;
            kept.push(p);
        }
        if at < len {
            gaps.push((at, len));
        }
        for (start, end) in gaps {
            for (from, to, other) in rest(start, end) {
                let owner = self.other(other.group, &other.name);
                kept.push(Part {
                    addr: from,
                    size: to.saturating_sub(from),
                    owner,
                    is_zip: other.group == ZIP_GROUP,
                });
            }
        }
        sort(&mut kept);
        self.parts = kept;
    }

    /// Orders the methods and fields by address, and says so to the parts.
    fn order(&mut self) {
        fn by<T>(list: &mut Vec<T>, key: impl Fn(&T) -> u64) -> Vec<u32> {
            let mut order: Vec<usize> = (0..list.len()).collect();
            order.sort_by_key(|&i| key(&list[i]));
            let mut place = vec![0; list.len()];
            for (to, &from) in order.iter().enumerate() {
                place[from] = index(to);
            }
            let mut old: Vec<Option<T>> = std::mem::take(list).into_iter().map(Some).collect();
            *list = order.iter().filter_map(|&i| old[i].take()).collect();
            place
        }
        let methods = by(&mut self.methods, |m| m.addr);
        let fields = by(&mut self.fields, |f| f.addr);
        for p in &mut self.parts {
            match &mut p.owner {
                Owner::Code(m) | Owner::Method(m) => *m = methods[*m as usize],
                Owner::Field(f) => *f = fields[*f as usize],
                Owner::Class(_) | Owner::Other(_) => {}
            }
        }
    }

    /// The class `owner` is of, if it is one's.
    pub fn class_of(&self, owner: Owner) -> Option<u32> {
        match owner {
            Owner::Class(c) => Some(c),
            Owner::Code(m) | Owner::Method(m) => Some(self.methods.get(m as usize)?.class),
            Owner::Field(f) => Some(self.fields.get(f as usize)?.class),
            Owner::Other(_) => None,
        }
    }
}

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

enum Source<'data> {
    Dex(Vec<Dex<'data>>),
    Class(&'data [u8]),
    Jar(Box<Jar<'data>>),
}

/// A file of bytecode, as debug information.
pub struct BytecodeInfo<'data> {
    data: &'data [u8],
    kind: BytecodeKind,
    source: Source<'data>,
    contents: OnceLock<Contents>,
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
        let source = match kind {
            BytecodeKind::Dex => Source::Dex(Dex::parse_all(data)?),
            BytecodeKind::Class => {
                ClassFile::parse(data)?;
                Source::Class(data)
            }
            BytecodeKind::Jar => Source::Jar(Box::new(Jar::parse(data)?)),
        };
        Ok(Self {
            data,
            kind,
            source,
            contents: OnceLock::new(),
            by_name: OnceLock::new(),
            members: OnceLock::new(),
        })
    }

    /// Which kind of file it is.
    pub fn kind(&self) -> BytecodeKind {
        self.kind
    }

    /// What it holds.
    pub fn contents(&self) -> &Contents {
        if let Some(known) = self.contents.get() {
            return known;
        }
        // (Read on every core, so not within the lock: a thread that waits
        // for its part may take up another task, which may ask for this.)
        let read = match &self.source {
            Source::Dex(all) => dex::contents(all, self.data),
            Source::Class(data) => class::contents_of_class(data),
            Source::Jar(jar) => class::contents_of_jar(jar),
        };
        self.contents.get_or_init(|| read)
    }

    /// Whether the sizes of its methods and fields are shares of their
    /// classes' compressed sizes, not what is recorded.
    pub fn is_apportioned(&self) -> bool {
        match &self.source {
            Source::Jar(jar) => jar
                .classes()
                .iter()
                .any(|c| c.compressed_size != c.uncompressed_size),
            Source::Dex(_) | Source::Class(_) => false,
        }
    }

    /// An instruction's `text` without the number of what it names, which
    /// is only its place in a DEX file's table.
    pub fn unnumbered<'t>(&self, text: &'t str) -> &'t str {
        if self.kind() != BytecodeKind::Dex {
            return text;
        }
        text.rsplit_once(" // ").map_or(text, |(text, _)| text)
    }

    /// `method`'s code, if it has any that reads.
    pub fn body(&self, method: &Method) -> Option<Body> {
        if !method.has_code {
            return None;
        }
        match &self.source {
            Source::Dex(all) => dex::body(all.get(method.unit as usize)?, method),
            Source::Class(data) => class::body(&ClassFile::parse(data).ok()?, method),
            Source::Jar(jar) => {
                let entry = jar.archive().entries().get(method.unit as usize)?;
                let data = jar.archive().read(entry).ok()?;
                class::body(&ClassFile::parse(&data).ok()?, method)
            }
        }
    }

    /// What `f` makes of each method that has code, and its code, in the
    /// order of [`Contents::methods`]: each class file is read once, on
    /// every core.
    pub fn each_body<T: Send>(&self, f: impl Fn(&Method, Body) -> T + Sync) -> Vec<T> {
        /// The most methods of a class that are one core's work.
        const TOGETHER: usize = 256;
        let methods = &self.contents().methods;
        // (A class's methods are side by side.)
        let of_one = methods
            .chunk_by(|a, b| a.unit == b.unit)
            .flat_map(|c| c.chunks(TOGETHER));
        let of_one: Vec<&[Method]> = of_one.collect();
        let of_class = |data: &[u8], methods: &[Method]| -> Vec<T> {
            let Ok(file) = ClassFile::parse(data) else {
                return Vec::new();
            };
            let with_code = methods.iter().filter(|m| m.has_code);
            with_code
                .filter_map(|m| Some(f(m, class::body(&file, m)?)))
                .collect()
        };
        let found = turbonop_par::map_balanced(&of_one, 4, |methods| match &self.source {
            Source::Dex(_) => methods
                .iter()
                .filter_map(|m| Some(f(m, self.body(m)?)))
                .collect(),
            Source::Class(data) => of_class(data, methods),
            Source::Jar(jar) => {
                let unit = methods.first().map_or(0, |m| m.unit as usize);
                let entry = jar.archive().entries().get(unit);
                entry
                    .and_then(|e| jar.archive().read(e).ok())
                    .map_or_else(Vec::new, |data| of_class(&data, methods))
            }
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
    /// one that overrides it, which isn't said).
    pub fn references(&self) -> Vec<Reference> {
        let contents = self.contents();
        // (By class file: each is read once.)
        let mut by_unit: Vec<Vec<u32>> = Vec::new();
        let mut order: HashMap<u32, usize> = HashMap::default();
        for (i, m) in contents.methods.iter().enumerate() {
            if m.has_code {
                let at = *order.entry(m.unit).or_insert_with(|| {
                    by_unit.push(Vec::new());
                    by_unit.len() - 1
                });
                by_unit[at].push(index(i));
            }
        }
        let resolve = |from: &Method, named: &Named<'_>| self.resolve(from.class, named);
        let methods = |list: &[u32]| -> Vec<&Method> {
            list.iter()
                .map(|&i| &contents.methods[i as usize])
                .collect()
        };
        let found = match &self.source {
            Source::Dex(all) => {
                let methods = by_unit.iter().flat_map(|l| methods(l)).collect::<Vec<_>>();
                turbonop_par::map(&methods, 64, |m| {
                    all.get(m.unit as usize)
                        .map(|d| dex::references(d, m, &resolve))
                        .unwrap_or_default()
                })
            }
            Source::Class(data) => by_unit
                .iter()
                .map(|l| class::references(data, &methods(l), &resolve))
                .collect(),
            Source::Jar(jar) => turbonop_par::map(&by_unit, 4, |l| {
                let methods = methods(l);
                let unit = methods.first().map_or(0, |m| m.unit as usize);
                let entry = jar.archive().entries().get(unit);
                let data = entry.and_then(|e| jar.archive().read(e).ok());
                data.map(|d| class::references(&d, &methods, &resolve))
                    .unwrap_or_default()
            }),
        };
        let mut found: Vec<Reference> = found.into_iter().flatten().collect();
        found.sort_by_key(|r| (r.from, r.to));
        found
    }

    /// Where what `named` names is, for the class `from`: declared there,
    /// or inherited (its superclasses' first, then its interfaces').
    fn resolve(&self, from: u32, named: &Named<'_>) -> Option<u64> {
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
                    return Some(match *m {
                        Member::Method(m) => contents.methods[m as usize].addr,
                        Member::Field(f) => contents.fields[f as usize].addr,
                    });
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
    /// multi-release JAR, else the base's.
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
        let of = |release: Option<u32>| {
            all.iter()
                .copied()
                .find(|&c| classes[c as usize].release == release)
        };
        of(from.release)
            .or_else(|| of(None))
            .or_else(|| all.first().copied())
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
        let at = match &self.source {
            Source::Dex(_) | Source::Class(_) => method.code.saturating_add(u64::from(offset)),
            Source::Jar(jar) => {
                let entry = jar.archive().entries().get(method.unit as usize);
                let (packed, whole) =
                    entry.map_or((1, 1), |e| (e.compressed_size, e.uncompressed_size));
                method
                    .code
                    .saturating_add(share(u64::from(offset), packed, whole))
            }
        };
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
        SourceLines { files, spans }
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
