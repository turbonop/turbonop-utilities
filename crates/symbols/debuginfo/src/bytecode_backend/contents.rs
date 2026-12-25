//! What a file of bytecode holds: classes, their methods and fields, what is
//! no class's, and whose each byte is.

use turbonop_core::Arch;
use turbonop_hash::Map as HashMap;

use super::{index, java_type};

/// A class (or interface, enumeration, annotation type, module) defined.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Class {
    /// Its name as Java writes it: `java.util.Map$Entry` (with the release
    /// it is for, if it is one of several in a multi-release JAR:
    /// `a.B [release 17]`; and with where it is, if it is defined more than
    /// once: `a.B [classes2.dex]`).
    pub name: String,
    /// Its name in the file: `java/util/Map$Entry`.
    pub internal: String,
    /// Its package, or [`DEFAULT_PACKAGE`](super::DEFAULT_PACKAGE).
    pub package: String,
    /// Its source file, if it is recorded.
    pub source: Option<String>,
    /// Its access flags.
    pub access: u32,
    /// Its superclass and then its interfaces, as `internal`.
    pub supers: Vec<String>,
    /// Which of the class files and DEX files that were read it is in.
    pub(super) unit: u32,
    /// The release it is for, in a multi-release JAR.
    pub release: Option<u32>,
    /// The DEX file or archive in the file that it is in: `classes2.dex`,
    /// `WEB-INF/lib/a.jar`, `lib/a.aar!/classes.jar`. None for a class file
    /// that the file itself is, or holds.
    pub origin: Option<String>,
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
    /// Its instructions' address (in a compressed class or DEX file, as
    /// near as an apportioned one is), and their size, not compressed.
    pub code: u64,
    /// See `code`.
    pub code_size: u32,
    pub(super) unit: u32,
    /// Its index: a DEX method reference's; in a class file, among its
    /// methods.
    pub(super) index: u32,
    /// Where its code item is (a DEX file's).
    pub(super) code_off: u32,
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
    /// What it is one of: `[DEX]`, `[resources]`, `[META-INF]`, `[ZIP]`...
    pub group: &'static str,
}

/// What no class of a DEX file owns.
pub const DEX_GROUP: &str = "[DEX]";
/// A JAR's files that are neither classes nor in `META-INF`.
pub const RESOURCES_GROUP: &str = "[resources]";
/// A JAR's `META-INF`: its manifest, signatures, services.
pub const META_INF_GROUP: &str = "[META-INF]";
/// An Android package's assets.
pub const ASSETS_GROUP: &str = "[assets]";
/// An archive's native libraries.
pub const NATIVE_GROUP: &str = "[native libraries]";
/// What the image of a Java runtime has besides its modules' files: its
/// tables, its directories.
pub const RUNTIME_IMAGE_GROUP: &str = "[runtime image]";
/// The archive's own: its directory's end, its directories' entries.
pub const ZIP_GROUP: &str = "[ZIP]";

/// A native library in an archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeLibrary {
    /// Its path: `lib/arm64-v8a/liba.so`; in an archive in the file, after
    /// that one's and `!/`.
    pub path: String,
    /// Where its data are.
    pub addr: u64,
    /// What they take there.
    pub size: u64,
    /// The library's own size.
    pub whole: u64,
    /// Whether it isn't compressed (in the archive that it is in).
    pub is_stored: bool,
    /// What it is for, if its header says.
    pub arch: Option<Arch>,
}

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
    /// Its native libraries (each also one of `others`).
    pub native_libraries: Vec<NativeLibrary>,
    /// Every byte of the file, by address, each once.
    pub parts: Vec<Part>,
    /// What couldn't be read, and why.
    pub unread: Vec<String>,
    /// Of what users can't be known, to be charged with what they use (see
    /// [`super::Charge::ToUsers`]), and why.
    pub uncharged: Vec<String>,
    /// Those of `others` that aren't files, by their names.
    unnamed: HashMap<(&'static str, String), u32>,
}

/// Whether `name` is that of no file, but of what a format keeps:
/// `[string ids]`.
pub(super) fn is_bracketed(name: &str) -> bool {
    name.starts_with('[') && name.ends_with(']')
}

impl Contents {
    pub(super) fn other(&mut self, group: &'static str, name: &str) -> Owner {
        let new = index(self.others.len());
        if is_bracketed(name) {
            let key = (group, name.to_string());
            let known = *self.unnamed.entry(key).or_insert(new);
            if known != new {
                return Owner::Other(known);
            }
        }
        self.others.push(Other {
            name: name.to_string(),
            group,
        });
        Owner::Other(new)
    }

    pub(super) fn part(&mut self, addr: u64, size: u64, owner: Owner) {
        if size > 0 {
            self.parts.push(Part {
                addr,
                size,
                owner,
                is_zip: false,
            });
        }
    }

    /// Classes defined more than once are named with where they are.
    fn name_repeated(&mut self) {
        let mut count: HashMap<&str, u32> = HashMap::default();
        for c in &self.classes {
            *count.entry(&c.name).or_default() += 1;
        }
        let repeated: HashMap<u32, usize> = self
            .classes
            .iter()
            .enumerate()
            .filter(|(_, c)| c.origin.is_some() && count.get(&*c.name).is_some_and(|&n| n > 1))
            .map(|(i, c)| (index(i), c.name.len()))
            .collect();
        if repeated.is_empty() {
            return;
        }
        let classes = &mut self.classes;
        for &i in repeated.keys() {
            let c = &mut classes[i as usize];
            if let Some(origin) = &c.origin {
                c.name = format!("{} [{origin}]", c.name);
            }
        }
        // (A member's name starts with its class's as it was.)
        let rename = |name: &mut String, class: u32| {
            if let Some(&was) = repeated.get(&class) {
                let member = name.get(was..).unwrap_or_default();
                *name = format!("{}{member}", classes[class as usize].name);
            }
        };
        for m in &mut self.methods {
            rename(&mut m.name, m.class);
        }
        for f in &mut self.fields {
            rename(&mut f.name, f.class);
        }
    }

    /// Methods of a class that differ only in what they return (a bridge
    /// and what it is for) are named with it.
    pub(super) fn tell_apart(&mut self) {
        self.name_repeated();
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
    pub(super) fn settle(&mut self, len: u64, rest: impl Fn(u64, u64) -> Vec<(u64, u64, Other)>) {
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
    pub(super) fn order(&mut self) {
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
