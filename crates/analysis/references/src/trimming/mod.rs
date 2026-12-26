//! What of a .NET assembly nothing uses: what trimming (`PublishTrimmed`,
//! which ILLink does) can take away.
//!
//! From what is used from outside (its entry point; the types and members
//! others can see, if it is a library; or, if the assemblies that use it are
//! known, what they name of it), this follows what its IL, signatures, and
//! attributes name. A type's use is that of its base type, interfaces, instance
//! fields, type initializer, and attributes; and of its methods that something
//! outside may call through a base type or interface that isn't in the
//! assembly. A virtual method is used if its type is, and one it overrides or
//! implements is; but not one that overrides another when nothing makes an
//! object of its type. An event is used whole: what adds to it, and what
//! removes from it.
//!
//! What finds members by their names, as a program runs (reflection), can use
//! others than those. What shows it does is followed: a type that code takes
//! the `Type` of (`typeof`), or gives another assembly's generic method (a
//! serializer's, a container's), or names in an attribute, is used with all of
//! its members, through the assembly's own generic types and methods too
//! (`parameters`); so are those of the names in strings of a method that calls
//! reflection. The rest can't be known: so what is left is what nothing is
//! seen to use, not what nothing uses.
//!
//! # Evidence
//!
//! - The runtime: what it ran is used. tools/clr/Ran.cs runs a program, and
//!   lists the methods the runtime compiled or took native code of.
//!   `tests/trimming.rs` (CI): none of what tools/clr/Trim.cs ran is said to
//!   be unused, and what is, is what its names say. (By hand: of the C#
//!   compiler, as it compiled that program, none of the 8,492 methods that ran
//!   of its three assemblies; and none of 8,581 as .NET 11's did.)
//! - Microsoft's trimmer, ILLink 11.0.0, on three programs of ours
//!   (testdata/clr/illink; CI): it keeps nothing of what is said to be unused.
//!   It takes away more, which the test lists with the reasons: it follows
//!   where a `Type` goes, and what is asked of it, and removes what it can't
//!   follow (with a warning; the program may fail then); it puts constants
//!   where what gives them is called, and removes branches they rule out; and
//!   it knows which types there are no objects of when code calls their
//!   methods. Of Trim.dll it takes 34 methods of 83, of which 29 are said;
//!   of TrimKinds.dll, 66 of 168 (49); of TrimReflection.dll, 39 of 107 (19).
//! - .NET's ahead-of-time compiler, crossgen2: the native code of what is
//!   unused is as long as the map it wrote says (CI).
//! - .NET's own libraries, which its build has trimmed by ILLink: little of
//!   them is said to be unused (by hand: 812 of the 144,980 methods of .NET
//!   11's; 601 of them in System.Private.CoreLib, parts of which only the
//!   runtime itself calls).

mod index;
mod parameters;
mod reach;

use turbonop_clr::r2r::signature::Module;
use turbonop_clr::tables::{FieldRVARow, MethodDefRow, TableId, TypeDefRow};
use turbonop_clr::{CliImage, Metadata, Token};
use turbonop_debuginfo::clr_backend::{ClrInfo, field_data_size};
use turbonop_hash::{Map, Set};

use index::Index;
use reach::Reach;

/// What other assemblies name of one.
#[derive(Clone, Debug, Default)]
pub struct Users {
    /// How many there are.
    pub count: usize,
    /// The types' names (`Ns.Outer/Inner`).
    types: Set<String>,
    /// The members': their types' names, and theirs.
    members: Set<(String, String)>,
    /// The text in those that use reflection.
    strings: Set<String>,
}

/// What nothing is seen to use of an assembly.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unused {
    /// The methods, by row, that have IL.
    pub methods: Vec<u32>,
    /// The fields with initial data, by row.
    pub fields: Vec<u32>,
    /// What they take, the largest first: a type of which nothing is used, or
    /// a method or field of one that is.
    pub parts: Vec<(String, u64)>,
    /// What they take in all: IL, native code (of an image compiled ahead of
    /// time), and data, each byte once.
    pub size: u64,
    /// The native code in that.
    pub native_size: u64,
}

/// What is used from outside of an assembly.
#[derive(Clone, Copy, Debug)]
pub enum Roots<'a> {
    /// Its entry point, if it has one; or what others can see of it.
    Own,
    /// What these name, and its entry point.
    Users(&'a Users),
}

impl Users {
    /// Adds what `other` has.
    pub fn join(&mut self, other: Self) {
        self.count += other.count;
        self.types.extend(other.types);
        self.members.extend(other.members);
        self.strings.extend(other.strings);
    }

    /// What `others` name of the assembly called `name`, those that refer to
    /// it.
    pub fn add(&mut self, other: &CliImage<'_>, name: &str) {
        let md = other.metadata();
        if md.assembly_name().is_some_and(|own| own == name) || !index::refers_to(md, name) {
            return;
        }
        self.count += 1;
        // (By name alone, whichever assembly it is said to be in: another may
        // forward it.)
        index::named(md, &mut self.types, &mut self.members);
        let reflection = index::reflection(md);
        if reflection.is_empty() {
            return;
        }
        for (_, body) in other.method_bodies() {
            if let Ok(body) = body
                && index::uses(&reflection, &body)
            {
                self.strings.extend(index::strings(md, &body));
            }
        }
    }
}

/// What nothing is seen to use of the assembly `info` is, given what is used
/// from `roots`. None, if it is none, or has native code of its own (C++/CLI's:
/// what that uses isn't followed).
pub fn unused(info: &ClrInfo<'_>, roots: Roots<'_>) -> Option<Unused> {
    let image = info.image()?;
    if image.is_mixed() {
        return None;
    }
    let md = image.metadata();
    let index = Index::of(md);
    let mut reach = Reach::new(image, &index);
    reach.start(roots);
    let used = reach.finish();
    Some(sizes(info, md, &used))
}

/// The native code there is of the image's own methods (their instantiations'
/// too): each function's method, by row, and its size. (Not a composite
/// image's, which is several assemblies'.)
fn native(info: &ClrInfo<'_>) -> Vec<(u32, u64)> {
    let Some(code) = info.native().filter(|c| !c.image().is_composite()) else {
        return Vec::new();
    };
    let own = |i: usize| {
        let token = code.method_of(i)?.method.token;
        let is_own = token.module == Module(0) && token.token.table() == Some(TableId::MethodDef);
        let range = code.range(i);
        is_own.then(|| (token.token.rid(), range.end - range.start))
    };
    (0..code.functions().len()).filter_map(own).collect()
}

/// The bytes of what isn't `used`.
fn sizes(info: &ClrInfo<'_>, md: &Metadata<'_>, used: &reach::Used) -> Unused {
    let names = info.names();
    let mut out = Unused::default();
    // (A body several methods have is used if one of them is.)
    let mut kept: Set<u64> = Set::default();
    for (rid, m) in md.tables().iter::<MethodDefRow>() {
        if used.method(rid) {
            kept.insert(u64::from(m.rva));
        }
    }
    let sizes: Map<u64, u64> = info.methods().iter().map(|m| (m.addr, m.size)).collect();
    let mut counted = kept;
    let mut parts: Map<Token, u64> = Map::default();
    let mut part = |own: Token, owner: Option<u32>, size: u64| {
        let whole = owner.filter(|t| !used.ty(*t));
        let part = whole.map_or(own, |t| {
            Token::new(TableId::TypeDef, outermost(md, used, t))
        });
        *parts.entry(part).or_default() += size;
        size
    };
    for (rid, m) in md.tables().iter::<MethodDefRow>() {
        if m.rva == 0 || used.method(rid) {
            continue;
        }
        out.methods.push(rid);
        let at = u64::from(m.rva);
        if counted.insert(at)
            && let Some(size) = sizes.get(&at)
        {
            let own = Token::new(TableId::MethodDef, rid);
            out.size += part(own, md.method_owner(rid), *size);
        }
    }
    for (rid, size) in native(info) {
        if !used.method(rid) {
            let own = Token::new(TableId::MethodDef, rid);
            out.native_size += part(own, md.method_owner(rid), size);
        }
    }
    out.size += out.native_size;
    let data = || md.tables().iter::<FieldRVARow>();
    let mut counted: Set<u32> = data()
        .filter(|(_, r)| used.field(r.field))
        .map(|(_, r)| r.rva)
        .collect();
    for (_, r) in data() {
        if used.field(r.field) {
            continue;
        }
        out.fields.push(r.field);
        if counted.insert(r.rva)
            && let Some(size) = field_data_size(md, r.field)
        {
            let own = Token::new(TableId::Field, r.field);
            out.size += part(own, md.field_owner(r.field), size);
        }
    }
    let name = |t: Token| match t.table() {
        Some(TableId::TypeDef) => names.ty(t.rid()),
        Some(TableId::MethodDef) => names.method(t.rid()),
        _ => names.field(t.rid()),
    };
    let named = parts.into_iter().filter(|(_, size)| *size != 0);
    out.parts = named
        .map(|(t, size)| (name(t).unwrap_or("?").to_string(), size))
        .collect();
    out.parts
        .sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

/// The outermost type that `ty`, which isn't used, is in that isn't, either.
fn outermost(md: &Metadata<'_>, used: &reach::Used, mut ty: u32) -> u32 {
    // (A damaged file's may be in each other.)
    for _ in 0..64 {
        match md.enclosing_type(ty) {
            Some(outer) if !used.ty(outer) && md.row::<TypeDefRow>(outer).is_some() => ty = outer,
            _ => break,
        }
    }
    ty
}
