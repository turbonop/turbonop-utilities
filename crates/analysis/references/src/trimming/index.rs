//! An assembly's types and members by name, and what its virtual methods
//! override and implement.

use turbonop_clr::body::MethodBody;
use turbonop_clr::signature::{self, TypeSig};
use turbonop_clr::tables::{
    AssemblyRefRow, FieldRow, InterfaceImplRow, MemberRefRow, MethodDefRow, MethodImplRow,
    MethodSpecRow, PropertyRow, TableId, TypeDefRow, TypeRefRow, TypeSpecRow,
};
use turbonop_clr::{Metadata, Token};
use turbonop_hash::{Map, Set};
use turbonop_msil::{Operand, instructions};

/// `MethodAttributes`.
const VIRTUAL: u16 = 0x40;
const NEW_SLOT: u16 = 0x100;
const ABSTRACT: u16 = 0x400;
/// (`FieldAttributes`', too.)
pub(super) const STATIC: u16 = 0x10;
/// The most base types followed (a damaged file's may go round).
const MAX_BASES: usize = 256;

/// What makes a virtual method of a type that is used, used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Use {
    /// Its type's use: something outside may call it.
    Always,
    /// That of one of these, which it overrides or implements.
    Of(Vec<u32>),
}

/// A virtual method, or one that implements an interface's.
#[derive(Clone, Debug)]
pub(super) struct Virtual {
    /// What makes it used.
    pub(super) by: Use,
    /// Those of this assembly that it overrides, or is said to implement,
    /// which are there if it is.
    bases: Vec<u32>,
    /// Whether its type can do without it, as long as none is made: what it
    /// overrides isn't abstract, and it implements nothing.
    is_optional: bool,
}

/// An assembly's types and members, as reachability asks for them.
pub(super) struct Index {
    /// Types by their names, `Ns.Outer/Inner`, and by their own (`Inner`).
    types: Map<String, Vec<u32>>,
    /// Methods, fields, properties, and events by their own names.
    members: Map<String, Vec<Token>>,
    /// Virtual methods, and what makes each used.
    virtuals: Map<u32, Virtual>,
    /// The virtual methods that override or implement one.
    overriders: Map<u32, Vec<u32>>,
    /// The members of other assemblies, and their instantiations, that find
    /// types and members by name.
    reflection: Set<Token>,
}

impl Index {
    pub(super) fn of(md: &Metadata<'_>) -> Self {
        let mut types: Map<String, Vec<u32>> = Map::default();
        let mut members: Map<String, Vec<Token>> = Map::default();
        for (rid, t) in md.tables().iter::<TypeDefRow>() {
            let own = md.string(t.type_name).into_owned();
            let full = type_name(md, Token::new(TableId::TypeDef, rid)).unwrap_or_default();
            if full != own {
                types.entry(full).or_default().push(rid);
            }
            types.entry(own).or_default().push(rid);
            for (name, token) in members_with_names(md, rid) {
                members.entry(name).or_default().push(token);
            }
        }
        let virtuals = Virtuals::new(md).all();
        let mut overriders: Map<u32, Vec<u32>> = Map::default();
        for (m, v) in &virtuals {
            if let Use::Of(all) = &v.by {
                for of in all {
                    overriders.entry(*of).or_default().push(*m);
                }
            }
        }
        Self {
            types,
            members,
            virtuals,
            overriders,
            reflection: reflection(md),
        }
    }

    /// Whether the member `token` is finds types and members by name.
    pub(super) fn is_reflection(&self, token: Token) -> bool {
        self.reflection.contains(&token)
    }

    /// The types called `name`: as metadata has it, or as reflection does
    /// (`Ns.Outer+Inner, Assembly`).
    pub(super) fn types(&self, name: &str) -> &[u32] {
        // (A generic one's arguments, or its assembly, come after.)
        let end = name.find([',', '[']).unwrap_or(name.len());
        let name = name[..end].trim();
        let found = match name.contains('+') {
            true => self.types.get(&name.replace('+', "/")),
            false => self.types.get(name),
        };
        found.map_or(&[], Vec::as_slice)
    }

    /// The members whose own name is `name`.
    pub(super) fn members(&self, name: &str) -> &[Token] {
        self.members.get(name).map_or(&[], Vec::as_slice)
    }

    /// The virtual method `rid`, if it is one.
    pub(super) fn virtual_method(&self, rid: u32) -> Option<&Virtual> {
        self.virtuals.get(&rid)
    }

    /// The methods that are there if `rid` is, which it overrides.
    pub(super) fn bases(&self, rid: u32) -> &[u32] {
        self.virtuals.get(&rid).map_or(&[], |v| &v.bases)
    }

    /// Whether only an object's type needs `rid`.
    pub(super) fn is_optional(&self, rid: u32) -> bool {
        self.virtuals.get(&rid).is_some_and(|v| v.is_optional)
    }

    /// Each method that overrides or implements one, and that.
    pub(super) fn overridden(&self) -> impl Iterator<Item = (u32, u32)> {
        let all = self.overriders.iter();
        all.flat_map(|(of, by)| by.iter().map(|by| (*by, *of)))
    }

    /// The methods that override or implement `rid`.
    pub(super) fn overriders(&self, rid: u32) -> &[u32] {
        self.overriders.get(&rid).map_or(&[], Vec::as_slice)
    }
}

/// How many parameters a method has, by its signature (generic parameters
/// apart): what of it is the same where it is declared, and where it is
/// overridden in terms of an instantiation's.
fn arity(md: &Metadata<'_>, m: &MethodDefRow) -> (u32, usize) {
    let sig = md.blob(m.signature).and_then(signature::parse_method_sig);
    sig.map_or((0, usize::MAX), |s| (s.generic_params, s.params.len()))
}

/// The types and virtual methods, by what they are declared by.
struct Virtuals<'a, 'd> {
    md: &'a Metadata<'d>,
    /// Each type's virtual methods: their own names, and arities.
    methods: Map<u32, Vec<Slot>>,
    /// Each type's interfaces: those of this assembly, and whether there are
    /// others.
    interfaces: Map<u32, (Vec<u32>, bool)>,
    /// Each type's types derived from it, directly.
    derived: Map<u32, Vec<u32>>,
}

/// A virtual method.
struct Slot {
    method: u32,
    name: String,
    arity: (u32, usize),
    is_new: bool,
    /// Whether it can implement an interface's by its name alone.
    is_public: bool,
}

impl<'a, 'd> Virtuals<'a, 'd> {
    fn new(md: &'a Metadata<'d>) -> Self {
        let mut methods: Map<u32, Vec<Slot>> = Map::default();
        let mut derived: Map<u32, Vec<u32>> = Map::default();
        for (rid, t) in md.tables().iter::<TypeDefRow>() {
            for m in md.type_methods(rid) {
                let Some(row) = md.row::<MethodDefRow>(m) else {
                    continue;
                };
                if row.flags & VIRTUAL != 0 {
                    methods.entry(rid).or_default().push(Slot {
                        method: m,
                        name: md.string(row.name).into_owned(),
                        arity: arity(md, &row),
                        // (An interface's static one overrides none.)
                        is_new: row.flags & (NEW_SLOT | STATIC) != 0,
                        is_public: row.flags & 7 == 6,
                    });
                }
            }
            if let Some(base) = definition(md, t.extends.token_or_null()) {
                derived.entry(base).or_default().push(rid);
            }
        }
        let mut interfaces: Map<u32, (Vec<u32>, bool)> = Map::default();
        for (_, i) in md.tables().iter::<InterfaceImplRow>() {
            let all = interfaces.entry(i.class).or_default();
            match definition(md, i.interface.token_or_null()) {
                Some(own) => all.0.push(own),
                None => all.1 = true,
            }
        }
        Self {
            md,
            methods,
            interfaces,
            derived,
        }
    }

    /// Every virtual method, and what makes it used.
    fn all(&self) -> Map<u32, Virtual> {
        let mut out: Map<u32, Virtual> = Map::default();
        // (Explicit implementations and overrides.)
        let mut explicit: Map<u32, Vec<Token>> = Map::default();
        for (_, i) in self.md.tables().iter::<MethodImplRow>() {
            let body = i.method_body.token_or_null();
            if body.table() == Some(TableId::MethodDef) {
                let declared = i.method_declaration.token_or_null();
                explicit.entry(body.rid()).or_default().push(declared);
            }
        }
        for (&ty, slots) in &self.methods {
            let (interfaces, is_outside) = self.interfaces_of(ty);
            for slot in slots {
                let mut of = Vec::new();
                let mut always = is_outside && slot.is_public;
                let mut is_optional = !always && !slot.is_new;
                for declared in explicit.get(&slot.method).into_iter().flatten() {
                    match self.declared(*declared) {
                        Some(m) => of.push(m),
                        None => {
                            always = true;
                            // (A finalizer overrides `Object`'s so.)
                            is_optional &= slot.name == "Finalize" && !slot.is_public;
                        }
                    }
                }
                is_optional &= of.is_empty();
                let mut bases = of.clone();
                for i in interfaces.iter().filter(|_| slot.is_public) {
                    of.extend(self.slot(*i, slot));
                }
                is_optional &= of.is_empty();
                if !slot.is_new {
                    match self.overridden(ty, slot) {
                        Some(m) => {
                            is_optional &= !self.is_abstract(m);
                            of.push(m);
                            bases.push(m);
                        }
                        None => {
                            is_optional &= self.is_of_plain_base(ty);
                            always = true;
                        }
                    }
                }
                let by = if always { Use::Always } else { Use::Of(of) };
                let found = Virtual {
                    by,
                    bases,
                    is_optional,
                };
                out.insert(slot.method, found);
            }
        }
        // (An interface's static methods are implemented by methods that aren't
        // virtual.)
        for (body, declared) in explicit {
            out.entry(body).or_insert_with(|| {
                let of: Option<Vec<u32>> = declared.iter().map(|t| self.declared(*t)).collect();
                Virtual {
                    bases: declared.iter().filter_map(|t| self.declared(*t)).collect(),
                    by: of.map_or(Use::Always, Use::Of),
                    is_optional: false,
                }
            });
        }
        out
    }

    /// The method of `ty` that `slot` has the name and arity of.
    fn slot(&self, ty: u32, slot: &Slot) -> Option<u32> {
        let own = self.methods.get(&ty)?.iter();
        let mut same = own.filter(|s| s.name == slot.name && s.arity == slot.arity);
        same.next().map(|s| s.method)
    }

    /// The nearest method that `slot`, of `ty`, overrides; none, if it is
    /// another assembly's.
    fn overridden(&self, ty: u32, slot: &Slot) -> Option<u32> {
        let mut at = ty;
        for _ in 0..MAX_BASES {
            let row: TypeDefRow = self.md.row(at)?;
            at = definition(self.md, row.extends.token_or_null())?;
            if let Some(m) = self.slot(at, slot) {
                return Some(m);
            }
        }
        None
    }

    fn is_abstract(&self, method: u32) -> bool {
        let row = self.md.row::<MethodDefRow>(method);
        row.is_none_or(|m| m.flags & ABSTRACT != 0)
    }

    /// Whether the base type of `ty` that is another assembly's is known to
    /// have no abstract methods.
    fn is_of_plain_base(&self, ty: u32) -> bool {
        let mut at = ty;
        for _ in 0..MAX_BASES {
            let Some(row) = self.md.row::<TypeDefRow>(at) else {
                return false;
            };
            let base = row.extends.token_or_null();
            match definition(self.md, base) {
                Some(own) => at = own,
                None => {
                    let name = type_name(self.md, base).unwrap_or_default();
                    let plain = ["System.Object", "System.Exception", "System.Attribute"];
                    return plain.contains(&name.as_str());
                }
            }
        }
        false
    }

    /// The interfaces of this assembly whose methods a method of `ty` may
    /// implement, and whether there may be another assembly's: its own, and its
    /// base types' and derived types'.
    fn interfaces_of(&self, ty: u32) -> (Vec<u32>, bool) {
        let mut related: Set<u32> = Set::default();
        let mut waiting = vec![ty];
        while let Some(at) = waiting.pop() {
            if related.insert(at) {
                waiting.extend(self.derived.get(&at).into_iter().flatten());
            }
        }
        let mut at = ty;
        for _ in 0..MAX_BASES {
            let base = self.md.row::<TypeDefRow>(at);
            let base = base.and_then(|t| definition(self.md, t.extends.token_or_null()));
            match base {
                Some(base) => {
                    related.insert(base);
                    at = base;
                }
                None => break,
            }
        }
        let mut seen: Set<u32> = Set::default();
        let mut is_outside = false;
        let mut waiting: Vec<u32> = related.into_iter().collect();
        while let Some(at) = waiting.pop() {
            if let Some((own, others)) = self.interfaces.get(&at) {
                is_outside |= others;
                waiting.extend(own.iter().filter(|i| seen.insert(**i)));
            }
        }
        (seen.into_iter().collect(), is_outside)
    }

    /// The method of this assembly that a MethodImpl's declaration is; none, if
    /// another's.
    fn declared(&self, token: Token) -> Option<u32> {
        method(self.md, token)
    }
}

/// The methods, fields, and properties of the type `ty`, with their names.
fn members_with_names(md: &Metadata<'_>, ty: u32) -> Vec<(String, Token)> {
    let mut out = Vec::new();
    let mut add = |name, table, rid| {
        out.push((md.string(name).into_owned(), Token::new(table, rid)));
    };
    for m in md.type_methods(ty) {
        if let Some(row) = md.row::<MethodDefRow>(m) {
            add(row.name, TableId::MethodDef, m);
        }
    }
    for f in md.type_fields(ty) {
        if let Some(row) = md.row::<FieldRow>(f) {
            add(row.name, TableId::Field, f);
        }
    }
    for p in md.type_properties(ty) {
        if let Some(row) = md.row::<PropertyRow>(p) {
            add(row.name, TableId::Property, p);
        }
    }
    out
}

/// The members of the type `ty` called `name`.
pub(super) fn members_of(md: &Metadata<'_>, ty: u32, name: &str) -> Vec<Token> {
    let all = members_with_names(md, ty).into_iter();
    all.filter(|(own, _)| own == name).map(|(_, t)| t).collect()
}

/// The type of this assembly that `token` is, or is an instantiation of.
pub(super) fn definition(md: &Metadata<'_>, token: Token) -> Option<u32> {
    match token.table()? {
        TableId::TypeDef if token.rid() != 0 => Some(token.rid()),
        TableId::TypeSpec => {
            let s: TypeSpecRow = md.row(token.rid())?;
            match signature::parse_type_spec(md.blob(s.signature).ok()?).ok()? {
                TypeSig::GenericInst { ty, .. } | TypeSig::Class(ty) | TypeSig::ValueType(ty)
                    if ty.table() == Some(TableId::TypeDef) =>
                {
                    Some(ty.rid())
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// The method of this assembly that `token` (MethodDef or MemberRef) is.
pub(super) fn method(md: &Metadata<'_>, token: Token) -> Option<u32> {
    let found = match token.table()? {
        TableId::MethodDef => token,
        TableId::MemberRef => crate::clr::member(md, token.rid())?,
        _ => return None,
    };
    (found.table() == Some(TableId::MethodDef)).then(|| found.rid())
}

/// The name of the type `token` (TypeDef or TypeRef) is: `Ns.Outer/Inner`.
pub(super) fn type_name(md: &Metadata<'_>, token: Token) -> Option<String> {
    let mut name = String::new();
    let mut at = token;
    // (A damaged file's may be in each other.)
    for _ in 0..64 {
        let (own, namespace, outer) = match at.table()? {
            TableId::TypeDef => {
                let t: TypeDefRow = md.row(at.rid())?;
                let outer = md.enclosing_type(at.rid());
                let outer = outer.map(|t| Token::new(TableId::TypeDef, t));
                (t.type_name, t.type_namespace, outer)
            }
            TableId::TypeRef => {
                let t: TypeRefRow = md.row(at.rid())?;
                let scope = t.resolution_scope.token_or_null();
                let outer = (scope.table() == Some(TableId::TypeRef)).then_some(scope);
                (t.type_name, t.type_namespace, outer)
            }
            _ => return None,
        };
        let namespace = md.string(namespace);
        let mut full = String::new();
        if !namespace.is_empty() {
            full.push_str(&namespace);
            full.push('.');
        }
        full.push_str(&md.string(own));
        if !name.is_empty() {
            full.push('/');
            full.push_str(&name);
        }
        name = full;
        match outer {
            Some(outer) => at = outer,
            None => return Some(name),
        }
    }
    None
}

/// Whether `md` refers to the assembly called `name`.
pub(super) fn refers_to(md: &Metadata<'_>, name: &str) -> bool {
    let mut all = md.tables().iter::<AssemblyRefRow>();
    all.any(|(_, r)| md.string(r.name).eq_ignore_ascii_case(name))
}

/// Adds the types of other assemblies that `md` names, and their members.
pub(super) fn named(
    md: &Metadata<'_>,
    types: &mut Set<String>,
    members: &mut Set<(String, String)>,
) {
    for rid in 1..=md.tables().rows(TableId::TypeRef) {
        types.extend(type_name(md, Token::new(TableId::TypeRef, rid)));
    }
    for (_, r) in md.tables().iter::<MemberRefRow>() {
        let of = r.class.token_or_null();
        if let Some(ty) = outside(md, of).and_then(|t| type_name(md, t)) {
            members.insert((ty, md.string(r.name).into_owned()));
        }
    }
}

/// The type of another assembly (a TypeRef) that `token` is, or is an
/// instantiation of.
pub(super) fn outside(md: &Metadata<'_>, token: Token) -> Option<Token> {
    match token.table()? {
        TableId::TypeRef => Some(token),
        TableId::TypeSpec => {
            let s: TypeSpecRow = md.row(token.rid())?;
            match signature::parse_type_spec(md.blob(s.signature).ok()?).ok()? {
                TypeSig::GenericInst { ty, .. } if ty.table() == Some(TableId::TypeRef) => Some(ty),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Whether `method` is what `new T()` is compiled to, `Activator`'s
/// `CreateInstance<T>`: it uses only the constructor without parameters.
pub(super) fn is_new(md: &Metadata<'_>, method: Token) -> bool {
    let reference = match method.table() {
        Some(TableId::MemberRef) => md.row::<MemberRefRow>(method.rid()),
        _ => None,
    };
    reference.is_some_and(|r| {
        md.string(r.name) == "CreateInstance"
            && type_name(md, r.class.token_or_null()).as_deref() == Some("System.Activator")
    })
}

/// The members of other assemblies that find types and members by name, and
/// their instantiations.
pub(super) fn reflection(md: &Metadata<'_>) -> Set<Token> {
    // (Each type, of many members, is looked at once.)
    let mut types: Map<Token, bool> = Map::default();
    let mut found: Set<Token> = Set::default();
    for (rid, r) in md.tables().iter::<MemberRefRow>() {
        let of = r.class.token_or_null();
        let is_it = *types.entry(of).or_insert_with(|| {
            type_name(md, of).is_some_and(|n| {
                let whole = ["System.Type", "System.Activator", "System.AppDomain"];
                n.starts_with("System.Reflection.") || whole.contains(&n.as_str())
            })
        });
        if is_it {
            found.insert(Token::new(TableId::MemberRef, rid));
        }
    }
    for (rid, s) in md.tables().iter::<MethodSpecRow>() {
        if found.contains(&s.method.token_or_null()) {
            found.insert(Token::new(TableId::MethodSpec, rid));
        }
    }
    found
}

/// Whether `body` names one of `members`.
pub(super) fn uses(members: &Set<Token>, body: &MethodBody<'_>) -> bool {
    !members.is_empty()
        && instructions(body.code)
            .flatten()
            .any(|(_, i)| matches!(i.operand(), Operand::Token(t) if members.contains(&Token(t))))
}

/// The text in `body`'s code.
pub(super) fn strings(md: &Metadata<'_>, body: &MethodBody<'_>) -> Vec<String> {
    let all = instructions(body.code).flatten();
    all.filter_map(|(_, i)| match (i.opcode().value(), i.operand()) {
        // ldstr
        (0x72, Operand::Token(token)) => string(md, token),
        _ => None,
    })
    .collect()
}

/// The text a `ldstr` loads.
fn string(md: &Metadata<'_>, token: u32) -> Option<String> {
    let text = md.user_strings().get(token & 0x00FF_FFFF).ok()?;
    Some(text.to_string_lossy())
}
