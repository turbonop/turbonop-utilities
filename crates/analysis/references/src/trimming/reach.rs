//! What of an assembly is used, from what is used from outside.

use turbonop_clr::attributes::{CaArgument, CaType, CaValue, CustomAttributeValue, EnumTypes};
use turbonop_clr::body::{ClauseKind, MethodBody};
use turbonop_clr::heaps::BlobIndex;
use turbonop_clr::signature::{self, MethodSig, StandAloneSig, TypeSig};
use turbonop_clr::tables::{
    CustomAttributeRow, FieldRow, GenericParamConstraintRow, InterfaceImplRow, MemberRefRow,
    MethodDefRow, MethodSemanticsRow, MethodSpecRow, StandAloneSigRow, TableId, TypeDefRow,
    TypeSpecRow,
};
use turbonop_clr::{CliImage, EntryPoint, Metadata, Token};
use turbonop_msil::{Operand, instructions};

use super::index::{self, Index, STATIC, Use};
use super::parameters::Parameters;
use super::{Roots, Users};

/// `TypeAttributes`: of a COM type, declared elsewhere; and `[Serializable]`.
const IMPORT: u32 = 0x1000;
const SERIALIZABLE: u32 = 0x2000;
/// `MethodAttributes`.
const ABSTRACT: u16 = 0x400;
/// `MethodSemanticsAttributes`: what sets a property.
const SETTER: u16 = 1;
/// `ldtoken`.
const LDTOKEN: u16 = 0xD0;

/// What is used, by row.
pub(super) struct Used {
    types: Vec<bool>,
    methods: Vec<bool>,
    fields: Vec<bool>,
}

fn has(all: &[bool], rid: u32) -> bool {
    all.get(rid as usize).copied().unwrap_or(false)
}

/// Marks `rid`; whether it is one, and wasn't yet.
fn mark(all: &mut [bool], rid: u32) -> bool {
    match all.get_mut(rid as usize) {
        Some(m) if rid != 0 => !std::mem::replace(m, true),
        _ => false,
    }
}

impl Used {
    pub(super) fn ty(&self, rid: u32) -> bool {
        has(&self.types, rid)
    }

    pub(super) fn method(&self, rid: u32) -> bool {
        has(&self.methods, rid)
    }

    pub(super) fn field(&self, rid: u32) -> bool {
        has(&self.fields, rid)
    }
}

/// What a type is used for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// What the IL that names it does with it.
    Named,
    /// Its instances may be made by who gets it as a generic argument
    /// (`new T()`).
    Made,
    /// Anything, by reflection.
    Reflected,
}

pub(super) struct Reach<'a, 'd> {
    image: &'a CliImage<'d>,
    md: &'a Metadata<'d>,
    index: &'a Index,
    enums: EnumTypes,
    used: Used,
    /// The types used with all of their members.
    whole: Vec<bool>,
    /// The types that there may be objects of.
    made: Vec<bool>,
    /// The generic parameters whose arguments reflection is given.
    parameters: Parameters,
    /// The TypeSpecs followed, for each purpose.
    specs: [Vec<bool>; 3],
    /// The methods a serializer calls, of a type that is used.
    callbacks: turbonop_hash::Set<u32>,
    /// The members' references and instantiations followed.
    followed: turbonop_hash::Set<Token>,
    /// The methods' signatures followed, by their places in the heap.
    signatures: turbonop_hash::Set<u32>,
    /// The properties and events whose attributes are followed.
    associations: turbonop_hash::Set<Token>,
    /// The methods whose code isn't followed yet.
    waiting: Vec<u32>,
    /// The types whose parts aren't.
    waiting_types: Vec<u32>,
}

impl<'a, 'd> Reach<'a, 'd> {
    pub(super) fn new(image: &'a CliImage<'d>, index: &'a Index) -> Self {
        let md = image.metadata();
        // (As many as the tables have, which the file has.)
        let none = |t: TableId| vec![false; md.tables().rows(t) as usize + 1];
        let parameters = Parameters::of(image, index.overridden(), |a| attribute_type(md, a));
        Self {
            image,
            md,
            index,
            enums: EnumTypes::of(md),
            used: Used {
                types: none(TableId::TypeDef),
                methods: none(TableId::MethodDef),
                fields: none(TableId::Field),
            },
            whole: none(TableId::TypeDef),
            made: none(TableId::TypeDef),
            parameters,
            specs: [(); 3].map(|()| none(TableId::TypeSpec)),
            callbacks: turbonop_hash::Set::default(),
            followed: turbonop_hash::Set::default(),
            signatures: turbonop_hash::Set::default(),
            associations: turbonop_hash::Set::default(),
            waiting: Vec::new(),
            waiting_types: Vec::new(),
        }
    }

    /// Marks what is used from outside.
    pub(super) fn start(&mut self, roots: Roots<'_>) {
        // (Module initializers, and the assembly's attributes.)
        self.ty(1);
        for table in [TableId::Module, TableId::Assembly] {
            self.attributes(Token::new(table, 1));
        }
        self.called_by_attribute();
        let entry = match self.image.entry_point() {
            EntryPoint::Token(token) => index::method(self.md, token),
            EntryPoint::None | EntryPoint::Native(_) => None,
        };
        if let Some(entry) = entry {
            self.method(entry);
        }
        match roots {
            Roots::Users(users) => self.users(users),
            Roots::Own if entry.is_none() => self.visible(),
            Roots::Own => {}
        }
    }

    /// Follows all that is marked, and what that marks.
    pub(super) fn finish(mut self) -> Used {
        loop {
            if let Some(ty) = self.waiting_types.pop() {
                self.parts(ty);
            } else if let Some(method) = self.waiting.pop() {
                self.code(method);
            } else {
                return self.used;
            }
        }
    }

    /// Marks what native code can call: methods with
    /// `[UnmanagedCallersOnly(EntryPoint = ...)]`; and finds what a
    /// serializer calls (`[OnDeserialized]`, ...).
    fn called_by_attribute(&mut self) {
        const NATIVE: &str = "System.Runtime.InteropServices.UnmanagedCallersOnlyAttribute";
        // (Whether each attribute is one of the two, by its constructor.)
        let mut kinds: turbonop_hash::Map<Token, [bool; 2]> = turbonop_hash::Map::default();
        for (rid, a) in self.md.tables().iter::<CustomAttributeRow>() {
            let method = a.parent.token_or_null();
            if method.table() != Some(TableId::MethodDef) {
                continue;
            }
            let kind = kinds.entry(a.ty.token_or_null()).or_insert_with(|| {
                let name = self.attribute_type(&a).unwrap_or_default();
                let is_callback = name.starts_with("System.Runtime.Serialization.On");
                [name == NATIVE, is_callback]
            });
            let [is_native, is_callback] = *kind;
            if is_callback {
                self.callbacks.insert(method.rid());
            }
            if is_native {
                let value = self.md.custom_attribute_value(rid, &self.enums);
                if value.is_ok_and(|v| v.named.iter().any(|n| n.name == "EntryPoint")) {
                    self.method(method.rid());
                }
            }
        }
    }

    /// Marks what others can see: public types' public and protected members
    /// (and internal ones, if it names assemblies that see those).
    fn visible(&mut self) {
        let md = self.md;
        let assembly = md.custom_attributes(Token::new(TableId::Assembly, 1));
        let internals = assembly.into_iter().any(|a| {
            let a = md.row::<CustomAttributeRow>(a);
            a.and_then(|a| self.attribute_type(&a)).as_deref()
                == Some("System.Runtime.CompilerServices.InternalsVisibleToAttribute")
        });
        // (Private: 1; and, private protected and internal: 2 and 3.)
        let member = |access: u16| access >= 4 || (internals && access >= 2);
        for (rid, _) in md.tables().iter::<TypeDefRow>() {
            if !is_visible(md, rid, internals) {
                continue;
            }
            self.ty(rid);
            for m in md.type_methods(rid) {
                if md
                    .row::<MethodDefRow>(m)
                    .is_some_and(|r| member(r.flags & 7))
                {
                    self.method(m);
                }
            }
            for f in md.type_fields(rid) {
                if md.row::<FieldRow>(f).is_some_and(|r| member(r.flags & 7)) {
                    self.field(f);
                }
            }
        }
    }

    /// Marks what `users` name.
    fn users(&mut self, users: &Users) {
        for name in &users.types {
            for &ty in self.index.types(name) {
                self.ty(ty);
            }
        }
        for (ty, member) in &users.members {
            for &ty in self.index.types(ty) {
                self.member_of(ty, member);
            }
        }
        for text in &users.strings {
            self.named(text);
        }
    }

    /// Marks the members called `name` that `ty` has, or its base types.
    fn member_of(&mut self, ty: u32, name: &str) {
        let mut at = Some(ty);
        // (A damaged file's may go round.)
        for _ in 0..256 {
            let Some(ty) = at else { break };
            for token in index::members_of(self.md, ty, name) {
                self.member(token);
            }
            let row = self.md.row::<TypeDefRow>(ty);
            at = row.and_then(|t| index::definition(self.md, t.extends.token_or_null()));
        }
    }

    /// Marks what reflection may find by `text`.
    fn named(&mut self, text: &str) {
        let index = self.index;
        for &ty in index.types(text) {
            self.whole(ty);
        }
        for &token in index.members(text) {
            self.member(token);
        }
    }

    /// Marks a method, field, or property (its accessors).
    fn member(&mut self, token: Token) {
        match token.table() {
            Some(TableId::MethodDef) => self.method(token.rid()),
            Some(TableId::Field) => self.field(token.rid()),
            Some(TableId::Property | TableId::Event) => {
                for s in self.md.method_semantics(token) {
                    if let Some(s) = self.md.row::<MethodSemanticsRow>(s) {
                        self.method(s.method);
                    }
                }
            }
            _ => {}
        }
    }

    /// Marks a type.
    fn ty(&mut self, rid: u32) {
        if mark(&mut self.used.types, rid) {
            self.waiting_types.push(rid);
        }
    }

    /// Marks a type, and all of its members.
    fn whole(&mut self, rid: u32) {
        if !mark(&mut self.whole, rid) {
            return;
        }
        self.ty(rid);
        for m in self.md.type_methods(rid) {
            self.method(m);
        }
        for f in self.md.type_fields(rid) {
            self.field(f);
        }
        // (Those it has from its base type, too.)
        let row = self.md.row::<TypeDefRow>(rid);
        let base = row.and_then(|t| index::definition(self.md, t.extends.token_or_null()));
        if let Some(base) = base {
            self.whole(base);
        }
    }

    fn field(&mut self, rid: u32) {
        if !mark(&mut self.used.fields, rid) {
            return;
        }
        if let Some(owner) = self.md.field_owner(rid) {
            self.ty(owner);
        }
        if let Some(f) = self.md.row::<FieldRow>(rid)
            && let Ok(ty) = self
                .md
                .blob(f.signature)
                .and_then(signature::parse_field_sig)
        {
            self.signature(&ty, Purpose::Named);
        }
        self.attributes(Token::new(TableId::Field, rid));
    }

    fn method(&mut self, rid: u32) {
        if !mark(&mut self.used.methods, rid) {
            return;
        }
        self.waiting.push(rid);
        let index = self.index;
        if let Some(owner) = self.md.method_owner(rid) {
            self.ty(owner);
            let row = self.md.row::<MethodDefRow>(rid);
            if row.is_some_and(|r| self.md.string(r.name) == ".ctor") {
                self.made(owner);
            }
        }
        for &m in index.bases(rid) {
            self.method(m);
        }
        for &m in index.overriders(rid) {
            let owner = self.md.method_owner(m);
            if owner.is_some_and(|t| self.used.ty(t) && self.needs(t, m)) {
                self.method(m);
            }
        }
    }

    /// There may be objects of the type `rid`, and so of its base types.
    fn made(&mut self, rid: u32) {
        let mut at = Some(rid);
        while let Some(ty) = at {
            if !mark(&mut self.made, ty) {
                break;
            }
            // (What it overrides may be called now.)
            if self.used.ty(ty) {
                self.waiting_types.push(ty);
            }
            let row = self.md.row::<TypeDefRow>(ty);
            at = row.and_then(|t| index::definition(self.md, t.extends.token_or_null()));
        }
    }

    /// Whether the type `ty`, which is used, needs its virtual method `rid`
    /// when that may be called: not if there is no object of it to call it on,
    /// and it is a type without it too.
    fn needs(&self, ty: u32, rid: u32) -> bool {
        has(&self.made, ty) || !self.index.is_optional(rid)
    }

    /// Marks what a type that is used uses.
    fn parts(&mut self, rid: u32) {
        let md = self.md;
        let own = Token::new(TableId::TypeDef, rid);
        let Some(row) = md.row::<TypeDefRow>(rid) else {
            return;
        };
        let base = row.extends.token_or_null();
        self.token(base, Purpose::Named);
        for i in md.interface_impls(rid) {
            if let Some(i) = md.row::<InterfaceImplRow>(i) {
                self.token(i.interface.token_or_null(), Purpose::Named);
            }
        }
        self.generic_params(own);
        self.attributes(own);
        for f in md.type_fields(rid) {
            if md.row::<FieldRow>(f).is_some_and(|f| f.flags & STATIC == 0) {
                self.field(f);
            }
        }
        let outside = index::outside(md, base).and_then(|t| index::type_name(md, t));
        // (An event source's members are found by reflection.)
        let is_source = outside.as_deref() == Some("System.Diagnostics.Tracing.EventSource");
        if is_source || row.flags & IMPORT != 0 {
            self.whole(rid);
            for nested in md.nested_types(rid) {
                self.whole(nested);
            }
        }
        let is_serializable = row.flags & SERIALIZABLE != 0;
        for m in md.type_methods(rid) {
            let Some(row) = md.row::<MethodDefRow>(m) else {
                continue;
            };
            let name = md.string(row.name);
            // (What a formatter calls.)
            let is_serializers =
                self.callbacks.contains(&m) || (is_serializable && name == ".ctor");
            let by = self.index.virtual_method(m).map(|v| &v.by);
            let is_called = match by {
                Some(Use::Always) => true,
                Some(Use::Of(all)) => all.iter().any(|m| self.used.method(*m)),
                None => false,
            };
            let is_used = (is_called && self.needs(rid, m)) || is_serializers || name == ".cctor";
            if is_used {
                self.method(m);
            }
        }
    }

    /// Marks what a method that is used uses.
    fn code(&mut self, rid: u32) {
        let md = self.md;
        let own = Token::new(TableId::MethodDef, rid);
        let Some(row) = md.row::<MethodDefRow>(rid) else {
            return;
        };
        self.generic_params(own);
        self.attributes(own);
        for p in md.method_params(rid) {
            self.attributes(Token::new(TableId::Param, p));
        }
        for s in md.semantics_of_method(rid) {
            if let Some(s) = md.row::<MethodSemanticsRow>(s) {
                let of = s.association.token_or_null();
                if self.associations.insert(of) {
                    self.attributes(of);
                    // (An event is what adds to it and what removes from it.)
                    if of.table() == Some(TableId::Event) {
                        self.member(of);
                    }
                }
            }
        }
        self.method_signature_at(row.signature);
        if row.rva == 0 && row.flags & ABSTRACT == 0 {
            self.made_outside(row.signature);
        }
        if let Ok(Some(body)) = self.image.method_body(rid) {
            // (A record compares by its type, which finds no member of it.)
            let is_record_type = md.string(row.name) == "get_EqualityContract";
            self.body(&body, is_record_type);
        }
    }

    /// Native code (or the runtime's), whose signature is at `at`, may make
    /// the objects it gives.
    fn made_outside(&mut self, at: BlobIndex) {
        let sig = self.md.blob(at).and_then(signature::parse_method_sig);
        for ty in sig.iter().flat_map(|s| s.params.iter().chain([&s.ret])) {
            let mut ty = ty;
            while let TypeSig::ByRef(of)
            | TypeSig::Ptr(of)
            | TypeSig::SzArray(of)
            | TypeSig::Array(of, _)
            | TypeSig::Modified { ty: of, .. } = ty
            {
                ty = of;
            }
            if let TypeSig::Class(token) = ty
                && let Some(own) = index::definition(self.md, *token)
            {
                self.purpose(own, Purpose::Made);
                self.made(own);
            }
        }
    }

    /// Marks what code uses; `compares_types`: what it takes the `Type` of is
    /// only to compare.
    fn body(&mut self, body: &MethodBody<'_>, compares_types: bool) {
        let md = self.md;
        if body.local_var_sig.table() == Some(TableId::StandAloneSig) {
            self.token(body.local_var_sig, Purpose::Named);
        }
        for c in &body.clauses {
            if let ClauseKind::Catch(ty) = c.kind {
                self.token(ty, Purpose::Named);
            }
        }
        let mut uses_reflection = false;
        for (_, i) in instructions(body.code).flatten() {
            let Operand::Token(token) = i.operand() else {
                continue;
            };
            uses_reflection |= self.index.is_reflection(Token(token));
            let purpose = match i.opcode().value() {
                LDTOKEN if !compares_types => Purpose::Reflected,
                _ => Purpose::Named,
            };
            self.token(Token(token), purpose);
        }
        if uses_reflection {
            for text in index::strings(md, body) {
                self.named(&text);
            }
        }
    }

    /// Marks what `token` names, in IL or the tables.
    fn token(&mut self, token: Token, purpose: Purpose) {
        let md = self.md;
        let rid = token.rid();
        let is_reference = matches!(
            token.table(),
            Some(TableId::MemberRef | TableId::MethodSpec | TableId::StandAloneSig)
        );
        if is_reference && !self.followed.insert(token) {
            return;
        }
        match token.table() {
            Some(TableId::TypeDef) => self.purpose(rid, purpose),
            Some(TableId::TypeSpec) => self.type_spec(rid, purpose),
            Some(TableId::MethodDef) => self.method(rid),
            Some(TableId::Field) => self.field(rid),
            Some(TableId::StandAloneSig) => self.stand_alone(rid),
            Some(TableId::MemberRef) => {
                let Some(r) = md.row::<MemberRefRow>(rid) else {
                    return;
                };
                self.token(r.class.token_or_null(), Purpose::Named);
                if let Some(own) = crate::clr::member(md, rid) {
                    self.member(own);
                } else if let Some(ty) = index::definition(md, r.class.token_or_null()) {
                    // (Its base type's.)
                    let name = md.string(r.name).into_owned();
                    self.member_of(ty, &name);
                }
                if !md.member_ref_is_field(rid) {
                    self.method_signature_at(r.signature);
                }
            }
            Some(TableId::MethodSpec) => {
                let Some(s) = md.row::<MethodSpecRow>(rid) else {
                    return;
                };
                let method = s.method.token_or_null();
                // (Not another MethodSpec: a damaged file's.)
                if method.table() == Some(TableId::MethodSpec) {
                    return;
                }
                self.token(method, Purpose::Named);
                // (Another assembly's may do anything with the types it is
                // given: a serializer's, say.)
                let own = index::method(md, method).map(|m| Token::new(TableId::MethodDef, m));
                let is_new = index::is_new(md, method);
                let args = md.blob(s.instantiation);
                let args = args.and_then(signature::parse_method_spec);
                for (n, arg) in args.iter().flatten().enumerate() {
                    let purpose = match own {
                        Some(own) if !self.parameters.is_reflected(own, n) => Purpose::Made,
                        None if is_new => Purpose::Made,
                        _ => Purpose::Reflected,
                    };
                    self.signature(arg, purpose);
                }
            }
            _ => {}
        }
    }

    /// Marks a type, used for `purpose`.
    fn purpose(&mut self, rid: u32, purpose: Purpose) {
        self.ty(rid);
        match purpose {
            Purpose::Named => {}
            Purpose::Reflected => self.whole(rid),
            Purpose::Made => {
                for m in self.md.type_methods(rid) {
                    let Some(row) = self.md.row::<MethodDefRow>(m) else {
                        continue;
                    };
                    let sig = self.md.blob(row.signature);
                    let sig = sig.and_then(signature::parse_method_sig);
                    if self.md.string(row.name) == ".ctor" && sig.is_ok_and(|s| s.params.is_empty())
                    {
                        self.method(m);
                    }
                }
            }
        }
    }

    fn type_spec(&mut self, rid: u32, purpose: Purpose) {
        if mark(&mut self.specs[purpose as usize], rid)
            && let Some(s) = self.md.row::<TypeSpecRow>(rid)
            && let Ok(ty) = self
                .md
                .blob(s.signature)
                .and_then(signature::parse_type_spec)
        {
            self.signature(&ty, purpose);
        }
    }

    fn stand_alone(&mut self, rid: u32) {
        let Some(s) = self.md.row::<StandAloneSigRow>(rid) else {
            return;
        };
        match self
            .md
            .blob(s.signature)
            .and_then(signature::parse_standalone_sig)
        {
            Ok(StandAloneSig::Locals(all)) => {
                for ty in &all {
                    self.signature(ty, Purpose::Named);
                }
            }
            Ok(StandAloneSig::Field(ty)) => self.signature(&ty, Purpose::Named),
            Ok(StandAloneSig::Method(sig)) => self.method_signature(&sig),
            Err(_) => {}
        }
    }

    /// Marks what the method's signature at `at` uses.
    fn method_signature_at(&mut self, at: BlobIndex) {
        // (Many methods have the same.)
        if self.signatures.insert(at.0)
            && let Ok(sig) = self.md.blob(at).and_then(signature::parse_method_sig)
        {
            self.method_signature(&sig);
        }
    }

    fn method_signature(&mut self, sig: &MethodSig) {
        for ty in std::iter::once(&sig.ret).chain(&sig.params) {
            self.signature(ty, Purpose::Named);
        }
    }

    /// Marks the types in `ty`, used for `purpose`. (As deep as a signature may
    /// be, which its parser limits.)
    fn signature(&mut self, ty: &TypeSig, purpose: Purpose) {
        match ty {
            TypeSig::Primitive(_) | TypeSig::Var(_) | TypeSig::MVar(_) => {}
            TypeSig::Ptr(ty)
            | TypeSig::ByRef(ty)
            | TypeSig::Pinned(ty)
            | TypeSig::SzArray(ty)
            | TypeSig::Array(ty, _) => self.signature(ty, purpose),
            TypeSig::ValueType(token) | TypeSig::Class(token) => self.token(*token, purpose),
            TypeSig::GenericInst { ty, args, .. } => {
                self.token(*ty, purpose);
                for (n, arg) in args.iter().enumerate() {
                    let purpose = match purpose {
                        Purpose::Named | Purpose::Made if !self.parameters.is_reflected(*ty, n) => {
                            Purpose::Made
                        }
                        _ => Purpose::Reflected,
                    };
                    self.signature(arg, purpose);
                }
            }
            TypeSig::FnPtr(sig) => self.method_signature(sig),
            TypeSig::Modified { modifier, ty, .. } => {
                self.token(*modifier, Purpose::Named);
                self.signature(ty, purpose);
            }
        }
    }

    /// Marks what the generic parameters of `of` use.
    fn generic_params(&mut self, of: Token) {
        let md = self.md;
        for p in md.generic_params(of) {
            self.attributes(Token::new(TableId::GenericParam, p));
            for c in md.generic_param_constraints(p) {
                if let Some(c) = md.row::<GenericParamConstraintRow>(c) {
                    self.token(c.constraint.token_or_null(), Purpose::Named);
                }
            }
        }
    }

    fn attribute_type(&self, a: &CustomAttributeRow) -> Option<String> {
        attribute_type(self.md, a)
    }

    /// Marks what the attributes of `of` use.
    fn attributes(&mut self, of: Token) {
        let md = self.md;
        for rid in md.custom_attributes(of) {
            let Some(a) = md.row::<CustomAttributeRow>(rid) else {
                continue;
            };
            // (Its properties are set by their names.)
            let made_by = a.ty.token_or_null();
            self.token(made_by, Purpose::Named);
            let own = match made_by.table() {
                Some(TableId::MethodDef) => md.method_owner(made_by.rid()),
                _ => None,
            };
            let Ok(value) = md.custom_attribute_value(rid, &self.enums) else {
                if let Some(own) = own {
                    self.whole(own);
                }
                continue;
            };
            for n in value.named.iter().filter(|_| own.is_some()) {
                self.set_by_name(own, &n.name);
            }
            let ty = self.attribute_type(&a).unwrap_or_default();
            let names_members = ty.ends_with(".DynamicDependencyAttribute");
            if ty.ends_with(".DebuggerDisplayAttribute") && of.table() == Some(TableId::TypeDef) {
                self.displayed(of.rid(), &value);
            }
            if ty.ends_with(".UnsafeAccessorAttribute") && of.table() == Some(TableId::MethodDef) {
                self.accessed(of.rid(), &value);
            }
            let named = value.named.iter().map(|n| &n.arg);
            for arg in value.fixed.iter().chain(named) {
                self.argument(arg, names_members);
            }
        }
    }

    /// Marks what sets the field or property called `name` of the type `ty`,
    /// or of its base types.
    fn set_by_name(&mut self, ty: Option<u32>, name: &str) {
        let mut at = ty;
        // (A damaged file's may go round.)
        for _ in 0..256 {
            let Some(ty) = at else { break };
            for token in index::members_of(self.md, ty, name) {
                if token.table() != Some(TableId::Property) {
                    self.member(token);
                    continue;
                }
                for s in self.md.method_semantics(token) {
                    let s = self.md.row::<MethodSemanticsRow>(s);
                    if let Some(s) = s.filter(|s| s.semantics & SETTER != 0) {
                        self.method(s.method);
                    }
                }
            }
            let row = self.md.row::<TypeDefRow>(ty);
            at = row.and_then(|t| index::definition(self.md, t.extends.token_or_null()));
        }
    }

    /// Marks what the method `rid` stands for (`[UnsafeAccessor]`): the
    /// member of its first parameter's type that has its name, or the one
    /// given; or what makes the type it returns.
    fn accessed(&mut self, rid: u32, value: &CustomAttributeValue) {
        let md = self.md;
        let Some(row) = md.row::<MethodDefRow>(rid) else {
            return;
        };
        let sig = md.blob(row.signature);
        let Ok(sig) = sig.and_then(signature::parse_method_sig) else {
            return;
        };
        let given = value.named.iter().find(|n| n.name == "Name");
        let name = match given.map(|n| &n.arg.value) {
            Some(CaValue::String(Some(name))) => name.clone(),
            _ => md.string(row.name).into_owned(),
        };
        for (ty, name) in [
            (sig.params.first(), name.as_str()),
            (Some(&sig.ret), ".ctor"),
        ] {
            let ty = match ty {
                Some(TypeSig::ByRef(ty)) => ty,
                Some(ty) => ty,
                None => continue,
            };
            if let TypeSig::Class(token) | TypeSig::ValueType(token) = ty
                && let Some(own) = index::definition(md, *token)
            {
                self.member_of(own, name);
            }
        }
    }

    /// Marks the members of `ty` that a debugger shows it by
    /// (`{Name,nq} of {Count()}`).
    fn displayed(&mut self, ty: u32, value: &CustomAttributeValue) {
        let named = value.named.iter().map(|n| &n.arg);
        for arg in value.fixed.iter().chain(named) {
            let CaValue::String(Some(text)) = &arg.value else {
                continue;
            };
            for part in text.split('{').skip(1) {
                let is_part = |c: char| c.is_alphanumeric() || c == '_';
                let name = &part[..part.find(|c| !is_part(c)).unwrap_or(part.len())];
                self.member_of(ty, name);
            }
        }
    }

    /// Marks what an attribute's argument names.
    fn argument(&mut self, arg: &CaArgument, names_members: bool) {
        match &arg.value {
            CaValue::String(Some(text)) => {
                // (Text that names a type does so with its namespace.)
                let is_type = matches!(arg.ty, CaType::Type(_)) || text.contains('.');
                if names_members {
                    // (`Name(Parameters)`, as documentation has it.)
                    self.named(text.split('(').next().unwrap_or(text));
                } else if is_type {
                    let index = self.index;
                    for &ty in index.types(text) {
                        self.whole(ty);
                    }
                }
            }
            CaValue::Array(Some(all)) => {
                for arg in all {
                    self.argument(arg, names_members);
                }
            }
            _ => {}
        }
    }
}

/// The name of an attribute's type.
fn attribute_type(md: &Metadata<'_>, a: &CustomAttributeRow) -> Option<String> {
    let made_by = a.ty.token_or_null();
    let of = match made_by.table()? {
        TableId::MethodDef => Token::new(TableId::TypeDef, md.method_owner(made_by.rid())?),
        TableId::MemberRef => md.row::<MemberRefRow>(made_by.rid())?.class.token_or_null(),
        _ => return None,
    };
    index::type_name(md, of)
}

/// Whether another assembly can see the type `rid`; `internals`: one that sees
/// internal types.
fn is_visible(md: &Metadata<'_>, rid: u32, internals: bool) -> bool {
    let mut at = rid;
    // (A damaged file's may be in each other.)
    for _ in 0..64 {
        let Some(t) = md.row::<TypeDefRow>(at) else {
            return false;
        };
        let is_seen = match t.flags & 7 {
            // (Internal.)
            0 => return internals,
            1 => return true,
            // (Nested: public, private, protected, internal, private protected,
            // and protected internal.)
            2 | 4 | 7 => true,
            3 => false,
            _ => internals,
        };
        if !is_seen {
            return false;
        }
        match md.enclosing_type(at) {
            Some(outer) => at = outer,
            None => return false,
        }
    }
    false
}

#[cfg(test)]
mod unused {
    // (Rows a damaged file names are none.)
    #[test]
    fn a_row_that_is_not_there_is_not_used() {
        let mut all = vec![false; 2];
        assert!(!super::mark(&mut all, 0) && !super::mark(&mut all, 9));
        assert!(super::mark(&mut all, 1) && !super::mark(&mut all, 1));
        assert!(super::has(&all, 1) && !super::has(&all, 9));
    }
}
