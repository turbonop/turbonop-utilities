//! Which generic parameters of an assembly's types and methods reflection is
//! given: what is an argument for one is used with all of its members.
//!
//! One is if code takes its `Type` (`typeof(T)`), or gives it to another
//! assembly's generic method (a serializer's), or if it says so itself
//! (`[DynamicallyAccessedMembers]`); or if it is an argument for one that is.

use turbonop_clr::attributes::{CaValue, EnumTypes};
use turbonop_clr::signature::{self, TypeSig};
use turbonop_clr::tables::{
    CustomAttributeRow, GenericParamRow, MemberRefRow, MethodSpecRow, TableId, TypeDefRow,
    TypeSpecRow,
};
use turbonop_clr::{CliImage, Metadata, Token};
use turbonop_hash::{Map, Set};
use turbonop_msil::{Operand, instructions};

use super::index;

/// `ldtoken`.
const LDTOKEN: u16 = 0xD0;

/// A generic parameter: whose (a TypeDef or MethodDef), and its number.
type Parameter = (Token, u32);

pub(super) struct Parameters(Set<Parameter>);

impl Parameters {
    /// Those of `image`; `overriders`: each method that overrides or
    /// implements another, which has the same parameters.
    pub(super) fn of(
        image: &CliImage<'_>,
        overriders: impl Iterator<Item = (u32, u32)>,
        of_attribute: impl Fn(&CustomAttributeRow) -> Option<String>,
    ) -> Self {
        let md = image.metadata();
        let mut flow = Flow {
            md,
            reflected: Set::default(),
            given: Map::default(),
            scope: (Token(0), Token(0)),
        };
        flow.annotated(of_attribute);
        for (rid, t) in md.tables().iter::<TypeDefRow>() {
            let own = Token::new(TableId::TypeDef, rid);
            flow.scope = (own, own);
            flow.token(t.extends.token_or_null());
        }
        for (rid, body) in image.method_bodies() {
            let (Ok(body), Some(owner)) = (body, md.method_owner(rid)) else {
                continue;
            };
            flow.scope = (
                Token::new(TableId::TypeDef, owner),
                Token::new(TableId::MethodDef, rid),
            );
            for (_, i) in instructions(body.code).flatten() {
                let Operand::Token(token) = i.operand() else {
                    continue;
                };
                match i.opcode().value() {
                    LDTOKEN => flow.taken(Token(token)),
                    _ => flow.token(Token(token)),
                }
            }
        }
        for (by, of) in overriders {
            let method = |rid| Token::new(TableId::MethodDef, rid);
            for n in 0..md.generic_params(method(by)).len() as u64 {
                let n = u32::try_from(n).unwrap_or(u32::MAX);
                flow.gives((method(by), n), (method(of), n));
            }
        }
        flow.finish()
    }

    /// Whether what is argument `number` for `of` is given to reflection.
    pub(super) fn is_reflected(&self, of: Token, number: usize) -> bool {
        u32::try_from(number).is_ok_and(|n| self.0.contains(&(of, n)))
    }
}

struct Flow<'a, 'd> {
    md: &'a Metadata<'d>,
    reflected: Set<Parameter>,
    /// The parameters that are arguments, or in one, for each.
    given: Map<Parameter, Vec<Parameter>>,
    /// The type and method whose parameters a signature means.
    scope: (Token, Token),
}

impl Flow<'_, '_> {
    /// Those with an attribute that says so. (One that asks for a constructor
    /// alone is as `new()` is.)
    fn annotated(&mut self, of_attribute: impl Fn(&CustomAttributeRow) -> Option<String>) {
        const NAME: &str = "System.Diagnostics.CodeAnalysis.DynamicallyAccessedMembersAttribute";
        const CONSTRUCTOR: u64 = 1;
        let md = self.md;
        let enums = EnumTypes::of(md);
        for (rid, p) in md.tables().iter::<GenericParamRow>() {
            for a in md.custom_attributes(Token::new(TableId::GenericParam, rid)) {
                let row = md.row::<CustomAttributeRow>(a);
                if row.and_then(|r| of_attribute(&r)).as_deref() != Some(NAME) {
                    continue;
                }
                let value = md.custom_attribute_value(a, &enums).ok();
                let members = value.and_then(|v| number(&v.fixed.first()?.value));
                if !matches!(members, Some(0 | CONSTRUCTOR)) {
                    let own = (p.owner.token_or_null(), u32::from(p.number));
                    self.reflected.insert(own);
                }
            }
        }
    }

    fn gives(&mut self, to: Parameter, from: Parameter) {
        self.given.entry(to).or_default().push(from);
    }

    /// The parameters in `ty`.
    fn within(&self, ty: &TypeSig, out: &mut Vec<Parameter>) {
        match ty {
            TypeSig::Var(n) => out.push((self.scope.0, *n)),
            TypeSig::MVar(n) => out.push((self.scope.1, *n)),
            TypeSig::Ptr(ty)
            | TypeSig::ByRef(ty)
            | TypeSig::Pinned(ty)
            | TypeSig::SzArray(ty)
            | TypeSig::Array(ty, _)
            | TypeSig::Modified { ty, .. } => self.within(ty, out),
            TypeSig::GenericInst { args, .. } => {
                for arg in args {
                    self.within(arg, out);
                }
            }
            _ => {}
        }
    }

    /// `ty` is argument `number` for `of`; or, for `None`, reflection's.
    fn argument(&mut self, ty: &TypeSig, of: Option<Parameter>) {
        let mut all = Vec::new();
        self.within(ty, &mut all);
        for from in all {
            match of {
                Some(to) => self.gives(to, from),
                None => {
                    self.reflected.insert(from);
                }
            }
        }
        self.instances(ty);
    }

    /// The arguments for this assembly's generic types in `ty`.
    fn instances(&mut self, ty: &TypeSig) {
        match ty {
            TypeSig::Ptr(ty)
            | TypeSig::ByRef(ty)
            | TypeSig::Pinned(ty)
            | TypeSig::SzArray(ty)
            | TypeSig::Array(ty, _)
            | TypeSig::Modified { ty, .. } => self.instances(ty),
            TypeSig::GenericInst { ty, args, .. } => {
                for (n, arg) in args.iter().enumerate() {
                    if ty.table() == Some(TableId::TypeDef)
                        && let Ok(n) = u32::try_from(n)
                    {
                        self.argument(arg, Some((*ty, n)));
                    } else {
                        self.instances(arg);
                    }
                }
            }
            _ => {}
        }
    }

    fn type_spec(&self, token: Token) -> Option<TypeSig> {
        let of = |s: TypeSpecRow| self.md.blob(s.signature).ok();
        match token.table()? {
            TableId::TypeSpec => {
                signature::parse_type_spec(self.md.row(token.rid()).and_then(of)?).ok()
            }
            _ => None,
        }
    }

    /// Code takes the `Type` of what `token` is.
    fn taken(&mut self, token: Token) {
        match self.type_spec(token) {
            Some(ty) => self.argument(&ty, None),
            None => self.token(token),
        }
    }

    /// Code, or a table, names `token`.
    fn token(&mut self, token: Token) {
        let md = self.md;
        match token.table() {
            Some(TableId::TypeSpec) => {
                if let Some(ty) = self.type_spec(token) {
                    self.instances(&ty);
                }
            }
            Some(TableId::MemberRef) => {
                if let Some(r) = md.row::<MemberRefRow>(token.rid())
                    && let Some(ty) = self.type_spec(r.class.token_or_null())
                {
                    self.instances(&ty);
                }
            }
            Some(TableId::MethodSpec) => {
                let Some(s) = md.row::<MethodSpecRow>(token.rid()) else {
                    return;
                };
                let method = s.method.token_or_null();
                // (Not another MethodSpec: a damaged file's.)
                if method.table() == Some(TableId::MethodSpec) {
                    return;
                }
                self.token(method);
                if index::is_new(md, method) {
                    return;
                }
                let own = index::method(md, method).map(|m| Token::new(TableId::MethodDef, m));
                let args = md.blob(s.instantiation);
                let args = args.and_then(signature::parse_method_spec);
                for (n, arg) in args.iter().flatten().enumerate() {
                    let of = own.zip(u32::try_from(n).ok());
                    self.argument(arg, of);
                }
            }
            _ => {}
        }
    }

    /// All that are arguments for one that is, too.
    fn finish(self) -> Parameters {
        let mut all = self.reflected;
        let mut waiting: Vec<Parameter> = all.iter().copied().collect();
        while let Some(to) = waiting.pop() {
            for from in self.given.get(&to).into_iter().flatten() {
                if all.insert(*from) {
                    waiting.push(*from);
                }
            }
        }
        Parameters(all)
    }
}

/// The number `value` is (an enumeration's).
fn number(value: &CaValue) -> Option<u64> {
    match value {
        CaValue::Int(n) => u64::try_from(*n).ok(),
        CaValue::UInt(n) => Some(*n),
        _ => None,
    }
}
