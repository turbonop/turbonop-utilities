//! .NET assemblies: what the tokens in a method's IL refer to, and
//! fingerprints of IL, with what it refers to by name, not by the row
//! numbers a build gives them.

use turbonop_cil::{Operand, instructions};
use turbonop_clr::body::{ClauseKind, MethodBody};
use turbonop_clr::signature::{self, TypeSig};
use turbonop_clr::tables::{
    FieldRVARow, FieldRow, MemberRefRow, MethodDefRow, MethodSpecRow, StandAloneSigRow, TableId,
    TypeSpecRow,
};
use turbonop_clr::{CliImage, Metadata, Token};
use turbonop_debuginfo::clr_backend::{ClrInfo, Method};
use turbonop_fingerprint::Item;
use turbonop_hash::Map as HashMap;
use turbonop_xref::Edge;

use crate::wasm_fingerprint::Places;

/// A managed image's methods and fields, by their tokens and their
/// addresses.
pub struct Assembly<'d> {
    info: ClrInfo<'d>,
    /// Each method with IL, and field with initial data: its address.
    addresses: HashMap<Token, u64>,
}

/// A method's IL that refers to something in the image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reference {
    /// The instruction's address.
    pub from: u64,
    /// What it refers to: a method's body, or a field's data.
    pub to: u64,
    /// How.
    pub kind: Edge,
}

impl<'d> Assembly<'d> {
    /// Reads `image`; none, if it isn't managed.
    pub fn of(image: &turbonop_image::AnyImage<'d>) -> Option<Self> {
        let info = ClrInfo::of_image(image.pe()?).ok()?;
        let md = info.image()?.metadata();
        // (Every method's own body, those that share one too.)
        let methods = md.tables().iter::<MethodDefRow>();
        let mut addresses: HashMap<Token, u64> = methods
            .filter(|(_, m)| m.rva != 0)
            .map(|(rid, m)| (Token::new(TableId::MethodDef, rid), u64::from(m.rva)))
            .collect();
        for (_, r) in md.tables().iter::<FieldRVARow>() {
            if r.rva != 0 {
                addresses.insert(Token::new(TableId::Field, r.field), u64::from(r.rva));
            }
        }
        Some(Self { info, addresses })
    }

    /// The image.
    pub fn image(&self) -> Option<&CliImage<'d>> {
        self.info.image()
    }

    /// Its methods with IL, by address.
    pub fn methods(&self) -> &[Method] {
        self.info.methods()
    }

    /// The method or field of this image `token` is, through a generic
    /// one's instantiation (MethodSpec, or MemberRef by its type, name, and
    /// signature); none, for another assembly's.
    pub fn definition(&self, token: Token) -> Option<Token> {
        let md = self.image()?.metadata();
        match token.table()? {
            TableId::MethodDef | TableId::Field => Some(token),
            TableId::MethodSpec => {
                let method = md.row::<MethodSpecRow>(token.rid())?.method.token_or_null();
                // (Not another MethodSpec: a damaged file's.)
                match method.table()? {
                    TableId::MethodDef => Some(method),
                    TableId::MemberRef => member(md, method.rid()),
                    _ => None,
                }
            }
            TableId::MemberRef => member(md, token.rid()),
            _ => None,
        }
    }

    /// Where what `token` names is, if it is in the image.
    pub fn address(&self, token: Token) -> Option<u64> {
        self.addresses.get(&self.definition(token)?).copied()
    }

    /// What `method`'s IL refers to in the image.
    pub fn references(&self, method: &Method) -> Vec<Reference> {
        let body = self.image().and_then(|i| i.method_body(method.rid).ok()?);
        let Some(body) = body else {
            return Vec::new();
        };
        instructions(body.code)
            .flatten()
            .filter_map(|(offset, i)| {
                let Operand::Token(token) = i.operand() else {
                    return None;
                };
                Some(Reference {
                    from: method.code + u64::from(offset),
                    to: self.address(Token(token))?,
                    kind: match i.opcode().value() {
                        // call, callvirt, newobj
                        0x28 | 0x6F | 0x73 => Edge::Call,
                        // jmp
                        0x27 => Edge::Jump,
                        _ => Edge::Address,
                    },
                })
            })
            .collect()
    }

    /// The fingerprint of the method at `address`: its instructions,
    /// locals, and exception clauses, what they name by name.
    pub fn code(&self, address: u64, places: &impl Places) -> Option<Item> {
        let image = self.image()?;
        let md = image.metadata();
        let all = self.methods();
        let i = all.binary_search_by_key(&address, |m| m.addr).ok()?;
        let body = image.method_body(all[i].rid).ok()??;
        let mut own = Vec::new();
        let mut refs = Vec::new();
        self.frame(&body, md, &mut own);
        for i in instructions(body.code) {
            let (offset, i) = match i {
                Ok(i) => i,
                // (What isn't code: as it is.)
                Err(e) => {
                    own.extend_from_slice(format!("{e}\0").as_bytes());
                    continue;
                }
            };
            let Operand::Token(token) = i.operand() else {
                let at = offset as usize;
                let end = at.saturating_add(i.len() as usize);
                own.extend_from_slice(body.code.get(at..end).unwrap_or(&[]));
                continue;
            };
            let token = Token(token);
            own.extend_from_slice(&i.opcode().value().to_le_bytes());
            // (An instantiation's arguments are part of what it is.)
            let whole = matches!(token.table(), Some(TableId::MethodDef | TableId::Field));
            if let Some(n) = self
                .address(token)
                .filter(|_| whole)
                .and_then(|a| places.function(a).or_else(|| places.data(a).map(|p| p.0)))
            {
                own.push(b'r');
                refs.push(n);
            } else {
                name(md, token, &mut own);
            }
        }
        let mut item = turbonop_fingerprint::data(&own, own.len() as u64, &[]);
        item.refs = refs;
        Some(item)
    }

    /// What a body has besides its instructions.
    fn frame(&self, body: &MethodBody<'_>, md: &Metadata<'_>, own: &mut Vec<u8>) {
        own.push(u8::from(body.init_locals()));
        own.extend_from_slice(&body.max_stack.to_le_bytes());
        if body.local_var_sig.table() == Some(TableId::StandAloneSig)
            && let Some(s) = md.row::<StandAloneSigRow>(body.local_var_sig.rid())
            && let Ok(locals) = md.blob(s.signature).and_then(signature::parse_local_sig)
        {
            for ty in &locals {
                let ty = md.type_sig_name(ty).unwrap_or_default();
                own.extend_from_slice(ty.as_bytes());
                own.push(0);
            }
        }
        for c in &body.clauses {
            for v in [
                c.try_offset,
                c.try_length,
                c.handler_offset,
                c.handler_length,
            ] {
                own.extend_from_slice(&v.to_le_bytes());
            }
            match c.kind {
                ClauseKind::Catch(ty) => name(md, ty, own),
                other => own.extend_from_slice(format!("{other:?}\0").as_bytes()),
            }
        }
    }
}

/// What `token` names, as text (or its number, if nothing).
fn name(md: &Metadata<'_>, token: Token, own: &mut Vec<u8>) {
    own.push(b'n');
    match md.token_text(token, true) {
        Some(text) => own.extend_from_slice(text.as_bytes()),
        None => own.extend_from_slice(&token.0.to_le_bytes()),
    }
    own.push(0);
}

/// The method or field of this module a MemberRef names: of one of its
/// types, or an instantiation of one.
fn member(md: &Metadata<'_>, rid: u32) -> Option<Token> {
    let r: MemberRefRow = md.row(rid)?;
    let parent = r.class.token_or_null();
    let owner = match parent.table()? {
        // (A vararg call site's: the method itself.)
        TableId::MethodDef => return Some(parent),
        TableId::TypeDef => parent,
        TableId::TypeSpec => {
            let s: TypeSpecRow = md.row(parent.rid())?;
            match signature::parse_type_spec(md.blob(s.signature).ok()?).ok()? {
                TypeSig::GenericInst { ty, .. } => ty,
                _ => return None,
            }
        }
        _ => return None,
    };
    if owner.table() != Some(TableId::TypeDef) {
        return None;
    }
    let (name, sig) = (md.string(r.name), md.blob(r.signature).ok()?);
    if md.member_ref_is_field(rid) {
        let is_it = |&f: &u32| {
            md.row::<FieldRow>(f)
                .is_some_and(|f| md.string(f.name) == name && md.blob(f.signature) == Ok(sig))
        };
        let found = md.type_fields(owner.rid()).find(is_it)?;
        return Some(Token::new(TableId::Field, found));
    }
    let is_it = |&m: &u32| {
        md.row::<MethodDefRow>(m)
            .is_some_and(|m| md.string(m.name) == name && md.blob(m.signature) == Ok(sig))
    };
    let found = md.type_methods(owner.rid()).find(is_it)?;
    Some(Token::new(TableId::MethodDef, found))
}
