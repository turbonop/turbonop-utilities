// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/OldDemangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Names: identifiers, substitutions, and the types and contexts they name.

use super::*;

impl OldDemangler<'_, '_> {
    pub(super) fn demangle_decl_name(&mut self, depth: u32) -> N {
        if self.next_if(b'L') {
            let discriminator = self.demangle_index_as_node(Kind::Number)?;
            let name = self.demangle_identifier(depth + 1, None)?;
            let local = self.create(Kind::LocalDeclName)?;
            self.add(local, discriminator);
            self.add(local, name);
            return Some(local);
        }
        if self.next_if(b'P') {
            let discriminator = self.demangle_identifier(depth + 1, None)?;
            let name = self.demangle_identifier(depth + 1, None)?;
            let private = self.create(Kind::PrivateDeclName)?;
            self.add(private, discriminator);
            self.add(private, name);
            return Some(private);
        }
        self.demangle_identifier(depth + 1, None)
    }

    pub(super) fn demangle_identifier(&mut self, _depth: u32, kind: Option<Kind>) -> N {
        if self.is_empty() {
            return None;
        }
        let is_punycoded = self.next_if(b'X');
        let mut kind = kind;
        let mut is_operator = false;
        if self.next_if(b'o') {
            is_operator = true;
            if kind.is_some() {
                return None;
            }
            kind = Some(match self.next() {
                b'p' => Kind::PrefixOperator,
                b'P' => Kind::PostfixOperator,
                b'i' => Kind::InfixOperator,
                _ => return None,
            });
        }
        let kind = kind.unwrap_or(Kind::Identifier);
        let length = self.demangle_natural()?;
        if !self.has_at_least(length) {
            return None;
        }
        let start = self.pos;
        self.pos += length as usize;
        let raw = &self.text[start..self.pos];
        let decoded;
        let identifier: &[u8] = if is_punycoded {
            decoded = punycode::decode_utf8(raw)?;
            decoded.as_bytes()
        } else {
            raw
        };
        if identifier.is_empty() {
            return None;
        }
        if is_operator {
            //                       abcdefghijklmnopqrstuvwxyz
            const OP_CHAR_TABLE: &[u8; 26] = b"& @/= >    <*!|+?%-~   ^ .";
            let mut op = Vec::with_capacity(identifier.len());
            for &c in identifier {
                if c >= 0x80 {
                    op.push(c);
                    continue;
                }
                if !c.is_ascii_lowercase() {
                    return None;
                }
                let o = OP_CHAR_TABLE[usize::from(c - b'a')];
                if o == b' ' {
                    return None;
                }
                op.push(o);
            }
            return self.create_bytes(kind, &op);
        }
        let identifier = identifier.to_vec();
        self.create_bytes(kind, &identifier)
    }

    pub(super) fn demangle_index(&mut self) -> Option<u64> {
        if self.next_if(b'_') {
            return Some(0);
        }
        let n = self.demangle_natural()?;
        if !self.next_if(b'_') {
            return None;
        }
        Some(n.wrapping_add(1))
    }

    pub(super) fn demangle_index_as_node(&mut self, kind: Kind) -> N {
        let i = self.demangle_index()?;
        self.create_index(kind, i)
    }

    pub(super) fn create_swift_type(&mut self, kind: Kind, name: &str) -> N {
        let ty = self.create(kind)?;
        let m = self.create_text(Kind::Module, STDLIB_NAME)?;
        self.add(ty, m);
        let i = self.create_text(Kind::Identifier, name)?;
        self.add(ty, i);
        Some(ty)
    }

    pub(super) fn demangle_substitution_index(&mut self) -> N {
        if self.is_empty() {
            return None;
        }
        let (kind, name) = match self.peek() {
            b'o' => {
                self.pos += 1;
                return self.create_text(Kind::Module, MANGLING_MODULE_OBJC);
            }
            b'C' => {
                self.pos += 1;
                return self.create_text(Kind::Module, MANGLING_MODULE_CLANG_IMPORTER);
            }
            b'a' => (Kind::Structure, "Array"),
            b'b' => (Kind::Structure, "Bool"),
            b'c' => (Kind::Structure, "UnicodeScalar"),
            b'd' => (Kind::Structure, "Double"),
            b'f' => (Kind::Structure, "Float"),
            b'i' => (Kind::Structure, "Int"),
            b'V' => (Kind::Structure, "UnsafeRawPointer"),
            b'v' => (Kind::Structure, "UnsafeMutableRawPointer"),
            b'P' => (Kind::Structure, "UnsafePointer"),
            b'p' => (Kind::Structure, "UnsafeMutablePointer"),
            b'q' => (Kind::Enum, "Optional"),
            b'Q' => (Kind::Enum, "ImplicitlyUnwrappedOptional"),
            b'R' => (Kind::Structure, "UnsafeBufferPointer"),
            b'r' => (Kind::Structure, "UnsafeMutableBufferPointer"),
            b'S' => (Kind::Structure, "String"),
            b'u' => (Kind::Structure, "UInt"),
            _ => {
                let i = self.demangle_index()?;
                return usize::try_from(i)
                    .ok()
                    .and_then(|i| self.subs.get(i).copied());
            }
        };
        self.pos += 1;
        self.create_swift_type(kind, name)
    }

    fn demangle_module(&mut self, depth: u32) -> N {
        if self.next_if(b's') {
            return self.create_text(Kind::Module, STDLIB_NAME);
        }
        if self.next_if(b'S') {
            let m = self.demangle_substitution_index()?;
            return (self.kind(m) == Kind::Module).then_some(m);
        }
        let m = self.demangle_identifier(depth + 1, Some(Kind::Module))?;
        self.subs.push(m);
        Some(m)
    }

    pub(super) fn demangle_declaration_name(&mut self, kind: Kind, depth: u32) -> N {
        let context = self.demangle_context(depth + 1)?;
        let name = self.demangle_decl_name(depth + 1)?;
        let decl = self.create(kind)?;
        self.add(decl, context);
        self.add(decl, name);
        self.subs.push(decl);
        Some(decl)
    }

    pub(super) fn demangle_protocol_name(&mut self, depth: u32) -> N {
        let proto = self.demangle_protocol_name_impl(depth)?;
        let ty = self.create(Kind::Type)?;
        self.add(ty, proto);
        Some(ty)
    }

    pub(super) fn demangle_protocol_name_given_context(
        &mut self,
        context: NodeId,
        depth: u32,
    ) -> N {
        let name = self.demangle_decl_name(depth + 1)?;
        let proto = self.create(Kind::Protocol)?;
        self.add(proto, context);
        self.add(proto, name);
        self.subs.push(proto);
        Some(proto)
    }

    fn demangle_protocol_name_impl(&mut self, depth: u32) -> N {
        if self.too_deep(depth) {
            return None;
        }
        if self.next_if(b'S') {
            let sub = self.demangle_substitution_index()?;
            return match self.kind(sub) {
                Kind::Protocol => Some(sub),
                Kind::Module => self.demangle_protocol_name_given_context(sub, depth + 1),
                _ => None,
            };
        }
        if self.next_if(b's') {
            let stdlib = self.create_text(Kind::Module, STDLIB_NAME)?;
            return self.demangle_protocol_name_given_context(stdlib, depth + 1);
        }
        self.demangle_declaration_name(Kind::Protocol, depth + 1)
    }

    pub(super) fn demangle_nominal_type(&mut self, depth: u32) -> N {
        if self.too_deep(depth) {
            return None;
        }
        let kind = match self.peek() {
            b'S' => {
                self.pos += 1;
                return self.demangle_substitution_index();
            }
            b'V' => Kind::Structure,
            b'O' => Kind::Enum,
            b'C' => Kind::Class,
            b'P' => Kind::Protocol,
            _ => return None,
        };
        self.pos += 1;
        self.demangle_declaration_name(kind, depth + 1)
    }

    pub(super) fn demangle_context(&mut self, depth: u32) -> N {
        if self.too_deep(depth) || self.is_empty() {
            return None;
        }
        if self.next_if(b'E') {
            let ext = self.create(Kind::Extension)?;
            let def_module = self.demangle_module(depth + 1)?;
            let ty = self.demangle_context(depth + 1)?;
            self.add(ext, def_module);
            self.add(ext, ty);
            return Some(ext);
        }
        if self.next_if(b'e') {
            let ext = self.create(Kind::Extension)?;
            let def_module = self.demangle_module(depth + 1)?;
            let sig = self.demangle_generic_signature(depth + 1, false)?;
            let ty = self.demangle_context(depth + 1)?;
            self.add(ext, def_module);
            self.add(ext, ty);
            self.add(ext, sig);
            return Some(ext);
        }
        if self.next_if(b'S') {
            return self.demangle_substitution_index();
        }
        if self.next_if(b's') {
            return self.create_text(Kind::Module, STDLIB_NAME);
        }
        if self.next_if(b'G') {
            return self.demangle_bound_generic_type(depth + 1);
        }
        if is_start_of_entity(self.peek()) {
            return self.demangle_entity(depth + 1);
        }
        self.demangle_module(depth + 1)
    }

    pub(super) fn demangle_protocol_list(&mut self, depth: u32) -> N {
        let proto_list = self.create(Kind::ProtocolList)?;
        let type_list = self.create(Kind::TypeList)?;
        self.add(proto_list, type_list);
        while !self.next_if(b'_') {
            let p = self.demangle_protocol_name(depth + 1)?;
            self.add(type_list, p);
        }
        Some(proto_list)
    }

    pub(super) fn demangle_protocol_conformance(&mut self, depth: u32) -> N {
        let ty = self.demangle_type(depth + 1)?;
        let protocol = self.demangle_protocol_name(depth + 1)?;
        let context = self.demangle_context(depth + 1)?;
        let c = self.create(Kind::ProtocolConformance)?;
        self.add(c, ty);
        self.add(c, protocol);
        self.add(c, context);
        Some(c)
    }
}
