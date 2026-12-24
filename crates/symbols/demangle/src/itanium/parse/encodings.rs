// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! Encodings, special names, and substitutions.

use super::*;

impl<'a> Parser<'a> {
    // -- Special names and encodings --

    /// Skips a `<call-offset>`; `false` if malformed.
    pub(super) fn parse_call_offset(&mut self) -> bool {
        if self.consume_char(b'h') {
            return !self.parse_number(true).is_empty() && self.consume_char(b'_');
        }
        if self.consume_char(b'v') {
            return !self.parse_number(true).is_empty()
                && self.consume_char(b'_')
                && !self.parse_number(true).is_empty()
                && self.consume_char(b'_');
        }
        false
    }

    pub(super) fn special(&mut self, special: &'static [u8], child: NodeId) -> Option<NodeId> {
        self.make(Node::SpecialName { special, child })
    }

    pub(super) fn parse_special_name(&mut self) -> Option<NodeId> {
        match self.look(0) {
            b'T' => match self.look(1) {
                b'A' => {
                    self.pos += 2;
                    let a = self.parse_template_arg()?;
                    self.special(b"template parameter object for ", a)
                }
                b'V' => {
                    self.pos += 2;
                    let t = self.parse_type()?;
                    self.special(b"vtable for ", t)
                }
                b'T' => {
                    self.pos += 2;
                    let t = self.parse_type()?;
                    self.special(b"VTT for ", t)
                }
                b'I' => {
                    self.pos += 2;
                    let t = self.parse_type()?;
                    self.special(b"typeinfo for ", t)
                }
                b'S' => {
                    self.pos += 2;
                    let t = self.parse_type()?;
                    self.special(b"typeinfo name for ", t)
                }
                b'c' => {
                    self.pos += 2;
                    if !self.parse_call_offset() || !self.parse_call_offset() {
                        return None;
                    }
                    let e = self.parse_encoding(true)?;
                    self.special(b"covariant return thunk to ", e)
                }
                b'C' => {
                    self.pos += 2;
                    let first = self.parse_type()?;
                    if self.parse_number(true).is_empty() || !self.consume_char(b'_') {
                        return None;
                    }
                    let second = self.parse_type()?;
                    self.make(Node::CtorVtableSpecialName {
                        first: second,
                        second: first,
                    })
                }
                b'W' => {
                    self.pos += 2;
                    let n = self.parse_name(None)?;
                    self.special(b"thread-local wrapper routine for ", n)
                }
                b'H' => {
                    self.pos += 2;
                    let n = self.parse_name(None)?;
                    self.special(b"thread-local initialization routine for ", n)
                }
                _ => {
                    self.pos += 1;
                    let virt = self.look(0) == b'v';
                    if !self.parse_call_offset() {
                        return None;
                    }
                    let e = self.parse_encoding(true)?;
                    if virt {
                        self.special(b"virtual thunk to ", e)
                    } else {
                        self.special(b"non-virtual thunk to ", e)
                    }
                }
            },
            b'G' => match self.look(1) {
                b'V' => {
                    self.pos += 2;
                    let n = self.parse_name(None)?;
                    self.special(b"guard variable for ", n)
                }
                b'R' => {
                    self.pos += 2;
                    let n = self.parse_name(None)?;
                    let parsed_seq = self.parse_seq_id().is_some();
                    if !self.consume_char(b'_') && parsed_seq {
                        return None;
                    }
                    self.special(b"reference temporary for ", n)
                }
                b'I' => {
                    self.pos += 2;
                    let mut module = None;
                    if !self.parse_module_name_opt(&mut module) {
                        return None;
                    }
                    let m = module?;
                    self.special(b"initializer for module ", m)
                }
                _ => None,
            },
            _ => None,
        }
    }

    pub(super) fn resolve_forward_refs(&mut self, begin: usize) -> bool {
        for i in begin..self.forward_refs.len() {
            let (slot, index) = self.forward_refs[i];
            let Some(&tp) = self.tparams.first() else {
                return false;
            };
            let Some(list) = self.tparam_list(tp) else {
                return false;
            };
            let Some(&target) = list.get(index as usize) else {
                return false;
            };
            self.ast.forward[slot as usize] = Some(target);
        }
        self.forward_refs.truncate(begin);
        true
    }

    pub(super) fn parse_encoding(&mut self, parse_params: bool) -> Option<NodeId> {
        self.deeper(Goal::Encoding(parse_params), None, |p, _| {
            p.with_saved_template_params(|p| p.parse_encoding_inner(parse_params))
        })
    }

    pub(super) fn is_end_of_encoding(&self) -> bool {
        self.num_left() == 0 || matches!(self.look(0), b'E' | b'.' | b'_')
    }

    pub(super) fn parse_encoding_inner(&mut self, parse_params: bool) -> Option<NodeId> {
        if self.look(0) == b'G' || self.look(0) == b'T' {
            return self.parse_special_name();
        }
        let mut state = NameState {
            ctor_dtor_conversion: false,
            ends_with_template_args: false,
            cv: 0,
            ref_qual: RefQual::None,
            forward_refs_begin: self.forward_refs.len(),
            explicit_object_param: false,
        };
        let name = self.parse_name(Some(&mut state))?;
        if !self.resolve_forward_refs(state.forward_refs_begin) {
            return None;
        }
        if self.is_end_of_encoding() {
            return Some(name);
        }
        if !parse_params {
            self.pos = self.end;
            return Some(name);
        }
        let mut attrs = None;
        if self.consume_if(b"Ua9enable_ifI") {
            let begin = self.names.len();
            while !self.consume_char(b'E') {
                let a = self.parse_template_arg()?;
                self.names.push(a);
            }
            let l = self.pop_trailing(begin);
            attrs = Some(self.make(Node::EnableIfAttr(l))?);
        }
        let mut ret = None;
        if !state.ctor_dtor_conversion && state.ends_with_template_args {
            ret = Some(self.parse_type()?);
        }
        let mut params = List::default();
        if !self.consume_char(b'v') {
            let begin = self.names.len();
            loop {
                let mut ty = self.parse_type()?;
                if state.explicit_object_param && begin == self.names.len() {
                    ty = self.make(Node::ExplicitObjectParameter(ty))?;
                }
                self.names.push(ty);
                if self.is_end_of_encoding() || self.look(0) == b'Q' {
                    break;
                }
            }
            params = self.pop_trailing(begin);
        }
        let mut requires = None;
        if self.consume_char(b'Q') {
            requires = Some(self.parse_constraint_expr()?);
        }
        self.make(Node::FunctionEncoding {
            ret,
            name,
            params,
            attrs,
            requires,
            cv: state.cv,
            ref_qual: state.ref_qual,
        })
    }

    // -- Substitutions and template parameters --

    pub(super) fn parse_substitution(&mut self) -> Option<NodeId> {
        if !self.consume_char(b'S') {
            return None;
        }
        if self.look(0).is_ascii_lowercase() {
            let kind = match self.look(0) {
                b'a' => SpecialSub::Allocator,
                b'b' => SpecialSub::BasicString,
                b'd' => SpecialSub::Iostream,
                b'i' => SpecialSub::Istream,
                b'o' => SpecialSub::Ostream,
                b's' => SpecialSub::String,
                _ => return None,
            };
            self.pos += 1;
            let sub = self.make(Node::SpecialSubstitution(kind))?;
            let tagged = self.parse_abi_tags(sub)?;
            if tagged != sub {
                self.subs.push(tagged);
            }
            return Some(tagged);
        }
        if self.consume_char(b'_') {
            return self.subs.first().copied();
        }
        let index = self.parse_seq_id()?.checked_add(1)?;
        if !self.consume_char(b'_') {
            return None;
        }
        self.subs.get(index).copied()
    }
}
