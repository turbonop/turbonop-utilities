// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! Names: nested, local, unqualified, and unresolved.

use super::*;

impl<'a> Parser<'a> {
    // -- Names --

    pub(super) fn parse_name(&mut self, state: Option<&mut NameState>) -> Option<NodeId> {
        self.deeper(Goal::Name, state, Parser::parse_name_inner)
    }

    pub(super) fn parse_name_inner(&mut self, mut state: Option<&mut NameState>) -> Option<NodeId> {
        if self.look(0) == b'N' {
            return self.parse_nested_name(state);
        }
        if self.look(0) == b'Z' {
            return self.parse_local_name(state);
        }
        let mut is_subst = false;
        let mut result = self.parse_unscoped_name(state.as_deref_mut(), Some(&mut is_subst))?;
        if self.look(0) == b'I' {
            if !is_subst {
                self.subs.push(result);
            }
            let args = self.parse_template_args(state.is_some())?;
            if let Some(st) = state {
                st.ends_with_template_args = true;
            }
            result = self.make(Node::NameWithTemplateArgs { name: result, args })?;
        } else if is_subst {
            return None;
        }
        Some(result)
    }

    pub(super) fn parse_local_name(&mut self, state: Option<&mut NameState>) -> Option<NodeId> {
        if !self.consume_char(b'Z') {
            return None;
        }
        let encoding = self.parse_encoding(true)?;
        if !self.consume_char(b'E') {
            return None;
        }
        if self.consume_char(b's') {
            self.pos = parse_discriminator(self.s, self.pos, self.end);
            let entity = self.name(b"string literal")?;
            return self.make(Node::LocalName { encoding, entity });
        }
        self.with_saved_template_params(|p| {
            if p.consume_char(b'd') {
                p.parse_number(true);
                if !p.consume_char(b'_') {
                    return None;
                }
                let entity = p.parse_name(state)?;
                return p.make(Node::LocalName { encoding, entity });
            }
            let entity = p.parse_name(state)?;
            p.pos = parse_discriminator(p.s, p.pos, p.end);
            p.make(Node::LocalName { encoding, entity })
        })
    }

    pub(super) fn parse_unscoped_name(
        &mut self,
        state: Option<&mut NameState>,
        is_subst: Option<&mut bool>,
    ) -> Option<NodeId> {
        let mut std = None;
        if self.consume_if(b"St") {
            std = Some(self.name(b"std")?);
        }
        let mut res = None;
        let mut module = None;
        if self.look(0) == b'S' {
            let s = self.parse_substitution()?;
            if matches!(self.kind(s), Node::ModuleName { .. }) {
                module = Some(s);
            } else if let (Some(flag), None) = (is_subst, std) {
                res = Some(s);
                *flag = true;
            } else {
                return None;
            }
        }
        if res.is_none() || std.is_some() {
            res = Some(self.parse_unqualified_name(state, std, module)?);
        }
        res
    }

    pub(super) fn parse_unqualified_name(
        &mut self,
        mut state: Option<&mut NameState>,
        scope: Option<NodeId>,
        mut module: Option<NodeId>,
    ) -> Option<NodeId> {
        if !self.parse_module_name_opt(&mut module) {
            return None;
        }
        let member_like_friend = scope.is_some() && self.consume_char(b'F');
        self.consume_char(b'L');
        let c = self.look(0);
        let mut result = if c.is_ascii_digit() && c != b'0' {
            self.parse_source_name()?
        } else if c == b'U' {
            self.parse_unnamed_type_name(state.is_some())?
        } else if self.consume_if(b"DC") {
            let begin = self.names.len();
            loop {
                let b = self.parse_source_name()?;
                self.names.push(b);
                if self.consume_char(b'E') {
                    break;
                }
            }
            let l = self.pop_trailing(begin);
            self.make(Node::StructuredBindingName(l))?
        } else if c == b'C' || c == b'D' {
            let (Some(sc), None) = (scope, module) else {
                return None;
            };
            let mut sc = sc;
            let r = self.parse_ctor_dtor_name(&mut sc, state.as_deref_mut())?;
            // The expanded special substitution becomes the scope.
            return self.finish_unqualified(r, Some(sc), None, member_like_friend);
        } else {
            self.parse_operator_name(state)?
        };
        if let Some(m) = module {
            result = self.make(Node::ModuleEntity {
                module: m,
                name: result,
            })?;
        }
        self.finish_unqualified(result, scope, None, member_like_friend)
    }

    pub(super) fn finish_unqualified(
        &mut self,
        result: NodeId,
        scope: Option<NodeId>,
        module: Option<NodeId>,
        member_like_friend: bool,
    ) -> Option<NodeId> {
        let mut result = result;
        if let Some(m) = module {
            result = self.make(Node::ModuleEntity {
                module: m,
                name: result,
            })?;
        }
        result = self.parse_abi_tags(result)?;
        match scope {
            Some(qual) if member_like_friend => {
                self.make(Node::MemberLikeFriendName { qual, name: result })
            }
            Some(qual) => self.make(Node::NestedName { qual, name: result }),
            None => Some(result),
        }
    }

    /// Returns `false` on a malformed module name.
    pub(super) fn parse_module_name_opt(&mut self, module: &mut Option<NodeId>) -> bool {
        while self.consume_char(b'W') {
            let partition = self.consume_char(b'P');
            let Some(name) = self.parse_source_name() else {
                return false;
            };
            let Some(m) = self.make(Node::ModuleName {
                parent: *module,
                name,
                partition,
            }) else {
                return false;
            };
            *module = Some(m);
            self.subs.push(m);
        }
        true
    }

    pub(super) fn parse_unnamed_type_name(&mut self, has_state: bool) -> Option<NodeId> {
        if has_state {
            self.tparams.clear();
        }
        if self.consume_if(b"Ut") {
            let count = self.parse_number(false);
            if !self.consume_char(b'_') {
                return None;
            }
            return self.make(Node::UnnamedTypeName(count));
        }
        if self.consume_if(b"Ul") {
            let saved_level = self.lambda_level;
            self.lambda_level = self.tparams.len();
            let r = self.with_scoped_list(Parser::parse_lambda);
            self.lambda_level = saved_level;
            return r;
        }
        if self.consume_if(b"Ub") {
            self.parse_number(false);
            if !self.consume_char(b'_') {
                return None;
            }
            return self.name(b"'block-literal'");
        }
        None
    }

    pub(super) fn parse_lambda(&mut self, list: usize) -> Option<NodeId> {
        let begin = self.names.len();
        while self.is_template_param_decl() {
            let t = self.parse_template_param_decl(Some(list))?;
            self.names.push(t);
        }
        let template_params = self.pop_trailing(begin);
        if template_params.is_empty() {
            self.tparams.pop();
        }
        let mut requires1 = None;
        if self.consume_char(b'Q') {
            requires1 = Some(self.parse_constraint_expr()?);
        }
        if !self.consume_char(b'v') {
            loop {
                let p = self.parse_type()?;
                self.names.push(p);
                if self.look(0) == b'E' || self.look(0) == b'Q' {
                    break;
                }
            }
        }
        let params = self.pop_trailing(begin);
        let mut requires2 = None;
        if self.consume_char(b'Q') {
            requires2 = Some(self.parse_constraint_expr()?);
        }
        if !self.consume_char(b'E') {
            return None;
        }
        let count = self.parse_number(false);
        if !self.consume_char(b'_') {
            return None;
        }
        self.make(Node::ClosureTypeName {
            template_params,
            requires1,
            params,
            requires2,
            count,
        })
    }

    pub(super) fn parse_source_name(&mut self) -> Option<NodeId> {
        let len = self.parse_positive_integer()?;
        if self.num_left() < len || len == 0 {
            return None;
        }
        let name = &self.s[self.pos..self.pos + len];
        self.pos += len;
        if name.starts_with(b"_GLOBAL__N") {
            return self.name(b"(anonymous namespace)");
        }
        self.name(name)
    }

    pub(super) fn parse_ctor_dtor_name(
        &mut self,
        so_far: &mut NodeId,
        mut state: Option<&mut NameState>,
    ) -> Option<NodeId> {
        if let Node::SpecialSubstitution(k) = *self.kind(*so_far) {
            *so_far = self.make(Node::ExpandedSpecialSubstitution(k))?;
        }
        if self.consume_char(b'C') {
            let inherited = self.consume_char(b'I');
            let c = self.look(0);
            if !(b'1'..=b'5').contains(&c) {
                return None;
            }
            self.pos += 1;
            if let Some(st) = state.as_deref_mut() {
                st.ctor_dtor_conversion = true;
            }
            if inherited {
                self.parse_name(state)?;
            }
            return self.make(Node::CtorDtorName {
                base: *so_far,
                dtor: false,
                variant: c - b'0',
            });
        }
        let c = self.look(1);
        if self.look(0) == b'D' && matches!(c, b'0' | b'1' | b'2' | b'4' | b'5') {
            self.pos += 2;
            if let Some(st) = state {
                st.ctor_dtor_conversion = true;
            }
            return self.make(Node::CtorDtorName {
                base: *so_far,
                dtor: true,
                variant: c - b'0',
            });
        }
        None
    }

    pub(super) fn parse_nested_name(
        &mut self,
        mut state: Option<&mut NameState>,
    ) -> Option<NodeId> {
        if !self.consume_char(b'N') {
            return None;
        }
        if !self.consume_char(b'H') {
            let cv = self.parse_cv_qualifiers();
            let ref_qual = if self.consume_char(b'O') {
                RefQual::RValue
            } else if self.consume_char(b'R') {
                RefQual::LValue
            } else {
                RefQual::None
            };
            if let Some(st) = state.as_deref_mut() {
                st.cv = cv;
                st.ref_qual = ref_qual;
            }
        } else if let Some(st) = state.as_deref_mut() {
            st.explicit_object_param = true;
        }
        let mut so_far: Option<NodeId> = None;
        while !self.consume_char(b'E') {
            if let Some(st) = state.as_deref_mut() {
                st.ends_with_template_args = false;
            }
            if self.look(0) == b'T' {
                if so_far.is_some() {
                    return None;
                }
                so_far = Some(self.parse_template_param()?);
            } else if self.look(0) == b'I' {
                let sf = so_far?;
                let args = self.parse_template_args(state.is_some())?;
                if matches!(self.kind(sf), Node::NameWithTemplateArgs { .. }) {
                    return None;
                }
                if let Some(st) = state.as_deref_mut() {
                    st.ends_with_template_args = true;
                }
                so_far = Some(self.make(Node::NameWithTemplateArgs { name: sf, args })?);
            } else if self.look(0) == b'D' && (self.look(1) == b't' || self.look(1) == b'T') {
                if so_far.is_some() {
                    return None;
                }
                so_far = Some(self.parse_decltype()?);
            } else {
                let mut module = None;
                if self.look(0) == b'S' {
                    let s = if self.look(1) == b't' {
                        self.pos += 2;
                        self.name(b"std")?
                    } else {
                        self.parse_substitution()?
                    };
                    if matches!(self.kind(s), Node::ModuleName { .. }) {
                        module = Some(s);
                    } else if so_far.is_some() {
                        return None;
                    } else {
                        so_far = Some(s);
                        continue;
                    }
                }
                so_far = Some(self.parse_unqualified_name(state.as_deref_mut(), so_far, module)?);
            }
            let sf = so_far?;
            self.subs.push(sf);
            self.consume_char(b'M');
        }
        let sf = so_far?;
        if self.subs.is_empty() {
            return None;
        }
        self.subs.pop();
        Some(sf)
    }

    pub(super) fn parse_simple_id(&mut self) -> Option<NodeId> {
        let sn = self.parse_source_name()?;
        if self.look(0) == b'I' {
            let args = self.parse_template_args(false)?;
            return self.make(Node::NameWithTemplateArgs { name: sn, args });
        }
        Some(sn)
    }

    pub(super) fn parse_destructor_name(&mut self) -> Option<NodeId> {
        let r = if self.look(0).is_ascii_digit() {
            self.parse_simple_id()?
        } else {
            self.parse_unresolved_type()?
        };
        self.make(Node::DtorName(r))
    }

    pub(super) fn parse_unresolved_type(&mut self) -> Option<NodeId> {
        if self.look(0) == b'T' {
            let tp = self.parse_template_param()?;
            self.subs.push(tp);
            return Some(tp);
        }
        if self.look(0) == b'D' {
            let dt = self.parse_decltype()?;
            self.subs.push(dt);
            return Some(dt);
        }
        self.parse_substitution()
    }

    pub(super) fn parse_base_unresolved_name(&mut self) -> Option<NodeId> {
        if self.look(0).is_ascii_digit() {
            return self.parse_simple_id();
        }
        if self.consume_if(b"dn") {
            return self.parse_destructor_name();
        }
        self.consume_if(b"on");
        let oper = self.parse_operator_name(None)?;
        if self.look(0) == b'I' {
            let args = self.parse_template_args(false)?;
            return self.make(Node::NameWithTemplateArgs { name: oper, args });
        }
        Some(oper)
    }

    pub(super) fn parse_unresolved_name(&mut self, global: bool) -> Option<NodeId> {
        if self.consume_if(b"srN") {
            let mut so_far = self.parse_unresolved_type()?;
            if self.look(0) == b'I' {
                let args = self.parse_template_args(false)?;
                so_far = self.make(Node::NameWithTemplateArgs { name: so_far, args })?;
            }
            while !self.consume_char(b'E') {
                let q = self.parse_simple_id()?;
                so_far = self.make(Node::QualifiedName {
                    qualifier: so_far,
                    name: q,
                })?;
            }
            let base = self.parse_base_unresolved_name()?;
            return self.make(Node::QualifiedName {
                qualifier: so_far,
                name: base,
            });
        }
        if !self.consume_if(b"sr") {
            let mut so_far = self.parse_base_unresolved_name()?;
            if global {
                so_far = self.make(Node::GlobalQualifiedName(so_far))?;
            }
            return Some(so_far);
        }
        let so_far = if self.look(0).is_ascii_digit() {
            let mut so_far: Option<NodeId> = None;
            loop {
                let q = self.parse_simple_id()?;
                so_far = Some(match so_far {
                    Some(sf) => self.make(Node::QualifiedName {
                        qualifier: sf,
                        name: q,
                    })?,
                    None if global => self.make(Node::GlobalQualifiedName(q))?,
                    None => q,
                });
                if self.consume_char(b'E') {
                    break;
                }
            }
            so_far?
        } else {
            let mut sf = self.parse_unresolved_type()?;
            if self.look(0) == b'I' {
                let args = self.parse_template_args(false)?;
                sf = self.make(Node::NameWithTemplateArgs { name: sf, args })?;
            }
            sf
        };
        let base = self.parse_base_unresolved_name()?;
        self.make(Node::QualifiedName {
            qualifier: so_far,
            name: base,
        })
    }

    pub(super) fn parse_abi_tags(&mut self, mut n: NodeId) -> Option<NodeId> {
        while self.consume_char(b'B') {
            let tag = self.parse_bare_source_name();
            if tag.is_empty() {
                return None;
            }
            n = self.make(Node::AbiTagAttr { base: n, tag })?;
        }
        Some(n)
    }

    // -- Numbers --

    /// `<number> ::= [n] <digits>`; empty if there are no digits.
    pub(super) fn parse_number(&mut self, allow_negative: bool) -> &'a [u8] {
        let start = self.pos;
        if allow_negative {
            self.consume_char(b'n');
        }
        if self.num_left() == 0 || !self.look(0).is_ascii_digit() {
            return &[];
        }
        while self.num_left() != 0 && self.look(0).is_ascii_digit() {
            self.pos += 1;
        }
        &self.s[start..self.pos]
    }

    pub(super) fn parse_positive_integer(&mut self) -> Option<usize> {
        if !self.look(0).is_ascii_digit() {
            return None;
        }
        let mut n = 0usize;
        while self.look(0).is_ascii_digit() {
            // Lengths past the input fail anyway; don't overflow.
            n = n
                .saturating_mul(10)
                .saturating_add(usize::from(self.consume() - b'0'));
        }
        Some(n)
    }

    pub(super) fn parse_bare_source_name(&mut self) -> &'a [u8] {
        let save = self.pos;
        let Some(n) = self.parse_positive_integer() else {
            return &[];
        };
        if self.num_left() < n {
            self.pos = save;
            return &[];
        }
        let r = &self.s[self.pos..self.pos + n];
        self.pos += n;
        r
    }

    pub(super) fn parse_cv_qualifiers(&mut self) -> u8 {
        let mut q = 0;
        if self.consume_char(b'r') {
            q |= QUAL_RESTRICT;
        }
        if self.consume_char(b'V') {
            q |= QUAL_VOLATILE;
        }
        if self.consume_char(b'K') {
            q |= QUAL_CONST;
        }
        q
    }

    pub(super) fn parse_seq_id(&mut self) -> Option<usize> {
        let c = self.look(0);
        if !c.is_ascii_digit() && !c.is_ascii_uppercase() {
            return None;
        }
        let mut id = 0usize;
        loop {
            let c = self.look(0);
            let d = if c.is_ascii_digit() {
                c - b'0'
            } else if c.is_ascii_uppercase() {
                c - b'A' + 10
            } else {
                return Some(id);
            };
            id = id.saturating_mul(36).saturating_add(usize::from(d));
            self.pos += 1;
        }
    }
}

/// Skips a `<discriminator>` (`_ <digit>`, `__ <number> _`), or trailing
/// digits that end the input.
pub(super) fn parse_discriminator(s: &[u8], first: usize, last: usize) -> usize {
    if first == last {
        return first;
    }
    if s[first] == b'_' {
        let mut t = first + 1;
        if t != last {
            if s[t].is_ascii_digit() {
                return t + 1;
            }
            if s[t] == b'_' {
                t += 1;
                while t != last && s[t].is_ascii_digit() {
                    t += 1;
                }
                if t != last && s[t] == b'_' {
                    return t + 1;
                }
            }
        }
    } else if s[first].is_ascii_digit() {
        let mut t = first + 1;
        while t != last && s[t].is_ascii_digit() {
            t += 1;
        }
        if t == last {
            return last;
        }
    }
    first
}
