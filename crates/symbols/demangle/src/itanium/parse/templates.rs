// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! Templates' parameters and arguments.

use super::*;

impl<'a> Parser<'a> {
    pub(super) fn parse_template_param(&mut self) -> Option<NodeId> {
        let begin = self.pos;
        if !self.consume_char(b'T') {
            return None;
        }
        let mut level = 0usize;
        if self.consume_char(b'L') {
            level = self.parse_positive_integer()?.checked_add(1)?;
            if !self.consume_char(b'_') {
                return None;
            }
        }
        let mut index = 0usize;
        if !self.consume_char(b'_') {
            index = self.parse_positive_integer()?.checked_add(1)?;
            if !self.consume_char(b'_') {
                return None;
            }
        }
        if self.incomplete_tracking {
            let text = &self.s[begin..self.pos - 1];
            return self.name(text);
        }
        if self.permit_forward && level == 0 {
            let slot = u32::try_from(self.ast.forward.len()).ok()?;
            self.ast.forward.push(None);
            let index = u32::try_from(index).ok()?;
            let r = self.make(Node::ForwardTemplateReference { index, slot })?;
            self.forward_refs.push((slot, index));
            return Some(r);
        }
        let found = self
            .tparams
            .get(level)
            .and_then(|&tp| self.tparam_list(tp))
            .and_then(|l| l.get(index).copied());
        match found {
            Some(n) => Some(n),
            None => {
                if self.lambda_level == level && level <= self.tparams.len() {
                    if level == self.tparams.len() {
                        self.tparams.push(Tp::Null);
                    }
                    return self.name(b"auto");
                }
                None
            }
        }
    }

    pub(super) fn is_template_param_decl(&self) -> bool {
        self.look(0) == b'T' && matches!(self.look(1), b'y' | b'p' | b't' | b'n' | b'k')
    }

    pub(super) fn invent_param_name(
        &mut self,
        kind: ParamKind,
        list: Option<usize>,
    ) -> Option<NodeId> {
        let k = kind as usize;
        let index = self.synthetic[k];
        self.synthetic[k] += 1;
        let n = self.make(Node::SyntheticTemplateParamName { kind, index })?;
        if let Some(l) = list
            && let Some(v) = self.scoped.get_mut(l)
        {
            v.push(n);
        }
        Some(n)
    }

    pub(super) fn parse_template_param_decl(&mut self, list: Option<usize>) -> Option<NodeId> {
        self.deeper(Goal::TemplateParamDecl(list), None, |p, _| {
            p.parse_template_param_decl_inner(list)
        })
    }

    pub(super) fn parse_template_param_decl_inner(
        &mut self,
        list: Option<usize>,
    ) -> Option<NodeId> {
        if self.consume_if(b"Ty") {
            let name = self.invent_param_name(ParamKind::Type, list)?;
            return self.make(Node::TypeTemplateParamDecl(name));
        }
        if self.consume_if(b"Tk") {
            let saved = mem::replace(&mut self.incomplete_tracking, true);
            let constraint = self.parse_name(None);
            self.incomplete_tracking = saved;
            let constraint = constraint?;
            let name = self.invent_param_name(ParamKind::Type, list)?;
            return self.make(Node::ConstrainedTypeTemplateParamDecl { constraint, name });
        }
        if self.consume_if(b"Tn") {
            let name = self.invent_param_name(ParamKind::NonType, list)?;
            let ty = self.parse_type()?;
            return self.make(Node::NonTypeTemplateParamDecl { name, ty });
        }
        if self.consume_if(b"Tt") {
            let name = self.invent_param_name(ParamKind::Template, list)?;
            let begin = self.names.len();
            let r = self.with_scoped_list(|p, inner| {
                let mut requires = None;
                while !p.consume_char(b'E') {
                    let d = p.parse_template_param_decl(Some(inner))?;
                    p.names.push(d);
                    if p.consume_char(b'Q') {
                        requires = Some(p.parse_constraint_expr()?);
                        if !p.consume_char(b'E') {
                            return None;
                        }
                        break;
                    }
                }
                Some(requires)
            });
            let requires = r?;
            let params = self.pop_trailing(begin);
            return self.make(Node::TemplateTemplateParamDecl {
                name,
                params,
                requires,
            });
        }
        if self.consume_if(b"Tp") {
            let p = self.parse_template_param_decl(list)?;
            return self.make(Node::TemplateParamPackDecl(p));
        }
        None
    }

    pub(super) fn parse_template_arg(&mut self) -> Option<NodeId> {
        self.deeper(Goal::TemplateArg, None, |p, _| p.parse_template_arg_inner())
    }

    pub(super) fn parse_template_arg_inner(&mut self) -> Option<NodeId> {
        match self.look(0) {
            b'X' => {
                self.pos += 1;
                let a = self.parse_expr()?;
                if !self.consume_char(b'E') {
                    return None;
                }
                Some(a)
            }
            b'J' => {
                self.pos += 1;
                let begin = self.names.len();
                while !self.consume_char(b'E') {
                    let a = self.parse_template_arg()?;
                    self.names.push(a);
                }
                let l = self.pop_trailing(begin);
                self.make(Node::TemplateArgumentPack(l))
            }
            b'L' => {
                if self.look(1) == b'Z' {
                    self.pos += 2;
                    let a = self.parse_encoding(true)?;
                    if !self.consume_char(b'E') {
                        return None;
                    }
                    return Some(a);
                }
                self.parse_expr_primary()
            }
            b'T' => {
                if !self.is_template_param_decl() {
                    return self.parse_type();
                }
                let param = self.parse_template_param_decl(None)?;
                let arg = self.parse_template_arg()?;
                self.make(Node::TemplateParamQualifiedArg { param, arg })
            }
            _ => self.parse_type(),
        }
    }

    pub(super) fn parse_template_args(&mut self, tag_templates: bool) -> Option<NodeId> {
        if !self.consume_char(b'I') {
            return None;
        }
        if tag_templates {
            self.tparams.clear();
            self.tparams.push(Tp::Outer);
            self.outer.clear();
        }
        let begin = self.names.len();
        let mut requires = None;
        while !self.consume_char(b'E') {
            let arg = self.parse_template_arg()?;
            self.names.push(arg);
            if tag_templates {
                let mut entry = arg;
                if let Node::TemplateParamQualifiedArg { arg, .. } = *self.kind(entry) {
                    entry = arg;
                }
                if let Node::TemplateArgumentPack(l) = *self.kind(arg) {
                    entry = self.make(Node::ParameterPack(l))?;
                }
                self.outer.push(entry);
            }
            if self.consume_char(b'Q') {
                requires = Some(self.parse_constraint_expr()?);
                if !self.consume_char(b'E') {
                    return None;
                }
                break;
            }
        }
        let params = self.pop_trailing(begin);
        self.make(Node::TemplateArgs { params, requires })
    }
}
