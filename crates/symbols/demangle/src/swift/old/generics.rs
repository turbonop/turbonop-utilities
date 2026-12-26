// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/OldDemangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Generic parameters, arguments, and requirements.

use super::*;

impl OldDemangler<'_, '_> {
    pub(super) fn demangle_bound_generic_args(
        &mut self,
        mut nominal_type: NodeId,
        depth: u32,
    ) -> N {
        if self.too_deep(depth) || self.tree.num_children(nominal_type) == 0 {
            return None;
        }
        let parent_or_module = self.tree.child(nominal_type, 0)?;
        if !matches!(
            self.kind(parent_or_module),
            Kind::Module | Kind::Function | Kind::Extension
        ) {
            let parent = self.demangle_bound_generic_args(parent_or_module, depth + 1)?;
            let result = self.create(self.kind(nominal_type))?;
            self.add(result, parent);
            let rest: Vec<NodeId> = self.tree.children(nominal_type)[1..].to_vec();
            for c in rest {
                self.add(result, c);
            }
            nominal_type = result;
        }
        let args = self.create(Kind::TypeList)?;
        while !self.next_if(b'_') {
            let t = self.demangle_type(depth + 1)?;
            self.add(args, t);
            if self.is_empty() {
                return None;
            }
        }
        if self.tree.num_children(args) == 0 {
            return Some(nominal_type);
        }
        let unbound = self.create(Kind::Type)?;
        self.add(unbound, nominal_type);
        let kind = match self.kind(nominal_type) {
            Kind::Class => Kind::BoundGenericClass,
            Kind::Structure => Kind::BoundGenericStructure,
            Kind::Enum => Kind::BoundGenericEnum,
            _ => return None,
        };
        let result = self.create(kind)?;
        self.add(result, unbound);
        self.add(result, args);
        Some(result)
    }

    pub(super) fn demangle_bound_generic_type(&mut self, depth: u32) -> N {
        let nominal = self.demangle_nominal_type(depth + 1)?;
        self.demangle_bound_generic_args(nominal, depth + 1)
    }

    pub(super) fn get_dependent_generic_param_type(&mut self, depth: u64, index: u64) -> N {
        // (`unsigned`s in Swift.)
        let param = self.create(Kind::DependentGenericParamType)?;
        let d = self.create_index(Kind::Index, u64::from(depth as u32))?;
        self.add(param, d);
        let i = self.create_index(Kind::Index, u64::from(index as u32))?;
        self.add(param, i);
        Some(param)
    }

    pub(super) fn demangle_generic_param_index(&mut self) -> N {
        let (depth, index) = if self.next_if(b'd') {
            let d = self.demangle_index()?.wrapping_add(1);
            let i = self.demangle_index()?;
            (d, i)
        } else if self.next_if(b'x') {
            (0, 0)
        } else {
            (0, self.demangle_index()?.wrapping_add(1))
        };
        self.get_dependent_generic_param_type(depth, index)
    }

    fn demangle_dependent_member_type_name(&mut self, base: NodeId, depth: u32) -> N {
        let assoc_ty = if self.next_if(b'S') {
            let a = self.demangle_substitution_index()?;
            if self.kind(a) != Kind::DependentAssociatedTypeRef {
                return None;
            }
            a
        } else {
            let mut protocol = None;
            if self.next_if(b'P') {
                protocol = Some(self.demangle_protocol_name(depth + 1)?);
            }
            let id = self.demangle_identifier(depth + 1, None)?;
            let a = self.create(Kind::DependentAssociatedTypeRef)?;
            self.add(a, id);
            if let Some(p) = protocol {
                self.add(a, p);
            }
            self.subs.push(a);
            a
        };
        let dep = self.create(Kind::DependentMemberType)?;
        self.add(dep, base);
        self.add(dep, assoc_ty);
        Some(dep)
    }

    pub(super) fn demangle_associated_type_simple(&mut self, depth: u32) -> N {
        let base = self.demangle_generic_param_index()?;
        let ty = self.create(Kind::Type)?;
        self.add(ty, base);
        self.demangle_dependent_member_type_name(ty, depth + 1)
    }

    pub(super) fn demangle_associated_type_compound(&mut self, depth: u32) -> N {
        let mut base = self.demangle_generic_param_index()?;
        while !self.next_if(b'_') {
            let ty = self.create(Kind::Type)?;
            self.add(ty, base);
            base = self.demangle_dependent_member_type_name(ty, depth + 1)?;
        }
        Some(base)
    }

    pub(super) fn demangle_dependent_type(&mut self, depth: u32) -> N {
        if self.is_empty() {
            return None;
        }
        let c = self.peek();
        if c != b'd' && c != b'_' && !c.is_ascii_digit() {
            let base = self.demangle_type(depth + 1)?;
            return self.demangle_dependent_member_type_name(base, depth + 1);
        }
        self.demangle_generic_param_index()
    }

    fn demangle_constrained_type(&mut self, depth: u32) -> N {
        let t = if self.next_if(b'w') {
            self.demangle_associated_type_simple(depth + 1)
        } else if self.next_if(b'W') {
            self.demangle_associated_type_compound(depth + 1)
        } else {
            self.demangle_generic_param_index()
        }?;
        let ty = self.create(Kind::Type)?;
        self.add(ty, t);
        Some(ty)
    }

    pub(super) fn demangle_generic_signature(&mut self, depth: u32, is_pseudogeneric: bool) -> N {
        let sig = self.create(if is_pseudogeneric {
            Kind::DependentPseudogenericSignature
        } else {
            Kind::DependentGenericSignature
        })?;
        let mut count = u64::MAX;
        while self.peek() != b'R' && self.peek() != b'r' {
            if self.next_if(b'z') {
                count = 0;
            } else {
                count = self.demangle_index()?.wrapping_add(1);
            }
            let c = self.create_index(Kind::DependentGenericParamCount, count)?;
            self.add(sig, c);
        }
        if count == u64::MAX {
            let c = self.create_index(Kind::DependentGenericParamCount, 1)?;
            self.add(sig, c);
        }
        if self.next_if(b'r') {
            return Some(sig);
        }
        if !self.next_if(b'R') {
            return None;
        }
        while !self.next_if(b'r') {
            let r = self.demangle_generic_requirement(depth + 1)?;
            self.add(sig, r);
        }
        Some(sig)
    }

    pub(super) fn demangle_generic_requirement(&mut self, depth: u32) -> N {
        if self.too_deep(depth) {
            return None;
        }
        let constrained = self.demangle_constrained_type(depth + 1)?;
        if self.next_if(b'z') {
            let second = self.demangle_type(depth + 1)?;
            let r = self.create(Kind::DependentGenericSameTypeRequirement)?;
            self.add(r, constrained);
            self.add(r, second);
            return Some(r);
        }
        if self.next_if(b'l') {
            // (`SIZE_MAX` is "none" in Swift.)
            const NONE: u64 = u64::MAX;
            let mut size = NONE;
            let mut alignment = NONE;
            let c = self.next();
            let name = match c {
                b'U' | b'R' | b'N' | b'T' | b'B' => c,
                b'E' | b'M' => {
                    size = self.demangle_natural()?;
                    if !self.next_if(b'_') {
                        return None;
                    }
                    alignment = self.demangle_natural()?;
                    c
                }
                b'e' | b'm' | b'S' => {
                    size = self.demangle_natural()?;
                    c
                }
                _ => return None,
            };
            let second = self.create_bytes(Kind::Identifier, &[name])?;
            let r = self.create(Kind::DependentGenericLayoutRequirement)?;
            self.add(r, constrained);
            self.add(r, second);
            if size != NONE {
                let s = self.create_index(Kind::Number, size)?;
                self.add(r, s);
                if alignment != NONE {
                    let a = self.create_index(Kind::Number, alignment)?;
                    self.add(r, a);
                }
            }
            return Some(r);
        }
        if self.is_empty() {
            return None;
        }
        let constraint = match self.peek() {
            b'C' => self.demangle_type(depth + 1)?,
            b'S' => {
                self.pos += 1;
                let sub = self.demangle_substitution_index()?;
                let type_name = match self.kind(sub) {
                    Kind::Protocol | Kind::Class => sub,
                    Kind::Module => self.demangle_protocol_name_given_context(sub, depth + 1)?,
                    _ => return None,
                };
                let ty = self.create(Kind::Type)?;
                self.add(ty, type_name);
                ty
            }
            _ => self.demangle_protocol_name(depth + 1)?,
        };
        let r = self.create(Kind::DependentGenericConformanceRequirement)?;
        self.add(r, constrained);
        self.add(r, constraint);
        Some(r)
    }

    pub(super) fn demangle_archetype_type(&mut self, depth: u32) -> N {
        if self.too_deep(depth) {
            return None;
        }
        let root = if self.next_if(b'Q') {
            self.demangle_archetype_type(depth + 1)?
        } else if self.next_if(b'S') {
            self.demangle_substitution_index()?
        } else if self.next_if(b's') {
            self.create_text(Kind::Module, STDLIB_NAME)?
        } else {
            return None;
        };
        let name = self.demangle_identifier(depth + 1, None)?;
        let assoc = self.create(Kind::AssociatedTypeRef)?;
        self.add(assoc, root);
        self.add(assoc, name);
        self.subs.push(assoc);
        Some(assoc)
    }
}
