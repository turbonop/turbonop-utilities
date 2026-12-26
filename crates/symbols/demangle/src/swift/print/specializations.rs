// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Specializations, and what each parameter was given.

use super::*;

/// The specialization kinds and `printSpecializationPrefix`'s description
/// and parameter prefix.
pub(super) fn specialization(k: Kind) -> Option<(&'static str, &'static str)> {
    use Kind::*;
    Some(match k {
        FunctionSignatureSpecialization => ("function signature specialization", ""),
        GenericPartialSpecialization => ("generic partial specialization", "Signature = "),
        GenericPartialSpecializationNotReAbstracted => (
            "generic not-reabstracted partial specialization",
            "Signature = ",
        ),
        GenericSpecialization | GenericSpecializationInResilienceDomain => {
            ("generic specialization", "")
        }
        GenericSpecializationPrespecialized => ("generic pre-specialization", ""),
        GenericSpecializationNotReAbstracted => ("generic not re-abstracted specialization", ""),
        InlinedGenericFunction => ("inlined generic function", ""),
        _ => return None,
    })
}

// FunctionSigSpecializationParamKind.
pub(super) mod fssp {
    pub const CONSTANT_PROP_FUNCTION: u64 = 0;
    pub const CONSTANT_PROP_GLOBAL: u64 = 1;
    pub const CONSTANT_PROP_INTEGER: u64 = 2;
    pub const CONSTANT_PROP_FLOAT: u64 = 3;
    pub const CONSTANT_PROP_STRING: u64 = 4;
    pub const CLOSURE_PROP: u64 = 5;
    pub const BOX_TO_VALUE: u64 = 6;
    pub const BOX_TO_STACK: u64 = 7;
    pub const IN_OUT_TO_OUT: u64 = 8;
    pub const CONSTANT_PROP_KEY_PATH: u64 = 9;
    pub const CONSTANT_PROP_STRUCT: u64 = 10;
    pub const CLOSURE_PROP_PREVIOUS_ARG: u64 = 11;
    pub const ESCAPING_CLOSURE_PROP: u64 = 12;
    pub const DEAD: u64 = 1 << 6;
    pub const OWNED_TO_GUARANTEED: u64 = 1 << 7;
    pub const SROA: u64 = 1 << 8;
    pub const GUARANTEED_TO_OWNED: u64 = 1 << 9;
    pub const EXISTENTIAL_TO_GENERIC: u64 = 1 << 10;
}

impl Printer<'_> {
    /// Swift's `demangleSymbolAsString` (default options), for the names
    /// nested in specializations; the name itself if it doesn't demangle.
    pub(super) fn nested_symbol(&mut self, text: &str) {
        // (Its printer runs on top of this one's levels: it may have what
        // is left of them.)
        let levels = self.native_depth.saturating_sub(self.level).max(1);
        let s = if self.nesting < MAX_NESTING && self.limit != 0 {
            crate::swift::demangle_symbol_as_string_nested(
                text,
                Options::default(),
                self.nesting + 1,
                levels,
            )
        } else {
            String::new()
        };
        if s.is_empty() {
            self.s(text);
        } else {
            self.s(&s);
        }
    }

    /// Swift's `nodeToString` (default options): printed by this printer
    /// (so that its levels count with this one's), as a printer of its own
    /// would print it.
    pub(super) fn node_to_string(&mut self, n: NodeId) -> String {
        if n == MISSING {
            return String::new();
        }
        let saved = (self.options, self.specialization_prefix_printed, self.valid);
        let start = self.out.len();
        self.options = Options::default();
        self.specialization_prefix_printed = false;
        self.valid = true;
        self.print(n, 0, false);
        let text = if self.valid && self.out.len() - start <= MAX_OUTPUT {
            String::from(&self.out[start..])
        } else {
            String::new()
        };
        self.out.truncate(start);
        (self.options, self.specialization_prefix_printed, self.valid) = saved;
        text
    }

    pub(super) fn print_function_sig_specialization_params(&mut self, n: NodeId, depth: u32) {
        use fssp::*;
        let mut idx = 0;
        let mut arg_idx = 0;
        let end = self.nc(n);
        while idx < end {
            let child = self.c(n, idx);
            if !self.has_index(child) {
                return;
            }
            // (An `unsigned` in Swift.)
            let v = u64::from(self.index(child) as u32);
            match v {
                BOX_TO_VALUE | BOX_TO_STACK | IN_OUT_TO_OUT => {
                    self.pc(n, idx, depth);
                    idx += 1;
                }
                CONSTANT_PROP_FUNCTION | CONSTANT_PROP_GLOBAL => {
                    self.s("[");
                    self.pc(n, idx, depth);
                    idx += 1;
                    self.s(" : ");
                    self.print_next_param_child_node(n, &mut arg_idx, v, depth);
                    self.s("]");
                }
                CONSTANT_PROP_INTEGER | CONSTANT_PROP_FLOAT => {
                    if idx + 2 > end {
                        return;
                    }
                    self.s("[");
                    self.pc(n, idx, depth);
                    self.s(" : ");
                    self.pc(n, idx + 1, depth);
                    idx += 2;
                    self.s("]");
                }
                CONSTANT_PROP_STRING => {
                    if idx + 2 > end {
                        return;
                    }
                    self.s("[");
                    self.pc(n, idx, depth);
                    self.s(" : ");
                    self.pc(n, idx + 1, depth);
                    idx += 2;
                    self.s("'");
                    self.print_next_param_child_node(n, &mut arg_idx, v, depth);
                    self.s("']");
                }
                CONSTANT_PROP_KEY_PATH => {
                    self.s("[");
                    self.pc(n, idx, depth);
                    idx += 1;
                    self.s(" : ");
                    self.print_next_param_child_node(n, &mut arg_idx, v, depth);
                    self.s("<");
                    self.print_next_param_child_node(n, &mut arg_idx, v, depth);
                    self.s(",");
                    self.print_next_param_child_node(n, &mut arg_idx, v, depth);
                    self.s(">]");
                }
                CONSTANT_PROP_STRUCT => {
                    self.s("[");
                    self.pc(n, idx, depth);
                    idx += 1;
                    self.s(" : ");
                    self.print_next_param_child_node(n, &mut arg_idx, v, depth);
                    self.s("]");
                }
                CLOSURE_PROP | ESCAPING_CLOSURE_PROP => {
                    if idx + 2 > end {
                        return;
                    }
                    self.s("[");
                    self.pc(n, idx, depth);
                    self.s(" : ");
                    self.pc(n, idx + 1, depth);
                    idx += 2;
                    self.s(", Argument Types : [");
                    while idx < end {
                        let child = self.c(n, idx);
                        if self.k(child) != Kind::Type {
                            break;
                        }
                        self.print(child, depth + 1, false);
                        idx += 1;
                        if idx < end {
                            let next = self.c(n, idx);
                            if self.has_text(next) {
                                self.s(", ");
                            }
                        }
                    }
                    self.s("]");
                }
                CLOSURE_PROP_PREVIOUS_ARG => {
                    if idx + 2 > end {
                        return;
                    }
                    self.s("[");
                    self.pc(n, idx, depth);
                    self.s(" ");
                    self.pc(n, idx + 1, depth);
                    idx += 2;
                    self.s("]");
                }
                _ => {
                    self.pc(n, idx, depth);
                    idx += 1;
                }
            }
        }
    }

    pub(super) fn print_next_param_child_node(
        &mut self,
        n: NodeId,
        idx: &mut usize,
        kind: u64,
        depth: u32,
    ) {
        use fssp::*;
        while *idx < self.nc(n) {
            let child = self.c(n, *idx);
            *idx += 1;
            let ck = self.k(child);
            if ck == Kind::FunctionSignatureSpecializationParamKind
                || ck == Kind::FunctionSignatureSpecializationParamPayload
            {
                continue;
            }
            match kind {
                CONSTANT_PROP_INTEGER | CONSTANT_PROP_FLOAT => {
                    if !self.has_text(child) {
                        return;
                    }
                    let t = self.text(child);
                    self.nested_symbol(t);
                }
                CONSTANT_PROP_STRING => {
                    if self.has_text(child) {
                        let t = self.text(child);
                        if let Some(rest) = t.strip_prefix('_') {
                            self.s(rest);
                            return;
                        }
                    }
                    self.print(child, depth + 1, false);
                }
                CONSTANT_PROP_FUNCTION | CONSTANT_PROP_GLOBAL => {
                    let t = self.text(child);
                    self.nested_symbol(t);
                }
                _ => {
                    self.print(child, depth + 1, false);
                }
            }
            return;
        }
    }

    pub(super) fn print_specialization_prefix(
        &mut self,
        n: NodeId,
        description: &str,
        depth: u32,
        param_prefix: &str,
    ) {
        if !self.options.display_generic_specializations {
            if !self.specialization_prefix_printed {
                self.s("specialized ");
                self.specialization_prefix_printed = true;
            }
            return;
        }
        let f = self.first(n);
        if self.k(f) == Kind::RepresentationChanged {
            self.s("representation changed of ");
            return;
        }
        self.s(description);
        self.s(" <");
        let mut separator = "";
        let mut arg_num = 0u64;
        for &child in self.children(n) {
            match self.k(child) {
                Kind::SpecializationPassID | Kind::DroppedArgument => {}
                Kind::IsSerialized => {
                    self.s(separator);
                    separator = ", ";
                    self.print(child, depth + 1, false);
                }
                ck => {
                    if self.has_children(child) {
                        self.s(separator);
                        self.s(param_prefix);
                        separator = ", ";
                        match ck {
                            Kind::FunctionSignatureSpecializationParam => {
                                self.s("Arg[");
                                self.num(arg_num);
                                self.s("] = ");
                                self.print_function_sig_specialization_params(child, depth);
                            }
                            Kind::FunctionSignatureSpecializationReturn => {
                                self.s("Return = ");
                                self.print_function_sig_specialization_params(child, depth);
                            }
                            _ => {
                                self.print(child, depth + 1, false);
                            }
                        }
                    }
                    arg_num += 1;
                }
            }
        }
        self.s("> of ");
    }

    pub(super) fn print_fssp_kind(&mut self, n: NodeId) {
        use fssp::*;
        let raw = self.index(n);
        let mut printed = false;
        for (bit, text) in [
            (
                EXISTENTIAL_TO_GENERIC,
                "Existential To Protocol Constrained Generic",
            ),
            (DEAD, "Dead"),
            (OWNED_TO_GUARANTEED, "Owned To Guaranteed"),
            (GUARANTEED_TO_OWNED, "Guaranteed To Owned"),
        ] {
            if raw & bit != 0 {
                if printed {
                    self.s(" and ");
                }
                printed = true;
                self.s(text);
            }
        }
        if raw & SROA != 0 {
            if printed {
                self.s(" and ");
            }
            self.s("Exploded");
            return;
        }
        if printed {
            return;
        }
        let t = match raw {
            BOX_TO_VALUE => "Value Promoted from Box",
            BOX_TO_STACK => "Stack Promoted from Box",
            IN_OUT_TO_OUT => "InOut Converted to Out",
            CONSTANT_PROP_FUNCTION => "Constant Propagated Function",
            CONSTANT_PROP_GLOBAL => "Constant Propagated Global",
            CONSTANT_PROP_INTEGER => "Constant Propagated Integer",
            CONSTANT_PROP_FLOAT => "Constant Propagated Float",
            CONSTANT_PROP_STRING => "Constant Propagated String",
            CONSTANT_PROP_KEY_PATH => "Constant Propagated KeyPath",
            CONSTANT_PROP_STRUCT => "Constant Propagated Struct",
            CLOSURE_PROP => "Closure Propagated",
            ESCAPING_CLOSURE_PROP => "Escaping Closure Propagated",
            CLOSURE_PROP_PREVIOUS_ARG => "Same As Argument",
            _ => "",
        };
        self.s(t);
    }

    /// What a specialization did to a parameter, or a part of that.
    pub(super) fn print_specialization_param(&mut self, n: NodeId, kind: Kind, depth: u32) {
        use Kind as K;
        match kind {
            K::GenericSpecializationParam => {
                self.pc(n, 0, depth);
                for i in 1..self.nc(n) {
                    self.s(if i == 1 { " with " } else { " and " });
                    self.pc(n, i, depth);
                }
            }
            K::DroppedArgument => {
                self.s("param");
                let i = self.index(n);
                self.num(i);
                self.s("-removed");
            }
            K::FunctionSignatureSpecializationParamPayload => {
                if self.has_text(n) {
                    let t = self.text(n);
                    self.nested_symbol(t);
                } else if self.has_index(n) {
                    let i = self.index(n);
                    self.num(i);
                }
            }
            K::FunctionSignatureSpecializationParamKind => self.print_fssp_kind(n),
            _ => self.valid = false,
        }
    }
}
