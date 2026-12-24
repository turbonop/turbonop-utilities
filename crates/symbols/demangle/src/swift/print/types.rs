// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Types: functions', generic ones, and those with a shorter spelling.

use super::*;

impl<'t> Printer<'t> {
    pub(crate) fn print_bound_generic_no_sugar(&mut self, n: NodeId, depth: u32) {
        if self.nc(n) < 2 {
            return;
        }
        let typelist = self.c(n, 1);
        let c0 = self.c(n, 0);
        self.print(c0, depth + 1, false);
        self.s("<");
        self.print_children(typelist, depth, Some(", "));
        self.s(">");
    }

    pub(crate) fn is_existential_type(&self, n: NodeId) -> bool {
        matches!(
            self.k(n),
            Kind::ExistentialMetatype
                | Kind::ProtocolList
                | Kind::ProtocolListWithClass
                | Kind::ProtocolListWithAnyObject
        )
    }

    pub(crate) fn print_optional_index(&mut self, n: NodeId) {
        if self.has_index(n) {
            self.s("#");
            let i = self.index(n);
            self.num(i);
            self.s(" ");
        }
    }

    pub(crate) fn is_swift_module(&self, n: NodeId) -> bool {
        self.k(n) == Kind::Module && self.text(n) == STDLIB_NAME
    }

    pub(crate) fn is_identifier(&self, n: NodeId, desired: &str) -> bool {
        self.k(n) == Kind::Identifier && self.text(n) == desired
    }

    pub(crate) fn print_context(&self, context: NodeId) -> bool {
        if !self.options.qualify_entities {
            return false;
        }
        if self.k(context) == Kind::Module {
            let t = self.text(context);
            if t == STDLIB_NAME {
                return self.options.display_stdlib_module;
            }
            if t == MANGLING_MODULE_OBJC {
                return self.options.display_objc_module;
            }
            // (No module is hidden as "current".)
            if t.starts_with("__lldb_expr_") {
                return self.options.display_debugger_generated_module;
            }
        }
        true
    }

    pub(crate) fn is_simple_type(&mut self, n: NodeId, depth: u32) -> bool {
        use Kind::*;
        match self.k(n) {
            AssociatedType
            | AssociatedTypeRef
            | BoundGenericClass
            | BoundGenericEnum
            | BoundGenericStructure
            | BoundGenericProtocol
            | BoundGenericOtherNominalType
            | BoundGenericTypeAlias
            | BoundGenericFunction
            | BuiltinTypeName
            | BuiltinTupleType
            | BuiltinFixedArray
            | BuiltinBorrow
            | Class
            | DependentGenericType
            | DependentMemberType
            | DependentGenericParamType
            | DynamicSelf
            | Enum
            | ErrorType
            | ExistentialMetatype
            | Metatype
            | MetatypeRepresentation
            | Module
            | Tuple
            | Pack
            | SILPackDirect
            | SILPackIndirect
            | ConstrainedExistentialRequirementList
            | ConstrainedExistentialSelf
            | Protocol
            | ProtocolSymbolicReference
            | ReturnType
            | SILBoxType
            | SILBoxTypeWithLayout
            | Structure
            | OtherNominalType
            | TupleElementName
            | TypeAlias
            | TypeList
            | LabelList
            | TypeSymbolicReference
            | SugaredOptional
            | SugaredArray
            | SugaredInlineArray
            | SugaredDictionary
            | SugaredParen
            | Integer
            | NegativeInteger => true,
            Type => {
                // (Swift recurses; this follows the chain.)
                let mut n = n;
                let mut depth = depth;
                while self.k(n) == Type {
                    if depth > MAX_DEPTH {
                        return false;
                    }
                    n = self.c(n, 0);
                    depth += 1;
                }
                self.is_simple_type(n, depth)
            }
            ProtocolList => {
                let c = self.c(n, 0);
                self.nc(c) <= 1
            }
            ProtocolListWithAnyObject => {
                let c = self.c(n, 0);
                let cc = self.c(c, 0);
                self.nc(cc) == 0
            }
            _ => false,
        }
    }

    pub(crate) fn print_with_parens(&mut self, ty: NodeId, depth: u32) {
        let needs_parens = !self.is_simple_type(ty, 0);
        if needs_parens {
            self.s("(");
        }
        self.print(ty, depth + 1, false);
        if needs_parens {
            self.s(")");
        }
    }

    pub(crate) fn find_sugar(&mut self, n: NodeId, depth: u32) -> SugarType {
        // (Swift recurses through `Type` nodes; this follows the chain.)
        let mut n = n;
        let mut depth = depth;
        while self.nc(n) == 1 && self.k(n) == Kind::Type {
            if depth > MAX_DEPTH {
                return SugarType::None;
            }
            n = self.c(n, 0);
            depth += 1;
        }
        if self.nc(n) != 2 {
            return SugarType::None;
        }
        let nk = self.k(n);
        if nk != Kind::BoundGenericEnum && nk != Kind::BoundGenericStructure {
            return SugarType::None;
        }
        let c0 = self.c(n, 0);
        let unbound = self.c(c0, 0);
        let type_args = self.c(n, 1);
        let u1 = self.c(unbound, 1);
        let u0 = self.c(unbound, 0);
        let nargs = self.nc(type_args);
        if nk == Kind::BoundGenericEnum {
            if self.is_identifier(u1, "Optional") && nargs == 1 && self.is_swift_module(u0) {
                return SugarType::Optional;
            }
            if self.is_identifier(u1, "ImplicitlyUnwrappedOptional")
                && nargs == 1
                && self.is_swift_module(u0)
            {
                return SugarType::ImplicitlyUnwrappedOptional;
            }
            return SugarType::None;
        }
        if self.is_identifier(u1, "Array") && nargs == 1 && self.is_swift_module(u0) {
            return SugarType::Array;
        }
        if self.is_identifier(u1, "Dictionary") && nargs == 2 && self.is_swift_module(u0) {
            return SugarType::Dictionary;
        }
        SugarType::None
    }

    pub(crate) fn print_bound_generic(&mut self, n: NodeId, depth: u32) {
        if self.nc(n) < 2 {
            return;
        }
        if self.nc(n) != 2
            || !self.options.synthesize_sugar_on_types
            || self.k(n) == Kind::BoundGenericClass
        {
            self.print_bound_generic_no_sugar(n, depth);
            return;
        }
        if self.k(n) == Kind::BoundGenericProtocol {
            let c1 = self.c(n, 1);
            self.print_children(c1, depth, None);
            self.s(" as ");
            let c0 = self.c(n, 0);
            self.print(c0, depth + 1, false);
            return;
        }
        let sugar = self.find_sugar(n, 0);
        match sugar {
            SugarType::None => self.print_bound_generic_no_sugar(n, depth),
            SugarType::Optional | SugarType::ImplicitlyUnwrappedOptional => {
                let c1 = self.c(n, 1);
                let ty = self.c(c1, 0);
                self.print_with_parens(ty, depth);
                self.s(if sugar == SugarType::Optional {
                    "?"
                } else {
                    "!"
                });
            }
            SugarType::Array => {
                let c1 = self.c(n, 1);
                let ty = self.c(c1, 0);
                self.s("[");
                self.print(ty, depth + 1, false);
                self.s("]");
            }
            SugarType::Dictionary => {
                let c1 = self.c(n, 1);
                let key = self.c(c1, 0);
                let value = self.c(c1, 1);
                self.s("[");
                self.print(key, depth + 1, false);
                self.s(" : ");
                self.print(value, depth + 1, false);
                self.s("]");
            }
        }
    }

    pub(crate) fn child_if(&self, n: NodeId, kind: Kind) -> Option<NodeId> {
        self.first_child_of_kind(n, kind)
    }

    pub(crate) fn print_function_parameters(
        &mut self,
        label_list: Option<NodeId>,
        parameter_type: NodeId,
        depth: u32,
        show_types: bool,
    ) {
        let pk = self.k(parameter_type);
        if pk != Kind::ArgumentTuple && pk != Kind::YieldTypes {
            self.valid = false;
            return;
        }
        let p = self.first(parameter_type);
        let parameters = self.first(p);
        if self.k(parameters) != Kind::Tuple {
            if show_types {
                self.s("(");
                self.print(parameters, depth + 1, false);
                self.s(")");
            } else {
                self.s("(_:)");
            }
            return;
        }
        let has_labels = label_list.is_some_and(|l| self.nc(l) > 0);
        self.s("(");
        let params = self.children(parameters);
        for (param_index, &param) in params.iter().enumerate() {
            if param_index > 0 && show_types {
                self.s(", ");
            }
            if has_labels {
                let label = self.c(label_list.unwrap_or(MISSING), param_index);
                if self.k(label) == Kind::Identifier {
                    let t = self.text(label);
                    self.s(t);
                } else {
                    self.s("_");
                }
                self.s(":");
            } else if !show_types {
                if let Some(label) = self.child_if(param, Kind::TupleElementName) {
                    let t = self.text(label);
                    self.s(t);
                    self.s(":");
                } else {
                    self.s("_:");
                }
            }
            if has_labels && show_types {
                self.s(" ");
            }
            if show_types {
                self.print(param, depth + 1, false);
            }
        }
        self.s(")");
    }

    pub(crate) fn print_function_type(
        &mut self,
        label_list: Option<NodeId>,
        node: NodeId,
        depth: u32,
    ) {
        if self.nc(node) < 2 {
            self.valid = false;
            return;
        }
        let convention = |p: &mut Self, conv: &str| {
            p.s("@convention(");
            p.s(conv);
            let f = p.first(node);
            if p.k(f) == Kind::ClangType {
                p.s(", mangledCType: \"");
                p.print(f, depth + 1, false);
                p.s("\"");
            }
            p.s(") ");
        };
        match self.k(node) {
            Kind::FunctionType | Kind::UncurriedFunctionType | Kind::NoEscapeFunctionType => {}
            Kind::CalledOnceFunctionType => self.s("@once "),
            Kind::CalledAtMostOnceFunctionType => self.s("@callable(once) "),
            Kind::AutoClosureType | Kind::EscapingAutoClosureType => self.s("@autoclosure "),
            Kind::ThinFunctionType => self.s("@convention(thin) "),
            Kind::CFunctionPointer => convention(self, "c"),
            Kind::EscapingObjCBlock => {
                self.s("@escaping ");
                convention(self, "block");
            }
            Kind::ObjCBlock => convention(self, "block"),
            _ => {}
        }
        let arg_index = self.nc(node) - 2;
        let mut start = 0;
        let mut is_sendable = false;
        let mut is_async = false;
        let mut has_sending_result = false;
        let mut diff_kind = 0u64;
        let ck = |p: &mut Self, i: usize| {
            let c = p.c(node, i);
            (c, p.k(c))
        };
        if ck(self, start).1 == Kind::ClangType {
            start += 1;
        }
        if ck(self, start).1 == Kind::SendingResultFunctionType {
            start += 1;
            has_sending_result = true;
        }
        let (c, k) = ck(self, start);
        if k == Kind::IsolatedAnyFunctionType {
            self.print(c, depth + 1, false);
            start += 1;
        }
        let mut non_isolated_caller = None;
        let (c, k) = ck(self, start);
        if k == Kind::NonIsolatedCallerFunctionType {
            non_isolated_caller = Some(c);
            start += 1;
        }
        let (c, k) = ck(self, start);
        if k == Kind::GlobalActorFunctionType {
            self.print(c, depth + 1, false);
            start += 1;
        }
        let (c, k) = ck(self, start);
        if k == Kind::DifferentiableFunctionType {
            diff_kind = self.index(c);
            start += 1;
        }
        let mut thrown_error = None;
        let (c, k) = ck(self, start);
        if k == Kind::ThrowsAnnotation || k == Kind::TypedThrowsAnnotation {
            thrown_error = Some(c);
            start += 1;
        }
        if ck(self, start).1 == Kind::ConcurrentFunctionType {
            start += 1;
            is_sendable = true;
        }
        if ck(self, start).1 == Kind::AsyncAnnotation {
            is_async = true;
        }
        match diff_kind as u8 {
            b'f' => self.s("@differentiable(_forward) "),
            b'r' => self.s("@differentiable(reverse) "),
            b'l' => self.s("@differentiable(_linear) "),
            b'd' => self.s("@differentiable "),
            _ => {}
        }
        if let Some(n) = non_isolated_caller {
            self.print(n, depth + 1, false);
        }
        if is_sendable {
            self.s("@Sendable ");
        }
        let args = self.c(node, arg_index);
        let show = self.options.show_function_argument_types;
        self.print_function_parameters(label_list, args, depth, show);
        if !show {
            return;
        }
        if is_async {
            self.s(" async");
        }
        if let Some(t) = thrown_error {
            self.print(t, depth + 1, false);
        }
        self.s(" -> ");
        if has_sending_result {
            self.s("sending ");
        }
        let r = self.c(node, arg_index + 1);
        self.print(r, depth + 1, false);
    }

    pub(crate) fn print_impl_function_type(&mut self, f: NodeId, depth: u32) {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        enum State {
            Attrs,
            Inputs,
            Results,
        }
        let mut pattern_subs = None;
        let mut invocation_subs = None;
        let mut sending_result = None;
        let mut state = State::Attrs;
        let transition =
            |p: &mut Self, state: &mut State, to: State, ps: Option<NodeId>, sr: Option<NodeId>| {
                while *state < to {
                    match *state {
                        State::Attrs => {
                            if let Some(ps) = ps {
                                p.s("@substituted ");
                                let c = p.c(ps, 0);
                                p.print(c, depth + 1, false);
                                p.s(" ");
                            }
                            p.s("(");
                            *state = State::Inputs;
                        }
                        State::Inputs => {
                            p.s(") -> ");
                            if let Some(sr) = sr {
                                p.print(sr, depth + 1, false);
                                p.s(" ");
                            }
                            p.s("(");
                            *state = State::Results;
                        }
                        State::Results => break,
                    }
                }
            };
        for &child in self.children(f) {
            match self.k(child) {
                Kind::ImplParameter => {
                    if state == State::Inputs {
                        self.s(", ");
                    }
                    transition(
                        self,
                        &mut state,
                        State::Inputs,
                        pattern_subs,
                        sending_result,
                    );
                    self.print(child, depth + 1, false);
                }
                Kind::ImplResult | Kind::ImplYield | Kind::ImplErrorResult => {
                    if state == State::Results {
                        self.s(", ");
                    }
                    transition(
                        self,
                        &mut state,
                        State::Results,
                        pattern_subs,
                        sending_result,
                    );
                    self.print(child, depth + 1, false);
                }
                Kind::ImplPatternSubstitutions => pattern_subs = Some(child),
                Kind::ImplInvocationSubstitutions => invocation_subs = Some(child),
                Kind::ImplSendingResult => sending_result = Some(child),
                _ => {
                    self.print(child, depth + 1, false);
                    self.s(" ");
                }
            }
        }
        transition(
            self,
            &mut state,
            State::Results,
            pattern_subs,
            sending_result,
        );
        self.s(")");
        if let Some(ps) = pattern_subs {
            self.s(" for <");
            let c = self.c(ps, 1);
            self.print_children(c, depth, None);
            self.s(">");
        }
        if let Some(is) = invocation_subs {
            self.s(" for <");
            let c = self.c(is, 0);
            self.print_children(c, depth, None);
            self.s(">");
        }
    }

    pub(crate) fn print_generic_signature(&mut self, n: NodeId, depth: u32) {
        self.s("<");
        let num_children = self.nc(n);
        let mut num_generic_params = 0;
        while num_generic_params < num_children {
            let c = self.c(n, num_generic_params);
            if self.k(c) != Kind::DependentGenericParamCount {
                break;
            }
            num_generic_params += 1;
        }
        let mut first_requirement = num_generic_params;
        while first_requirement < num_children {
            let mut c = self.c(n, first_requirement);
            if self.k(c) == Kind::Type {
                c = self.c(c, 0);
            }
            let k = self.k(c);
            if k != Kind::DependentGenericParamPackMarker
                && k != Kind::DependentGenericParamValueMarker
            {
                break;
            }
            first_requirement += 1;
        }
        // (Swift compares `index` with the parameter's first child, its
        // depth, and `depth` with its second, its index.)
        let is_pack = |p: &mut Self, depth: u64, index: u64| {
            for i in num_generic_params..first_requirement {
                let mut c = p.c(n, i);
                if p.k(c) != Kind::DependentGenericParamPackMarker {
                    continue;
                }
                c = p.c(c, 0);
                if p.k(c) != Kind::Type {
                    continue;
                }
                c = p.c(c, 0);
                if p.k(c) != Kind::DependentGenericParamType {
                    continue;
                }
                let (c0, c1) = (p.c(c, 0), p.c(c, 1));
                if index == p.index(c0) && depth == p.index(c1) {
                    return true;
                }
            }
            false
        };
        let is_value = |p: &mut Self, depth: u64, index: u64| -> (bool, Option<NodeId>) {
            for i in num_generic_params..first_requirement {
                let mut c = p.c(n, i);
                if p.k(c) != Kind::DependentGenericParamValueMarker {
                    continue;
                }
                c = p.c(c, 0);
                if p.k(c) != Kind::Type {
                    continue;
                }
                let param = p.c(c, 0);
                let ty = p.c(c, 1);
                if p.k(param) != Kind::DependentGenericParamType {
                    continue;
                }
                let (c0, c1) = (p.c(param, 0), p.c(param, 1));
                if index == p.index(c0) && depth == p.index(c1) {
                    return (true, Some(ty));
                }
            }
            (false, None)
        };
        for gp_depth in 0..num_generic_params {
            if gp_depth != 0 {
                self.s("><");
            }
            let c = self.c(n, gp_depth);
            // (An `unsigned` in Swift.)
            let count = self.index(c) as u32;
            for index in 0..count {
                if index != 0 {
                    self.s(", ");
                }
                if index >= 128 {
                    self.s("...");
                    break;
                }
                if is_pack(self, gp_depth as u64, u64::from(index)) {
                    self.s("each ");
                }
                let value = is_value(self, gp_depth as u64, u64::from(index));
                if value.0 {
                    self.s("let ");
                }
                generic_parameter_name(&mut self.out, gp_depth as u64, u64::from(index));
                if let Some(t) = value.1 {
                    self.s(": ");
                    self.print(t, depth + 1, false);
                }
            }
        }
        if first_requirement != num_children && self.options.display_where_clauses {
            self.s(" where ");
            for i in first_requirement..num_children {
                if i > first_requirement {
                    self.s(", ");
                }
                let c = self.c(n, i);
                self.print(c, depth + 1, false);
            }
        }
        self.s(">");
    }
}

/// Swift's `needSpaceBeforeType`.
pub(super) fn need_space_before_type(p: &mut Printer<'_>, mut ty: NodeId) -> bool {
    let mut guard = 0;
    loop {
        match p.k(ty) {
            Kind::Type => {
                guard += 1;
                if guard > MAX_DEPTH {
                    return true;
                }
                ty = p.first(ty);
            }
            Kind::FunctionType
            | Kind::NoEscapeFunctionType
            | Kind::UncurriedFunctionType
            | Kind::CalledOnceFunctionType
            | Kind::CalledAtMostOnceFunctionType
            | Kind::DependentGenericType => return false,
            _ => return true,
        }
    }
}
