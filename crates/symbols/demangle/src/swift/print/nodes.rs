// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Each kind of node. (Swift has one function for them all; here each family
//! of kinds has its own, and `print_other` says which.)

mod conformances;
mod declarations;
mod differentiation;
mod generics;
mod lowered;
mod storage;
mod thunks;
mod types;

use super::words::attached_macro_role;
use super::*;

/// Swift's `(int)index + 1` for the closure and macro numbers.
pub(super) fn plus_one(i: u64) -> i64 {
    i64::from((i as i32).wrapping_add(1))
}

impl Printer<'_> {
    /// Prints a node of a kind that isn't only words, by the family its
    /// kind is of.
    pub(super) fn print_other(
        &mut self,
        n: NodeId,
        kind: Kind,
        depth: u32,
        apc: bool,
    ) -> Option<NodeId> {
        use Kind as K;
        use TypePrinting as TP;
        if let Some(role) = attached_macro_role(kind) {
            let name = self.c(n, 2);
            let name = self.node_to_string(name);
            let extra = alloc::format!("{role} macro @{name} expansion #");
            let d = self.c(n, 3);
            let i = plus_one(self.index(d));
            return self.print_entity(n, depth, apc, TP::NoType, true, &extra, i, "");
        }
        match kind {
            K::Global => self.print_children(n, depth, None),
            K::Suffix => {
                if self.options.display_unmangled_suffix {
                    self.s(" with unmangled suffix ");
                    let t = self.text(n);
                    self.quoted(t);
                }
            }
            K::TypeMangling => {
                let c0 = self.c(n, 0);
                if self.k(c0) == K::LabelList {
                    let c1 = self.c(n, 1);
                    let f = self.first(c1);
                    self.print_function_type(Some(c0), f, depth);
                } else {
                    self.print(c0, depth + 1, false);
                }
            }
            K::Index | K::SpecializationPassID | K::Number | K::Integer => {
                let i = self.index(n);
                self.num(i);
            }
            K::NegativeInteger => {
                let i = self.index(n) as i64;
                self.snum(i);
            }
            K::TypeList => self.print_children(n, depth, None),
            K::Variable
            | K::Function
            | K::BoundGenericFunction
            | K::Subscript
            | K::Macro
            | K::FreestandingMacroExpansion
            | K::MacroExpansionUniqueName
            | K::GenericTypeParamDecl
            | K::ExplicitClosure
            | K::ImplicitClosure
            | K::Class
            | K::Structure
            | K::Enum
            | K::Protocol
            | K::TypeAlias
            | K::OtherNominalType => {
                return self.print_declaration(n, kind, depth, apc);
            }
            K::Initializer
            | K::PropertyWrapperBackingInitializer
            | K::PropertyWrappedFieldInitAccessor
            | K::PropertyWrapperInitFromProjectedValue
            | K::DefaultArgumentInitializer
            | K::Allocator
            | K::Constructor
            | K::Destructor
            | K::Deallocator
            | K::IsolatedDeallocator
            | K::IVarInitializer
            | K::IVarDestroyer => {
                return self.print_lifetime_function(n, kind, depth, apc);
            }
            K::AnonymousContext
            | K::Extension
            | K::MacroExpansionLoc
            | K::LocalDeclName
            | K::PrivateDeclName
            | K::RelatedEntityDeclName
            | K::Module
            | K::InfixOperator
            | K::PrefixOperator
            | K::PostfixOperator => self.print_name_or_context(n, kind, depth),
            K::FunctionType
            | K::UncurriedFunctionType
            | K::NoEscapeFunctionType
            | K::CalledOnceFunctionType
            | K::CalledAtMostOnceFunctionType
            | K::AutoClosureType
            | K::EscapingAutoClosureType
            | K::ThinFunctionType
            | K::CFunctionPointer
            | K::ObjCBlock
            | K::EscapingObjCBlock
            | K::ArgumentTuple
            | K::YieldTypes
            | K::Tuple
            | K::TupleElement
            | K::TupleElementName
            | K::Pack
            | K::SILPackDirect
            | K::SILPackIndirect
            | K::PackElement
            | K::ReturnType
            | K::DifferentiableFunctionType
            | K::GlobalActorFunctionType
            | K::TypedThrowsAnnotation
            | K::BuiltinFixedArray
            | K::BuiltinBorrow
            | K::BoundGenericClass
            | K::BoundGenericStructure
            | K::BoundGenericEnum
            | K::BoundGenericProtocol
            | K::BoundGenericOtherNominalType
            | K::BoundGenericTypeAlias
            | K::SugaredOptional
            | K::SugaredArray
            | K::SugaredInlineArray
            | K::SugaredDictionary
            | K::SugaredParen
            | K::OpaqueReturnTypeOf
            | K::OpaqueType => self.print_type_node(n, kind, depth),
            K::Metatype
            | K::ConstrainedExistential
            | K::ConstrainedExistentialRequirementList
            | K::ExistentialMetatype
            | K::ProtocolList
            | K::ProtocolListWithClass
            | K::ProtocolListWithAnyObject
            | K::ExtendedExistentialTypeShape
            | K::SymbolicExtendedExistentialType => self.print_existential(n, kind, depth),
            K::DependentPseudogenericSignature
            | K::DependentGenericSignature
            | K::DependentGenericConformanceRequirement
            | K::DependentGenericInverseConformanceRequirement
            | K::DependentGenericLayoutRequirement
            | K::DependentGenericSameTypeRequirement
            | K::DependentGenericSameShapeRequirement
            | K::DependentGenericParamType
            | K::DependentGenericType
            | K::DependentMemberType
            | K::DependentAssociatedTypeRef
            | K::AssociatedTypeRef => self.print_generic_node(n, kind, depth),
            K::ProtocolConformance
            | K::RetroactiveConformance
            | K::AssocTypePath
            | K::AssociatedTypeGenericParamRef
            | K::AnyProtocolConformanceList
            | K::ConcreteProtocolConformance
            | K::PackProtocolConformance
            | K::DependentAssociatedConformance
            | K::ProtocolConformanceRefInTypeModule
            | K::ProtocolConformanceRefInProtocolModule
            | K::ProtocolConformanceRefInOtherModule
            | K::DependentProtocolConformanceAssociated
            | K::DependentProtocolConformanceInherited
            | K::DependentProtocolConformanceRoot
            | K::DependentProtocolConformanceOpaque => self.print_conformance(n, kind, depth),
            K::LazyProtocolWitnessTableAccessor
            | K::LazyProtocolWitnessTableCacheVariable
            | K::ProtocolWitness
            | K::AssociatedConformanceDescriptor
            | K::DefaultAssociatedConformanceAccessor
            | K::AssociatedTypeMetadataAccessor
            | K::BaseConformanceDescriptor
            | K::AssociatedTypeWitnessTableAccessor
            | K::BaseWitnessTableAccessor
            | K::ValueWitness => self.print_witness(n, kind, depth),
            K::VTableThunk
            | K::PartialApplyForwarder
            | K::PartialApplyObjCForwarder
            | K::ReabstractionThunk
            | K::ReabstractionThunkHelper
            | K::ReabstractionThunkHelperWithGlobalActor
            | K::ReabstractionThunkHelperWithSelf
            | K::CheckedObjCAsyncCompletionHandlerImpl
            | K::ObjCAsyncCompletionHandlerImpl
            | K::AsyncAwaitResumePartialFunction
            | K::AsyncSuspendResumePartialFunction => self.print_thunk(n, kind, depth),
            K::KeyPathGetterThunkHelper
            | K::KeyPathSetterThunkHelper
            | K::KeyPathUnappliedMethodThunkHelper
            | K::KeyPathAppliedMethodThunkHelper
            | K::KeyPathEqualsThunkHelper
            | K::KeyPathHashThunkHelper => self.print_key_path_helper(n, kind, depth),
            K::AutoDiffFunction
            | K::AutoDiffDerivativeVTableThunk
            | K::AutoDiffSelfReorderingReabstractionThunk
            | K::AutoDiffSubsetParametersThunk
            | K::AutoDiffFunctionKind
            | K::IndexSubset => self.print_derivative(n, kind, depth),
            K::DifferentiabilityWitness => self.print_differentiability_witness(n, depth),
            K::ImplDifferentiabilityKind
            | K::ImplCoroutineKind
            | K::ImplParameterResultDifferentiability
            | K::ImplParameterSending
            | K::ImplParameterIsolated
            | K::ImplParameterImplicitLeading
            | K::ImplFunctionConvention
            | K::ImplFunctionConventionName
            | K::ImplErrorResult
            | K::ImplYield
            | K::ImplParameter
            | K::ImplResult
            | K::ImplFunctionType
            | K::ImplInvocationSubstitutions
            | K::ImplPatternSubstitutions
            | K::SILBoxTypeWithLayout
            | K::SILBoxLayout
            | K::SILBoxImmutableField
            | K::SILBoxMutableField => self.print_lowered_type(n, kind, depth),
            K::OutlinedBridgedMethod
            | K::OutlinedCopy
            | K::OutlinedConsume
            | K::OutlinedVariable
            | K::OutlinedReadOnlyObject
            | K::Directness
            | K::FieldOffset
            | K::GlobalVariableOnceToken
            | K::GlobalVariableOnceFunction
            | K::GlobalVariableOnceDeclList => self.print_storage_helper(n, kind, depth),
            K::TypeSymbolicReference
            | K::OpaqueTypeDescriptorSymbolicReference
            | K::ProtocolSymbolicReference
            | K::UniqueExtendedExistentialTypeShapeSymbolicReference
            | K::NonUniqueExtendedExistentialTypeShapeSymbolicReference
            | K::ObjectiveCProtocolSymbolicReference
            | K::AccessorFunctionReference => self.print_symbolic_reference(n, kind),
            K::GenericSpecializationParam
            | K::DroppedArgument
            | K::FunctionSignatureSpecializationParamPayload
            | K::FunctionSignatureSpecializationParamKind => {
                self.print_specialization_param(n, kind, depth);
            }
            // The kinds printed only as parts of others (Swift aborts).
            _ => self.valid = false,
        }
        None
    }
}
