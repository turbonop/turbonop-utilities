// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! The words that kinds of nodes are printed as.

use super::*;

/// The kinds printed as a fixed prefix and then their first child.
pub(super) fn prefix_then_child(k: Kind) -> Option<&'static str> {
    use Kind::*;
    Some(match k {
        Static => "static ",
        AsyncRemoved => "async demotion of ",
        RepresentationChanged => "representation changed of ",
        CurryThunk => "curry thunk of ",
        SILThunkIdentity => "identity thunk of ",
        DispatchThunk => "dispatch thunk of ",
        MethodDescriptor => "method descriptor for ",
        MethodLookupFunction => "method lookup function for ",
        ObjCMetadataUpdateFunction => "ObjC metadata update function for ",
        ObjCResilientClassStub => "ObjC resilient class stub for ",
        FullObjCResilientClassStub => "full ObjC resilient class stub for ",
        OutlinedRetain => "outlined retain of ",
        OutlinedRelease => "outlined release of ",
        OutlinedInitializeWithTake | OutlinedInitializeWithTakeNoValueWitness => {
            "outlined init with take of "
        }
        OutlinedInitializeWithCopy | OutlinedInitializeWithCopyNoValueWitness => {
            "outlined init with copy of "
        }
        OutlinedAssignWithTake | OutlinedAssignWithTakeNoValueWitness => {
            "outlined assign with take of "
        }
        OutlinedAssignWithCopy | OutlinedAssignWithCopyNoValueWitness => {
            "outlined assign with copy of "
        }
        OutlinedDestroy | OutlinedDestroyNoValueWitness => "outlined destroy of ",
        OutlinedEnumProjectDataForLoad => "outlined enum project data for load of ",
        OutlinedEnumTagStore => "outlined enum tag store of ",
        OutlinedEnumGetTag => "outlined enum get tag of ",
        DeclContext | Type => "",
        PackExpansion => "repeat ",
        Weak => "weak ",
        Unowned => "unowned ",
        Unmanaged => "unowned(unsafe) ",
        InOut => "inout ",
        Isolated => "isolated ",
        Sending => "sending ",
        CompileTimeLiteral => "_const ",
        ConstValue => "@const ",
        Shared => "__shared ",
        Owned => "__owned ",
        NoDerivative => "@noDerivative ",
        ProtocolSelfConformanceWitnessTable => "protocol self-conformance witness table for ",
        ProtocolWitnessTableAccessor => "protocol witness table accessor for ",
        ProtocolWitnessTable => "protocol witness table for ",
        ProtocolWitnessTablePattern => "protocol witness table pattern for ",
        GenericProtocolWitnessTable => "generic protocol witness table for ",
        GenericProtocolWitnessTableInstantiationFunction => {
            "instantiation function for generic protocol witness table for "
        }
        ResilientProtocolWitnessTable => "resilient protocol witness table for ",
        ProtocolSelfConformanceWitness => "protocol self-conformance witness for ",
        EnumCase => "enum case for ",
        GenericTypeMetadataPattern => "generic type metadata pattern for ",
        Metaclass => "metaclass for ",
        ProtocolSelfConformanceDescriptor => "protocol self-conformance descriptor for ",
        ProtocolConformanceDescriptor => "protocol conformance descriptor for ",
        ProtocolConformanceDescriptorRecord => {
            "protocol conformance descriptor runtime record for "
        }
        ProtocolDescriptor => "protocol descriptor for ",
        ProtocolDescriptorRecord => "protocol descriptor runtime record for ",
        ProtocolRequirementsBaseDescriptor => "protocol requirements base descriptor for ",
        FullTypeMetadata => "full type metadata for ",
        TypeMetadata => "type metadata for ",
        TypeMetadataAccessFunction => "type metadata accessor for ",
        TypeMetadataInstantiationCache => "type metadata instantiation cache for ",
        TypeMetadataInstantiationFunction => "type metadata instantiation function for ",
        TypeMetadataSingletonInitializationCache => {
            "type metadata singleton initialization cache for "
        }
        TypeMetadataCompletionFunction => "type metadata completion function for ",
        TypeMetadataDemanglingCache => "demangling cache variable for type metadata for ",
        TypeMetadataLazyCache => "lazy cache variable for type metadata for ",
        AssociatedTypeDescriptor => "associated type descriptor for ",
        DefaultAssociatedTypeMetadataAccessor => "default associated type metadata accessor for ",
        ClassMetadataBaseOffset => "class metadata base offset for ",
        PropertyDescriptor => "property descriptor for ",
        NominalTypeDescriptor => "nominal type descriptor for ",
        NominalTypeDescriptorRecord => "nominal type descriptor runtime record for ",
        OpaqueTypeDescriptor => "opaque type descriptor for ",
        OpaqueTypeDescriptorRecord => "opaque type descriptor runtime record for ",
        OpaqueTypeDescriptorAccessor => "opaque type descriptor accessor for ",
        OpaqueTypeDescriptorAccessorImpl => "opaque type descriptor accessor impl for ",
        OpaqueTypeDescriptorAccessorKey => "opaque type descriptor accessor key for ",
        OpaqueTypeDescriptorAccessorVar => "opaque type descriptor accessor var for ",
        CoroutineContinuationPrototype => "coroutine continuation prototype for ",
        ValueWitnessTable => "value witness table for ",
        SILBoxType => "@box ",
        ReflectionMetadataBuiltinDescriptor => "reflection metadata builtin descriptor ",
        ReflectionMetadataFieldDescriptor => "reflection metadata field descriptor ",
        ReflectionMetadataAssocTypeDescriptor => "reflection metadata associated type descriptor ",
        ReflectionMetadataSuperclassDescriptor => "reflection metadata superclass descriptor ",
        ModuleDescriptor => "module descriptor ",
        AnonymousDescriptor => "anonymous descriptor ",
        ExtensionDescriptor => "extension descriptor ",
        CanonicalSpecializedGenericMetaclass => "specialized generic metaclass for ",
        CanonicalSpecializedGenericTypeMetadataAccessFunction => {
            "canonical specialized generic type metadata accessor for "
        }
        MetadataInstantiationCache => "metadata instantiation cache for ",
        NoncanonicalSpecializedGenericTypeMetadata => {
            "noncanonical specialized generic type metadata for "
        }
        NoncanonicalSpecializedGenericTypeMetadataCache => {
            "cache variable for noncanonical specialized generic type metadata for "
        }
        CanonicalPrespecializedGenericTypeCachingOnceToken => {
            "flag for loading of canonical specialized generic type metadata for "
        }
        Uniquable => "uniquable ",
        _ => return None,
    })
}

/// The kinds printed as fixed text (and nothing of their children).
pub(super) fn fixed_text(k: Kind, o: &Options) -> Option<&'static str> {
    use Kind::*;
    Some(match k {
        UnknownIndex => "unknown index",
        NonObjCAttribute => "@nonobjc ",
        ObjCAttribute => "@objc ",
        DirectMethodReferenceAttribute => "super ",
        DynamicAttribute => "dynamic ",
        VTableAttribute => "override ",
        IsSerialized => "serialized",
        BuiltinTupleType => "Builtin.TheTupleType",
        DynamicSelf | ConstrainedExistentialSelf => "Self",
        AssociatedType | LabelList | OpaqueReturnTypeIndex | OpaqueReturnTypeParent => "",
        ImplEscaping => "@escaping",
        ImplNonisolatedNonsendingIsolation => "@caller_isolated",
        ImplErasedIsolation => "@isolated(any)",
        ImplCalledOnceFunction => "@once",
        ImplCalledAtMostOnceFunction => "@callable(once)",
        ImplSendingResult => "sending",
        ErrorType => "<ERROR TYPE>",
        ConcurrentFunctionType => "@Sendable ",
        IsolatedAnyFunctionType => "@isolated(any) ",
        NonIsolatedCallerFunctionType => "nonisolated(nonsending) ",
        SendingResultFunctionType => "sending ",
        AsyncAnnotation => " async",
        ThrowsAnnotation => " throws",
        EmptyList => " empty-list ",
        FirstElementMarker => " first-element-marker ",
        VariadicMarker => " variadic-marker ",
        OpaqueReturnType => "some",
        AsyncFunctionPointer => "async function pointer to ",
        AsyncMainEntryPoint => "async main entry point",
        HasSymbolQuery => "#_hasSymbol query for ",
        CoroFunctionPointer => "coro function pointer to ",
        DefaultOverride => "default override of ",
        BackDeploymentFallback => "back deployment fallback for ",
        BackDeploymentCopy => "back deployment copy of ",
        MergedFunction if !o.shorten_thunk => "merged ",
        DistributedThunk if !o.shorten_thunk => "distributed thunk ",
        DistributedAccessor if !o.shorten_thunk => "distributed accessor for ",
        AccessibleFunctionRecord if !o.shorten_thunk => "accessible function runtime record for ",
        DynamicallyReplaceableFunctionKey if !o.shorten_thunk => "dynamically replaceable key for ",
        DynamicallyReplaceableFunctionImpl if !o.shorten_thunk => {
            "dynamically replaceable thunk for "
        }
        DynamicallyReplaceableFunctionVar if !o.shorten_thunk => {
            "dynamically replaceable variable for "
        }
        BackDeploymentThunk if !o.shorten_thunk => "back deployment thunk for ",
        MergedFunction
        | DistributedThunk
        | DistributedAccessor
        | AccessibleFunctionRecord
        | DynamicallyReplaceableFunctionKey
        | DynamicallyReplaceableFunctionImpl
        | DynamicallyReplaceableFunctionVar
        | BackDeploymentThunk => "",
        _ => return None,
    })
}

/// The kinds printed as their text.
pub(super) fn is_text_kind(k: Kind) -> bool {
    use Kind::*;
    matches!(
        k,
        Identifier
            | ClangType
            | BuiltinTypeName
            | MetatypeRepresentation
            | ImplConvention
            | ImplFunctionAttribute
    )
}

/// The accessor kinds and the names `printAbstractStorage` gives them.
pub(super) fn accessor_name(k: Kind) -> Option<&'static str> {
    use Kind::*;
    Some(match k {
        OwningAddressor => "owningAddressor",
        OwningMutableAddressor => "owningMutableAddressor",
        NativeOwningAddressor => "nativeOwningAddressor",
        NativeOwningMutableAddressor => "nativeOwningMutableAddressor",
        NativePinningAddressor => "nativePinningAddressor",
        NativePinningMutableAddressor => "nativePinningMutableAddressor",
        UnsafeAddressor => "unsafeAddressor",
        UnsafeMutableAddressor => "unsafeMutableAddressor",
        GlobalGetter | Getter => "getter",
        Setter => "setter",
        MaterializeForSet => "materializeForSet",
        WillSet => "willset",
        DidSet => "didset",
        ReadAccessor => "read",
        YieldingBorrowAccessor => "yielding_borrow",
        ModifyAccessor => "modify",
        YieldingMutateAccessor => "yielding_mutate",
        InitAccessor => "init",
        BorrowAccessor => "borrow",
        MutateAccessor => "mutate",
        _ => return None,
    })
}

/// The roles of attached macros, as Swift's `MacroRoles.def` describes them.
pub(super) fn attached_macro_role(k: Kind) -> Option<&'static str> {
    use Kind::*;
    Some(match k {
        AccessorAttachedMacroExpansion => "accessor",
        MemberAttributeAttachedMacroExpansion => "memberAttribute",
        MemberAttachedMacroExpansion => "member",
        PeerAttachedMacroExpansion => "peer",
        ConformanceAttachedMacroExpansion => "conformance",
        ExtensionAttachedMacroExpansion => "extension",
        PreambleAttachedMacroExpansion => "preamble",
        BodyAttachedMacroExpansion => "body",
        _ => return None,
    })
}
