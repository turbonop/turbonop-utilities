//! The records, each with its fields in the order the compiler writes them
//! (the same since .NET 8).

use turbonop_core::Result;

use super::{Encoded, Field, Handle, Of, Reader, Record, kind};

type Text = Of<{ kind::CONSTANT_STRING_VALUE }>;
type Attributes = Of<{ kind::CUSTOM_ATTRIBUTE }>;

records! {
    /// An assembly of the program's.
    ScopeDefinition<'d> = SCOPE_DEFINITION {
        flags: u32,
        name: Handle as Text,
        hash_algorithm: u32,
        major_version: u32,
        minor_version: u32,
        build_number: u32,
        revision_number: u32,
        public_key: &'d [u8],
        culture: Handle as Text,
        root_namespace: Handle as Of<{ kind::NAMESPACE_DEFINITION }>,
        entry_point: Handle as Of<{ kind::QUALIFIED_METHOD }>,
        /// `<Module>`.
        global_module_type: Handle as Of<{ kind::TYPE_DEFINITION }>,
        custom_attributes: Vec<Handle> as Attributes,
        module_name: Handle as Text,
        mvid: &'d [u8],
        module_custom_attributes: Vec<Handle> as Attributes,
    }
    /// An assembly that a reference is to.
    ScopeReference<'d> = SCOPE_REFERENCE {
        flags: u32,
        name: Handle as Text,
        major_version: u32,
        minor_version: u32,
        build_number: u32,
        revision_number: u32,
        public_key_or_token: &'d [u8],
        culture: Handle as Text,
    }
    NamespaceDefinition = NAMESPACE_DEFINITION {
        /// Its assembly's, or its outer namespace's.
        parent: Handle,
        name: Handle as Text,
        types: Vec<Handle> as Of<{ kind::TYPE_DEFINITION }>,
        forwarders: Vec<Handle> as Of<{ kind::TYPE_FORWARDER }>,
        namespaces: Vec<Handle> as Of<{ kind::NAMESPACE_DEFINITION }>,
    }
    NamespaceReference = NAMESPACE_REFERENCE {
        parent: Handle,
        name: Handle as Text,
    }
    TypeDefinition = TYPE_DEFINITION {
        flags: u32,
        base: Handle,
        namespace: Handle as Of<{ kind::NAMESPACE_DEFINITION }>,
        name: Handle as Text,
        size: u32,
        packing_size: u32,
        enclosing_type: Handle as Of<{ kind::TYPE_DEFINITION }>,
        nested_types: Vec<Handle> as Of<{ kind::TYPE_DEFINITION }>,
        methods: Vec<Handle> as Of<{ kind::METHOD }>,
        fields: Vec<Handle> as Of<{ kind::FIELD }>,
        properties: Vec<Handle> as Of<{ kind::PROPERTY }>,
        events: Vec<Handle> as Of<{ kind::EVENT }>,
        generic_parameters: Vec<Handle> as Of<{ kind::GENERIC_PARAMETER }>,
        interfaces: Vec<Handle>,
        custom_attributes: Vec<Handle> as Attributes,
    }
    TypeForwarder = TYPE_FORWARDER {
        scope: Handle as Of<{ kind::SCOPE_REFERENCE }>,
        name: Handle as Text,
        nested_types: Vec<Handle> as Of<{ kind::TYPE_FORWARDER }>,
    }
    TypeReference = TYPE_REFERENCE {
        /// Its namespace's, or its outer type's.
        parent: Handle,
        name: Handle as Text,
    }
    TypeSpecification = TYPE_SPECIFICATION {
        signature: Handle,
    }
    TypeInstantiation = TYPE_INSTANTIATION_SIGNATURE {
        generic_type: Handle,
        arguments: Vec<Handle>,
    }
    ArraySignature = ARRAY_SIGNATURE {
        element: Handle,
        rank: i32,
        sizes: Vec<i32>,
        lower_bounds: Vec<i32>,
    }
    SzArraySignature = SZ_ARRAY_SIGNATURE {
        element: Handle,
    }
    ByReferenceSignature = BY_REFERENCE_SIGNATURE {
        referent: Handle,
    }
    PointerSignature = POINTER_SIGNATURE {
        pointee: Handle,
    }
    FunctionPointerSignature = FUNCTION_POINTER_SIGNATURE {
        signature: Handle as Of<{ kind::METHOD_SIGNATURE }>,
    }
    TypeVariable = TYPE_VARIABLE_SIGNATURE {
        number: i32,
    }
    MethodTypeVariable = METHOD_TYPE_VARIABLE_SIGNATURE {
        number: i32,
    }
    ModifiedType = MODIFIED_TYPE {
        is_optional: bool,
        modifier: Handle,
        modified: Handle,
    }
    Method = METHOD {
        flags: u32,
        implementation_flags: u32,
        name: Handle as Text,
        signature: Handle as Of<{ kind::METHOD_SIGNATURE }>,
        parameters: Vec<Handle> as Of<{ kind::PARAMETER }>,
        generic_parameters: Vec<Handle> as Of<{ kind::GENERIC_PARAMETER }>,
        custom_attributes: Vec<Handle> as Attributes,
    }
    MethodSignature = METHOD_SIGNATURE {
        /// As ECMA-335's.
        calling_convention: u32,
        generic_parameters: i32,
        return_type: Handle,
        parameters: Vec<Handle>,
        /// Those after a call site's `...`.
        variable_parameters: Vec<Handle>,
    }
    Parameter = PARAMETER {
        flags: u32,
        sequence: u32,
        name: Handle as Text,
        default_value: Handle,
        custom_attributes: Vec<Handle> as Attributes,
    }
    GenericParameter = GENERIC_PARAMETER {
        number: u32,
        flags: u32,
        /// 1 for a method's.
        kind: u32,
        name: Handle as Text,
        constraints: Vec<Handle>,
        custom_attributes: Vec<Handle> as Attributes,
    }
    FieldDefinition = FIELD {
        flags: u32,
        name: Handle as Text,
        signature: Handle as Of<{ kind::FIELD_SIGNATURE }>,
        default_value: Handle,
        offset: u32,
        custom_attributes: Vec<Handle> as Attributes,
    }
    FieldSignature = FIELD_SIGNATURE {
        ty: Handle,
    }
    Property = PROPERTY {
        flags: u32,
        name: Handle as Text,
        signature: Handle as Of<{ kind::PROPERTY_SIGNATURE }>,
        semantics: Vec<Handle> as Of<{ kind::METHOD_SEMANTICS }>,
        default_value: Handle,
        custom_attributes: Vec<Handle> as Attributes,
    }
    PropertySignature = PROPERTY_SIGNATURE {
        /// `CallingConventions`, as reflection has it.
        calling_convention: u32,
        ty: Handle,
        parameters: Vec<Handle>,
    }
    Event = EVENT {
        flags: u32,
        name: Handle as Text,
        ty: Handle,
        semantics: Vec<Handle> as Of<{ kind::METHOD_SEMANTICS }>,
        custom_attributes: Vec<Handle> as Attributes,
    }
    MethodSemantics = METHOD_SEMANTICS {
        /// As ECMA-335's: 1 a setter, 2 a getter, ...
        attributes: u32,
        method: Handle as Of<{ kind::METHOD }>,
    }
    CustomAttribute = CUSTOM_ATTRIBUTE {
        /// A method's, or a reference's to one.
        constructor: Handle,
        fixed_arguments: Vec<Handle>,
        named_arguments: Vec<Handle> as Of<{ kind::NAMED_ARGUMENT }>,
    }
    NamedArgument = NAMED_ARGUMENT {
        /// 1 for a field's, 0 for a property's.
        member: u32,
        name: Handle as Text,
        ty: Handle,
        value: Handle,
    }
    MemberReference = MEMBER_REFERENCE {
        parent: Handle,
        name: Handle as Text,
        signature: Handle,
    }
    QualifiedMethod = QUALIFIED_METHOD {
        method: Handle as Of<{ kind::METHOD }>,
        enclosing_type: Handle as Of<{ kind::TYPE_DEFINITION }>,
    }
    QualifiedField = QUALIFIED_FIELD {
        field: Handle as Of<{ kind::FIELD }>,
        enclosing_type: Handle as Of<{ kind::TYPE_DEFINITION }>,
    }
    MethodInstantiation = METHOD_INSTANTIATION {
        method: Handle,
        arguments: Vec<Handle>,
    }
}
