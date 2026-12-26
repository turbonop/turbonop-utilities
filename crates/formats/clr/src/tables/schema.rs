//! The tables' schema: each table's columns, and its rows as a type.

use std::fmt;

use super::{CodedIndex, CodedIndexKind, MAX_COLUMNS};
use crate::heaps::{BlobIndex, GuidIndex, StringIndex};

/// What a column holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ColumnKind {
    /// A byte and a byte of padding (Constant's Type).
    U8,
    /// A 2-byte constant.
    U16,
    /// A 4-byte constant.
    U32,
    /// A `#Strings` index.
    Str,
    /// A `#GUID` index.
    Guid,
    /// A `#Blob` index.
    Blob,
    /// A row of a table.
    Index(TableId),
    /// The first of a run of rows of a table (TypeDef's FieldList, ...),
    /// through its `Ptr` table if there is one.
    List(TableId),
    /// A coded index.
    Coded(CodedIndexKind),
}

/// A column of a table's schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColumnDef {
    /// Its name (ECMA-335's).
    pub name: &'static str,
    /// What it holds.
    pub kind: ColumnKind,
}

/// A table's typed row.
pub trait Row: Sized + Copy {
    /// Its table.
    const TABLE: TableId;
    /// The row from its columns' values, in schema order.
    fn from_columns(c: &[u32; MAX_COLUMNS]) -> Self;
}

macro_rules! column_type {
    (U8) => {
        u8
    };
    (U16) => {
        u16
    };
    (U32) => {
        u32
    };
    (Str) => {
        StringIndex
    };
    (Guid) => {
        GuidIndex
    };
    (Blob) => {
        BlobIndex
    };
    (Index) => {
        u32
    };
    (List) => {
        u32
    };
    (Coded) => {
        CodedIndex
    };
}

macro_rules! column_kind {
    (U8) => {
        ColumnKind::U8
    };
    (U16) => {
        ColumnKind::U16
    };
    (U32) => {
        ColumnKind::U32
    };
    (Str) => {
        ColumnKind::Str
    };
    (Guid) => {
        ColumnKind::Guid
    };
    (Blob) => {
        ColumnKind::Blob
    };
    (Index($t:ident)) => {
        ColumnKind::Index(TableId::$t)
    };
    (List($t:ident)) => {
        ColumnKind::List(TableId::$t)
    };
    (Coded($k:ident)) => {
        ColumnKind::Coded(CodedIndexKind::$k)
    };
}

macro_rules! column_value {
    (U8, $v:expr) => {
        $v as u8
    };
    (U16, $v:expr) => {
        $v as u16
    };
    (U32, $v:expr) => {
        $v
    };
    (Str, $v:expr) => {
        StringIndex($v)
    };
    (Guid, $v:expr) => {
        GuidIndex($v)
    };
    (Blob, $v:expr) => {
        BlobIndex($v)
    };
    (Index($t:ident), $v:expr) => {
        $v
    };
    (List($t:ident), $v:expr) => {
        $v
    };
    (Coded($k:ident), $v:expr) => {
        CodedIndex::new(CodedIndexKind::$k, $v)
    };
}

macro_rules! tables {
    ($(
        $(#[doc = $doc:literal])*
        $id:ident = $num:literal, $row:ident {
            $( $(#[doc = $fdoc:literal])* $field:ident : $kind:ident $(($arg:ident))? ),* $(,)?
        }
    )*) => {
        /// A metadata table.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u8)]
        pub enum TableId {
            $( $(#[doc = $doc])* $id = $num, )*
        }

        impl TableId {
            /// Every table, in id order.
            pub const ALL: &'static [TableId] = &[ $(TableId::$id),* ];

            /// The table numbered `n`.
            pub const fn from_u8(n: u8) -> Option<Self> {
                match n {
                    $( $num => Some(TableId::$id), )*
                    _ => None,
                }
            }

            /// Its name (ECMA-335's, or the portable PDB specification's).
            pub const fn name(self) -> &'static str {
                match self {
                    $( TableId::$id => stringify!($id), )*
                }
            }

            /// Its columns.
            pub const fn columns(self) -> &'static [ColumnDef] {
                match self {
                    $( TableId::$id => &[ $( ColumnDef {
                        name: stringify!($field),
                        kind: column_kind!($kind $(($arg))?),
                    } ),* ], )*
                }
            }
        }

        $(
            $(#[doc = $doc])*
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub struct $row {
                $( $(#[doc = $fdoc])* #[doc = concat!("(The `", stringify!($field), "` column.)")] pub $field: column_type!($kind), )*
            }

            impl Row for $row {
                const TABLE: TableId = TableId::$id;
                #[allow(clippy::cast_possible_truncation, unused_assignments)]
                fn from_columns(c: &[u32; MAX_COLUMNS]) -> Self {
                    let mut i = 0usize;
                    $( let $field = column_value!($kind $(($arg))?, c[i]); i += 1; )*
                    Self { $($field),* }
                }
            }
        )*
    };
}

tables! {
    /// The module (one row).
    Module = 0x00, ModuleRow {
        /// Reserved (0), or the edit-and-continue generation.
        generation: U16,
        name: Str,
        /// The module version ID.
        mvid: Guid,
        enc_id: Guid,
        enc_base_id: Guid,
    }
    /// References to types of other modules and assemblies.
    TypeRef = 0x01, TypeRefRow {
        /// The module, module reference, assembly reference, or (for a
        /// nested type) type reference that holds it.
        resolution_scope: Coded(ResolutionScope),
        type_name: Str,
        type_namespace: Str,
    }
    /// The types this module defines (row 1 is `<Module>`).
    TypeDef = 0x02, TypeDefRow {
        /// `TypeAttributes`.
        flags: U32,
        type_name: Str,
        type_namespace: Str,
        extends: Coded(TypeDefOrRef),
        /// Its first field (they run to the next type's first).
        field_list: List(Field),
        /// Its first method.
        method_list: List(MethodDef),
    }
    /// Field order indirection (uncompressed streams).
    FieldPtr = 0x03, FieldPtrRow { field: Index(Field) }
    /// Fields.
    Field = 0x04, FieldRow {
        /// `FieldAttributes`.
        flags: U16,
        name: Str,
        signature: Blob,
    }
    /// Method order indirection (uncompressed streams).
    MethodPtr = 0x05, MethodPtrRow { method: Index(MethodDef) }
    /// Methods.
    MethodDef = 0x06, MethodDefRow {
        /// Where its body is (0 if it has none).
        rva: U32,
        /// `MethodImplAttributes`.
        impl_flags: U16,
        /// `MethodAttributes`.
        flags: U16,
        name: Str,
        signature: Blob,
        /// Its first parameter.
        param_list: List(Param),
    }
    /// Parameter order indirection (uncompressed streams).
    ParamPtr = 0x07, ParamPtrRow { param: Index(Param) }
    /// Parameters (sequence 0 is the return value).
    Param = 0x08, ParamRow {
        /// `ParamAttributes`.
        flags: U16,
        sequence: U16,
        name: Str,
    }
    /// Interfaces a type implements.
    InterfaceImpl = 0x09, InterfaceImplRow {
        class: Index(TypeDef),
        interface: Coded(TypeDefOrRef),
    }
    /// References to methods and fields (of other modules, or of
    /// instantiated types, or vararg call sites).
    MemberRef = 0x0A, MemberRefRow {
        class: Coded(MemberRefParent),
        name: Str,
        signature: Blob,
    }
    /// Constant values of fields, parameters, and properties.
    Constant = 0x0B, ConstantRow {
        /// An element type (`ELEMENT_TYPE_*`).
        ty: U8,
        parent: Coded(HasConstant),
        value: Blob,
    }
    /// Custom attributes.
    CustomAttribute = 0x0C, CustomAttributeRow {
        parent: Coded(HasCustomAttribute),
        ty: Coded(CustomAttributeType),
        value: Blob,
    }
    /// Marshalling descriptors of fields and parameters.
    FieldMarshal = 0x0D, FieldMarshalRow {
        parent: Coded(HasFieldMarshal),
        native_type: Blob,
    }
    /// Declarative security (permission sets).
    DeclSecurity = 0x0E, DeclSecurityRow {
        /// A `SecurityAction`.
        action: U16,
        parent: Coded(HasDeclSecurity),
        permission_set: Blob,
    }
    /// Explicit layouts of types.
    ClassLayout = 0x0F, ClassLayoutRow {
        packing_size: U16,
        class_size: U32,
        parent: Index(TypeDef),
    }
    /// Explicit offsets of fields.
    FieldLayout = 0x10, FieldLayoutRow {
        offset: U32,
        field: Index(Field),
    }
    /// Signatures that stand alone: locals, and `calli`'s.
    StandAloneSig = 0x11, StandAloneSigRow { signature: Blob }
    /// Which types have events.
    EventMap = 0x12, EventMapRow {
        parent: Index(TypeDef),
        event_list: List(Event),
    }
    /// Event order indirection (uncompressed streams).
    EventPtr = 0x13, EventPtrRow { event: Index(Event) }
    /// Events.
    Event = 0x14, EventRow {
        /// `EventAttributes`.
        event_flags: U16,
        name: Str,
        event_type: Coded(TypeDefOrRef),
    }
    /// Which types have properties.
    PropertyMap = 0x15, PropertyMapRow {
        parent: Index(TypeDef),
        property_list: List(Property),
    }
    /// Property order indirection (uncompressed streams).
    PropertyPtr = 0x16, PropertyPtrRow { property: Index(Property) }
    /// Properties.
    Property = 0x17, PropertyRow {
        /// `PropertyAttributes`.
        flags: U16,
        name: Str,
        ty: Blob,
    }
    /// The methods of events and properties (getters, setters, adders, ...).
    MethodSemantics = 0x18, MethodSemanticsRow {
        /// `MethodSemanticsAttributes`.
        semantics: U16,
        method: Index(MethodDef),
        association: Coded(HasSemantics),
    }
    /// Explicit overrides (a method body that implements a declaration).
    MethodImpl = 0x19, MethodImplRow {
        class: Index(TypeDef),
        method_body: Coded(MethodDefOrRef),
        method_declaration: Coded(MethodDefOrRef),
    }
    /// References to modules (native DLLs for P/Invoke, too).
    ModuleRef = 0x1A, ModuleRefRow { name: Str }
    /// Type specifications (instantiations, arrays, pointers, ...).
    TypeSpec = 0x1B, TypeSpecRow { signature: Blob }
    /// P/Invoke: the native function a method is.
    ImplMap = 0x1C, ImplMapRow {
        /// `PInvokeAttributes`.
        mapping_flags: U16,
        member_forwarded: Coded(MemberForwarded),
        import_name: Str,
        import_scope: Index(ModuleRef),
    }
    /// Fields with initial data in the image.
    FieldRVA = 0x1D, FieldRVARow {
        rva: U32,
        field: Index(Field),
    }
    /// Edit-and-continue log.
    ENCLog = 0x1E, ENCLogRow {
        token: U32,
        func_code: U32,
    }
    /// Edit-and-continue token map.
    ENCMap = 0x1F, ENCMapRow { token: U32 }
    /// The assembly (one row, in its manifest module).
    Assembly = 0x20, AssemblyRow {
        /// `AssemblyHashAlgorithm`.
        hash_alg_id: U32,
        major_version: U16,
        minor_version: U16,
        build_number: U16,
        revision_number: U16,
        /// `AssemblyFlags`.
        flags: U32,
        public_key: Blob,
        name: Str,
        culture: Str,
    }
    /// (Unused.)
    AssemblyProcessor = 0x21, AssemblyProcessorRow { processor: U32 }
    /// (Unused.)
    AssemblyOS = 0x22, AssemblyOSRow {
        os_platform_id: U32,
        os_major_version: U32,
        os_minor_version: U32,
    }
    /// References to other assemblies.
    AssemblyRef = 0x23, AssemblyRefRow {
        major_version: U16,
        minor_version: U16,
        build_number: U16,
        revision_number: U16,
        /// `AssemblyFlags`.
        flags: U32,
        public_key_or_token: Blob,
        name: Str,
        culture: Str,
        hash_value: Blob,
    }
    /// (Unused.)
    AssemblyRefProcessor = 0x24, AssemblyRefProcessorRow {
        processor: U32,
        assembly_ref: Index(AssemblyRef),
    }
    /// (Unused.)
    AssemblyRefOS = 0x25, AssemblyRefOSRow {
        os_platform_id: U32,
        os_major_version: U32,
        os_minor_version: U32,
        assembly_ref: Index(AssemblyRef),
    }
    /// The assembly's other files (modules, linked resources).
    File = 0x26, FileRow {
        /// `FileAttributes` (1: no metadata).
        flags: U32,
        name: Str,
        hash_value: Blob,
    }
    /// Types the assembly exports from its other modules, and forwards to
    /// other assemblies.
    ExportedType = 0x27, ExportedTypeRow {
        /// `TypeAttributes` (0x00200000: a forwarder).
        flags: U32,
        /// The TypeDef's token in its module (a hint).
        type_def_id: U32,
        type_name: Str,
        type_namespace: Str,
        implementation: Coded(Implementation),
    }
    /// Manifest resources: embedded (at Offset in the CLI header's
    /// resources), in another file, or in another assembly.
    ManifestResource = 0x28, ManifestResourceRow {
        offset: U32,
        /// `ManifestResourceAttributes` (1 public, 2 private).
        flags: U32,
        name: Str,
        /// Null for a resource in this file.
        implementation: Coded(Implementation),
    }
    /// Which types are nested in which.
    NestedClass = 0x29, NestedClassRow {
        nested_class: Index(TypeDef),
        enclosing_class: Index(TypeDef),
    }
    /// Generic parameters of types and methods.
    GenericParam = 0x2A, GenericParamRow {
        number: U16,
        /// `GenericParameterAttributes`.
        flags: U16,
        owner: Coded(TypeOrMethodDef),
        name: Str,
    }
    /// Instantiations of generic methods.
    MethodSpec = 0x2B, MethodSpecRow {
        method: Coded(MethodDefOrRef),
        instantiation: Blob,
    }
    /// Constraints on generic parameters.
    GenericParamConstraint = 0x2C, GenericParamConstraintRow {
        owner: Index(GenericParam),
        constraint: Coded(TypeDefOrRef),
    }
    /// Portable PDB: source documents.
    Document = 0x30, DocumentRow {
        /// A document name blob (a separator and parts).
        name: Blob,
        hash_algorithm: Guid,
        hash: Blob,
        language: Guid,
    }
    /// Portable PDB: each method's sequence points.
    MethodDebugInformation = 0x31, MethodDebugInformationRow {
        document: Index(Document),
        sequence_points: Blob,
    }
    /// Portable PDB: lexical scopes.
    LocalScope = 0x32, LocalScopeRow {
        method: Index(MethodDef),
        import_scope: Index(ImportScope),
        variable_list: List(LocalVariable),
        constant_list: List(LocalConstant),
        start_offset: U32,
        length: U32,
    }
    /// Portable PDB: local variables.
    LocalVariable = 0x33, LocalVariableRow {
        attributes: U16,
        index: U16,
        name: Str,
    }
    /// Portable PDB: local constants.
    LocalConstant = 0x34, LocalConstantRow {
        name: Str,
        signature: Blob,
    }
    /// Portable PDB: namespace imports.
    ImportScope = 0x35, ImportScopeRow {
        parent: Index(ImportScope),
        imports: Blob,
    }
    /// Portable PDB: state machines' MoveNext and the methods that start
    /// them.
    StateMachineMethod = 0x36, StateMachineMethodRow {
        move_next_method: Index(MethodDef),
        kickoff_method: Index(MethodDef),
    }
    /// Portable PDB: custom debug information.
    CustomDebugInformation = 0x37, CustomDebugInformationRow {
        parent: Coded(HasCustomDebugInformation),
        kind: Guid,
        value: Blob,
    }
}

impl TableId {
    /// The `Ptr` table that orders this one, in uncompressed streams.
    pub const fn ptr_table(self) -> Option<TableId> {
        match self {
            TableId::Field => Some(TableId::FieldPtr),
            TableId::MethodDef => Some(TableId::MethodPtr),
            TableId::Param => Some(TableId::ParamPtr),
            TableId::Event => Some(TableId::EventPtr),
            TableId::Property => Some(TableId::PropertyPtr),
            _ => None,
        }
    }

    /// Whether this is one of the portable PDB's tables.
    pub const fn is_debug(self) -> bool {
        self as u8 >= 0x30
    }
}

impl fmt::Display for TableId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}
