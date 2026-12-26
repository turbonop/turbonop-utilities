//! Coded indexes: an index in one of several tables, and which.

use super::{TableId, Token};

/// The kinds of coded index (II.24.2.6, and the portable PDB's
/// HasCustomDebugInformation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CodedIndexKind {
    /// TypeDef, TypeRef, TypeSpec.
    TypeDefOrRef,
    /// Field, Param, Property.
    HasConstant,
    /// Anything that can carry a custom attribute (22 tables).
    HasCustomAttribute,
    /// Field, Param.
    HasFieldMarshal,
    /// TypeDef, MethodDef, Assembly.
    HasDeclSecurity,
    /// TypeDef, TypeRef, ModuleRef, MethodDef, TypeSpec.
    MemberRefParent,
    /// Event, Property.
    HasSemantics,
    /// MethodDef, MemberRef.
    MethodDefOrRef,
    /// Field, MethodDef.
    MemberForwarded,
    /// File, AssemblyRef, ExportedType.
    Implementation,
    /// (unused), (unused), MethodDef, MemberRef, (unused).
    CustomAttributeType,
    /// Module, ModuleRef, AssemblyRef, TypeRef.
    ResolutionScope,
    /// TypeDef, MethodDef.
    TypeOrMethodDef,
    /// Anything that can carry custom debug information (27 tables).
    HasCustomDebugInformation,
}

use TableId as T;

const HAS_CUSTOM_ATTRIBUTE: &[Option<TableId>] = &[
    Some(T::MethodDef),
    Some(T::Field),
    Some(T::TypeRef),
    Some(T::TypeDef),
    Some(T::Param),
    Some(T::InterfaceImpl),
    Some(T::MemberRef),
    Some(T::Module),
    Some(T::DeclSecurity),
    Some(T::Property),
    Some(T::Event),
    Some(T::StandAloneSig),
    Some(T::ModuleRef),
    Some(T::TypeSpec),
    Some(T::Assembly),
    Some(T::AssemblyRef),
    Some(T::File),
    Some(T::ExportedType),
    Some(T::ManifestResource),
    Some(T::GenericParam),
    Some(T::GenericParamConstraint),
    Some(T::MethodSpec),
];

const HAS_CUSTOM_DEBUG_INFORMATION: &[Option<TableId>] = &[
    Some(T::MethodDef),
    Some(T::Field),
    Some(T::TypeRef),
    Some(T::TypeDef),
    Some(T::Param),
    Some(T::InterfaceImpl),
    Some(T::MemberRef),
    Some(T::Module),
    Some(T::DeclSecurity),
    Some(T::Property),
    Some(T::Event),
    Some(T::StandAloneSig),
    Some(T::ModuleRef),
    Some(T::TypeSpec),
    Some(T::Assembly),
    Some(T::AssemblyRef),
    Some(T::File),
    Some(T::ExportedType),
    Some(T::ManifestResource),
    Some(T::GenericParam),
    Some(T::GenericParamConstraint),
    Some(T::MethodSpec),
    Some(T::Document),
    Some(T::LocalScope),
    Some(T::LocalVariable),
    Some(T::LocalConstant),
    Some(T::ImportScope),
];

impl CodedIndexKind {
    /// Every kind.
    pub const ALL: [CodedIndexKind; 14] = [
        Self::TypeDefOrRef,
        Self::HasConstant,
        Self::HasCustomAttribute,
        Self::HasFieldMarshal,
        Self::HasDeclSecurity,
        Self::MemberRefParent,
        Self::HasSemantics,
        Self::MethodDefOrRef,
        Self::MemberForwarded,
        Self::Implementation,
        Self::CustomAttributeType,
        Self::ResolutionScope,
        Self::TypeOrMethodDef,
        Self::HasCustomDebugInformation,
    ];

    /// The tables its tags name, in tag order (`None` for an unused tag).
    pub fn tables(self) -> &'static [Option<TableId>] {
        match self {
            Self::TypeDefOrRef => &[Some(T::TypeDef), Some(T::TypeRef), Some(T::TypeSpec)],
            Self::HasConstant => &[Some(T::Field), Some(T::Param), Some(T::Property)],
            Self::HasCustomAttribute => HAS_CUSTOM_ATTRIBUTE,
            Self::HasFieldMarshal => &[Some(T::Field), Some(T::Param)],
            Self::HasDeclSecurity => &[Some(T::TypeDef), Some(T::MethodDef), Some(T::Assembly)],
            Self::MemberRefParent => &[
                Some(T::TypeDef),
                Some(T::TypeRef),
                Some(T::ModuleRef),
                Some(T::MethodDef),
                Some(T::TypeSpec),
            ],
            Self::HasSemantics => &[Some(T::Event), Some(T::Property)],
            Self::MethodDefOrRef => &[Some(T::MethodDef), Some(T::MemberRef)],
            Self::MemberForwarded => &[Some(T::Field), Some(T::MethodDef)],
            Self::Implementation => &[Some(T::File), Some(T::AssemblyRef), Some(T::ExportedType)],
            Self::CustomAttributeType => {
                &[None, None, Some(T::MethodDef), Some(T::MemberRef), None]
            }
            Self::ResolutionScope => &[
                Some(T::Module),
                Some(T::ModuleRef),
                Some(T::AssemblyRef),
                Some(T::TypeRef),
            ],
            Self::TypeOrMethodDef => &[Some(T::TypeDef), Some(T::MethodDef)],
            Self::HasCustomDebugInformation => HAS_CUSTOM_DEBUG_INFORMATION,
        }
    }

    /// How many low bits the tag takes.
    #[allow(clippy::cast_possible_truncation)]
    pub fn tag_bits(self) -> u32 {
        let n = self.tables().len() as u32;
        u32::BITS - (n - 1).leading_zeros()
    }

    /// The coded value for `token`, if this kind can point to its table.
    #[allow(clippy::cast_possible_truncation)]
    pub fn encode(self, token: Token) -> Option<u32> {
        let table = token.table()?;
        let tag = self.tables().iter().position(|&t| t == Some(table))? as u32;
        token
            .rid()
            .checked_shl(self.tag_bits())
            .filter(|v| v >> self.tag_bits() == token.rid())
            .map(|v| v | tag)
    }
}

/// A coded index's value, as it is in its column: decode it with
/// [`CodedIndex::token`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CodedIndex {
    /// Its kind.
    pub kind: CodedIndexKind,
    /// The column's value.
    pub raw: u32,
}

impl CodedIndex {
    /// `raw`, of `kind`.
    pub const fn new(kind: CodedIndexKind, raw: u32) -> Self {
        Self { kind, raw }
    }

    /// The tag.
    pub fn tag(self) -> u32 {
        self.raw & ((1 << self.kind.tag_bits()) - 1)
    }

    /// The table the tag names, if any.
    pub fn table(self) -> Option<TableId> {
        self.kind
            .tables()
            .get(self.tag() as usize)
            .copied()
            .flatten()
    }

    /// The row id.
    pub fn rid(self) -> u32 {
        self.raw >> self.kind.tag_bits()
    }

    /// Whether the row id is 0 (whatever the tag).
    pub fn is_null(self) -> bool {
        self.rid() == 0
    }

    /// The token, if the tag names a table (a null row gives a null token
    /// of that table).
    pub fn token(self) -> Option<Token> {
        Some(Token::new(self.table()?, self.rid()))
    }

    /// The token, or the null token (0) if the tag names no table.
    pub fn token_or_null(self) -> Token {
        self.token().unwrap_or_default()
    }
}
