//! Who owns what of a managed image: which type, method, or field each row
//! of its metadata is of.

use turbonop_clr::tables::{ColumnKind, TableId};
use turbonop_clr::{CodedIndex, Metadata, Token};
use turbonop_hash::Map as HashMap;

/// Who owns a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Owner {
    Type(u32),
    Method(u32),
    Field(u32),
    /// More than one owner, or none.
    Shared,
}

impl Owner {
    pub(super) fn merge(self, other: Owner) -> Owner {
        if self == other { self } else { Owner::Shared }
    }
}

/// Which members belong to which types, from the metadata.
pub(super) struct Owners<'m, 'd> {
    md: &'m Metadata<'d>,
    param_method: Vec<u32>,
    property_type: Vec<u32>,
    event_type: Vec<u32>,
    pub(super) local_sig_method: HashMap<u32, Owner>,
}

impl<'m, 'd> Owners<'m, 'd> {
    pub(super) fn new(md: &'m Metadata<'d>) -> Self {
        let rows = |t| md.tables().rows(t) as usize + 1;
        let mut param_method = vec![0; rows(TableId::Param)];
        for m in 1..=md.tables().rows(TableId::MethodDef) {
            for p in md.method_params(m) {
                if let Some(slot) = param_method.get_mut(p as usize) {
                    *slot = m;
                }
            }
        }
        let mut property_type = vec![0; rows(TableId::Property)];
        let mut event_type = vec![0; rows(TableId::Event)];
        for t in 1..=md.tables().rows(TableId::TypeDef) {
            for p in md.type_properties(t) {
                if let Some(slot) = property_type.get_mut(p as usize) {
                    *slot = t;
                }
            }
            for e in md.type_events(t) {
                if let Some(slot) = event_type.get_mut(e as usize) {
                    *slot = t;
                }
            }
        }
        Self {
            md,
            param_method,
            property_type,
            event_type,
            local_sig_method: HashMap::default(),
        }
    }

    fn of_list(list: &[u32], rid: u32, wrap: fn(u32) -> Owner) -> Owner {
        match list.get(rid as usize) {
            Some(&o) if o != 0 => wrap(o),
            _ => Owner::Shared,
        }
    }

    /// Who owns what `token` names.
    fn of_token(&self, token: Token, depth: u32) -> Owner {
        let md = self.md;
        if !md.has_row(token) || depth > 4 {
            return Owner::Shared;
        }
        let rid = token.rid();
        match token.table() {
            Some(TableId::TypeDef) => Owner::Type(rid),
            Some(TableId::MethodDef) => Owner::Method(rid),
            Some(TableId::Field) => Owner::Field(rid),
            Some(TableId::Param) => Self::of_list(&self.param_method, rid, Owner::Method),
            Some(TableId::Property) => Self::of_list(&self.property_type, rid, Owner::Type),
            Some(TableId::Event) => Self::of_list(&self.event_type, rid, Owner::Type),
            Some(TableId::InterfaceImpl) => md
                .tables()
                .column(TableId::InterfaceImpl, rid, 0)
                .map_or(Owner::Shared, |c| {
                    self.of_token(Token::new(TableId::TypeDef, c), depth + 1)
                }),
            Some(TableId::GenericParam) => md
                .tables()
                .column(TableId::GenericParam, rid, 2)
                .map_or(Owner::Shared, |c| {
                    let owner = CodedIndex::new(turbonop_clr::CodedIndexKind::TypeOrMethodDef, c);
                    self.of_token(owner.token_or_null(), depth + 1)
                }),
            Some(TableId::GenericParamConstraint) => md
                .tables()
                .column(TableId::GenericParamConstraint, rid, 0)
                .map_or(Owner::Shared, |g| {
                    self.of_token(Token::new(TableId::GenericParam, g), depth + 1)
                }),
            _ => Owner::Shared,
        }
    }

    fn of_coded(&self, table: TableId, rid: u32, column: usize) -> Owner {
        let Some(raw) = self.md.tables().column(table, rid, column) else {
            return Owner::Shared;
        };
        let ColumnKind::Coded(kind) = table.columns()[column].kind else {
            return Owner::Shared;
        };
        let c = CodedIndex::new(kind, raw);
        if c.is_null() {
            return Owner::Shared;
        }
        self.of_token(c.token_or_null(), 0)
    }

    fn of_column(&self, table: TableId, rid: u32, column: usize, target: TableId) -> Owner {
        self.md
            .tables()
            .column(table, rid, column)
            .map_or(Owner::Shared, |r| self.of_token(Token::new(target, r), 0))
    }

    /// Who owns row `rid` of `table`.
    pub(super) fn of_row(&self, table: TableId, rid: u32) -> Owner {
        use TableId as T;
        match table {
            T::TypeDef
            | T::MethodDef
            | T::Field
            | T::Param
            | T::Property
            | T::Event
            | T::InterfaceImpl
            | T::GenericParam
            | T::GenericParamConstraint => self.of_token(Token::new(table, rid), 0),
            T::Constant => self.of_coded(table, rid, 1),
            T::CustomAttribute | T::FieldMarshal | T::ImplMap => {
                self.of_coded(table, rid, if table == T::ImplMap { 1 } else { 0 })
            }
            T::DeclSecurity => self.of_coded(table, rid, 1),
            T::ClassLayout => self.of_column(table, rid, 2, T::TypeDef),
            T::FieldLayout | T::FieldRVA => self.of_column(table, rid, 1, T::Field),
            T::EventMap | T::PropertyMap | T::MethodImpl | T::NestedClass => {
                self.of_column(table, rid, 0, T::TypeDef)
            }
            T::MethodSemantics => self.of_column(table, rid, 1, T::MethodDef),
            T::StandAloneSig => self
                .local_sig_method
                .get(&rid)
                .copied()
                .unwrap_or(Owner::Shared),
            _ => Owner::Shared,
        }
    }
}
