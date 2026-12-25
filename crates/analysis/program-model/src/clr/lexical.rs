//! What a method's portable PDB says of it that its IL doesn't show: its
//! constants, and where the locals are in scope that are fields of a state
//! machine.

use turbonop_clr::pdb::constants::Constant;
use turbonop_clr::pdb::custom::{Custom, Kind, Value};
use turbonop_clr::tables::{FieldRow, LocalConstantRow, LocalScopeRow};
use turbonop_clr::{Metadata, TableId, Token};

/// A line for each kind of thing there is to say of the method whose row is
/// `m`: `types` is the assembly's metadata, and `pdb` its PDB's.
pub fn lexical(types: &Metadata<'_>, pdb: &Metadata<'_>, m: u32) -> Vec<String> {
    let constants = constants(types, pdb, m);
    let constants =
        (!constants.is_empty()).then(|| format!("constants ({})", constants.join(", ")));
    let hoisted = hoisted(types, pdb, m);
    let hoisted =
        (!hoisted.is_empty()).then(|| format!("locals in fields ({})", hoisted.join(", ")));
    constants.into_iter().chain(hoisted).collect()
}

/// The constants in the method `m`: `int32 Limit = 5`.
fn constants(types: &Metadata<'_>, pdb: &Metadata<'_>, m: u32) -> Vec<String> {
    let scopes = pdb.local_scopes(m).into_iter();
    let rows = scopes.flat_map(|scope| {
        let has = pdb.row::<LocalScopeRow>(scope).is_some();
        has.then(|| pdb.scope_constants(scope))
            .into_iter()
            .flatten()
    });
    rows.filter_map(|rid| {
        let row: LocalConstantRow = pdb.row(rid)?;
        let name = pdb.string(row.name);
        Some(match Constant::parse(pdb, Some(types), row.signature) {
            Ok(c) => format!("{} {name} = {}", c.type_name(Some(types)), c.value),
            Err(_) => format!("{name} = ?"),
        })
    })
    .collect()
}

/// The locals of the method that the state machine method `m` is the code
/// of, which are its type's fields: `total IL_0000-IL_01b0`.
fn hoisted(types: &Metadata<'_>, pdb: &Metadata<'_>, m: u32) -> Vec<String> {
    let method = Token::new(TableId::MethodDef, m);
    let found = Custom::find(pdb, method, Kind::HoistedLocalScopes);
    let Some(Value::HoistedLocalScopes(scopes)) = found else {
        return Vec::new();
    };
    let Some(owner) = types.method_owner(m) else {
        return Vec::new();
    };
    // (The field `<total>5__1` is the first scope's.)
    let named = types.type_fields(owner).filter_map(|rid| {
        let name = types.string(types.row::<FieldRow>(rid)?.name).into_owned();
        let (name, number) = name.strip_prefix('<')?.rsplit_once(">5__")?;
        let index = number.parse::<usize>().ok()?.checked_sub(1)?;
        let &(start, length) = scopes.get(index)?;
        let end = start.saturating_add(length);
        (length > 0 && !name.is_empty()).then(|| format!("{name} IL_{start:04x}-IL_{end:04x}"))
    });
    named.collect()
}
