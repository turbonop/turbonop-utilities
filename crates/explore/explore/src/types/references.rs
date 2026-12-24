//! What refers to a type.

use serde::Serialize;
use turbonop_debuginfo::layout::{Layout, PartKind};
use turbonop_debuginfo::{DebugInfo, SymbolKind, TypeRef};

use super::names::names_type;

/// What refers to a type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct References {
    /// The type's name.
    pub name: String,
    /// The types it is in.
    pub types: Vec<Holder>,
    /// The variables and functions whose types name it.
    pub symbols: Vec<Named>,
}

/// A type that has a part whose type names the one asked about: is it, or
/// a pointer to it, an array of it, a template with it as an argument.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Holder {
    /// Its name.
    #[serde(rename = "type")]
    pub type_name: String,
    /// What the part is.
    pub how: HolderKind,
    /// The part: its type, and a member's name.
    pub part: String,
}

/// What part of another a type is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HolderKind {
    /// Its base.
    Base,
    /// A member of it.
    Member,
    /// Its virtual base.
    VirtualBase,
}

impl HolderKind {
    /// Its name.
    pub fn label(self) -> &'static str {
        match self {
            HolderKind::Base => "base",
            HolderKind::Member => "member",
            HolderKind::VirtualBase => "virtual base",
        }
    }
}

/// A variable or function whose type names the one asked about.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Named {
    /// Its name.
    pub name: String,
    /// `function`, or `variable`.
    pub kind: &'static str,
    /// Its type.
    #[serde(rename = "type")]
    pub type_name: String,
}

/// What refers to `target`, one of `all`.
pub(super) fn references(debug: &DebugInfo<'_>, all: &[Layout], target: &Layout) -> References {
    let name = target.name.as_str();
    let mut types: Vec<Holder> = Vec::new();
    for l in all {
        // (PDB layouts' parts are named only in a type's own layout.)
        let full = debug.layout(l.ty);
        let l = full.as_ref().unwrap_or(l);
        let variants = l.variant_parts.iter().flat_map(|v| &v.variants);
        let in_variants = variants.flat_map(|v| v.parts.iter().map(|p| (Some(v.name.as_str()), p)));
        for (variant, p) in l.parts.iter().map(|p| (None, p)).chain(in_variants) {
            let how = match p.kind {
                PartKind::Base => HolderKind::Base,
                PartKind::VirtualBase => HolderKind::VirtualBase,
                PartKind::Member => HolderKind::Member,
                _ => continue,
            };
            if names_type(&p.type_name, name) {
                types.push(Holder {
                    type_name: l.name.clone(),
                    how,
                    part: if let Some(variant) = variant {
                        format!("{} {variant}::{}", p.type_name, p.name)
                    } else if p.kind == PartKind::Member {
                        format!("{} {}", p.type_name, p.name)
                    } else {
                        p.type_name.clone()
                    },
                });
            }
        }
    }
    types.sort();
    types.dedup();
    let mut symbols: Vec<Named> = Vec::new();
    if let Ok(list) = debug.symbols() {
        let mut seen = std::collections::HashSet::new();
        for s in &list {
            let kind = match s.kind {
                SymbolKind::Function => "function",
                SymbolKind::Data => "variable",
                _ => continue,
            };
            if s.type_index == 0 || !seen.insert((s.name.clone(), s.type_index)) {
                continue;
            }
            let type_name = debug.type_name(TypeRef(s.type_index));
            if names_type(&type_name, name) {
                symbols.push(Named {
                    name: s.name.clone(),
                    kind,
                    type_name,
                });
            }
        }
    }
    symbols.sort();
    References {
        name: name.to_string(),
        types,
        symbols,
    }
}
