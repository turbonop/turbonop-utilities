//! Types' names in Rust's spelling, from a PDB.
//!
//! rustc spells its types' names for a debugger of C++
//! ([`turbonop_demangle::rust::debugger`]), and gives those that aren't
//! structures (integers, thin pointers, arrays) no names at all: these are
//! named here by what they are. Some of what they were isn't recorded, and
//! so isn't in their names:
//!
//! - `usize` is a `u64` (or a `u32`), and `isize` an `i64`;
//! - `*T` is a thin pointer to `T`: a `&T`, `&mut T`, `*const T`,
//!   `*mut T`, or `Box<T>`;
//! - `[T; _]` is an array of a type that takes no room, an empty array, or
//!   a slice at a structure's end;
//! - a function pointer doesn't say that it is `unsafe` or `extern "C"`.

use std::collections::HashMap;

use turbonop_codeview::TypeFormatter;
use turbonop_codeview::symbols::Symbol;
use turbonop_demangle::rust::debugger;

use super::{INLINEE_PENDING, PdbInfo, RUST_PENDING, index};
use crate::{
    BasicType, PointerKind, Symbol as DebugSymbol, SymbolKind, TypeRef, TypeShape, TypeSpelling,
};

/// Rust, as `S_COMPILE3` names a language.
const CV_CFL_RUST: u32 = 21;

/// How deep a name is written, and how long it grows (what is in it when it
/// passes that is its last part).
const MAX_NAME_DEPTH: u32 = 20;
const MAX_NAME_LEN: usize = 4096;
/// How many types are looked at to tell whether one is Rust's.
const MAX_LOOKED_AT: u32 = 64;

/// The name rustc spelled `recorded`, in Rust's spelling; and `recorded`, if
/// it differs.
pub(super) fn respell(recorded: String) -> (String, Option<String>) {
    match debugger::type_name(&recorded) {
        Some(name) if name != recorded => (name, Some(recorded)),
        _ => (recorded, None),
    }
}

/// The name of a function or a variable, in Rust's spelling if its module
/// is rustc's (`rust`): a type's is a path, too, and its generic arguments
/// are types.
pub(crate) fn spell(name: String, rust: bool) -> String {
    if rust { respell(name).0 } else { name }
}

/// Whether rustc made the module whose symbols are `stream`'s.
pub(crate) fn is_rust(stream: &turbonop_pdb::ModuleStream<'_>) -> bool {
    // (It says so first, before the module's procedures.)
    let language = stream
        .symbols()
        .take(64)
        .find_map(|record| match record.parse() {
            Ok(Symbol::Compile3 { flags, .. }) => Some(flags & 0xFF),
            _ => None,
        });
    language == Some(CV_CFL_RUST)
}

/// Spells the names of the symbols of one of rustc's modules.
pub(super) fn spell_symbols(symbols: &mut [DebugSymbol]) {
    for s in symbols {
        s.name = spell(std::mem::take(&mut s.name), true);
        if let Some(f) = &mut s.function {
            f.name = spell(std::mem::take(&mut f.name), true);
        }
        if s.flags & INLINEE_PENDING != 0 {
            s.flags |= RUST_PENDING;
        }
    }
}

/// Spells the names of `symbols` from the `modules`th on, which are of no
/// module, and don't say whose they are, as those before them that they are
/// copies of.
pub(super) fn spell_copies(symbols: &mut [DebugSymbol], modules: usize) {
    let (own, shared) = symbols.split_at_mut(modules);
    let data = |s: &&mut DebugSymbol| s.kind == SymbolKind::Data;
    let mut copies: HashMap<u64, Vec<&mut DebugSymbol>> = HashMap::new();
    for s in shared.iter_mut().filter(data) {
        // (No other name is spelled in another way.)
        if s.name.contains(['$', '<']) {
            copies.entry(s.addr).or_default().push(s);
        }
    }
    if copies.is_empty() {
        return;
    }
    for s in own.iter().filter(|s| s.kind == SymbolKind::Data) {
        for copy in copies.get_mut(&s.addr).into_iter().flatten() {
            if debugger::type_name(&copy.name).as_ref() == Some(&s.name) {
                copy.name.clone_from(&s.name);
            }
        }
    }
}

impl PdbInfo<'_> {
    /// Whose spelling `ty` is named in (see
    /// [`crate::DebugInfo::type_spelling`]).
    pub fn type_spelling(&self, ty: TypeRef) -> TypeSpelling {
        let mut left = MAX_LOOKED_AT;
        if self.names_rust(ty, &mut left) {
            TypeSpelling::Rust
        } else {
            TypeSpelling::Cpp
        }
    }

    /// See [`crate::DebugInfo::compiland_spelling`].
    pub fn compiland_spelling(&self, compiland: u32) -> TypeSpelling {
        let rust = || {
            let dbi = self.pdb.dbi().ok()?;
            let module = dbi.modules().get(compiland as usize)?;
            Some(self.is_rust_module(module))
        };
        match rust() {
            Some(true) => TypeSpelling::Rust,
            _ => TypeSpelling::Cpp,
        }
    }

    /// Whether `ty` is a type rustc described, or a pointer to one, an array
    /// of them, or a function of them.
    fn names_rust(&self, ty: TypeRef, left: &mut u32) -> bool {
        if *left == 0 || index(ty).is_simple() {
            return false;
        }
        *left -= 1;
        match self.type_shape(ty) {
            TypeShape::Udt { .. } | TypeShape::Enum { .. } => self.is_rust_type(ty),
            TypeShape::Pointer { target: ty, .. }
            | TypeShape::Modified { base: ty, .. }
            | TypeShape::Array { element: ty, .. } => self.names_rust(ty, left),
            TypeShape::Function { ret, args, .. } => {
                self.names_rust(ret, left) || args.iter().any(|&a| self.names_rust(a, left))
            }
            _ => false,
        }
    }

    /// Whether `ty` is a structure, union, or enumeration rustc described.
    fn is_rust_type(&self, ty: TypeRef) -> bool {
        self.pdb
            .types()
            .ok()
            .and_then(|types| types.record(index(ty))?.udt())
            .is_some_and(|udt| udt.is_rust())
    }

    /// The type's name, in `spelling`.
    pub fn type_name_as(&self, ty: TypeRef, spelling: TypeSpelling) -> String {
        match spelling {
            TypeSpelling::Cpp => match self.pdb.types() {
                Ok(types) => super::cpp_names::respell(TypeFormatter { types }.name(index(ty))),
                Err(_) => String::new(),
            },
            TypeSpelling::Rust => {
                let mut out = String::new();
                self.write_rust(ty, &mut out, 0);
                out
            }
        }
    }

    fn write_rust(&self, ty: TypeRef, out: &mut String, depth: u32) {
        if out.len() > MAX_NAME_LEN || depth > MAX_NAME_DEPTH {
            if !out.ends_with("...") {
                out.push_str("...");
            }
            return;
        }
        match self.type_shape(ty) {
            TypeShape::Basic { kind, size } if basic(kind, size).is_some() => {
                out.push_str(basic(kind, size).unwrap_or_default());
            }
            TypeShape::Udt { name } | TypeShape::Enum { name } if self.is_rust_type(ty) => {
                out.push_str(&respell(name).0);
            }
            TypeShape::Pointer {
                target,
                kind: PointerKind::Pointer,
                ..
            } => {
                // (A Rust function pointer is the type itself.)
                if !matches!(self.type_shape(target), TypeShape::Function { .. }) {
                    out.push('*');
                }
                self.write_rust(target, out, depth + 1);
            }
            TypeShape::Modified { base, .. } => self.write_rust(base, out, depth + 1),
            TypeShape::Array { element, size } => {
                out.push('[');
                self.write_rust(element, out, depth + 1);
                // (How many there are of what takes no room isn't recorded; nor
                // is whether one of no size is a slice at a structure's end.)
                match self.type_size(element) {
                    Some(each) if each > 0 && size > 0 => {
                        out.push_str(&format!("; {}]", size / each));
                    }
                    _ => out.push_str("; _]"),
                }
            }
            TypeShape::Function {
                ret,
                args,
                class: None,
                ..
            } => {
                out.push_str("fn(");
                for (i, &a) in args.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    if out.len() > MAX_NAME_LEN {
                        break;
                    }
                    match self.type_shape(a) {
                        TypeShape::Basic {
                            kind: BasicType::None,
                            ..
                        } => out.push_str("..."),
                        _ => self.write_rust(a, out, depth + 1),
                    }
                }
                out.push(')');
                if !matches!(
                    self.type_shape(ret),
                    TypeShape::Basic {
                        kind: BasicType::Void,
                        ..
                    }
                ) {
                    out.push_str(" -> ");
                    self.write_rust(ret, out, depth + 1);
                }
            }
            // (Another language's.)
            _ => out.push_str(&self.type_name_as(ty, TypeSpelling::Cpp)),
        }
    }
}

/// Rust's name of a built-in type, if it has one.
fn basic(kind: BasicType, size: u64) -> Option<&'static str> {
    Some(match (kind, size) {
        // (No type: rustc's `!`.)
        (BasicType::None, _) => "!",
        (BasicType::Void, _) => "()",
        (BasicType::Bool, 1) => "bool",
        (BasicType::Char32, _) => "char",
        (BasicType::Int, 1) => "i8",
        (BasicType::Int, 2) => "i16",
        (BasicType::Int | BasicType::Long, 4) => "i32",
        (BasicType::Int, 8) => "i64",
        (BasicType::Int, 16) => "i128",
        (BasicType::UInt, 1) => "u8",
        (BasicType::UInt, 2) => "u16",
        (BasicType::UInt | BasicType::ULong, 4) => "u32",
        (BasicType::UInt, 8) => "u64",
        (BasicType::UInt, 16) => "u128",
        (BasicType::Float, 2) => "f16",
        (BasicType::Float, 4) => "f32",
        (BasicType::Float, 8) => "f64",
        (BasicType::Float, 16) => "f128",
        _ => return None,
    })
}
