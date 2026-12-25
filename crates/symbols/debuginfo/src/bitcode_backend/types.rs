//! Types, from debug metadata: their shapes, sizes, names, enumerators, and
//! the classes with their bases and methods. (Their layouts are in
//! [`super::layouts`].)
//!
//! A type is a metadata node: `DIBasicType`, `DIDerivedType` (pointers,
//! qualifiers, typedefs), `DICompositeType`, `DISubroutineType`. Most are
//! their module's; one that only one function uses can be in the function's
//! own metadata, whose IDs start where the module's end. A [`TypeRef`] says
//! which of those spaces, and the ID there.
//!
//! Typedefs are looked through, as in DWARF's backend; and a declaration is
//! the definition with its identifier (its mangled name, which C++ and Rust
//! give), in whichever module.

use turbonop_dwarf::consts::*;
use turbonop_hash::Map as HashMap;
use turbonop_llvm_bitcode::tables::{
    METADATA_BASIC_TYPE, METADATA_COMPOSITE_TYPE, METADATA_DERIVED_TYPE, METADATA_ENUMERATOR,
    METADATA_FIXED_POINT_TYPE, METADATA_GLOBAL_VAR, METADATA_GLOBAL_VAR_EXPR, METADATA_NAMESPACE,
    METADATA_NODE, METADATA_SUBPROGRAM, METADATA_SUBRANGE, METADATA_SUBRANGE_TYPE,
    METADATA_SUBROUTINE_TYPE,
};
use turbonop_llvm_module::{ConstantKind, MetadataNode, MetadataView, Module, ValueRef};

use super::{BitcodeInfo, Object, ObjectKind, index, scopes, text};
use crate::dwarf_backend::{VOID, basic, distinct_classes};
use crate::{
    BasicType, Class, Enumerators, Method, MethodKind, PointerKind, Qualifiers, TypeRef, TypeShape,
    TypeSpelling,
};

/// A variable: its address and compiland, where it is declared, and its type.
type Variable = ((u64, u32), Option<(String, u32)>, TypeRef);

/// How many typedefs, qualifiers, and scopes are followed.
const MAX_CHAIN: usize = 64;
/// How deep a name is written, and how long it grows.
const MAX_NAME_DEPTH: u32 = 20;
const MAX_NAME_LEN: usize = 4096;
/// The most array dimensions read.
const MAX_DIMENSIONS: usize = 32;

/// `DW_LANG_Rust`.
const RUST: u64 = 0x1C;

/// `DIFlags`.
pub(super) mod flags {
    pub const FORWARD_DECLARATION: u64 = 1 << 2;
    pub const VIRTUAL: u64 = 1 << 5;
    pub const ARTIFICIAL: u64 = 1 << 6;
    pub const STATIC_MEMBER: u64 = 1 << 12;
    pub const BIT_FIELD: u64 = 1 << 19;
}

/// Where the metadata of types is: each module's own, then each of its
/// functions'.
#[derive(Debug, Default)]
pub(super) struct Spaces {
    /// Each space's module, and which of its bodies it is of.
    all: Vec<(u32, Option<u32>)>,
    /// Each module's own space.
    modules: Vec<u32>,
    /// The definition of each identifier.
    definitions: HashMap<Vec<u8>, TypeRef>,
    /// Whether each module's compile units are all rustc's.
    rust: Vec<bool>,
}

/// A metadata node, and where it is.
#[derive(Clone, Copy)]
pub(super) struct Node<'a, 'd> {
    module: &'a Module<'d>,
    view: MetadataView<'a, 'd>,
    /// The space of the metadata it can refer to.
    space: u32,
    /// Its module's space.
    module_space: u32,
    pub(super) code: u32,
    pub(super) ops: &'a [u64],
}

impl<'a, 'd> Node<'a, 'd> {
    /// Operand `i`; 0 if it has fewer.
    pub(super) fn op(&self, i: usize) -> u64 {
        self.ops.get(i).copied().unwrap_or(0)
    }

    /// The ID operand `i` refers to.
    fn id(&self, i: usize) -> Option<u32> {
        u32::try_from(self.op(i).checked_sub(1)?).ok()
    }

    /// The string operand `i` refers to; empty for none.
    pub(super) fn string(&self, i: usize) -> &'a [u8] {
        let string = self.id(i).and_then(|id| self.view.string(id));
        string.unwrap_or_default()
    }

    /// The reference to entry `id` of the metadata this is in.
    fn reference(&self, id: u32) -> TypeRef {
        let is_modules = (id as usize) < self.module.metadata.nodes.len();
        let space = if is_modules {
            self.module_space
        } else {
            self.space
        };
        reference(space, id)
    }

    /// The type operand `i` refers to: [`VOID`] for none.
    pub(super) fn ty(&self, i: usize) -> TypeRef {
        self.id(i).map_or(VOID, |id| self.reference(id))
    }

    /// The node operand `i` refers to.
    pub(super) fn node(&self, i: usize) -> Option<Self> {
        self.at(self.id(i)?)
    }

    fn at(&self, id: u32) -> Option<Self> {
        let (code, ops) = self.view.node(id)?;
        Some(Self { code, ops, ..*self })
    }

    /// The nodes in the list operand `i` refers to, with their references.
    /// (`None` is a null one.)
    pub(super) fn list(&self, i: usize) -> Vec<Option<(TypeRef, Self)>> {
        let Some(list) = self.node(i).filter(|n| n.code == METADATA_NODE) else {
            return Vec::new();
        };
        let ids = (0..list.ops.len()).map(|i| list.id(i));
        ids.map(|id| id.and_then(|id| Some((self.reference(id), self.at(id)?))))
            .collect()
    }

    /// Its `DW_TAG`.
    pub(super) fn tag(&self) -> u16 {
        match self.code {
            METADATA_BASIC_TYPE
            | METADATA_FIXED_POINT_TYPE
            | METADATA_DERIVED_TYPE
            | METADATA_COMPOSITE_TYPE => u16::try_from(self.op(1)).unwrap_or(0),
            METADATA_SUBROUTINE_TYPE => DW_TAG_SUBROUTINE_TYPE,
            METADATA_SUBPROGRAM => DW_TAG_SUBPROGRAM,
            _ => 0,
        }
    }

    /// Its `DIFlags`, if it is a type or a member.
    pub(super) fn flags(&self) -> u64 {
        match self.code {
            METADATA_DERIVED_TYPE | METADATA_COMPOSITE_TYPE => self.op(10),
            METADATA_BASIC_TYPE => self.op(6),
            METADATA_SUBPROGRAM => self.op(if self.op(0) & 4 != 0 { 11 } else { 13 }),
            _ => 0,
        }
    }

    pub(super) fn has(&self, flag: u64) -> bool {
        self.flags() & flag != 0
    }

    pub(super) fn is_class(&self) -> bool {
        self.code == METADATA_COMPOSITE_TYPE
            && matches!(
                self.tag(),
                DW_TAG_STRUCTURE_TYPE | DW_TAG_CLASS_TYPE | DW_TAG_INTERFACE_TYPE
            )
    }

    pub(super) fn is_union(&self) -> bool {
        self.code == METADATA_COMPOSITE_TYPE && self.tag() == DW_TAG_UNION_TYPE
    }

    pub(super) fn is_declaration(&self) -> bool {
        self.has(flags::FORWARD_DECLARATION)
    }

    /// The integer the constant operand `i` refers to is, its bits.
    pub(super) fn constant(&self, i: usize) -> Option<u128> {
        let MetadataNode::Value { value, .. } = self.view.get(self.id(i)?)? else {
            return None;
        };
        match &self.module.constant(*value)?.kind {
            ConstantKind::Integer(i) => Some(u128::from(i.cast_unsigned())),
            ConstantKind::WideInteger(words) => {
                let word = |i: usize| words.get(i).map_or(0, |&w| sign_rotated(w).cast_unsigned());
                Some(u128::from(word(0)) | u128::from(word(1)) << 64)
            }
            ConstantKind::Null => Some(0),
            _ => None,
        }
    }

    /// A size or offset in bits: operand `i`, or the constant it refers to.
    /// (Some languages' are known only as the program runs.)
    pub(super) fn bits(&self, i: usize) -> Option<u64> {
        let is_node = self.op(0)
            & if self.code == METADATA_COMPOSITE_TYPE {
                4
            } else {
                2
            };
        if is_node == 0 {
            return Some(self.op(i));
        }
        u64::try_from(self.constant(i)?).ok()
    }

    /// Its size in bytes.
    fn size(&self) -> Option<u64> {
        let at = match self.code {
            METADATA_BASIC_TYPE | METADATA_FIXED_POINT_TYPE => 3,
            METADATA_DERIVED_TYPE | METADATA_COMPOSITE_TYPE => 7,
            METADATA_SUBRANGE_TYPE => 5,
            _ => return None,
        };
        self.bits(at).map(|bits| bits.div_ceil(8))
    }

    /// The bytes of its target's pointers.
    pub(super) fn pointer_size(&self) -> u64 {
        // (`p:32:32`, `p0:64:64`; 64 bits if the layout doesn't say.)
        let layout = String::from_utf8_lossy(&self.module.datalayout);
        let bits = layout.split('-').find_map(|part| {
            let rest = part.strip_prefix("p:").or_else(|| part.strip_prefix("p0:"));
            rest?.split(':').next()?.parse::<u64>().ok()
        });
        bits.filter(|b| (8..=128).contains(b)).unwrap_or(64) / 8
    }

    /// An array's dimensions, each's elements if they are counted.
    fn dimensions(&self) -> Vec<Option<u64>> {
        let ranges = self.list(11).into_iter().flatten();
        ranges
            .filter(|(_, n)| n.code == METADATA_SUBRANGE)
            .take(MAX_DIMENSIONS)
            .map(|(_, n)| {
                let version = n.op(0) >> 1;
                let number = |i: usize| {
                    let low = n.constant(i)? & u128::from(u64::MAX);
                    Some(u64::try_from(low).ok()?.cast_signed())
                };
                let count = match version {
                    0 => Some(n.op(1).cast_signed()),
                    1 => number(1),
                    _ => number(1).or_else(|| {
                        let lower = number(2).unwrap_or(0);
                        number(3)?.checked_sub(lower)?.checked_add(1)
                    }),
                };
                // (-1 of them: C's `[]`.)
                u64::try_from(count?).ok()
            })
            .collect()
    }
}

/// A number whose lowest bit is its sign, a negative one's bits inverted: as
/// old bitcode has an enumerator's.
fn zigzag(v: u64) -> i64 {
    let half = (v >> 1).cast_signed();
    if v & 1 == 0 { half } else { !half }
}

/// A number whose lowest bit is its sign.
fn sign_rotated(v: u64) -> i64 {
    match (v & 1, v >> 1) {
        (0, n) => n.cast_signed(),
        // (Minus zero is the least one.)
        (_, 0) => i64::MIN,
        (_, n) => n.cast_signed().wrapping_neg(),
    }
}

impl Spaces {
    pub(super) fn new(info: &BitcodeInfo<'_>) -> Self {
        let mut out = Self::default();
        for (number, m) in (0u32..).zip(&info.bitcode.modules) {
            out.modules.push(index(out.all.len()));
            out.all.push((number, None));
            let bodies = 0..index(m.bodies.len());
            out.all.extend(bodies.map(|b| (number, Some(b))));
            let units = m.metadata.compile_units();
            let is_rust = |u: &turbonop_llvm_module::CompileUnit<'_>| {
                let node = m.metadata.node(u.id);
                node.is_some_and(|(_, ops)| ops.get(1) == Some(&RUST))
            };
            out.rust
                .push(!units.is_empty() && units.iter().all(is_rust));
        }
        let mut definitions = HashMap::default();
        out.each(info, |at, n| {
            let identifier = n.string(15);
            if n.code == METADATA_COMPOSITE_TYPE && !identifier.is_empty() && !n.is_declaration() {
                definitions.entry(identifier.to_vec()).or_insert(at);
            }
        });
        out.definitions = definitions;
        out
    }

    /// Each node of every space, by itself.
    pub(super) fn each<'a, 'd>(
        &self,
        info: &'a BitcodeInfo<'d>,
        mut f: impl FnMut(TypeRef, Node<'a, 'd>),
    ) {
        for space in 0..index(self.all.len()) {
            let Some((nodes, first)) = self.own(info, space) else {
                continue;
            };
            for id in (first..).take(nodes.len()) {
                let at = reference(space, id);
                if let Some(n) = self.node(info, at) {
                    f(at, n);
                }
            }
        }
    }

    /// The nodes that are `space`'s own, and the ID of the first.
    fn own<'a, 'd>(
        &self,
        info: &'a BitcodeInfo<'d>,
        space: u32,
    ) -> Option<(&'a [MetadataNode<'d>], u32)> {
        let &(module, body) = self.all.get(space as usize)?;
        let m = info.bitcode.modules.get(module as usize)?;
        Some(match body {
            None => (&m.metadata.nodes, 0),
            Some(b) => {
                let view = m.bodies.get(b as usize)?.metadata(m);
                (view.local, index(m.metadata.nodes.len()))
            }
        })
    }

    pub(super) fn node<'a, 'd>(
        &self,
        info: &'a BitcodeInfo<'d>,
        ty: TypeRef,
    ) -> Option<Node<'a, 'd>> {
        if ty == VOID {
            return None;
        }
        let space = u32::try_from(ty.0 >> 32).ok()?;
        let id = u32::try_from((ty.0 & u64::from(u32::MAX)).checked_sub(1)?).ok()?;
        let &(module, body) = self.all.get(space as usize)?;
        let m = info.bitcode.modules.get(module as usize)?;
        let view = match body {
            None => m.metadata.view(),
            Some(b) => m.bodies.get(b as usize)?.metadata(m),
        };
        let (code, ops) = view.node(id)?;
        Some(Node {
            module: m,
            view,
            space,
            module_space: *self.modules.get(module as usize)?,
            code,
            ops,
        })
    }
}

/// A method's kind, by what its `DISubprogram` says.
fn method_kind(n: &Node<'_, '_>) -> MethodKind {
    let virtuality = if n.op(0) & 4 != 0 { n.op(9) } else { n.op(11) } & 3;
    match virtuality {
        2 => MethodKind::PureVirtual,
        1 => MethodKind::Virtual,
        _ if n.has(flags::STATIC_MEMBER) => MethodKind::Static,
        _ => MethodKind::Plain,
    }
}

impl<'data> BitcodeInfo<'data> {
    pub(super) fn spaces(&self) -> &Spaces {
        self.spaces.get_or_init(|| Spaces::new(self))
    }

    pub(super) fn type_node(&self, ty: TypeRef) -> Option<Node<'_, 'data>> {
        self.spaces().node(self, ty)
    }

    /// `ty`, past typedefs (and, if `qualifiers`, qualifiers, which are
    /// gathered there), and as its definition if it is only declared.
    pub(super) fn through(&self, ty: TypeRef, mut qualifiers: Option<&mut Qualifiers>) -> TypeRef {
        let mut at = ty;
        for _ in 0..MAX_CHAIN {
            let Some(n) = self.type_node(at) else {
                return at;
            };
            match (n.tag(), qualifiers.as_deref_mut()) {
                (DW_TAG_TYPEDEF | DW_TAG_LLVM_PTRAUTH_TYPE, _) => {}
                (DW_TAG_CONST_TYPE, Some(q)) => q.is_const = true,
                (DW_TAG_VOLATILE_TYPE, Some(q)) => q.is_volatile = true,
                (DW_TAG_RESTRICT_TYPE, Some(q)) => q.is_restrict = true,
                _ if n.code == METADATA_COMPOSITE_TYPE && n.is_declaration() => {
                    let known = self.spaces().definitions.get(n.string(15));
                    return known.copied().unwrap_or(at);
                }
                _ => return at,
            }
            at = n.ty(6);
        }
        at
    }

    /// See [`crate::DebugInfo::type_shape`].
    pub(crate) fn type_shape(&self, ty: TypeRef) -> TypeShape {
        let void = TypeShape::Basic {
            kind: BasicType::Void,
            size: 0,
        };
        if ty == VOID {
            return void;
        }
        let mut qualifiers = Qualifiers::default();
        let at = self.through(ty, Some(&mut qualifiers));
        if qualifiers != Qualifiers::default() {
            return TypeShape::Modified {
                base: at,
                qualifiers,
            };
        }
        if at == VOID {
            return void;
        }
        let Some(n) = self.type_node(at) else {
            return TypeShape::Unknown;
        };
        let pointer = |kind| TypeShape::Pointer {
            target: n.ty(6),
            kind,
            class: (kind == PointerKind::Member).then(|| n.ty(11)),
            qualifiers: Qualifiers::default(),
            size: self.type_size(at).unwrap_or(0),
        };
        match n.tag() {
            DW_TAG_BASE_TYPE => {
                let size = n.size().unwrap_or(0);
                TypeShape::Basic {
                    kind: basic(n.op(5), &text(n.string(2)), size),
                    size,
                }
            }
            DW_TAG_UNSPECIFIED_TYPE => TypeShape::Udt {
                name: text(n.string(2)),
            },
            DW_TAG_POINTER_TYPE => pointer(PointerKind::Pointer),
            DW_TAG_REFERENCE_TYPE => pointer(PointerKind::LValueReference),
            DW_TAG_RVALUE_REFERENCE_TYPE => pointer(PointerKind::RValueReference),
            DW_TAG_PTR_TO_MEMBER_TYPE => pointer(PointerKind::Member),
            DW_TAG_ENUMERATION_TYPE => TypeShape::Enum {
                name: self.qualified_name(at),
            },
            DW_TAG_ARRAY_TYPE => TypeShape::Array {
                element: n.ty(6),
                size: self.type_size(at).unwrap_or(0),
            },
            _ if n.is_class() || n.is_union() => TypeShape::Udt {
                name: self.qualified_name(at),
            },
            DW_TAG_SUBROUTINE_TYPE => self.function_shape(&n),
            DW_TAG_SUBPROGRAM => match n.node(6) {
                Some(n) if n.code == METADATA_SUBROUTINE_TYPE => self.function_shape(&n),
                _ => TypeShape::Unknown,
            },
            _ => TypeShape::Unknown,
        }
    }

    fn function_shape(&self, n: &Node<'_, 'data>) -> TypeShape {
        let mut types = n.list(2).into_iter();
        let ret = types.next().flatten().map_or(VOID, |(at, _)| at);
        let mut args = Vec::new();
        let mut class = None;
        let mut this_qualifiers = None;
        for (i, t) in types.enumerate() {
            match t {
                // `this`: a pointer to the (qualified) class.
                Some((_, n)) if i == 0 && n.has(flags::ARTIFICIAL) => {
                    let mut q = Qualifiers::default();
                    class = Some(self.through(n.ty(6), Some(&mut q)));
                    this_qualifiers = Some(q);
                }
                Some((at, _)) => args.push(at),
                // `...`.
                None => args.push(TypeRef(0)),
            }
        }
        TypeShape::Function {
            ret,
            args,
            class,
            this_qualifiers,
        }
    }

    /// See [`crate::DebugInfo::type_size`].
    pub(crate) fn type_size(&self, ty: TypeRef) -> Option<u64> {
        let at = self.through(ty, Some(&mut Qualifiers::default()));
        let n = self.type_node(at)?;
        if n.is_declaration() || n.tag() == DW_TAG_UNSPECIFIED_TYPE {
            return None;
        }
        let is_pointer = matches!(
            n.tag(),
            DW_TAG_POINTER_TYPE | DW_TAG_REFERENCE_TYPE | DW_TAG_RVALUE_REFERENCE_TYPE
        );
        // (Some compilers leave out what the target says.)
        n.size()
            .filter(|&size| size > 0 || !is_pointer)
            .or_else(|| is_pointer.then(|| n.pointer_size()))
    }

    /// See [`crate::DebugInfo::type_spelling`]: its module's.
    pub(crate) fn type_spelling(&self, ty: TypeRef) -> TypeSpelling {
        let spaces = self.spaces();
        let module = usize::try_from(ty.0 >> 32)
            .ok()
            .and_then(|space| spaces.all.get(space))
            .map(|s| s.0 as usize);
        match module.and_then(|m| spaces.rust.get(m)) {
            Some(true) => TypeSpelling::Rust,
            _ => TypeSpelling::Cpp,
        }
    }

    /// Whether each compiland is rustc's: its module, or compile unit, is.
    pub(crate) fn rust_compilands(&self) -> Vec<bool> {
        let rust = &self.spaces().rust;
        let mut out = vec![false; self.compilands().len()];
        for o in &self.contents().objects {
            if rust.get(o.module as usize) == Some(&true)
                && let Some(is_rust) = out.get_mut(o.compiland as usize)
            {
                *is_rust = true;
            }
        }
        out
    }

    /// The name of type `ty`, with the namespaces and types it is in.
    pub(super) fn qualified_name(&self, ty: TypeRef) -> String {
        let mut names: Vec<String> = Vec::new();
        let mut at = self.type_node(ty);
        while let Some(n) = at
            && names.len() < MAX_CHAIN
        {
            let (scope, name) = match n.code {
                METADATA_COMPOSITE_TYPE | METADATA_DERIVED_TYPE => (5, 2),
                // (Old bitcode's has a file between.)
                METADATA_NAMESPACE if n.ops.len() == 5 => (1, 3),
                METADATA_NAMESPACE => (1, 2),
                _ => break,
            };
            let name = n.string(name);
            names.push(if name.is_empty() {
                String::from(match n.tag() {
                    _ if n.code == METADATA_NAMESPACE => "(anonymous namespace)",
                    DW_TAG_CLASS_TYPE => "(anonymous class)",
                    DW_TAG_STRUCTURE_TYPE => "(anonymous struct)",
                    DW_TAG_UNION_TYPE => "(anonymous union)",
                    DW_TAG_ENUMERATION_TYPE => "(anonymous enum)",
                    _ => "(anonymous)",
                })
            } else {
                text(name)
            });
            at = n.node(scope);
        }
        names.reverse();
        names.join("::")
    }

    /// See [`crate::DebugInfo::type_name`]. (In the style of the others'
    /// names, typedefs' kept, as DWARF's are.)
    pub(crate) fn type_name(&self, ty: TypeRef) -> String {
        let mut out = String::new();
        self.write_name(ty, &mut out, 0);
        out
    }

    fn write_name(&self, ty: TypeRef, out: &mut String, depth: u32) {
        if out.len() > MAX_NAME_LEN || depth > MAX_NAME_DEPTH {
            if !out.ends_with("...") {
                out.push_str("...");
            }
            return;
        }
        if ty == VOID {
            out.push_str("void");
            return;
        }
        let Some(n) = self.type_node(ty) else {
            out.push_str("<unknown type>");
            return;
        };
        let target = n.ty(6);
        let is_rust = self.type_spelling(ty) == TypeSpelling::Rust;
        let mut around = |before: &str, after: &str| {
            out.push_str(before);
            self.write_name(target, out, depth + 1);
            out.push_str(after);
        };
        match n.tag() {
            DW_TAG_CONST_TYPE | DW_TAG_VOLATILE_TYPE | DW_TAG_ATOMIC_TYPE => {
                let word = match n.tag() {
                    DW_TAG_CONST_TYPE => "const",
                    DW_TAG_VOLATILE_TYPE => "volatile",
                    _ => "_Atomic",
                };
                // A qualified pointer: `T * const`; anything else: `const T`.
                if self.is_pointer(target) {
                    around("", &format!(" {word}"));
                } else {
                    around(&format!("{word} "), "");
                }
            }
            DW_TAG_RESTRICT_TYPE => around("", " __restrict"),
            DW_TAG_LLVM_PTRAUTH_TYPE => {
                let how = n.op(14);
                let (key, address, extra) = (how & 0xF, how >> 4 & 1, how >> 5 & 0xFFFF);
                around("", &format!("__ptrauth({key}, {address}, {extra})"));
            }
            // (rustc names its pointers: `&T`, `*mut T`, `fn(u8) -> T`.)
            DW_TAG_POINTER_TYPE if !n.string(2).is_empty() => out.push_str(&text(n.string(2))),
            DW_TAG_POINTER_TYPE if is_rust => around("*", ""),
            DW_TAG_POINTER_TYPE => around("", " *"),
            DW_TAG_REFERENCE_TYPE => around("", " &"),
            DW_TAG_RVALUE_REFERENCE_TYPE => around("", " &&"),
            DW_TAG_PTR_TO_MEMBER_TYPE => {
                around("", " ");
                self.write_name(n.ty(11), out, depth + 1);
                out.push_str("::*");
            }
            DW_TAG_ARRAY_TYPE if is_rust => {
                let count = n.dimensions().first().copied().flatten();
                // (With none, a slice at the end of a structure.)
                around("[", &count.map_or("]".into(), |n| format!("; {n}]")));
            }
            DW_TAG_ARRAY_TYPE => {
                let dimensions = n.dimensions();
                let counts = dimensions.iter().map(|d| match d {
                    Some(n) => format!("[{n}]"),
                    None => "[]".into(),
                });
                let counts: String = counts.collect();
                around("", if counts.is_empty() { "[]" } else { &counts });
            }
            DW_TAG_SUBROUTINE_TYPE => self.write_function(&n, out, depth),
            DW_TAG_SUBPROGRAM => self.write_name(n.ty(6), out, depth + 1),
            DW_TAG_TYPEDEF | DW_TAG_ENUMERATION_TYPE => out.push_str(&self.qualified_name(ty)),
            _ if n.is_class() || n.is_union() => out.push_str(&self.qualified_name(ty)),
            _ => {
                let at = if n.code == METADATA_SUBRANGE_TYPE {
                    1
                } else {
                    2
                };
                match n.string(at) {
                    [] => out.push_str("<unnamed type>"),
                    name => out.push_str(&text(name)),
                }
            }
        }
    }

    /// `int (char, ...)`.
    fn write_function(&self, n: &Node<'_, 'data>, out: &mut String, depth: u32) {
        let types = n.list(2);
        let ret = types.first().copied().flatten().map_or(VOID, |(at, _)| at);
        self.write_name(ret, out, depth + 1);
        out.push_str(" (");
        for (i, t) in types.iter().skip(1).enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            match t {
                Some((at, _)) => self.write_name(*at, out, depth + 1),
                None => out.push_str("..."),
            }
            if out.len() > MAX_NAME_LEN {
                break;
            }
        }
        out.push(')');
    }

    fn is_pointer(&self, ty: TypeRef) -> bool {
        self.type_node(ty).is_some_and(|n| {
            matches!(
                n.tag(),
                DW_TAG_POINTER_TYPE
                    | DW_TAG_REFERENCE_TYPE
                    | DW_TAG_RVALUE_REFERENCE_TYPE
                    | DW_TAG_PTR_TO_MEMBER_TYPE
                    | DW_TAG_LLVM_PTRAUTH_TYPE
            )
        })
    }

    /// Whether `ty` is a signed number.
    pub(super) fn is_signed(&self, ty: TypeRef) -> bool {
        matches!(
            self.type_shape(ty),
            TypeShape::Basic {
                kind: BasicType::Int | BasicType::Long | BasicType::Char,
                ..
            }
        )
    }

    /// See [`crate::DebugInfo::enumerators`].
    pub(crate) fn enumerators(&self, ty: TypeRef) -> Option<Enumerators> {
        let n = self.type_node(self.through(ty, None))?;
        if n.tag() != DW_TAG_ENUMERATION_TYPE {
            return None;
        }
        let mut any_negative = false;
        let mut values = Vec::new();
        for (_, e) in n.list(11).into_iter().flatten() {
            if e.code != METADATA_ENUMERATOR {
                continue;
            }
            // (The words of a wide one, low first, are after its width.)
            let is_wide = e.op(0) & 4 != 0;
            let is_unsigned = e.op(0) & 2 != 0;
            let value = match (is_wide, e.op(1)) {
                (true, width @ 1..64) if !is_unsigned => {
                    let above = 64 - width;
                    sign_rotated(e.op(3)) << above >> above
                }
                (true, _) => sign_rotated(e.op(3)),
                (false, value) => zigzag(value),
            };
            any_negative |= value < 0 && !is_unsigned;
            values.push((text(e.string(2)), value.cast_unsigned()));
        }
        // Signed if its underlying type is, or, with none named, if any
        // enumerator is negative.
        let underlying = n.ty(6);
        let signed = match underlying == VOID {
            true => any_negative,
            false => self.is_signed(underlying),
        };
        Some(Enumerators { signed, values })
    }

    /// See [`crate::DebugInfo::type_definition`].
    pub(crate) fn type_definition(&self, ty: TypeRef) -> Option<(String, u32)> {
        let n = self.type_node(self.through(ty, None))?;
        let (file, line) = match n.code {
            METADATA_COMPOSITE_TYPE => (n.id(3)?, n.op(4)),
            METADATA_SUBPROGRAM => (n.id(4)?, n.op(5)),
            _ => return None,
        };
        let file = scopes::path(&n.view.file(file)?);
        let line = u32::try_from(line).ok().filter(|&l| l != 0)?;
        (!file.is_empty()).then_some((file, line))
    }

    /// See [`crate::DebugInfo::classes`].
    pub(crate) fn classes(&self) -> Vec<Class> {
        let mut out = Vec::new();
        self.spaces().each(self, |ty, n| {
            if !n.is_class() || n.is_declaration() {
                return;
            }
            let mut class = Class {
                name: self.qualified_name(ty),
                recorded: None,
                ty,
                bases: Vec::new(),
                methods: Vec::new(),
            };
            for (at, e) in n.list(11).into_iter().flatten() {
                match e.tag() {
                    DW_TAG_INHERITANCE => class.bases.push(self.through(e.ty(6), None)),
                    DW_TAG_SUBPROGRAM => class.methods.push(Method {
                        name: text(e.string(2)),
                        ty: at,
                        kind: method_kind(&e),
                    }),
                    _ => {}
                }
            }
            out.push(class);
        });
        out
    }

    /// See [`crate::DebugInfo::program_classes`].
    pub(crate) fn program_classes(&self) -> Vec<Class> {
        distinct_classes(
            self.classes(),
            |ty| self.type_size(ty),
            |ty| self.qualified_name(ty),
        )
    }

    /// Whether any type is recorded.
    pub(super) fn has_types(&self) -> bool {
        let is_type = |n: &MetadataNode<'_>| {
            matches!(
                n,
                MetadataNode::Node {
                    code: METADATA_BASIC_TYPE | METADATA_COMPOSITE_TYPE,
                    ..
                }
            )
        };
        let mut modules = self.bitcode.modules.iter();
        modules.any(|m| {
            let mut own = m.bodies.iter().flat_map(|b| b.metadata(m).local);
            m.metadata.nodes.iter().any(is_type) || own.any(is_type)
        })
    }

    /// See [`crate::DebugInfo::compiland_spelling`].
    pub(crate) fn compiland_spelling(&self, compiland: u32) -> TypeSpelling {
        match self.rust_compilands().get(compiland as usize) {
            Some(true) => TypeSpelling::Rust,
            _ => TypeSpelling::Cpp,
        }
    }

    /// The `DIGlobalVariable` of `object`, if it is a variable with one.
    fn variable_node(&self, object: &Object) -> Option<Node<'_, 'data>> {
        if object.kind != ObjectKind::Variable {
            return None;
        }
        let m = self.bitcode.modules.get(object.module as usize)?;
        let mut of = m.metadata.global_attachments.iter();
        let (_, attached) = of.find(|(v, _)| *v == object.value)?;
        let dbg = m.metadata.kind(b"dbg")?;
        let (_, id) = attached.iter().find(|(kind, _)| *kind == dbg)?;
        let space = *self.spaces().modules.get(object.module as usize)?;
        let n = self.type_node(reference(space, *id))?;
        let n = match n.code {
            METADATA_GLOBAL_VAR_EXPR => n.node(1)?,
            _ => n,
        };
        (n.code == METADATA_GLOBAL_VAR).then_some(n)
    }

    /// The type of `object`: a variable's; or, for a function's, its own
    /// node.
    pub(super) fn object_type(&self, object: &Object) -> Option<TypeRef> {
        if let Some(n) = self.variable_node(object) {
            return Some(n.ty(6));
        }
        let (m, body) = self.body(object)?;
        self.local_reference(object, body.subprogram_id(m)?)
    }

    /// The node of metadata `id` of `object`, a function.
    pub(super) fn local_metadata(&self, object: &Object, id: u32) -> Option<Node<'_, 'data>> {
        self.type_node(self.local_reference(object, id)?)
    }

    /// The reference to metadata `id` of `object`, a function: its own, or its
    /// module's.
    fn local_reference(&self, object: &Object, id: u32) -> Option<TypeRef> {
        let m = self.bitcode.modules.get(object.module as usize)?;
        let module = *self.spaces().modules.get(object.module as usize)?;
        let ValueRef::Function(f) = m.value(object.value)? else {
            return None;
        };
        let own = (id as usize) >= m.metadata.nodes.len();
        let space = match own {
            true => module
                .checked_add(1)?
                .checked_add(m.functions.get(f)?.body.map(index)?)?,
            false => module,
        };
        Some(reference(space, id))
    }

    /// Where the variables at `wanted`'s addresses and compilands are
    /// declared, and their types.
    pub(crate) fn variable_definitions(
        &self,
        wanted: &turbonop_hash::Set<(u64, u32)>,
    ) -> Vec<Variable> {
        let objects = self.contents().objects.iter();
        let variables = objects.filter(|o| o.is_defined && wanted.contains(&(o.addr, o.compiland)));
        variables
            .filter_map(|o| {
                let n = self.variable_node(o)?;
                let declared = n.id(4).and_then(|file| {
                    let file = scopes::path(&n.view.file(file)?);
                    Some((file, u32::try_from(n.op(5)).ok()?))
                });
                Some(((o.addr, o.compiland), declared, n.ty(6)))
            })
            .collect()
    }
}

/// The reference to entry `id` of `space`.
fn reference(space: u32, id: u32) -> TypeRef {
    TypeRef(u64::from(space) << 32 | (u64::from(id) + 1))
}
