//! Naming types and functions.
//!
//! A function is named `Parent::name(argument types) const`, its types in
//! C++'s spelling: `void (*)(int)`, `int Shape::*`, `T&&`. Its qualified-name
//! prefix is the debug information's, so the name is the recorded name plus
//! the signature. An integer's name is its platform's: a PDB's `unsigned
//! __int64` is Visual C++'s, `unsigned long` GCC's and Clang's.
//!
//! (SizeBench's own spelling is another: `int64`, `WCHAR`, `enum E`, `T*` for
//! `T&&`, and `R (*function)(args)*`.)
//!
//! What rustc compiled is named as Rust spells it, in every format:
//! `shop::find(&str, u32)` ([`Namer::function_of`]). Its recorded name has
//! its type in it already.

use std::sync::Arc;

use turbonop_hash::Map as HashMap;

use turbonop_debuginfo::{
    BasicType, DebugInfo, PointerKind, Qualifiers, TypeRef, TypeShape, TypeSpelling,
};

/// Bounds the nesting of type references followed (types are untrusted).
const MAX_DEPTH: u32 = 64;
/// The longest type name made.
const MAX_NAME: usize = 4096;

/// What a function type contributes to a function's name: its class (for
/// member functions), and `(args) const`.
struct Signature {
    class: Option<String>,
    suffix: String,
}

/// Names types and function signatures, caching names by type.
pub struct Namer<'d, 'data> {
    debug: &'d DebugInfo<'data>,
    cache: HashMap<TypeRef, String>,
    signatures: HashMap<TypeRef, Signature>,
    /// The same of Rust's functions.
    rust: HashMap<TypeRef, String>,
    /// Which compilands are rustc's, by number.
    rust_compilands: Arc<Vec<bool>>,
    /// Whether integers have Visual C++'s names.
    microsoft: bool,
}

impl<'d, 'data> Namer<'d, 'data> {
    pub fn new(debug: &'d DebugInfo<'data>) -> Self {
        Self {
            debug,
            cache: HashMap::default(),
            signatures: HashMap::default(),
            rust: HashMap::default(),
            rust_compilands: Arc::default(),
            microsoft: matches!(debug, DebugInfo::Pdb(_) | DebugInfo::StaticLibrary(_)),
        }
    }

    /// A namer that spells the functions of rustc's compilands as Rust does
    /// (see [`Self::function_of`]).
    pub fn of_every_language(debug: &'d DebugInfo<'data>) -> Self {
        Self {
            rust_compilands: Arc::new(debug.rust_compilands()),
            ..Self::new(debug)
        }
    }

    /// A namer of the same debug information, with caches of its own (for
    /// another thread).
    pub fn fork(&self) -> Namer<'d, 'data> {
        Namer {
            rust_compilands: Arc::clone(&self.rust_compilands),
            ..Namer::new(self.debug)
        }
    }

    /// The function `name` of type `ty` in `compiland`, with its argument
    /// types, in the spelling of its language.
    pub fn function_of(&mut self, compiland: Option<u32>, name: &str, ty: TypeRef) -> String {
        if self.is_rust(compiland) {
            format!("{name}{}", self.rust_signature(ty))
        } else {
            self.function(name, ty)
        }
    }

    /// Whether `compiland` is rustc's.
    pub(crate) fn is_rust(&self, compiland: Option<u32>) -> bool {
        compiland
            .and_then(|c| self.rust_compilands.get(usize::try_from(c).ok()?))
            .is_some_and(|&rust| rust)
    }

    /// `(argument types)` of function type `ty`, in Rust's spelling.
    fn rust_signature(&mut self, ty: TypeRef) -> &str {
        let debug = self.debug;
        self.rust.entry(ty).or_insert_with(|| {
            let TypeShape::Function { args, .. } = debug.type_shape(ty) else {
                return "()".into();
            };
            let args: Vec<String> = args
                .iter()
                .map(|&a| debug.type_name_as(a, TypeSpelling::Rust))
                .collect();
            format!("({})", args.join(", "))
        })
    }

    /// `name` with the argument types and qualifiers of function type
    /// `ty`: `name(int, const char*) const`. If `ty` is not a function
    /// type, `name()`.
    pub fn function(&mut self, name: &str, ty: TypeRef) -> String {
        // (`__ptr64` says nothing of a 64-bit program's pointers.)
        let name = strip_ptr64(name);
        if !self.signatures.contains_key(&ty) {
            let signature = self.signature(ty);
            self.signatures.insert(ty, signature);
        }
        let signature = &self.signatures[&ty];
        let mut out = String::with_capacity(name.len() + signature.suffix.len() + 8);
        // A member function is named `Class::name`: the class's name, then
        // the name without the class's prefix.
        match signature.class.as_deref().filter(|c| !c.is_empty()) {
            Some(class) => match in_class(&name, class) {
                InClass::Whole => out.push_str(&name),
                InClass::Rest(rest) => {
                    out.push_str(class);
                    out.push_str("::");
                    out.push_str(rest);
                }
            },
            None => out.push_str(&name),
        }
        out.push_str(&signature.suffix);
        out
    }

    /// The function `name` of type `ty` in full:
    /// `[static ]Ret Class::name(Type arg, ...) const`, where an argument
    /// is named if the parameter at its position (of `params`) has its
    /// type. (`virtual`, `override`, and `final` are left out.) One of rustc's: as [`Self::function_of`].
    pub fn qualified_function(
        &mut self,
        compiland: Option<u32>,
        name: &str,
        ty: TypeRef,
        params: &[(String, TypeRef)],
    ) -> String {
        if self.is_rust(compiland) {
            return self.function_of(compiland, name, ty);
        }
        let TypeShape::Function {
            ret,
            args,
            class,
            this_qualifiers,
        } = self.debug.type_shape(ty)
        else {
            return self.function(name, ty);
        };
        let short = self.function(name, ty);
        let is_static = class.is_some() && this_qualifiers.is_none();
        let mut function = short;
        if !params.is_empty() {
            // `short` is `prefix(args)suffix`: rebuild the argument list with
            // names.
            let suffix = self.signatures[&ty].suffix.clone();
            function.truncate(function.len() - suffix.len());
            function.push('(');
            for (i, a) in args.iter().enumerate() {
                if i > 0 {
                    function.push_str(", ");
                }
                match params.get(i) {
                    Some((name, t)) if t == a && !self.is_ellipsis(*a) => {
                        function.push_str(&self.declare(*a, name.clone(), 0));
                    }
                    _ => function.push_str(&self.argument_name(*a, 0)),
                }
            }
            function.push(')');
            let close = suffix.rfind(')').map_or(suffix.len(), |c| c + 1);
            function.push_str(&suffix[close..]);
        }
        let declared = self.declare(ret, function, 0);
        if is_static {
            format!("static {declared}")
        } else {
            declared
        }
    }

    /// Whether `method`, a virtual function of `class`, overrides one of a
    /// base's (at any depth): one of its name (or both are destructors),
    /// arguments, and qualifiers. `None`, if not all of its bases are among
    /// `classes`, and none that is has it.
    pub fn overrides(
        &mut self,
        classes: &[turbonop_debuginfo::Class],
        class: &turbonop_debuginfo::Class,
        method: &turbonop_debuginfo::Method,
    ) -> Option<bool> {
        let index: HashMap<TypeRef, &turbonop_debuginfo::Class> =
            classes.iter().map(|c| (c.ty, c)).collect();
        let destroys = |name: &str| name.starts_with('~');
        let signature = self.signature_suffix(method.ty);
        let mut whole = true;
        let mut visited = turbonop_hash::Set::default();
        let mut stack = class.bases.clone();
        while let Some(base) = stack.pop() {
            if !visited.insert(base) {
                continue;
            }
            let Some(base) = index.get(&base) else {
                whole = false;
                continue;
            };
            for m in base.methods.iter().filter(|m| m.kind.is_virtual()) {
                if destroys(&m.name) && destroys(&method.name)
                    || m.name == method.name && self.signature_suffix(m.ty) == signature
                {
                    return Some(true);
                }
            }
            stack.extend(base.bases.iter().copied());
        }
        whole.then_some(false)
    }

    /// `(argument types) const` of function type `ty` (`()` if `ty` is not
    /// a function type).
    pub fn signature_suffix(&mut self, ty: TypeRef) -> String {
        if !self.signatures.contains_key(&ty) {
            let signature = self.signature(ty);
            self.signatures.insert(ty, signature);
        }
        self.signatures[&ty].suffix.clone()
    }

    fn signature(&mut self, ty: TypeRef) -> Signature {
        let TypeShape::Function {
            args,
            class,
            this_qualifiers,
            ..
        } = self.debug.type_shape(ty)
        else {
            return Signature {
                class: None,
                suffix: "()".into(),
            };
        };
        let mut suffix = self.arguments(&args, 0);
        if let Some(q) = this_qualifiers {
            if q.is_const {
                suffix.push_str(" const");
            }
            if q.is_volatile {
                suffix.push_str(" volatile");
            }
        }
        Signature {
            class: class.map(|c| self.type_name(c)),
            suffix,
        }
    }

    /// The name of type `ty`.
    pub fn type_name(&mut self, ty: TypeRef) -> String {
        self.name_at(ty, 0)
    }

    /// Whether an argument's type is `...`: CodeView's type that is none is
    /// the end of a variable argument list, or a C function declared without
    /// its arguments.
    fn is_ellipsis(&self, ty: TypeRef) -> bool {
        matches!(
            self.debug.type_shape(ty),
            TypeShape::Basic {
                kind: BasicType::None,
                ..
            }
        )
    }

    /// The name of an argument's type, without its own qualifiers: `f(const
    /// int)` and `f(char* const)` are `f(int)` and `f(char*)`, to C++ and to
    /// who calls them.
    fn argument_name(&mut self, ty: TypeRef, depth: u32) -> String {
        match self.debug.type_shape(ty) {
            TypeShape::Basic {
                kind: BasicType::None,
                ..
            } => "...".into(),
            TypeShape::Modified { base, .. } if depth < MAX_DEPTH => {
                self.argument_name(base, depth + 1)
            }
            TypeShape::Pointer {
                target,
                kind,
                class,
                qualifiers,
                size,
            } if qualifiers != Qualifiers::default() => {
                let bare = TypeShape::Pointer {
                    target,
                    kind,
                    class,
                    qualifiers: Qualifiers::default(),
                    size,
                };
                self.declare_shape(bare, Qualifiers::default(), String::new(), depth)
            }
            _ => self.name_at(ty, depth),
        }
    }

    /// `(argument types)`.
    fn arguments(&mut self, args: &[TypeRef], depth: u32) -> String {
        let mut out = String::from("(");
        for (i, a) in args.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            if out.len() > MAX_NAME {
                out.push_str("...");
                break;
            }
            out.push_str(&self.argument_name(*a, depth));
        }
        out.push(')');
        out
    }

    fn name_at(&mut self, ty: TypeRef, depth: u32) -> String {
        if let Some(n) = self.cache.get(&ty) {
            return n.clone();
        }
        let name = self.declare(ty, String::new(), depth);
        if depth <= MAX_DEPTH {
            self.cache.insert(ty, name.clone());
        }
        name
    }

    /// The declaration of `declarator` (a name, or what is around where one
    /// would be: `(*)(int)`; none, for the type's own name) with type `ty`.
    fn declare(&mut self, ty: TypeRef, declarator: String, depth: u32) -> String {
        if depth > MAX_DEPTH {
            return joined("...", &declarator);
        }
        let shape = self.debug.type_shape(ty);
        self.declare_shape(shape, Qualifiers::default(), declarator, depth)
    }

    fn declare_shape(
        &mut self,
        shape: TypeShape,
        outer: Qualifiers,
        declarator: String,
        depth: u32,
    ) -> String {
        // (A function type whose parameters are a function type whose ...
        // would double in length at each level: names stop.)
        let mut declarator = declarator;
        truncate(&mut declarator, MAX_NAME);
        let mut out = match shape {
            TypeShape::Basic { kind, size } => {
                let name = basic_name(kind, size, self.microsoft);
                joined(&prefixed(outer, &name), &declarator)
            }
            TypeShape::Udt { name } | TypeShape::Enum { name } => {
                joined(&prefixed(outer, &name), &declarator)
            }
            TypeShape::Pointer {
                target,
                kind,
                class,
                qualifiers,
                ..
            } => {
                let mut pointer = match kind {
                    PointerKind::LValueReference => "&".to_string(),
                    PointerKind::RValueReference => "&&".to_string(),
                    PointerKind::Member => match class {
                        Some(class) => format!("{}::*", self.name_at(class, depth + 1)),
                        None => "::*".to_string(),
                    },
                    // (Pointer, and kinds other debug formats will add.)
                    _ => "*".to_string(),
                };
                suffix_qualifiers(&mut pointer, qualifiers.or(outer));
                let mut inner = joined(&pointer, &declarator);
                let mut target = self.debug.type_shape(target);
                let mut outer = Qualifiers::default();
                for _ in 0..MAX_DEPTH {
                    let TypeShape::Modified { base, qualifiers } = target else {
                        break;
                    };
                    outer = outer.or(qualifiers);
                    target = self.debug.type_shape(base);
                }
                if matches!(target, TypeShape::Function { .. } | TypeShape::Array { .. }) {
                    inner = format!("({inner})");
                }
                if depth >= MAX_DEPTH {
                    joined("...", &inner)
                } else {
                    self.declare_shape(target, outer, inner, depth + 1)
                }
            }
            // (An array of constants is one of constant elements, and a
            // constant pointer's `const` follows its `*`.)
            TypeShape::Modified { base, qualifiers } => {
                if depth >= MAX_DEPTH {
                    joined("...", &declarator)
                } else {
                    let base = self.debug.type_shape(base);
                    self.declare_shape(base, qualifiers.or(outer), declarator, depth + 1)
                }
            }
            TypeShape::Array { element, size } => {
                let element_size = self.debug.type_size(element).unwrap_or(0);
                let count = size.checked_div(element_size).unwrap_or(size);
                if depth >= MAX_DEPTH {
                    joined("...", &declarator)
                } else {
                    let element = self.debug.type_shape(element);
                    self.declare_shape(element, outer, format!("{declarator}[{count}]"), depth + 1)
                }
            }
            TypeShape::Function {
                ret,
                args,
                this_qualifiers,
                ..
            } => {
                let mut inner = declarator;
                inner.push_str(&self.arguments(&args, depth + 1));
                if let Some(q) = this_qualifiers {
                    suffix_qualifiers(&mut inner, q);
                }
                self.declare(ret, inner, depth + 1)
            }
            // (Shapes other debug formats will add: unknown here.)
            _ => joined("<unknown type>", &declarator),
        };
        truncate(&mut out, MAX_NAME);
        out
    }
}

/// A type's name before a declarator: `int` and `*` are `int*`, `int` and
/// `(*)(int)` are `int (*)(int)`.
fn joined(name: &str, declarator: &str) -> String {
    match declarator.as_bytes().first() {
        None => name.to_string(),
        Some(b'*' | b'&' | b'[') => format!("{name}{declarator}"),
        Some(_) => format!("{name} {declarator}"),
    }
}

/// `name`, qualified: `const T`.
fn prefixed(q: Qualifiers, name: &str) -> String {
    let mut out = String::new();
    prefix_qualifiers(&mut out, q);
    out.push_str(name);
    out
}

/// `name`, cut at `max` bytes (and marked as cut), if it is longer.
fn truncate(name: &mut String, max: usize) {
    if name.len() > max {
        let mut end = max;
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        name.truncate(end);
        name.push_str("...");
    }
}

/// How a member function's recorded name goes with its class's.
#[derive(Debug, PartialEq, Eq)]
enum InClass<'n> {
    /// It has the class's in full, spelled in its own way.
    Whole,
    /// This is what follows the class's.
    Rest(&'n str),
}

/// How `name`, a member function's of `class`, goes with that.
fn in_class<'n>(name: &'n str, class: &str) -> InClass<'n> {
    use crate::members::{normalize, scopes};
    if let Some(rest) = name.strip_prefix(class)
        && let Some(rest) = rest.strip_prefix("::")
    {
        return InClass::Rest(rest);
    }
    // (Its class by its last part, as `class`'s is, and where that starts.)
    let last = |of: &str| scopes(of).first().map_or(0, |s| s.len() + "::".len());
    let Some(own) = scopes(name).first().copied() else {
        return InClass::Rest(name);
    };
    let (at, of) = (last(own), last(class));
    let part = |s: &str, at: usize| s.get(at..).map(normalize);
    if part(own, at) != part(class, of) {
        return InClass::Rest(name);
    }
    match name.get(own.len() + "::".len()..) {
        // (`<lambda_0a61>::operator()` of `f::<lambda_0a61>`.)
        Some(rest) if at == 0 && of > 0 => InClass::Rest(rest),
        _ => InClass::Whole,
    }
}

/// `name` without its ` __ptr64` qualifiers.
pub fn strip_ptr64(name: &str) -> std::borrow::Cow<'_, str> {
    if name.contains(" __ptr64") {
        name.replace(" __ptr64", "").into()
    } else {
        name.into()
    }
}

fn prefix_qualifiers(out: &mut String, q: Qualifiers) {
    if q.is_const {
        out.push_str("const ");
    }
    if q.is_volatile {
        out.push_str("volatile ");
    }
    if q.is_unaligned {
        out.push_str("__unaligned ");
    }
    if q.is_restrict {
        out.push_str("__restrict ");
    }
}

fn suffix_qualifiers(out: &mut String, q: Qualifiers) {
    if q.is_const {
        out.push_str(" const");
    }
    if q.is_volatile {
        out.push_str(" volatile");
    }
    if q.is_unaligned {
        out.push_str(" __unaligned");
    }
    if q.is_restrict {
        out.push_str(" __restrict");
    }
}

/// The name of a basic type; `microsoft`: Visual C++'s, where it has its own.
pub fn basic_name(kind: BasicType, size: u64, microsoft: bool) -> String {
    let int = match size {
        2 => "short",
        4 => "int",
        8 if microsoft => "__int64",
        8 => "long long",
        16 => "__int128",
        _ => "int?",
    };
    match kind {
        BasicType::None => "<no type>".into(),
        BasicType::Void => "void".into(),
        BasicType::Char => "char".into(),
        BasicType::WideChar => "wchar_t".into(),
        BasicType::Char8 => "char8_t".into(),
        BasicType::Char16 => "char16_t".into(),
        BasicType::Char32 => "char32_t".into(),
        BasicType::Int if size == 1 => "signed char".into(),
        BasicType::UInt if size == 1 => "unsigned char".into(),
        BasicType::Int => int.into(),
        BasicType::UInt => format!("unsigned {int}"),
        BasicType::Long => "long".into(),
        BasicType::ULong => "unsigned long".into(),
        BasicType::Bool => "bool".into(),
        BasicType::HResult => "HRESULT".into(),
        BasicType::Float => match size {
            2 => "_Float16",
            4 => "float",
            8 => "double",
            10 => "__float80",
            16 => "__float128",
            _ => "float?",
        }
        .into(),
        // (Basic types other debug formats will add.)
        _ => "<unknown basic type>".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_names() {
        let name = |kind, size| basic_name(kind, size, true);
        assert_eq!(name(BasicType::Int, 4), "int");
        assert_eq!(name(BasicType::UInt, 8), "unsigned __int64");
        assert_eq!(basic_name(BasicType::UInt, 8, false), "unsigned long long");
        assert_eq!(name(BasicType::Int, 1), "signed char");
        assert_eq!(name(BasicType::Char, 1), "char");
        assert_eq!(name(BasicType::UInt, 1), "unsigned char");
        assert_eq!(name(BasicType::WideChar, 2), "wchar_t");
        assert_eq!(name(BasicType::ULong, 4), "unsigned long");
        assert_eq!(name(BasicType::Float, 8), "double");
        assert_eq!(name(BasicType::Float, 10), "__float80");
        assert_eq!(name(BasicType::Int, 3), "int?");
    }

    #[test]
    fn members_in_their_classes() {
        use InClass::{Rest, Whole};
        for (name, class, how) in [
            ("a::C::f", "a::C", Rest("f")),
            ("f", "a::C", Rest("f")),
            ("a::C<B>::f", "a::C<struct B>", Whole),
            ("a::C<B>::D::operator()", "a::C<struct B>::D", Whole),
            // (Another class's, and one that only starts as it does.)
            ("a::E::f", "a::C", Rest("a::E::f")),
            ("a::CC::f", "a::C", Rest("a::CC::f")),
            (
                "<lambda_0a61>::operator()",
                "a::f::<lambda_0a61>",
                Rest("operator()"),
            ),
            (
                "`a::f'::`2'::<lambda_1>::operator()",
                "`a::f'::`2'::<lambda_1>",
                Rest("operator()"),
            ),
        ] {
            assert_eq!(in_class(name, class), how, "{name}");
        }
    }

    #[test]
    fn declarators() {
        assert_eq!(joined("int", ""), "int");
        assert_eq!(joined("int", "*"), "int*");
        assert_eq!(joined("int", "(*)(int)"), "int (*)(int)");
        assert_eq!(joined("int", "Shape::*"), "int Shape::*");
        assert_eq!(joined("int", "[4]"), "int[4]");
        assert_eq!(joined("int", "f()"), "int f()");
    }

    #[test]
    fn qualifiers() {
        let q = Qualifiers {
            is_const: true,
            is_volatile: true,
            is_unaligned: false,
            is_restrict: false,
        };
        let mut s = String::new();
        prefix_qualifiers(&mut s, q);
        assert_eq!(s, "const volatile ");
        let mut s = String::from("T*");
        suffix_qualifiers(&mut s, q);
        assert_eq!(s, "T* const volatile");
    }
}
