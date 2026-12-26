//! A ReadyToRun image's native code as debug information: what each of its
//! functions is of, by its tables; and with the assembly's PDB, the source
//! lines of its code, by the IL each piece of it is of.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::OnceLock;

use turbonop_clr::r2r::names::Namer;
use turbonop_clr::r2r::signature::{Method, Module, ModuleToken, Type};
use turbonop_clr::r2r::{Cell, NativeMethod, ReadyToRun, RuntimeFunction, debug, inlining};
use turbonop_clr::signature::{self, TypeSig};
use turbonop_clr::tables::{MemberRefRow, TableId, TypeDefRow, TypeRefRow, TypeSpecRow};
use turbonop_clr::{CliImage, Metadata, Token};
use turbonop_core::Arch;

use crate::clr_backend::GLOBAL_NAMESPACE;
use crate::{InlineSite, InlineSites, Unplaced};

/// What the names of native code start with, which tells it from the IL it
/// is compiled from.
pub const NATIVE: &str = "[native]";

/// A ReadyToRun image's native code, named.
pub struct NativeCode<'data> {
    image: ReadyToRun<'data>,
    /// Each function's method, and its name.
    functions: Vec<Function>,
    cells: OnceLock<Vec<(Cell, String)>>,
}

/// A native function: one of a method's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    /// Its method, among [`ReadyToRun::methods`]; none, if no table says.
    pub method: Option<u32>,
    /// Which of the method's it is: 0 is its body, the next ones its
    /// funclets and its cold code.
    pub part: u32,
    /// Its name: `[native] Ns.Type::Name(int32)`.
    pub name: String,
}

/// A type native code is of, as the image's metadata has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    /// Its row in the TypeDef table, if it is of this assembly.
    pub typedef: Option<u32>,
    /// Its name, without its arguments.
    pub name: String,
    /// Its namespace, after its assembly if that is another.
    pub namespace: String,
}

impl<'data> NativeCode<'data> {
    /// The native code of `cli`, if it has any that can be read.
    pub(crate) fn of(cli: &CliImage<'data>) -> Option<Self> {
        let image = cli.native_image().ok()??;
        Some(Self::named(image, Some(cli.metadata())))
    }

    fn named(image: ReadyToRun<'data>, metadata: Option<&Metadata<'data>>) -> Self {
        let namer = Namer::new(&image, metadata);
        let names = turbonop_par::map(image.methods(), 256, |m| namer.native_method(m));
        let mut functions: Vec<Function> = image
            .functions()
            .iter()
            .map(|f| Function {
                method: None,
                part: 0,
                name: format!("[ReadyToRun function at {:#x}]", f.start),
            })
            .collect();
        for (i, (m, name)) in image.methods().iter().zip(names).enumerate() {
            let hot = m.functions.len();
            for (part, f) in m.functions.clone().chain(m.cold.clone()).enumerate() {
                let Some(function) = functions.get_mut(f as usize) else {
                    break;
                };
                let which = match part {
                    0 => String::new(),
                    n if n < hot => format!(" [funclet {n}]"),
                    n if m.cold.len() == 1 && n == hot => " [cold]".into(),
                    n => format!(" [cold {}]", n - hot + 1),
                };
                *function = Function {
                    method: u32::try_from(i).ok(),
                    part: u32::try_from(part).unwrap_or(u32::MAX),
                    name: format!("{NATIVE} {name}{which}"),
                };
            }
        }
        Self {
            image,
            functions,
            cells: OnceLock::new(),
        }
    }

    /// Its tables.
    pub fn image(&self) -> &ReadyToRun<'data> {
        &self.image
    }

    /// Its functions' methods and names, in the order of
    /// [`ReadyToRun::functions`].
    pub fn functions(&self) -> &[Function] {
        &self.functions
    }

    /// The method function `index` is of.
    pub fn method_of(&self, index: usize) -> Option<&NativeMethod> {
        let method = self.functions.get(index)?.method?;
        self.image.methods().get(method as usize)
    }

    /// Where the code of function `index` is: to the next one's, if what
    /// says where it ends isn't known.
    pub fn range(&self, index: usize) -> Range<u64> {
        let all = self.image.functions();
        let Some(&RuntimeFunction { start, end, .. }) = all.get(index) else {
            return 0..0;
        };
        let next = || all.get(index + 1).map(|f| f.start);
        // (A damaged one's may end before it starts.)
        let end = end.or_else(next).unwrap_or(start).max(start);
        u64::from(start)..u64::from(end)
    }

    /// The function whose code `address` is in.
    pub fn function_at(&self, address: u64) -> Option<usize> {
        let all = self.image.functions();
        let after = all.partition_point(|f| u64::from(f.start) <= address);
        let index = after.checked_sub(1)?;
        self.range(index).contains(&address).then_some(index)
    }

    /// The native code compiled from the IL of the method whose row is
    /// `row`, as it is: each function's index. (Not its instantiations.)
    pub fn functions_from(&self, row: u32) -> Vec<usize> {
        let of = Token::new(TableId::MethodDef, row);
        let its = |m: &NativeMethod| {
            let own = m.method.token
                == ModuleToken {
                    module: Module(0),
                    token: of,
                };
            own && m.method.owner.is_none() && m.method.arguments.is_empty()
        };
        self.with(&its)
    }

    /// The native code of the instantiations of the method whose row is
    /// `row`: the first function of each.
    pub fn instances_of(&self, metadata: &Metadata<'_>, row: u32) -> Vec<usize> {
        let of = Token::new(TableId::MethodDef, row);
        let its = |m: &NativeMethod| {
            let generic = m.method.owner.is_some() || !m.method.arguments.is_empty();
            generic && definition(metadata, &m.method) == Some(of)
        };
        let methods = self.image.methods().iter().filter(|m| its(m));
        methods.map(|m| m.functions.start as usize).collect()
    }

    fn with(&self, its: &dyn Fn(&NativeMethod) -> bool) -> Vec<usize> {
        let methods = self.image.methods().iter().filter(|m| its(m));
        methods
            .flat_map(|m| m.functions.clone().chain(m.cold.clone()))
            .map(|f| f as usize)
            .collect()
    }

    /// The cells the runtime fills in, by address, each with what it is
    /// filled with: `[import] call Ns.Type::Name(int32)`.
    pub fn cells(&self, metadata: Option<&Metadata<'data>>) -> &[(Cell, String)] {
        self.cells.get_or_init(|| {
            let namer = Namer::new(&self.image, metadata);
            let cells = self.image.cells();
            let names = turbonop_par::map(&cells, 512, |c| match &c.fixup {
                Some(fixup) => format!("[import] {}", namer.fixup(fixup)),
                None => format!("[import] not known, at {:#x}", c.rva),
            });
            cells.into_iter().zip(names).collect()
        })
    }

    /// What was inlined into its methods, as the image lists it: which
    /// methods into which. (The list names no instance of a generic method:
    /// see [`Unplaced::instances`].)
    pub(crate) fn inline_sites(
        &self,
        metadata: &Metadata<'data>,
    ) -> turbonop_core::Result<InlineSites> {
        let listed = inlining::inlined(&self.image)?;
        if listed.is_empty() {
            return Ok(InlineSites::default());
        }
        let mut of_method: HashMap<ModuleToken, Vec<u64>> = HashMap::new();
        for m in self.image.methods() {
            let start = self.range(m.functions.start as usize).start;
            of_method.entry(m.method.token).or_default().push(start);
        }
        let mut unplaced = Unplaced::default();
        for all in of_method.values_mut().filter(|all| all.len() > 1) {
            all.sort_unstable();
            all.dedup();
            let count = u32::try_from(all.len()).unwrap_or(u32::MAX);
            let first = all[0];
            if count > 1 {
                let each = all.iter().map(|&at| (at, (first, count)));
                unplaced.instances.extend(each);
            }
        }
        let namer = Namer::new(&self.image, Some(metadata));
        let inlinees = turbonop_par::map(&listed, 256, |i| namer.method(&i.inlinee));
        let mut sites = Vec::new();
        for (inlinee, i) in (0u32..).zip(&listed) {
            // (An inliner is of this image: its code is.)
            let starts = i.inliners.iter().filter_map(|m| of_method.get(&m.token));
            sites.extend(
                starts
                    .filter_map(|s| s.first())
                    .map(|&function| InlineSite {
                        inlinee,
                        function,
                        ranges: Vec::new(),
                        compiland: 0,
                        depth: 0,
                    }),
            );
        }
        Ok(InlineSites {
            params: vec![None; inlinees.len()],
            inlinees,
            sites,
            unplaced: Some(unplaced),
            only_named: Vec::new(),
        })
    }

    /// How much of method `m`'s code is before that of function `index`:
    /// debug information is of its code as a whole, its functions one after
    /// the other.
    pub(crate) fn before(&self, m: &NativeMethod, index: usize) -> u64 {
        m.functions
            .clone()
            .chain(m.cold.clone())
            .map(|f| f as usize)
            .take_while(|&f| f != index)
            .map(|f| {
                let r = self.range(f);
                r.end - r.start
            })
            .sum()
    }

    /// The IL the code of function `index` is of: (from the start of the
    /// function, size, IL offset), by address. Code of no IL (a prolog, an
    /// epilog) isn't there.
    pub fn il_of(&self, index: usize) -> Vec<(u64, u64, u32)> {
        let Some(m) = self.method_of(index) else {
            return Vec::new();
        };
        let Ok(bounds) = debug::bounds(&self.image, m.functions.start) else {
            return Vec::new();
        };
        let before = self.before(m, index);
        let its = self.range(index);
        let size = its.end - its.start;
        // (A call's own bounds are among its statement's.)
        let bounds: Vec<_> = bounds.into_iter().filter(|b| !b.call).collect();
        let mut out: Vec<(u64, u64, u32)> = Vec::new();
        for (i, b) in bounds.iter().enumerate() {
            let debug::Source::Il(il) = b.source else {
                continue;
            };
            let start = u64::from(b.native).max(before);
            let next = bounds[i + 1..].iter().find(|n| n.native > b.native);
            let end = next
                .map_or(u64::MAX, |n| u64::from(n.native))
                .min(before + size);
            // (Of two bounds at one place, the last is the code's.)
            if end > start {
                out.retain(|o| o.0 != start - before);
                out.push((start - before, end - start, il));
            }
        }
        out
    }
}

/// What is added to a floating-point register's number, for a
/// [`crate::Place`]'s: general ones' are their own.
pub(crate) const FLOAT: u16 = 0x100;

/// What is added to the number of a register that isn't known to be which.
pub(crate) const UNKNOWN: u16 = 0x400;

/// The number of the stack pointer as a method's prolog leaves it.
pub(crate) const STACK: u16 = 0x200;

/// The name of register `n`, as a [`crate::Place`] of native code has it.
pub(crate) fn register_name(arch: Arch, n: u16) -> Option<String> {
    const X86: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
    const X64: [&str; 8] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
    if let Some(n) = n.checked_sub(UNKNOWN) {
        return Some(format!("reg{n}"));
    }
    if let Some(n) = n.checked_sub(FLOAT).filter(|_| n < STACK) {
        let prefix = match arch {
            Arch::X64 | Arch::X86 => "xmm",
            Arch::Arm64 => "v",
            Arch::Arm => "s",
            _ => return None,
        };
        return Some(format!("{prefix}{n}"));
    }
    Some(match (arch, n) {
        // (Nothing after the prolog moves the others'.)
        (Arch::X86, STACK) => "esp after the prolog".into(),
        (Arch::X64, STACK) => "rsp".into(),
        (Arch::Arm64 | Arch::Arm, STACK) => "sp".into(),
        (Arch::X86, 0..8) => X86[usize::from(n)].into(),
        (Arch::X64, 0..8) => X64[usize::from(n)].into(),
        (Arch::X64, 8..16) => format!("r{n}"),
        (Arch::Arm64, 0..29) => format!("x{n}"),
        (Arch::Arm64, 29) => "fp".into(),
        (Arch::Arm64, 30) => "lr".into(),
        (Arch::Arm64, 31) => "sp".into(),
        (Arch::Arm, 0..13) => format!("r{n}"),
        (Arch::Arm, 13) => "sp".into(),
        (Arch::Arm, 14) => "lr".into(),
        (Arch::Arm, 15) => "pc".into(),
        _ => return None,
    })
}

/// The method of this assembly `method` is, or is an instantiation of.
pub fn definition(md: &Metadata<'_>, method: &Method) -> Option<Token> {
    let ModuleToken { module, token } = method.token;
    let is_own = module == Module(0) && token.table() == Some(TableId::MethodDef);
    (is_own && md.has_row(token)).then_some(token)
}

/// The type `method` is of, as `namer`, whose image's own metadata `own` is,
/// knows it: none, if it doesn't.
pub fn owner_of(
    namer: &Namer<'_, '_>,
    own: Option<&Metadata<'_>>,
    method: &Method,
) -> Option<Owner> {
    let token = match &method.owner {
        Some(ty) => generic_type(ty)?,
        None => {
            let ModuleToken { module, token } = method.token;
            let md = namer.metadata_of(module)?;
            let token = match token.table()? {
                TableId::MethodDef => Token::new(TableId::TypeDef, md.method_owner(token.rid())?),
                TableId::MemberRef => md.row::<MemberRefRow>(token.rid())?.class.token_or_null(),
                _ => return None,
            };
            ModuleToken { module, token }
        }
    };
    let md = namer.metadata_of(token.module)?;
    let is_own = token.module == Module(0) && own.is_some();
    let token = match token.token.table()? {
        // (An instantiation: its generic type.)
        TableId::TypeSpec => {
            let row: TypeSpecRow = md.row(token.token.rid())?;
            match signature::parse_type_spec(md.blob(row.signature).ok()?).ok()? {
                TypeSig::GenericInst { ty, .. } | TypeSig::Class(ty) | TypeSig::ValueType(ty) => ty,
                _ => return None,
            }
        }
        _ => token.token,
    };
    let name = md.type_token_name(token);
    let namespace = namespace_of(md, token, &name);
    Some(Owner {
        typedef: (is_own && token.table() == Some(TableId::TypeDef)).then(|| token.rid()),
        name,
        namespace,
    })
}

/// The type `ty` is, or is an instantiation of.
fn generic_type(ty: &Type) -> Option<ModuleToken> {
    match ty {
        Type::Named { token, .. } => Some(*token),
        // (An instantiation's generic type is a type's name: no deeper.)
        Type::Instance { generic, .. } => match &**generic {
            Type::Named { token, .. } => Some(*token),
            _ => None,
        },
        _ => None,
    }
}

/// The namespace of the type `token` is, whose name is `name`: its
/// outermost type's, with its assembly before it, if that is another's
/// (`[System.Linq]System.Linq`).
fn namespace_of(md: &Metadata<'_>, token: Token, name: &str) -> String {
    /// (Types nest a few deep; a damaged file's, without end.)
    const MOST_NESTED: usize = 64;
    let mut token = token;
    for _ in 0..MOST_NESTED {
        let outer = match token.table() {
            Some(TableId::TypeDef) => md
                .enclosing_type(token.rid())
                .map(|t| Token::new(TableId::TypeDef, t)),
            Some(TableId::TypeRef) => md
                .row::<TypeRefRow>(token.rid())
                .map(|r| r.resolution_scope.token_or_null())
                .filter(|s| s.table() == Some(TableId::TypeRef)),
            _ => None,
        };
        match outer {
            Some(outer) => token = outer,
            None => break,
        }
    }
    let namespace = match token.table() {
        Some(TableId::TypeDef) => md
            .row::<TypeDefRow>(token.rid())
            .map(|r| md.string(r.type_namespace).into_owned()),
        Some(TableId::TypeRef) => md
            .row::<TypeRefRow>(token.rid())
            .map(|r| md.string(r.type_namespace).into_owned()),
        _ => None,
    };
    let namespace = namespace.filter(|n| !n.is_empty());
    let namespace = namespace.unwrap_or_else(|| GLOBAL_NAMESPACE.into());
    let assembly = name
        .starts_with('[')
        .then(|| name.find(']').and_then(|end| name.get(..=end)))
        .flatten();
    format!("{}{namespace}", assembly.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_are_named_only_if_known() {
        let named = |arch, n| register_name(arch, n);
        assert_eq!(named(Arch::X64, 4).as_deref(), Some("rsp"));
        assert_eq!(named(Arch::X64, STACK).as_deref(), Some("rsp"));
        assert_eq!(named(Arch::X64, FLOAT + 1).as_deref(), Some("xmm1"));
        assert_eq!(named(Arch::Arm64, FLOAT + 9).as_deref(), Some("v9"));
        assert_eq!(named(Arch::Arm64, UNKNOWN + 33).as_deref(), Some("reg33"));
    }
}
