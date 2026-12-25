//! IR as text: modules, and a function or a global at a time, as llvm-dis
//! writes them ([`Style::Assembly`]), or with everything named by what it
//! is, not by its number in its module ([`Style::Names`]), to compare
//! modules by.
//!
//! What a module's text numbers (unnamed values and types, attribute
//! groups, metadata nodes) is numbered in the order LLVM's writer meets
//! it, so [`ModuleText::new`] walks the module once.
//!
//! What it leaves out of llvm-dis's text: the comments LLVM adds to some
//! intrinsics' arguments (`/* nan */ i32 3`), to `gc.relocate`, and to an `llvm.*`
//! function it doesn't know (`; Unknown intrinsic`), use-list orders
//! (`uselistorder`, which llvm-dis writes only when asked), and what a
//! summary (`^0 = ...`) has of parameters and memory profiles
//! (a comment says how many records aren't written). Old bitcode is written as it is: LLVM's reader
//! upgrades some of it (intrinsics, attributes, typed pointers) first, and
//! gives every intrinsic's declaration its own version's attributes.

mod attribute;
mod constant;
mod debug_info;
mod function;
mod instruction;
mod metadata;
mod module;
mod names;
mod number;
mod numbering;
mod summary;
mod types;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};
use std::collections::HashMap;

use turbonop_llvm_module::types::llvm_name;
use turbonop_llvm_module::{
    Attribute, Bitcode, Constant, ConstantKind, FunctionBody, LocalNames, Module,
};

pub use module::join;

use function::local_names;
use numbering::Numbering;

/// How to write IR.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Style {
    /// As llvm-dis writes it: LLVM's assembly.
    Assembly,
    /// By what each operand is, not by its number: private constants by
    /// what they hold, attributes and metadata in place, local values by
    /// their position (whatever their names), and no debug information. Two
    /// functions alike but for such numbers and names are written alike.
    /// Not all of it is LLVM's assembly.
    Names,
    /// As [`Names`](Style::Names), but with every local value and block
    /// `%_`: what an instruction is, wherever it is.
    Shapes,
}

/// The least text a module may make, and how much more for a byte of its
/// file. Malformed constants and types can refer to each other so that
/// their text doubles with each: past this, it's cut short (`...`).
const LEAST_TEXT: usize = 16 << 20;
const TEXT_PER_BYTE: usize = 64;

/// Text being written, up to a length.
#[derive(Clone, Debug, Default)]
struct Out {
    text: String,
    /// How much more may be written.
    left: usize,
}

impl Out {
    fn new(left: usize) -> Self {
        Self {
            text: String::new(),
            left,
        }
    }

    fn push(&mut self, s: &str) {
        if s.len() <= self.left {
            self.text.push_str(s);
            self.left -= s.len();
        } else if self.left > 0 {
            self.text.push_str("...");
            self.left = 0;
        }
    }

    /// Whether it's as long as it may be.
    fn full(&self) -> bool {
        self.left == 0
    }

    fn format(&mut self, args: fmt::Arguments<'_>) {
        // (Writing to it never fails.)
        let _ = self.write_fmt(args);
    }

    /// `bytes` as LLVM's strings have them: what isn't printable, `"`, and
    /// `\` as `\XX`.
    fn escaped(&mut self, bytes: &[u8]) {
        let mut plain = 0;
        for (i, &c) in bytes.iter().enumerate() {
            if (0x20..0x7F).contains(&c) && c != b'"' && c != b'\\' {
                continue;
            }
            self.ascii(&bytes[plain..i]);
            if c == b'\\' {
                self.push("\\\\");
            } else {
                self.format(format_args!("\\{c:02X}"));
            }
            plain = i + 1;
            if self.full() {
                return;
            }
        }
        self.ascii(&bytes[plain..]);
    }

    fn ascii(&mut self, bytes: &[u8]) {
        if let Ok(s) = core::str::from_utf8(bytes) {
            self.push(s);
        }
    }

    /// `"bytes"`, escaped.
    fn quoted(&mut self, bytes: &[u8]) {
        self.push("\"");
        self.escaped(bytes);
        self.push("\"");
    }
}

impl fmt::Write for Out {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push(s);
        Ok(())
    }
}

/// What a line of a function's text is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LineKind {
    /// A comment before the function.
    Comment,
    /// `define ... {`, or `declare ...`.
    Signature,
    /// A basic block's label (its index).
    Label(u32),
    /// A debug record (`#dbg_value`...), before the instruction with this
    /// index.
    DebugRecord(u32),
    /// An instruction (its index in
    /// [`FunctionBody::instructions`]). It can be of several lines
    /// (`switch`, `invoke`, `landingpad`).
    Instruction(u32),
    /// The closing `}`.
    End,
}

/// A line of a function's text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// What it is.
    pub kind: LineKind,
    /// Its text, without a newline at its end.
    pub text: String,
}

/// A module, to write as text.
#[derive(Debug)]
pub struct ModuleText<'a, 'd> {
    stream: &'a [u8],
    module: &'a Module<'d>,
    style: Style,
    /// How much text may be made.
    budget: usize,
    /// The unnamed globals' names (`@0`), by value ID.
    unnamed: HashMap<u32, String>,
    /// The unnamed identified structures' numbers, by type ID.
    structure_numbers: HashMap<u32, u32>,
    /// The identified structures the module uses, the unnamed ones in the
    /// order of their numbers, then the named ones as LLVM lists them.
    structures: Vec<u32>,
    /// The attribute groups written `#N`, in order.
    attribute_sets: Vec<Vec<Attribute>>,
    /// Which of them each attribute group of the module is, by its ID.
    attribute_slots: HashMap<u64, u32>,
    numbering: Numbering,
    /// The names of basic blocks in the functions `blockaddress` names, by
    /// function.
    blocks: HashMap<usize, Vec<String>>,
    /// Where each global value's attachments are in the module's metadata.
    global_attachments: HashMap<u32, usize>,
}

impl<'a, 'd> ModuleText<'a, 'd> {
    /// Module `module` of `bitcode`, to write in `style`; none if there's no
    /// such module.
    pub fn new(bitcode: &'a Bitcode<'d>, module: usize, style: Style) -> Option<Self> {
        let stream = bitcode.file_of(module)?.stream;
        let module = bitcode.modules.get(module)?;
        let mut text = Self {
            stream,
            module,
            style,
            budget: stream
                .len()
                .saturating_mul(TEXT_PER_BYTE)
                .saturating_add(LEAST_TEXT),
            unnamed: unnamed_globals(module),
            structure_numbers: HashMap::new(),
            structures: Vec::new(),
            attribute_sets: Vec::new(),
            attribute_slots: HashMap::new(),
            numbering: Numbering::default(),
            blocks: HashMap::new(),
            global_attachments: module
                .metadata
                .global_attachments
                .iter()
                .enumerate()
                .map(|(i, (v, _))| (*v, i))
                .collect(),
        };
        text.name_blocks();
        if style == Style::Assembly {
            text.number_attributes();
            text.numbering = Numbering::new(&text);
        }
        text.find_structures(style == Style::Assembly);
        Some(text)
    }

    /// The functions whose blocks a constant names: their blocks' names.
    fn name_blocks(&mut self) {
        let bodies = self.module.bodies.iter().flat_map(|b| &b.constants);
        for c in self.module.constants.iter().chain(bodies) {
            let ConstantKind::BlockAddress { function, .. } = c.kind else {
                continue;
            };
            let Some(turbonop_llvm_module::ValueRef::Function(f)) = self.module.value(function)
            else {
                continue;
            };
            if self.blocks.contains_key(&f) {
                continue;
            }
            let body = self
                .module
                .functions
                .get(f)
                .and_then(|f| f.body)
                .and_then(|b| self.module.bodies.get(b));
            if let Some(body) = body {
                let locals = local_names(body, self.style);
                self.blocks.insert(f, locals.blocks);
            }
        }
    }

    /// To write what's in body `index`, or in the module.
    fn writer(&self, index: Option<usize>) -> Writer<'_, 'a, 'd> {
        let body = index.and_then(|b| self.module.bodies.get(b));
        Writer {
            text: self,
            body,
            body_index: index,
            locals: body.map_or_else(LocalNames::default, |b| local_names(b, self.style)),
            out: Out::new(self.budget),
            depth: 0,
            node_depth: 0,
            fields: 0,
            is_listing: false,
        }
    }

    /// Whether everything is written by what it is.
    fn by_name(&self) -> bool {
        self.style != Style::Assembly
    }
}

/// The unnamed global values' names: numbered through the variables, the
/// aliases, the ifuncs, and the functions.
fn unnamed_globals(m: &Module<'_>) -> HashMap<u32, String> {
    use turbonop_llvm_module::AliasKind;
    let aliases = |kind| {
        m.aliases
            .iter()
            .filter(move |a| a.kind == kind && a.name.is_empty())
            .map(|a| a.value)
    };
    m.globals
        .iter()
        .filter(|g| g.name.is_empty())
        .map(|g| g.value)
        .chain(aliases(AliasKind::Alias))
        .chain(aliases(AliasKind::IFunc))
        .chain(
            m.functions
                .iter()
                .filter(|f| f.name.is_empty())
                .map(|f| f.value),
        )
        .enumerate()
        .map(|(i, v)| (v, format!("@{i}")))
        .collect()
}

/// The deepest constants, types, and metadata are written within each other.
const MAX_DEPTH: u32 = 200;

/// Writes one thing (a function, a global, a module's part) of a module.
struct Writer<'t, 'a, 'd> {
    text: &'t ModuleText<'a, 'd>,
    /// The function whose values local value IDs are.
    body: Option<&'t FunctionBody<'d>>,
    /// Its index in the module's bodies.
    body_index: Option<usize>,
    locals: LocalNames,
    out: Out,
    /// How deep in constants within constants it is.
    depth: u32,
    /// How deep in nodes within nodes.
    node_depth: u32,
    /// How many fields the node being written has so far.
    fields: u32,
    /// Whether it's a listing it writes ([`ModuleText::listing`]).
    is_listing: bool,
}

impl<'t, 'd> Writer<'t, '_, 'd> {
    fn module(&self) -> &'t Module<'d> {
        self.text.module
    }

    /// Runs `f` one deeper, if that's not too deep.
    fn deeper(&mut self, f: impl FnOnce(&mut Self)) {
        if self.depth >= MAX_DEPTH || self.out.full() {
            self.out.push("...");
            return;
        }
        self.depth += 1;
        f(self);
        self.depth -= 1;
    }

    /// Writes each of `items`, `separator` between them.
    fn list<T>(
        &mut self,
        items: impl IntoIterator<Item = T>,
        separator: &str,
        mut each: impl FnMut(&mut Self, T),
    ) {
        for (i, item) in items.into_iter().enumerate() {
            if self.out.full() {
                return;
            }
            if i > 0 {
                self.out.push(separator);
            }
            each(self, item);
        }
    }

    /// The type of value `v` (an ID in the module's types, or the body's).
    fn value_type(&self, v: u32) -> Option<u32> {
        let m = self.module();
        if let Some(t) = m.value_types.get(v as usize) {
            return Some(*t);
        }
        self.body?.value_type(m, v)
    }

    /// The constant value `v` is.
    fn constant_of(&self, v: u32) -> Option<&'t Constant> {
        let m = self.module();
        if (v as usize) < m.value_types.len() {
            return m.constant(v);
        }
        self.body?.constant(v)
    }

    /// `type value`.
    fn typed_value(&mut self, v: u32) {
        match self.value_type(v) {
            Some(t) => self.ty(t),
            None => self.out.push("<unknown type>"),
        }
        self.out.push(" ");
        self.value(v);
    }

    /// Value `v`: a global's name, a local value's, or a constant.
    fn value(&mut self, v: u32) {
        let first = self.module().value_types.len();
        if (v as usize) < first && self.module().constant(v).is_none() {
            self.global_name(v);
            return;
        }
        if let Some(c) = self.constant_of(v) {
            self.constant(c);
            return;
        }
        let name = (v as usize)
            .checked_sub(first)
            .and_then(|i| self.locals.values.get(i));
        match name {
            Some(name) => self.out.push(name),
            None => self.out.push("<badref>"),
        }
    }

    /// Global value `v`'s name; or, by name, what a private constant holds:
    /// its name is a number its module gave it.
    fn global_name(&mut self, v: u32) {
        let m = self.module();
        let private = match m.value(v) {
            Some(turbonop_llvm_module::ValueRef::Global(g)) if self.text.by_name() => {
                m.globals.get(g).filter(|g| {
                    g.constant
                        && (g.linkage == turbonop_llvm_module::Linkage::Private
                            || g.name.is_empty())
                })
            }
            _ => None,
        };
        if let Some(g) = private
            && let Some(initializer) = g.initializer
        {
            self.out.push("{");
            self.deeper(|w| {
                w.ty(g.value_type);
                w.out.push(" ");
                w.value(initializer);
            });
            self.out.push("}");
            return;
        }
        if let Some(n) = self.text.unnamed.get(&v) {
            self.out.push(n);
            return;
        }
        match m.value_name(v) {
            Some(n) => self.out.push(&llvm_name('@', n)),
            None => self.out.push("<badref>"),
        }
    }
}
