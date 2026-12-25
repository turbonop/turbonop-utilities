//! What each byte of a bitcode file, or of a library of them, is for
//! ([`layout`]).
//!
//! A bitstream is written in bits: a record starts at any bit, and only a
//! block's body and its end are aligned (to 32 bits). So that every byte is
//! one part's, a byte is what its first bit is for.
//!
//! A function's block (its instructions, constants, attachments, and what
//! of the debug information is only its own) is one part. What the module
//! says of each global object (its record, its name in the string table,
//! its attachments) is that object's. Each of the module's constants is a
//! part of its own: [`owners`] says which global object alone uses it. The
//! rest is the file's tables ([`Table`]).

use alloc::vec::Vec;

use turbonop_core::Result;
use turbonop_hash::Map as HashMap;
use turbonop_llvm_bitcode::bitstream::{Cursor, Entry, TopBlock, low32};
use turbonop_llvm_bitcode::tables::*;

use crate::function::Operand;
use crate::ir::{Bitcode, File, LibraryPart, Module, ValueRef};
use crate::metadata::MetadataNode;

/// A part of a bitcode file that is no one global object's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Table {
    /// The wrapper around the bitcode (Darwin's).
    Wrapper,
    /// The magic, and each module's producer.
    Identification,
    /// A module's own records: its target, data layout, source file, hash,
    /// section names, inline assembly.
    Module,
    /// The abbreviations blocks share.
    Abbreviations,
    /// Attribute groups and lists.
    Attributes,
    /// The type table.
    Types,
    /// Comdats' records and names.
    Comdats,
    /// The module's constants' block, but for the constants.
    Constants,
    /// Metadata's strings.
    MetadataStrings,
    /// Debug information: types, and their members, bounds, enumerators,
    /// and template parameters.
    DebugTypes,
    /// Debug information: functions.
    DebugFunctions,
    /// Debug information: variables, labels, and the expressions that say
    /// where they are.
    DebugVariables,
    /// Debug information: files, compile units, scopes, and what they
    /// import.
    DebugScopes,
    /// Debug information: source locations (where code was inlined).
    DebugLocations,
    /// Debug information: macros.
    DebugMacros,
    /// Metadata that isn't debug information (`!tbaa`, `!llvm.loop`,
    /// `!range`), and what names and indexes all of it.
    Metadata,
    /// The names of kinds of metadata, of operand bundles, and of sync
    /// scopes.
    KindNames,
    /// The value symbol table: where functions' blocks are, or, in old
    /// bitcode, names.
    ValueSymbols,
    /// The orders of uses (`-preserve-bc-uselistorder`).
    UseListOrders,
    /// The summary for ThinLTO or full LTO.
    Summary,
    /// What the string table has besides the global objects' names and the
    /// comdats': the symbol table's strings, the block itself.
    Strings,
    /// The symbol table linkers read.
    SymbolTable,
    /// Function blocks of no function, and blocks this reader doesn't know
    /// or that don't read; and what follows the last block, if it isn't
    /// padding ([`File::rest`]).
    Unknown,
    /// What follows the last block.
    Padding,
    /// A static library's magic and members' headers.
    LibraryHeaders,
    /// A static library's symbol table.
    LibrarySymbols,
    /// A static library's members that aren't bitcode.
    OtherMembers,
}

impl Table {
    fn of_library(between: LibraryPart) -> Self {
        match between {
            LibraryPart::Headers => Self::LibraryHeaders,
            LibraryPart::Symbols => Self::LibrarySymbols,
            LibraryPart::Other => Self::OtherMembers,
        }
    }

    /// Its name, in brackets: `[types]`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Wrapper => "[wrapper]",
            Self::Identification => "[identification]",
            Self::Module => "[module]",
            Self::Abbreviations => "[abbreviations]",
            Self::Attributes => "[attributes]",
            Self::Types => "[types]",
            Self::Comdats => "[comdats]",
            Self::Constants => "[constants]",
            Self::MetadataStrings => "[metadata strings]",
            Self::DebugTypes => "[debug types]",
            Self::DebugFunctions => "[debug functions]",
            Self::DebugVariables => "[debug variables]",
            Self::DebugScopes => "[debug scopes]",
            Self::DebugLocations => "[debug locations]",
            Self::DebugMacros => "[debug macros]",
            Self::Metadata => "[other metadata]",
            Self::KindNames => "[metadata kinds]",
            Self::ValueSymbols => "[value symbol table]",
            Self::UseListOrders => "[use-list orders]",
            Self::Summary => "[LTO summary]",
            Self::Strings => "[string table]",
            Self::SymbolTable => "[symbol table]",
            Self::Unknown => "[unknown]",
            Self::Padding => "[padding]",
            Self::LibraryHeaders => "[AR Headers]",
            Self::LibrarySymbols => "[AR Symbol Table]",
            Self::OtherMembers => "[other members]",
        }
    }

    /// The table a module's metadata record `code` counts to.
    fn of_metadata(code: u32) -> Self {
        match code {
            METADATA_STRINGS | METADATA_STRING_OLD => Self::MetadataStrings,
            METADATA_SUBRANGE
            | METADATA_GENERIC_SUBRANGE
            | METADATA_SUBRANGE_TYPE
            | METADATA_ENUMERATOR
            | METADATA_BASIC_TYPE
            | METADATA_FIXED_POINT_TYPE
            | METADATA_STRING_TYPE
            | METADATA_DERIVED_TYPE
            | METADATA_COMPOSITE_TYPE
            | METADATA_SUBROUTINE_TYPE
            | METADATA_TEMPLATE_TYPE
            | METADATA_TEMPLATE_VALUE
            | METADATA_OBJC_PROPERTY
            | METADATA_PROPERTY => Self::DebugTypes,
            METADATA_SUBPROGRAM => Self::DebugFunctions,
            METADATA_GLOBAL_VAR
            | METADATA_GLOBAL_VAR_EXPR
            | METADATA_LOCAL_VAR
            | METADATA_LABEL
            | METADATA_EXPRESSION
            | METADATA_ARG_LIST
            | METADATA_ASSIGN_ID => Self::DebugVariables,
            METADATA_FILE
            | METADATA_COMPILE_UNIT
            | METADATA_LEXICAL_BLOCK
            | METADATA_LEXICAL_BLOCK_FILE
            | METADATA_NAMESPACE
            | METADATA_COMMON_BLOCK
            | METADATA_IMPORTED_ENTITY
            | METADATA_MODULE => Self::DebugScopes,
            METADATA_LOCATION | METADATA_LAYERLOC | METADATA_LAYERLOCLIST => Self::DebugLocations,
            METADATA_MACRO | METADATA_MACRO_FILE => Self::DebugMacros,
            _ => Self::Metadata,
        }
    }
}

/// What a part of a bitcode file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum What {
    /// A function's block: an index into [`Module::bodies`].
    Body(u32),
    /// A global object's record: its value ID ([`Module::value`]).
    Record(u32),
    /// A global object's name, or its metadata attachments: its value ID.
    Detail(u32),
    /// One of the module's constants: an index into [`Module::constants`].
    Constant(u32),
    /// No one object's.
    Table(Table),
}

/// A run of a bitcode file's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    /// Its first byte's offset in the file.
    pub start: u64,
    /// The offset past its last.
    pub end: u64,
    /// The module it is of (an index into [`Bitcode::modules`]); of what
    /// the file's modules share, the module before it.
    pub module: u32,
    /// What it is.
    pub what: What,
}

/// Every byte of the file `bitcode` was read from, once, in order (none is
/// empty). What takes no byte's first bit has no part.
pub fn layout(bitcode: &Bitcode<'_>) -> Vec<Part> {
    // (A library's objects on every core.)
    let of_files = turbonop_par::map_balanced(&bitcode.files, 1, |f| file_layout(bitcode, f));
    let mut out: Vec<Part> = of_files.into_iter().flatten().collect();
    if !bitcode.between.is_empty() {
        out.extend(bitcode.between.iter().map(|(range, what)| Part {
            start: range.start,
            end: range.end,
            module: 0,
            what: What::Table(Table::of_library(*what)),
        }));
        out.sort_by_key(|p| p.start);
    }
    out
}

/// A file's.
fn file_layout(bitcode: &Bitcode<'_>, of: &File<'_>) -> Vec<Part> {
    let mut walk = Walk {
        marks: Vec::new(),
        module: index(of.modules.start),
    };
    walk.file(bitcode, of);
    let file = of.range.end;
    let base = of.stream_offset;
    let mut out: Vec<Part> = Vec::with_capacity(walk.marks.len());
    let mut add = |start: u64, end: u64, module: u32, what: What| {
        if start >= end {
            return;
        }
        match out.last_mut() {
            Some(p) if p.what == what && p.module == module && p.end == start => p.end = end,
            _ => out.push(Part {
                start,
                end,
                module,
                what,
            }),
        }
    };
    let first = index(of.modules.start);
    let wrapper = What::Table(Table::Wrapper);
    add(of.range.start, base.min(file), first, wrapper);
    let byte = |bit: u64| base.saturating_add(bit.div_ceil(8)).min(file);
    for (i, m) in walk.marks.iter().enumerate() {
        let end = walk.marks.get(i + 1).map_or(file, |n| byte(n.bit));
        add(byte(m.bit), end, m.module, m.what);
    }
    out
}

fn index(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

/// Where a part starts, in bits of the stream; it ends where the next
/// does.
struct Mark {
    bit: u64,
    module: u32,
    what: What,
}

struct Walk {
    marks: Vec<Mark>,
    module: u32,
}

/// Where a name is in the string table, and what it names.
struct Name {
    start: u64,
    end: u64,
    module: u32,
    what: What,
}

impl Walk {
    fn mark(&mut self, bit: u64, what: What) {
        // (A damaged block may seem to start before the last ended.)
        if self.marks.last().is_none_or(|m| m.bit <= bit) {
            self.marks.push(Mark {
                bit,
                module: self.module,
                what,
            });
        }
    }

    fn table(&mut self, bit: u64, table: Table) {
        self.mark(bit, What::Table(table));
    }

    fn file(&mut self, bitcode: &Bitcode<'_>, of: &File<'_>) {
        let data = of.stream;
        self.table(0, Table::Identification);
        let mut names: Vec<Name> = Vec::new();
        let mut modules = self.module;
        for b in &of.blocks {
            match b.id {
                IDENTIFICATION_BLOCK_ID => {
                    self.module = modules;
                    self.table(b.start, Table::Identification);
                }
                MODULE_BLOCK_ID => {
                    self.module = modules;
                    if let Some(m) = bitcode.modules.get(modules as usize) {
                        self.table(b.start, Table::Module);
                        if self.block(data, b, m, &mut names).is_err() {
                            self.table(b.end, Table::Unknown);
                        }
                    } else {
                        self.table(b.start, Table::Unknown);
                    }
                    modules = modules.saturating_add(1);
                }
                STRTAB_BLOCK_ID => {
                    self.strings(data, b, core::mem::take(&mut names));
                }
                SYMTAB_BLOCK_ID => self.table(b.start, Table::SymbolTable),
                _ => self.table(b.start, Table::Unknown),
            }
        }
        let table = match of.rest {
            Some(_) => Table::Unknown,
            None => Table::Padding,
        };
        self.table(of.blocks.last().map_or(0, |last| last.end), table);
    }

    /// A module's block.
    fn block(
        &mut self,
        data: &[u8],
        block: &TopBlock,
        m: &Module<'_>,
        names: &mut Vec<Name>,
    ) -> Result<()> {
        let mut c = Cursor::new(data, block.header)?;
        c.enter_block(MODULE_BLOCK_ID)?;
        let bodies: HashMap<u64, u32> = (0u32..)
            .zip(&m.bodies)
            .map(|(i, b)| (b.bit_offset, i))
            .collect();
        // Each global object's record, by where it starts.
        let globals = m.globals.iter().map(|g| (g.bit_offset, g.value));
        let functions = m.functions.iter().map(|f| (f.bit_offset, f.value));
        let aliases = m.aliases.iter().map(|a| (a.bit_offset, a.value));
        let records: HashMap<u64, u32> = globals.chain(functions).chain(aliases).collect();
        let mut constants = 0u32;
        let mut ops = Vec::new();
        loop {
            let before = c.position();
            let table = match c.advance()? {
                Entry::EndBlock => {
                    self.table(before, Table::Module);
                    return Ok(());
                }
                Entry::Record(a) => {
                    ops.clear();
                    let head = c.read_record(a, &mut ops)?;
                    let object = records.get(&before).copied();
                    let what = match (object, head.code) {
                        (Some(v), _) => What::Record(v),
                        (None, MODULE_CODE_COMDAT) => What::Table(Table::Comdats),
                        _ => What::Table(Table::Module),
                    };
                    self.mark(before, what);
                    let is_named = object.is_some() || head.code == MODULE_CODE_COMDAT;
                    if let (true, 2.., [start, size, ..]) = (is_named, m.version, &ops[..]) {
                        names.push(Name {
                            start: *start,
                            end: start.saturating_add(*size),
                            module: self.module,
                            what: object.map_or(what, What::Detail),
                        });
                    }
                    continue;
                }
                Entry::SubBlock(id) => match id {
                    BLOCKINFO_BLOCK_ID => {
                        self.table(before, Table::Abbreviations);
                        let info = c.read_block_info()?;
                        c.set_block_info(alloc::sync::Arc::new(info));
                        continue;
                    }
                    FUNCTION_BLOCK_ID => {
                        let of = bodies
                            .get(&before)
                            .filter(|&&b| m.bodies[b as usize].function.is_some());
                        self.mark(
                            before,
                            of.map_or(What::Table(Table::Unknown), |&b| What::Body(b)),
                        );
                        c.skip_block()?;
                        continue;
                    }
                    CONSTANTS_BLOCK_ID | METADATA_BLOCK_ID => {
                        let within = c.position();
                        let read = if id == CONSTANTS_BLOCK_ID {
                            self.table(before, Table::Constants);
                            self.constants(&mut c.clone(), m, &mut constants)
                        } else {
                            self.table(before, Table::Metadata);
                            self.metadata(&mut c.clone(), m)
                        };
                        if let Err(at) = read {
                            self.table(at.max(within), Table::Unknown);
                        }
                        c.skip_block()?;
                        continue;
                    }
                    PARAMATTR_BLOCK_ID | PARAMATTR_GROUP_BLOCK_ID => Table::Attributes,
                    TYPE_BLOCK_ID_NEW => Table::Types,
                    METADATA_KIND_BLOCK_ID
                    | OPERAND_BUNDLE_TAGS_BLOCK_ID
                    | SYNC_SCOPE_NAMES_BLOCK_ID => Table::KindNames,
                    VALUE_SYMTAB_BLOCK_ID => Table::ValueSymbols,
                    USELIST_BLOCK_ID => Table::UseListOrders,
                    GLOBALVAL_SUMMARY_BLOCK_ID
                    | FULL_LTO_GLOBALVAL_SUMMARY_BLOCK_ID
                    | MODULE_STRTAB_BLOCK_ID => Table::Summary,
                    _ => Table::Unknown,
                },
            };
            self.table(before, table);
            c.skip_block()?;
        }
    }

    /// The module's constants, `next` the first's index. An error says
    /// where the block stopped reading.
    fn constants(
        &mut self,
        c: &mut Cursor<'_>,
        m: &Module<'_>,
        next: &mut u32,
    ) -> core::result::Result<(), u64> {
        let mut ops = Vec::new();
        each_record(c, CONSTANTS_BLOCK_ID, &mut ops, |at, code, _| {
            let what = match code {
                Some(code) if code != CST_CODE_SETTYPE => {
                    let i = *next;
                    *next = next.saturating_add(1);
                    if (i as usize) < m.constants.len() {
                        What::Constant(i)
                    } else {
                        What::Table(Table::Constants)
                    }
                }
                _ => What::Table(Table::Constants),
            };
            self.mark(at, what);
        })
    }

    /// The module's metadata, each record by what it is of.
    fn metadata(&mut self, c: &mut Cursor<'_>, m: &Module<'_>) -> core::result::Result<(), u64> {
        let mut ops = Vec::new();
        each_record(c, METADATA_BLOCK_ID, &mut ops, |at, code, ops| {
            let object = match (code, ops.first()) {
                (Some(METADATA_GLOBAL_DECL_ATTACHMENT), Some(&v)) => Some(low32(v)).filter(|&v| {
                    m.value(v)
                        .is_some_and(|v| !matches!(v, ValueRef::Constant(_)))
                }),
                _ => None,
            };
            let what = match (object, code) {
                (Some(v), _) => What::Detail(v),
                (None, Some(code)) => What::Table(Table::of_metadata(code)),
                (None, None) => What::Table(Table::Metadata),
            };
            self.mark(at, what);
        })
    }

    /// The string table: `names` in it, each byte the first's that has it
    /// (a comdat most often has its function's name).
    fn strings(&mut self, data: &[u8], block: &TopBlock, mut names: Vec<Name>) {
        self.table(block.start, Table::Strings);
        let Some((start, len)) = blob(data, block) else {
            return;
        };
        let is_comdat = |n: &Name| matches!(n.what, What::Table(_));
        names.sort_by_key(|n| (n.start, is_comdat(n), core::cmp::Reverse(n.end)));
        let module = self.module;
        let mut at = 0;
        for n in names {
            let (from, to) = (n.start.max(at), n.end.min(len));
            if from >= to {
                continue;
            }
            if from > at {
                self.module = module;
                self.table(start + at * 8, Table::Strings);
            }
            self.module = n.module;
            self.mark(start + from * 8, n.what);
            at = to;
        }
        self.module = module;
        self.table(start + at * 8, Table::Strings);
    }
}

/// Reads block `id` (its header next), giving `f` where each of its records
/// starts, its code, and its operands; and the same of the other entries,
/// without a code. An error says where it stopped reading.
fn each_record(
    c: &mut Cursor<'_>,
    id: u32,
    ops: &mut Vec<u64>,
    mut f: impl FnMut(u64, Option<u32>, &[u64]),
) -> core::result::Result<(), u64> {
    let start = c.position();
    c.enter_block(id).map_err(|_| start)?;
    loop {
        let at = c.position();
        match c.advance().map_err(|_| at)? {
            Entry::EndBlock => {
                f(at, None, &[]);
                return Ok(());
            }
            Entry::SubBlock(_) => {
                f(at, None, &[]);
                c.skip_block().map_err(|_| at)?;
            }
            Entry::Record(a) => {
                ops.clear();
                let head = c.read_record(a, ops).map_err(|_| at)?;
                f(at, Some(head.code), ops);
            }
        }
    }
}

/// Where the blob of the string table `block` starts, in bits, and its
/// length in bytes.
fn blob(data: &[u8], block: &TopBlock) -> Option<(u64, u64)> {
    let mut c = Cursor::new(data, block.header).ok()?;
    c.enter_block(block.id).ok()?;
    let mut ops = Vec::new();
    loop {
        match c.advance_skipping_blocks().ok()? {
            Entry::EndBlock => return None,
            Entry::SubBlock(_) => {}
            Entry::Record(a) => {
                ops.clear();
                let head = c.read_record(a, &mut ops).ok()?;
                if let (STRTAB_BLOB, Some(blob)) = (head.code, head.blob) {
                    // (Its bytes are aligned to 32 bits, before and after.)
                    let len = blob.len() as u64;
                    let start = c.position().checked_sub(len.next_multiple_of(4) * 8)?;
                    return Some((start, len));
                }
            }
        }
    }
}

/// A run of a bitcode file's bytes that is one block's, or side by side
/// blocks' of one kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    /// Its first byte's offset in the file.
    pub start: u64,
    /// The offset past its last.
    pub end: u64,
    /// What it is.
    pub kind: RegionKind,
}

/// What a [`Region`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RegionKind {
    /// The wrapper around the bitcode (Darwin's).
    Wrapper,
    /// The bitcode's magic.
    Magic,
    /// A block, by its ID; of a module's, what is in none of the blocks in
    /// it.
    Block(u32),
    /// What follows the last block.
    Padding,
    /// What follows it, if that isn't padding ([`File::rest`]).
    Unknown,
    /// What of a static library isn't bitcode.
    Library(LibraryPart),
}

impl RegionKind {
    /// Its name: a block's as LLVM names it (`FUNCTION_BLOCK`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Wrapper => "wrapper",
            Self::Magic => "magic",
            // (llvm-bcanalyzer has no name for it.)
            Self::Block(SYNC_SCOPE_NAMES_BLOCK_ID) => "SYNC_SCOPE_NAMES_BLOCK",
            Self::Block(id) => block_name(id).unwrap_or("unknown block"),
            Self::Padding => "padding",
            Self::Unknown => "unknown",
            Self::Library(LibraryPart::Headers) => "[AR Headers]",
            Self::Library(LibraryPart::Symbols) => "[AR Symbol Table]",
            Self::Library(LibraryPart::Other) => "[other members]",
        }
    }
}

/// The blocks of the file `bitcode` was read from, the module's one level
/// deep: every byte once, in order.
pub fn regions(bitcode: &Bitcode<'_>) -> Vec<Region> {
    let of_files = turbonop_par::map_balanced(&bitcode.files, 1, file_regions);
    let mut out: Vec<Region> = of_files.into_iter().flatten().collect();
    if !bitcode.between.is_empty() {
        out.extend(bitcode.between.iter().map(|(range, what)| Region {
            start: range.start,
            end: range.end,
            kind: RegionKind::Library(*what),
        }));
        out.sort_by_key(|r| r.start);
    }
    out
}

fn file_regions(of: &File<'_>) -> Vec<Region> {
    let mut marks = alloc::vec![(0, RegionKind::Magic)];
    for b in &of.blocks {
        marks.push((b.start, RegionKind::Block(b.id)));
        if b.id == MODULE_BLOCK_ID {
            // (As far as it reads.)
            let _ = blocks_of_module(of.stream, b, &mut marks);
        }
    }
    let kind = match of.rest {
        Some(_) => RegionKind::Unknown,
        None => RegionKind::Padding,
    };
    marks.push((of.blocks.last().map_or(0, |last| last.end), kind));
    let base = of.stream_offset.min(of.range.end);
    let mut out: Vec<Region> = Vec::new();
    let mut add = |start: u64, end: u64, kind: RegionKind| match out.last_mut() {
        _ if start >= end => {}
        Some(r) if r.kind == kind => r.end = end,
        _ => out.push(Region { start, end, kind }),
    };
    add(of.range.start, base, RegionKind::Wrapper);
    for (i, &(bit, kind)) in marks.iter().enumerate() {
        let end = marks.get(i + 1).map_or(u64::MAX, |n| n.0);
        let r = of.bytes(bit, end);
        add(r.start, r.end, kind);
    }
    out
}

fn blocks_of_module(
    data: &[u8],
    block: &TopBlock,
    marks: &mut Vec<(u64, RegionKind)>,
) -> Result<()> {
    let mut c = Cursor::new(data, block.header)?;
    c.enter_block(MODULE_BLOCK_ID)?;
    let mut ops = Vec::new();
    loop {
        let before = c.position();
        match c.advance()? {
            Entry::EndBlock => return Ok(()),
            Entry::SubBlock(id) => {
                if id == BLOCKINFO_BLOCK_ID {
                    let info = c.read_block_info()?;
                    c.set_block_info(alloc::sync::Arc::new(info));
                } else {
                    c.skip_block()?;
                }
                marks.push((before, RegionKind::Block(id)));
                marks.push((c.position(), RegionKind::Block(MODULE_BLOCK_ID)));
            }
            Entry::Record(a) => {
                ops.clear();
                c.read_record(a, &mut ops)?;
            }
        }
    }
}

/// Which global object alone uses each of `m`'s constants (an index into
/// [`Module::constants`] each): its value ID. None's, if several use it,
/// or metadata does, or nothing. A constant that another uses is used by
/// what uses that.
pub fn owners(m: &Module<'_>) -> Vec<Option<u32>> {
    #[derive(Clone, Copy, PartialEq)]
    enum Use {
        Nothing,
        One(u32),
        Several,
    }
    let mut uses = alloc::vec![Use::Nothing; m.constants.len()];
    let mut stack: Vec<(u32, Use)> = Vec::new();
    let mut from = |by: Use, values: &mut dyn Iterator<Item = u32>| {
        stack.extend(values.map(|v| (v, by)));
        while let Some((v, by)) = stack.pop() {
            let Some(ValueRef::Constant(c)) = m.value(v) else {
                continue;
            };
            let Some(known) = uses.get_mut(c) else {
                continue;
            };
            // (Each is passed twice at most: once by its first user, and
            // once by another.)
            let now = match *known {
                Use::Nothing => by,
                known if known == by => known,
                _ => Use::Several,
            };
            if now == *known {
                continue;
            }
            *known = now;
            stack.extend(m.constants[c].operands().into_iter().map(|v| (v, now)));
        }
    };
    for g in &m.globals {
        from(Use::One(g.value), &mut g.initializer.into_iter());
    }
    for a in &m.aliases {
        from(Use::One(a.value), &mut core::iter::once(a.target));
    }
    for f in &m.functions {
        let held = [f.prefix, f.prologue, f.personality];
        from(Use::One(f.value), &mut held.into_iter().flatten());
    }
    for b in &m.bodies {
        let by = b
            .function
            .and_then(|f| m.functions.get(f))
            .map_or(Use::Several, |f| Use::One(f.value));
        let operands = b.operands.iter().filter_map(|o| match o {
            Operand::Value(v) if *v < b.first_local => Some(*v),
            _ => None,
        });
        from(by, &mut { operands });
        let held = b.constants.iter().flat_map(super::ir::Constant::operands);
        from(by, &mut held.filter(|&v| v < b.first_local));
    }
    let locals = m.bodies.iter().flat_map(|b| &b.metadata);
    let values = m
        .metadata
        .nodes
        .iter()
        .chain(locals)
        .filter_map(|n| match n {
            MetadataNode::Value { value, .. } => Some(*value),
            _ => None,
        });
    from(Use::Several, &mut { values });
    uses.into_iter()
        .map(|u| match u {
            Use::One(v) => Some(v),
            Use::Nothing | Use::Several => None,
        })
        .collect()
}

impl File<'_> {
    /// The bytes of the input that bits `start` to `end` of its stream are
    /// ([`layout`]'s rule: those whose first bit is among them).
    pub fn bytes(&self, start: u64, end: u64) -> core::ops::Range<u64> {
        let byte = |bit: u64| {
            let at = self.stream_offset.saturating_add(bit.div_ceil(8));
            at.min(self.range.end)
        };
        byte(start)..byte(end).max(byte(start))
    }
}

/// A global object (a global variable, function, alias, or ifunc) and the
/// part of the file that stands for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Object {
    /// Its module: an index into [`Bitcode::modules`].
    pub module: u32,
    /// Its value ID ([`Module::value`]).
    pub value: u32,
    /// Its part: an index into the [`layout`].
    pub part: u32,
}

/// Each global object of the file and where it is: a function's block; a
/// variable's initializer, if that is a constant nothing else uses; else
/// (a declaration, an alias, a variable whose value is `zeroinitializer` or
/// `i32 0` as others' are) its record. (One whose record has no byte's
/// first bit is in none, which a whole record's never lacks.) In the parts'
/// order.
pub fn objects(bitcode: &Bitcode<'_>, parts: &[Part]) -> Vec<Object> {
    let owners: Vec<Vec<Option<u32>>> = bitcode.modules.iter().map(owners).collect();
    let mut out = Vec::new();
    for (i, p) in (0u32..).zip(parts) {
        let Some(m) = bitcode.modules.get(p.module as usize) else {
            continue;
        };
        let value = match p.what {
            What::Body(b) => m.bodies[b as usize]
                .function
                .and_then(|f| m.functions.get(f))
                .map(|f| f.value),
            What::Constant(c) => {
                let owner = owners[p.module as usize].get(c as usize).copied().flatten();
                owner.filter(|&v| initializer(m, v) == Some(c))
            }
            What::Record(v) => Some(v).filter(|&v| match m.value(v) {
                Some(ValueRef::Function(f)) => m.functions[f].body.is_none(),
                Some(ValueRef::Global(_)) => initializer(m, v).is_none_or(|c| {
                    let owners = &owners[p.module as usize];
                    owners.get(c as usize).copied().flatten() != Some(v)
                }),
                _ => true,
            }),
            What::Detail(_) | What::Table(_) => None,
        };
        if let Some(value) = value {
            out.push(Object {
                module: p.module,
                value,
                part: i,
            });
        }
    }
    out
}

/// The constant global variable `v`'s initializer is: an index into
/// [`Module::constants`].
fn initializer(m: &Module<'_>, v: u32) -> Option<u32> {
    let Some(ValueRef::Global(g)) = m.value(v) else {
        return None;
    };
    match m.value(m.globals.get(g)?.initializer?)? {
        ValueRef::Constant(c) => u32::try_from(c).ok(),
        _ => None,
    }
}
