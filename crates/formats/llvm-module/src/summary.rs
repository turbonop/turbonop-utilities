//! A module's summary for link-time optimization: what ThinLTO's linker
//! decides by, without reading the module (each function's size, flags, and
//! calls, and what each function and variable refers to).

use alloc::vec::Vec;

use turbonop_core::Result;
use turbonop_llvm_bitcode::bitstream::{Cursor, Entry, low32};
use turbonop_llvm_bitcode::tables::*;

use crate::ir::{Linkage, Visibility};

/// A module's summary (`GLOBALVAL_SUMMARY_BLOCK`, or full LTO's).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary<'d> {
    /// Whether it is of a module for full LTO, not ThinLTO.
    pub is_full: bool,
    /// The version of its records (`FS_VERSION`).
    pub version: u64,
    /// The index's flags (`FS_FLAGS`), if written.
    pub flags: Option<u64>,
    /// How many basic blocks it says were counted (`FS_BLOCK_COUNT`).
    pub block_count: Option<u64>,
    /// What it says of each global value, in order.
    pub entries: Vec<SummaryEntry>,
    /// The types of the module's vtables, for devirtualization.
    pub vtable_types: Vec<VtableType<'d>>,
    /// How many records hold what isn't read: parameters' accesses, memory
    /// profiles, and a combined index's; and records too short, or older
    /// than what is read.
    pub unread: usize,
}

/// A type, and the vtables that are of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VtableType<'d> {
    /// Its identifier (`_ZTS5Shape`).
    pub name: &'d [u8],
    /// The vtables: the offset in each that a pointer to such an object has,
    /// and the vtable's value ID.
    pub vtables: Vec<(u64, u32)>,
}

/// What a function asks of vtables by their types, for whole-program
/// devirtualization and control flow integrity. A type is the GUID of its
/// identifier (its name's MD5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypeUses {
    /// The types it tests pointers for.
    pub tests: Vec<u64>,
    /// Virtual calls after a test that is assumed to pass.
    pub assumed_calls: Vec<VirtualCall>,
    /// Virtual calls by a checked load.
    pub checked_calls: Vec<VirtualCall>,
    /// Those after an assumed test whose arguments are all constants.
    pub assumed_constant_calls: Vec<VirtualCall>,
    /// Those by a checked load whose arguments are all constants.
    pub checked_constant_calls: Vec<VirtualCall>,
}

/// A virtual call, by its vtable's type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualCall {
    /// The type's GUID.
    pub type_guid: u64,
    /// The function's offset in the vtable.
    pub offset: u64,
    /// The arguments after `this`, where they are known to be constants.
    pub arguments: Vec<u64>,
}

/// What a summary says of one global value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SummaryEntry {
    /// Its value ID in the module.
    pub value: u32,
    /// Its linkage, visibility, and what a linker may do with it, as
    /// written.
    pub flags: u64,
    /// What it is.
    pub kind: SummaryKind,
    /// The global values it refers to (value IDs) other than by calling
    /// them: first those it may read and write, then those it only reads
    /// ([`read_only`](Self::read_only)), then those it only writes
    /// ([`write_only`](Self::write_only)).
    pub references: Vec<u32>,
    /// How many of the references are to variables it only reads.
    pub read_only: usize,
    /// How many of the references, the last ones, are to variables it only
    /// writes.
    pub write_only: usize,
}

/// What a summary's entry is of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SummaryKind {
    /// A function.
    Function {
        /// How many instructions it has (debug intrinsics aren't counted):
        /// what ThinLTO's import threshold is compared with.
        instructions: u64,
        /// Its attributes, bit by bit ([`FUNCTION_FLAGS`]).
        flags: u64,
        /// Its direct calls.
        calls: Vec<SummaryCall>,
        /// What it asks of vtables.
        types: TypeUses,
    },
    /// A global variable.
    Variable {
        /// Bit 0: only read; bit 1: only written; bit 2: a constant; bits 3
        /// and 4: a vtable's visibility.
        flags: u64,
        /// A vtable's functions: each one's value ID and offset.
        functions: Vec<(u32, u64)>,
    },
    /// An alias.
    Alias {
        /// The value ID of what it is another name of.
        aliasee: u32,
    },
}

/// The names of the bits of [`SummaryKind::Function`]'s flags, from bit 0.
pub const FUNCTION_FLAGS: [&str; 10] = [
    "readNone",
    "readOnly",
    "noRecurse",
    "returnDoesNotAlias",
    "noInline",
    "alwaysInline",
    "noUnwind",
    "mayThrow",
    "hasUnknownCall",
    "mustBeUnreachable",
];

/// A call a summary lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SummaryCall {
    /// The called function's value ID.
    pub callee: u32,
    /// How often the call runs by the profile, 0 (not known) to 4
    /// (critical).
    pub hotness: u8,
    /// How often it runs for each run of the function, as LLVM scales it;
    /// 0: not known.
    pub relative_frequency: u64,
    /// Whether it is a tail call.
    pub is_tail: bool,
    /// Whether it is a call through a pointer, which a profile or metadata
    /// says goes there.
    pub is_indirect: bool,
}

impl SummaryEntry {
    /// Its linkage.
    pub fn linkage(&self) -> Linkage {
        // (`GlobalValue::LinkageTypes` itself, not a module record's code.)
        match self.flags & 0xF {
            1 => Linkage::AvailableExternally,
            2 => Linkage::LinkOnce,
            3 => Linkage::LinkOnceOdr,
            4 => Linkage::Weak,
            5 => Linkage::WeakOdr,
            6 => Linkage::Appending,
            7 => Linkage::Internal,
            8 => Linkage::Private,
            9 => Linkage::ExternalWeak,
            10 => Linkage::Common,
            _ => Linkage::External,
        }
    }

    /// Its visibility.
    pub fn visibility(&self) -> Visibility {
        Visibility::from_code((self.flags >> 8) & 3)
    }

    fn has(&self, bit: u32) -> bool {
        (self.flags >> bit) & 1 != 0
    }

    /// Whether no other module may import it.
    pub fn is_not_importable(&self) -> bool {
        self.has(4)
    }

    /// Whether it must be kept, whatever refers to it.
    pub fn is_live(&self) -> bool {
        self.has(5)
    }

    /// Whether it is in the program or library its references are in.
    pub fn is_dso_local(&self) -> bool {
        self.has(6)
    }

    /// Whether it may be hidden, though its linkage is `linkonce_odr`.
    pub fn can_auto_hide(&self) -> bool {
        self.has(7)
    }

    /// Whether it is imported as a declaration only.
    pub fn is_imported_as_declaration(&self) -> bool {
        self.has(10)
    }

    /// Whether it keeps its name if it is made visible to other modules.
    pub fn is_not_renamed(&self) -> bool {
        self.has(11)
    }
}

impl TypeUses {
    /// Whether it is of none.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Reads a record, if it is one of these.
    fn record(&mut self, code: u32, ops: &[u64]) -> bool {
        let call = |&[type_guid, offset]: &[u64; 2]| VirtualCall {
            type_guid,
            offset,
            arguments: Vec::new(),
        };
        let calls = ops.as_chunks::<2>().0.iter().map(call);
        let constant = || {
            let (first, arguments) = ops.split_first_chunk::<2>()?;
            Some(VirtualCall {
                arguments: arguments.to_vec(),
                ..call(first)
            })
        };
        match code {
            FS_TYPE_TESTS => self.tests.extend(ops),
            FS_TYPE_TEST_ASSUME_VCALLS => self.assumed_calls.extend(calls),
            FS_TYPE_CHECKED_LOAD_VCALLS => self.checked_calls.extend(calls),
            FS_TYPE_TEST_ASSUME_CONST_VCALL => self.assumed_constant_calls.extend(constant()),
            FS_TYPE_CHECKED_LOAD_CONST_VCALL => self.checked_constant_calls.extend(constant()),
            _ => return false,
        }
        true
    }
}

/// Splits `count` operands off the front of `ops`, or all of them.
fn split(ops: &[u64], count: u64) -> (&[u64], &[u64]) {
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    ops.split_at(count.min(ops.len()))
}

fn ids(ops: &[u64]) -> Vec<u32> {
    ops.iter().map(|&v| low32(v)).collect()
}

impl<'d> Summary<'d> {
    /// Reads the block `c` is in, whose ID is `id`. Its names are in
    /// `strtab`.
    pub(crate) fn read(c: &mut Cursor<'_>, id: u32, strtab: &'d [u8]) -> Result<Self> {
        let mut summary = Self {
            is_full: id == FULL_LTO_GLOBALVAL_SUMMARY_BLOCK_ID,
            ..Self::default()
        };
        let mut ops = Vec::new();
        // (Before the function they are of.)
        let mut types = TypeUses::default();
        loop {
            match c.advance_skipping_blocks()? {
                Entry::EndBlock => return Ok(summary),
                Entry::SubBlock(_) => {}
                Entry::Record(a) => {
                    ops.clear();
                    let code = c.read_record(a, &mut ops)?.code;
                    if !types.record(code, &ops)
                        && summary.record(code, &ops, &mut types, strtab).is_none()
                    {
                        summary.unread += 1;
                    }
                }
            }
        }
    }

    /// Reads a record; none if it isn't one that is read, or is too short.
    fn record(
        &mut self,
        code: u32,
        ops: &[u64],
        types: &mut TypeUses,
        strtab: &'d [u8],
    ) -> Option<()> {
        match (code, ops) {
            (FS_VERSION, [v, ..]) => self.version = *v,
            (FS_FLAGS, [v, ..]) => self.flags = Some(*v),
            (FS_BLOCK_COUNT, [v, ..]) => self.block_count = Some(*v),
            (FS_TYPE_ID_METADATA, [at, length, vtables @ ..]) => {
                let at = usize::try_from(*at).ok()?;
                let end = at.checked_add(usize::try_from(*length).ok()?)?;
                let vtables = vtables.as_chunks::<2>().0.iter();
                self.vtable_types.push(VtableType {
                    name: strtab.get(at..end)?,
                    vtables: vtables.map(|[at, v]| (*at, low32(*v))).collect(),
                });
            }
            (FS_ALIAS, [value, flags, aliasee, ..]) => self.entries.push(SummaryEntry {
                value: low32(*value),
                flags: *flags,
                kind: SummaryKind::Alias {
                    aliasee: low32(*aliasee),
                },
                references: Vec::new(),
                read_only: 0,
                write_only: 0,
            }),
            // (Before version 7, functions' records had fewer counts, and
            // variables', before 5, no flags of their own.)
            _ if self.version < 7 => return None,
            (
                FS_PERMODULE | FS_PERMODULE_PROFILE | FS_PERMODULE_RELBF,
                [
                    value,
                    flags,
                    instructions,
                    function_flags,
                    count,
                    read_only,
                    write_only,
                    rest @ ..,
                ],
            ) => {
                let (references, calls) = split(rest, *count);
                self.entries.push(SummaryEntry {
                    value: low32(*value),
                    flags: *flags,
                    kind: SummaryKind::Function {
                        instructions: *instructions,
                        flags: *function_flags,
                        calls: self::calls(code, calls),
                        types: core::mem::take(types),
                    },
                    references: ids(references),
                    read_only: usize::try_from(*read_only).unwrap_or(usize::MAX),
                    write_only: usize::try_from(*write_only).unwrap_or(usize::MAX),
                });
            }
            (FS_PERMODULE_GLOBALVAR_INIT_REFS, [value, flags, variable_flags, rest @ ..]) => {
                self.variable(*value, *flags, *variable_flags, rest, &[]);
            }
            (
                FS_PERMODULE_VTABLE_GLOBALVAR_INIT_REFS,
                [value, flags, variable_flags, count, rest @ ..],
            ) => {
                let (references, functions) = split(rest, *count);
                self.variable(*value, *flags, *variable_flags, references, functions);
            }
            _ => return None,
        }
        Some(())
    }

    fn variable(
        &mut self,
        value: u64,
        flags: u64,
        variable_flags: u64,
        references: &[u64],
        functions: &[u64],
    ) {
        let functions = functions.as_chunks::<2>().0.iter();
        self.entries.push(SummaryEntry {
            value: low32(value),
            flags,
            kind: SummaryKind::Variable {
                flags: variable_flags,
                functions: functions.map(|[f, at]| (low32(*f), *at)).collect(),
            },
            references: ids(references),
            read_only: 0,
            write_only: 0,
        });
    }
}

/// The calls `ops` of a function's record of kind `code` lists.
fn calls(code: u32, ops: &[u64]) -> Vec<SummaryCall> {
    let call = |callee: u64| SummaryCall {
        callee: low32(callee),
        hotness: 0,
        relative_frequency: 0,
        is_tail: false,
        is_indirect: false,
    };
    if code == FS_PERMODULE {
        return ops.iter().map(|&c| call(c)).collect();
    }
    let pairs = ops.as_chunks::<2>().0.iter();
    pairs
        .map(|&[callee, how]| match code {
            FS_PERMODULE_RELBF => SummaryCall {
                relative_frequency: how & 0x0FFF_FFFF,
                is_tail: (how >> 28) & 1 != 0,
                ..call(callee)
            },
            _ => SummaryCall {
                hotness: (how & 7) as u8,
                is_tail: how & 8 != 0,
                is_indirect: how & 16 != 0,
                ..call(callee)
            },
        })
        .collect()
}
