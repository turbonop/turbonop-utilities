//! WebAssembly modules (the binary format, version 1): sections, the
//! `name` custom section's function and data-segment names, imports,
//! function bodies (the code section's entries), and data segments, each
//! with where its bytes lie.
//!
//! Malformed modules give errors or fewer entries, never a panic.
//!
//! Decoding function bodies' instructions is `turbonop-wasm-isa`'s job.
//!
//! # Evidence
//!
//! Covers modules and objects of version 1: sections, imports, exports,
//! globals, functions' bodies, data segments, names, and an object's
//! `linking` and relocation sections. Leaves out: decoding instructions
//! (`turbonop-wasm-isa`'s), DWARF (turbonop-dwarf's), writing modules, and
//! WebAssembly objects on the common object view (not yet).
//!
//! Its oracles, and how they're checked:
//!
//! - llvm-readobj and llvm-objdump (LLVM 24): `tests/llvm.rs` (CI) checks
//!   testdata/wasm/module.wasm's sections (`sections_match_llvm_readobj`)
//!   and named functions' bodies (`functions_match_llvm_objdump`) against
//!   their output beside it; turbonop-image's `wasm_sections_are_readobjs`
//!   and hexcavator's `tests/it/readobj.rs` (`wasm_is_llvm_readobjs`)
//!   check the views and dumps built on it (CI).
//! - The unit tests (CI), on modules built in memory: parsed, damage
//!   survived, debug identities, memory64, needed libraries, globals and
//!   imports, an object's symbols, segments, and relocations
//!   (`an_objects_symbols_segments_and_relocations`).
//! - Damage: the `wasm` (`Module`'s tables, and every hexcavator command)
//!   and `images` fuzz targets, their fixed findings replayed by
//!   apps/fuzz's `regressions` test (CI).

#![no_std]
#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use alloc::vec::Vec;

mod linking;
pub use linking::{
    Import, LinkingSymbol, Relocation, SYMBOL_DATA, SYMBOL_EXPLICIT_NAME, SYMBOL_FUNCTION,
    SYMBOL_GLOBAL, SYMBOL_SECTION, SYMBOL_TABLE, SYMBOL_TAG, SYMBOL_UNDEFINED, SegmentInfo,
    relocation_has_addend, relocation_name,
};

use turbonop_core::{Error, ErrorKind, Result, leb128};

/// The module's first four bytes.
pub const MAGIC: &[u8; 4] = b"\0asm";

/// A custom section.
pub const SECTION_CUSTOM: u8 = 0;
/// The type section.
pub const SECTION_TYPE: u8 = 1;
/// The import section.
pub const SECTION_IMPORT: u8 = 2;
/// The function section.
pub const SECTION_FUNCTION: u8 = 3;
/// The table section.
pub const SECTION_TABLE: u8 = 4;
/// The memory section.
pub const SECTION_MEMORY: u8 = 5;
/// The global section.
pub const SECTION_GLOBAL: u8 = 6;
/// The export section.
pub const SECTION_EXPORT: u8 = 7;
/// The start section.
pub const SECTION_START: u8 = 8;
/// The element section.
pub const SECTION_ELEMENT: u8 = 9;
/// The code section.
pub const SECTION_CODE: u8 = 10;
/// The data section.
pub const SECTION_DATA: u8 = 11;
/// The data count section.
pub const SECTION_DATA_COUNT: u8 = 12;
/// The tag section.
pub const SECTION_TAG: u8 = 13;

/// The name of a standard section (as bloaty spells them).
pub fn section_name(id: u8) -> Option<&'static str> {
    Some(match id {
        SECTION_TYPE => "Type",
        SECTION_IMPORT => "Import",
        SECTION_FUNCTION => "Function",
        SECTION_TABLE => "Table",
        SECTION_MEMORY => "Memory",
        SECTION_GLOBAL => "Global",
        SECTION_EXPORT => "Export",
        SECTION_START => "Start",
        SECTION_ELEMENT => "Element",
        SECTION_CODE => "Code",
        SECTION_DATA => "Data",
        SECTION_DATA_COUNT => "DataCount",
        SECTION_TAG => "Event",
        _ => return None,
    })
}

struct Reader<'d> {
    data: &'d [u8],
    pos: usize,
}

impl<'d> Reader<'d> {
    fn u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    /// A ULEB128 of at most ten bytes.
    #[inline]
    fn uleb(&mut self) -> Option<u64> {
        leb128::read_unsigned_bounded(self.data, &mut self.pos, leb128::MAX_LEN_64).ok()
    }

    fn u32(&mut self) -> Option<u32> {
        u32::try_from(self.uleb()?).ok()
    }

    fn bytes(&mut self, n: u64) -> Option<&'d [u8]> {
        let n = usize::try_from(n).ok()?;
        let b = self.data.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(b)
    }

    fn name(&mut self) -> Option<&'d [u8]> {
        let n = self.uleb()?;
        self.bytes(n)
    }
}

/// A section: its id, its name (a custom section's own, or the standard
/// name), and where its bytes lie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Section<'d> {
    /// Its id (`SECTION_*`).
    pub id: u8,
    /// Its name.
    pub name: &'d [u8],
    /// Where the section starts (its id byte) and its whole size, header
    /// included.
    pub offset: u64,
    /// Its whole size.
    pub size: u64,
    /// Where its contents start (after the id and size; for a custom
    /// section, before its name) and their size.
    pub contents_offset: u64,
    /// Their size.
    pub contents_size: u64,
    /// Where its data starts: its contents', or for a custom section, what
    /// follows its name.
    pub data_offset: u64,
}

/// A byte range of the module, with what it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    /// Its index (function index for code, segment index for data).
    pub index: u32,
    /// Where it starts (a file offset).
    pub offset: u64,
    /// Its size in bytes.
    pub size: u64,
}

/// A name from the `name` section, and where its entry lies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Name<'d> {
    /// What it names (an index).
    pub index: u32,
    /// The name.
    pub name: &'d [u8],
    /// Where its entry starts (a file offset).
    pub offset: u64,
    /// Its entry's size.
    pub size: u64,
}

/// An export: its name, kind (`EXTERNAL_*`), and index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Export<'d> {
    /// Its name.
    pub name: &'d [u8],
    /// What it exports: 0 a function, 1 a table, 2 a memory, 3 a global,
    /// 4 a tag.
    pub kind: u8,
    /// Its index in its kind's index space.
    pub index: u32,
}

/// Where a data segment goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentOffset {
    /// An active segment at an `i32.const` address.
    I32(i32),
    /// An active segment at an `i64.const` address (memory64).
    I64(i64),
    /// An active segment at a global's value (`global.get`).
    Global(u32),
    /// An active segment at another constant expression (extended-const).
    Other,
    /// A passive segment (`memory.init` copies it).
    Passive,
}

/// A global's initializer (a constant expression).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Init {
    /// `i32.const`.
    I32(i32),
    /// `i64.const`.
    I64(i64),
    /// `global.get` of an (imported) global.
    Global(u32),
    /// Another constant expression (a float, a reference, extended-const).
    Other,
}

/// A global: its index, its value type (`0x7F` i32, `0x7E` i64, `0x7D`
/// f32, `0x7C` f64, `0x7B` v128, a reference type's), whether it's
/// mutable, and its initializer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Global {
    /// Its index in the global index space.
    pub index: u32,
    /// Its value type's first byte.
    pub value_type: u8,
    /// Whether it can be set (`global.set`).
    pub mutable: bool,
    /// Its initial value.
    pub init: Init,
}

/// How large a memory (in pages) or a table (in entries) starts, and may
/// grow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Its flags: 1 if it has a maximum, 2 if it is shared, 4 if its
    /// addresses are 64 bits.
    pub flags: u8,
    /// What it starts as.
    pub minimum: u64,
    /// The most it grows to, if it says.
    pub maximum: Option<u64>,
}

/// A data segment's offset and contents' size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataSegment {
    /// Where it goes.
    pub offset: SegmentOffset,
    /// Its contents' size in bytes.
    pub size: u64,
}

/// Globals' names.
pub const NAME_GLOBAL: u8 = 7;

/// Which names of the `name` section.
pub const NAME_FUNCTION: u8 = 1;
/// Data segments' names.
pub const NAME_DATA_SEGMENT: u8 = 9;

/// A WebAssembly module.
#[derive(Debug)]
pub struct Module<'d> {
    data: &'d [u8],
    /// The binary format's version (1).
    pub version: u32,
    sections: Vec<Section<'d>>,
    /// What a reader of the module derives from it, made once (see
    /// [`Module::derived`]).
    #[cfg(feature = "std")]
    derived: std::sync::OnceLock<alloc::boxed::Box<dyn core::any::Any + Send + Sync>>,
}

impl Clone for Module<'_> {
    fn clone(&self) -> Self {
        Self {
            data: self.data,
            version: self.version,
            sections: self.sections.clone(),
            // (A clone derives its own.)
            #[cfg(feature = "std")]
            derived: std::sync::OnceLock::new(),
        }
    }
}

/// Whether `data` starts like a module.
pub fn is_wasm(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

impl<'d> Module<'d> {
    /// Parses the module's sections. A malformed section ends the list
    /// (the rest of the file is left out).
    pub fn parse(data: &'d [u8]) -> Result<Self> {
        if !is_wasm(data) {
            return Err(Error::new(ErrorKind::BadMagic, 0, "wasm magic"));
        }
        let v = data
            .get(4..8)
            .ok_or(Error::new(ErrorKind::Truncated, 4, "wasm version"))?;
        let version = u32::from_le_bytes(v.try_into().unwrap_or([0; 4]));
        let mut r = Reader { data, pos: 8 };
        let mut sections = Vec::new();
        while r.pos < data.len() {
            let start = r.pos;
            let Some(id) = r.u8() else { break };
            let Some(size) = r.uleb() else { break };
            let contents_offset = r.pos;
            let Some(contents) = r.bytes(size) else { break };
            let mut data_offset = contents_offset;
            let name: &[u8] = if id == SECTION_CUSTOM {
                let mut c = Reader {
                    data: contents,
                    pos: 0,
                };
                let Some(n) = c.name() else { break };
                data_offset += c.pos;
                n
            } else {
                match section_name(id) {
                    Some(n) => n.as_bytes(),
                    None => break,
                }
            };
            sections.push(Section {
                id,
                name,
                offset: start as u64,
                size: (r.pos - start) as u64,
                contents_offset: contents_offset as u64,
                contents_size: size,
                data_offset: data_offset as u64,
            });
        }
        Ok(Self {
            data,
            version,
            sections,
            #[cfg(feature = "std")]
            derived: std::sync::OnceLock::new(),
        })
    }

    /// What `make` derives from the module (its reader's tables, built
    /// once and kept with it), or `None` if something of another type was
    /// kept first.
    #[cfg(feature = "std")]
    pub fn derived<T: core::any::Any + Send + Sync>(&self, make: impl FnOnce() -> T) -> Option<&T> {
        self.derived
            .get_or_init(|| alloc::boxed::Box::new(make()))
            .downcast_ref::<T>()
    }

    /// The module's bytes.
    pub fn data(&self) -> &'d [u8] {
        self.data
    }

    /// Its sections, in order.
    pub fn sections(&self) -> &[Section<'d>] {
        &self.sections
    }

    fn contents(&self, s: &Section<'d>) -> Reader<'d> {
        // Sections come from positions in the data, so these fit.
        let start = usize::try_from(s.contents_offset).unwrap_or(self.data.len());
        let end = usize::try_from(s.contents_offset + s.contents_size).unwrap_or(self.data.len());
        Reader {
            data: &self.data[..end],
            pos: start,
        }
    }

    fn section(&self, id: u8) -> Option<&Section<'d>> {
        self.sections.iter().find(|s| s.id == id)
    }

    /// The custom section named `name`.
    pub fn custom(&self, name: &[u8]) -> Option<&Section<'d>> {
        self.sections
            .iter()
            .find(|s| s.id == SECTION_CUSTOM && s.name == name)
    }

    /// How many of each kind of thing are imported: functions, tables,
    /// memories, globals, tags (the `EXTERNAL_*` kinds, by index; they come
    /// first in their index spaces).
    pub fn imported(&self) -> [u32; 5] {
        let mut n = [0u32; 5];
        let Some(s) = self.section(SECTION_IMPORT) else {
            return n;
        };
        let mut r = self.contents(s);
        let Some(count) = r.u32() else { return n };
        for _ in 0..count {
            let (Some(_), Some(_), Some(kind)) = (r.name(), r.name(), r.u8()) else {
                break;
            };
            let ok = match kind {
                0 => r.u32().is_some(),
                1 => r.u8().is_some() && limits(&mut r),
                2 => limits(&mut r),
                3 => r.u8().is_some() && r.u8().is_some(),
                4 => r.u8().is_some() && r.u32().is_some(),
                _ => false,
            };
            if !ok {
                break;
            }
            n[usize::from(kind)] += 1;
        }
        n
    }

    /// The shared libraries a dynamically linked module (Emscripten's side
    /// module, or a main module that loads them) needs: its `dylink.0`
    /// section's `WASM_DYLINK_NEEDED` subsection.
    pub fn needed(&self) -> Vec<&'d [u8]> {
        /// `WASM_DYLINK_NEEDED`.
        const NEEDED: u8 = 2;
        let mut out = Vec::new();
        let Some(s) = self.custom(b"dylink.0") else {
            return out;
        };
        // (After the section's name.)
        let mut r = self.contents(s);
        r.pos = usize::try_from(s.data_offset).unwrap_or(r.data.len());
        while let (Some(kind), Some(len)) = (r.u8(), r.u32()) {
            let Some(body) = r.bytes(u64::from(len)) else {
                break;
            };
            if kind != NEEDED {
                continue;
            }
            let mut b = Reader { data: body, pos: 0 };
            let Some(n) = b.u32() else { break };
            for _ in 0..n {
                match b.name() {
                    Some(lib) => out.push(lib),
                    None => break,
                }
            }
        }
        out
    }

    /// The export section's entries: name, kind (`EXTERNAL_*`: 0 a
    /// function, 1 a table, 2 a memory, 3 a global, 4 a tag), and index.
    pub fn exports(&self) -> Vec<Export<'d>> {
        let mut out = Vec::new();
        let Some(s) = self.section(SECTION_EXPORT) else {
            return out;
        };
        let mut r = self.contents(s);
        let Some(count) = r.u32() else { return out };
        for _ in 0..count {
            let (Some(name), Some(kind), Some(index)) = (r.name(), r.u8(), r.u32()) else {
                break;
            };
            out.push(Export { name, kind, index });
        }
        out
    }

    /// The functions the element section puts in tables (or declares), by
    /// index: they can be called indirectly. Every encoding of a segment
    /// is read (function indices, or `ref.func` expressions).
    pub fn element_functions(&self) -> Vec<u32> {
        let mut out = Vec::new();
        self.elements(|_, function| out.push(function));
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The first table's functions, as (place in the table, function
    /// index), by place: what a function pointer's value, which is a place
    /// in it, calls. A position-independent module's places are from its
    /// imported `__table_base`, taken as 0.
    pub fn function_table(&self) -> Vec<(u64, u32)> {
        let mut out = Vec::new();
        self.elements(|place, function| out.extend(place.map(|p| (p, function))));
        // (Of two segments that fill a place, the later one's is there.)
        out.reverse();
        out.sort_by_key(|e| e.0);
        out.dedup_by_key(|e| e.0);
        out
    }

    /// Each function the element section holds, and its place in the first
    /// table, if the segment puts it there at a place that is known.
    fn elements(&self, mut each: impl FnMut(Option<u64>, u32)) {
        let Some(s) = self.section(SECTION_ELEMENT) else {
            return;
        };
        let globals = self.imported_globals();
        let mut r = self.contents(s);
        let Some(count) = r.u32() else { return };
        for _ in 0..count {
            let Some(flags) = r.u32() else { break };
            if flags > 7 {
                break;
            }
            // Active segments with a table index (2, 6), or the default
            // table (0, 4), have an offset expression.
            let mut table = 0;
            if flags & 2 != 0 && flags & 1 == 0 {
                match r.u32() {
                    Some(t) => table = t,
                    None => break,
                }
            }
            let mut start = None;
            if flags & 1 == 0 {
                let Some(offset) = offset_expr(&mut r) else {
                    break;
                };
                start = match offset {
                    _ if table != 0 => None,
                    SegmentOffset::I32(v) => Some(u64::from(v.cast_unsigned())),
                    SegmentOffset::I64(v) => Some(v.cast_unsigned()),
                    SegmentOffset::Global(g) if g < globals => Some(0),
                    _ => None,
                };
            }
            // An element kind (1, 2, 3) or reference type (5, 6, 7).
            if flags & 3 != 0 && r.u8().is_none() {
                break;
            }
            let Some(n) = r.u32() else { break };
            let mut ok = true;
            for i in 0..n {
                let place = start.and_then(|s: u64| s.checked_add(u64::from(i)));
                if flags & 4 == 0 {
                    match r.u32() {
                        Some(f) => each(place, f),
                        None => {
                            ok = false;
                            break;
                        }
                    }
                    continue;
                }
                // An expression: `ref.func f` is a function; others not.
                let start = r.pos;
                if r.u8() == Some(0xD2)
                    && let Some(f) = r.u32()
                {
                    each(place, f);
                }
                r.pos = start;
                if !const_expr(&mut r) {
                    ok = false;
                    break;
                }
            }
            if !ok {
                break;
            }
        }
    }

    /// The start function's index, if the module has one.
    pub fn start_function(&self) -> Option<u32> {
        self.contents(self.section(SECTION_START)?).u32()
    }

    /// The data section's segments: each one's offset expression (for an
    /// active segment) and its contents' size.
    pub fn data_segment_details(&self) -> Vec<DataSegment> {
        let mut out = Vec::new();
        let Some(s) = self.section(SECTION_DATA) else {
            return out;
        };
        let mut r = self.contents(s);
        let Some(count) = r.u32() else { return out };
        for _ in 0..count {
            let Some(mode) = r.u32() else { break };
            let offset = match mode {
                0 => offset_expr(&mut r),
                1 => Some(SegmentOffset::Passive),
                2 => r.u32().and_then(|_| offset_expr(&mut r)),
                _ => None,
            };
            let Some(offset) = offset else { break };
            let Some(n) = r.uleb() else { break };
            if r.bytes(n).is_none() {
                break;
            }
            out.push(DataSegment { offset, size: n });
        }
        out
    }

    /// How many functions are imported (they come first in the function
    /// index space).
    pub fn imported_functions(&self) -> u32 {
        self.import_counts()[0]
    }

    /// How many globals are imported (they come first in the global index
    /// space).
    pub fn imported_globals(&self) -> u32 {
        self.import_counts()[3]
    }

    /// How many of each kind (function, table, memory, global, tag) are
    /// imported.
    fn import_counts(&self) -> [u32; 5] {
        let mut n = [0u32; 5];
        let Some(s) = self.section(SECTION_IMPORT) else {
            return n;
        };
        let mut r = self.contents(s);
        let Some(count) = r.u32() else { return n };
        for _ in 0..count {
            let (Some(_), Some(_), Some(kind)) = (r.name(), r.name(), r.u8()) else {
                break;
            };
            let ok = match kind {
                0 => r.u32().is_some(),
                // A table: element type, then limits.
                1 => ref_type(&mut r) && limits(&mut r),
                2 => limits(&mut r),
                // A global: value type and mutability.
                3 => value_type(&mut r).is_some() && r.u8().is_some(),
                // A tag: attribute and type index.
                4 => r.u8().is_some() && r.u32().is_some(),
                _ => false,
            };
            if !ok {
                break;
            }
            n[usize::from(kind)] += 1;
        }
        n
    }

    /// The module's own globals (the global section's), by global index
    /// (imported globals come first): each one's type, mutability, and
    /// initializer.
    pub fn globals(&self) -> Vec<Global> {
        let mut out = Vec::new();
        let Some(s) = self.section(SECTION_GLOBAL) else {
            return out;
        };
        let base = self.imported_globals();
        let mut r = self.contents(s);
        let Some(count) = r.u32() else { return out };
        for i in 0..count {
            let Some(value_type) = value_type(&mut r) else {
                break;
            };
            let Some(mutability) = r.u8() else { break };
            let Some(init) = init_expr(&mut r) else { break };
            out.push(Global {
                index: base.saturating_add(i),
                value_type,
                mutable: mutability & 1 != 0,
                init,
            });
        }
        out
    }

    /// The type section's function types, by type index, each as encoded
    /// (its parameters, then its results): to the first type that is
    /// another kind (a structure, an array, a recursion group), or whose
    /// values this doesn't read.
    pub fn function_types(&self) -> Vec<&'d [u8]> {
        let mut out = Vec::new();
        let Some(s) = self.section(SECTION_TYPE) else {
            return out;
        };
        let mut r = self.contents(s);
        let Some(count) = r.u32() else { return out };
        for _ in 0..count {
            if r.u8() != Some(0x60) {
                break;
            }
            let start = r.pos;
            // (Parameters, then results.)
            for _ in 0..2 {
                let Some(n) = r.u32() else { return out };
                for _ in 0..n {
                    if value_type(&mut r).is_none() {
                        return out;
                    }
                }
            }
            let Some(ty) = r.data.get(start..r.pos) else {
                break;
            };
            out.push(ty);
        }
        out
    }

    /// The function section: the type index of each function the module
    /// defines, in order (the first's index follows the imported ones').
    pub fn function_type_indices(&self) -> Vec<u32> {
        let mut out = Vec::new();
        let Some(s) = self.section(SECTION_FUNCTION) else {
            return out;
        };
        let mut r = self.contents(s);
        let Some(count) = r.u32() else { return out };
        for _ in 0..count {
            let Some(ty) = r.u32() else { break };
            out.push(ty);
        }
        out
    }

    /// The limits of each memory the module defines, in order.
    pub fn memories(&self) -> Vec<Limits> {
        self.limited(SECTION_MEMORY)
    }

    /// The limits of each table the module defines, in order: to the first
    /// whose type this doesn't read.
    pub fn tables(&self) -> Vec<Limits> {
        self.limited(SECTION_TABLE)
    }

    /// The entries of the table or the memory section.
    fn limited(&self, id: u8) -> Vec<Limits> {
        let mut out = Vec::new();
        let Some(s) = self.section(id) else {
            return out;
        };
        let mut r = self.contents(s);
        let Some(count) = r.u32() else { return out };
        for _ in 0..count {
            if id == SECTION_TABLE && !ref_type(&mut r) {
                break;
            }
            let Some(flags) = r.u8() else { break };
            let Some(minimum) = r.uleb() else { break };
            let maximum = if flags & 1 != 0 {
                let Some(most) = r.uleb() else { break };
                Some(most)
            } else {
                None
            };
            out.push(Limits {
                flags,
                minimum,
                maximum,
            });
        }
        out
    }

    /// The code section's entries (function bodies, size field included),
    /// indexed by function index (imports come first).
    pub fn functions(&self) -> Vec<Piece> {
        let mut out = Vec::new();
        let Some(s) = self.section(SECTION_CODE) else {
            return out;
        };
        let base = self.imported_functions();
        let mut r = self.contents(s);
        let Some(count) = r.u32() else { return out };
        for i in 0..count {
            let start = r.pos;
            let Some(size) = r.uleb() else { break };
            if r.bytes(size).is_none() {
                break;
            }
            out.push(Piece {
                index: base.saturating_add(i),
                offset: start as u64,
                size: (r.pos - start) as u64,
            });
        }
        out
    }

    /// A code section entry's body (after its size field), and where it
    /// starts in the module.
    pub fn body(&self, function: &Piece) -> Option<(u64, &'d [u8])> {
        let start = usize::try_from(function.offset).ok()?;
        let end = start.checked_add(usize::try_from(function.size).ok()?)?;
        let mut r = Reader {
            data: self.data.get(..end)?,
            pos: start,
        };
        let size = r.uleb()?;
        let at = r.pos;
        Some((at as u64, r.bytes(size)?))
    }

    /// The data section's segments (header and bytes).
    pub fn data_segments(&self) -> Vec<Piece> {
        let mut out = Vec::new();
        let Some(s) = self.section(SECTION_DATA) else {
            return out;
        };
        let mut r = self.contents(s);
        let Some(count) = r.u32() else { return out };
        for index in 0..count {
            let start = r.pos;
            let Some(mode) = r.u32() else { break };
            let ok = match mode {
                0 => const_expr(&mut r),
                1 => true,
                2 => r.u32().is_some() && const_expr(&mut r),
                _ => false,
            };
            if !ok {
                break;
            }
            let Some(n) = r.uleb() else { break };
            if r.bytes(n).is_none() {
                break;
            }
            out.push(Piece {
                index,
                offset: start as u64,
                size: (r.pos - start) as u64,
            });
        }
        out
    }

    /// The names of subsection `kind` of the `name` section
    /// ([`NAME_FUNCTION`], [`NAME_DATA_SEGMENT`]).
    pub fn names(&self, kind: u8) -> Vec<Name<'d>> {
        let mut out = Vec::new();
        let Some(s) = self.custom(b"name") else {
            return out;
        };
        let mut r = self.contents(s);
        if r.name().is_none() {
            return out;
        }
        while r.pos < r.data.len() {
            let (Some(k), Some(size)) = (r.u8(), r.uleb()) else {
                break;
            };
            let start = r.pos;
            let Some(sub) = r.bytes(size) else { break };
            if k != kind {
                continue;
            }
            let mut sr = Reader {
                data: &r.data[..start + sub.len()],
                pos: start,
            };
            let Some(count) = sr.u32() else { break };
            for _ in 0..count {
                let at = sr.pos;
                let (Some(index), Some(name)) = (sr.u32(), sr.name()) else {
                    break;
                };
                out.push(Name {
                    index,
                    name,
                    offset: at as u64,
                    size: (sr.pos - at) as u64,
                });
            }
        }
        out
    }

    /// The `sourceMappingURL` custom section's URL.
    pub fn source_mapping_url(&self) -> Option<&'d [u8]> {
        let s = self.custom(b"sourceMappingURL")?;
        let mut r = self.contents(s);
        r.name()?;
        r.name()
    }

    /// The `build_id` custom section's ID (the tool conventions' build ID,
    /// as ELF's `NT_GNU_BUILD_ID`).
    pub fn build_id(&self) -> Option<&'d [u8]> {
        let s = self.custom(b"build_id")?;
        let mut r = self.contents(s);
        r.name()?;
        r.name()
    }

    /// The `external_debug_info` custom section's path: where this
    /// module's DWARF is, when it isn't in the module.
    pub fn external_debug_info(&self) -> Option<&'d [u8]> {
        let s = self.custom(b"external_debug_info")?;
        let mut r = self.contents(s);
        r.name()?;
        r.name()
    }

    /// Whether this is a relocatable object (it has a `linking` section).
    pub fn is_object(&self) -> bool {
        self.custom(b"linking").is_some()
    }

    /// Whether its memory (defined or imported) is a 64-bit one
    /// (memory64).
    pub fn is_memory64(&self) -> bool {
        const MEMORY64: u8 = 0x04;
        if let Some(s) = self.section(SECTION_MEMORY) {
            let mut r = self.contents(s);
            if r.u32().is_some_and(|n| n > 0) {
                return r.u8().is_some_and(|f| f & MEMORY64 != 0);
            }
        }
        let Some(s) = self.section(SECTION_IMPORT) else {
            return false;
        };
        let mut r = self.contents(s);
        let Some(count) = r.u32() else { return false };
        for _ in 0..count {
            let (Some(_), Some(_), Some(kind)) = (r.name(), r.name(), r.u8()) else {
                return false;
            };
            let ok = match kind {
                0 => r.u32().is_some(),
                1 => r.u8().is_some() && limits(&mut r),
                2 => return r.u8().is_some_and(|f| f & MEMORY64 != 0),
                3 => r.u8().is_some() && r.u8().is_some(),
                4 => r.u8().is_some() && r.u32().is_some(),
                _ => false,
            };
            if !ok {
                return false;
            }
        }
        false
    }
}

/// Skips resizable limits.
fn limits(r: &mut Reader<'_>) -> bool {
    let Some(flags) = r.u8() else { return false };
    if r.uleb().is_none() {
        return false;
    }
    if flags & 1 != 0 && r.uleb().is_none() {
        return false;
    }
    true
}

/// An active segment's offset expression, if it is one constant or one
/// global (else [`SegmentOffset::Other`]).
fn offset_expr(r: &mut Reader<'_>) -> Option<SegmentOffset> {
    let start = r.pos;
    let first = r.u8()?;
    let value = match first {
        0x41 | 0x42 => Some(sleb(r)?),
        0x23 => Some(i64::from(r.u32()?)),
        _ => None,
    };
    let simple = value.is_some() && r.data.get(r.pos) == Some(&0x0B);
    if simple {
        r.pos += 1;
        let v = value.unwrap_or(0);
        return Some(match first {
            0x41 => SegmentOffset::I32(i32::try_from(v).ok()?),
            0x42 => SegmentOffset::I64(v),
            _ => SegmentOffset::Global(u32::try_from(v).ok()?),
        });
    }
    r.pos = start;
    const_expr(r).then_some(SegmentOffset::Other)
}

/// A value type: its first byte (a reference type's heap type, which
/// follows `0x63` or `0x64`, read past).
fn value_type(r: &mut Reader<'_>) -> Option<u8> {
    let t = r.u8()?;
    if t == 0x63 || t == 0x64 {
        sleb(r)?;
    }
    Some(t)
}

/// A reference type (a table's element type).
fn ref_type(r: &mut Reader<'_>) -> bool {
    value_type(r).is_some()
}

/// A global's initializer, read to its `end`.
fn init_expr(r: &mut Reader<'_>) -> Option<Init> {
    let start = r.pos;
    let first = r.u8()?;
    let value = match first {
        0x41 | 0x42 => Some(sleb(r)?),
        0x23 => Some(i64::from(r.u32()?)),
        _ => None,
    };
    if let Some(v) = value
        && r.data.get(r.pos) == Some(&0x0B)
    {
        r.pos += 1;
        return Some(match first {
            0x41 => Init::I32(i32::try_from(v).ok()?),
            0x42 => Init::I64(v),
            _ => Init::Global(u32::try_from(v).ok()?),
        });
    }
    r.pos = start;
    const_expr(r).then_some(Init::Other)
}

/// A signed LEB128 (at most ten bytes).
fn sleb(r: &mut Reader<'_>) -> Option<i64> {
    leb128::read_signed_bounded(r.data, &mut r.pos, leb128::MAX_LEN_64).ok()
}

/// Skips a constant expression (up to and including its `end`).
fn const_expr(r: &mut Reader<'_>) -> bool {
    loop {
        let Some(op) = r.u8() else { return false };
        let ok = match op {
            0x0B => return true,
            // global.get, i32.const, i64.const, ref.func
            0x23 | 0x41 | 0x42 | 0xD2 => r.uleb().is_some(),
            0x43 => r.bytes(4).is_some(),
            0x44 => r.bytes(8).is_some(),
            // ref.null t (a heap type: a byte, or a type index)
            0xD0 => sleb(r).is_some(),
            // v128.const (SIMD's prefix, then sixteen bytes)
            0xFD => r.uleb() == Some(12) && r.bytes(16).is_some(),
            // extended-const arithmetic
            0x6A | 0x6B | 0x6C | 0x7C | 0x7D | 0x7E => true,
            _ => false,
        };
        if !ok {
            return false;
        }
    }
}

#[cfg(test)]
mod tests;
