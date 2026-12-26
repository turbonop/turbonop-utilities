//! What code is at an address: its function, the functions inlined there,
//! and the source line of each ([`Locator`]).
//!
//! A lookup reads only what holds the address: a PDB's module (found by the
//! section contributions), or a DWARF compile unit (found by its ranges).
//! What it reads of each is kept for the next lookup, so many addresses in
//! one module or unit cost about one read of it.

use crate::native_aot_backend::NativeAotInfo;
use crate::static_library_backend::LibraryLocator;
use crate::{DebugInfo, bitcode_backend, bytecode_backend, clr_backend, dwarf_backend, pdb_locate};

/// One function the code at an address is part of: the function itself,
/// or a copy of a function inlined there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    /// Its qualified name (`ns::Class::function`), or, for a frame from a
    /// public symbol only, its name as linked (see `decorated`). Empty if
    /// unknown.
    pub function: String,
    /// Whether `function` is a linker (decorated, mangled) name.
    pub decorated: bool,
    /// The address its code starts at: for the outermost frame (the
    /// function, not an inlined copy), its first address.
    pub start: Option<u64>,
    /// The source file of the address's code in this frame: where it is,
    /// for the innermost frame; where the call inlined into it is, for the
    /// others.
    pub file: Option<String>,
    /// The line in `file` (0: unknown).
    pub line: u32,
    /// Whether this is an inlined copy of a function.
    pub inlined: bool,
}

/// Finds the frames at addresses, keeping what it reads (see the module's
/// documentation).
pub struct Locator<'a, 'data> {
    inner: Inner<'a, 'data>,
}

enum Inner<'a, 'data> {
    Pdb(Box<pdb_locate::PdbLocator<'a, 'data>>),
    Dwarf(dwarf_backend::frames::DwarfLocator<'a, 'data>),
    Clr(&'a clr_backend::ClrInfo<'data>),
    Bytecode(&'a bytecode_backend::BytecodeInfo<'data>),
    Bitcode(&'a bitcode_backend::BitcodeInfo<'data>),
    StaticLibrary(LibraryLocator<'a, 'data>),
    NativeAot(&'a NativeAotInfo<'data>, Box<Locator<'a, 'data>>),
}

impl<'a, 'data> Locator<'a, 'data> {
    pub(crate) fn new(debug: &'a DebugInfo<'data>) -> Self {
        let inner = match debug {
            DebugInfo::Pdb(p) => Inner::Pdb(Box::new(pdb_locate::PdbLocator::new(p))),
            DebugInfo::Dwarf(d) => Inner::Dwarf(dwarf_backend::frames::DwarfLocator::new(d)),
            DebugInfo::Clr(c) => Inner::Clr(c),
            DebugInfo::Bytecode(b) => Inner::Bytecode(b),
            DebugInfo::Bitcode(b) => Inner::Bitcode(b),
            DebugInfo::StaticLibrary(l) => Inner::StaticLibrary(LibraryLocator::new(l)),
            DebugInfo::NativeAot(n) => Inner::NativeAot(n, Box::new(Self::new(n.debug()))),
        };
        Self { inner }
    }

    /// The frames of the code at `addr` (in the debug information's
    /// addresses: see the crate's documentation), innermost first: the
    /// functions inlined there, deepest first, then the function. Empty if
    /// no function or symbol is there.
    pub fn frames(&mut self, addr: u64) -> Vec<Frame> {
        match &mut self.inner {
            Inner::Pdb(p) => p.frames(addr),
            Inner::Dwarf(d) => d.frames(addr),
            Inner::Clr(c) => c.frames(addr),
            Inner::Bytecode(b) => b.frames(addr),
            Inner::Bitcode(b) => b.frames(addr),
            Inner::StaticLibrary(l) => l.frames(addr),
            Inner::NativeAot(n, own) => n.named(addr, own.frames(addr)),
        }
    }

    /// The file and line of the code at `addr`, if it has one: also where
    /// no function is known to be. (Clang's line tables only, and an
    /// assembler's, say where code is from but not what function it is.)
    pub fn line(&mut self, addr: u64) -> Option<(String, u32)> {
        match &mut self.inner {
            Inner::Dwarf(d) => d.line(addr),
            Inner::NativeAot(_, own) => own.line(addr),
            _ => {
                let frame = self.frames(addr).into_iter().next()?;
                Some((frame.file?, frame.line)).filter(|l| l.1 > 0)
            }
        }
    }

    /// Where the function whose code is at `[start, end)` starts in the
    /// source: the file and line its first code with a line has in it (not
    /// in what is inlined there), or, if none has one, the file its unit
    /// says, and line 0.
    pub fn function_line(&mut self, start: u64, end: u64) -> Option<(String, u32)> {
        let own = |frames: Vec<Frame>| {
            let outer = frames.into_iter().next_back()?;
            Some((outer.file?, outer.line))
        };
        let first = own(self.frames(start));
        if first.as_ref().is_some_and(|f| f.1 > 0) {
            return first;
        }
        let at = match &mut self.inner {
            Inner::Dwarf(d) => d.first_line(start, end),
            _ => None,
        };
        let Some((addr, file, line)) = at else {
            return first;
        };
        own(self.frames(addr))
            .filter(|f| f.1 > 0)
            .or(file.map(|f| (f, line)))
            .or(first)
    }
}

/// How many inline frames an address has at most: deeper chains (a
/// hostile file's) are cut to their innermost.
pub(crate) const MAX_FRAMES: usize = 256;
