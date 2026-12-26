//! CodeView symbol records.

use turbonop_core::{Reader, Result};

use crate::types::{Numeric, TypeIndex, read_numeric};

/// `COMPILESYM3`'s flags: the language (`iLanguage`) is the low 8 bits.
pub const COMPILE3_LANGUAGE_MASK: u32 = 0xFF;
/// Its flag of an export object (`fExp`).
pub const COMPILE3_EXPORT_OBJECT: u32 = 1 << 19;

/// `DEFRANGESYMSUBFIELDREGISTER`'s `offParent`: the low
/// `CV_OFFSET_PARENT_LENGTH_LIMIT` bits of its 32-bit field.
pub const CV_OFFSET_PARENT_LENGTH_LIMIT: u32 = 12;
/// The mask of `offParent`.
pub const OFFSET_PARENT_MASK: u32 = (1 << CV_OFFSET_PARENT_LENGTH_LIMIT) - 1;

/// What a compiler record (`S_COMPILE2`, `S_COMPILE3`) says the code is for
/// (`CV_CFL_*`): the CPUs a linker names.
pub mod cpu {
    /// The 80386, which every 32-bit x86 image is for.
    pub const I80386: u16 = 0x03;
    /// x64.
    pub const X64: u16 = 0xD0;
    /// 32-bit ARM, as Windows has it.
    pub const ARM_NT: u16 = 0xF4;
    /// ARM64.
    pub const ARM64: u16 = 0xF6;
    /// ARM64EC (and the native half of an ARM64X image).
    pub const ARM64EC: u16 = 0xF8;
}

/// `S_EXPORT`'s flags (`EXPORTSYM`'s bit fields).
pub mod export_flags {
    /// `CONSTANT` (`fConstant`).
    pub const CONSTANT: u16 = 0x01;
    /// `DATA` (`fData`).
    pub const DATA: u16 = 0x02;
    /// `PRIVATE` (`fPrivate`).
    pub const PRIVATE: u16 = 0x04;
    /// `NONAME` (`fNoName`).
    pub const NO_NAME: u16 = 0x08;
    /// An ordinal was given (`fOrdinal`).
    pub const ORDINAL: u16 = 0x10;
    /// A forwarder (`fForwarder`).
    pub const FORWARDER: u16 = 0x20;
}

/// The language a compiler record gives a linker's own module
/// (`CV_CFL_LINK`).
pub const LANGUAGE_LINK: u32 = 7;

#[allow(missing_docs)]
pub mod kind;

/// A symbol record: kind, the bytes after the kind, and its offset in its
/// stream (which other records use to refer to it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SymbolRecord<'a> {
    /// Where the record (its length) starts in its stream.
    pub offset: u32,
    /// Its kind (`S_*`).
    pub kind: u16,
    /// Its body: the bytes after its kind.
    pub data: &'a [u8],
}

/// Iterates over a buffer of symbol records starting at `base`.
pub struct SymbolIter<'a> {
    r: Reader<'a>,
    base: u32,
}

impl<'a> SymbolIter<'a> {
    /// The records of `data`, which starts at `base` in its stream.
    pub fn new(data: &'a [u8], base: u32) -> Self {
        Self {
            r: Reader::new(data),
            base,
        }
    }
}

impl<'a> Iterator for SymbolIter<'a> {
    type Item = SymbolRecord<'a>;

    fn next(&mut self) -> Option<SymbolRecord<'a>> {
        let rest = self.r.remaining();
        if rest.len() < 4 {
            return None;
        }
        // (Offsets past 2^32 wrap, as a 32-bit stream offset does.)
        let offset = self.base.wrapping_add(self.r.position() as u32);
        let len = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
        let Some(body) = rest.get(2..2 + len).filter(|_| len >= 2) else {
            // (Left past the length, as reading it would.)
            self.r.skip(2).ok()?;
            return None;
        };
        self.r.skip(2 + len).ok()?;
        Some(SymbolRecord {
            offset,
            kind: u16::from_le_bytes([body[0], body[1]]),
            data: &body[2..],
        })
    }
}

/// A decoded symbol. Variants hold borrowed names.
#[derive(Clone, Copy, Debug)]
pub enum Symbol<'a> {
    /// S_PUB32: a public symbol.
    Public {
        flags: u32,
        offset: u32,
        segment: u16,
        name: &'a [u8],
    },
    /// S_GPROC32, S_LPROC32, their `_ID` and `_DPC` forms: a function.
    Procedure {
        global: bool,
        id: bool,
        parent: u32,
        end: u32,
        next: u32,
        len: u32,
        debug_start: u32,
        debug_end: u32,
        ty: TypeIndex,
        offset: u32,
        segment: u16,
        flags: u8,
        name: &'a [u8],
    },
    /// S_GMANPROC, S_LMANPROC: a .NET method.
    ManagedProcedure {
        global: bool,
        parent: u32,
        end: u32,
        next: u32,
        len: u32,
        debug_start: u32,
        debug_end: u32,
        /// Its row in the assembly's metadata (a MethodDef token).
        token: u32,
        /// Its first instruction's offset: C++/CLI's, in the image's
        /// section `segment`; other compilers', the PDB's own.
        offset: u32,
        segment: u16,
        flags: u8,
        return_register: u16,
        name: &'a [u8],
    },
    /// S_MANSLOT: a .NET method's local, or parameter (`flags` & 1).
    ManagedSlot {
        slot: u32,
        /// Its type's signature in the assembly's metadata, if it is given
        /// (a StandAloneSig token).
        token: u32,
        offset: u32,
        segment: u16,
        flags: u16,
        name: &'a [u8],
    },
    /// S_GDATA32, S_LDATA32, S_GTHREAD32, S_LTHREAD32: a global or static
    /// variable, or a thread-local one.
    Data {
        global: bool,
        thread: bool,
        ty: TypeIndex,
        offset: u32,
        segment: u16,
        name: &'a [u8],
    },
    /// S_UDT: a type's name.
    Udt { ty: TypeIndex, name: &'a [u8] },
    /// S_CONSTANT: a named constant.
    Constant {
        ty: TypeIndex,
        value: Numeric,
        name: &'a [u8],
    },
    /// S_PROCREF, S_LPROCREF, S_DATAREF: a reference to a symbol in a module.
    Reference {
        kind: u16,
        sum_name: u32,
        symbol_offset: u32,
        module: u16,
        name: &'a [u8],
    },
    /// S_REGREL32: a variable at an offset from a register.
    RegisterRelative {
        offset: i32,
        ty: TypeIndex,
        register: u16,
        name: &'a [u8],
    },
    /// S_BPREL32: a variable at an offset from the frame pointer.
    BpRelative {
        offset: i32,
        ty: TypeIndex,
        name: &'a [u8],
    },
    /// S_REGISTER: a variable in a register.
    Register {
        ty: TypeIndex,
        register: u16,
        name: &'a [u8],
    },
    /// S_LOCAL: a variable whose places the S_DEFRANGE records after it give.
    Local {
        ty: TypeIndex,
        flags: u16,
        name: &'a [u8],
    },
    /// S_BLOCK32: a lexical block.
    Block {
        parent: u32,
        end: u32,
        len: u32,
        offset: u32,
        segment: u16,
        name: &'a [u8],
    },
    /// S_LABEL32: a code label.
    Label {
        offset: u32,
        segment: u16,
        flags: u8,
        name: &'a [u8],
    },
    /// S_THUNK32: a thunk.
    Thunk {
        parent: u32,
        end: u32,
        next: u32,
        offset: u32,
        segment: u16,
        len: u16,
        ordinal: u8,
        name: &'a [u8],
    },
    /// S_OBJNAME: the object's path and signature.
    ObjName { signature: u32, name: &'a [u8] },
    /// S_COMPILE3: the compiler, its versions, and what the code is for.
    Compile3 {
        flags: u32,
        machine: u16,
        frontend: [u16; 4],
        backend: [u16; 4],
        version: &'a [u8],
    },
    /// S_FRAMEPROC: a function's frame.
    FrameProc {
        frame_size: u32,
        pad_size: u32,
        pad_offset: u32,
        callee_saved_size: u32,
        eh_offset: u32,
        eh_section: u16,
        flags: u32,
    },
    /// S_SECTION: an image's section.
    Section {
        section: u16,
        alignment: u8,
        rva: u32,
        size: u32,
        characteristics: u32,
        name: &'a [u8],
    },
    /// S_COFFGROUP: a COFF group (`.text$mn`, ...) of an image's section.
    CoffGroup {
        size: u32,
        characteristics: u32,
        offset: u32,
        segment: u16,
        name: &'a [u8],
    },
    /// S_BUILDINFO: the module's build information (an `LF_BUILDINFO`).
    BuildInfo { id: TypeIndex },
    /// S_SEPCODE: a block of a function's code separated from its body
    /// (by PGO, into a cold region, say).
    SeparatedCode {
        parent: u32,
        end: u32,
        len: u32,
        flags: u32,
        offset: u32,
        parent_offset: u32,
        segment: u16,
        parent_segment: u16,
    },
    /// S_ANNOTATION: strings the code attached to an address (the
    /// `__annotation` intrinsic).
    Annotation {
        offset: u32,
        segment: u16,
        /// The strings, as stored (up to the record's end).
        strings: &'a [u8],
        count: u16,
    },
    /// S_INLINESITE, S_INLINESITE2: an inlined call.
    InlineSite {
        parent: u32,
        end: u32,
        inlinee: TypeIndex,
        annotations: &'a [u8],
    },
    /// S_DEFRANGE_*: where a preceding S_LOCAL lives over a range of code.
    DefRange { kind: u16, data: &'a [u8] },
    /// S_END, S_PROC_ID_END, S_INLINESITE_END: the end of a scope.
    End { kind: u16 },
    /// S_POGODATA (`POGOINFO`): what PGO's training counted of the
    /// function it is in.
    PogoData {
        /// How many times the function was called.
        invocations: u32,
        /// How many of its instructions ran, in all.
        dynamic_instructions: u64,
        /// How many instructions it has.
        instructions: u32,
        /// How many of them ran at all (were "live").
        live_instructions: u32,
    },
    /// Any other kind: its body, undecoded.
    Other { kind: u16, data: &'a [u8] },
}

impl<'a> SymbolRecord<'a> {
    /// Decodes the record into a typed view.
    pub fn parse(&self) -> Result<Symbol<'a>> {
        use kind::*;
        let mut r = Reader::new(self.data);
        let r = &mut r;
        let ty = |r: &mut Reader<'a>| r.u32_le().map(TypeIndex);
        Ok(match self.kind {
            S_PUB32 => Symbol::Public {
                flags: r.u32_le()?,
                offset: r.u32_le()?,
                segment: r.u16_le()?,
                name: r.cstr()?,
            },
            S_GPROC32 | S_LPROC32 | S_GPROC32_ID | S_LPROC32_ID | S_LPROC32_DPC
            | S_LPROC32_DPC_ID => Symbol::Procedure {
                global: matches!(self.kind, S_GPROC32 | S_GPROC32_ID),
                id: matches!(self.kind, S_GPROC32_ID | S_LPROC32_ID | S_LPROC32_DPC_ID),
                parent: r.u32_le()?,
                end: r.u32_le()?,
                next: r.u32_le()?,
                len: r.u32_le()?,
                debug_start: r.u32_le()?,
                debug_end: r.u32_le()?,
                ty: ty(r)?,
                offset: r.u32_le()?,
                segment: r.u16_le()?,
                flags: r.u8()?,
                name: r.cstr()?,
            },
            S_GDATA32 | S_LDATA32 | S_GTHREAD32 | S_LTHREAD32 => Symbol::Data {
                global: matches!(self.kind, S_GDATA32 | S_GTHREAD32),
                thread: matches!(self.kind, S_GTHREAD32 | S_LTHREAD32),
                ty: ty(r)?,
                offset: r.u32_le()?,
                segment: r.u16_le()?,
                name: r.cstr()?,
            },
            S_UDT => Symbol::Udt {
                ty: ty(r)?,
                name: r.cstr()?,
            },
            S_CONSTANT => Symbol::Constant {
                ty: ty(r)?,
                value: read_numeric(r)?,
                name: r.cstr()?,
            },
            S_PROCREF | S_LPROCREF | S_DATAREF => Symbol::Reference {
                kind: self.kind,
                sum_name: r.u32_le()?,
                symbol_offset: r.u32_le()?,
                module: r.u16_le()?,
                name: r.cstr()?,
            },
            S_REGREL32 => Symbol::RegisterRelative {
                offset: r.u32_le()? as i32,
                ty: ty(r)?,
                register: r.u16_le()?,
                name: r.cstr()?,
            },
            S_BPREL32 => Symbol::BpRelative {
                offset: r.u32_le()? as i32,
                ty: ty(r)?,
                name: r.cstr()?,
            },
            S_REGISTER => Symbol::Register {
                ty: ty(r)?,
                register: r.u16_le()?,
                name: r.cstr()?,
            },
            S_LOCAL => Symbol::Local {
                ty: ty(r)?,
                flags: r.u16_le()?,
                name: r.cstr()?,
            },
            S_GMANPROC | S_LMANPROC => Symbol::ManagedProcedure {
                global: self.kind == S_GMANPROC,
                parent: r.u32_le()?,
                end: r.u32_le()?,
                next: r.u32_le()?,
                len: r.u32_le()?,
                debug_start: r.u32_le()?,
                debug_end: r.u32_le()?,
                token: r.u32_le()?,
                offset: r.u32_le()?,
                segment: r.u16_le()?,
                flags: r.u8()?,
                return_register: r.u16_le()?,
                name: r.cstr()?,
            },
            S_MANSLOT => Symbol::ManagedSlot {
                slot: r.u32_le()?,
                token: r.u32_le()?,
                offset: r.u32_le()?,
                segment: r.u16_le()?,
                flags: r.u16_le()?,
                name: r.cstr()?,
            },
            S_BLOCK32 => Symbol::Block {
                parent: r.u32_le()?,
                end: r.u32_le()?,
                len: r.u32_le()?,
                offset: r.u32_le()?,
                segment: r.u16_le()?,
                name: r.cstr()?,
            },
            S_LABEL32 => Symbol::Label {
                offset: r.u32_le()?,
                segment: r.u16_le()?,
                flags: r.u8()?,
                name: r.cstr()?,
            },
            S_THUNK32 => Symbol::Thunk {
                parent: r.u32_le()?,
                end: r.u32_le()?,
                next: r.u32_le()?,
                offset: r.u32_le()?,
                segment: r.u16_le()?,
                len: r.u16_le()?,
                ordinal: r.u8()?,
                name: r.cstr()?,
            },
            S_OBJNAME => Symbol::ObjName {
                signature: r.u32_le()?,
                name: r.cstr()?,
            },
            S_COMPILE3 => Symbol::Compile3 {
                flags: r.u32_le()?,
                machine: r.u16_le()?,
                frontend: [r.u16_le()?, r.u16_le()?, r.u16_le()?, r.u16_le()?],
                backend: [r.u16_le()?, r.u16_le()?, r.u16_le()?, r.u16_le()?],
                version: r.cstr()?,
            },
            S_FRAMEPROC => Symbol::FrameProc {
                frame_size: r.u32_le()?,
                pad_size: r.u32_le()?,
                pad_offset: r.u32_le()?,
                callee_saved_size: r.u32_le()?,
                eh_offset: r.u32_le()?,
                eh_section: r.u16_le()?,
                flags: r.u32_le()?,
            },
            S_SECTION => Symbol::Section {
                section: r.u16_le()?,
                alignment: r.u8()?,
                rva: {
                    r.u8()?;
                    r.u32_le()?
                },
                size: r.u32_le()?,
                characteristics: r.u32_le()?,
                name: r.cstr()?,
            },
            S_COFFGROUP => Symbol::CoffGroup {
                size: r.u32_le()?,
                characteristics: r.u32_le()?,
                offset: r.u32_le()?,
                segment: r.u16_le()?,
                name: r.cstr()?,
            },
            S_BUILDINFO => Symbol::BuildInfo { id: ty(r)? },
            S_SEPCODE => Symbol::SeparatedCode {
                parent: r.u32_le()?,
                end: r.u32_le()?,
                len: r.u32_le()?,
                flags: r.u32_le()?,
                offset: r.u32_le()?,
                parent_offset: r.u32_le()?,
                segment: r.u16_le()?,
                parent_segment: r.u16_le()?,
            },
            S_ANNOTATION => {
                let offset = r.u32_le()?;
                let segment = r.u16_le()?;
                let count = r.u16_le()?;
                Symbol::Annotation {
                    offset,
                    segment,
                    strings: r.remaining(),
                    count,
                }
            }
            S_INLINESITE => Symbol::InlineSite {
                parent: r.u32_le()?,
                end: r.u32_le()?,
                inlinee: ty(r)?,
                annotations: r.remaining(),
            },
            // S_INLINESITE2 adds the number of invocations.
            S_INLINESITE2 => {
                let parent = r.u32_le()?;
                let end = r.u32_le()?;
                let inlinee = ty(r)?;
                let _invocations = r.u32_le()?;
                Symbol::InlineSite {
                    parent,
                    end,
                    inlinee,
                    annotations: r.remaining(),
                }
            }
            S_DEFRANGE..=S_DEFRANGE_REGISTER_REL => Symbol::DefRange {
                kind: self.kind,
                data: self.data,
            },
            S_END | S_PROC_ID_END | S_INLINESITE_END => Symbol::End { kind: self.kind },
            S_POGODATA => Symbol::PogoData {
                invocations: r.u32_le()?,
                dynamic_instructions: r.u64_le()?,
                instructions: r.u32_le()?,
                live_instructions: r.u32_le()?,
            },
            _ => Symbol::Other {
                kind: self.kind,
                data: self.data,
            },
        })
    }

    /// The symbol's name, if it has one.
    pub fn name(&self) -> Option<&'a [u8]> {
        Some(match self.parse().ok()? {
            Symbol::Public { name, .. }
            | Symbol::Procedure { name, .. }
            | Symbol::ManagedProcedure { name, .. }
            | Symbol::ManagedSlot { name, .. }
            | Symbol::Data { name, .. }
            | Symbol::Udt { name, .. }
            | Symbol::Constant { name, .. }
            | Symbol::Reference { name, .. }
            | Symbol::RegisterRelative { name, .. }
            | Symbol::BpRelative { name, .. }
            | Symbol::Register { name, .. }
            | Symbol::Local { name, .. }
            | Symbol::Block { name, .. }
            | Symbol::Label { name, .. }
            | Symbol::Thunk { name, .. }
            | Symbol::ObjName { name, .. }
            | Symbol::Section { name, .. }
            | Symbol::CoffGroup { name, .. } => name,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record of `kind` with `body`, as it appears in a symbol stream.
    fn record(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u16::try_from(body.len() + 2).unwrap().to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn inline_sites_and_dpc_procedures() {
        let mut body = Vec::new();
        for v in [0x10u32, 0x60, 0x1234] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        let annotations = [0x0Bu8, 0x02, 0x00, 0x00];
        let mut one = body.clone();
        one.extend_from_slice(&annotations);
        let mut two = body.clone();
        two.extend_from_slice(&5u32.to_le_bytes()); // invocations
        two.extend_from_slice(&annotations);
        for (k, b) in [(kind::S_INLINESITE, one), (kind::S_INLINESITE2, two)] {
            let data = record(k, &b);
            let rec = SymbolIter::new(&data, 0).next().unwrap();
            assert!(kind::opens_scope(rec.kind), "{}", kind::name(rec.kind));
            match rec.parse().unwrap() {
                Symbol::InlineSite {
                    parent,
                    end,
                    inlinee,
                    annotations: a,
                } => {
                    assert_eq!((parent, end, inlinee), (0x10, 0x60, TypeIndex(0x1234)));
                    assert_eq!(a, annotations);
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(kind::name(kind::S_INLINESITE2), "S_INLINESITE2");
        // A DPC procedure has a procedure's layout, and is local.
        let mut body = Vec::new();
        for v in [0u32, 0, 0, 0x20, 0, 0, 0x1001, 0x40] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        body.extend_from_slice(&1u16.to_le_bytes());
        body.push(0);
        body.extend_from_slice(b"dpc");
        body.push(0);
        for k in [kind::S_LPROC32_DPC, kind::S_LPROC32_DPC_ID] {
            let data = record(k, &body);
            let rec = SymbolIter::new(&data, 0).next().unwrap();
            assert!(kind::opens_scope(rec.kind));
            match rec.parse().unwrap() {
                Symbol::Procedure {
                    global,
                    len,
                    name,
                    id,
                    ..
                } => {
                    assert!(!global);
                    assert_eq!(id, k == kind::S_LPROC32_DPC_ID);
                    assert_eq!((len, name), (0x20, &b"dpc"[..]));
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// The records of .NET code: a method's, by its token, and its local's.
    #[test]
    fn managed_procedures_and_slots() {
        let mut body = Vec::new();
        for v in [0u32, 0x60, 0, 0x42, 1, 0x40, 0x0600_003C, 0x14AC] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        body.extend_from_slice(&[1, 0, 8, 2, 0]);
        body.extend_from_slice(b"main\0");
        let data = record(kind::S_GMANPROC, &body);
        let rec = SymbolIter::new(&data, 0).next().unwrap();
        assert!(kind::opens_scope(rec.kind));
        assert!(matches!(
            rec.parse().unwrap(),
            Symbol::ManagedProcedure {
                global: true,
                parent: 0,
                end: 0x60,
                next: 0,
                len: 0x42,
                debug_start: 1,
                debug_end: 0x40,
                token: 0x0600_003C,
                offset: 0x14AC,
                segment: 1,
                flags: 8,
                return_register: 2,
                name: b"main",
            }
        ));
        assert_eq!(rec.name(), Some(&b"main"[..]));
        let mut body = Vec::new();
        for v in [3u32, 0x1100_0013, 0] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        body.extend_from_slice(&[0, 0, 1, 0]);
        body.extend_from_slice(b"text\0");
        let data = record(kind::S_MANSLOT, &body);
        let rec = SymbolIter::new(&data, 0).next().unwrap();
        assert!(matches!(
            rec.parse().unwrap(),
            Symbol::ManagedSlot {
                slot: 3,
                token: 0x1100_0013,
                offset: 0,
                segment: 0,
                flags: 1,
                name: b"text",
            }
        ));
        // (Cut short: refused.)
        for len in 6..data.len() - 1 {
            let mut cut = data[..len].to_vec();
            let size = u16::try_from(len - 2).unwrap();
            cut[..2].copy_from_slice(&size.to_le_bytes());
            let rec = SymbolIter::new(&cut, 0).next().unwrap();
            assert!(rec.parse().is_err(), "{len}");
        }
    }

    /// Records whose offsets, from a base near 2^32, pass it: read, not
    /// overflowing.
    #[test]
    fn offsets_past_the_address_space() {
        let mut data = record(kind::S_END, &[]);
        data.extend(record(kind::S_END, &[]));
        let offsets: Vec<u32> = SymbolIter::new(&data, u32::MAX - 1)
            .map(|r| r.offset)
            .collect();
        assert_eq!(offsets, [u32::MAX - 1, 2]);
    }

    #[test]
    fn pogo_data() {
        let mut body = Vec::new();
        body.extend_from_slice(&7u32.to_le_bytes());
        body.extend_from_slice(&0x1_0000_0002u64.to_le_bytes());
        body.extend_from_slice(&40u32.to_le_bytes());
        body.extend_from_slice(&31u32.to_le_bytes());
        let data = record(kind::S_POGODATA, &body);
        let rec = SymbolIter::new(&data, 0).next().unwrap();
        match rec.parse().unwrap() {
            Symbol::PogoData {
                invocations,
                dynamic_instructions,
                instructions,
                live_instructions,
            } => assert_eq!(
                (
                    invocations,
                    dynamic_instructions,
                    instructions,
                    live_instructions
                ),
                (7, 0x1_0000_0002, 40, 31)
            ),
            other => panic!("{other:?}"),
        }
        // Cut short: an error, not a guess.
        let data = record(kind::S_POGODATA, &body[..10]);
        let rec = SymbolIter::new(&data, 0).next().unwrap();
        assert!(rec.parse().is_err());
    }

    #[test]
    fn separated_code() {
        let mut body = Vec::new();
        for v in [0x10u32, 0x60, 0x40, 0x2, 0x1234, 0x100] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&2u16.to_le_bytes());
        let data = record(kind::S_SEPCODE, &body);
        let rec = SymbolIter::new(&data, 0).next().unwrap();
        assert!(kind::opens_scope(rec.kind));
        assert_eq!(kind::name(rec.kind), "S_SEPCODE");
        match rec.parse().unwrap() {
            Symbol::SeparatedCode {
                parent,
                end,
                len,
                flags,
                offset,
                parent_offset,
                segment,
                parent_segment,
            } => {
                assert_eq!((parent, end, len, flags), (0x10, 0x60, 0x40, 2));
                assert_eq!((offset, parent_offset), (0x1234, 0x100));
                assert_eq!((segment, parent_segment), (1, 2));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(rec.name(), None);
        // Truncated records are errors.
        for len in 0..body.len() {
            let data = record(kind::S_SEPCODE, &body[..len]);
            let rec = SymbolIter::new(&data, 0).next().unwrap();
            assert!(rec.parse().is_err(), "{len}");
        }
    }
}
