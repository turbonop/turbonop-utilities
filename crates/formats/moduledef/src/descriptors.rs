//! The three import descriptor objects at the head of an import library
//! (laid out in [`crate::imports`]'s documentation), written with
//! `turbonop-coff-object` as `lib.exe` and `llvm-lib` write them, and the time
//! stamps `lib.exe /Brepro` gives the members it makes.
//!
//! **`/Brepro`'s time stamps** (measured on every member of every `/DEF`
//! fixture: 3 descriptor objects and 1 to 41 import objects each, for x64,
//! x86, ARM64, ARM64EC, and ARM64X): the member is hashed with SHA-256
//! with its time stamp set to `0xFFFFFFFF`, and the stamp is the digest's
//! first four bytes, little-endian, with the top two bits set
//! (`| 0xC000_0000`).

use core::mem::{offset_of, size_of};

use turbonop_codeview::symbols::{LANGUAGE_LINK, cpu, kind};
use turbonop_coff::raw::{FileHeader, SectionHeader};
use turbonop_coff::relocation::{Types, amd64};
use turbonop_coff::section_characteristics as characteristics;
use turbonop_coff::{Machine, StorageClass, import_names};
use turbonop_pe_image::imports::ImportDescriptor;

use alloc::vec;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};
use turbonop_archive::coff::Tool;
use turbonop_coff_object::{
    Format, Object, Relocation, Section, SectionData, SectionNumber, Symbol,
};
use turbonop_coff_object::{SectionId, SymbolId};

/// A member's time stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stamp {
    /// This value (`lib.exe`: the time it ran; `llvm-lib`: 0).
    Time(u32),
    /// `lib.exe /Brepro`'s hash of the member ([`brepro_stamp`]).
    Brepro,
}

/// The time stamp `lib.exe /Brepro` gives `member`, whose own stamp is the
/// four bytes at `at` (4 in a COFF object, 8 in an import object): the
/// first four bytes of the SHA-256 of the member with those bytes
/// `0xFFFFFFFF`, little-endian, with the top two bits set. `None` for a
/// member too short to hold a stamp there.
pub fn brepro_stamp(member: &[u8], at: usize) -> Option<u32> {
    let (before, after) = (member.get(..at)?, member.get(at.checked_add(4)?..)?);
    let mut hasher = Sha256::new();
    hasher.update(before);
    hasher.update(u32::MAX.to_le_bytes());
    hasher.update(after);
    let digest = hasher.finalize();
    Some(u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]) | BREPRO_STAMP_BITS)
}

/// The bits `lib.exe /Brepro` sets in every stamp it makes: the top two.
const BREPRO_STAMP_BITS: u32 = 0xC000_0000;

/// Sets the time stamp at `at` in `member` to `stamp` (none in a member
/// too short to hold one: one a writer refused, which is empty).
pub fn set_stamp(member: &mut [u8], at: usize, stamp: Stamp) {
    let value = match stamp {
        Stamp::Time(t) => t,
        Stamp::Brepro => match brepro_stamp(member, at) {
            Some(v) => v,
            None => return,
        },
    };
    if let Some(field) = at.checked_add(4).and_then(|end| member.get_mut(at..end)) {
        field.copy_from_slice(&value.to_le_bytes());
    }
}

/// `IMAGE_SCN_*` of the sections.
mod scn {
    use super::characteristics::{
        CNT_INITIALIZED_DATA, MEM_DISCARDABLE, MEM_READ, MEM_WRITE, aligned,
    };

    /// `.debug$S`: initialized data, 1-byte aligned, discardable, read.
    pub const DEBUG: u32 = CNT_INITIALIZED_DATA | aligned(1) | MEM_DISCARDABLE | MEM_READ;
    /// Initialized data, read, write, aligned to 2 bytes.
    pub const DATA_2: u32 = CNT_INITIALIZED_DATA | aligned(2) | MEM_READ | MEM_WRITE;
    /// The same, aligned to 4 bytes.
    pub const DATA_4: u32 = CNT_INITIALIZED_DATA | aligned(4) | MEM_READ | MEM_WRITE;
    /// The same, aligned to 8 bytes.
    pub const DATA_8: u32 = CNT_INITIALIZED_DATA | aligned(8) | MEM_READ | MEM_WRITE;
}

/// `IMAGE_IMPORT_DESCRIPTOR`'s size: `.idata$2`'s, and the null
/// descriptor's `.idata$3`'s.
const IMPORT_DESCRIPTOR_SIZE: usize = size_of::<ImportDescriptor>();

/// Where `.idata$2`'s relocations are, in its `IMAGE_IMPORT_DESCRIPTOR`,
/// and the symbols they refer to (after the prologue's): the name
/// (`.idata$6`), the lookup table (`.idata$4`), and the address table
/// (`.idata$5`), in `lib.exe`'s order.
const DESCRIPTOR_RELOCATIONS: [(usize, u32); 3] = [
    (offset_of!(ImportDescriptor, name), 2),
    (offset_of!(ImportDescriptor, import_name_table), 3),
    (offset_of!(ImportDescriptor, import_address_table), 4),
];

/// The linker's name, in `S_COMPILE2_ST`.
const LINKER_NAME: &[u8] = b"Microsoft (R) LINK";
/// The linker's versions, in `S_COMPILE2_ST`: the front end's, then the back
/// end's (major, minor, and build).
const LINKER_VERSIONS: [u16; 6] = [0, 0, 0, 14, 52, 37029];
/// [`LINKER_NAME`]'s length, as its length byte has it.
#[allow(clippy::cast_possible_truncation, reason = "the name is 18 bytes")]
const LINKER_NAME_LENGTH: u8 = LINKER_NAME.len() as u8;
/// How many [`LINKER_VERSIONS`] there are.
#[allow(clippy::cast_possible_truncation, reason = "there are 6")]
const LINKER_VERSION_COUNT: u16 = LINKER_VERSIONS.len() as u16;

/// `lib.exe`'s `@comp.id`: product 0x0101 (the linker's import objects),
/// build 37029.
const COMP_ID: u32 = 0x0101_90A5;

/// The value `lib.exe` gives the section symbols of the descriptor.
const SECTION_SYMBOL_VALUE: u32 = 0xC000_0040;

/// What the descriptor objects depend on: the machine, the DLL, and the
/// tool that writes them.
#[derive(Clone, Copy, Debug)]
pub struct Descriptors<'a> {
    /// The library's machine: x64, x86, ARM64, ARM64EC, or ARM64X (whose
    /// descriptors are ARM64 objects).
    pub machine: Machine,
    /// The DLL's file name.
    pub dll: &'a [u8],
    /// What the symbols are named for (the DLL's name without its last
    /// extension).
    pub stem: &'a [u8],
    /// Whose objects these are.
    pub tool: Tool,
}

impl Descriptors<'_> {
    /// The objects' machine: ARM64 for ARM64EC and ARM64X.
    fn object_machine(&self) -> Machine {
        match self.machine {
            Machine::ARM64EC | Machine::ARM64X => Machine::ARM64,
            m => m,
        }
    }

    /// Whether the library is x86's.
    fn is_x86(&self) -> bool {
        self.machine == Machine::I386
    }

    /// The `ADDR32NB` relocation type of the machine (x64's for those
    /// with no relocation types here).
    fn addr32nb(&self) -> u16 {
        Types::of(self.object_machine()).map_or(amd64::ADDR32NB, Types::addr32nb)
    }

    /// The symbols ([`symbols`]).
    pub fn symbols(&self) -> [Vec<u8>; 3] {
        symbols(self.stem)
    }

    /// `lib.exe`'s `.debug$S`: signature 2 (C11, which `lib.exe` still
    /// writes), `S_OBJNAME_ST` (the DLL's name), and `S_COMPILE2_ST` (the
    /// linker, 14.52.37029).
    fn debug_s(&self) -> Vec<u8> {
        /// The signature: C11's.
        const CV_SIGNATURE_C11: u32 = 2;
        let mut debug_s = CV_SIGNATURE_C11.to_le_bytes().to_vec();
        // S_OBJNAME_ST: its kind, signature 0, then the name, with a
        // length byte before it (cut at 255 bytes).
        let name_len = u8::try_from(self.dll.len()).unwrap_or(u8::MAX);
        let name = &self.dll[..usize::from(name_len)];
        let len = u16::from(name_len) + 2 + 4 + 1;
        debug_s.extend_from_slice(&len.to_le_bytes());
        debug_s.extend_from_slice(&kind::S_OBJNAME_ST.to_le_bytes());
        debug_s.extend_from_slice(&0u32.to_le_bytes());
        debug_s.push(name_len);
        debug_s.extend_from_slice(name);
        // S_COMPILE2_ST: its kind, the flags (the language), the machine,
        // the versions, then the linker's name with a length byte.
        let processor: u16 = match self.machine {
            Machine::I386 => cpu::I80386,
            Machine::ARM64 => cpu::ARM64,
            Machine::ARM64EC | Machine::ARM64X => cpu::ARM64EC,
            _ => cpu::X64,
        };
        let linker_name_len = LINKER_NAME_LENGTH;
        let len = 2 + 4 + 2 + 2 * LINKER_VERSION_COUNT + 1 + u16::from(linker_name_len);
        debug_s.extend_from_slice(&len.to_le_bytes());
        debug_s.extend_from_slice(&kind::S_COMPILE2_ST.to_le_bytes());
        debug_s.extend_from_slice(&LANGUAGE_LINK.to_le_bytes());
        debug_s.extend_from_slice(&processor.to_le_bytes());
        for v in LINKER_VERSIONS {
            debug_s.extend_from_slice(&v.to_le_bytes());
        }
        debug_s.push(linker_name_len);
        debug_s.extend_from_slice(LINKER_NAME);
        debug_s
    }

    /// An empty object for the descriptors' machine.
    fn object(&self) -> Object<'static> {
        let mut object = Object::new(Format::Regular, self.object_machine());
        if self.is_x86() {
            object.characteristics = turbonop_coff::file_characteristics::MACHINE_32BIT;
        }
        object
    }

    /// Whether these are `lib.exe`'s objects (else `llvm-lib`'s).
    fn lib_exe(&self) -> bool {
        self.tool == Tool::LibExe
    }

    /// The prologue `lib.exe` gives every descriptor object: `.debug$S` (as
    /// section 1) and `@comp.id`.
    fn add_lib_exe_head(&self, object: &mut Object<'_>) {
        if self.lib_exe() {
            object.sections.push(Section::new(
                &b".debug$S"[..],
                scn::DEBUG,
                SectionData::Bytes(self.debug_s().into()),
            ));
            object.symbols.push(Symbol::new(
                &b"@comp.id"[..],
                COMP_ID,
                SectionNumber::Absolute,
                0,
                StorageClass::STATIC,
            ));
        }
    }

    /// The import descriptor: `.idata$2` (the `IMAGE_IMPORT_DESCRIPTOR`,
    /// relocated to the name, the lookup table, and the address table) and
    /// `.idata$6` (the name), defining `__IMPORT_DESCRIPTOR_<stem>` and
    /// referring to the other two objects' symbols.
    pub fn import_descriptor(&self, stamp: Stamp) -> Vec<u8> {
        let [descriptor, null, thunk] = self.symbols();
        let mut object = self.object();
        self.add_lib_exe_head(&mut object);
        let lib = self.lib_exe();
        // Section numbers and symbol indices after the prologue.
        let first_section = count(object.sections.len());
        let first_symbol = count(object.symbols.len());
        let section = |i: u32| SectionId::from_number(first_section + i).unwrap_or(SectionId(0));
        let symbol = |i: u32| SymbolId(first_symbol + i);
        let mut idata2 = Section::new(
            &b".idata$2"[..],
            scn::DATA_4,
            SectionData::Bytes(vec![0u8; IMPORT_DESCRIPTOR_SIZE].into()),
        );
        let kind = self.addr32nb();
        for (offset, target) in DESCRIPTOR_RELOCATIONS {
            idata2.relocations.push(Relocation {
                offset: count(offset),
                symbol: symbol(target),
                kind,
            });
        }
        object.sections.push(idata2);
        // The name: lib.exe pads it to an even size, llvm-lib doesn't.
        let mut name = self.dll.to_vec();
        name.push(0);
        if lib && name.len() % 2 == 1 {
            name.push(0);
        }
        object.sections.push(Section::new(
            &b".idata$6"[..],
            scn::DATA_2,
            SectionData::Bytes(name.into()),
        ));
        let section_value = if lib { SECTION_SYMBOL_VALUE } else { 0 };
        let defined = |id| SectionNumber::Section(section(id));
        object.symbols.extend([
            Symbol::new(descriptor, 0, defined(1), 0, StorageClass::EXTERNAL),
            Symbol::new(
                &b".idata$2"[..],
                section_value,
                defined(1),
                0,
                StorageClass::SECTION,
            ),
            Symbol::new(&b".idata$6"[..], 0, defined(2), 0, StorageClass::STATIC),
            Symbol::new(
                &b".idata$4"[..],
                section_value,
                SectionNumber::Undefined,
                0,
                StorageClass::SECTION,
            ),
            Symbol::new(
                &b".idata$5"[..],
                section_value,
                SectionNumber::Undefined,
                0,
                StorageClass::SECTION,
            ),
            Symbol::new(null, 0, SectionNumber::Undefined, 0, StorageClass::EXTERNAL),
            Symbol::new(
                thunk,
                0,
                SectionNumber::Undefined,
                0,
                StorageClass::EXTERNAL,
            ),
        ]);
        let mut bytes = write(&object);
        // lib.exe gives .idata$6 (no relocations) .idata$2's pointer to its
        // relocations; the writer's fresh layout gives it 0.
        let header = |n: usize| size_of::<FileHeader>() + size_of::<SectionHeader>() * n;
        let pointer = offset_of!(SectionHeader, pointer_to_relocations);
        // (The prologue's sections come first: .idata$2's header's index is
        // their count.)
        let idata2 = header(first_section as usize) + pointer;
        let idata6 = header(first_section as usize + 1) + pointer;
        if lib && bytes.len() >= header(first_section as usize + 2) {
            let value: [u8; 4] = bytes[idata2..idata2 + 4].try_into().unwrap_or_default();
            bytes[idata6..idata6 + 4].copy_from_slice(&value);
        }
        self.stamped(bytes, stamp)
    }

    /// The null import descriptor: `.idata$3`, 20 zero bytes, defining
    /// `__NULL_IMPORT_DESCRIPTOR`.
    pub fn null_import_descriptor(&self, stamp: Stamp) -> Vec<u8> {
        let [_, null, _] = self.symbols();
        let mut object = self.object();
        self.add_lib_exe_head(&mut object);
        object.sections.push(Section::new(
            &b".idata$3"[..],
            scn::DATA_4,
            SectionData::Bytes(vec![0u8; IMPORT_DESCRIPTOR_SIZE].into()),
        ));
        let id = SectionId::from_number(count(object.sections.len())).unwrap_or(SectionId(0));
        object.symbols.push(Symbol::new(
            null,
            0,
            SectionNumber::Section(id),
            0,
            StorageClass::EXTERNAL,
        ));
        self.stamped(write(&object), stamp)
    }

    /// The null thunk: `.idata$5` and `.idata$4`, each a zero pointer,
    /// defining `\x7f<stem>_NULL_THUNK_DATA` (in `.idata$5`).
    pub fn null_thunk(&self, stamp: Stamp) -> Vec<u8> {
        let [_, _, thunk] = self.symbols();
        let mut object = self.object();
        self.add_lib_exe_head(&mut object);
        let (size, align) = if self.is_x86() {
            (4, scn::DATA_4)
        } else {
            (8, scn::DATA_8)
        };
        for name in [&b".idata$5"[..], &b".idata$4"[..]] {
            object.sections.push(Section::new(
                name,
                align,
                SectionData::Bytes(vec![0u8; size].into()),
            ));
        }
        let id = SectionId::from_number(count(object.sections.len()) - 1).unwrap_or(SectionId(0));
        object.symbols.push(Symbol::new(
            thunk,
            0,
            SectionNumber::Section(id),
            0,
            StorageClass::EXTERNAL,
        ));
        self.stamped(write(&object), stamp)
    }

    /// The three, in the library's order.
    pub fn all(&self, stamp: Stamp) -> [Vec<u8>; 3] {
        [
            self.import_descriptor(stamp),
            self.null_import_descriptor(stamp),
            self.null_thunk(stamp),
        ]
    }

    /// `bytes`, an object, with its file header's time stamp `stamp`.
    fn stamped(&self, mut bytes: Vec<u8>, stamp: Stamp) -> Vec<u8> {
        set_stamp(&mut bytes, 4, stamp);
        bytes
    }
}

/// The DLL file name `dll` without its last extension (`foo.bar.baz` gives
/// `foo.bar`): what the descriptor objects' symbols are named for.
pub fn stem(dll: &[u8]) -> &[u8] {
    let dot = dll.iter().rposition(|&b| b == b'.');
    &dll[..dot.unwrap_or(dll.len())]
}

/// The descriptor objects' symbols for the DLL named `stem` (without its
/// last extension): `__IMPORT_DESCRIPTOR_<stem>`, `__NULL_IMPORT_DESCRIPTOR`,
/// and `\x7f<stem>_NULL_THUNK_DATA`.
pub fn symbols(stem: &[u8]) -> [Vec<u8>; 3] {
    let descriptor = [import_names::DESCRIPTOR_PREFIX, stem].concat();
    let thunk = [
        &[import_names::NULL_THUNK_FIRST][..],
        stem,
        import_names::NULL_THUNK_SUFFIX,
    ]
    .concat();
    [descriptor, import_names::NULL_DESCRIPTOR.to_vec(), thunk]
}

/// A count of sections or symbols (a few) as a number.
pub(crate) fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The object, written. These objects are small and well formed, so
/// writing them can't fail.
fn write(object: &Object<'_>) -> Vec<u8> {
    object.write().unwrap_or_default()
}
