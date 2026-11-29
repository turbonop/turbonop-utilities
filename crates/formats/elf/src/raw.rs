//! ELF's on-disk structures, as laid out in the file, of each class. Their
//! fields are in the file's byte order, read with its [`Endian`]
//! (`field.get(endian)`).
//!
//! [`Endian`]: turbonop_core::Endian

use turbonop_core::{I32E, I64E, U16E, U32E, U64E, pod};

pod! {
    /// `Elf32_Ehdr`: a 32-bit file's header.
    pub struct FileHeader32 {
        pub ident: [u8; 16],
        /// `e_type`.
        pub kind: U16E,
        pub machine: U16E,
        pub version: U32E,
        pub entry: U32E,
        pub phoff: U32E,
        pub shoff: U32E,
        pub flags: U32E,
        pub ehsize: U16E,
        pub phentsize: U16E,
        pub phnum: U16E,
        pub shentsize: U16E,
        pub shnum: U16E,
        pub shstrndx: U16E,
    }

    /// `Elf64_Ehdr`: a 64-bit file's header.
    pub struct FileHeader64 {
        pub ident: [u8; 16],
        /// `e_type`.
        pub kind: U16E,
        pub machine: U16E,
        pub version: U32E,
        pub entry: U64E,
        pub phoff: U64E,
        pub shoff: U64E,
        pub flags: U32E,
        pub ehsize: U16E,
        pub phentsize: U16E,
        pub phnum: U16E,
        pub shentsize: U16E,
        pub shnum: U16E,
        pub shstrndx: U16E,
    }

    /// `Elf32_Shdr`: a 32-bit file's section header.
    pub struct SectionHeader32 {
        pub name: U32E,
        /// `sh_type`.
        pub kind: U32E,
        pub flags: U32E,
        pub addr: U32E,
        pub offset: U32E,
        pub size: U32E,
        pub link: U32E,
        pub info: U32E,
        pub addralign: U32E,
        pub entsize: U32E,
    }

    /// `Elf64_Shdr`: a 64-bit file's section header.
    pub struct SectionHeader64 {
        pub name: U32E,
        /// `sh_type`.
        pub kind: U32E,
        pub flags: U64E,
        pub addr: U64E,
        pub offset: U64E,
        pub size: U64E,
        pub link: U32E,
        pub info: U32E,
        pub addralign: U64E,
        pub entsize: U64E,
    }

    /// `Elf32_Phdr`: a 32-bit file's program header.
    pub struct ProgramHeader32 {
        /// `p_type`.
        pub kind: U32E,
        pub offset: U32E,
        pub vaddr: U32E,
        pub paddr: U32E,
        pub filesz: U32E,
        pub memsz: U32E,
        pub flags: U32E,
        pub align: U32E,
    }

    /// `Elf64_Phdr`: a 64-bit file's program header.
    pub struct ProgramHeader64 {
        /// `p_type`.
        pub kind: U32E,
        pub flags: U32E,
        pub offset: U64E,
        pub vaddr: U64E,
        pub paddr: U64E,
        pub filesz: U64E,
        pub memsz: U64E,
        pub align: U64E,
    }

    /// `Elf32_Sym`: a 32-bit file's symbol.
    pub struct Symbol32 {
        pub name: U32E,
        pub value: U32E,
        pub size: U32E,
        pub info: u8,
        pub other: u8,
        pub shndx: U16E,
    }

    /// `Elf64_Sym`: a 64-bit file's symbol.
    pub struct Symbol64 {
        pub name: U32E,
        pub info: u8,
        pub other: u8,
        pub shndx: U16E,
        pub value: U64E,
        pub size: U64E,
    }

    /// `Elf32_Rel`.
    pub struct Rel32 {
        pub offset: U32E,
        pub info: U32E,
    }

    /// `Elf64_Rel`.
    pub struct Rel64 {
        pub offset: U64E,
        pub info: U64E,
    }

    /// `Elf32_Rela`.
    pub struct Rela32 {
        pub offset: U32E,
        pub info: U32E,
        pub addend: I32E,
    }

    /// `Elf64_Rela`.
    pub struct Rela64 {
        pub offset: U64E,
        pub info: U64E,
        pub addend: I64E,
    }

    /// `Elf32_Dyn`.
    pub struct Dynamic32 {
        pub tag: U32E,
        /// `d_un`: `d_val` or `d_ptr`.
        pub value: U32E,
    }

    /// `Elf64_Dyn`.
    pub struct Dynamic64 {
        pub tag: U64E,
        /// `d_un`: `d_val` or `d_ptr`.
        pub value: U64E,
    }

    /// `Elf32_Chdr`: a 32-bit file's compressed section's header.
    pub struct CompressionHeader32 {
        /// `ch_type`.
        pub kind: U32E,
        pub size: U32E,
        pub addralign: U32E,
    }

    /// `Elf64_Chdr`: a 64-bit file's compressed section's header.
    pub struct CompressionHeader64 {
        /// `ch_type`.
        pub kind: U32E,
        pub reserved: U32E,
        pub size: U64E,
        pub addralign: U64E,
    }

    /// `Elf32_Nhdr` and `Elf64_Nhdr` (the same): a note's header, its name
    /// and description after it.
    pub struct NoteHeader {
        pub namesz: U32E,
        pub descsz: U32E,
        /// `n_type`.
        pub kind: U32E,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_the_gabis() {
        assert_eq!(size_of::<FileHeader32>(), 52);
        assert_eq!(size_of::<FileHeader64>(), 64);
        assert_eq!(size_of::<SectionHeader32>(), 40);
        assert_eq!(size_of::<SectionHeader64>(), 64);
        assert_eq!(size_of::<ProgramHeader32>(), 32);
        assert_eq!(size_of::<ProgramHeader64>(), 56);
        assert_eq!(size_of::<Symbol32>(), 16);
        assert_eq!(size_of::<Symbol64>(), 24);
        assert_eq!(size_of::<Rel32>(), 8);
        assert_eq!(size_of::<Rel64>(), 16);
        assert_eq!(size_of::<Rela32>(), 12);
        assert_eq!(size_of::<Rela64>(), 24);
        assert_eq!(size_of::<Dynamic32>(), 8);
        assert_eq!(size_of::<Dynamic64>(), 16);
        assert_eq!(size_of::<CompressionHeader32>(), 12);
        assert_eq!(size_of::<CompressionHeader64>(), 24);
        assert_eq!(size_of::<NoteHeader>(), 12);
    }
}
