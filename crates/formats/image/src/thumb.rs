//! Which of a 32-bit ARM image's code is T32 (Thumb), not A32, as its
//! symbols say.

use alloc::vec::Vec;

use turbonop_core::Arch;
use turbonop_elf::{SectionType, SymbolType, section_index};

use crate::{AnyImage, ImageView};

/// Which code is T32: what an image's symbols say of each function and
/// each stretch of code, and what is taken of the rest
/// ([`AnyImage::is_thumb`]). Empty (all of it `false`) for an image of
/// another architecture.
///
/// - ELF: a function's symbol's low bit; the mapping symbols (`$a`, `$t`),
///   where an image keeps them; `.plt`'s stubs, which linkers write as A32
///   (but for the M profile's processors, whose images aren't linked with
///   shared libraries).
/// - Mach-O: a symbol's `N_ARM_THUMB_DEF`, and a function start's low bit.
/// - PE: all of it.
///
/// A stripped image says it by how its functions are reached: whoever finds
/// them that way gives them back ([`AnyImage::settle_thumb`]), for all who
/// read its code after.
#[derive(Clone, Debug, Default)]
pub struct ThumbCode {
    /// Where each stretch starts, and which it is, by address: known from
    /// there to the next.
    marks: Vec<(u64, bool)>,
    /// Each function's start and end (its start's, if no size is known),
    /// and which it is; by address.
    functions: Vec<(u64, u64, bool)>,
    /// The rest.
    otherwise: bool,
}

impl ThumbCode {
    /// `image`'s.
    pub fn of(image: &AnyImage<'_>) -> ThumbCode {
        if image.arch() != Arch::Arm {
            return ThumbCode::default();
        }
        if let AnyImage::Elf(elf) = image
            && let Some(settled) = elf.settled_thumb().get()
        {
            return settled.clone();
        }
        let mut out = ThumbCode {
            otherwise: image.is_thumb(),
            ..ThumbCode::default()
        };
        if let Some(library) = image.static_library() {
            for m in library.members() {
                let of = ThumbCode::of(&m.image);
                let moved = |at: u64| m.base.saturating_add(at);
                let functions = of.functions.iter();
                out.functions
                    .extend(functions.map(|f| (moved(f.0), moved(f.1), f.2)));
                out.marks.extend(of.marks.iter().map(|k| (moved(k.0), k.1)));
            }
            return out;
        }
        // (An object's symbols are where its sections are laid out.)
        let laid_out = match image {
            AnyImage::ElfObject(o) => Some(o.section_addresses()),
            _ => None,
        };
        if let Some(elf) = image.elf() {
            for table in elf
                .sections()
                .iter()
                .filter(|s| s.kind == SectionType::SYMTAB || s.kind == SectionType::DYNSYM)
            {
                for s in elf.symbols_in(table) {
                    if s.shndx == section_index::UNDEF {
                        continue;
                    }
                    let base = match laid_out {
                        Some(at) => match at.get(s.shndx as usize) {
                            Some(&base) if base != 0 => base,
                            _ => continue,
                        },
                        None => 0,
                    };
                    let value = base.wrapping_add(s.value);
                    if s.kind == SymbolType::FUNC {
                        let start = value & !1;
                        let end = start.saturating_add(s.size);
                        out.functions.push((start, end, s.value & 1 != 0));
                    } else if let [b'$', set @ (b'a' | b't')]
                    | [b'$', set @ (b'a' | b't'), b'.', ..] = s.name
                    {
                        out.marks.push((value & !1, *set == b't'));
                    }
                }
            }
            for s in elf.sections() {
                if matches!(s.name, b".plt" | b".iplt") {
                    let end = s.addr.saturating_add(s.size);
                    out.functions.push((s.addr, end, false));
                }
            }
        }
        if let Some(m) = image.macho_object() {
            for s in m.symbols() {
                if s.n_desc & turbonop_macho::nlist::N_ARM_THUMB_DEF != 0 && s.is_section_defined()
                {
                    let start = s.n_value & !1;
                    out.functions.push((start, start, true));
                }
            }
        }
        if let Some(m) = image.macho_image() {
            for s in m.symbols() {
                use turbonop_macho::{SymbolType, nlist};
                if s.n_type & nlist::N_STAB == 0 && s.n_type & nlist::N_TYPE == SymbolType::SECT.0 {
                    let start = s.n_value & !1;
                    if s.n_desc & nlist::N_ARM_THUMB_DEF != 0 {
                        out.functions.push((start, start, true));
                    }
                }
            }
            let starts = m.function_starts();
            let at = starts.iter().map(|&a| (a & !1, a & !1, a & 1 != 0));
            out.functions.extend(at);
        }
        out.marks.sort_unstable();
        out.marks.dedup_by_key(|m| m.0);
        // (Of a symbol table that says both, T32: its low bit says so, and
        // nothing says it isn't.)
        out.functions
            .sort_unstable_by_key(|f| (f.0, !f.2, u64::MAX - f.1));
        out.functions.dedup_by_key(|f| f.0);
        out
    }

    /// It, and what is known of more functions: (start, end, whether T32).
    #[must_use]
    pub fn with(mut self, functions: impl IntoIterator<Item = (u64, u64, bool)>) -> Self {
        // (What symbols say comes first.)
        self.functions.extend(functions);
        self.functions.sort_by_key(|f| f.0);
        self.functions.dedup_by_key(|f| f.0);
        self
    }

    /// Whether the code at `address` is T32.
    pub fn at(&self, address: u64) -> bool {
        self.known(address).unwrap_or(self.otherwise)
    }

    /// Whether the code at `address` is T32, if anything says.
    pub fn known(&self, address: u64) -> Option<bool> {
        let address = address & !1;
        let before = |k: usize| k.checked_sub(1);
        let f = before(self.functions.partition_point(|f| f.0 <= address))
            .and_then(|k| self.functions.get(k))
            .filter(|f| f.0 == address || address < f.1);
        if let Some(f) = f {
            return Some(f.2);
        }
        before(self.marks.partition_point(|m| m.0 <= address))
            .and_then(|k| self.marks.get(k))
            .map(|m| m.1)
    }

    /// `address`, its low bit set if the code there is T32: as symbols and
    /// decoders say which it is. (Of another architecture's code, itself.)
    pub fn entry(&self, address: u64) -> u64 {
        address | u64::from(self.at(address))
    }
}
