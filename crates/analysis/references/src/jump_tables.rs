//! Jump tables of distances: a function's own data, whose words are how far
//! each of its cases is from the table (LLVM's and GCC's, of most
//! instruction sets), or from the global offset table (position-independent
//! code's of 32-bit x86, and MIPS's, from `$gp`). When either moves, every
//! word changes, and the function does what it did.

use turbonop_core::Endian;
use turbonop_image::{AnyImage, ImageView as _};

use crate::xref::Xref;

/// The fewest cases taken for a table's: one word could be a number.
const FEWEST: usize = 2;

/// Where an image's jump tables count from, besides themselves.
pub(crate) struct JumpTables {
    bases: Vec<u64>,
    endian: Endian,
}

impl JumpTables {
    pub(crate) fn of(image: &AnyImage<'_>, x: &Xref) -> Self {
        let mut bases: Vec<u64> = x.mode.global_pointer.into_iter().collect();
        if image.arch() == turbonop_core::Arch::X86 && image.elf().is_some() {
            // (`_GLOBAL_OFFSET_TABLE_`: the part for the PLT, if there is
            // one.)
            for name in [&b".got.plt"[..], b".got"] {
                let mut sections = image.sections().iter();
                bases.extend(sections.find(|s| s.name == name).map(|s| s.address));
            }
        }
        Self {
            bases,
            endian: image.endian(),
        }
    }

    /// `bytes`, node `n`'s, with each distance to a case of the function
    /// that refers to them made the case's place in the function: which is
    /// the same wherever both are. `None` if they aren't such a table.
    pub(crate) fn settled(&self, x: &Xref, n: u32, bytes: &[u8]) -> Option<Vec<u8>> {
        // (What has a name of its own isn't a function's table.)
        if x.kinds[n as usize].is_some() || bytes.len() < 4 * FEWEST {
            return None;
        }
        let nodes = x.graph.nodes();
        let table = nodes[n as usize].start;
        let functions = x.graph.referrers(n).iter().map(|r| r.0);
        let functions = functions.filter(|&f| nodes[f as usize].code);
        // The cases counted from `base`, in function `f`: from the first
        // word on.
        let cases = |f: u32, base: u64| -> Vec<u32> {
            let f = nodes[f as usize];
            bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map_while(|w| {
                    let distance = match self.endian {
                        Endian::Big => i32::from_be_bytes(*w),
                        Endian::Little => i32::from_le_bytes(*w),
                    };
                    let to = base.wrapping_add_signed(i64::from(distance));
                    let into = to.checked_sub(f.start).filter(|_| to < f.end)?;
                    u32::try_from(into).ok()
                })
                .collect()
        };
        let bases = [table].into_iter().chain(self.bases.iter().copied());
        let best = functions
            .flat_map(|f| bases.clone().map(move |base| (f, base)))
            .map(|(f, base)| cases(f, base))
            .max_by_key(Vec::len)
            .filter(|c| c.len() >= FEWEST)?;
        let mut out = bytes.to_vec();
        for (word, case) in out.as_chunks_mut::<4>().0.iter_mut().zip(best) {
            *word = case.to_le_bytes();
        }
        Some(out)
    }
}
