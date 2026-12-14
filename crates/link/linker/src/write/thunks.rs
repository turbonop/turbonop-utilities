//! The linker's own code: the incremental layout's stubs, the imports'
//! thunks, and the delay-load thunks and tail merges.

use super::Image;
use super::branches::ARM64_THUNK;
use super::relocator::Problem;
use crate::image_headers::DELAY_LOAD_DESCRIPTOR;
use crate::layout::{
    ARM64_TAIL_MERGE, ARM64_TAIL_MERGE_DESCRIPTOR, ARM64_TAIL_MERGE_UNWIND, ChunkKind, TAIL_MERGE,
    TAIL_MERGE_DESCRIPTOR, TAIL_MERGE_FUNCTION, TAIL_MERGE_HELPER, Target, X86_TAIL_MERGE,
    X86_TAIL_MERGE_DESCRIPTOR, X86_TAIL_MERGE_HELPER,
};
use turbonop_coff::relocation::arm64;

/// Writes `v` at `at`.
fn put(out: &mut [u8], at: usize, v: u32) {
    out[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Writes the distance to `to` (an RVA), from the end of its 4 bytes: at `at`
/// in `out`, whose RVA is `rva`. (An image's code and what it refers to are
/// under 2 GB apart.)
fn put_relative(out: &mut [u8], at: usize, rva: u32, to: u32) {
    let from = i64::from(rva) + i64::from(crate::n32(at)) + 4;
    let distance = i32::try_from(i64::from(to) - from).unwrap_or(0);
    out[at..at + 4].copy_from_slice(&distance.to_le_bytes());
}

/// Writes ARM64 instructions.
fn put_words(out: &mut [u8], words: &[u32]) {
    for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *bytes = word.to_le_bytes();
    }
}

impl Image<'_> {
    /// Writes the incremental layout's stubs (at `rva`): `jmp rel32`, to
    /// each function; the room after them `int3`.
    pub(super) fn write_stubs(&self, rva: u32, out: &mut [u8]) {
        out.fill(0xCC);
        for (&g, &n) in &self.l.stubs {
            if let Target::Rva(to) = self.global(g) {
                let at = 5 * n as usize;
                out[at] = 0xE9;
                put_relative(out, at + 1, rva, to);
            }
        }
    }

    /// Writes import file `f`'s thunk (at `rva`).
    pub(super) fn write_thunk(&self, f: u32, rva: u32, out: &mut [u8]) {
        let slot = self.import_slot(f).unwrap_or(0);
        if self.arm64() {
            // adrp x16, slot; ldr x16, [x16, slot's offset]; br x16
            out[..12].copy_from_slice(&ARM64_THUNK);
            let target = Target::Rva(slot);
            for (at, kind) in [(0, arm64::PAGEBASE_REL21), (4, arm64::PAGEOFFSET_12L)] {
                let _ = self.relocate(out, at, kind, target, rva);
            }
            return;
        }
        // jmp [slot]: x86's by its address, x64's by the distance to it.
        out[..2].copy_from_slice(&[0xFF, 0x25]);
        if self.x86() {
            put(out, 2, self.va(slot));
        } else {
            put_relative(out, 2, rva, slot);
        }
    }

    /// An RVA's address in a 32-bit image.
    fn va(&self, rva: u32) -> u32 {
        crate::low32(self.base + u64::from(rva))
    }

    /// Writes import file `f`'s delay-load thunk (at `rva`): its slot's
    /// address to a register, then a jump to its DLL's tail merge.
    pub(super) fn write_delay_thunk(
        &self,
        f: u32,
        rva: u32,
        out: &mut [u8],
        problems: &mut Vec<Problem>,
    ) {
        let (d, _) = self.l.delay_slots.get(&f).copied().unwrap_or((0, 0));
        let slot = self.import_slot(f).unwrap_or(0);
        let tail = self.delay_rva(ChunkKind::TailMerge(d)).unwrap_or(0);
        if self.arm64() {
            // adrp x17, slot; add x17, x17, slot's offset; b tail merge
            put_words(out, &[0x9000_0011, 0x9100_0231, 0x1400_0000]);
            let (slot, tail) = (Target::Rva(slot), Target::Rva(tail));
            let relocations = [
                (0, arm64::PAGEBASE_REL21, slot),
                (4, arm64::PAGEOFFSET_12A, slot),
                (8, arm64::BRANCH26, tail),
            ];
            self.relocate_own(out, rva, &relocations, problems);
        } else if self.x86() {
            // mov eax, slot; jmp tail merge
            out[0] = 0xB8;
            put(out, 1, self.va(slot));
            out[5] = 0xE9;
            put_relative(out, 6, rva, tail);
        } else {
            // lea rax, [rip + slot]; jmp tail merge
            out[..3].copy_from_slice(&[0x48, 0x8D, 0x05]);
            put_relative(out, 3, rva, slot);
            out[7] = 0xE9;
            put_relative(out, 8, rva, tail);
        }
    }

    /// Applies `relocations` (each where, its kind, and its target) to the
    /// linker's own ARM64 code `out`, at `rva`.
    fn relocate_own(
        &self,
        out: &mut [u8],
        rva: u32,
        relocations: &[(usize, u16, Target)],
        problems: &mut Vec<Problem>,
    ) {
        for &(at, kind, to) in relocations {
            if let Err(bad) = self.relocate(out, at, kind, to, rva) {
                problems.push(self.own_problem(bad, at, kind, to, rva));
            }
        }
    }

    /// Writes delay-loaded DLL `d`'s tail merge (at `rva`).
    pub(super) fn write_tail_merge(
        &self,
        d: u32,
        rva: u32,
        out: &mut [u8],
        problems: &mut Vec<Problem>,
    ) {
        let directory = self.delay_rva(ChunkKind::DelayDirectory).unwrap_or(0);
        let descriptor = directory + DELAY_LOAD_DESCRIPTOR * d;
        let name = self.r.config.target_machine().delay_load_helper();
        let global = self.r.names.get(name);
        let helper = global.map_or(Target::None, |g| self.global(g));
        let is_defined = match helper {
            Target::Rva(_) => true,
            // (ARM64's branch says itself that it can't reach.)
            Target::Absolute(_) => self.arm64(),
            Target::None => false,
        };
        if !is_defined {
            problems.push(Problem::of_link(format!(
                "{} is not defined (delayimp.lib)",
                String::from_utf8_lossy(name)
            )));
        }
        if self.arm64() {
            const AT: usize = ARM64_TAIL_MERGE_DESCRIPTOR;
            put_words(out, &ARM64_TAIL_MERGE);
            let to = Target::Rva(descriptor);
            let relocations = [
                (AT, arm64::PAGEBASE_REL21, to),
                (AT + 4, arm64::PAGEOFFSET_12A, to),
                (AT + 8, arm64::BRANCH26, helper),
            ];
            self.relocate_own(out, rva, &relocations, problems);
            return;
        }
        let helper = match helper {
            Target::Rva(helper) => helper,
            _ => 0,
        };
        if self.x86() {
            out[..X86_TAIL_MERGE.len()].copy_from_slice(&X86_TAIL_MERGE);
            put(out, X86_TAIL_MERGE_DESCRIPTOR, self.va(descriptor));
            put_relative(out, X86_TAIL_MERGE_HELPER, rva, helper);
        } else {
            out[..TAIL_MERGE.len()].copy_from_slice(&TAIL_MERGE);
            put_relative(out, TAIL_MERGE_DESCRIPTOR, rva, descriptor);
            put_relative(out, TAIL_MERGE_HELPER, rva, helper);
        }
    }

    /// Writes the unwind data of a tail merge. (ARM64's is in its function
    /// table entry.)
    pub(super) fn write_tail_merge_unwind(&self, out: &mut [u8]) {
        if !self.arm64() {
            let unwind = crate::layout::TAIL_MERGE_UNWIND;
            out[..unwind.len()].copy_from_slice(&unwind);
        }
    }

    /// Writes the function table's entry of delay-loaded DLL `d`'s tail
    /// merge.
    pub(super) fn write_tail_merge_function(&self, d: u32, out: &mut [u8]) {
        let start = self.delay_rva(ChunkKind::TailMerge(d)).unwrap_or(0);
        put(out, 0, start);
        if self.arm64() {
            put(out, 4, ARM64_TAIL_MERGE_UNWIND);
        } else {
            let unwind = self.delay_rva(ChunkKind::TailMergeUnwind(d));
            put(out, 4, start + TAIL_MERGE_FUNCTION);
            put(out, 8, unwind.unwrap_or(0));
        }
    }
}
