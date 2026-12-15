//! The linker's own code: the incremental layout's stubs, the imports'
//! thunks, and the delay-load thunks and tail merges.

use super::Image;
use super::relocator::Problem;
use crate::address::Rva;
use crate::image_headers::DELAY_LOAD_DESCRIPTOR;
use crate::index::{DelayDllId, FileId};
use crate::layout::{ChunkKind, Target};
use crate::own_code::{Code, OwnCode, Referent, Unwind};

/// Writes `v` at `at`.
fn put(out: &mut [u8], at: usize, v: Rva) {
    out[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Writes the distance to `to` (an RVA), from the end of its 4 bytes: at `at`
/// in `out`, whose RVA is `rva`. (An image's code and what it refers to are
/// under 2 GB apart.)
fn put_relative(out: &mut [u8], at: usize, rva: Rva, to: Rva) {
    let from = i64::from(rva) + i64::from(crate::n32(at)) + 4;
    let distance = i32::try_from(i64::from(to) - from).unwrap_or(0);
    out[at..at + 4].copy_from_slice(&distance.to_le_bytes());
}

impl Image<'_> {
    /// Writes the incremental layout's stubs (at `rva`): `jmp rel32`, to
    /// each function; the room after them `int3`.
    pub(super) fn write_stubs(&self, rva: Rva, out: &mut [u8]) {
        out.fill(0xCC);
        for (&g, &n) in &self.l.stubs {
            if let Target::Rva(to) = self.global(g) {
                let at = 5 * n as usize;
                out[at] = 0xE9;
                put_relative(out, at + 1, rva, to);
            }
        }
    }

    /// The linker's own code for the image's machine.
    fn own_code(&self) -> &'static OwnCode {
        OwnCode::of(self.r.config.target_machine())
    }

    /// Writes `code` (at `rva`), its references to what `target` says.
    fn write_code(
        &self,
        code: &Code,
        rva: Rva,
        out: &mut [u8],
        problems: &mut Vec<Problem>,
        target: impl Fn(Referent) -> Target,
    ) {
        out[..code.bytes.len()].copy_from_slice(code.bytes);
        for r in code.references {
            let (at, to) = (r.at as usize, target(r.to));
            if let Err(bad) = self.relocate(out, at, r.kind, to, rva) {
                problems.push(self.own_problem(bad, at, r.kind, to, rva));
            }
        }
    }

    /// Writes import file `f`'s thunk (at `rva`).
    pub(super) fn write_thunk(
        &self,
        f: FileId,
        rva: Rva,
        out: &mut [u8],
        problems: &mut Vec<Problem>,
    ) {
        let slot = Target::Rva(self.import_slot(f).unwrap_or_default());
        self.write_code(&self.own_code().thunk, rva, out, problems, |_| slot);
    }

    /// Writes import file `f`'s delay-load thunk (at `rva`).
    pub(super) fn write_delay_thunk(
        &self,
        f: FileId,
        rva: Rva,
        out: &mut [u8],
        problems: &mut Vec<Problem>,
    ) {
        let slots = &self.l.delay_slots;
        let slot = self.import_slot(f).unwrap_or_default();
        let tail = (slots.get(&f))
            .and_then(|&(d, _)| self.delay_rva(ChunkKind::TailMerge(d)))
            .unwrap_or_default();
        let code = &self.own_code().delay_thunk;
        self.write_code(code, rva, out, problems, |to| {
            Target::Rva(if to == Referent::TailMerge {
                tail
            } else {
                slot
            })
        });
    }

    /// The delay-load helper.
    pub(super) fn delay_load_helper(&self) -> Target {
        let name = self.r.config.target_machine().delay_load_helper();
        let global = self.r.names.get(name);
        global.map_or(Target::None, |g| self.global(g))
    }

    /// Writes delay-loaded DLL `d`'s tail merge (at `rva`).
    pub(super) fn write_tail_merge(
        &self,
        d: DelayDllId,
        rva: Rva,
        out: &mut [u8],
        problems: &mut Vec<Problem>,
    ) {
        let directory = self
            .delay_rva(ChunkKind::DelayDirectory)
            .unwrap_or_default();
        let descriptor = Target::Rva(directory + DELAY_LOAD_DESCRIPTOR * d.raw());
        let helper = self.delay_load_helper();
        let callable = match helper {
            Target::Rva(_) => true,
            // (ARM64's branch says itself that it can't reach.)
            Target::Absolute(_) => self.arm64(),
            Target::None => false,
        };
        if !callable {
            let name = self.r.config.target_machine().delay_load_helper();
            problems.push(Problem::of_link(format!(
                "{} is not defined (delayimp.lib)",
                String::from_utf8_lossy(name)
            )));
        }
        // (The image's start, where /FORCE keeps the image all the same.)
        let helper = if callable {
            helper
        } else {
            Target::Rva(Rva::ZERO)
        };
        let code = &self.own_code().tail_merge;
        self.write_code(code, rva, out, problems, |to| {
            if to == Referent::Helper {
                helper
            } else {
                descriptor
            }
        });
    }

    /// Writes the unwind data of a tail merge, if it's not in its function
    /// table entry.
    pub(super) fn write_tail_merge_unwind(&self, out: &mut [u8]) {
        if let Unwind::Data { data, .. } = self.own_code().unwind {
            out[..data.len()].copy_from_slice(data);
        }
    }

    /// Writes the function table's entry of delay-loaded DLL `d`'s tail
    /// merge.
    pub(super) fn write_tail_merge_function(&self, d: DelayDllId, out: &mut [u8]) {
        let start = self.delay_rva(ChunkKind::TailMerge(d)).unwrap_or_default();
        put(out, 0, start);
        match self.own_code().unwind {
            Unwind::None => {}
            Unwind::Data { covers, .. } => {
                let data = self.delay_rva(ChunkKind::TailMergeUnwind(d));
                put(out, 4, start + covers);
                put(out, 8, data.unwrap_or_default());
            }
            Unwind::Packed(data) => out[4..8].copy_from_slice(&data.to_le_bytes()),
        }
    }
}
