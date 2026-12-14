//! What the debug directory says of the sections' groups and the compilers.

use super::Image;
use crate::resolve::FileKind;
use turbonop_coff::object_features;

/// What one object adds to the VC feature counts (pre-VC++ 11, C/C++,
/// `/GS`, `/sdl`, `guardN`), by its `@comp.id` and `@feat.00`.
///
/// With an `@comp.id`, by its product: VS2015's and later's (`0x104` to
/// `0x109`) count as C/C++, with `@feat.00`'s `/GS` (0x100), `/sdl`
/// (0x200), and `/guard:cf` (0x800) bits. Without one (turbonop-lib's
/// precompiled-types member: `@feat.00` and its PCH symbol alone),
/// link.exe 14.52 goes by `@feat.00`, as measured on such an object with
/// each value: none, nothing; without 0x10 (0, 0x80, 0x100, 0x180, 0x200,
/// 0x280, 0x880, 0x10000, 0x80000000, 0x80000100), pre-VC++ 11; with 0x10
/// but not 0x80 (0x10, 0x110), nothing; with both (0x90, 0x190,
/// 0x80010190, a cl object's), C/C++ and its bits.
pub fn vc_feature_counts(comp_id: Option<u32>, feat_00: Option<u32>) -> [u32; 5] {
    let c_cpp = |feat: u32| {
        [
            0,
            1,
            u32::from(feat & object_features::GS != 0),
            u32::from(feat & object_features::SDL != 0),
            u32::from(feat & object_features::GUARD_CF != 0),
        ]
    };
    match (comp_id, feat_00) {
        (Some(c), feat) if crate::link_exe::is_c_or_cpp(c) => c_cpp(feat.unwrap_or(0)),
        (Some(_), _) | (None, None) => [0; 5],
        (None, Some(feat)) if feat & 0x10 == 0 => [1, 0, 0, 0, 0],
        (None, Some(feat)) if feat & 0x80 == 0 => [0; 5],
        (None, Some(feat)) => c_cpp(feat),
    }
}

impl<'a> Image<'a> {
    /// Every COFF group: its start, size (to the next group's start, or
    /// to its section's end), and name.
    pub fn coff_groups(&self) -> Vec<(u32, u32, &[u8])> {
        let mut groups = self.coff_groups_and_empty();
        // Only groups with contents (link.exe's list has no empty ones).
        groups.retain(|g| g.1 != 0);
        groups
    }

    /// [`Image::coff_groups`], and those whose sections are all empty, where
    /// the contents before them end (link.exe's PDB has them).
    pub(crate) fn coff_groups_and_empty(&self) -> Vec<(u32, u32, &[u8])> {
        let mut out = Vec::new();
        for s in &self.l.sections {
            if s.name == b".reloc" {
                continue;
            }
            let starts: Vec<Option<u32>> = s
                .groups
                .iter()
                .map(|(_, chunks)| {
                    // (For one that isn't, the padding after its place is
                    // the one's before it.)
                    if !crate::layout::group_is_there(&self.l.chunks, chunks) {
                        return None;
                    }
                    self.l.group_start(chunks)
                })
                .collect();
            let end = s.rva + s.virtual_size;
            let mut contents_end = s.rva;
            for (i, (name, chunks)) in s.groups.iter().enumerate() {
                let next = starts[i + 1..]
                    .iter()
                    .flatten()
                    .next()
                    .copied()
                    .unwrap_or(end);
                let Some(start) = starts[i] else {
                    // (Where its first section's copy would have been, if
                    // it was there to be dropped.)
                    let place = chunks.first().map_or_else(
                        || contents_end.next_multiple_of(4),
                        |&c| self.l.chunks[c as usize].rva,
                    );
                    out.push((place.min(next), 0, name.as_slice()));
                    continue;
                };
                let start = start.min(next);
                out.push((start, next - start, name.as_slice()));
                let ends = chunks.iter().map(|&c| &self.l.chunks[c as usize]);
                contents_end = ends.map(|c| c.rva + c.size).max().unwrap_or(next);
            }
        }
        out
    }

    /// The VC feature counts (`IMAGE_DEBUG_TYPE_VC_FEATURE`), as link.exe
    /// counts them: of the objects the C or C++ compiler made (by
    /// `@comp.id`'s product: VS2015's and later's, `0x104` to `0x109`),
    /// those from before Visual C++ 11, all of them, and those compiled with
    /// `/GS`, `/sdl`, and `/guard:cf` (`@feat.00`'s bits).
    pub fn vc_features(&self) -> [u32; 5] {
        let mut v = [0u32; 5];
        for f in &self.r.files {
            let FileKind::Object { object, .. } = &f.kind else {
                continue;
            };
            // (The code generated for /GL objects counts once for each, as
            // link.exe counts it.)
            let times = if f.name == crate::resolve::LTCG_FILE {
                crate::n32(self.r.ltcg_objects.len()).max(1)
            } else {
                1
            };
            for (total, n) in v
                .iter_mut()
                .zip(vc_feature_counts(object.comp_id, object.feat_00))
            {
                *total += n * times;
            }
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// link.exe 14.52's counts for one object besides a cl object, as its
    /// images' VC_FEATURE entries gave them.
    #[test]
    fn vc_feature_counts_as_link_exe_counts_them() {
        // cl's (@comp.id 0x010490A5), /GS and not.
        assert_eq!(
            vc_feature_counts(Some(0x0104_90A5), Some(0x8001_0190)),
            [0, 1, 1, 0, 0]
        );
        assert_eq!(
            vc_feature_counts(Some(0x0104_90A5), Some(0x8001_0090)),
            [0, 1, 0, 0, 0]
        );
        // Another product's (0x103): not counted (as turbonop-link counted
        // before; not measured here).
        assert_eq!(vc_feature_counts(Some(0x0103_90A5), Some(0x10)), [0; 5]);
        // Without @comp.id.
        let measured = [
            (None, [0, 0, 0, 0, 0]),
            (Some(0x8001_0190), [0, 1, 1, 0, 0]),
            (Some(0x190), [0, 1, 1, 0, 0]),
            (Some(0x90), [0, 1, 0, 0, 0]),
            (Some(0x10), [0, 0, 0, 0, 0]),
            (Some(0x110), [0, 0, 0, 0, 0]),
            (Some(0), [1, 0, 0, 0, 0]),
            (Some(0x80), [1, 0, 0, 0, 0]),
            (Some(0x100), [1, 0, 0, 0, 0]),
            (Some(0x180), [1, 0, 0, 0, 0]),
            (Some(0x200), [1, 0, 0, 0, 0]),
            (Some(0x280), [1, 0, 0, 0, 0]),
            (Some(0x880), [1, 0, 0, 0, 0]),
            (Some(0x1_0000), [1, 0, 0, 0, 0]),
            (Some(0x8000_0000), [1, 0, 0, 0, 0]),
            (Some(0x8000_0100), [1, 0, 0, 0, 0]),
            (Some(0x8001_0000), [1, 0, 0, 0, 0]),
            (Some(0x1_0100), [1, 0, 0, 0, 0]),
        ];
        for (feat, counts) in measured {
            assert_eq!(vc_feature_counts(None, feat), counts, "{feat:x?}");
        }
    }
}
