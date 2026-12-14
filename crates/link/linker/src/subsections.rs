//! An object's debug sections' subsections (`.debug$S`'s).

use turbonop_codeview::lines::subsection;

/// The subsections of an object's debug section, in order: each one's kind,
/// and where it is in the section.
/// (A C7 or C11 section, signature 1 or 2, is its symbol records alone,
/// as an import library's descriptor objects have them: taken as one
/// symbols subsection.)
pub(crate) struct Subsections<'a> {
    data: &'a [u8],
    /// Where the next one is.
    at: usize,
    /// Whether what is at `at` is all one symbols subsection.
    symbols_alone: bool,
    /// Once they have all been given: whether the section goes on after
    /// them, with one that runs past its end or something that isn't one
    /// (or the section is of no known signature, and has none).
    pub cut_off: bool,
}

impl Subsections<'_> {
    pub fn of(data: &[u8]) -> Subsections<'_> {
        let signature = data.first_chunk().map(|b| u32::from_le_bytes(*b));
        let known = matches!(signature, Some(1 | 2 | 4));
        Subsections {
            data,
            at: if known { 4 } else { data.len() },
            symbols_alone: matches!(signature, Some(1 | 2)),
            cut_off: !known && !data.is_empty(),
        }
    }
}

impl Iterator for Subsections<'_> {
    type Item = (u32, std::ops::Range<usize>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.symbols_alone {
            self.symbols_alone = false;
            let from = std::mem::replace(&mut self.at, self.data.len());
            return Some((subsection::DEBUG_S_SYMBOLS, from..self.data.len()));
        }
        while self.at < self.data.len() {
            let u32_at = |at: usize| turbonop_core::u32_le_at(self.data, at);
            let whole = u32_at(self.at)
                .zip(u32_at(self.at + 4))
                .map(|(kind, len)| (kind, self.at + 8..self.at + 8 + len as usize))
                .filter(|(_, range)| range.end <= self.data.len());
            let Some((kind, range)) = whole else {
                self.cut_off = true;
                self.at = self.data.len();
                return None;
            };
            self.at = range.end.next_multiple_of(4);
            if kind & subsection::DEBUG_S_IGNORE == 0 {
                return Some((kind, range));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A debug section's subsections, and whether they are all of it.
    #[test]
    fn subsections_end_where_one_is_damaged() {
        let sub = |kind: u32, len: u32, data: &[u8]| {
            [&kind.to_le_bytes()[..], &len.to_le_bytes()[..], data].concat()
        };
        let of = |signature: u32, rest: &[&[u8]]| {
            let section = [&signature.to_le_bytes()[..], &rest.concat()].concat();
            let mut subsections = Subsections::of(&section);
            let found: Vec<_> = subsections.by_ref().collect();
            (found, subsections.cut_off)
        };
        let (a, b) = (sub(0xF1, 4, &[1; 4]), sub(0xF2, 3, &[2; 3]));
        // (The last one's padding may be missing.)
        assert_eq!(
            of(4, &[&a, &b]),
            (vec![(0xF1, 12..16), (0xF2, 24..27)], false)
        );
        let past_the_end = sub(0xF2, 4, &[2; 3]);
        assert_eq!(of(4, &[&a, &past_the_end]), (vec![(0xF1, 12..16)], true));
        assert_eq!(of(4, &[&a, &[0xF2, 0, 0]]), (vec![(0xF1, 12..16)], true));
        let ignored = sub(0x8000_00F1, 4, &[1; 4]);
        assert_eq!(of(4, &[&ignored, &a]), (vec![(0xF1, 24..28)], false));
        // (An old one, its symbols alone; none; of no known kind; too short.)
        assert_eq!(
            of(2, &[&[7; 6]]),
            (vec![(subsection::DEBUG_S_SYMBOLS, 4..10)], false)
        );
        assert_eq!(of(4, &[]), (vec![], false));
        assert_eq!(of(5, &[&a]), (vec![], true));
        for (section, cut_off) in [(&[][..], false), (&[4, 0][..], true)] {
            let mut subsections = Subsections::of(section);
            assert_eq!(subsections.next(), None);
            assert_eq!(subsections.cut_off, cut_off);
        }
    }
}
