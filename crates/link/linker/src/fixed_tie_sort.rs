//! An in-place sort whose arrangement of equal elements is fixed by a written
//! rule.
//!
//! # Why the ties matter
//!
//! The sort is not stable: elements that compare equal don't keep the order they
//! came in. Where they end up is nevertheless fully determined, and that
//! arrangement is the reason this module exists. A linker whose output must be
//! byte-identical to another linker's has to lay out tied elements in the same
//! order, so replacing this function with a different sort, stable or not, changes
//! the output even though both results are correctly sorted.
//!
//! # What is guaranteed
//!
//! For a comparison that is a consistent weak ordering, [`sort_with_fixed_ties`]
//! leaves the elements in ascending order, with ties placed by the rule below.
//!
//! For any comparison at all, including an inconsistent one, it ends, doesn't
//! itself panic, and leaves a rearrangement of the elements it was given. If the
//! comparison panics, the panic passes through and the slice still holds every
//! element once. Memory beyond the slice is logarithmic in its length, whatever the
//! input.
//!
//! The usual number of comparisons grows as n log n. Some rare inputs need a number
//! that grows as n squared: the rule ties the result to its choice of pivots, so
//! choosing better ones is not possible.
//!
//! # The rule
//!
//! A range of at most eight elements is settled from its last position backwards.
//! Each position is exchanged with the greatest element at or before it, the
//! earliest one if several are greatest.
//!
//! A longer range first has its first, middle and last elements put in order. The
//! middle one is then the pivot. Between the two ends, the elements greater than the
//! pivot that lie too early are exchanged with the others that lie too late, paired
//! from the outside inwards. This leaves a lower part and an upper part. Elements
//! equal to the pivot at the very end of the lower part are final; the rest of the
//! lower part, and the whole of the upper part, are arranged by the same rule.
//!
//! # Origin
//!
//! This module was written from a written description of the order and from observed
//! results (`docs/turbonop-link-tie-order.md`). It was not written from, or checked
//! against, the source of any library.

use std::cmp::Ordering;

/// The longest range that is settled by repeatedly taking the greatest element.
/// The value is part of the rule: a different one gives a different order of ties.
const LONGEST_SHORT_RANGE: usize = 8;

/// Sorts `elements` in ascending order by `compare`, placing elements that compare
/// equal as the [module's rule](self) says.
///
/// `compare` should be a consistent weak ordering. If it isn't, the order of the
/// result is unspecified, but the call still ends and no element is lost or
/// repeated.
pub fn sort_with_fixed_ties<T, F>(elements: &mut [T], mut compare: F)
where
    F: FnMut(&T, &T) -> Ordering,
{
    arrange(elements, &mut compare);
}

/// Arranges one range by the rule.
///
/// Only the shorter of the two remaining parts is handled by a nested call, and it
/// has at most half the elements. The nesting is therefore never deeper than the
/// number of bits in the length, however lopsided the splits are.
fn arrange<T, F>(mut range: &mut [T], compare: &mut F)
where
    F: FnMut(&T, &T) -> Ordering,
{
    while range.len() > LONGEST_SHORT_RANGE {
        let split = split_long_range(range, compare);
        let (before_upper, upper) = range.split_at_mut(split.upper_start);
        let lower = &mut before_upper[..split.lower_length];
        let (shorter, longer) = if lower.len() < upper.len() {
            (lower, upper)
        } else {
            (upper, lower)
        };
        arrange(shorter, compare);
        range = longer;
    }
    arrange_short_range(range, compare);
}

/// Arranges a range of at most [`LONGEST_SHORT_RANGE`] elements.
///
/// The rule is stated as repeated searches for the greatest element, which would
/// take 28 comparisons for eight elements. Instead, every element is first given a
/// rank, with at most 17 comparisons, and the searches then look at the ranks only.
fn arrange_short_range<T, F>(range: &mut [T], compare: &mut F)
where
    F: FnMut(&T, &T) -> Ordering,
{
    if range.len() < 2 {
        return;
    }
    let mut ranks = rank_short_range(range, compare);
    for last in (1..range.len()).rev() {
        let mut greatest = 0;
        for position in 1..=last {
            // Strictly greater, so that the earliest of several ties is kept.
            if ranks[position] > ranks[greatest] {
                greatest = position;
            }
        }
        if greatest != last {
            range.swap(greatest, last);
            ranks.swap(greatest, last);
        }
    }
}

/// Gives each element of a short range a number that orders it among the others:
/// equal elements get equal numbers, and greater elements get greater ones.
fn rank_short_range<T, F>(range: &[T], compare: &mut F) -> [usize; LONGEST_SHORT_RANGE]
where
    F: FnMut(&T, &T) -> Ordering,
{
    let mut ranks = [0; LONGEST_SHORT_RANGE];
    // The position of one element of each rank found so far, in ascending order.
    // One is enough, since elements that tie compare alike with everything else.
    let mut representatives = [0; LONGEST_SHORT_RANGE];
    let mut rank_count = 1;

    for position in 1..range.len() {
        let mut low = 0;
        let mut high = rank_count;
        let mut tied = false;
        while low < high {
            let middle = (low + high) / 2;
            match compare(&range[position], &range[representatives[middle]]) {
                Ordering::Less => high = middle,
                Ordering::Greater => low = middle + 1,
                Ordering::Equal => {
                    low = middle;
                    tied = true;
                    break;
                }
            }
        }

        let rank = low;
        if !tied {
            // A new rank opens between two others, so the ones above it move up.
            for earlier_rank in &mut ranks[..position] {
                *earlier_rank += usize::from(*earlier_rank >= rank);
            }
            representatives.copy_within(low..rank_count, low + 1);
            representatives[low] = position;
            rank_count += 1;
        }
        ranks[position] = rank;
    }
    ranks
}

/// What is left to arrange once a long range has been split. The positions between
/// the two parts are final.
struct Split {
    /// The lower part is this many elements at the start of the range.
    lower_length: usize,
    /// The upper part goes from this position to the end of the range.
    upper_start: usize,
}

/// Chooses the pivot of a long range and moves the elements that are not greater
/// than it before those that are.
///
/// Each element is compared with the pivot only once. That comparison says both
/// which side the element belongs to and whether it ties, so the end of the lower
/// part is known without a second look.
fn split_long_range<T, F>(range: &mut [T], compare: &mut F) -> Split
where
    F: FnMut(&T, &T) -> Ordering,
{
    let middle = range.len() / 2;
    let last = range.len() - 1;
    let first_is_less = order_ends_and_middle(range, middle, last, compare);

    // The pivot is itself among the elements to be moved. Trading places with the
    // first element keeps it still while the others are compared with it. The first
    // element stands in for it meanwhile, and the two trade back at the end.
    range.swap(0, middle);
    let (pivot, others) = range.split_at_mut(1);
    let pivot = &pivot[0];
    let interior = &mut others[..last - 1];
    let mut stand_in = middle - 1;

    // Position 0 of the interior is position 1 of the range. Low elements take their
    // final places from left to right, so the latest one that is strictly less than
    // the pivot marks the end of the lower part.
    let mut lower_length = usize::from(first_is_less);
    let length_through = |interior_position: usize| interior_position + 2;

    // Everything before `left` is low, everything from `right` on is high.
    let mut left = 0;
    let mut right = interior.len();
    'exchanges: loop {
        while left < right {
            // The stand-in is low because the pivot is, so it needs no comparison.
            if left != stand_in {
                match compare(&interior[left], pivot) {
                    Ordering::Less => lower_length = length_through(left),
                    Ordering::Equal => {}
                    Ordering::Greater => break,
                }
            }
            left += 1;
        }

        // Either nothing is left to look at or the element at `left` is high. Find
        // the last low element after it to trade places with.
        loop {
            if right <= left + 1 {
                break 'exchanges;
            }
            right -= 1;
            if right == stand_in {
                stand_in = left;
                break;
            }
            match compare(&interior[right], pivot) {
                Ordering::Less => {
                    lower_length = length_through(left);
                    break;
                }
                Ordering::Equal => break,
                Ordering::Greater => {}
            }
        }
        interior.swap(left, right);
        left += 1;
    }

    range.swap(0, stand_in + 1);
    Split {
        lower_length,
        upper_start: left + 1,
    }
}

/// Puts the first, middle and last elements of a range in ascending order among
/// their three positions, and says whether the first is then strictly less than the
/// middle one.
///
/// Ties keep their order, except that two equal elements followed by a lesser one
/// end up reversed: only the first and the last trade places.
fn order_ends_and_middle<T, F>(range: &mut [T], middle: usize, last: usize, compare: &mut F) -> bool
where
    F: FnMut(&T, &T) -> Ordering,
{
    let first_to_middle = compare(&range[0], &range[middle]);
    let middle_to_last = compare(&range[middle], &range[last]);

    match (first_to_middle, middle_to_last) {
        (Ordering::Less | Ordering::Equal, Ordering::Less | Ordering::Equal) => {
            first_to_middle == Ordering::Less
        }
        (Ordering::Equal | Ordering::Greater, Ordering::Greater) => {
            range.swap(0, last);
            true
        }
        (Ordering::Less, Ordering::Greater) => {
            // The middle element is the greatest, so it belongs last.
            let first_to_last = compare(&range[0], &range[last]);
            range.swap(middle, last);
            if first_to_last == Ordering::Greater {
                range.swap(0, middle);
            }
            first_to_last != Ordering::Equal
        }
        (Ordering::Greater, Ordering::Less | Ordering::Equal) => {
            // The middle element is the least, or ties with the last as the least.
            let first_to_last = compare(&range[0], &range[last]);
            range.swap(0, middle);
            if first_to_last == Ordering::Greater {
                range.swap(middle, last);
                middle_to_last == Ordering::Less
            } else {
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Observed results, one sequence to a line: the keys, a bar, and the original
    /// places of the elements in their final order.
    const RECORDED_RESULTS: &str = include_str!("fixed_tie_sort_vectors.txt");

    /// A key and the place it came from. It has no `Clone` on purpose: the sort must
    /// not need it.
    #[derive(Debug, PartialEq)]
    struct Element {
        key: u32,
        place: usize,
    }

    fn elements_with_keys(keys: &[u32]) -> Vec<Element> {
        keys.iter()
            .enumerate()
            .map(|(place, &key)| Element { key, place })
            .collect()
    }

    fn places(elements: &[Element]) -> Vec<usize> {
        elements.iter().map(|element| element.place).collect()
    }

    fn sorted_places(keys: &[u32]) -> Vec<usize> {
        let mut elements = elements_with_keys(keys);
        sort_with_fixed_ties(&mut elements, |a, b| a.key.cmp(&b.key));
        places(&elements)
    }

    fn assert_has_every_place(mut places: Vec<usize>) {
        places.sort_unstable();
        assert!(places.iter().copied().eq(0..places.len()));
    }

    /// Follows the rule word for word, with no regard for speed, to check the real
    /// function against.
    fn places_by_the_letter(keys: &[u32]) -> Vec<usize> {
        let mut elements = elements_with_keys(keys);
        let mut waiting = vec![(0, keys.len())];
        while let Some((start, end)) = waiting.pop() {
            let range = &mut elements[start..end];
            if range.len() <= 8 {
                for last in (1..range.len()).rev() {
                    let greatest = range[..=last].iter().map(|e| e.key).max().unwrap();
                    let earliest = range.iter().position(|e| e.key == greatest).unwrap();
                    range.swap(earliest, last);
                }
                continue;
            }

            let (middle, last) = (range.len() / 2, range.len() - 1);
            let (x, y, z) = (range[0].key, range[middle].key, range[last].key);
            if x == y && y > z {
                range.swap(0, last);
            } else {
                // A stable sort of three, by exchanging neighbours.
                for (one, next) in [(0, middle), (middle, last), (0, middle)] {
                    if range[one].key > range[next].key {
                        range.swap(one, next);
                    }
                }
            }
            let pivot = range[middle].key;
            let low_count = range[1..last].iter().filter(|e| e.key <= pivot).count();
            let early: Vec<usize> = (1..=low_count).filter(|&p| range[p].key > pivot).collect();
            let late: Vec<usize> = (low_count + 1..last)
                .filter(|&p| range[p].key <= pivot)
                .collect();
            assert_eq!(early.len(), late.len());
            for (&high, &low) in early.iter().zip(late.iter().rev()) {
                range.swap(high, low);
            }
            let lower_length = range[..=low_count]
                .iter()
                .rposition(|e| e.key < pivot)
                .map_or(0, |position| position + 1);
            waiting.push((start, start + lower_length));
            waiting.push((start + low_count + 1, end));
        }
        places(&elements)
    }

    /// A small generator of repeatable numbers, so that a failure can be repeated.
    struct Numbers(u64);

    impl Numbers {
        fn below(&mut self, limit: u32) -> u32 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            u32::try_from((self.0 >> 33) % u64::from(limit)).expect("below a u32")
        }
    }

    /// Makes keys that split as badly as the rule allows.
    ///
    /// The keys are chosen while a sort runs: an element's key stays undecided, and
    /// greater than every decided one, until a comparison of two undecided elements
    /// forces one of them to be decided. The element last seen against a decided one
    /// is probably the pivot, so it is the one decided, as the least remaining.
    fn unfavourable_keys(length: usize) -> Vec<u32> {
        const UNDECIDED: u32 = u32::MAX;
        let mut keys = vec![UNDECIDED; length];
        let mut next_key = 0;
        let mut probable_pivot = 0;
        let mut order: Vec<usize> = (0..length).collect();
        sort_with_fixed_ties(&mut order, |&a, &b| {
            if keys[a] == UNDECIDED && keys[b] == UNDECIDED {
                let decided = if a == probable_pivot { a } else { b };
                keys[decided] = next_key;
                next_key += 1;
            }
            if keys[a] == UNDECIDED {
                probable_pivot = a;
            } else if keys[b] == UNDECIDED {
                probable_pivot = b;
            }
            keys[a].cmp(&keys[b])
        });
        keys
    }

    #[test]
    fn four_ties() {
        assert_eq!(sorted_places(&[1, 1, 1, 1]), [1, 2, 3, 0]);
    }

    #[test]
    fn ten_elements_where_the_pivot_moves() {
        assert_eq!(
            sorted_places(&[2, 1, 2, 3, 2, 1, 3, 2, 3, 1]),
            [5, 1, 9, 4, 2, 7, 0, 8, 6, 3]
        );
    }

    #[test]
    fn eleven_elements_with_ties_set_aside() {
        assert_eq!(
            sorted_places(&[5, 9, 5, 2, 8, 5, 5, 7, 3, 1, 6]),
            [9, 3, 8, 2, 0, 5, 6, 10, 7, 4, 1]
        );
    }

    #[test]
    fn no_elements_and_one_element_need_no_comparison() {
        for length in 0..2 {
            let mut elements = elements_with_keys(&vec![7; length]);
            sort_with_fixed_ties(&mut elements, |_, _| panic!("nothing to compare"));
            assert_eq!(elements.len(), length);
        }
    }

    #[test]
    fn all_equal_on_both_sides_of_the_length_limit() {
        assert_eq!(sorted_places(&[4; 8]), [1, 2, 3, 4, 5, 6, 7, 0]);
        // Everything but the last element ties with the pivot and is final at once.
        assert_eq!(sorted_places(&[4; 9]), [0, 1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn every_outcome_of_ordering_the_ends_and_the_middle() {
        for pattern in 0..27 {
            let mut keys = [1; 9];
            keys[0] = pattern % 3;
            keys[4] = pattern / 3 % 3;
            keys[8] = pattern / 9;
            assert_eq!(sorted_places(&keys), places_by_the_letter(&keys));
        }
    }

    #[test]
    fn recorded_results() {
        let numbers = |text: &str| -> Vec<u32> {
            text.split_whitespace()
                .map(|number| number.parse().unwrap())
                .collect()
        };
        let mut checked = 0;
        for line in RECORDED_RESULTS.lines() {
            let (keys, order) = line.split_once('|').unwrap();
            let keys = numbers(keys);
            let order: Vec<usize> = numbers(order).iter().map(|&p| p as usize).collect();
            assert_eq!(sorted_places(&keys), order, "keys {keys:?}");
            checked += 1;
        }
        assert!(checked > 500);
    }

    #[test]
    fn agrees_with_the_rule_followed_by_the_letter() {
        let mut numbers = Numbers(1);
        for length in 0..300 {
            for distinct in [1, 2, 3, 7, 20, 1000] {
                let keys: Vec<u32> = (0..length).map(|_| numbers.below(distinct)).collect();
                assert_eq!(
                    sorted_places(&keys),
                    places_by_the_letter(&keys),
                    "keys {keys:?}"
                );
            }
        }
    }

    #[test]
    fn unfavourable_input_needs_little_stack() {
        // A call nested once for each split would need far more than this.
        std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(|| {
                let keys = unfavourable_keys(6000);
                let mut comparisons = 0_u64;
                let mut elements = elements_with_keys(&keys);
                sort_with_fixed_ties(&mut elements, |a, b| {
                    comparisons += 1;
                    a.key.cmp(&b.key)
                });
                assert!(comparisons > 1_000_000, "the input was not unfavourable");
                assert_eq!(places(&elements), places_by_the_letter(&keys));
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn inconsistent_comparisons_end_and_lose_nothing() {
        let outcomes = [Ordering::Less, Ordering::Equal, Ordering::Greater];
        for length in (0..40).chain([1000, 3000]) {
            let keys = vec![0; length];
            for outcome in outcomes {
                let mut elements = elements_with_keys(&keys);
                sort_with_fixed_ties(&mut elements, |_, _| outcome);
                assert_has_every_place(places(&elements));
            }
            for seed in 0..20 {
                let mut numbers = Numbers(seed);
                let mut elements = elements_with_keys(&keys);
                sort_with_fixed_ties(&mut elements, |_, _| outcomes[numbers.below(3) as usize]);
                assert_has_every_place(places(&elements));
            }
        }
    }

    #[test]
    fn comparison_that_panics_loses_nothing() {
        for allowed in 0..400 {
            let elements = RefCell::new(elements_with_keys(&unfavourable_keys(60)));
            let mut remaining = allowed;
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                sort_with_fixed_ties(&mut elements.borrow_mut(), |a, b| {
                    if remaining == 0 {
                        // Unlike `panic!`, this doesn't fill the output with reports.
                        std::panic::resume_unwind(Box::new(()));
                    }
                    remaining -= 1;
                    a.key.cmp(&b.key)
                });
            }));
            assert_has_every_place(places(&elements.borrow()));
        }
    }

    #[test]
    fn elements_that_own_memory_and_elements_without_size() {
        let mut boxes: Vec<Box<Element>> = elements_with_keys(&[3, 1, 2, 1, 3, 2, 1, 0, 2, 1])
            .into_iter()
            .map(Box::new)
            .collect();
        sort_with_fixed_ties(&mut boxes, |a, b| a.key.cmp(&b.key));
        assert!(boxes.is_sorted_by_key(|element| element.key));

        let mut nothings = [(); 100];
        sort_with_fixed_ties(&mut nothings, |_, _| Ordering::Equal);
    }

    #[test]
    fn random_keys_need_few_comparisons() {
        let mut numbers = Numbers(5);
        let mut keys: Vec<u32> = (0..10_000).map(|_| numbers.below(1 << 30)).collect();
        let mut comparisons = 0;
        sort_with_fixed_ties(&mut keys, |a, b| {
            comparisons += 1;
            a.cmp(b)
        });
        assert!(keys.is_sorted());
        assert!(comparisons < 160_000, "{comparisons} comparisons");
    }
}
