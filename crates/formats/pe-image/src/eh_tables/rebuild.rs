//! IP-to-state maps rebuilt for a new layout.
//!
//! An IP-to-state map (FH3's or FH4's) is a list of transitions, sorted by
//! address: the state from an address on, up to the next transition. The
//! state at an address is the last transition's at or before it, or -1
//! before the first, as the C++ EH runtime looks it up ([`state_at`]).
//! After a function's blocks move, each piece of code keeps its state at
//! its new address: [`ip_to_state_transitions`] builds the map from the
//! pieces' ranges and states, in any order.

use alloc::vec::Vec;

use super::{EhTableError, Fh3IpState, Fh4IpState};

/// A range of code, `start` up to `end`, and its state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StateRange {
    pub start: u32,
    pub end: u32,
    pub state: i32,
}

/// The state at `address`, by `transitions` (each an address and the state
/// from there on), as the runtime looks it up: through the transitions in
/// order up to the first past `address`, the state of the one before it,
/// or -1 if there is none.
pub fn state_at(transitions: impl IntoIterator<Item = (u32, i32)>, address: u32) -> i32 {
    let mut state = -1;
    for (at, s) in transitions {
        if address < at {
            break;
        }
        state = s;
    }
    state
}

/// The transitions of an IP-to-state map for code in `ranges`, which may
/// come in any order but mustn't overlap (empty ones are left out): one at
/// the first range's start, then one wherever the state changes, a gap
/// between ranges having state -1. Adjacent ranges with the same state
/// share their transition.
pub fn ip_to_state_transitions(ranges: &[StateRange]) -> Result<Vec<(u32, i32)>, EhTableError> {
    let mut sorted: Vec<StateRange> = ranges.iter().filter(|r| r.start < r.end).copied().collect();
    sorted.sort_unstable_by_key(|r| r.start);
    let mut transitions: Vec<(u32, i32)> = Vec::with_capacity(sorted.len());
    let mut end: Option<u32> = None;
    for range in sorted {
        let state = |t: &Vec<(u32, i32)>| t.last().map(|&(_, s)| s);
        if let Some(end) = end {
            if range.start < end {
                return Err(EhTableError::OutOfRange("overlapping ranges"));
            }
            if range.start > end && state(&transitions) != Some(-1) {
                transitions.push((end, -1));
            }
        }
        if state(&transitions) != Some(range.state) {
            transitions.push((range.start, range.state));
        }
        end = Some(range.end);
    }
    Ok(transitions)
}

/// The ranges a map's `transitions` (sorted) give code up to `end`: from
/// each transition to the next, the last to `end`. Transitions at or past
/// `end` give none.
pub fn state_ranges(transitions: &[(u32, i32)], end: u32) -> Vec<StateRange> {
    let mut ranges = Vec::with_capacity(transitions.len());
    for (i, &(start, state)) in transitions.iter().enumerate() {
        let next = transitions.get(i + 1).map_or(end, |&(at, _)| at.min(end));
        if start < next {
            ranges.push(StateRange {
                start,
                end: next,
                state,
            });
        }
    }
    ranges
}

/// An FH3 IP-to-state map for code in `ranges` (image-relative
/// addresses): see [`ip_to_state_transitions`].
pub fn fh3_ip_to_state_map(ranges: &[StateRange]) -> Result<Vec<Fh3IpState>, EhTableError> {
    Ok(ip_to_state_transitions(ranges)?
        .into_iter()
        .map(|(ip, state)| Fh3IpState { ip, state })
        .collect())
}

/// An FH4 IP-to-state map for code in `ranges` (offsets from the start of
/// the function or its segment): see [`ip_to_state_transitions`].
pub fn fh4_ip_to_state_map(ranges: &[StateRange]) -> Result<Vec<Fh4IpState>, EhTableError> {
    Ok(ip_to_state_transitions(ranges)?
        .into_iter()
        .map(|(offset, state)| Fh4IpState { offset, state })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn range(start: u32, end: u32, state: i32) -> StateRange {
        StateRange { start, end, state }
    }

    #[test]
    fn adjacent_ranges_with_one_state_share_a_transition() {
        let ranges = [
            range(0x20, 0x30, 1),
            range(0x00, 0x10, -1),
            range(0x10, 0x20, 1),
            range(0x30, 0x38, 1),
            range(0x40, 0x50, 0),
            range(0x50, 0x50, 7),
        ];
        assert_eq!(
            ip_to_state_transitions(&ranges),
            Ok(vec![(0x00, -1), (0x10, 1), (0x38, -1), (0x40, 0)])
        );
        assert_eq!(
            ip_to_state_transitions(&[range(0, 8, 0), range(4, 12, 1)]),
            Err(EhTableError::OutOfRange("overlapping ranges"))
        );
        assert_eq!(ip_to_state_transitions(&[]), Ok(vec![]));
    }

    #[test]
    fn ranges_from_transitions_and_back() {
        let transitions = vec![(0x00, -1), (0x10, 1), (0x38, -1), (0x40, 0)];
        let ranges = state_ranges(&transitions, 0x50);
        assert_eq!(ranges.last(), Some(&range(0x40, 0x50, 0)));
        assert_eq!(ip_to_state_transitions(&ranges), Ok(transitions.clone()));
        for address in 0..0x60 {
            let expected = match address {
                0x10..0x38 => 1,
                0x40.. => 0,
                _ => -1,
            };
            assert_eq!(state_at(transitions.iter().copied(), address), expected);
        }
    }
}
