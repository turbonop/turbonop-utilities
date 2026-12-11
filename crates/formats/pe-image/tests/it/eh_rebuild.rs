//! IP-to-state maps and scope tables rebuilt for functions whose blocks
//! are shuffled: synthetic functions of blocks of instructions, each
//! instruction in a state (and in nested `__try` scopes), shuffled with
//! the entry block first and a jump added after each block that no longer
//! falls through. The rebuilt tables, encoded and decoded again, give each
//! instruction's new address what the original tables give its old one.
//!
//! (The same over the maps and scope tables of real images, cut and
//! shuffled: `eh_round_trip`.)

#![allow(
    clippy::cast_possible_truncation,
    reason = "pseudo-random numbers and test-sized offsets, truncated on purpose"
)]

use turbonop_pe_image::eh_tables::{
    Fh3IpState, Fh4IpState, PlacedScope, Scope, ScopeTable, StateRange, decode_fh3_records,
    encode_fh3_records, fh3_ip_to_state_map, fh4_ip_to_state_map, state_at,
};

/// A pseudo-random sequence (xorshift), the same for a seed.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u32) -> u32 {
        (self.next() % u64::from(n.max(1))) as u32
    }
}

/// An instruction: its length, its state, and the scopes (by index) it is
/// in.
#[derive(Clone)]
struct Instruction {
    length: u32,
    state: i32,
    scopes: Vec<usize>,
}

/// A synthetic function: blocks of instructions, in the original order,
/// each falling through to the next; and its `__try` scopes, outermost
/// first, each a run of blocks (nested ones inside the others).
struct Function {
    blocks: Vec<Vec<Instruction>>,
    /// Each scope's handler and jump target.
    scopes: Vec<(u32, u32)>,
}

impl Function {
    fn new(random: &mut Random) -> Function {
        let count = 1 + random.below(24) as usize;
        let mut blocks = Vec::with_capacity(count);
        let mut state = -1;
        for _ in 0..count {
            let length = 1 + random.below(12) as usize;
            let mut block = Vec::with_capacity(length);
            for _ in 0..length {
                // States change now and then (a call in a try block, an
                // object's lifetime), up and down.
                if random.below(4) == 0 {
                    state = random.below(6) as i32 - 1;
                }
                block.push(Instruction {
                    length: 1 + random.below(15),
                    state,
                    scopes: Vec::new(),
                });
            }
            blocks.push(block);
        }
        // Nested scopes: each over a run of blocks inside the previous one.
        let mut scopes = Vec::new();
        let (mut first, mut last) = (0, count);
        while last - first > 1 && random.below(3) != 0 {
            first += random.below((last - first) as u32 / 2) as usize;
            last -= random.below((last - first) as u32 / 2) as usize;
            let index = scopes.len();
            let handler = if random.below(2) == 0 {
                1
            } else {
                0x9000 + 16 * index as u32
            };
            let jump_target = if random.below(4) == 0 {
                0
            } else {
                0x8000 + 16 * index as u32
            };
            scopes.push((handler, jump_target));
            for block in &mut blocks[first..last] {
                for instruction in block {
                    instruction.scopes.push(index);
                }
            }
        }
        Function { blocks, scopes }
    }
}

/// An instruction placed: its old address, its new one, and what it is.
struct Placed {
    old: Option<u32>,
    new: u32,
    instruction: Instruction,
}

/// Lays out `function`'s blocks in `order` from `base`, with a jump (in
/// the state and scopes of the block's last instruction) after each block
/// whose successor no longer follows it. Gives every instruction, old
/// address and new (none for the jumps).
fn lay_out(function: &Function, order: &[usize], base: u32) -> Vec<Placed> {
    let mut old = Vec::new();
    let mut at = base;
    for block in &function.blocks {
        old.push(at);
        at += block.iter().map(|i| i.length).sum::<u32>();
    }
    let mut placed = Vec::new();
    let mut new = base;
    for (position, &b) in order.iter().enumerate() {
        let mut old_at = old[b];
        for instruction in &function.blocks[b] {
            placed.push(Placed {
                old: Some(old_at),
                new,
                instruction: instruction.clone(),
            });
            old_at += instruction.length;
            new += instruction.length;
        }
        let falls_through = b + 1 < function.blocks.len();
        if falls_through && order.get(position + 1) != Some(&(b + 1)) {
            let last = function.blocks[b].last().expect("a block's instructions");
            placed.push(Placed {
                old: None,
                new,
                instruction: Instruction {
                    length: 5,
                    ..last.clone()
                },
            });
            new += 5;
        }
    }
    placed
}

/// The order: the entry block first, the rest shuffled.
fn shuffled(count: usize, random: &mut Random) -> Vec<usize> {
    let mut order: Vec<usize> = (0..count).collect();
    for i in (2..count).rev() {
        let j = 1 + random.below(i as u32) as usize;
        order.swap(i, j);
    }
    order
}

/// Each instruction's range and state.
fn ranges(placed: &[Placed]) -> Vec<StateRange> {
    placed
        .iter()
        .map(|p| StateRange {
            start: p.new,
            end: p.new + p.instruction.length,
            state: p.instruction.state,
        })
        .collect()
}

/// The scopes of the placed instructions: each scope's pieces.
fn placed_scopes(function: &Function, placed: &[Placed]) -> Vec<PlacedScope> {
    function
        .scopes
        .iter()
        .enumerate()
        .rev() // (Inner scopes first, as the handler searches them.)
        .map(|(index, &(handler, jump_target))| PlacedScope {
            pieces: placed
                .iter()
                .filter(|p| p.instruction.scopes.contains(&index))
                .map(|p| p.new..p.new + p.instruction.length)
                .collect(),
            handler,
            jump_target,
        })
        .collect()
}

#[test]
fn shuffled_functions_keep_their_states_and_scopes() {
    let mut random = Random(0x5EED_CAFE_F00D_1234);
    let (mut instructions, mut moved, mut scoped) = (0usize, 0usize, 0usize);
    for _ in 0..4000 {
        let function = Function::new(&mut random);
        let base = 0x1000 + 16 * random.below(0x1000);
        let identity: Vec<usize> = (0..function.blocks.len()).collect();
        let original = lay_out(&function, &identity, base);
        let order = shuffled(function.blocks.len(), &mut random);
        let now = lay_out(&function, &order, base);
        moved += usize::from(order != identity);

        // FH3: image-relative, as records; FH4: from the function's start,
        // compressed. Both encoded and decoded again.
        let fh3 = |placed: &[Placed]| -> Vec<(u32, i32)> {
            let map = fh3_ip_to_state_map(&ranges(placed)).expect("a map");
            let mut bytes = Vec::new();
            let references = encode_fh3_records(&map, &mut bytes).expect("encoded");
            assert_eq!(references.len(), map.len());
            let count = u32::try_from(map.len()).unwrap();
            let decoded: Vec<Fh3IpState> = decode_fh3_records(&bytes, count).expect("decoded");
            assert_eq!(decoded, map);
            assert!(
                decoded
                    .windows(2)
                    .all(|w| w[0].ip < w[1].ip && w[0].state != w[1].state)
            );
            decoded.iter().map(|e| (e.ip, e.state)).collect()
        };
        let fh4 = |placed: &[Placed]| -> Vec<(u32, i32)> {
            let relative: Vec<StateRange> = ranges(placed)
                .into_iter()
                .map(|r| StateRange {
                    start: r.start - base,
                    end: r.end - base,
                    ..r
                })
                .collect();
            let map = fh4_ip_to_state_map(&relative).expect("a map");
            let mut bytes = Vec::new();
            Fh4IpState::encode_map(&map, &mut bytes).expect("encoded");
            let (decoded, len) = Fh4IpState::decode_map(&bytes).expect("decoded");
            assert_eq!((&decoded, len), (&map, bytes.len()));
            decoded.iter().map(|e| (e.offset + base, e.state)).collect()
        };
        let scopes = |placed: &[Placed]| -> ScopeTable {
            let table =
                ScopeTable::from_pieces(&placed_scopes(&function, placed)).expect("a table");
            let mut bytes = Vec::new();
            table.encode(&mut bytes).expect("encoded");
            let decoded = ScopeTable::decode(&bytes).expect("decoded");
            assert_eq!(decoded, table);
            decoded
        };
        let in_scopes = |table: &ScopeTable, at: u32| -> Vec<(u32, u32)> {
            table
                .scopes_at(at)
                .map(|s: &Scope| (s.handler, s.jump_target))
                .collect()
        };
        let (fh3_before, fh3_after) = (fh3(&original), fh3(&now));
        let (fh4_before, fh4_after) = (fh4(&original), fh4(&now));
        let (scopes_before, scopes_after) = (scopes(&original), scopes(&now));
        // (Laid out in order, nothing moved: each scope is one piece.)
        assert_eq!(
            scopes_before.scopes.len(),
            function.scopes.len(),
            "{scopes_before:?}"
        );
        let old_address: std::collections::HashMap<u32, u32> = original
            .iter()
            .filter_map(|p| p.old.map(|old| (old, p.new)))
            .collect();
        for p in &now {
            let state = p.instruction.state;
            // Every byte of the instruction.
            for delta in 0..p.instruction.length {
                let new = p.new + delta;
                assert_eq!(state_at(fh3_after.iter().copied(), new), state);
                assert_eq!(state_at(fh4_after.iter().copied(), new), state);
            }
            let Some(old) = p.old else {
                // (A jump added: in its block's state and scopes.)
                continue;
            };
            let before = old_address[&old];
            assert_eq!(state_at(fh3_before.iter().copied(), before), state);
            assert_eq!(state_at(fh4_before.iter().copied(), before), state);
            assert_eq!(
                in_scopes(&scopes_after, p.new),
                in_scopes(&scopes_before, before),
                "{scopes_before:?} as {scopes_after:?}"
            );
            instructions += 1;
            scoped += usize::from(!p.instruction.scopes.is_empty());
        }
        // Past the function's end, the last state goes on, and no scope.
        let end = now.last().map_or(base, |p| p.new + p.instruction.length);
        assert!(in_scopes(&scopes_after, end).is_empty());
    }
    assert!(instructions > 100_000 && moved > 3000 && scoped > 10_000);
}

#[test]
fn a_scope_split_in_pieces_keeps_its_place_in_the_search_order() {
    // An inner scope (0x10 to 0x20) inside an outer one (0x00 to 0x40),
    // with the code from 0x18 to 0x30 moved to the end (0x50).
    let placed = [
        PlacedScope {
            pieces: vec![0x10..0x18, 0x50..0x58],
            handler: 0x9000,
            jump_target: 0x8000,
        },
        PlacedScope {
            pieces: vec![0x00..0x18, 0x50..0x68, 0x30..0x40, 0x18..0x18],
            handler: 0x9100,
            jump_target: 0,
        },
    ];
    let table = ScopeTable::from_pieces(&placed).expect("a table");
    let scope = |begin, end, handler, jump_target| Scope {
        begin,
        end,
        handler,
        jump_target,
    };
    assert_eq!(
        table.scopes,
        [
            scope(0x10, 0x18, 0x9000, 0x8000),
            scope(0x50, 0x58, 0x9000, 0x8000),
            scope(0x00, 0x18, 0x9100, 0),
            scope(0x30, 0x40, 0x9100, 0),
            scope(0x50, 0x68, 0x9100, 0),
        ]
    );
    let found: Vec<u32> = table.scopes_at(0x52).map(|s| s.handler).collect();
    assert_eq!(found, [0x9000, 0x9100]);
}
