//! The forms the EH table encoders write: functions' tables built as
//! values, encoded where a little image of their own puts them, and read
//! back with [`Fh3Tables::read`] and [`Fh4Tables::read`] (every kind of
//! field, the separated FH4 functions and exception specifications
//! testdata lacks included); and values the encoders refuse.

use turbonop_pe_image::eh_tables::{
    EhReference, EhSource, EhTableError, EhTarget, Fh3CatchHandler, Fh3ExceptionSpecification,
    Fh3FuncInfo, Fh3IpState, Fh3Tables, Fh3TryBlock, Fh3UnwindMapEntry, Fh4CatchHandler,
    Fh4Continuations, Fh4FuncInfo, Fh4IpState, Fh4IpToState, Fh4Segment, Fh4Tables, Fh4TryBlock,
    Fh4UnwindAction, Fh4UnwindEntry, Located, ScopeTable, encode_fh3_records,
};

/// Tables laid out one after another, from address 0x100 (a field's value
/// is the address it refers to, as an image's RVA is).
#[derive(Default)]
struct Image {
    bytes: Vec<u8>,
    /// Every reference the encoders listed: its address and target.
    references: Vec<(u32, EhTarget)>,
}

const BASE: u32 = 0x100;

impl Image {
    /// Where the next table goes.
    fn next(&self) -> u32 {
        BASE + u32::try_from(self.bytes.len()).unwrap()
    }

    /// Adds a table with `encode`; gives its address.
    fn add(
        &mut self,
        encode: impl FnOnce(&mut Vec<u8>) -> Result<Vec<EhReference>, EhTableError>,
    ) -> u32 {
        let at = self.next();
        let references = encode(&mut self.bytes).expect("encoded");
        self.references
            .extend(references.iter().map(|r| (at + r.offset, r.target)));
        // (Some space between, as a linker leaves.)
        self.bytes.extend_from_slice(&[0xCC; 3]);
        at
    }

    fn word(&self, at: u32) -> u32 {
        let i = (at - BASE) as usize;
        u32::from_le_bytes(self.bytes[i..i + 4].try_into().unwrap())
    }
}

impl EhSource for Image {
    type Place = u32;

    fn bytes(&self, place: u32) -> Option<&[u8]> {
        self.bytes
            .get(usize::try_from(place.checked_sub(BASE)?).ok()?..)
    }

    fn follow(&self, _: u32, _: u32, value: u32) -> Option<u32> {
        (value != 0).then_some(value)
    }
}

fn located<T>(place: u32, value: T) -> Located<u32, T> {
    Located { place, value }
}

#[test]
fn fh3_tables_read_back_as_built() {
    let mut image = Image::default();
    let unwind_map = vec![
        Fh3UnwindMapEntry {
            to_state: -1,
            action: 0x5000,
        },
        Fh3UnwindMapEntry {
            to_state: 0,
            action: 0,
        },
        Fh3UnwindMapEntry {
            to_state: 1,
            action: 0x5010,
        },
    ];
    let catches = vec![
        Fh3CatchHandler {
            adjectives: 8,
            type_descriptor: 0x7000,
            catch_object: 0x40,
            handler: 0x5100,
            frame: 0x38,
        },
        Fh3CatchHandler {
            adjectives: 0x40,
            type_descriptor: 0,
            catch_object: 0,
            handler: 0x5180,
            frame: 0x38,
        },
    ];
    let types = vec![Fh3CatchHandler {
        type_descriptor: 0x7100,
        ..Fh3CatchHandler::default()
    }];
    let ip_map = vec![
        Fh3IpState {
            ip: 0x4000,
            state: -1,
        },
        Fh3IpState {
            ip: 0x4010,
            state: 0,
        },
        Fh3IpState {
            ip: 0x4030,
            state: 2,
        },
    ];
    let unwind_at = image.add(|out| encode_fh3_records(&unwind_map, out));
    let handlers_at = image.add(|out| encode_fh3_records(&catches, out));
    let try_blocks = vec![Fh3TryBlock {
        try_low: 0,
        try_high: 1,
        catch_high: 2,
        catch_count: 2,
        handler_array: handlers_at,
    }];
    let try_at = image.add(|out| encode_fh3_records(&try_blocks, out));
    let ip_at = image.add(|out| encode_fh3_records(&ip_map, out));
    let types_at = image.add(|out| encode_fh3_records(&types, out));
    let specification = Fh3ExceptionSpecification {
        count: 1,
        type_array: types_at,
    };
    let specification_at = image.add(|out| encode_fh3_records(&[specification], out));
    let info = Fh3FuncInfo {
        bbt_flags: 0,
        max_state: 3,
        unwind_map: unwind_at,
        try_block_count: 1,
        try_block_map: try_at,
        ip_to_state_count: 3,
        ip_to_state_map: ip_at,
        unwind_help: 0x60,
        exception_specification: Some(specification_at),
        eh_flags: Some(1),
    };
    assert_eq!(info.magic(), Ok(0x1993_0522));
    let info_at = image.add(|out| info.encode(out));
    let tables = Fh3Tables::read(&image, info_at).expect("read");
    assert_eq!(
        tables,
        Fh3Tables {
            func_info: located(info_at, info),
            unwind_map: Some(located(unwind_at, unwind_map)),
            try_block_map: Some(located(try_at, try_blocks)),
            handler_arrays: vec![Some(located(handlers_at, catches))],
            ip_to_state_map: Some(located(ip_at, ip_map)),
            exception_specification: Some(located(specification_at, specification)),
            exception_specification_types: Some(located(types_at, types)),
        }
    );
    // Every reference the encoders listed holds what it refers to.
    for &(at, target) in &image.references {
        let value = image.word(at);
        let expected: &[u32] = match target {
            EhTarget::UnwindMap => &[unwind_at],
            EhTarget::TryBlockMap => &[try_at],
            EhTarget::IpToStateMap => &[ip_at],
            EhTarget::HandlerArray => &[handlers_at, types_at],
            EhTarget::ExceptionSpecification => &[specification_at],
            EhTarget::TypeDescriptor => &[0, 0x7000, 0x7100],
            EhTarget::Handler => &[0, 0x5000, 0x5010, 0x5100, 0x5180],
            EhTarget::Code => &[0x4000, 0x4010, 0x4030],
            EhTarget::SegmentMap => &[],
        };
        assert!(
            expected.contains(&value),
            "{target:?} at {at:#x}: {value:#x}"
        );
    }
    assert_eq!(image.references.len(), 4 + 3 + 1 + 4 + 3 + 2 + 1);

    // Older versions are shorter.
    let vc6 = Fh3FuncInfo {
        exception_specification: None,
        eh_flags: None,
        ..info
    };
    let mut out = Vec::new();
    vc6.encode(&mut out).expect("encoded");
    assert_eq!((out.len(), vc6.encoded_len()), (32, 32));
    assert_eq!(&out[..4], &0x1993_0520u32.to_le_bytes());
    assert_eq!(Fh3FuncInfo::decode(&out), Ok(vc6));
    assert!(
        Fh3FuncInfo {
            exception_specification: None,
            ..info
        }
        .encode(&mut out)
        .is_err()
    );
    // An unknown magic number isn't a FuncInfo.
    assert!(Fh3FuncInfo::decode(&[0x23, 0x05, 0x93, 0x19, 0, 0, 0, 0]).is_err());
}

#[test]
fn fh4_tables_read_back_as_built() {
    for separated in [false, true] {
        let mut image = Image::default();
        let unwind_map = vec![
            Fh4UnwindEntry {
                to_state: -1,
                action: Fh4UnwindAction::DestroyObject {
                    destructor: 0x5000,
                    object: 0x48,
                },
            },
            Fh4UnwindEntry {
                to_state: 0,
                action: Fh4UnwindAction::None,
            },
            Fh4UnwindEntry {
                to_state: 1,
                action: Fh4UnwindAction::DestroyObjectPointer {
                    destructor: 0x5010,
                    object: 0x1_0000,
                },
            },
            Fh4UnwindEntry {
                to_state: 0,
                action: Fh4UnwindAction::Call { function: 0x5020 },
            },
        ];
        let catches = vec![
            Fh4CatchHandler {
                adjectives: Some(8),
                type_descriptor: Some(0x7000),
                catch_object: Some(0x40),
                handler: 0x5100,
                continuations: Fh4Continuations::Offsets(vec![0x30, 0x2_0000]),
            },
            Fh4CatchHandler {
                adjectives: None,
                type_descriptor: None,
                catch_object: None,
                handler: 0x5180,
                continuations: Fh4Continuations::Addresses(vec![0x4040]),
            },
            Fh4CatchHandler {
                handler: 0x5200,
                continuations: Fh4Continuations::Addresses(vec![]),
                ..Fh4CatchHandler::default()
            },
        ];
        let ip_map = vec![
            Fh4IpState {
                offset: 0x10,
                state: 0,
            },
            Fh4IpState {
                offset: 0x200,
                state: 3,
            },
            Fh4IpState {
                offset: 0x5_0000,
                state: -1,
            },
        ];
        let unwind_at = image.add(|out| Fh4UnwindEntry::encode_map(&unwind_map, out));
        let handlers_at = image.add(|out| Fh4CatchHandler::encode_array(&catches, out));
        let try_blocks = vec![Fh4TryBlock {
            try_low: 0,
            try_high: 1,
            catch_high: 3,
            handler_array: handlers_at,
        }];
        let try_at = image.add(|out| Fh4TryBlock::encode_map(&try_blocks, out));
        let ip_at = image.add(|out| Fh4IpState::encode_map(&ip_map, out).map(|()| vec![]));
        let mut ip_maps = vec![ip_at];
        let (map_at, ip_to_state) = if separated {
            let cold = vec![Fh4IpState {
                offset: 0,
                state: 2,
            }];
            let cold_at = image.add(|out| Fh4IpState::encode_map(&cold, out).map(|()| vec![]));
            ip_maps.push(cold_at);
            let segments = vec![
                Fh4Segment {
                    start: 0x4000,
                    ip_to_state_map: ip_at,
                },
                Fh4Segment {
                    start: 0x6000,
                    ip_to_state_map: cold_at,
                },
            ];
            let segments_at = image.add(|out| Fh4Segment::encode_map(&segments, out));
            (
                segments_at,
                Fh4IpToState::Separated {
                    segment_map: located(segments_at, segments),
                    maps: vec![located(ip_at, ip_map), located(cold_at, cold)],
                },
            )
        } else {
            (ip_at, Fh4IpToState::Map(located(ip_at, ip_map)))
        };
        let info = Fh4FuncInfo {
            separated,
            ehs: true,
            noexcept: false,
            bbt_flags: Some(0x200),
            unwind_map: Some(unwind_at),
            try_block_map: Some(try_at),
            ip_to_state_map: map_at,
            frame_offset: Some(0x58),
        };
        let info_at = image.add(|out| Ok(info.encode(out)));
        assert_eq!(info.encoded_len(), 1 + 2 + 4 + 4 + 4 + 1);
        let tables = Fh4Tables::read(&image, info_at).expect("read");
        assert_eq!(
            tables,
            Fh4Tables {
                func_info: located(info_at, info),
                unwind_map: Some(located(unwind_at, unwind_map)),
                try_block_map: Some(located(try_at, try_blocks)),
                handler_arrays: vec![located(handlers_at, catches)],
                ip_to_state,
            }
        );
        for &(at, target) in &image.references {
            let value = image.word(at);
            let expected: &[u32] = match target {
                EhTarget::UnwindMap => &[unwind_at],
                EhTarget::TryBlockMap => &[try_at],
                EhTarget::IpToStateMap => &ip_maps,
                EhTarget::SegmentMap => &[map_at],
                EhTarget::HandlerArray => &[handlers_at],
                EhTarget::TypeDescriptor => &[0x7000],
                EhTarget::Handler => &[0x5000, 0x5010, 0x5020, 0x5100, 0x5180, 0x5200],
                EhTarget::Code => &[0x4000, 0x4040, 0x6000],
                EhTarget::ExceptionSpecification => &[],
            };
            assert!(
                expected.contains(&value),
                "{target:?} at {at:#x}: {value:#x}"
            );
        }
    }
}

#[test]
fn fh4_unwind_entries_go_back_to_earlier_states() {
    // The next state is stored as a distance back: to the map's start for
    // -1, to an earlier entry's for the others.
    let entries = [
        Fh4UnwindEntry {
            to_state: -1,
            action: Fh4UnwindAction::None,
        },
        Fh4UnwindEntry {
            to_state: 0,
            action: Fh4UnwindAction::None,
        },
    ];
    let mut out = Vec::new();
    Fh4UnwindEntry::encode_map(&entries, &mut out).expect("encoded");
    // Count 2; entry 0 at 1, back 1 (to 0); entry 1 at 2, back 1 (to 1).
    assert_eq!(out, [2 << 1, (1 << 2) << 1, (1 << 2) << 1]);
    assert_eq!(Fh4UnwindEntry::decode_map(&out), Ok((entries.to_vec(), 3)));
    // Forward, or to itself: refused.
    for to_state in [1, 2, -2] {
        let entries = [
            Fh4UnwindEntry {
                to_state,
                action: Fh4UnwindAction::None,
            },
            entries[1],
        ];
        assert!(Fh4UnwindEntry::encode_map(&entries, &mut Vec::new()).is_err());
    }
    // A distance into the middle of an entry isn't to an entry: count 2;
    // entry 0 (at 1) a call, back 1; entry 1 (at 6) back 3, into entry 0's
    // address.
    let bytes = [2 << 1, (1 << 2 | 3) << 1, 0, 0x10, 0, 0, (3 << 2) << 1];
    assert!(matches!(
        Fh4UnwindEntry::decode_map(&bytes),
        Err(EhTableError::Unsupported(_))
    ));
}

#[test]
fn fh4_values_the_encoders_refuse() {
    // Three continuations; a reserved header bit; a reserved count.
    let handler = Fh4CatchHandler {
        continuations: Fh4Continuations::Offsets(vec![1, 2, 3]),
        ..Fh4CatchHandler::default()
    };
    assert!(Fh4CatchHandler::encode_array(&[handler], &mut Vec::new()).is_err());
    assert!(Fh4FuncInfo::decode(&[0x80, 0, 0, 0, 0]).is_err());
    assert!(matches!(
        Fh4CatchHandler::decode_array(&[2, 0x30, 0, 0, 0, 0]),
        Err(EhTableError::Unsupported(_))
    ));
    // A count past the bytes.
    assert_eq!(
        Fh4IpState::decode_map(&[0x7F << 1, 0, 0]),
        Err(EhTableError::Truncated)
    );
}

#[test]
fn scope_tables_round_trip_and_list_their_references() {
    let bytes: Vec<u8> = [2u32, 0x1010, 0x1020, 1, 0x1030, 0x1000, 0x1040, 0x2000, 0]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .chain([0xAA; 8]) // (A GS handler's data after it.)
        .collect();
    let table = ScopeTable::decode(&bytes).expect("decoded");
    assert_eq!(table.scopes.len(), 2);
    let mut out = Vec::new();
    let references = table.encode(&mut out).expect("encoded");
    assert_eq!(out, bytes[..36]);
    let offsets: Vec<u32> = references.iter().map(|r| r.offset).collect();
    assert_eq!(offsets, [4, 8, 12, 16, 20, 24, 28, 32]);
    assert_eq!(references[2].target, EhTarget::Handler);
    assert_eq!(
        ScopeTable::decode(&[3, 0, 0, 0, 0, 0]),
        Err(EhTableError::Truncated)
    );
}
