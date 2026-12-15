//! The MSF file made again with no dead blocks ([`msf::compact`]): the
//! streams it gives, its layout (the old one's order, a file with no dead
//! blocks unchanged), and its free block map.

use turbonop_pdb::msf::Msf;
use turbonop_pdb_write::msf::{self, NewStream, Update, UpdateError};

use crate::msf_update::{bytes, expected, file_of, streams_of, u32_at};

/// Checks `new`, compacted from `old` with `streams`: its streams, that
/// every block is used (the superblock, a free block map's, a stream's,
/// the directory's or its block map's), and that its free block map frees
/// only the blocks past the file.
fn check(old: &[u8], streams: &[NewStream<'_>], new: &[u8]) {
    assert_eq!(streams_of(new), expected(&streams_of(old), streams));
    let msf = Msf::parse(new).unwrap();
    let block_size = msf.block_size();
    let num_blocks = u32_at(new, 40);
    assert_eq!(new.len(), num_blocks as usize * block_size as usize);
    assert_eq!(u32_at(new, 36), 1);
    let mut used = vec![false; num_blocks as usize];
    used[0] = true;
    for b in (1..num_blocks).filter(|b| b % block_size == 1 || b % block_size == 2) {
        used[b as usize] = true;
    }
    let mut mark = |b: u32| {
        assert!(
            !std::mem::replace(&mut used[b as usize], true),
            "block {b} used twice"
        );
    };
    for s in 0..u32::try_from(msf.stream_count()).unwrap() {
        for b in msf.stream_blocks(s).unwrap_or_default() {
            mark(b.get());
        }
    }
    let map_block = u32_at(new, 52);
    mark(map_block);
    let dir_count = u32_at(new, 44).div_ceil(block_size);
    for k in 0..dir_count as usize {
        mark(u32_at(
            new,
            map_block as usize * block_size as usize + 4 * k,
        ));
    }
    assert!(used.iter().all(|&u| u), "dead blocks");
    // The free block map: a set bit is free, only past the file.
    for interval in (1..num_blocks).step_by(block_size as usize) {
        let map = &new[interval as usize * block_size as usize..][..block_size as usize];
        for (j, &byte) in map.iter().enumerate() {
            for bit in 0..8 {
                let block =
                    (interval / block_size) * block_size * 8 + u32::try_from(j * 8 + bit).unwrap();
                assert_eq!(byte >> bit & 1 == 1, block >= num_blocks, "block {block}");
            }
        }
    }
}

/// A file with no dead blocks, every stream kept, comes out as it was.
#[test]
fn a_file_with_no_dead_blocks_is_kept_as_it_is() {
    for block_size in [512, 4096] {
        let old: Vec<Vec<u8>> = [0, 300_000, 1000, 512, 0, 7]
            .iter()
            .zip(1..)
            .map(|(&n, seed)| bytes(n, seed))
            .collect();
        let file = file_of(&old, block_size);
        let streams: Vec<NewStream<'_>> = (0..6).map(NewStream::Keep).collect();
        let (new, _) = msf::compact(&file, &streams).unwrap();
        check(&file, &streams, &new);
        assert!(new == file, "block size {block_size}");
    }
}

/// After updates (whose files hold dead blocks: the streams they wrote
/// again, the directories before), a compacted file has none, every kind
/// of new stream reads back, its streams keep their order, and compacting
/// it again changes nothing.
#[test]
fn a_compacted_file_has_no_dead_blocks() {
    let old: Vec<Vec<u8>> = [0, 300_000, 1000, 512, 0, 9000]
        .iter()
        .zip(1..)
        .map(|(&n, seed)| bytes(n, seed))
        .collect();
    let file = file_of(&old, 512);
    let (head, tail, fresh) = (bytes(100, 70), bytes(200_000, 71), bytes(3000, 72));
    let first = [
        NewStream::Fresh(vec![]),
        NewStream::Append {
            old: 1,
            head: &head,
            tail: vec![&tail],
        },
        NewStream::Replace {
            old: 2,
            pieces: vec![&fresh],
        },
        NewStream::Keep(3),
        NewStream::Keep(4),
        NewStream::Keep(5),
    ];
    let update = Update::new(&file, &first).unwrap();
    let mut updated = file.clone();
    updated.resize(usize::try_from(update.len()).unwrap(), 0);
    for w in update.writes() {
        let at = usize::try_from(w.offset).unwrap();
        updated[at..at + w.bytes.len()].copy_from_slice(&w.bytes);
    }
    let (edit, small, more) = (bytes(30, 73), bytes(24, 74), bytes(70_000, 75));
    let streams = [
        NewStream::Fresh(vec![]),
        NewStream::Edit {
            old: 1,
            edits: vec![(5, &edit), (250_000, &edit)],
            tail: vec![&small],
        },
        NewStream::Splice {
            old: 2,
            head: &small,
            keep: 1000,
            tail: vec![&more],
        },
        NewStream::Keep(5),
        NewStream::Replace {
            old: 3,
            pieces: vec![&small],
        },
        NewStream::Fresh(vec![&more, &edit]),
        NewStream::Append {
            old: 4,
            head: &[],
            tail: vec![&small],
        },
    ];
    let (new, layout) = msf::compact(&updated, &streams).unwrap();
    check(&updated, &streams, &new);
    // As large as the file a full link writes of the same streams.
    let whole: Vec<Vec<u8>> = streams_of(&new).into_iter().map(Option::unwrap).collect();
    assert_eq!(new.len(), file_of(&whole, 512).len());
    // A kept stream's blocks in order, a new one's after the old ones'.
    let kept = &layout.blocks[3];
    assert!(kept.windows(2).all(|w| w[0] < w[1]));
    assert!(layout.blocks[5][0] > *layout.blocks[1].iter().max().unwrap());
    // Again: nothing to drop.
    let again: Vec<NewStream<'_>> = (0..7).map(NewStream::Keep).collect();
    let (twice, _) = msf::compact(&new, &again).unwrap();
    assert!(twice == new);
}

/// Streams named wrongly: not in the old file, or twice.
#[test]
fn a_compaction_names_old_streams_rightly() {
    let file = file_of(&[vec![], bytes(10, 1), bytes(5000, 2)], 4096);
    assert!(matches!(
        msf::compact(&file, &[NewStream::Keep(3)]),
        Err(UpdateError::NoSuchStream(3))
    ));
    assert!(matches!(
        msf::compact(&file, &[NewStream::Keep(1), NewStream::Keep(1)]),
        Err(UpdateError::StreamUsedTwice(1))
    ));
    assert!(matches!(
        msf::compact(
            &file,
            &[NewStream::Append {
                old: 1,
                head: &[0; 11],
                tail: vec![]
            }]
        ),
        Err(UpdateError::HeadTooLong { stream: 1, .. })
    ));
}
