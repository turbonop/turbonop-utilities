//! The MSF file updated in place ([`Update`]): the streams it gives, its
//! crash safety (no block of the old file written but the superblock,
//! last), and its free block maps.

use std::collections::HashSet;

use turbonop_pdb::msf::Msf;
use turbonop_pdb_write::msf::{self, NewStream, Pieces, Update, UpdateError, Write};

/// `len` bytes of a pattern that differs with `seed`.
pub(crate) fn bytes(len: usize, seed: u32) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let x = u32::try_from(i)
                .unwrap()
                .wrapping_add(seed.wrapping_mul(0x9E37_79B9))
                .wrapping_mul(2_654_435_761);
            x.to_le_bytes()[2]
        })
        .collect()
}

/// An MSF file of `streams`, as a full link writes it.
pub(crate) fn file_of(streams: &[Vec<u8>], block_size: u32) -> Vec<u8> {
    let pieces: Vec<Pieces<'_>> = streams.iter().map(|s| vec![s.as_slice()]).collect();
    msf::write(&pieces, block_size).unwrap().0
}

pub(crate) fn u32_at(file: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(file[at..at + 4].try_into().unwrap())
}

/// Every stream of an MSF file (`None`: nil).
pub(crate) fn streams_of(file: &[u8]) -> Vec<Option<Vec<u8>>> {
    let msf = Msf::parse(file).unwrap();
    (0..u32::try_from(msf.stream_count()).unwrap())
        .map(|s| {
            msf.stream_size(s)
                .map(|_| msf.stream(s).unwrap().into_owned())
        })
        .collect()
}

/// Each stream's blocks.
fn blocks_of(msf: &Msf<'_>) -> Vec<Vec<u32>> {
    (0..u32::try_from(msf.stream_count()).unwrap())
        .map(|s| {
            msf.stream_blocks(s)
                .map(|b| b.iter().map(|b| b.get()).collect())
                .unwrap_or_default()
        })
        .collect()
}

/// Every block an MSF file uses for its streams (from stream `first`: 1
/// for those its free block map counts used, stream 0 being free space), its
/// directory and the directory's block map.
fn used_blocks(file: &[u8], first: usize) -> HashSet<u32> {
    let msf = Msf::parse(file).unwrap();
    let block_size = msf.block_size();
    let mut used: HashSet<u32> = blocks_of(&msf).into_iter().skip(first).flatten().collect();
    let map = u32_at(file, 52);
    used.insert(map);
    let dir_blocks = u32_at(file, 44).div_ceil(block_size);
    for i in 0..dir_blocks {
        used.insert(u32_at(file, (map * block_size + 4 * i) as usize));
    }
    used
}

/// `writes` made to `file`, grown to `len`.
fn apply(file: &[u8], writes: &[Write], len: u64) -> Vec<u8> {
    let mut out = file.to_vec();
    out.resize(out.len().max(usize::try_from(len).unwrap()), 0);
    for w in writes {
        let at = usize::try_from(w.offset).unwrap();
        out[at..at + w.bytes.len()].copy_from_slice(&w.bytes);
    }
    out
}

/// What an update must give: each new stream's bytes, from the old
/// file's (`None`: nil).
pub(crate) fn expected(old: &[Option<Vec<u8>>], streams: &[NewStream<'_>]) -> Vec<Option<Vec<u8>>> {
    streams
        .iter()
        .map(|s| match s {
            NewStream::Keep(o) => old[*o as usize].clone(),
            NewStream::Append { old: o, head, tail } => {
                let mut v = old[*o as usize].clone().unwrap();
                v[..head.len()].copy_from_slice(head);
                v.extend(tail.concat());
                Some(v)
            }
            NewStream::Splice {
                old: o,
                head,
                keep,
                tail,
            } => {
                let mut v = old[*o as usize].clone().unwrap();
                v.truncate(*keep);
                v[..head.len()].copy_from_slice(head);
                v.extend(tail.concat());
                Some(v)
            }
            NewStream::Edit {
                old: o,
                edits,
                tail,
            } => {
                let mut v = old[*o as usize].clone().unwrap();
                for &(at, bytes) in edits {
                    v[at..at + bytes.len()].copy_from_slice(bytes);
                }
                v.extend(tail.concat());
                Some(v)
            }
            NewStream::Fresh(pieces) | NewStream::Replace { pieces, .. } => Some(pieces.concat()),
        })
        .collect()
}

/// Updates `old` to `streams` and checks it all: the new file's streams;
/// that no write but the superblock (last) touches a block the old file
/// uses, so that the file before it is still the old one; which blocks
/// are kept; the free block maps. The new file, and the bytes written
/// but the superblock's.
fn update(old: &[u8], streams: &[NewStream<'_>]) -> (Vec<u8>, usize) {
    let old_msf = Msf::parse(old).unwrap();
    let block_size = old_msf.block_size();
    let old_streams = streams_of(old);
    let old_blocks = blocks_of(&old_msf);
    let old_used = used_blocks(old, 0);
    let old_free_map = u32_at(old, 36);
    let old_num_blocks = u32_at(old, 40);
    let update = Update::new(old, streams).unwrap();
    let writes = update.writes();
    let len = update.len();

    // The superblock last, and alone in block 0.
    let (last, rest) = writes.split_last().unwrap();
    assert_eq!(last.offset, 0);
    assert!(last.bytes.len() <= block_size as usize);
    // No other write touches a block the old file uses: its streams',
    // directory's, block map's, superblock, or its free block map's.
    for w in rest {
        assert_eq!(w.offset % u64::from(block_size), 0);
        let first = u32::try_from(w.offset / u64::from(block_size)).unwrap();
        let end = first + u32::try_from(w.bytes.len().div_ceil(block_size as usize)).unwrap();
        for b in first..end {
            assert_ne!(b, 0, "the superblock written early");
            assert!(!old_used.contains(&b), "block {b} of the old file written");
            assert!(
                b >= old_num_blocks || b % block_size != old_free_map,
                "block {b} of the old free block map written"
            );
        }
    }
    // Before the superblock is written, the file is the old one.
    let before = apply(old, rest, len);
    assert_eq!(before[..old.len()].len(), old.len());
    assert_eq!(streams_of(&before), old_streams);
    assert_eq!(&before[..block_size as usize], &old[..block_size as usize]);

    let new = apply(old, &writes, len);
    assert_eq!(new.len() as u64, len);
    let want = expected(&old_streams, streams);
    assert_eq!(streams_of(&new), want);

    // The superblock: the other free block map, the blocks, the
    // directory where the layout says.
    let msf = Msf::parse(&new).unwrap();
    let new_free_map = u32_at(&new, 36);
    assert_eq!(new_free_map, 3 - old_free_map);
    let num_blocks = u32_at(&new, 40);
    assert_eq!(u64::from(num_blocks) * u64::from(block_size), len);
    let new_blocks = blocks_of(&msf);
    let layout = update.layout();
    assert_eq!(&layout.blocks[..streams.len()], &new_blocks[..]);

    // Kept blocks are the old ones; written ones are new: the old file's
    // free blocks, or past its end.
    let old_end =
        old_num_blocks.max(u32::try_from(old.len().div_ceil(block_size as usize)).unwrap());
    for (s, stream) in streams.iter().enumerate() {
        let mine = &new_blocks[s];
        match stream {
            NewStream::Keep(o) => assert_eq!(mine, &old_blocks[*o as usize], "stream {s}"),
            NewStream::Append { old: o, head, tail }
            | NewStream::Splice {
                old: o, head, tail, ..
            } => {
                let whole = old_streams[*o as usize].as_ref().unwrap().len();
                let old_len = match stream {
                    NewStream::Splice { keep, .. } => (*keep).min(whole),
                    _ => whole,
                };
                let theirs = &old_blocks[*o as usize][..old_len.div_ceil(block_size as usize)];
                let partial = !old_len.is_multiple_of(block_size as usize);
                let tail_len: usize = tail.iter().map(|p| p.len()).sum();
                for (i, &b) in mine.iter().enumerate() {
                    let kept = i < theirs.len()
                        && i * (block_size as usize) >= head.len()
                        && !(i + 1 == theirs.len() && partial && tail_len > 0);
                    if kept {
                        assert_eq!(b, theirs[i], "stream {s}, block {i}");
                    } else {
                        assert!(!old_used.contains(&b), "stream {s}, block {i}: {b}");
                    }
                }
            }
            NewStream::Fresh(_) => {
                assert!(mine.iter().all(|&b| !old_used.contains(&b)), "stream {s}");
            }
            // (Kept but the blocks an edit is in, the last partial one when
            // there's a tail, and the tail's.)
            NewStream::Edit {
                old: o,
                edits,
                tail,
            } => {
                let old_len = old_streams[*o as usize].as_ref().unwrap().len();
                let theirs = &old_blocks[*o as usize][..old_len.div_ceil(block_size as usize)];
                let partial = !old_len.is_multiple_of(block_size as usize);
                let tail_len: usize = tail.iter().map(|p| p.len()).sum();
                let bsz = block_size as usize;
                for (i, &b) in mine.iter().enumerate() {
                    let edited = edits.iter().any(|&(at, bytes)| {
                        !bytes.is_empty() && at / bsz <= i && i <= (at + bytes.len() - 1) / bsz
                    });
                    let kept = i < theirs.len()
                        && !edited
                        && !(i + 1 == theirs.len() && partial && tail_len > 0);
                    if kept {
                        assert_eq!(b, theirs[i], "stream {s}, block {i}");
                    } else {
                        assert!(!old_used.contains(&b), "stream {s}, block {i}: {b}");
                    }
                }
            }
            // (Each block kept where the old stream's there has its bytes,
            // else new.)
            NewStream::Replace { old: o, pieces } => {
                let theirs = &old_blocks[*o as usize];
                let was = old_streams[*o as usize].as_ref().unwrap();
                let now = pieces.concat();
                for (i, &b) in mine.iter().enumerate() {
                    let at = i * block_size as usize;
                    let end = now.len().min(at + block_size as usize);
                    let same = i < theirs.len() && was.len() >= end && was[at..end] == now[at..end];
                    if same {
                        assert_eq!(b, theirs[i], "stream {s}, block {i}");
                    } else {
                        assert!(!old_used.contains(&b), "stream {s}, block {i}: {b}");
                    }
                }
            }
        }
    }
    // The file grows only once the old file's free blocks are used up.
    let new_all = used_blocks(&new, 0);
    if num_blocks > old_end {
        for b in 1..old_end {
            let fpm = b % block_size == 1 || b % block_size == 2;
            assert!(
                fpm || old_used.contains(&b) || new_all.contains(&b) || b == u32_at(&new, 52),
                "block {b} free in the old file, unused, and the file grew"
            );
        }
    }

    // The new free block map: every block of the new file's free but
    // the superblock, the free block maps' blocks and the new streams'
    // (but stream 0's, as MSVC counts them), directory's and block map's;
    // those past the file free too.
    let new_used = used_blocks(&new, 1);
    let bits = 8 * block_size;
    let last_interval = (num_blocks - 1) / bits;
    for k in 0..(last_interval + 1) * bits {
        let map_block = (k / bits) * block_size + new_free_map;
        let byte = new[(map_block * block_size + (k % bits) / 8) as usize];
        let free = byte & (1 << (k % 8)) != 0;
        let used = k < num_blocks
            && (k == 0 || k % block_size == 1 || k % block_size == 2 || new_used.contains(&k));
        assert_eq!(free, !used, "block {k}");
    }
    // Every new free block map block in the file is written.
    let mut k = new_free_map;
    while k < num_blocks {
        assert!(
            writes.iter().any(|w| {
                let at = u64::from(k) * u64::from(block_size);
                w.offset <= at && at < w.offset + w.bytes.len() as u64
            }),
            "free block map block {k} not written"
        );
        k += block_size;
    }
    let written = rest.iter().map(|w| w.bytes.len()).sum();
    (new, written)
}

/// Streams of every size (empty, a byte, a block exactly, many blocks, a
/// partial last block) kept, appended to (a head over one block or more,
/// none at all), moved to another number, dropped, and new; and an update
/// of the updated file, back to the first free block map.
#[test]
fn an_update_writes_only_what_changed() {
    let block_size = 4096usize;
    let old: Vec<Vec<u8>> = [
        0,
        100,
        3 * block_size + 100,
        2 * block_size,
        0,
        1,
        5 * block_size,
        7000,
        300,
    ]
    .iter()
    .zip(1..)
    .map(|(&n, seed)| bytes(n, seed))
    .collect();
    let file = file_of(&old, 4096);
    let (info, head2, tail2) = (bytes(200, 50), bytes(56, 51), bytes(10_000, 52));
    let (head3, tail3, new8) = (bytes(8, 53), bytes(5000, 54), bytes(20_000, 55));
    let (head10, tail10) = (bytes(5000, 56), bytes(1, 57));
    let streams = [
        NewStream::Fresh(vec![]),
        NewStream::Fresh(vec![&info[..50], &info[50..]]),
        NewStream::Append {
            old: 2,
            head: &head2,
            tail: vec![&tail2[..3000], &[], &tail2[3000..]],
        },
        NewStream::Append {
            old: 3,
            head: &head3,
            tail: vec![&tail3],
        },
        NewStream::Keep(4),
        NewStream::Keep(5),
        NewStream::Append {
            old: 6,
            head: &[],
            tail: vec![],
        },
        NewStream::Keep(8),
        NewStream::Fresh(vec![&new8]),
        NewStream::Fresh(vec![]),
        NewStream::Append {
            old: 7,
            head: &head10,
            tail: vec![&tail10],
        },
    ];
    let (new, written) = update(&file, &streams);
    // Written: stream 1's block, stream 2's 4 (head, partial, 2 new),
    // stream 3's 3 (head, 2 new), 5 of stream 8, 2 of stream 10 (its
    // head's): 15 blocks; the directory and its map; free block map 2.
    assert_eq!(written, (15 + 2 + 1) * block_size);

    // Again: back to free block map 1, the new file's blocks kept.
    let tail = bytes(9000, 60);
    let again = [
        NewStream::Keep(0),
        NewStream::Keep(1),
        NewStream::Append {
            old: 2,
            head: &head2,
            tail: vec![&tail],
        },
        NewStream::Keep(10),
        NewStream::Fresh(vec![&tail[..10]]),
    ];
    let (third, _) = update(&new, &again);
    assert_eq!(u32_at(&third, 36), 1);
}

/// Small blocks: the files cross many intervals of free block maps (old
/// and new), each map's block of every interval written as it must be.
#[test]
fn an_update_across_free_block_map_intervals() {
    let old: Vec<Vec<u8>> = [0, 300_000, 1000, 512, 0]
        .iter()
        .zip(1..)
        .map(|(&n, seed)| bytes(n, seed))
        .collect();
    let file = file_of(&old, 512);
    let (head, tail, fresh) = (bytes(100, 70), bytes(200_000, 71), bytes(300_000, 72));
    let small = bytes(24, 73);
    let streams = [
        NewStream::Fresh(vec![]),
        NewStream::Append {
            old: 1,
            head: &head,
            tail: vec![&tail],
        },
        NewStream::Fresh(vec![&fresh]),
        NewStream::Keep(3),
        NewStream::Append {
            old: 2,
            head: &[],
            tail: vec![&small],
        },
    ];
    let (new, _) = update(&file, &streams);
    assert!(new.len() > 512 * 512 * 2);
    // Again, and again: the maps alternate, the file only grows.
    let more = bytes(70_000, 74);
    let next = [
        NewStream::Append {
            old: 1,
            head: &head,
            tail: vec![&more],
        },
        NewStream::Keep(0),
        NewStream::Keep(2),
    ];
    let (third, _) = update(&new, &next);
    let (fourth, _) = update(
        &third,
        &[
            NewStream::Keep(2),
            NewStream::Append {
                old: 0,
                head: &[],
                tail: vec![&more],
            },
        ],
    );
    assert!(fourth.len() >= third.len());
}

/// Streams named wrongly: not in the old file, twice, a head longer than
/// its stream.
#[test]
fn an_update_names_old_streams_rightly() {
    let file = file_of(&[vec![], bytes(10, 1), bytes(5000, 2)], 4096);
    let error = |streams: &[NewStream<'_>]| Update::new(&file, streams).err().unwrap();
    assert!(matches!(
        error(&[NewStream::Keep(3)]),
        UpdateError::NoSuchStream(3)
    ));
    assert!(matches!(
        error(&[
            NewStream::Keep(1),
            NewStream::Append {
                old: 1,
                head: &[],
                tail: vec![]
            }
        ]),
        UpdateError::StreamUsedTwice(1)
    ));
    let head = [0u8; 11];
    assert!(matches!(
        error(&[NewStream::Append {
            old: 1,
            head: &head,
            tail: vec![]
        }]),
        UpdateError::HeadTooLong {
            stream: 1,
            head: 11,
            len: 10
        }
    ));
    assert!(matches!(
        Update::new(&file[..100], &[]).err().unwrap(),
        UpdateError::Old(_)
    ));
    // (No streams at all: a file of none.)
    let (empty, _) = update(&file, &[]);
    assert_eq!(Msf::parse(&empty).unwrap().stream_count(), 0);
}

/// A damaged old file, its superblock's count of blocks or a stream's block
/// past its end, is an error: not room asked for as many blocks as it says.
#[test]
fn an_update_of_a_damaged_file_is_an_error() {
    let file = file_of(&[vec![], bytes(10, 1)], 4096);
    let with = |at: usize, v: u32| {
        let mut damaged = file.clone();
        damaged[at..at + 4].copy_from_slice(&v.to_le_bytes());
        Update::new(&damaged, &[NewStream::Keep(1)]).err()
    };
    assert!(with(40, u32_at(&file, 40)).is_none());
    for blocks in [u32_at(&file, 40) + 1, u32::MAX] {
        assert!(matches!(with(40, blocks), Some(UpdateError::Old(_))));
    }
    // (The directory: the count of streams, their lengths, their blocks.)
    let directory = u32_at(&file, u32_at(&file, 52) as usize * 4096) as usize * 4096;
    for block in [u32_at(&file, 40), u32::MAX] {
        let error = with(directory + 12, block);
        assert!(matches!(error, Some(UpdateError::OutsideFile(1))));
    }
}

/// A PDB updated as an incremental link would (its types appended to,
/// their header rewritten; the info, DBI and types' hash streams new; the
/// rest kept) holds the streams a full link of it writes.
#[test]
fn an_updated_pdb_is_a_full_links() {
    use turbonop_pdb_write::merge::{Merged, Stream};
    use turbonop_pdb_write::streams::{tpi_streams, type_hash};
    /// An LF_POINTER to `to`.
    fn ptr(to: u32) -> Vec<u8> {
        let mut v = vec![14, 0, 0x02, 0x10];
        v.extend_from_slice(&to.to_le_bytes());
        v.extend_from_slice(&0x0001_000Cu32.to_le_bytes());
        v.extend_from_slice(&[0xF4, 0xF3, 0xF2, 0xF1]);
        v
    }
    fn stream(records: &[Vec<u8>]) -> Stream {
        let mut s = Stream::default();
        for r in records {
            s.offsets.push(u32::try_from(s.records.len()).unwrap());
            s.hashes.push(type_hash(r));
            s.records.extend_from_slice(r);
        }
        s
    }
    let input = |records: &[Vec<u8>], age: u32| turbonop_pdb_write::Input {
        machine: 0x8664,
        age,
        signature: 0x1234_5678,
        stripped: false,
        merged: Merged {
            types: stream(records),
            ids: stream(&[ptr(0x74)]),
            ..Merged::default()
        },
        modules: Vec::new(),
        contribs: Vec::new(),
        sections: Vec::new(),
        section_headers: vec![0; 40],
        publics: Vec::new(),
        globals: Vec::new(),
        names: turbonop_pdb_write::StringTable::default(),
        ec_names: turbonop_pdb_write::StringTable::default(),
        new_fpo: Vec::new(),
        debug_streams: Vec::new(),
        named_streams: Vec::new(),
        gsi_update: None,
        gsi_built: None,
        file_info: None,
        ahead: None,
    };
    let first: Vec<Vec<u8>> = (0..2000).map(|i| ptr(0x70 + (i % 7))).collect();
    let more: Vec<Vec<u8>> = (0..700).map(|i| ptr(0x1000 + i)).collect();
    let all: Vec<Vec<u8>> = first.iter().chain(&more).cloned().collect();
    let old = turbonop_pdb_write::write(input(&first, 1), 4096)
        .unwrap()
        .to_vec();
    let full = turbonop_pdb_write::write(input(&all, 2), 4096)
        .unwrap()
        .to_vec();
    let full_streams = streams_of(&full);
    let records = stream(&all);
    let (header, hash) = tpi_streams(records.records.len(), &records.offsets, &records.hashes, 6);
    let appended = more.concat();
    let info = full_streams[1].clone().unwrap();
    let dbi = full_streams[3].clone().unwrap();
    let mut streams: Vec<NewStream<'_>> = (0..u32::try_from(full_streams.len()).unwrap())
        .map(NewStream::Keep)
        .collect();
    streams[1] = NewStream::Fresh(vec![&info]);
    streams[2] = NewStream::Append {
        old: 2,
        head: &header,
        tail: vec![&appended],
    };
    streams[3] = NewStream::Fresh(vec![&dbi]);
    streams[6] = NewStream::Fresh(vec![&hash]);
    let (new, _) = update(&old, &streams);
    assert_eq!(streams_of(&new), full_streams);
    let pdb = turbonop_pdb::Pdb::parse(&new).unwrap();
    assert_eq!(pdb.info().age(), 2);
    let types: Vec<&[u8]> = pdb.types().unwrap().whole_records().collect();
    assert_eq!(types.len(), all.len());
    assert!(types.iter().zip(&all).all(|(a, b)| a == b));
}

/// `turbonop_pdb_write::update`: a PDB extended in place by an incremental
/// relink's new type records has the streams a full write of them all
/// has (the TPI's and its hash stream's), the last one's GUID, its age on.
#[test]
fn a_pdb_updated_with_appended_types_is_as_written_whole() {
    use turbonop_pdb_write::merge::{Merged, Stream};
    use turbonop_pdb_write::streams::type_hash;
    fn ptr(to: u32) -> Vec<u8> {
        let mut v = vec![10, 0, 0x02, 0x10];
        v.extend_from_slice(&to.to_le_bytes());
        v.extend_from_slice(&0x1000c_u32.to_le_bytes());
        v
    }
    fn stream(records: &[Vec<u8>]) -> Stream {
        let mut s = Stream::default();
        for r in records {
            s.offsets.push(u32::try_from(s.records.len()).unwrap());
            s.hashes.push(type_hash(r));
            s.records.extend_from_slice(r);
        }
        s
    }
    let input = |records: &[Vec<u8>], ids: &[Vec<u8>], age: u32| turbonop_pdb_write::Input {
        machine: 0x8664,
        age,
        signature: 0x1234_5678,
        stripped: false,
        merged: Merged {
            types: stream(records),
            ids: stream(ids),
            ..Merged::default()
        },
        modules: Vec::new(),
        contribs: Vec::new(),
        sections: Vec::new(),
        section_headers: vec![0; 40],
        publics: Vec::new(),
        globals: Vec::new(),
        names: turbonop_pdb_write::StringTable::default(),
        ec_names: turbonop_pdb_write::StringTable::default(),
        new_fpo: Vec::new(),
        debug_streams: Vec::new(),
        named_streams: Vec::new(),
        gsi_update: None,
        gsi_built: None,
        file_info: None,
        ahead: None,
    };
    // Enough records to cross 8 KB index offsets, and several blocks.
    let first: Vec<Vec<u8>> = (0..3000).map(|i| ptr(0x70 + (i % 7))).collect();
    let more: Vec<Vec<u8>> = (0..1700).map(|i| ptr(0x1000 + i)).collect();
    let all: Vec<Vec<u8>> = first.iter().chain(&more).cloned().collect();
    let ids = [ptr(0x74)];
    let old = turbonop_pdb_write::write(input(&first, &ids, 1), 4096)
        .unwrap()
        .to_vec();
    let full = turbonop_pdb_write::write(input(&all, &ids, 2), 4096)
        .unwrap()
        .to_vec();
    // The relink's: only the new types, no new ids.
    let u = turbonop_pdb_write::update(&old, input(&more, &[], 1), &[]).unwrap();
    let mut new = old.clone();
    new.resize(usize::try_from(u.len).unwrap(), 0);
    for w in &u.writes {
        let at = usize::try_from(w.offset).unwrap();
        new[at..at + w.bytes.len()].copy_from_slice(&w.bytes);
    }
    let (got, want) = (streams_of(&new), streams_of(&full));
    for (i, name) in [(2, "TPI"), (4, "IPI"), (6, "TPI hash"), (7, "IPI hash")] {
        assert_eq!(got[i], want[i], "the {name} stream");
    }
    let (last, pdb) = (
        turbonop_pdb::Pdb::parse(&old).unwrap(),
        turbonop_pdb::Pdb::parse(&new).unwrap(),
    );
    assert_eq!(pdb.info().guid(), last.info().guid());
    assert_eq!((pdb.info().age(), u.age), (2, 2));
    let types: Vec<&[u8]> = pdb.types().unwrap().whole_records().collect();
    assert_eq!(types.len(), all.len());
    assert!(types.iter().zip(&all).all(|(a, b)| a == b));
}

/// Updates one after another that each rewrite the same streams (as an
/// incremental link's do its globals, publics and DBI) reuse the blocks
/// the one before freed: the file stops growing.
#[test]
fn updates_reuse_the_blocks_freed_before() {
    let block_size = 4096usize;
    let kept = bytes(40 * block_size, 1);
    let mut file = file_of(&[vec![], kept.clone(), bytes(10 * block_size + 7, 2)], 4096);
    let mut lens = Vec::new();
    for round in 0..8u32 {
        let fresh = bytes(10 * block_size + 7, 10 + round);
        let types = bytes(300, 20 + round);
        let streams = [
            NewStream::Fresh(vec![]),
            NewStream::Keep(1),
            NewStream::Fresh(vec![&fresh]),
            NewStream::Fresh(vec![&types]),
        ];
        // (After the first round, stream 3 is the last's: appended to.)
        let appended;
        let streams: &[NewStream<'_>] = if round == 0 {
            &streams
        } else {
            appended = [
                NewStream::Fresh(vec![]),
                NewStream::Keep(1),
                NewStream::Fresh(vec![&fresh]),
                NewStream::Append {
                    old: 3,
                    head: &[],
                    tail: vec![&types],
                },
            ];
            &appended
        };
        file = update(&file, streams).0;
        lens.push(file.len());
    }
    // Each round frees what the round before wrote of stream 2 (11
    // blocks), its directory and map; the file grows only by the
    // appended stream's bytes (a block every 13 or so rounds).
    let grown = lens[7] - lens[2];
    assert!(
        grown <= 2 * block_size,
        "the file grew {grown} bytes: {lens:?}"
    );
}

/// A stream made again whole: the blocks whose bytes are what they were
/// kept, only the others written (one changed in the middle, one at the
/// end as it grows, and a stream that shrank).
#[test]
fn a_stream_made_again_writes_only_its_changed_blocks() {
    let block_size = 4096usize;
    let old: Vec<Vec<u8>> = [0, 6 * block_size + 100, 3 * block_size]
        .iter()
        .zip(1..)
        .map(|(&n, seed)| bytes(n, seed))
        .collect();
    let file = file_of(&old, 4096);
    let mut one = old[1].clone();
    one[2 * block_size + 7] ^= 0xFF;
    one.extend(bytes(block_size, 70));
    let two = old[2][..2 * block_size + 10].to_vec();
    let streams = [
        NewStream::Fresh(vec![]),
        NewStream::Replace {
            old: 1,
            pieces: vec![&one[..block_size + 3], &one[block_size + 3..]],
        },
        NewStream::Replace {
            old: 2,
            pieces: vec![&two],
        },
    ];
    let (_, written) = update(&file, &streams);
    // Written: stream 1's changed block, its old last partial block (now
    // full) and one new; none of stream 2's (its first two whole blocks
    // and the first bytes of its third are as they were); the directory
    // and its map; the free block map.
    assert_eq!(written, (3 + 2 + 1) * block_size);
}

/// A splice keeps a stream's first bytes in their blocks (unread), drops
/// the rest, and writes the new bytes after them: from the middle of a
/// block, at a block's end, of the whole stream, and of none of it.
#[test]
fn a_spliced_stream_keeps_its_first_blocks() {
    let block_size = 4096usize;
    let old: Vec<Vec<u8>> = [
        0,
        10,
        5 * block_size + 300,
        3 * block_size,
        2 * block_size + 7,
        100,
    ]
    .iter()
    .zip(1..)
    .map(|(&n, seed)| bytes(n, seed))
    .collect();
    let file = file_of(&old, 4096);
    let (tail2, tail3, tail4, head4) =
        (bytes(9000, 70), bytes(10, 71), bytes(5, 72), bytes(16, 73));
    let streams = [
        NewStream::Fresh(vec![]),
        NewStream::Keep(1),
        // (From the middle of block 2, 3 whole blocks after.)
        NewStream::Splice {
            old: 2,
            head: &[],
            keep: 2 * block_size + 1000,
            tail: vec![&tail2],
        },
        // (At block 2's end: blocks 0 and 1 kept, one new.)
        NewStream::Splice {
            old: 3,
            head: &[],
            keep: 2 * block_size,
            tail: vec![&tail3],
        },
        // (All of it, a head rewritten too.)
        NewStream::Splice {
            old: 4,
            head: &head4,
            keep: 2 * block_size + 7,
            tail: vec![&tail4],
        },
        // (None of it.)
        NewStream::Splice {
            old: 5,
            head: &[],
            keep: 0,
            tail: vec![&tail3],
        },
    ];
    let (_, written) = update(&file, &streams);
    // Written: stream 2's partial block and 2 more (9000 bytes after 1000);
    // stream 3's one; stream 4's head block and its partial last; stream
    // 5's one: 7 blocks; the directory and its map; free block map 2.
    assert_eq!(written, (7 + 2 + 1) * block_size);
}

/// An edited stream: its bytes rewritten in place in a few blocks (one
/// edit across two), the rest kept; with a tail, its last partial block
/// written again too.
#[test]
fn an_edited_stream_writes_only_the_blocks_its_edits_are_in() {
    let block_size = 4096usize;
    let old: Vec<Vec<u8>> = [0, 6 * block_size + 300, 4 * block_size, 3 * block_size + 9]
        .iter()
        .zip(1..)
        .map(|(&n, seed)| bytes(n, seed))
        .collect();
    let file = file_of(&old, 4096);
    let (a, b, c, d, tail) = (
        bytes(8, 80),
        bytes(100, 81),
        bytes(12, 82),
        bytes(3, 83),
        bytes(5000, 84),
    );
    let streams = [
        NewStream::Fresh(vec![]),
        // (Block 1, across blocks 2 and 3, and the last's middle; a tail.)
        NewStream::Edit {
            old: 1,
            edits: vec![
                (block_size + 16, &a),
                (3 * block_size - 50, &b),
                (6 * block_size + 100, &c),
            ],
            tail: vec![&tail],
        },
        // (One edit, no tail: one block written.)
        NewStream::Edit {
            old: 2,
            edits: vec![(2 * block_size + 5, &d)],
            tail: vec![],
        },
        // (No edits, no tail: all kept.)
        NewStream::Edit {
            old: 3,
            edits: vec![],
            tail: vec![],
        },
    ];
    update(&file, &streams);
}

/// An update whose file would have more blocks than a file may
/// ([`turbonop_pdb::msf::MAX_BLOCKS`]) is too large, in 4096-byte blocks
/// (the old file's); the same streams fit a file of 8192-byte blocks.
/// (The streams' bytes, one buffer named over and over, aren't read.)
#[test]
fn an_update_past_the_most_blocks_is_too_large() {
    let piece = vec![0x5Au8; 64 << 20];
    // (Two streams of 63 pieces: about 4.2 GB.)
    let stream: Pieces<'_> = vec![&piece[..]; 63];
    for (block_size, fits) in [(4096, false), (8192, true)] {
        let old = file_of(&[Vec::new(), bytes(5000, 1)], block_size);
        let streams = [
            NewStream::Fresh(vec![]),
            NewStream::Keep(1),
            NewStream::Fresh(stream.clone()),
            NewStream::Fresh(stream.clone()),
        ];
        match Update::new(&old, &streams) {
            Ok(u) => {
                assert!(fits, "{block_size}");
                assert!(u.len() > 63 * 2 * (64 << 20));
                assert!(u.len() <= turbonop_pdb::msf::max_file_len(block_size));
            }
            Err(UpdateError::TooLarge(_)) => assert!(!fits, "{block_size}"),
            Err(e) => panic!("{block_size}: {e}"),
        }
    }
}

/// A last PDB of the greatest age there is can't be updated (its age
/// one more): an error, not a panic.
#[test]
fn a_pdb_of_the_greatest_age_is_not_updated() {
    let input = |age: u32| turbonop_pdb_write::Input {
        machine: 0x8664,
        age,
        signature: 0x1234_5678,
        stripped: false,
        merged: turbonop_pdb_write::merge::Merged::default(),
        modules: Vec::new(),
        contribs: Vec::new(),
        sections: Vec::new(),
        section_headers: vec![0; 40],
        publics: Vec::new(),
        globals: Vec::new(),
        names: turbonop_pdb_write::StringTable::default(),
        ec_names: turbonop_pdb_write::StringTable::default(),
        new_fpo: Vec::new(),
        debug_streams: Vec::new(),
        named_streams: Vec::new(),
        gsi_update: None,
        gsi_built: None,
        file_info: None,
        ahead: None,
    };
    let old = turbonop_pdb_write::write(input(u32::MAX), 4096)
        .unwrap()
        .to_vec();
    assert!(turbonop_pdb_write::update(&old, input(1), &[]).is_err());
    let younger = turbonop_pdb_write::write(input(7), 4096).unwrap().to_vec();
    let updated = turbonop_pdb_write::update(&younger, input(1), &[]).unwrap();
    assert_eq!(updated.age, 8);
}
