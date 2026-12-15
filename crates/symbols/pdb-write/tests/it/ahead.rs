//! `Ahead`: a PDB whose module streams are written into its file as they
//! are made, the rest after, holds the streams a PDB written whole does,
//! the same file each time whatever order they're written in (one by
//! one, or those placed one after another together), its GUID its
//! content's.

use std::sync::{Arc, Mutex};

use turbonop_pdb_write::dbi::ModuleInfo;
use turbonop_pdb_write::merge::{Merged, Stream};
use turbonop_pdb_write::streams::type_hash;
use turbonop_pdb_write::{Ahead, Input, PART, Sink, StreamBytes, Written, content_guid};

/// A file in memory, written by parts from any thread (each part given a
/// buffer of stale bytes first, as a writer's is).
#[derive(Default)]
struct Memory(Mutex<Vec<u8>>);

impl Sink for Memory {
    fn write(&self, at: u64, len: usize, fill: &mut dyn FnMut(&mut [u8])) -> std::io::Result<()> {
        let mut buffer = vec![0xCDu8; len];
        fill(&mut buffer);
        let at = usize::try_from(at).unwrap();
        let mut file = self.0.lock().unwrap();
        if file.len() < at + len {
            file.resize(at + len, 0xEE);
        }
        file[at..at + len].copy_from_slice(&buffer);
        Ok(())
    }
}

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

/// Module `i`'s stream: lengths around a block's and a part's, and more.
fn module_bytes(i: usize) -> Vec<u8> {
    let lens = [
        4,
        100,
        4095,
        4096,
        4097,
        8192 + 12,
        PART - 4,
        PART + 300,
        3 * PART + 7,
        20_000,
    ];
    let n = lens[i % lens.len()] + 4 * (i / lens.len());
    (0..n)
        .map(|k| u8::try_from((k * 31 + i * 7) % 251).unwrap())
        .collect()
}

const MODULES: usize = 40;

fn info(i: usize, len: usize) -> ModuleInfo {
    ModuleInfo {
        name: format!("m{i}.obj").into_bytes(),
        obj: format!("m{i}.obj").into_bytes(),
        sym_bytes: u32::try_from(len).unwrap(),
        ..ModuleInfo::default()
    }
}

fn input(modules: Vec<(ModuleInfo, Option<StreamBytes>)>, ahead: Option<Ahead>) -> Input {
    let records: Vec<Vec<u8>> = (0..100_000u32).map(|i| ptr(0x70 + (i % 7))).collect();
    Input {
        machine: 0x8664,
        age: 1,
        signature: 0x1234_5678,
        stripped: false,
        merged: Merged {
            types: stream(&records),
            ids: stream(&[ptr(0x74)]),
            ..Merged::default()
        },
        modules,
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
        ahead,
    }
}

/// The PDB written whole, in memory.
fn whole(block_size: u32) -> (Vec<u8>, Written) {
    let modules = (0..MODULES)
        .map(|i| {
            let b = module_bytes(i);
            (info(i, b.len()), Some(StreamBytes::Bytes(b)))
        })
        .collect();
    let mut w = turbonop_pdb_write::write(input(modules, None), block_size).unwrap();
    (w.to_vec(), w)
}

/// The PDB with its modules written ahead (on threads, in `order`), the
/// rest after.
fn ahead(block_size: u32, order: &[usize], guid: Option<[u8; 16]>) -> (Vec<u8>, Written) {
    let memory = Arc::new(Memory::default());
    let mut a = Ahead::new(memory.clone(), block_size).unwrap();
    let bytes: Vec<Vec<u8>> = (0..MODULES).map(module_bytes).collect();
    let placed: Vec<_> = bytes.iter().map(|b| a.place(b.len())).collect();
    std::thread::scope(|s| {
        for chunk in order.chunks(7) {
            let (a, bytes, placed) = (&a, &bytes, &placed);
            s.spawn(move || {
                // (In two pieces, as a module's symbols and C13.)
                let pieces = |i: usize| {
                    let b = &bytes[i];
                    let (x, y) = b.split_at(b.len() / 3);
                    [x, y]
                };
                // (Modules placed one after another, written together.)
                if chunk.windows(2).all(|w| w[1] == w[0] + 1) {
                    let all: Vec<_> = chunk.iter().map(|&i| (placed[i], pieces(i))).collect();
                    let streams: Vec<_> = all.iter().map(|(p, b)| (*p, &b[..])).collect();
                    a.write_consecutive(&streams);
                } else {
                    for &i in chunk {
                        a.write(placed[i], &pieces(i));
                    }
                }
            });
        }
    });
    let modules = (0..MODULES)
        .map(|i| {
            (
                info(i, bytes[i].len()),
                Some(StreamBytes::Placed(placed[i])),
            )
        })
        .collect();
    let mut w = turbonop_pdb_write::write(input(modules, Some(a)), block_size).unwrap();
    assert!(w.written_ahead());
    if let Some(g) = guid {
        w.set_guid(g);
    }
    w.write_rest().unwrap();
    let file = std::mem::take(&mut *memory.0.lock().unwrap());
    assert_eq!(file.len(), w.len(), "every block written");
    (file, w)
}

/// Each stream's bytes, the info stream's GUID zeroed.
fn streams(file: &[u8]) -> Vec<Vec<u8>> {
    let msf = turbonop_pdb::Msf::parse(file).unwrap();
    (0..u32::try_from(msf.stream_count()).unwrap())
        .map(|i| {
            let n = msf.stream_size(i).unwrap_or(0);
            let mut s = msf.read(i, 0, u64::from(n)).unwrap().to_vec();
            if i == 1 {
                s[12..28].fill(0);
            }
            s
        })
        .collect()
}

/// `file`, its GUID's bytes zeroed (as it was hashed).
fn unguided(file: &[u8], w: &Written) -> Vec<u8> {
    let mut f = file.to_vec();
    for &at in &w.guid_at {
        f[at] = 0;
    }
    f
}

#[test]
fn modules_written_ahead_are_the_whole_files_streams() {
    for block_size in [4096, 8192] {
        let (expected, w) = whole(block_size);
        assert_eq!(content_guid(&unguided(&expected, &w)), w.guid);
        let forward: Vec<usize> = (0..MODULES).collect();
        let backward: Vec<usize> = (0..MODULES).rev().collect();
        let (file, a) = ahead(block_size, &forward, None);
        assert_eq!(streams(&file), streams(&expected), "{block_size}");
        assert_eq!(
            content_guid(&unguided(&file, &a)),
            a.guid,
            "{block_size}: the content's GUID"
        );
        let (again, b) = ahead(block_size, &backward, None);
        assert!(again == file, "{block_size}: the same file each time");
        assert_eq!(b.guid, a.guid);
        let given = [9u8; 16];
        let (file, g) = ahead(block_size, &forward, Some(given));
        assert_eq!(g.guid, given);
        assert_eq!(streams(&file), streams(&expected), "{block_size}: given");
        assert!(g.guid_at.iter().all(|&at| file[at] == 9));
    }
}

/// A block size that isn't a multiple of the GUID's unit isn't written
/// ahead.
#[test]
fn small_blocks_are_not_written_ahead() {
    assert!(Ahead::new(Arc::new(Memory::default()), 1024).is_none());
}

/// Streams placed ahead past the most blocks a file may have
/// ([`turbonop_pdb::msf::MAX_BLOCKS`]) aren't written, and the PDB is too
/// large; those before them are written. (The streams' bytes, one buffer
/// named over and over, aren't read.)
#[test]
fn placed_past_the_most_blocks_isnt_written() {
    let memory = Arc::new(Memory::default());
    let mut a = Ahead::new(memory.clone(), 4096).unwrap();
    let small = a.place(5000);
    let piece = vec![7u8; 64 << 20];
    let pieces: Vec<&[u8]> = vec![&piece[..]; 63];
    // (Each about 4 GB: the second ends past the most blocks.)
    let first = a.place(63 << 26);
    let second = a.place(63 << 26);
    a.write(small, &[&[1u8; 5000][..]]);
    a.write(second, &pieces);
    // (The small one's two blocks alone, after the superblock and the
    // free block maps'.)
    assert_eq!(memory.0.lock().unwrap().len(), 5 * 4096);
    let _ = first;
    let modules = vec![
        (info(0, 5000), Some(StreamBytes::Placed(small))),
        (info(1, 63 << 26), Some(StreamBytes::Placed(first))),
        (info(2, 63 << 26), Some(StreamBytes::Placed(second))),
    ];
    assert!(turbonop_pdb_write::write(input(modules, Some(a)), 4096).is_err());
}

/// A PDB of more modules' streams than 16 bits number is an error, not a
/// panic; one fewer is written.
#[test]
fn more_module_streams_than_a_pdb_numbers_is_an_error() {
    // (Those before the modules' are the fixed streams.)
    let fixed = turbonop_pdb_write::stream::FIRST_MODULE;
    let modules = |n: usize| {
        (0..n)
            .map(|i| (info(i, 4), Some(StreamBytes::Bytes(vec![4, 0, 0, 0]))))
            .collect()
    };
    let most = usize::from(u16::MAX) - fixed;
    assert!(turbonop_pdb_write::write(input(modules(most + 1), None), 4096).is_err());
    assert!(turbonop_pdb_write::write(input(modules(most), None), 4096).is_ok());
}
