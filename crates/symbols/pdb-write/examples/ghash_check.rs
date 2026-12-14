//! Checks [`turbonop_pdb_write::ghash`] against clang: for each object
//! named (on the command line, or one a line in a file given as `@file`,
//! relative to the current directory), its `.debug$T` records hashed as
//! clang hashes them, compared with its `.debug$H`. Prints the objects
//! checked, the records that differ, and the first few.

use turbonop_global_alloc as _;

fn sections(d: &[u8]) -> Vec<(&[u8], &[u8])> {
    let u16_at = |o: usize| u16::from_le_bytes([d[o], d[o + 1]]);
    let u32_at = |o: usize| u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]) as usize;
    if d.len() < 20 {
        return Vec::new();
    }
    let n = usize::from(u16_at(2));
    let table = 20 + usize::from(u16_at(16));
    (0..n)
        .filter_map(|i| {
            let h = table + 40 * i;
            let name = d.get(h..h + 8)?;
            let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(8)];
            let (size, at) = (u32_at(h + 16), u32_at(h + 20));
            Some((name, d.get(at..at + size)?))
        })
        .collect()
}

fn main() {
    let mut paths: Vec<String> = Vec::new();
    for a in std::env::args().skip(1) {
        if let Some(f) = a.strip_prefix('@') {
            let text = std::fs::read_to_string(f).expect("the list");
            paths.extend(
                text.split_whitespace()
                    .map(|t| t.trim_matches('"').to_owned())
                    .filter(|t| t.to_ascii_lowercase().ends_with(".obj")),
            );
        } else {
            paths.push(a);
        }
    }
    let (mut objects, mut records, mut differ, mut shown) = (0usize, 0usize, 0usize, 0usize);
    for p in &paths {
        let Ok(d) = std::fs::read(p) else { continue };
        let s = sections(&d);
        let t = s.iter().find(|(n, _)| *n == b".debug$T");
        let h = s.iter().find(|(n, _)| *n == b".debug$H");
        let (Some((_, t)), Some((_, h))) = (t, h) else {
            continue;
        };
        let Some(hashes) = turbonop_pdb_write::ghash::of_section(h) else {
            println!("{p}: a .debug$H not BLAKE3's");
            continue;
        };
        let mut list: Vec<&[u8]> = Vec::new();
        let mut at = 4usize;
        while at + 4 <= t.len() {
            let len = usize::from(u16::from_le_bytes([t[at], t[at + 1]])) + 2;
            list.push(&t[at..(at + len).min(t.len())]);
            at += len;
        }
        objects += 1;
        let ours = match turbonop_pdb_write::ghash::of_object(list.iter().copied()) {
            Ok(v) => v,
            Err(e) => {
                println!("{p}: {e}");
                continue;
            }
        };
        if ours.len() != hashes.len() / 8 {
            println!("{p}: {} records, {} hashes", ours.len(), hashes.len() / 8);
        }
        for (i, &o) in ours.iter().enumerate() {
            records += 1;
            let theirs = turbonop_pdb_write::ghash::at(hashes, i).unwrap_or(0);
            if o != theirs {
                differ += 1;
                if shown < 10 {
                    shown += 1;
                    let r = list[i];
                    println!(
                        "{p}: record {i} (kind {:#06x}, {} bytes): ours {o:016x}, clang's {theirs:016x}",
                        u16::from_le_bytes([r[2], r[3]]),
                        r.len()
                    );
                }
            }
        }
    }
    println!("{objects} objects, {records} records, {differ} differ");
}
