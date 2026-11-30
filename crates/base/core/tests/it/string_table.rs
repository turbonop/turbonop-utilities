//! String tables: each kind's layout on crafted strings, and every kind
//! against a plain reference on random ones, small and large.

use turbonop_core::string_table::{Kind, Table, build};
use turbonop_global_alloc as _;

const KINDS: [Kind; 4] = [Kind::Coff, Kind::Elf, Kind::MachO32, Kind::MachO64];

/// The layout as the module's notes give it, a string at a time: sorted
/// by bytes from the end, descending, each a tail of the last one written
/// whole or written whole.
fn reference(kind: Kind, strings: &[&[u8]]) -> Table {
    let mut order: Vec<usize> = (0..strings.len()).collect();
    order.sort_by(|&a, &b| strings[b].iter().rev().cmp(strings[a].iter().rev()));
    let mut bytes = match kind {
        Kind::Coff => vec![0u8; 4],
        _ => vec![0u8],
    };
    let mut offsets = vec![0u32; strings.len()];
    let mut last: Option<(&[u8], usize)> = None;
    for i in order {
        let s = strings[i];
        let place = match last {
            _ if s.is_empty() && kind == Kind::Elf => 0,
            Some((l, at)) if l.ends_with(s) => at + l.len() - s.len(),
            None if s.is_empty() && kind != Kind::Coff => 0,
            _ => {
                let at = bytes.len();
                bytes.extend_from_slice(s);
                bytes.push(0);
                last = Some((s, at));
                at
            }
        };
        offsets[i] = u32::try_from(place).unwrap();
    }
    let align = match kind {
        Kind::MachO32 => 4,
        Kind::MachO64 => 8,
        _ => 1,
    };
    bytes.resize(bytes.len().next_multiple_of(align), 0);
    if kind == Kind::Coff {
        let size = u32::try_from(bytes.len()).unwrap();
        bytes[..4].copy_from_slice(&size.to_le_bytes());
    }
    Table { bytes, offsets }
}

/// Every string is at its offset, followed by a NUL.
fn check_offsets(table: &Table, strings: &[&[u8]]) {
    for (s, &at) in strings.iter().zip(&table.offsets) {
        let at = at as usize;
        assert_eq!(&table.bytes[at..at + s.len()], *s);
        assert_eq!(table.bytes[at + s.len()], 0);
    }
}

#[test]
fn coff() {
    let strings: [&[u8]; 6] = [b"foo_bar", b"bar", b"xbar", b"zzz_name", b"_name", b"bar"];
    let t = build(Kind::Coff, &strings);
    // Descending by bytes from the end: "xbar" ('x' after '_'), then
    // "foo_bar" with "bar" in it (not in "xbar", which isn't the string
    // before it), then "zzz_name" ('r' after 'e') with "_name" in it.
    assert_eq!(&t.bytes[..4], &26u32.to_le_bytes());
    assert_eq!(&t.bytes[4..], b"xbar\0foo_bar\0zzz_name\0");
    assert_eq!(t.offsets, [9, 13, 4, 17, 20, 13]);
    check_offsets(&t, &strings);
    // Nothing: just the size.
    assert_eq!(build(Kind::Coff, &[]).bytes, 4u32.to_le_bytes());
    // An empty string shares the last NUL, or, alone, has its own.
    let t = build(Kind::Coff, &[b"", b"abc", b""]);
    assert_eq!(
        (&t.bytes[4..], &t.offsets[..]),
        (&b"abc\0"[..], &[7, 4, 7][..])
    );
    let t = build(Kind::Coff, &[b"", b""]);
    assert_eq!(
        (&t.bytes[..], &t.offsets[..]),
        (&b"\x05\0\0\0\0"[..], &[4, 4][..])
    );
}

#[test]
fn elf() {
    let strings: [&[u8]; 6] = [
        b".text._Z1fv",
        b"_Z1fv",
        b".rela.text._Z1fv",
        b"",
        b"other",
        b"_Z1fv",
    ];
    let t = build(Kind::Elf, &strings);
    // Each string once, the shorter ones inside `.rela.text._Z1fv`; the
    // empty one the NUL at 0.
    assert_eq!(t.bytes, b"\0.rela.text._Z1fv\0other\0");
    assert_eq!(t.offsets, [6, 12, 1, 0, 18, 12]);
    check_offsets(&t, &strings);
    // Another order, the same bytes.
    let mut shuffled = strings;
    shuffled.reverse();
    assert_eq!(build(Kind::Elf, &shuffled).bytes, t.bytes);
    assert_eq!(build(Kind::Elf, &[]).bytes, b"\0");
    assert_eq!(build(Kind::Elf, &[b"", b""]).bytes, b"\0");
}

#[test]
fn macho() {
    let strings: [&[u8]; 5] = [b"_foo", b"_barfoo", b"_x", b"foo", b"_x"];
    let t = build(Kind::MachO64, &strings);
    assert_eq!(t.bytes, b"\0_x\0_barfoo\0_foo\0\0\0\0\0\0\0\0");
    assert_eq!(t.offsets, [12, 4, 1, 13, 1]);
    check_offsets(&t, &strings);
    let t = build(Kind::MachO32, &strings);
    assert_eq!(t.bytes, b"\0_x\0_barfoo\0_foo\0\0\0\0");
    // A string that is a tail of the one before it shares its bytes; an
    // empty one the last NUL, or, alone, the NUL at 0.
    let t = build(Kind::MachO32, &[b"_ab", b"ab", b"b", b""]);
    assert_eq!(
        (&t.bytes[..], &t.offsets[..]),
        (&b"\0_ab\0\0\0\0"[..], &[1, 2, 3, 4][..])
    );
    let t = build(Kind::MachO64, &[b""]);
    assert_eq!((&t.bytes[..], &t.offsets[..]), (&[0u8; 8][..], &[0][..]));
}

#[test]
fn a_tail_of_several() {
    // "x" ends all of them; it is inside the last written whole of those
    // it ends ("ax", after "bax" which is after "cbax").
    let strings: [&[u8]; 6] = [b"x", b"ax", b"bax", b"cbax", b"zx", b"dx"];
    for kind in KINDS {
        let t = build(kind, &strings);
        assert_eq!(t, reference(kind, &strings), "{kind:?}");
        check_offsets(&t, &strings);
    }
    let t = build(Kind::Elf, &strings);
    assert_eq!(t.bytes, b"\0zx\0dx\0cbax\0");
    assert_eq!(t.offsets, [10, 9, 8, 7, 1, 4]);
}

#[test]
fn bytes_compare_unsigned_and_nuls_are_bytes() {
    let strings: [&[u8]; 7] = [b"a\xFF", b"a\x01", b"\xFF", b"a\0", b"\0", b"\0\0", b"b\0a"];
    for kind in KINDS {
        assert_eq!(build(kind, &strings), reference(kind, &strings), "{kind:?}");
    }
}

/// Strings that tie for many rounds: long shared tails, copies of a long
/// string, and lengths at every multiple of the round.
#[test]
fn long_ties() {
    let tail = "_ZN4llvm6detail13DenseMapPairIjNS_9StringRefEEEEvT_S5_".repeat(30);
    let mut owned: Vec<Vec<u8>> = Vec::new();
    for i in 0..300usize {
        let head: String = (0..i % 23)
            .map(|k| char::from(b"abcdefghijklmnopqrstuvwxyz"[k * i % 26]))
            .collect();
        owned.push(format!("{head}{tail}").into_bytes());
        owned.push(tail.as_bytes()[i % 40..].to_vec());
        owned.push(tail.clone().into_bytes());
        owned.push(vec![b'q'; i]);
    }
    let strings: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    for kind in KINDS {
        let t = build(kind, &strings);
        assert_eq!(t, reference(kind, &strings), "{kind:?}");
        check_offsets(&t, &strings);
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> usize {
        usize::try_from(self.next() % n).unwrap()
    }
}

/// Symbol-like strings: families sharing tails, duplicates, empty ones,
/// a few long ones, from a small alphabet (so they tie often).
fn strings(count: usize, seed: u64) -> Vec<Vec<u8>> {
    let mut r = Random(seed);
    let tails: Vec<Vec<u8>> = (0..97)
        .map(|i| format!("_tail{i}@@YAXXZ").into_bytes())
        .collect();
    let mut out: Vec<Vec<u8>> = Vec::with_capacity(count);
    for _ in 0..count {
        let len = r.below(40);
        let mut s: Vec<u8> = (0..len).map(|_| b"ab_Z\0\xFF"[r.below(6)]).collect();
        match r.below(8) {
            0 => s.clear(),
            1 => s.clone_from(&tails[r.below(97)]),
            2 if !out.is_empty() => s.clone_from(&out[r.below(out.len() as u64)]),
            3 if !out.is_empty() => {
                let o = &out[r.below(out.len() as u64)];
                s = o[r.below(o.len() as u64 + 1)..].to_vec();
            }
            _ => s.extend_from_slice(&tails[r.below(97)]),
        }
        if r.below(200) == 0 {
            s.extend(std::iter::repeat_n(b'x', 3000 + r.below(3000)));
        }
        out.push(s);
    }
    out
}

#[test]
fn random_strings_match_the_reference() {
    for (count, seed) in [
        (0, 1),
        (1, 2),
        (2, 3),
        (10, 4),
        (100, 5),
        (1000, 6),
        (5000, 7),
    ] {
        let owned = strings(count, seed);
        let strings: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        for kind in KINDS {
            let t = build(kind, &strings);
            assert_eq!(t, reference(kind, &strings), "{kind:?} {count}");
        }
    }
}

/// A table large enough to be sorted and copied on every core (with the
/// `parallel` feature) is the same.
#[test]
fn large_tables_match_the_reference() {
    let owned = strings(300_000, 0x9E37_79B9_7F4A_7C15);
    let strings: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    let t = build(Kind::Elf, &strings);
    assert!(t.bytes.len() > 2 << 20);
    assert_eq!(t, reference(Kind::Elf, &strings));
    check_offsets(&t, &strings);
    // A large group of ties: 100,000 strings ending in the same 21 bytes.
    let owned: Vec<Vec<u8>> = (0..100_000u32)
        .map(|i| format!("{i}_shared_tail_of_21_bytes").into_bytes())
        .collect();
    let strings: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    assert_eq!(build(Kind::Coff, &strings), reference(Kind::Coff, &strings));
}
