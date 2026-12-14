//! A Rust test program for turbonop-shuffle: panics caught by
//! `catch_unwind` (through frames with destructors to run), a `?` chain,
//! a jump table, and collections from std, whose code is shuffled too.
//! Its output is the same each run.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::panic;

struct Guard<'a>(&'a mut String, char);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.push(self.1);
    }
}

#[inline(never)]
fn deep(log: &mut String, n: u32) -> u32 {
    let g = Guard(log, char::from(b'a' + (n % 26) as u8));
    if n == 0 {
        panic!("bottom");
    }
    let r = deep(g.0, n - 1) + n;
    drop(g);
    r
}

#[inline(never)]
fn jump_table(v: u32) -> u32 {
    match v % 9 {
        0 => v + 3,
        1 => v * 5,
        2 => v.wrapping_sub(17),
        3 => v ^ 0x3C,
        4 => v / 2,
        5 => v * v % 101,
        6 => v << 1,
        7 => v.wrapping_neg(),
        _ => v | 0x80,
    }
}

#[inline(never)]
fn parse_all(items: &[&str]) -> Result<i64, std::num::ParseIntError> {
    let mut total = 0i64;
    for item in items {
        total += item.trim().parse::<i64>()?;
    }
    Ok(total)
}

fn main() {
    // Quiet panics: the message would go to stderr.
    panic::set_hook(Box::new(|_| {}));
    let mut out = String::new();
    for n in [3u32, 7, 12] {
        let mut log = String::new();
        let r = panic::catch_unwind(panic::AssertUnwindSafe(|| deep(&mut log, n)));
        let _ = writeln!(out, "deep {n}: caught {} log {log}", r.is_err());
    }
    let r = panic::catch_unwind(|| {
        let v: Vec<u32> = (0..10).collect();
        v[std::hint::black_box(20)]
    });
    let _ = writeln!(out, "index: caught {}", r.is_err());
    let mut jt = 0u32;
    for i in 0..500 {
        jt = jt.wrapping_add(jump_table(i));
    }
    let _ = writeln!(out, "jump table {jt}");
    let _ = writeln!(out, "parse {:?}", parse_all(&["1", " 22", "333 "]));
    let _ = writeln!(out, "parse error {}", parse_all(&["1", "x"]).is_err());
    let mut words: BTreeMap<String, usize> = BTreeMap::new();
    for w in "the quick brown fox jumps over the lazy dog the end".split(' ') {
        *words.entry(w.to_uppercase()).or_default() += 1;
    }
    let _ = writeln!(out, "words {words:?}");
    let mut v: Vec<u64> = (0..1000).map(|i| (i * 7919) % 1009).collect();
    v.sort_unstable();
    v.dedup();
    let _ = writeln!(out, "sorted {} {:?}", v.len(), &v[..5]);
    print!("{out}");
}
