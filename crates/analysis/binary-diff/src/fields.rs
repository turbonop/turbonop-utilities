//! Comparing two copies of a function or datum by their bytes: the same,
//! but for fields that refer to things, and those the same things by name.

use turbonop_image::{Arch, ImageView};

use crate::places;
use crate::side::{Place, Side, same_place};

/// How two copies of one function or datum compare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Same {
    /// Byte for byte.
    Identical,
    /// Only where they refer to what is elsewhere (a call, a pointer),
    /// and those refer to the same names.
    Moved,
    /// Where they refer to something one image has no name for (so it can't
    /// be told whether the two refer to the same thing), and otherwise
    /// only where they refer to what moved.
    Unnamed,
    /// In the padding after them (link.exe fills code's with int3, 0xCC;
    /// and before it, perhaps where they refer to what moved).
    Padding,
    /// Not the same: from this offset.
    Different(usize),
}

/// How a field holds what it refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// As a displacement from the field's end (most x64 instructions';
    /// immediates after it would shift this, so the target's name decides).
    Relative,
    /// As a pointer.
    Pointer,
    /// As an address of the image's own: a PE image's RVA (an import's
    /// hint/name entry, a table's); a 32-bit immediate, of an image loaded
    /// where it says.
    Address,
    /// As a place in a WebAssembly module's table of functions (a virtual
    /// function's).
    Table,
    /// As an offset in the TLS template (a thread-local datum's, in code):
    /// only comparing for equivalence, where templates are laid out apart.
    Tls,
}

impl Held {
    fn text(self) -> &'static str {
        match self {
            Held::Relative => "rel32",
            Held::Pointer => "address",
            Held::Address => "RVA",
            Held::Table => "table index",
            Held::Tls => "TLS offset",
        }
    }

    /// Where a field of this kind whose bytes are `bytes`, ending at `end`,
    /// refers to.
    fn target(self, s: &Side<'_, '_>, bytes: &[u8], end: u64) -> Option<u64> {
        let value = s.word(bytes);
        match self {
            Held::Relative => {
                let d = u32::try_from(value).ok()?.cast_signed();
                end.checked_add_signed(i64::from(d))
            }
            Held::Pointer => (bytes.len() as u64 == s.pointer).then(|| s.pointed(value)),
            Held::Address => Some(value),
            Held::Table => {
                let table = &s.table;
                let i = table.binary_search_by_key(&value, |t| t.0).ok()?;
                (value != 0).then(|| table.get(i).map(|t| t.1)).flatten()
            }
            Held::Tls => {
                let (start, size) = s.tls.filter(|&(_, size)| value < size)?;
                debug_assert!(value < size);
                start.checked_add(value)
            }
        }
    }
}

/// The fields tried where two copies differ, in this order. (A 64-bit
/// image's pointers are 8 bytes, ARM64's too; only x64's code has 32-bit
/// relative displacements.)
fn kinds(s: &Side<'_, '_>) -> Vec<(usize, Held)> {
    let mut v = Vec::new();
    // (Nor of a .NET assembly, whose IL names things by tokens.)
    if s.assembly.is_some() {
        return v;
    }
    // (Not of a position-independent image: the loader writes every address
    // its data hold, and says where; and a small number isn't one.)
    let fixed = s.image.mapping().is_some_and(|m| m.file_address != 0);
    if !s.is_pe() && !fixed && s.image.wasm().is_none() {
        return v;
    }
    if s.arch() == Arch::X64 && s.is_pe() {
        v.push((4, Held::Relative));
    }
    if s.pointer == 8 {
        v.push((8, Held::Pointer));
        v.push((4, Held::Address));
        if s.is_pe() {
            v.push((8, Held::Address));
        }
    } else {
        v.push((4, Held::Pointer));
        if s.is_pe() {
            v.push((4, Held::Address));
        }
    }
    if s.through_stubs {
        v.push((4, Held::Tls));
    }
    v
}

/// Whether `x` in `a` and `y` in `b` (32-bit fields) are a biased table
/// base: a switch over values from N addresses its table as `table -
/// N*scale`, which names no object; the table lies a little past it. So: a
/// section contribution starting within 64 KiB past `x` that moved, from
/// `a` to `b`, exactly as far as `y` is from `x`.
fn biased(a: &Side<'_, '_>, x: u64, b: &Side<'_, '_>, y: u64) -> bool {
    const REACH: u64 = 64 << 10;
    let moved = y.wrapping_sub(x);
    a.all
        .contributions_after(x, REACH)
        .take(256)
        .any(|(start, key)| {
            b.contrib_starts
                .get(key)
                .is_some_and(|&there| there.wrapping_sub(start) == moved)
        })
}

/// What the field covering offset `i` of the copies refers to in each
/// image, described (comparing for equivalence, to say why a difference
/// isn't explained): the first field read that lands in both.
pub(crate) fn refers_to(
    a: &Side<'_, '_>,
    ra: u64,
    x: &[u8],
    b: &Side<'_, '_>,
    rb: u64,
    y: &[u8],
    i: usize,
) -> Option<String> {
    // (The least ambiguous reading first: any four bytes, read as a rel32,
    // land somewhere.)
    let mut kinds = kinds(a);
    kinds.retain(|&(w, how)| !(w == 8 && how == Held::Address));
    kinds.sort_by_key(|&(_, how)| match how {
        Held::Pointer | Held::Table => 0,
        Held::Tls => 1,
        Held::Address => 2,
        Held::Relative => 3,
    });
    // (From a field covering `i` to one in the instruction starting there.)
    for (w, how) in kinds {
        for start in i.saturating_sub(w - 1)..=i + 11 {
            let end = start + w;
            if end > x.len() || x[start..end] == y[start..end] {
                continue;
            }
            let read = |s: &Side<'_, '_>, base: u64, bytes: &[u8]| -> Option<u64> {
                let to = how.target(s, &bytes[start..end], base.checked_add(end as u64)?)?;
                s.named(to)?;
                Some(to)
            };
            if let (Some(px), Some(py)) = (read(a, ra, x), read(b, rb, y))
                && (px, py) != (0, 0)
            {
                return Some(format!(
                    "{} at +{start:#x} to {} | {}",
                    how.text(),
                    a.describe(px),
                    b.describe(py)
                ));
            }
        }
    }
    None
}

/// [`compare`], of WebAssembly's tables of virtual functions: numbers there
/// are places in the module's table of functions too.
pub(crate) fn compare_table(
    a: &Side<'_, '_>,
    ra: u64,
    x: &[u8],
    b: &Side<'_, '_>,
    rb: u64,
    y: &[u8],
) -> Same {
    // (The same number may be another function's place.)
    let words = |v: &[u8]| -> Vec<u64> { v.as_chunks::<4>().0.iter().map(|w| a.word(w)).collect() };
    for (i, (u, v)) in words(x).into_iter().zip(words(y)).enumerate() {
        let function = |s: &Side<'_, '_>, v: u64| {
            let i = s.table.binary_search_by_key(&v, |t| t.0).ok()?;
            (v != 0)
                .then(|| s.table.get(i).map(|t| s.named(t.1)))
                .flatten()
        };
        if let (Some(p), Some(q)) = (function(a, u), function(b, v))
            && u == v
            && same_place(&p, &q) == Some(false)
        {
            return Same::Different(4 * i);
        }
    }
    let mut kinds = kinds(a);
    kinds.insert(0, (4, Held::Table));
    compare_as(&kinds, a, ra, x, b, rb, y)
}

/// Whether the copies `x` (in `a`, at `ra`) and `y` (in `b`, at `rb`)
/// differ only in their references: each differing range explained by a
/// 32-bit relative displacement (x64's RIP-relative operands and calls)
/// or a pointer-sized address, whose targets in each image have one name.
pub(crate) fn compare(
    a: &Side<'_, '_>,
    ra: u64,
    x: &[u8],
    b: &Side<'_, '_>,
    rb: u64,
    y: &[u8],
) -> Same {
    compare_as(&kinds(a), a, ra, x, b, rb, y)
}

/// [`compare`], trying fields of `kinds`.
fn compare_as(
    kinds: &[(usize, Held)],
    a: &Side<'_, '_>,
    ra: u64,
    x: &[u8],
    b: &Side<'_, '_>,
    rb: u64,
    y: &[u8],
) -> Same {
    if x == y {
        return Same::Identical;
    }
    let pad = |b: u8| b == 0xCC || b == 0;
    if x.len() != y.len() {
        // (Sized as far as the next name: one may run on into padding the
        // other hasn't, a datum last before an incremental image's room.
        // The same but for that: at most a difference in padding.)
        let n = x.len().min(y.len());
        if x[n..].iter().all(|&b| pad(b)) && y[n..].iter().all(|&b| pad(b)) && n > 0 {
            return match compare_as(kinds, a, ra, &x[..n], b, rb, &y[..n]) {
                Same::Identical => Same::Padding,
                same => same,
            };
        }
        return Same::Different(0);
    }
    // Where the rest is padding in both.
    let used = |v: &[u8]| v.iter().rposition(|&b| !pad(b)).map_or(0, |i| i + 1);
    let padding = used(x).max(used(y));
    let first = x.iter().zip(y).position(|(p, q)| p != q).unwrap_or(0);
    if first >= padding {
        // (Padding only if the differences are at the end: what precedes
        // is the same.)
        return Same::Padding;
    }
    let mut i = first;
    let mut padded = false;
    let mut unnamed = false;
    while i < x.len() {
        if x[i] == y[i] {
            i += 1;
            continue;
        }
        // The rest is padding in both: the copies differ in their padding
        // (and before it, only where they refer to what moved).
        if i >= padding {
            padded = true;
            break;
        }
        // Try a field covering `i`, each starting up to its width before
        // it.
        let mut explained = None;
        'try_fields: for &(w, how) in kinds {
            for start in i.saturating_sub(w - 1)..=i {
                let end = start + w;
                if end > x.len() {
                    continue;
                }
                let target = |s: &Side<'_, '_>, base: u64, bytes: &[u8]| {
                    let to = how.target(s, &bytes[start..end], base.checked_add(end as u64)?)?;
                    Some((to, s.named(to)?))
                };
                let (tx, ty) = (target(a, ra, x), target(b, rb, y));
                // (Comparing for equivalence, or a biased table base: see
                // `biased`.)
                let field = Field {
                    how,
                    width: w,
                    values: [a.word(&x[start..end]), b.word(&y[start..end])],
                };
                if a.through_stubs && equivalent(a, ra, b, rb, &field, &tx, &ty) {
                    explained = Some(end);
                    break 'try_fields;
                }
                let (Some((px, nx)), Some((py, ny))) = (tx, ty) else {
                    continue;
                };
                match same_place(&Some(nx.clone()), &Some(ny.clone())) {
                    // The same place: an offset into what has a name in both.
                    Some(true) => {
                        explained = Some(end);
                        break 'try_fields;
                    }
                    // Into each image, but without a name in both.
                    // (Comparing for equivalence, that explains nothing:
                    // every place must be told the same.)
                    None if !a.through_stubs => {
                        // (Named in neither: by what is there.)
                        match (nx, ny) {
                            (None, None) => match places::alike(a, px, b, py, 1) {
                                Some(true) => {}
                                Some(false) => continue,
                                None => unnamed = true,
                            },
                            _ => unnamed = true,
                        }
                        explained = Some(end);
                        break 'try_fields;
                    }
                    _ => {}
                }
            }
        }
        match explained {
            Some(end) => i = end,
            None => return Same::Different(i),
        }
    }
    if unnamed {
        Same::Unnamed
    } else if padded {
        Same::Padding
    } else {
        Same::Moved
    }
}

/// A field where the copies differ: how it is read, and its value in each.
struct Field {
    how: Held,
    width: usize,
    values: [u64; 2],
}

/// A field's target: where it is, and what holds it there.
type Target = Option<(u64, Option<(Vec<String>, u64)>)>;

/// Comparing for equivalence, whether the targets `tx` and `ty` of `field`
/// are the same place by more than their names.
fn equivalent(
    a: &Side<'_, '_>,
    ra: u64,
    b: &Side<'_, '_>,
    rb: u64,
    field: &Field,
    tx: &Target,
    ty: &Target,
) -> bool {
    if let (Some((px, nx)), Some((py, ny))) = (tx, ty) {
        // A place as far from each copy as from the other, unnamed in both
        // or named alike (a table the function's own code reaches, perhaps
        // in what follows another's code), is the same place.
        let named_alike = match (nx, ny) {
            (None, None) => true,
            (Some(x), Some(y)) => x.0.iter().any(|n| y.0.contains(n)),
            _ => false,
        };
        if px.wrapping_sub(ra) == py.wrapping_sub(rb) && named_alike {
            return true;
        }
        // ... or the same place by the layout's rules.
        let place = |n: &Option<(Vec<String>, u64)>| -> Place { Some(n.clone()) };
        if a.same_by_layout(*px, &place(nx), b, *py, &place(ny)) {
            return true;
        }
        // ... or, named in neither, read-only data that reads the same: a
        // constant the code reads, a string literal, which no name tells
        // apart. Its bytes up to its first 0, at least 8 and at most 64.
        if field.how == Held::Relative
            && nx.is_none()
            && ny.is_none()
            && a.in_read_only_data(*px)
            && b.in_read_only_data(*py)
        {
            let (bx, by) = (a.bytes(*px, 64), b.bytes(*py, 64));
            let n = bx
                .iter()
                .position(|&c| c == 0)
                .map_or(64, |z| z + 1)
                .clamp(8, 64);
            if bx.len() >= n && by.len() >= n && bx[..n] == by[..n] {
                return true;
            }
        }
    }
    let [vx, vy] = field.values;
    field.width == 4 && field.how == Held::Address && vx != vy && biased(a, vx, b, vy)
}
