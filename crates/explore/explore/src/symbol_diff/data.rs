//! A datum's bytes in two builds.

use serde::Serialize;
use turbonop_image::ImageView as _;
use turbonop_program::Program;
use turbonop_program_model::symbols::Symbol;

use crate::Error;

/// How a datum's bytes compare, at the offsets both have.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DataDiff {
    /// How many bytes were compared: the smaller size.
    pub compared: u64,
    /// How many of those differ, but for the pointers'.
    pub differing: u64,
    /// The runs of bytes that differ.
    pub bytes: Vec<BytesDiff>,
    /// The pointers (the slots the loader writes an address into) that
    /// point elsewhere, by the names there.
    pub pointers: Vec<PointerDiff>,
}

impl DataDiff {
    /// Whether nothing differs.
    pub fn is_same(&self) -> bool {
        self.bytes.is_empty() && self.pointers.is_empty()
    }
}

/// A run of bytes that differ.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BytesDiff {
    /// From the start of the datum.
    pub offset: u64,
    /// How many.
    pub size: u64,
    /// The old ones, as hexadecimal digits.
    pub before: String,
    /// The new ones.
    pub after: String,
}

/// A pointer that points elsewhere.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PointerDiff {
    /// From the start of the datum.
    pub offset: u64,
    /// Where it pointed; none, if no pointer was there.
    pub before: Option<String>,
    /// Where it points.
    pub after: Option<String>,
}

/// A slot of a datum: its offset, its width, and what it points to.
type Slot = (u64, u64, String);

/// A datum's bytes in the file (the rest are zeros), and its pointers.
fn read<'p>(program: &'p Program<'_>, s: &Symbol) -> Result<(&'p [u8], Vec<Slot>), Error> {
    let bytes = program.image.bytes_at(s.addr, s.size.file).unwrap_or(&[]);
    let end = s.addr.saturating_add(s.size.vm.max(s.size.file));
    let slots = program.image.pointer_slots();
    let first = slots.partition_point(|p| p.address < s.addr);
    let mine = slots[first..].iter().take_while(|p| p.address < end);
    let names = program.address_names()?;
    let base = program.image.pointer_base();
    let imports = program.import_names();
    let pointers = mine
        .map(|p| {
            let name = match p.target {
                Some(to) => names.name(base.wrapping_add(to)),
                None => imports
                    .iter()
                    .find(|(at, _)| *at == p.address)
                    .map(|(_, name)| name.clone()),
            };
            let name = name.unwrap_or_else(|| match p.target {
                Some(to) => format!("{to:#x}"),
                None => "an import".into(),
            });
            (p.address - s.addr, u64::from(p.width), name)
        })
        .collect();
    Ok((bytes, pointers))
}

pub(super) fn compare(
    (old, was): (&Program<'_>, &Symbol),
    (new, is): (&Program<'_>, &Symbol),
) -> Result<DataDiff, Error> {
    let ((a, from), (b, to)) = (read(old, was)?, read(new, is)?);
    let size = |s: &Symbol| s.size.vm.max(s.size.file);
    let compared = size(was).min(size(is));
    Ok(differences(compared, (a, &from), (b, &to)))
}

/// What differs in the first `compared` bytes.
fn differences(compared: u64, (a, from): (&[u8], &[Slot]), (b, to): (&[u8], &[Slot])) -> DataDiff {
    let mut out = DataDiff {
        compared,
        ..DataDiff::default()
    };
    // The pointers, by offset: both lists are in order.
    let (mut i, mut j) = (0, 0);
    loop {
        let at = |s: Option<&Slot>| s.map_or(u64::MAX, |s| s.0);
        let offset = at(from.get(i)).min(at(to.get(j)));
        if offset >= compared {
            break;
        }
        let before = from.get(i).filter(|s| s.0 == offset).map(|s| s.2.clone());
        let after = to.get(j).filter(|s| s.0 == offset).map(|s| s.2.clone());
        i += usize::from(before.is_some());
        j += usize::from(after.is_some());
        if before != after {
            out.pointers.push(PointerDiff {
                offset,
                before,
                after,
            });
        }
    }
    // The bytes, but for those that are a pointer's in both (compared
    // above: its bytes are an address).
    let mut masks = from
        .iter()
        .filter(|s| to.binary_search_by_key(&s.0, |t| t.0).is_ok())
        .map(|s| (s.0, s.0.saturating_add(s.1)))
        .peekable();
    let in_file = a.len().max(b.len()) as u64;
    let byte = |of: &[u8], i: usize| of.get(i).copied().unwrap_or(0);
    let mut run: Option<usize> = None;
    #[allow(clippy::cast_possible_truncation)] // (Within a slice.)
    let end = compared.min(in_file) as usize;
    for i in 0..=end {
        while masks.next_if(|m| m.1 <= i as u64).is_some() {}
        let masked = masks.peek().is_some_and(|m| m.0 <= i as u64);
        if i < end && !masked && byte(a, i) != byte(b, i) {
            run.get_or_insert(i);
        } else if let Some(start) = run.take() {
            let hex = |of: &[u8]| -> String {
                (start..i).map(|i| format!("{:02x}", byte(of, i))).collect()
            };
            let size = (i - start) as u64;
            out.differing += size;
            out.bytes.push(BytesDiff {
                offset: start as u64,
                size,
                before: hex(a),
                after: hex(b),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_and_pointers() {
        let slot = |at: u64, to: &str| (at, 4, to.to_string());
        let a = [1, 2, 3, 4, 9, 9, 9, 9, 5, 6];
        let b = [1, 0, 0, 4, 7, 7, 7, 7, 5];
        let d = differences(20, (&a, &[slot(4, "x")]), (&b, &[slot(4, "y")]));
        // (Past what a file has, zeros.)
        let runs: Vec<_> = d
            .bytes
            .iter()
            .map(|r| (r.offset, r.before.as_str(), r.after.as_str()))
            .collect();
        assert_eq!(runs, [(1, "0203", "0000"), (9, "06", "00")]);
        assert_eq!(d.differing, 3);
        assert_eq!(d.pointers.len(), 1);
        // The same pointer, though the addresses differ.
        let d = differences(8, (&a, &[slot(4, "x")]), (&b, &[slot(4, "x")]));
        assert!(d.pointers.is_empty());
        assert_eq!(d.bytes.len(), 1);
        // A pointer in one only: that, and its bytes.
        let d = differences(8, (&a, &[]), (&b, &[slot(4, "x")]));
        assert_eq!(d.pointers[0].before, None);
        assert_eq!(d.bytes.len(), 2);
        assert!(differences(0, (&a, &[slot(4, "x")]), (&b, &[])).is_same());
    }
}
