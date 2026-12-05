//! The patch relink's writing: a changed object's sections relocated from
//! the last link's state alone — its sections' places, and the symbol table
//! of where every global was (`<output>.syms`) — without this link's
//! resolution or layout. (See the design, "What is left is the front
//! half".)

use crate::incremental::{Place, State, SymbolTable};
use crate::object::{Object, SymbolKind, scn};
use crate::write::{Relocator, Target};
use turbonop_coff::relocation::amd64;

/// What a patch writes against: the last link's state and symbol table.
pub struct Patcher<'a> {
    pub last: &'a State,
    pub syms: &'a SymbolTable,
    relocator: Relocator,
    /// Each of the last image's sections' last contribution's address:
    /// after it, the image writer's gap is zeros, not `int3`.
    last_starts: Vec<u32>,
}

impl<'a> Patcher<'a> {
    pub fn new(last: &'a State, syms: &'a SymbolTable) -> Patcher<'a> {
        let relocator = Relocator {
            base: syms.base,
            sections: last
                .sections
                .iter()
                .map(|s| (s.rva, s.virtual_size))
                .collect(),
            tls: syms.tls,
        };
        let mut last_starts = vec![0u32; last.sections.len()];
        for (_, p) in last.places.entries() {
            if p.size == 0 {
                continue;
            }
            if let Some(i) = last
                .sections
                .iter()
                .position(|s| p.rva >= s.rva && p.rva < s.rva + s.virtual_size.max(1))
            {
                last_starts[i] = last_starts[i].max(p.rva);
            }
        }
        Patcher {
            last,
            syms,
            relocator,
            last_starts,
        }
    }

    /// Where each of `object`'s sections was in the last image (the object
    /// named `name`), if it was there.
    pub fn places(&self, name: &str, object: &Object) -> Vec<Option<Place>> {
        crate::incremental::section_identities(name, object)
            .into_iter()
            .map(|id| self.last.places.get(&id).copied())
            .collect()
    }

    /// Where symbol `i` of `object` is (its sections at `places`), and
    /// whether a reference to it goes through its stub (`through_stub`).
    fn target(
        &self,
        object: &Object,
        places: &[Option<Place>],
        i: u32,
        through_stub: bool,
    ) -> Target {
        let Some(sym) = object.symbols.get(i as usize) else {
            return Target::None;
        };
        if sym.is_external() {
            return match self.syms.place(sym.name) {
                Some(p) if through_stub && p.stub.is_some() => {
                    Target::Rva(p.stub.unwrap_or_default())
                }
                Some(p) => p.target,
                None => Target::None,
            };
        }
        match sym.kind {
            SymbolKind::Local { section, value } => places
                .get(section as usize)
                .copied()
                .flatten()
                .map_or(Target::None, |p| Target::Rva(p.rva + value)),
            SymbolKind::Absolute(v) => Target::Absolute(u64::from(v)),
            _ => Target::None,
        }
    }

    /// Section `s` of `object` (its sections at `places`), relocated, into
    /// `out` (its place's bytes, as many as the section has); what went
    /// wrong, if anything (a target the last image hadn't).
    pub fn section(
        &self,
        object: &Object,
        places: &[Option<Place>],
        s: usize,
        out: &mut [u8],
    ) -> Result<(), String> {
        let sec = &object.sections[s];
        let place = places[s].ok_or("not in the last image")?;
        out.get_mut(..sec.data.len())
            .ok_or("larger than its place")?
            .copy_from_slice(sec.data);
        // (As the image writer does: code and data refer to each function
        // through its stub; unwind and exception data, to the function.)
        let discardable = sec.characteristics & scn::MEM_DISCARDABLE != 0;
        let through_stubs = self.syms.stubs.is_some()
            && !discardable
            && !sec.name.starts_with(b".pdata")
            && !sec.name.starts_with(b".xdata");
        for rel in sec.relocations {
            let kind = rel.kind.get();
            let stub = through_stubs && !matches!(kind, amd64::SECREL | amd64::SECTION);
            let target = self.target(object, places, rel.symbol_table_index.get(), stub);
            if discardable && target == Target::None {
                continue;
            }
            self.relocator.relocate(
                out,
                rel.virtual_address.get() as usize,
                kind,
                target,
                place.rva,
            )?;
        }
        Ok(())
    }
}

impl Patcher<'_> {
    /// Where the last image's byte at `rva` is in its file.
    pub fn file_offset(&self, rva: u32) -> Option<usize> {
        let s = self
            .last
            .sections
            .iter()
            .find(|s| rva >= s.rva && rva < s.rva + s.raw_size.max(s.virtual_size))?;
        (rva - s.rva < s.raw_size).then(|| (s.file_offset + (rva - s.rva)) as usize)
    }

    /// Whether the last image's section at `rva` is code (its gaps are
    /// `int3`, as the image writer fills them).
    pub fn is_code(&self, rva: u32) -> bool {
        self.last
            .sections
            .iter()
            .find(|s| rva >= s.rva && rva < s.rva + s.virtual_size.max(1))
            .is_some_and(|s| s.characteristics & scn::CNT_CODE != 0)
    }

    /// Writes into the last image (`image`) section `s` of `object` (its
    /// sections at `places`): its bytes relocated, and what's left of its
    /// place after them filled as the image writer fills gaps.
    pub fn write_section(
        &self,
        image: &mut [u8],
        object: &Object,
        places: &[Option<Place>],
        s: usize,
    ) -> Result<(), String> {
        let sec = &object.sections[s];
        let place = places[s].ok_or("not in the last image")?;
        if sec.data.is_empty() {
            return Ok(());
        }
        let at = self
            .file_offset(place.rva)
            .ok_or("its place isn't in the last image's file")?;
        let old = place.size.max(crate::n32(sec.data.len())) as usize;
        let dst = image
            .get_mut(at..at + old)
            .ok_or("its place is past the last image's end")?;
        self.section(object, places, s, &mut dst[..sec.data.len()])?;
        let last_in_section = self
            .last
            .sections
            .iter()
            .position(|x| place.rva >= x.rva && place.rva < x.rva + x.virtual_size.max(1))
            .is_some_and(|i| self.last_starts[i] == place.rva);
        let fill = if self.is_code(place.rva) && !last_in_section {
            0xCC
        } else {
            0
        };
        dst[sec.data.len()..].fill(fill);
        Ok(())
    }
}

/// Replaces, in the last image's `.pdata` (`pdata`: its bytes, sorted by
/// function), each entry of `entries` whose function's start it has: a
/// patched function is where it was, so the table stays sorted. Fails if
/// one's function isn't there.
pub fn replace_pdata(pdata: &mut [u8], entries: &[[u8; 12]]) -> Result<(), String> {
    let begin = |e: &[u8]| u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
    let table = pdata.as_chunks_mut::<12>().0;
    for e in entries {
        let b = begin(e);
        if b == 0 {
            continue;
        }
        let i = table
            .binary_search_by_key(&b, |t| begin(t))
            .map_err(|_| format!("no .pdata entry for the function at {b:#x}"))?;
        table[i] = *e;
    }
    Ok(())
}

/// Sets the last image's time stamps (`image`: its file) to `stamp`, as a
/// link writes them: the file header's and each debug directory entry's.
pub fn set_time_stamps(image: &mut [u8], stamp: u32) -> Option<()> {
    let u16_at = |b: &[u8], at: usize| -> Option<u16> {
        Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
    };
    let u32_at = |b: &[u8], at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
    };
    let pe = u32_at(image, 0x3C)? as usize;
    let sections = usize::from(u16_at(image, pe + 6)?);
    let optional = usize::from(u16_at(image, pe + 20)?);
    let opt = pe + 24;
    let is64 = u16_at(image, opt)? == 0x20B;
    let dirs = opt + if is64 { 112 } else { 96 };
    let table = opt + optional;
    // (Each section's address, size, and file offset.)
    let mut map = Vec::with_capacity(sections);
    for i in 0..sections {
        let h = table + 40 * i;
        map.push((
            u32_at(image, h + 12)?,
            u32_at(image, h + 16)?,
            u32_at(image, h + 20)?,
        ));
    }
    let file_offset = |rva: u32| -> Option<usize> {
        map.iter()
            .find(|&&(at, raw, _)| rva >= at && rva < at + raw)
            .map(|&(at, _, off)| (off + (rva - at)) as usize)
    };
    image
        .get_mut(pe + 8..pe + 12)?
        .copy_from_slice(&stamp.to_le_bytes());
    // (The debug directory: entry 6. The export directory's stamp is
    // link.exe's all ones, whatever the link's.)
    let dir = |image: &[u8], k: usize| -> Option<(u32, u32)> {
        Some((
            u32_at(image, dirs + 8 * k)?,
            u32_at(image, dirs + 8 * k + 4)?,
        ))
    };
    if let Some((rva, size)) = dir(image, 6).filter(|d| d.1 >= 28)
        && let Some(at) = file_offset(rva)
    {
        for k in 0..(size as usize / 28) {
            let e = at + 28 * k;
            image
                .get_mut(e + 4..e + 8)?
                .copy_from_slice(&stamp.to_le_bytes());
        }
    }
    Some(())
}

impl Patcher<'_> {
    /// Section `s` of `object` (its sections at `places`) with its
    /// relocations applied, as the image writer's `relocated` does for debug
    /// information: a SECREL in a thread-local's record, its offset in the
    /// TLS template; in any other, its offset in its section; a relocation
    /// to what the last image hadn't, its field as it was.
    pub fn relocated(&self, object: &Object, places: &[Option<Place>], s: usize) -> Vec<u8> {
        let sec = &object.sections[s];
        let mut out = sec.data.to_vec();
        let thread = if sec.name.starts_with(b".debug$S") {
            crate::write::Image::thread_records(sec.data)
        } else {
            Vec::new()
        };
        for rel in sec.relocations {
            let at = rel.virtual_address.get() as usize;
            let target = self.target(object, places, rel.symbol_table_index.get(), false);
            if rel.kind.get() == amd64::SECREL
                && !thread.iter().any(|r| r.contains(&at))
                && let Target::Rva(rva) = target
                && let Some(field) = out.get_mut(at..at + 4)
            {
                let n = self.relocator.section_number(rva);
                let start = n
                    .checked_sub(1)
                    .and_then(|i| self.relocator.sections.get(usize::from(i)))
                    .map_or(0, |&(start, _)| start);
                let old = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
                field.copy_from_slice(&old.wrapping_add(rva - start).to_le_bytes());
                continue;
            }
            let _ = self
                .relocator
                .relocate(&mut out, at, rel.kind.get(), target, 0);
        }
        out
    }
}

/// How two updates of the PDB at `path` compare (each applied to a copy of
/// it): "the same", or which streams differ (their numbers, and where).
pub fn compare_updates(
    path: &std::path::Path,
    a: &turbonop_pdb_write::Updated,
    b: &turbonop_pdb_write::Updated,
) -> String {
    let Ok(old) = std::fs::read(path) else {
        return "the last PDB isn't there".to_owned();
    };
    let apply = |u: &turbonop_pdb_write::Updated| {
        let mut file = old.clone();
        if (file.len() as u64) < u.len {
            file.resize(usize::try_from(u.len).unwrap_or(usize::MAX), 0);
        }
        for w in &u.writes {
            let at = usize::try_from(w.offset).unwrap_or(usize::MAX);
            if let Some(dst) = file.get_mut(at..at + w.bytes.len()) {
                dst.copy_from_slice(&w.bytes);
            }
        }
        file
    };
    let (fa, fb) = (apply(a), apply(b));
    let (Ok(ma), Ok(mb)) = (turbonop_pdb::Msf::parse(&fa), turbonop_pdb::Msf::parse(&fb)) else {
        return "one isn't an MSF file".to_owned();
    };
    if ma.stream_count() != mb.stream_count() {
        return format!("{} streams, not {}", mb.stream_count(), ma.stream_count());
    }
    let mut differ = Vec::new();
    for i in 0..u32::try_from(ma.stream_count()).unwrap_or(0) {
        let (sa, sb) = (ma.stream(i).ok(), mb.stream(i).ok());
        let same = match (&sa, &sb) {
            (Some(x), Some(y)) => x[..] == y[..],
            (None, None) => true,
            _ => false,
        };
        if !same {
            let at = match (&sa, &sb) {
                (Some(x), Some(y)) => x
                    .iter()
                    .zip(y.iter())
                    .position(|(p, q)| p != q)
                    .unwrap_or(x.len().min(y.len())),
                _ => 0,
            };
            let near = |x: &Option<turbonop_pdb::StreamData<'_>>| {
                x.as_ref()
                    .and_then(|x| x.get(at..(at + 12).min(x.len())))
                    .map(|b| b.iter().map(|v| format!("{v:02x}")).collect::<String>())
                    .unwrap_or_default()
            };
            differ.push(format!(
                "stream {i} ({} | {} bytes, from {at:#x}: {} | {})",
                sa.as_ref().map_or(0, |x| x.len()),
                sb.as_ref().map_or(0, |x| x.len()),
                near(&sa),
                near(&sb)
            ));
        }
    }
    if differ.is_empty() {
        "the same".to_owned()
    } else {
        format!(
            "{} streams differ: {}",
            differ.len(),
            differ
                .iter()
                .take(6)
                .cloned()
                .collect::<Vec<_>>()
                .join("; ")
        )
    }
}
