//! What the system does for the images as they run: unwinding, thread-local
//! storage, and what is called before and after the program's own code,
//! compared.

use std::collections::BTreeMap;

use turbonop_dwarf::cfi::{Cfi, CfiKind, Entry};
use turbonop_image::{AnyImage, ImageView, UnwindKind};
use turbonop_pe_image::exception::RuntimeFunction;

use crate::layout::hex;
use crate::side::Side;
use crate::tables::{self, Unwind};
use crate::{Options, Part};

/// How long each function is, by its start, as the unwind data records it
/// (its first part, of one in several).
pub(crate) fn function_lengths(image: &AnyImage<'_>) -> turbonop_hash::Map<u64, u64> {
    let mut lengths = turbonop_hash::Map::default();
    if let Some(pe) = image.pe() {
        for e in pe.runtime_functions() {
            if let RuntimeFunction::X64 { begin, end, .. } = e.function {
                lengths
                    .entry(u64::from(begin.0))
                    .or_insert(u64::from(end.0.saturating_sub(begin.0)));
            }
        }
    } else {
        for f in turbonop_program_model::frames::frames(image) {
            if f.length > 0 {
                lengths.entry(f.function).or_insert(f.length);
            }
        }
    }
    lengths
}

/// Where each thread's copy of a PE image's thread-local data is made from.
pub(crate) struct Template {
    pub address: u64,
    pub size: u64,
}

/// A PE image's thread-local template.
pub(crate) fn tls_template(image: &AnyImage<'_>) -> Option<Template> {
    let pe = image.pe()?;
    let t = pe.tls()?;
    let base = pe.optional_header().image_base().0;
    let rva = |va: u64| u32::try_from(va.checked_sub(base)?).ok().map(u64::from);
    let (start, end) = (rva(t.start_of_raw_data.0)?, rva(t.end_of_raw_data.0)?);
    Some(Template {
        address: start,
        size: end.checked_sub(start)?,
    })
}

/// How an ELF or Mach-O image's functions are unwound, by its call frame
/// information: each one's rules, wherever the image puts them.
pub(crate) fn call_frames(s: &Side<'_, '_>) -> Vec<Unwind> {
    let mut out = Vec::new();
    for t in s.image.unwind_tables() {
        if t.kind != UnwindKind::EhFrame {
            continue;
        }
        let cfi = Cfi {
            data: t.data,
            kind: CfiKind::EhFrame,
            endian: s.image.endian(),
            address: t.address,
            address_size: s.image.arch().pointer_size().unwrap_or(8),
            text_base: None,
            data_base: None,
        };
        let entries: Vec<Entry<'_>> = cfi.entries().collect();
        let mut common = turbonop_hash::Map::default();
        for e in &entries {
            if let Entry::Cie(c) = e {
                common.entry(c.offset).or_insert(c);
            }
        }
        for e in &entries {
            let Entry::Fde(f) = e else { continue };
            // (Padded with no-operations to the entry's alignment.)
            let rules = |b: &[u8]| -> Vec<u8> {
                let used = b.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
                b.get(..used).unwrap_or(&[]).to_vec()
            };
            let own = rules(f.instructions);
            let mut text = hex(&own);
            let mut all = Vec::new();
            if let Some(c) = common.get(&f.cie) {
                let first = rules(c.instructions);
                text = format!("{} {text}", hex(&first));
                all.extend_from_slice(&first);
                all.push(0);
                all.extend_from_slice(&c.code_alignment.to_le_bytes());
                all.extend_from_slice(&c.data_alignment.to_le_bytes());
                all.extend_from_slice(&c.return_address_register.to_le_bytes());
                all.push(u8::from(c.signal_frame) | u8::from(c.b_key) << 1);
                if let Some(p) = c.personality {
                    let name = personality(s, p);
                    text.push_str(&format!(" personality {name}"));
                    all.extend_from_slice(name.as_bytes());
                }
            }
            if f.lsda.is_some() {
                text.push_str(" with an exception table");
            }
            all.push(u8::from(f.lsda.is_some()));
            all.extend_from_slice(&own);
            out.push(Unwind {
                function: f.pc_begin,
                length: f.pc_range,
                rules: all,
                text,
            });
        }
    }
    out
}

/// The personality routine a CIE names: itself, or (as position-independent
/// code has it) what a word that holds its address does.
fn personality(s: &Side<'_, '_>, at: u64) -> String {
    match s.slots_in(at, 1).first().filter(|p| p.address == at) {
        Some(slot) => match s.slot_place(slot) {
            Some(Some((names, _))) => names.into_iter().next().unwrap_or_default(),
            _ => "(unnamed)".into(),
        },
        None if s.names.all_at(at).is_some() => s.names.describe(at),
        None => "(unnamed)".into(),
    }
}

pub(crate) fn exceptions(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let title = if a.is_pe() {
        "Exception data (.pdata)"
    } else {
        "Unwind data"
    };
    let mut p = Part::new("exceptions", title, o.rows);
    // (A table that isn't read says nothing of being the same.)
    let arm = |s: &Side<'_, '_>| s.image.unwind_table(UnwindKind::ArmExidx).is_some();
    if arm(a) || arm(b) {
        p.not_compared = Some("32-bit ARM's exception index isn't read".into());
        return p;
    }
    let tables = tables::of(a.image);
    let (ea, eb) = (tables.unwind(a), tables.unwind(b));
    if ea.len() != eb.len() {
        p.add(format!("entries: {} | {}", ea.len(), eb.len()));
    }
    fn named<'u>(s: &Side<'_, '_>, e: &'u [Unwind]) -> BTreeMap<String, &'u Unwind> {
        e.iter().map(|x| (s.describe(x.function), x)).collect()
    }
    let (na, nb) = (named(a, &ea), named(b, &eb));
    for (k, x) in &na {
        match nb.get(k) {
            None => p.add_with(|| format!("{k}: only in a")),
            Some(y) if x.length != y.length => {
                p.add_with(|| format!("{k}: length {:#x} | {:#x}", x.length, y.length));
            }
            Some(y) if x.rules != y.rules => {
                p.add_with(|| format!("{k}: unwind info {} | {}", x.text, y.text));
            }
            _ => {}
        }
    }
    for k in nb.keys() {
        if !na.contains_key(k) {
            p.add_with(|| format!("{k}: only in b"));
        }
    }
    p
}

pub(crate) fn tls(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("tls", "TLS", o.rows);
    let tables = tables::of(a.image);
    match (tables.tls(a), tables.tls(b)) {
        (None, None) => {}
        (Some(x), Some(y)) => {
            for ((name, u), (_, v)) in x.fields.iter().zip(&y.fields) {
                if u != v {
                    p.add(format!("{name}: {u} | {v}"));
                }
            }
            if x.callbacks != y.callbacks {
                p.add(format!(
                    "callbacks: {} | {}",
                    x.callbacks.join(", "),
                    y.callbacks.join(", ")
                ));
            }
        }
        (x, y) => p.add(format!("present: {} | {}", x.is_some(), y.is_some())),
    }
    p
}

pub(crate) fn initializers(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("initializers", "Initializers", o.rows);
    let tables = tables::of(a.image);
    let list = |s: &Side<'_, '_>| -> Vec<String> {
        tables
            .initializers(s)
            .iter()
            .flat_map(|l| {
                l.entries
                    .iter()
                    .map(|&at| format!("{} {}", l.name, s.describe(at)))
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    crate::linkage::lists(&mut p, &list(a), &list(b));
    p
}
