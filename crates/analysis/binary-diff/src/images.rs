//! Two images compared, whatever their format: part by part (see
//! [`crate::tables`]).

use std::path::Path;

use turbonop_image::{Format, ImageView};
use turbonop_program::{Opened, Program};

use crate::names::{self, Names};
use crate::side::Side;
use crate::{Error, Options, Part, Report, tables};

/// Parts that only say where things are and what built them: comparing for
/// equivalence, not compared unless asked for by name. (The others compare
/// what they hold: the bytes, the section table, the data directories. The
/// Rich header's counts link.exe's incremental relink leaves as they were;
/// the POGO entry's COFF groups say where each group lies; the DLLs are the
/// imports', and the initializers' tables are data, compared by name.)
const LAYOUT: [&str; 7] = [
    "bytes",
    "sections",
    "directories",
    "rich",
    "coffgroups",
    "libraries",
    "initializers",
];

/// A side of `opened`, its names a map's if `map` is given.
fn side<'p, 'd>(
    program: &'p Program<'d>,
    missing: bool,
    map: Option<&Path>,
    o: &Options,
) -> Result<Side<'p, 'd>, turbonop_program::Error> {
    let read = |sections: &[(u64, u64)]| -> Result<Names, turbonop_program::Error> {
        match map {
            Some(path) => names::of_map(path, sections),
            None => names::of_program(program, missing, sections),
        }
    };
    let of = map.is_none().then_some(program);
    Side::new(&program.image, of, o.equivalent, read)
}

/// Compares the images `o.a` and `o.b`.
pub(crate) fn compare(o: &Options, slice: turbonop_macho::SliceChoice) -> Result<Report, Error> {
    let open = |path: &Path, debug: Option<&Path>| Opened::open_or_infer(path, debug, slice);
    let (oa, ob) = (
        open(&o.a, o.debug[0].as_deref())?,
        open(&o.b, o.debug[1].as_deref())?,
    );
    let (pa, pb) = (oa.program()?, ob.program()?);
    let (ia, ib) = (&pa.image, &pb.image);
    if ia.format() != ib.format() {
        return Err(Error::Formats(ia.format(), ib.format()));
    }
    if std::mem::discriminant(ia) != std::mem::discriminant(ib) {
        return Err(Error::Kinds);
    }
    if ia.format() != Format::Pe && o.map.iter().any(Option::is_some) {
        return Err(Error::MapNotOfPe);
    }
    let mut sa = side(&pa, oa.missing_debug().is_some(), o.map[0].as_deref(), o)?;
    let mut sb = side(&pb, ob.missing_debug().is_some(), o.map[1].as_deref(), o)?;
    Side::pair(&mut sa, &mut sb);
    let parts = tables::of(ia).parts();
    let debug = sa.dwarf.is_some() || sb.dwarf.is_some();
    let debug_parts: &[&str] = if debug { &crate::dwarf::PARTS } else { &[] };
    let known: Vec<&str> = parts
        .iter()
        .map(|p| p.0)
        .chain(debug_parts.iter().copied())
        .collect();
    o.check_parts(&known)?;
    let wanted: Vec<_> = parts
        .iter()
        .filter(|(k, _)| o.wants(k) && !(o.equivalent && o.only.is_none() && LAYOUT.contains(k)))
        .collect();
    let mut done: Vec<Part> =
        turbonop_par::map_balanced(&wanted, 1, |(_, compare)| compare(&sa, &sb, o));
    // (Of a universal file, one architecture's image is compared.)
    // (One in an archive isn't a universal file's.)
    let whole = |path: &Path, own: usize| std::fs::metadata(path).map_or(own as u64, |m| m.len());
    let (wa, wb) = (whole(&o.a, sa.data.len()), whole(&o.b, sb.data.len()));
    if (wa, wb) != (sa.data.len() as u64, sb.data.len() as u64)
        && let Some(p) = done.iter_mut().find(|p| p.key == "bytes")
    {
        p.note(format!(
            "of universal files, only the images for {} compared ({} of {wa} | {} of {wb} bytes)",
            sa.arch(),
            sa.data.len(),
            sb.data.len()
        ));
    }
    // (Two links of the same inputs have the same DWARF, each address in
    // it relocated: comparing for equivalence, only if asked for.)
    if !o.equivalent || o.only.is_some() {
        done.extend(crate::dwarf::compare(&sa, &sb, o));
    }
    Ok(Report {
        kind: "image",
        parts: done,
    })
}
