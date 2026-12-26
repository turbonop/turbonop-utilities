//! The data after a record's handler: a GS cookie's offset, an SEH scope
//! table, or C++ exception handling tables.

use std::io::{self, Write};

use turbonop_core::Rva;
use turbonop_pe_image::ImageFile;

use crate::image::entry_rva;

/// The most rows of an EH table printed: a hostile count (an unreadable
/// table prints a row for each, as dumpbin does) can't print billions.
const MAX_ROWS: u32 = 0x1_0000;

/// Says, of a table with more rows than are shown, that it has.
fn rows_left_out(out: &mut dyn Write, count: u32) -> io::Result<()> {
    if count > MAX_ROWS {
        writeln!(
            out,
            "          (only the first {MAX_ROWS} of {count} shown)"
        )?;
    }
    Ok(())
}

/// Reads handler data as dumpbin does: a word at a time, noting reads
/// outside every section (which give 0).
struct EhReader<'a, 'data> {
    file: &'a ImageFile<'data>,
}

impl EhReader<'_, '_> {
    fn word(&self, out: &mut dyn Write, rva: u32) -> io::Result<u32> {
        let inside = self.file.sections().iter().any(|s| {
            let start = s.virtual_address.get();
            let size = match s.virtual_size.get() {
                0 => s.size_of_raw_data.get(),
                v => v,
            };
            rva >= start && rva - start < size
        });
        if !inside {
            writeln!(out, "Invalid RVA for EH Data")?;
            return Ok(0);
        }
        Ok(self
            .file
            .bytes_at_rva(Rva(rva), 4)
            .ok()
            .map_or(0, |b| u32::from_le_bytes(b.try_into().expect("4 bytes"))))
    }
}

/// The handler's data. dumpbin does not identify the handler; it goes by
/// what the data looks like: a negative word is a GS cookie offset (and the
/// next word is looked at too); then a small count starts an SEH scope
/// table, and an aligned value may be the RVA of C++ EH tables.
pub(super) fn handler_data(
    out: &mut dyn Write,
    file: &ImageFile<'_>,
    rva: Rva,
    va: &dyn Fn(u32) -> u64,
) -> io::Result<()> {
    let r = EhReader { file };
    let mut at = rva.get();
    let mut w = r.word(out, at)?;
    let mut gs = false;
    if (w as i32) < 0 {
        writeln!(out, "   --> GS Cookie Offset = {}", w as i32)?;
        at = at.wrapping_add(4);
        w = r.word(out, at)?;
        gs = true;
    }
    let shown = if w == 0 {
        false
    } else if w < 0x100 {
        seh_scopes(out, &r, at, w, va)?;
        true
    } else if w & 3 == 0 {
        cxx_eh(out, &r, w, va)?
    } else {
        false
    };
    if !shown && !gs {
        writeln!(out, "   --> Unknown exception data = {w:08X}")?;
    }
    Ok(())
}

fn va_or_null(va: &dyn Fn(u32) -> u64, rva: u32) -> String {
    if rva == 0 {
        "NULL".to_string()
    } else {
        format!("{:X}", va(rva))
    }
}

fn seh_scopes(
    out: &mut dyn Write,
    r: &EhReader<'_, '_>,
    at: u32,
    count: u32,
    va: &dyn Fn(u32) -> u64,
) -> io::Result<()> {
    writeln!(out, "   --> SEH Scopes={count}")?;
    rows_left_out(out, count)?;
    for i in 0..count.min(MAX_ROWS) {
        let s = entry_rva(at.wrapping_add(4), i, 16);
        let begin = r.word(out, s)?;
        let end = r.word(out, s.wrapping_add(4))?;
        let handler = r.word(out, s.wrapping_add(8))?;
        let jump = r.word(out, s.wrapping_add(12))?;
        writeln!(
            out,
            "          Scope{i:3}: {:08X}-{:08X}      Handler={}      Jump={}",
            va(begin),
            va(end),
            va_or_null(va, handler),
            va_or_null(va, jump)
        )?;
    }
    Ok(())
}

/// `__CxxFrameHandler3` tables (`FuncInfo`), if `rva` holds them.
fn cxx_eh(
    out: &mut dyn Write,
    r: &EhReader<'_, '_>,
    rva: u32,
    va: &dyn Fn(u32) -> u64,
) -> io::Result<bool> {
    let magic = r.word(out, rva)?;
    if magic & 0x1FFF_FFFF != turbonop_pe_image::eh::magic::VC8 {
        return Ok(false);
    }
    let mut f = [0u32; 10];
    for (i, v) in (0u32..).zip(f.iter_mut()).skip(1) {
        *v = r.word(out, entry_rva(rva, i, 4))?;
    }
    let [
        _,
        max_state,
        unwind_map,
        tries,
        try_map,
        ip_entries,
        ip_map,
        unwind_help,
        es_types,
        flags,
    ] = f;
    writeln!(
        out,
        "   --> EH UnwindHelp={}, Flags={flags:X}",
        unwind_help as i32
    )?;
    writeln!(out, "       IPEntries={ip_entries}:")?;
    rows_left_out(out, ip_entries)?;
    for i in 0..ip_entries.min(MAX_ROWS) {
        let e = entry_rva(ip_map, i, 8);
        let ip = r.word(out, e)?;
        let state = r.word(out, e.wrapping_add(4))?;
        writeln!(
            out,
            "          IPMap{i:3}: {:08X} State={}",
            va(ip),
            state as i32
        )?;
    }
    writeln!(out, "       MaxState={}:", max_state as i32)?;
    rows_left_out(out, max_state)?;
    for i in 0..max_state.min(MAX_ROWS) {
        let e = entry_rva(unwind_map, i, 8);
        let to_state = r.word(out, e)?;
        let action = r.word(out, e.wrapping_add(4))?;
        writeln!(
            out,
            "          UnwindMap{i:3}: ToState={:2} Action={}",
            to_state as i32,
            va_or_null(va, action)
        )?;
    }
    if tries != 0 {
        writeln!(out, "       TryBlocks={tries}:")?;
        rows_left_out(out, tries)?;
        for i in 0..tries.min(MAX_ROWS) {
            let e = entry_rva(try_map, i, 20);
            let mut t = [0u32; 5];
            for (k, v) in (0u32..).zip(t.iter_mut()) {
                *v = r.word(out, entry_rva(e, k, 4))?;
            }
            let [low, high, catch_high, catches, handlers] = t;
            writeln!(
                out,
                "          Try{i:3}:{:3}-{:2} CatchHigh={} Catches={}",
                low as i32, high as i32, catch_high as i32, catches as i32
            )?;
            rows_left_out(out, catches)?;
            for j in 0..catches.min(MAX_ROWS) {
                // dumpbin steps through the handler array a word at a
                // time, rather than a HandlerType (20 bytes) at a time.
                write!(out, "             Catch{j:3}: ")?;
                let h = r.word(out, entry_rva(handlers, j, 4))?;
                writeln!(out, "Handler={}", va_or_null(va, h))?;
            }
        }
    }
    if es_types != 0 {
        let count = r.word(out, es_types)?;
        if count != 0 {
            writeln!(out, "       TypeList.Count={count}:")?;
            let array = r.word(out, es_types.wrapping_add(4))?;
            rows_left_out(out, count)?;
            for i in 0..count.min(MAX_ROWS) {
                let e = entry_rva(array, i, 16);
                let adjectives = r.word(out, e)?;
                let type_addr = r.word(out, e.wrapping_add(4))?;
                let catch_addr = r.word(out, e.wrapping_add(8))?;
                let handler = r.word(out, e.wrapping_add(12))?;
                writeln!(
                    out,
                    "             Type{i:3}: Adjectives={adjectives:08X} TypeAddr={type_addr:08X} CatchAddr={catch_addr:08X} Handler={}",
                    va_or_null(va, handler)
                )?;
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::testutil::image;

    /// Tables at the end of the address space, whose entries would be past
    /// it: they are shown as outside the image, and nothing overflows.
    #[test]
    fn tables_past_the_address_space() {
        const LAST: u32 = 0xFFFF_FFFC;
        let info = [
            turbonop_pe_image::eh::magic::VC8,
            2,
            LAST,
            2,
            LAST,
            2,
            LAST,
            0,
            0x102C,
            0,
        ];
        // (At 0x1000 the function information's address, then it; and at
        // 0x102C the exception types' count and array.)
        let mut words = vec![0x1004];
        words.extend(info);
        words.extend([2, LAST]);
        let data = image(&words);
        let file = ImageFile::parse(&data).unwrap();
        let mut out = Vec::new();
        handler_data(&mut out, &file, Rva(0x1000), &u64::from).unwrap();
        let text = String::from_utf8(out).unwrap();
        for row in ["IPMap  1:", "UnwindMap  1:", "Try  1:", "Type  1:"] {
            assert!(text.contains(row), "{text}");
        }
        assert!(text.contains("Invalid RVA for EH Data"), "{text}");
    }
}
