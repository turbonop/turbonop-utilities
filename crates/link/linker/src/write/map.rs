//! `/MAP`: the map file, in link.exe's format, line for line: its header
//! (the image's name, time stamp, and preferred load address), the groups
//! of each section ("Start Length Name Class"), the public symbols by
//! address ("Publics by Value", with each one's address relative to the
//! image base and where it came from), the entry point, the static
//! symbols, and with `/MAPINFO:EXPORTS` the exports. Lines end in CRLF.
//!
//! Only the time stamp's date differs from link.exe's: link.exe prints it
//! in local time, turbonop-link in UTC.

mod entry;
mod places;
mod publics;
mod statics;

use super::Image;
use crate::address::Rva;
use crate::image_headers::{ImageHeaders, u32_at};
use crate::object::scn;
use entry::{Ordered, write_entries};
use places::Map;
use std::path::Path;

/// The sections `/GUARD:CF` reads its tables from (and drops), whose
/// static symbols link.exe lists at their values.
const GUARD_INPUTS: &[&[u8]] = &[b".gfids$y", b".giats$y", b".gljmp$y", b".gehcont$y"];

/// The map's text, line by line.
#[derive(Default)]
struct Text(Vec<u8>);

impl Text {
    /// Adds a line.
    fn line(&mut self, line: impl AsRef<[u8]>) {
        self.0.extend_from_slice(line.as_ref());
        self.0.extend_from_slice(b"\r\n");
    }
}

/// A map's text after its header ([`Image::map_body`]), in parts (its
/// lines formatted on every core, each part on one), in order: never
/// copied into one.
#[derive(Default)]
pub struct MapBody(Vec<Vec<u8>>);

impl MapBody {
    /// Adds a line.
    fn line(&mut self, line: impl AsRef<[u8]>) {
        if self.0.last().is_none() {
            self.0.push(Vec::new());
        }
        if let Some(last) = self.0.last_mut() {
            last.extend_from_slice(line.as_ref());
            last.extend_from_slice(b"\r\n");
        }
    }

    /// Adds `parts`, each whole lines; the lines after them in a part of
    /// their own.
    fn extend(&mut self, parts: Vec<Vec<u8>>) {
        self.0.extend(parts);
        self.0.push(Vec::new());
    }

    /// Its parts, in order.
    pub fn parts(&self) -> &[Vec<u8>] {
        &self.0
    }

    /// How many bytes it is.
    pub fn len(&self) -> usize {
        self.0.iter().map(Vec::len).sum()
    }
}

impl Image<'_> {
    /// The map of the image named `path`, its time stamp `stamp` (for one
    /// made before the image is written: `/PDBINJECT:MAPFILE`'s).
    pub fn map_stamped(&self, stamp: u32, path: &Path) -> Vec<u8> {
        let mut out = self.map_header_stamped(stamp, path);
        for part in self.map_body(path).parts() {
            out.extend_from_slice(part);
        }
        out
    }

    /// The map's first lines: the image's name (`path`'s), and its time
    /// stamp (as written in `bytes`, the image: /Brepro's is known only
    /// then).
    pub fn map_header(&self, bytes: &[u8], path: &Path) -> Vec<u8> {
        let stamp = ImageHeaders::of(bytes)
            .and_then(|headers| u32_at(bytes, headers.time_stamp()))
            .unwrap_or(0);
        self.map_header_stamped(stamp, path)
    }

    /// How long the map's header is ([`Image::map_header`]'s, whatever
    /// the image's time stamp).
    pub fn map_header_len(&self, path: &Path) -> usize {
        self.map_header_stamped(0, path).len()
    }

    /// [`Image::map_header`] for the time stamp `stamp`.
    fn map_header_stamped(&self, stamp: u32, path: &Path) -> Vec<u8> {
        let mut out = Text::default();
        let stem = path
            .file_stem()
            .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
        out.line(format!(" {stem}"));
        out.line("");
        out.line(if self.r.config.repro {
            // (/Brepro's stamp is a hash, not a time: link.exe says so.)
            format!(" Timestamp is {stamp:08x} (reproducible build file hash)")
        } else {
            format!(" Timestamp is {stamp:08x} ({})", ctime(stamp))
        });
        out.0
    }

    /// The map after its header: everything the layout says (made while
    /// the image and the PDB are written).
    pub fn map_body(&self, path: &Path) -> MapBody {
        let config = &self.r.config;
        let wide = config.target_machine().is_64();
        // (With /TIME+, each step's time.)
        let mut lap_at = std::time::Instant::now();
        let mut lap = |what: &str| {
            if config.time_detail {
                crate::tell(&format!(
                    "turbonop-link:   map, {what}: {:.3} ms",
                    lap_at.elapsed().as_secs_f64() * 1e3
                ));
            }
            lap_at = std::time::Instant::now();
        };
        let map = Map::new(self);
        let mut out = MapBody::default();
        out.line("");
        // (A 32-bit image's in 8 digits.)
        let width = if wide { 16 } else { 8 };
        out.line(format!(" Preferred load address is {:0width$x}", self.base));
        out.line("");
        map.write_groups(&mut out);
        lap("groups");

        let publics = map.publics();
        lap("publics");
        let publics = Ordered::publics(publics);
        lap("publics sorted");
        out.line("");
        out.line(if wide {
            "  Address         Publics by Value              Rva+Base               Lib:Object"
        } else {
            "  Address         Publics by Value              Rva+Base       Lib:Object"
        });
        out.line("");
        out.extend(write_entries(&publics, wide));
        lap("publics written");

        let entry = self.r.entry.and_then(|g| self.rva_of(g));
        let (section, offset) = entry.map_or((0, 0), |rva| map.place(rva));
        out.line("");
        out.line(format!(" entry point at        {section:04x}:{offset:08x}"));
        out.line("");

        let statics = map.statics(path);
        lap("statics");
        out.line(" Static symbols");
        out.line("");
        out.extend(write_entries(&statics, wide));
        lap("statics written");
        if config.map_exports {
            map.write_exports(&mut out);
        }
        out
    }
}

impl Map<'_> {
    /// The groups of each section, empty ones too.
    fn write_groups(&self, out: &mut MapBody) {
        let l = self.l;
        out.line(" Start         Length     Name                   Class");
        let listed = l.sections.iter().enumerate();
        for (i, s) in listed.filter(|(_, s)| s.name != b".reloc") {
            let class = if s.characteristics & scn::CNT_CODE != 0 {
                "CODE"
            } else {
                "DATA"
            };
            // A group starts at its first chunk, the padding before that
            // included; one with no chunks (a
            // table /GUARD's sections leave empty) where what's before it
            // ends. A group with contents runs to the next group with a
            // chunk (its padding with it); an empty one has no length.
            let starts: Vec<Option<Rva>> = s
                .groups
                .iter()
                .map(|(_, chunks)| l.group_start(chunks))
                .collect();
            let ends: Vec<Option<Rva>> = s
                .groups
                .iter()
                .map(|(_, chunks)| {
                    chunks
                        .iter()
                        .map(|&c| {
                            let chunk = &l.chunks[c];
                            chunk.rva + chunk.size
                        })
                        .max()
                })
                .collect();
            let end = s.rva + s.virtual_size;
            for (g, (name, chunks)) in s.groups.iter().enumerate() {
                let next = starts[g + 1..]
                    .iter()
                    .flatten()
                    .next()
                    .copied()
                    .unwrap_or(end);
                // (A guard table's empty group on 4, as its sections are:
                // after a table of 5-byte entries too.)
                let start = starts[g].unwrap_or_else(|| {
                    let after = ends[..g].iter().flatten().max().copied().unwrap_or(s.rva);
                    if GUARD_INPUTS.contains(&name.as_slice()) {
                        after.align_up(4)
                    } else {
                        after
                    }
                });
                let full = chunks.iter().any(|&c| l.chunks[c].size > 0);
                let length = if full { next.saturating_sub(start) } else { 0 };
                let mut text =
                    format!(" {:04x}:{:08x} {:08x}H ", i + 1, start - s.rva, length).into_bytes();
                text.extend_from_slice(name);
                let pad = 23usize.saturating_sub(name.len());
                text.extend(std::iter::repeat_n(b' ', pad));
                text.push(b' ');
                text.extend_from_slice(class.as_bytes());
                out.line(&text);
            }
        }
    }

    /// The exports (`/MAPINFO:EXPORTS`).
    fn write_exports(&self, out: &mut MapBody) {
        let Some(t) = &self.l.exports else {
            return;
        };
        out.line("");
        out.line(" Exports");
        out.line("");
        out.line("  ordinal    name");
        out.line("");
        let mut by_ordinal: Vec<&crate::config::Export> = t.directory.exports.iter().collect();
        by_ordinal.sort_by_key(|e| e.ordinal);
        for e in by_ordinal {
            let ordinal = e.ordinal.unwrap_or(0);
            let exported = crate::exports::exported_name(e);
            let (what, internal) = match crate::exports::forwarder(e) {
                Some(f) => ("Forwarded to ", f),
                None => ("", crate::exports::target(e)),
            };
            out.line(format!("{ordinal:>9}    {what}{internal}"));
            if internal != exported && !e.noname {
                out.line(format!("               exported name: {exported}"));
            }
        }
    }
}

/// `t` (seconds since 1970) as C's `ctime` writes it, in UTC: "Fri Nov 27
/// 14:13:35 2026".
fn ctime(t: u32) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = t / 86400;
    let secs = t % 86400;
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = i64::from(days) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let weekday = DAYS[(days % 7) as usize];
    let month_name = MONTHS[usize::try_from(month - 1).unwrap_or(0)];
    format!(
        "{weekday} {month_name} {day:>2} {:02}:{:02}:{:02} {year}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}
