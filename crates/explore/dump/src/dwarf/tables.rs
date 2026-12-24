//! The sections beside the units: lines, address ranges, abbreviations, and
//! strings.

use super::*;

impl<'d> Dumper<'d, '_> {
    pub(super) fn lines(&mut self) {
        self.out.push_str("\n.debug_line contents:\n");
        let index = std::rc::Rc::clone(&self.index);
        let units = &index.units;
        let mut seen = Vec::new();
        for u in units {
            self.spill();
            let Some(l) = &u.line else { continue };
            let mut attrs = Vec::new();
            let mut r = u.unit.dies();
            let mut offset = None;
            if let Some(a) = r.next(&u.abbrevs)
                && r.attrs(&u.unit, a, &mut attrs).is_some()
            {
                offset = attrs
                    .iter()
                    .find(|at| at.name == DW_AT_STMT_LIST)
                    .and_then(|at| u.unit.uint(&at.value));
            }
            let Some(offset) = offset else { continue };
            if seen.contains(&offset) {
                continue;
            }
            seen.push(offset);
            let _ = writeln!(self.out, "debug_line[0x{offset:08x}]");
            let _ = writeln!(self.out, "         version: {}", l.version);
            for (i, d) in l.directories.iter().enumerate() {
                let _ = writeln!(self.out, "include_directories[{i:>3}] = \"{}\"", escape(d));
            }
            for (i, f) in l.files.iter().enumerate() {
                let _ = writeln!(
                    self.out,
                    "file_names[{i:>3}]:\n           name: \"{}\"\n      dir_index: {}",
                    escape(f.name),
                    f.directory
                );
            }
            self.out.push_str("\nAddress            Line   Column File   Flags\n------------------ ------ ------ ------ -------------\n");
            for row in &l.rows {
                let mut flags = String::new();
                if row.is_stmt {
                    flags.push_str(" is_stmt");
                }
                if row.end_sequence {
                    flags.push_str(" end_sequence");
                }
                let _ = writeln!(
                    self.out,
                    "0x{:016x} {:>6} {:>6} {:>6}{flags}",
                    row.address, row.line, row.column, row.file
                );
            }
            self.out.push('\n');
        }
    }

    pub(super) fn aranges(&mut self) {
        self.out.push_str("\n.debug_aranges contents:\n");
        let mut last = None;
        for e in turbonop_dwarf::aranges(self.s.aranges, self.s.endian) {
            if last != Some(e.info_offset) {
                let _ = writeln!(
                    self.out,
                    "Address Range Header: cu_offset = 0x{:08x}, addr_size = 0x{:02x}",
                    e.info_offset, e.address_size
                );
                last = Some(e.info_offset);
            }
            let _ = writeln!(
                self.out,
                "[0x{:016x}, 0x{:016x})",
                e.address,
                e.address.wrapping_add(e.length)
            );
        }
    }

    pub(super) fn abbrev(&mut self) {
        self.out.push_str("\n.debug_abbrev contents:\n");
        let mut offsets: Vec<u64> = self.units().iter().map(|u| u.unit.abbrev_offset).collect();
        offsets.sort_unstable();
        offsets.dedup();
        for off in offsets {
            let Some(t) = Abbrevs::parse(self.s.abbrev, off, self.s.endian) else {
                continue;
            };
            let _ = writeln!(self.out, "Abbrev table for offset: 0x{off:08x}");
            for a in t.iter() {
                let _ = writeln!(
                    self.out,
                    "[{}] {}\t{}",
                    a.code,
                    spelling::tag(u64::from(a.tag)).unwrap_or("DW_TAG_?"),
                    if a.children {
                        "DW_CHILDREN_yes"
                    } else {
                        "DW_CHILDREN_no"
                    }
                );
                for at in &a.attrs {
                    let _ = write!(
                        self.out,
                        "\t{}\t{}",
                        spelling::attribute(u64::from(at.name)).unwrap_or("DW_AT_?"),
                        spelling::form(u64::from(at.form)).unwrap_or("DW_FORM_?")
                    );
                    if at.form == DW_FORM_IMPLICIT_CONST {
                        let _ = write!(self.out, "\t{}", at.implicit);
                    }
                    self.out.push('\n');
                }
                self.out.push('\n');
            }
        }
    }

    pub(super) fn strings(&mut self) {
        self.out.push_str("\n.debug_str contents:\n");
        let data = self.s.str;
        let mut at = 0usize;
        while at < data.len() {
            self.spill();
            let end = data[at..]
                .iter()
                .position(|&b| b == 0)
                .map_or(data.len(), |n| at + n);
            let _ = writeln!(self.out, "0x{at:08x}: \"{}\"", llvm_escaped(&data[at..end]));
            at = end + 1;
        }
    }
}
