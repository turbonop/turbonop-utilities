//! The unwind information: its entries, and their rows.

use super::*;

impl<'d> Dumper<'d, '_> {
    pub(super) fn frames(&mut self, data: &[u8], slice: turbonop_macho::SliceChoice) {
        let Ok(image) = turbonop_image::AnyImage::parse_with(data, slice) else {
            return;
        };
        for s in image.sections() {
            let (kind, label) = match s.name {
                b".eh_frame" | b"__eh_frame" => {
                    (turbonop_dwarf::cfi::CfiKind::EhFrame, ".eh_frame")
                }
                b".debug_frame" | b"__debug_frame" => {
                    (turbonop_dwarf::cfi::CfiKind::DebugFrame, ".debug_frame")
                }
                _ => continue,
            };
            let (Ok(at), Ok(len)) = (usize::try_from(s.file_offset), usize::try_from(s.file_size))
            else {
                continue;
            };
            let Some(bytes) = data.get(at..at.saturating_add(len)) else {
                continue;
            };
            if bytes.is_empty() {
                continue;
            }
            let cfi = turbonop_dwarf::cfi::Cfi {
                data: bytes,
                kind,
                endian: image.endian(),
                address: s.address.wrapping_add(image.image_base()),
                address_size: image.arch().pointer_size().unwrap_or(8),
                text_base: None,
                data_base: None,
            };
            let _ = writeln!(self.out, "\n{label} contents:\n");
            let mut cies = std::collections::HashMap::new();
            for e in cfi.entries() {
                self.spill();
                match e {
                    turbonop_dwarf::cfi::Entry::Cie(c) => {
                        let _ = writeln!(
                            self.out,
                            "{:08x} CIE\n  Version:               {}\n  Augmentation:          \"{}\"\n  Code alignment factor: {}\n  Data alignment factor: {}\n  Return address column: {}\n",
                            c.offset,
                            c.version,
                            escape(c.augmentation),
                            c.code_alignment,
                            c.data_alignment,
                            c.return_address_register
                        );
                        cies.insert(c.offset, c);
                    }
                    turbonop_dwarf::cfi::Entry::Fde(f) => {
                        let _ = writeln!(
                            self.out,
                            "{:08x} FDE cie={:08x} pc={:08x}...{:08x}",
                            f.offset,
                            f.cie,
                            f.pc_begin,
                            f.pc_begin.wrapping_add(f.pc_range)
                        );
                        if let Some(c) = cies.get(&f.cie) {
                            for row in turbonop_dwarf::cfi::rows(&cfi, c, &f).unwrap_or_default() {
                                let _ = writeln!(
                                    self.out,
                                    "  0x{:x}: {}",
                                    row.address,
                                    self.unwind_row(&row)
                                );
                            }
                        }
                        self.out.push('\n');
                    }
                }
            }
        }
    }

    pub(super) fn unwind_row(&self, row: &turbonop_dwarf::cfi::UnwindRow<'_>) -> String {
        use turbonop_dwarf::cfi::{CfaRule, RegisterRule};
        let reg = |n: u16| register_name(self.arch, n);
        let mut s = match row.cfa {
            CfaRule::RegisterOffset { register, offset } => {
                format!("CFA={}{offset:+}", reg(register))
            }
            CfaRule::Expression(e) => format!(
                "CFA={}",
                expression(e, self.s.endian, 8, false, self.arch, 0)
            ),
        };
        for (r, rule) in &row.registers {
            let text = match rule {
                RegisterRule::Undefined => "undefined".to_string(),
                RegisterRule::SameValue => "same".to_string(),
                RegisterRule::Offset(o) => format!("[CFA{o:+}]"),
                RegisterRule::ValOffset(o) => format!("CFA{o:+}"),
                RegisterRule::Register(r) => reg(*r),
                RegisterRule::Expression(e) => {
                    format!("[{}]", expression(e, self.s.endian, 8, false, self.arch, 0))
                }
                RegisterRule::ValExpression(e) => {
                    expression(e, self.s.endian, 8, false, self.arch, 0)
                }
            };
            let _ = write!(s, ": {}={text}", reg(*r));
        }
        s
    }
}
