//! The units: what each was compiled from and how, and what of the image
//! is its.

use super::*;
use turbonop_elf::Elf;

impl<'data> DwarfInfo<'data> {
    /// The compilands: compile, partial, and skeleton units, in order (see [`crate::DebugInfo::compilands`]).
    pub fn compilands(&self) -> Result<Vec<Compiland>> {
        let mut out = Vec::new();
        let name = |m: &UnitMeta, names: &[u16]| {
            let (u, a) = self.unit(m)?;
            let d = u.entry(a, u.dies)?;
            names.iter().find_map(|&n| Self::string(&u, &d, n))
        };
        for m in &self.index().units {
            let Some(c) = m.compiland else { continue };
            if m.split {
                // The split unit's name, over its skeleton's.
                if let (Some(n), Some(o)) = (
                    name(m, &[DW_AT_NAME]),
                    usize::try_from(c).ok().and_then(|c| out.get_mut(c)),
                ) {
                    let o: &mut Compiland = o;
                    o.name = n;
                }
            } else {
                // A skeleton without its split unit is named by its file.
                out.push(Compiland {
                    name: name(m, &[DW_AT_NAME, DW_AT_DWO_NAME, DW_AT_GNU_DWO_NAME])
                        .unwrap_or_default(),
                    library: m
                        .file
                        .checked_sub(1)
                        .and_then(|i| self.splits.get(usize::try_from(i).ok()?))
                        .map(|f| f.library.clone())
                        .unwrap_or_default(),
                });
            }
        }
        Ok(out)
    }

    /// Whether any unit is Rust's (see [`crate::DebugInfo::has_rust`]).
    pub fn has_rust(&self) -> bool {
        self.index().units.iter().any(|m| {
            m.compiland.is_some()
                && self.unit(m).is_some_and(|(u, a)| {
                    u.entry(a, u.dies)
                        .and_then(|d| Self::uint(&u, &d, DW_AT_LANGUAGE))
                        == Some(u64::from(DW_LANG_RUST))
                })
        })
    }

    /// How each compiland was compiled (see [`crate::DebugInfo::compile_options`]):
    /// its unit's `DW_AT_producer` (a split unit's, over its skeleton's),
    /// or its `DW_AT_APPLE_flags` (where Apple targets record the command
    /// line), or, where neither records arguments, the command line in the
    /// file's `.GCC.command.line` that names its source.
    pub fn compile_options(&self) -> Result<Vec<crate::CompileOptions>> {
        use crate::options;
        let mut out: Vec<(crate::CompileOptions, String)> = Vec::new();
        let attr = |m: &UnitMeta, n: u16| {
            let (u, a) = self.unit(m)?;
            let d = u.entry(a, u.dies)?;
            Self::string(&u, &d, n)
        };
        let language = |m: &UnitMeta| {
            let (u, a) = self.unit(m)?;
            let d = u.entry(a, u.dies)?;
            let l = Self::uint(&u, &d, DW_AT_LANGUAGE)?;
            Some(
                turbonop_dwarf::spelling::language(l)
                    .map_or_else(|| format!("{l:#x}"), crate::options::language_name),
            )
        };
        for m in &self.index().units {
            let Some(c) = m.compiland else { continue };
            let producer = attr(m, DW_AT_PRODUCER);
            let name = attr(m, DW_AT_NAME).unwrap_or_default();
            let apple = attr(m, DW_AT_APPLE_FLAGS)
                .map(|f| options::parse_command_line(&f))
                .filter(|a| !a.is_empty());
            if m.split {
                if let Some(o) = usize::try_from(c).ok().and_then(|c| out.get_mut(c)) {
                    if let Some(p) = producer {
                        let parsed = options::parse_producer(&p);
                        if parsed.args.is_some() || o.0.compiler.is_empty() {
                            o.0.compiler = parsed.compiler;
                            o.0.args = parsed.args;
                        }
                    }
                    if let Some(l) = language(m) {
                        o.0.language = l;
                    }
                    if !name.is_empty() {
                        o.0.source.clone_from(&name);
                        o.1 = name;
                    }
                }
            } else {
                let mut o = producer
                    .map(|p| options::parse_producer(&p))
                    .unwrap_or_default();
                if o.args.is_none() {
                    o.args = apple;
                }
                o.language = language(m).unwrap_or_default();
                o.directory = attr(m, DW_AT_COMP_DIR).unwrap_or_default();
                o.source.clone_from(&name);
                if let Some(f) = m
                    .file
                    .checked_sub(1)
                    .and_then(|i| self.splits.get(usize::try_from(i).ok()?))
                {
                    o.object.clone_from(&f.object);
                }
                out.push((o, name));
            }
        }
        if out.iter().any(|o| o.0.args.is_none()) {
            let lines = self.recorded_command_lines();
            for (o, name) in &mut out {
                if o.args.is_none()
                    && let Some(l) = options::command_line_for(&lines, name)
                {
                    o.args = Some(l.to_vec());
                }
            }
        }
        let mut out: Vec<_> = out.into_iter().map(|o| o.0).collect();
        for o in &mut out {
            if let Some(language) = options::dialect(o) {
                o.language = language;
            }
        }
        Ok(out)
    }

    /// The command lines in the file's `.GCC.command.line` (clang's
    /// `-frecord-command-line`), each split; none if it's not ELF or has
    /// none.
    pub(super) fn recorded_command_lines(&self) -> Vec<Vec<String>> {
        let Ok(elf) = turbonop_elf::Elf::parse(self.data) else {
            return Vec::new();
        };
        let Some(s) = elf.section_by_name(b".GCC.command.line") else {
            return Vec::new();
        };
        elf.section_data(s)
            .split(|&b| b == 0)
            .filter(|l| !l.is_empty())
            .take(1 << 20)
            .map(|l| crate::options::parse_command_line(&String::from_utf8_lossy(l)))
            .collect()
    }

    /// The compilands' code (see [`crate::DebugInfo::contributions`]).
    pub fn contributions(&self) -> Result<Vec<Contribution>> {
        let mut out: Vec<Contribution> = Vec::new();
        // The compilands with code so far.
        let mut with_code = turbonop_hash::Set::default();
        for m in &self.index().units {
            let Some(compiland) = m.compiland else {
                continue;
            };
            // A split unit's code is its skeleton's, unless the skeleton
            // gave none.
            if m.split && with_code.contains(&compiland) {
                continue;
            }
            let Some((u, a)) = self.unit(m) else { continue };
            let Some(d) = u.entry(a, u.dies) else {
                continue;
            };
            for (addr, size) in self.ranges(&u, &d) {
                with_code.insert(compiland);
                out.push(Contribution {
                    addr,
                    size,
                    compiland,
                    characteristics: 0,
                });
            }
        }
        // Units without ranges: the address ranges table's.
        if out.is_empty() {
            let s = self.sections_of(0, &[Kind::Aranges]);
            let by_offset: HashMap<u64, u32> = self
                .index()
                .units
                .iter()
                .filter(|m| m.file == 0 && m.section == UnitSection::Info)
                .filter_map(|m| Some((m.offset, m.compiland?)))
                .collect();
            for e in turbonop_dwarf::aranges(s.aranges, s.endian) {
                if let Some(&compiland) = by_offset.get(&e.info_offset)
                    && e.length > 0
                {
                    out.push(Contribution {
                        addr: e.address,
                        size: e.length,
                        compiland,
                        characteristics: 0,
                    });
                }
            }
        }
        // Data: each unit's variables at fixed addresses (as a PDB's
        // section contributions have its data too), where no code is,
        // each address once (a variable many units define, an inline one,
        // is the first's).
        let mut code: Vec<(u64, u64)> = out
            .iter()
            .map(|c| (c.addr, c.addr.saturating_add(c.size)))
            .collect();
        code.sort_unstable();
        let in_code = |addr: u64| {
            let i = code.partition_point(|&(s, _)| s <= addr);
            i > 0 && addr < code[i - 1].1
        };
        let mut data: Vec<Contribution> = self
            .symbols()?
            .into_iter()
            .filter(|s| s.kind == crate::SymbolKind::Data && !s.thread_local)
            .filter_map(|s| {
                let size = s.size.filter(|&n| n > 0)?;
                ((s.addr != 0 || !self.linked) && !in_code(s.addr)).then_some(Contribution {
                    addr: s.addr,
                    size,
                    compiland: s.compiland?,
                    characteristics: 0,
                })
            })
            .collect();
        data.sort_unstable_by_key(|c| (c.addr, c.compiland));
        data.dedup_by_key(|c| c.addr);
        out.extend(data);
        out.sort_unstable_by_key(|c| (c.addr, c.size, c.compiland));
        let statics = self.statics_named(&out)?;
        if !statics.is_empty() {
            out.extend(statics);
            out.sort_unstable_by_key(|c| (c.addr, c.size, c.compiland));
        }
        Ok(out)
    }

    /// The Rust statics that no unit says are its, and the symbol table
    /// does (see [`crate::rust_statics`]), where `others`, by address, have
    /// nothing.
    fn statics_named(&self, others: &[Contribution]) -> Result<Vec<Contribution>> {
        let names: Vec<String> = self.compilands()?.into_iter().map(|c| c.name).collect();
        let elf = match Elf::parse(self.data) {
            Ok(elf) if self.linked && names.iter().any(|n| n.contains('@')) => elf,
            _ => return Ok(Vec::new()),
        };
        // (How far they go, up to each.)
        let ends: Vec<u64> = others
            .iter()
            .scan(0u64, |end, c| {
                *end = (*end).max(c.addr.saturating_add(c.size));
                Some(*end)
            })
            .collect();
        let mut out = crate::rust_statics::statics(&elf, names.iter().map(String::as_str));
        out.retain(|c| {
            let before = others.partition_point(|o| o.addr < c.addr.saturating_add(c.size));
            let end = before.checked_sub(1).and_then(|i| ends.get(i));
            end.is_none_or(|&end| end <= c.addr)
        });
        Ok(out)
    }
}
