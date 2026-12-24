//! Functions' variables, and where each is kept.

use super::*;

impl<'data> PdbInfo<'data> {
    /// The variables of the function at `addr` (see
    /// [`crate::DebugInfo::variables`]).
    pub fn variables(
        &self,
        compiland: Option<u32>,
        addr: u64,
    ) -> Result<Option<crate::FunctionVariables>> {
        let dbi = self.pdb.dbi()?;
        let modules = dbi.modules();
        // Its compiland's module first, then the rest.
        let first = compiland.and_then(|c| {
            modules
                .iter()
                .position(|m| u32::try_from(m.index).ok() == Some(c))
        });
        let order = first
            .into_iter()
            .chain((0..modules.len()).filter(|&i| Some(i) != first));
        for i in order {
            let Some(stream) = self.pdb.module_stream(&modules[i])? else {
                continue;
            };
            if let Some(v) = function_variables(&self.sections, addr, stream.symbols()) {
                return Ok(Some(v));
            }
        }
        Ok(None)
    }
}

/// The variables of the procedure that starts at `addr` in one module's
/// records: its S_LOCALs with their S_DEFRANGE_* ranges, and its
/// S_REGREL32, S_BPREL32, and S_REGISTER variables (whole-scope), in its
/// blocks and inlined functions too.
pub(super) fn function_variables(
    sections: &[(u32, u32)],
    addr: u64,
    records: SymbolIter<'_>,
) -> Option<crate::FunctionVariables> {
    use crate::{FunctionVariables, Place, VarRange, Variable};
    let mut out: Option<FunctionVariables> = None;
    // Scopes open inside the procedure: each one's range, and whether it
    // is an inline site.
    let mut scopes: Vec<((u64, u64), bool)> = Vec::new();
    let mut depth_in = 0usize;
    for record in records {
        if let Some(f) = &out {
            if kind::closes_scope(record.kind) {
                if scopes.len() <= depth_in {
                    // The procedure's own end.
                    return out;
                }
                scopes.pop();
                continue;
            }
            let (scope, _) = scopes.last().copied().unwrap_or(((f.start, f.end), false));
            let inlined = scopes.iter().any(|s| s.1);
            let Ok(sym) = record.parse() else {
                if kind::opens_scope(record.kind) {
                    scopes.push((scope, false));
                }
                continue;
            };
            let f = out.as_mut()?;
            match sym {
                Symbol::Block {
                    len,
                    offset,
                    segment,
                    ..
                } => {
                    let start = rva_in(sections, segment, offset).unwrap_or(scope.0);
                    scopes.push(((start, start + u64::from(len)), false));
                }
                Symbol::InlineSite { .. } => scopes.push((scope, true)),
                _ if kind::opens_scope(record.kind) => scopes.push((scope, false)),
                Symbol::FrameProc { flags, .. } => {
                    f.frame = (((flags >> 14) & 3) as u8, ((flags >> 16) & 3) as u8);
                    f.frame_flags = flags;
                }
                Symbol::PogoData {
                    invocations,
                    dynamic_instructions,
                    instructions,
                    live_instructions,
                } if f.pgo.is_none() => {
                    f.pgo = Some(crate::PgoCounts {
                        invocations,
                        dynamic_instructions,
                        instructions,
                        live_instructions,
                    });
                }
                Symbol::Local { ty, flags, name } => f.variables.push(Variable {
                    name: String::from_utf8_lossy(name).into_owned(),
                    type_index: u64::from(ty.0),
                    type_name: None,
                    param: flags & 1 != 0,
                    inlined,
                    ranges: Vec::new(),
                }),
                Symbol::DefRange { kind: k, data } => {
                    let Some(v) = f.variables.last_mut() else {
                        continue;
                    };
                    if let Some(range) = def_range(sections, k, data, (f.start, f.end)) {
                        v.ranges.push(range);
                    }
                }
                Symbol::RegisterRelative {
                    offset,
                    ty,
                    register,
                    name,
                } => f.variables.push(Variable {
                    name: String::from_utf8_lossy(name).into_owned(),
                    type_index: u64::from(ty.0),
                    type_name: None,
                    param: false,
                    inlined,
                    ranges: vec![VarRange {
                        start: scope.0,
                        end: scope.1,
                        gaps: Vec::new(),
                        place: Place::Relative { register, offset },
                    }],
                }),
                Symbol::BpRelative { offset, ty, name } => f.variables.push(Variable {
                    name: String::from_utf8_lossy(name).into_owned(),
                    type_index: u64::from(ty.0),
                    type_name: None,
                    param: false,
                    inlined,
                    ranges: vec![VarRange {
                        start: scope.0,
                        end: scope.1,
                        gaps: Vec::new(),
                        place: Place::Frame {
                            offset,
                            param: offset > 0,
                        },
                    }],
                }),
                Symbol::Register { ty, register, name } => f.variables.push(Variable {
                    name: String::from_utf8_lossy(name).into_owned(),
                    type_index: u64::from(ty.0),
                    type_name: None,
                    param: false,
                    inlined,
                    ranges: vec![VarRange {
                        start: scope.0,
                        end: scope.1,
                        gaps: Vec::new(),
                        place: Place::Register(register),
                    }],
                }),
                _ => {}
            }
            // A variable recorded twice (an S_LOCAL, then its home slot as
            // an S_REGREL32): one, with both's places.
            if let Some(last) = f.variables.last()
                && let Some(i) = f.variables[..f.variables.len() - 1].iter().position(|v| {
                    v.name == last.name
                        && v.type_index == last.type_index
                        && v.inlined == last.inlined
                })
                && matches!(
                    record.kind,
                    kind::S_REGREL32 | kind::S_BPREL32 | kind::S_REGISTER
                )
            {
                let last = f.variables.pop()?;
                f.variables[i].ranges.extend(last.ranges);
            }
            continue;
        }
        // Before it: a procedure that starts at `addr` opens it.
        if let Ok(Symbol::Procedure {
            offset,
            segment,
            len,
            ..
        }) = record.parse()
            && rva_in(sections, segment, offset) == Some(addr)
        {
            out = Some(FunctionVariables {
                start: addr,
                end: addr + u64::from(len),
                ..FunctionVariables::default()
            });
            depth_in = 0;
            scopes.clear();
        }
    }
    out
}

/// An S_DEFRANGE_* record's place and range (the procedure's, for a
/// full-scope one), or `None` for the forms not read (S_DEFRANGE's DIA
/// programs).
pub(super) fn def_range(
    sections: &[(u32, u32)],
    k: u16,
    data: &[u8],
    whole: (u64, u64),
) -> Option<crate::VarRange> {
    use crate::{Place, VarRange};
    let mut r = Reader::new(data);
    let place = match k {
        kind::S_DEFRANGE_REGISTER => {
            let register = r.u16_le().ok()?;
            r.u16_le().ok()?;
            Place::Register(register)
        }
        kind::S_DEFRANGE_FRAMEPOINTER_REL => Place::Frame {
            offset: r.u32_le().ok()? as i32,
            param: false,
        },
        kind::S_DEFRANGE_SUBFIELD_REGISTER => {
            let register = r.u16_le().ok()?;
            r.u16_le().ok()?;
            Place::Field {
                register,
                field: r.u32_le().ok()? & turbonop_codeview::symbols::OFFSET_PARENT_MASK,
            }
        }
        kind::S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE => {
            let offset = r.u32_le().ok()? as i32;
            return Some(VarRange {
                start: whole.0,
                end: whole.1,
                gaps: Vec::new(),
                place: Place::Frame {
                    offset,
                    param: false,
                },
            });
        }
        kind::S_DEFRANGE_REGISTER_REL => {
            let register = r.u16_le().ok()?;
            r.u16_le().ok()?;
            Place::Relative {
                register,
                offset: r.u32_le().ok()? as i32,
            }
        }
        _ => return None,
    };
    // CV_LVAR_ADDR_RANGE, then gaps (each an offset from the range's start
    // and a length).
    let offset = r.u32_le().ok()?;
    let segment = r.u16_le().ok()?;
    let len = r.u16_le().ok()?;
    let start = rva_in(sections, segment, offset)?;
    let mut gaps = Vec::new();
    while let (Ok(at), Ok(n)) = (r.u16_le(), r.u16_le()) {
        gaps.push((start + u64::from(at), u64::from(n)));
    }
    Some(VarRange {
        start,
        end: start + u64::from(len),
        gaps,
        place,
    })
}
