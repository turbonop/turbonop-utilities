//! Functions, data, and public symbols.

use super::*;

impl<'data> PdbInfo<'data> {
    pub fn symbols(&self) -> Result<Vec<DebugSymbol>> {
        let dbi = self.pdb.dbi()?;
        let sections = &self.sections;
        // The types and ids, read and indexed (for the many lookups that
        // follow) while the symbols are.
        let (indexed, out) = turbonop_par::join(
            || {
                let types = self.pdb.types().inspect(|t| {
                    t.build_offsets();
                });
                if let Ok(ids) = self.pdb.ids() {
                    ids.build_offsets();
                }
                types
            },
            || -> Result<Vec<DebugSymbol>> {
                // Modules, each read (gathering a stream that is not
                // contiguous) and decoded on whichever thread is free: their
                // sizes differ by thousands of times.
                let modules = dbi.modules();
                let per_module = turbonop_par::map_balanced(modules, 4, |module| {
                    let mut out = Vec::new();
                    let stream = self.pdb.module_stream(module)?;
                    if let Some(stream) = stream {
                        // Module indexes come from a 16-bit field.
                        let index = u32::try_from(module.index).unwrap_or(u32::MAX);
                        module_symbols(sections, index, stream.symbols(), &mut out);
                        if rust_names::is_rust(&stream) {
                            rust_names::spell_symbols(&mut out);
                        }
                    }
                    Ok::<_, Error>(out)
                });
                // Publics and global data, from the shared symbol record
                // stream (those the hashes refer to: see
                // `Pdb::live_symbol_records`): found, then decoded on every
                // core.
                let records = self.pdb.live_symbol_records();
                let shared: Vec<DebugSymbol> = turbonop_par::map_chunks(&records, 8192, |part| {
                    part.iter()
                        .filter_map(|r| shared_symbol(sections, r.parse().ok()?))
                        .collect()
                });
                let mut out = Vec::with_capacity(
                    per_module
                        .iter()
                        .map(|m| m.as_ref().map_or(0, Vec::len))
                        .sum::<usize>()
                        + shared.len(),
                );
                for m in per_module {
                    out.extend(m?);
                }
                let modules = out.len();
                out.extend(shared);
                rust_names::spell_copies(&mut out, modules);
                Ok(out)
            },
        );
        let mut out = out?;

        // Data sizes from their types (looked up once per type).
        let types = indexed?;
        let formatter = TypeFormatter { types };
        // Functions' statics in inlined copies: name the inlined function.
        if out.iter().any(|s| s.flags & INLINEE_PENDING != 0) {
            let ids = self.pdb.ids().ok();
            let mut names: HashMap<u64, Option<(String, TypeRef)>> = HashMap::default();
            for s in out.iter_mut().filter(|s| s.flags & INLINEE_PENDING != 0) {
                let rust = s.flags & RUST_PENDING != 0;
                s.flags &= !(INLINEE_PENDING | RUST_PENDING);
                let Some(f) = s.function.as_mut() else {
                    continue;
                };
                let id = f.ty.0;
                let named = names.entry(id).or_insert_with(|| {
                    ids.and_then(|ids| inlinee(ids, &formatter, index(TypeRef(id)).0))
                        .map(|(name, ty)| (rust_names::spell(name, rust), ty))
                });
                match named {
                    Some((name, ty)) => {
                        f.name = name.clone();
                        f.ty = *ty;
                    }
                    None => s.function = None,
                }
            }
        }
        let mut sizes: HashMap<u64, Option<u64>> = HashMap::default();
        for s in out.iter_mut().filter(|s| s.kind == SymbolKind::Data) {
            s.size = *sizes
                .entry(s.type_index)
                .or_insert_with(|| formatter.size_of(index(TypeRef(s.type_index))));
        }

        // Copies without a compiland sort after those with one, so that
        // `dedup_by` keeps the one with. (Small keys sorted, the rest of
        // the order only where they tie; then each symbol moved once,
        // rather than through every merge.)
        let full = |a: &DebugSymbol, b: &DebugSymbol| {
            (
                a.addr,
                a.kind,
                &a.name,
                a.type_index,
                a.compiland.is_none(),
                a.compiland,
            )
                .cmp(&(
                    b.addr,
                    b.kind,
                    &b.name,
                    b.type_index,
                    b.compiland.is_none(),
                    b.compiland,
                ))
        };
        let mut keys: Vec<(u64, SymbolKind, u32)> = out
            .iter()
            .enumerate()
            .map(|(i, s)| (s.addr, s.kind, u32::try_from(i).unwrap_or(u32::MAX)))
            .collect();
        turbonop_par::sort_by(&mut keys, |a, b| {
            (a.0, a.1)
                .cmp(&(b.0, b.1))
                .then_with(|| full(&out[a.2 as usize], &out[b.2 as usize]))
        });
        let mut slots: Vec<Option<DebugSymbol>> = out.into_iter().map(Some).collect();
        let mut out: Vec<DebugSymbol> = keys
            .iter()
            .filter_map(|&(_, _, i)| slots[i as usize].take())
            .collect();
        // The same symbol from two places: a module's static and its copy
        // in the global stream (which has no compiland), say. (Overloads
        // folded together in one module share an address and a name, but
        // not a type.)
        out.dedup_by(|b, a| {
            a.addr == b.addr
                && a.kind == b.kind
                && a.name == b.name
                && a.type_index == b.type_index
                && a.size == b.size
                && (a.compiland == b.compiland || b.compiland.is_none())
        });
        Ok(out)
    }
}

/// The addressed symbols of one module's stream.
pub(super) fn module_symbols(
    sections: &[(u32, u32)],
    module: u32,
    records: SymbolIter<'_>,
    out: &mut Vec<DebugSymbol>,
) {
    let push = |out: &mut Vec<DebugSymbol>, mut s: DebugSymbol| {
        s.compiland = Some(module);
        out.push(s);
    };
    // Procedures by the offset of their record, which nested records name
    // as their parent (in order of offset: as read).
    let mut procedures: Vec<(u32, ProcedureAt<'_>)> = Vec::new();
    let mut last_procedure: Option<ProcedureAt<'_>> = None;
    // The procedures seen (address, name, type, parameters), and the open
    // scopes, each with the procedure it lies in, if any, and whether it is
    // that procedure's own scope (where its parameters are).
    let mut procs: Vec<Proc<'_>> = Vec::new();
    let mut scopes: Vec<(Option<usize>, bool)> = Vec::new();
    // Procedures' parameters: (procedure, name, type), in order. (Only
    // their statics need them: they are copied for those alone.)
    let mut params: Vec<(usize, &[u8], TypeRef)> = Vec::new();
    // Data declared in procedures: (index in `out`, procedure).
    let mut statics: Vec<(usize, usize)> = Vec::new();
    for record in records {
        if kind::closes_scope(record.kind) {
            scopes.pop();
        }
        let (enclosing, top) = scopes.last().copied().unwrap_or((None, false));
        let opens = kind::opens_scope(record.kind);
        // (Each record parsed once, and only those of kinds read here.)
        let parsed = if wanted_in_module(record.kind) {
            record.parse().ok()
        } else {
            None
        };
        if opens {
            let own = match parsed {
                Some(Symbol::Procedure {
                    offset,
                    segment,
                    name,
                    ty,
                    ..
                }) => {
                    procs.push(Proc {
                        addr: rva_in(sections, segment, offset),
                        name,
                        ty: ty.0,
                        inlinee: None,
                    });
                    Some(procs.len() - 1)
                }
                // An inlined copy of a function: its locals are that
                // function's (named from its id, later).
                Some(Symbol::InlineSite { inlinee, .. }) => {
                    procs.push(Proc {
                        addr: enclosing.and_then(|p| procs[p].addr),
                        name: b"",
                        ty: 0,
                        inlinee: Some(inlinee.0),
                    });
                    Some(procs.len() - 1)
                }
                _ => None,
            };
            // (Bounded: a stream can't nest deeper than it has records.)
            scopes.push((own.or(enclosing), own.is_some()));
        }
        // A procedure's parameters are its own scope's locals flagged as
        // such (`this` is the object pointer, not a parameter).
        if top
            && let Some(p) = enclosing
            && let Some(Symbol::Local { ty, flags, name }) = parsed
            && flags & 1 != 0
            && name != b"this"
        {
            params.push((p, name, to_ref(ty)));
            continue;
        }
        let Some(parsed) = parsed else { continue };
        match parsed {
            Symbol::Procedure {
                global,
                len,
                ty,
                offset,
                segment,
                flags,
                name,
                ..
            } => {
                let Some(addr) = rva_in(sections, segment, offset) else {
                    continue;
                };
                procedures.push((record.offset, (addr, name, ty.0)));
                last_procedure = Some((addr, name, ty.0));
                push(
                    out,
                    DebugSymbol {
                        size: Some(u64::from(len)),
                        global,
                        type_index: u64::from(ty.0),
                        flags: u32::from(flags),
                        ..symbol(SymbolKind::Function, addr, name)
                    },
                );
            }
            Symbol::SeparatedCode {
                parent,
                len,
                offset,
                segment,
                ..
            } => {
                let Some(addr) = rva_in(sections, segment, offset) else {
                    continue;
                };
                // The function is the record's lexical parent, if it has
                // one, or else (as the linker writes them, at the top level
                // right after the function) the procedure before it. The
                // record's parent address fields are no help: for a function
                // folded by ICF they give the address of the copy that was
                // discarded.
                let function = if parent != 0 {
                    procedures
                        .binary_search_by_key(&parent, |p| p.0)
                        .ok()
                        .map(|i| procedures[i].1)
                } else {
                    last_procedure
                };
                push(
                    out,
                    DebugSymbol {
                        size: Some(u64::from(len)),
                        parent: function.map(|p| p.0),
                        type_index: function.map_or(0, |p| u64::from(p.2)),
                        ..symbol(
                            SymbolKind::SeparatedBlock,
                            addr,
                            function.map_or(&b""[..], |p| p.1),
                        )
                    },
                );
            }
            Symbol::Block {
                len,
                offset,
                segment,
                name,
                ..
            } => {
                let Some(addr) = rva_in(sections, segment, offset) else {
                    continue;
                };
                push(
                    out,
                    DebugSymbol {
                        size: Some(u64::from(len)),
                        ..symbol(SymbolKind::Block, addr, name)
                    },
                );
            }
            Symbol::Thunk {
                offset,
                segment,
                len,
                name,
                ..
            } => {
                let Some(addr) = rva_in(sections, segment, offset) else {
                    continue;
                };
                push(
                    out,
                    DebugSymbol {
                        size: Some(u64::from(len)),
                        ..symbol(SymbolKind::Thunk, addr, name)
                    },
                );
            }
            Symbol::Label {
                offset,
                segment,
                flags,
                name,
            } => {
                let Some(addr) = rva_in(sections, segment, offset) else {
                    continue;
                };
                push(
                    out,
                    DebugSymbol {
                        flags: u32::from(flags),
                        ..symbol(SymbolKind::Label, addr, name)
                    },
                );
            }
            Symbol::Data {
                global,
                thread,
                ty,
                offset,
                segment,
                name,
            } => {
                let Some(addr) = rva_in(sections, segment, offset) else {
                    continue;
                };
                push(
                    out,
                    DebugSymbol {
                        global,
                        thread_local: thread,
                        type_index: u64::from(ty.0),
                        parent: enclosing.and_then(|p| procs[p].addr),
                        ..symbol(SymbolKind::Data, addr, name)
                    },
                );
                if let Some(p) = enclosing {
                    statics.push((out.len() - 1, p));
                }
            }
            _ => {}
        }
    }
    // (Grouped by procedure, each's in order.)
    if !statics.is_empty() {
        params.sort_by_key(|q| q.0);
    }
    for (i, k) in statics {
        let p = &procs[k];
        let from = params.partition_point(|q| q.0 < k);
        let to = params.partition_point(|q| q.0 <= k);
        out[i].function = Some(Box::new(EnclosingFunction {
            name: cpp_names::unhashed(lossy(p.name)),
            ty: TypeRef(u64::from(p.ty)),
            params: params[from..to]
                .iter()
                .map(|&(_, name, ty)| (lossy(name), ty))
                .collect(),
        }));
        if let Some(id) = p.inlinee {
            // Resolved from the id stream once all modules are read.
            out[i].function.as_mut().expect("just set").ty = TypeRef(u64::from(id));
            out[i].flags |= INLINEE_PENDING;
        }
    }
}

/// A procedure's address, name, and type.
type ProcedureAt<'a> = (u64, &'a [u8], u32);

/// Whether `module_symbols` reads records of `kind` (others it passes
/// over, but for the scopes they open and close).
pub(super) fn wanted_in_module(kind: u16) -> bool {
    use kind::*;
    matches!(
        kind,
        S_GPROC32
            | S_LPROC32
            | S_GPROC32_ID
            | S_LPROC32_ID
            | S_LPROC32_DPC
            | S_LPROC32_DPC_ID
            | S_INLINESITE
            | S_INLINESITE2
            | S_LOCAL
            | S_SEPCODE
            | S_BLOCK32
            | S_THUNK32
            | S_LABEL32
            | S_GDATA32
            | S_LDATA32
            | S_GTHREAD32
            | S_LTHREAD32
    )
}

/// A procedure, or an inlined copy of one, that holds declarations.
pub(super) struct Proc<'a> {
    addr: Option<u64>,
    name: &'a [u8],
    ty: u32,
    /// For an inlined copy: the inlined function's id (IPI).
    inlinee: Option<u32>,
}

/// An inlined function's qualified name, from its id record.
/// How many parameters a procedure type (`LF_PROCEDURE`, or
/// `LF_MFUNCTION`, with its `this`) takes.
pub(super) fn parameter_count(types: &turbonop_pdb::TypeStream<'_>, ty: TypeIndex) -> Option<u32> {
    use turbonop_codeview::types::leaf;
    let rec = types.record(ty)?;
    let mut r = Reader::new(rec.data);
    match rec.kind {
        leaf::LF_PROCEDURE => {
            r.u32_le().ok()?; // return type
            r.u8().ok()?; // calling convention
            r.u8().ok()?; // attributes
            Some(u32::from(r.u16_le().ok()?))
        }
        leaf::LF_MFUNCTION => {
            r.u32_le().ok()?; // return type
            r.u32_le().ok()?; // class
            let this = r.u32_le().ok()?;
            r.u8().ok()?;
            r.u8().ok()?;
            Some(u32::from(r.u16_le().ok()?) + u32::from(this != 0))
        }
        _ => None,
    }
}

/// A public or global data symbol from the shared record stream.
pub(super) fn shared_symbol(sections: &[(u32, u32)], parsed: Symbol<'_>) -> Option<DebugSymbol> {
    Some(match parsed {
        Symbol::Public {
            flags,
            offset,
            segment,
            name,
        } => DebugSymbol {
            flags,
            ..symbol(SymbolKind::Public, rva_in(sections, segment, offset)?, name)
        },
        Symbol::Data {
            global,
            thread,
            ty,
            offset,
            segment,
            name,
        } => DebugSymbol {
            global,
            thread_local: thread,
            type_index: u64::from(ty.0),
            ..symbol(SymbolKind::Data, rva_in(sections, segment, offset)?, name)
        },
        _ => return None,
    })
}
