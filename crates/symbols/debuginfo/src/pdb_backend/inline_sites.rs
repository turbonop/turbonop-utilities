//! Where functions were inlined, and their names.

use super::*;

impl<'data> PdbInfo<'data> {
    /// Every inline site of every module, with its code (from its binary
    /// annotations, relative to its outermost enclosing procedure). Modules
    /// are decoded in parallel; each inlined function is named once. Or only
    /// those of `compiland`'s functions.
    pub fn inline_sites_in(&self, compiland: Option<u32>) -> Result<crate::InlineSites> {
        let dbi = self.pdb.dbi()?;
        let one = compiland.and_then(|c| {
            let modules = dbi.modules().iter();
            modules
                .into_iter()
                .find(|m| u32::try_from(m.index).ok() == Some(c))
        });
        let modules = one.map_or(dbi.modules(), std::slice::from_ref);
        let sections = &self.sections;
        // Sites with their inlinees' places in their module's list of id
        // records for now: each module read and decoded on whichever
        // thread is free, while another reads and indexes the types and
        // ids that name them.
        // (And whether the module is rustc's.)
        type ModuleSites = (Vec<crate::InlineSite>, Vec<u32>, bool);
        let (indexed, sites) = turbonop_par::join(
            || -> Result<_> {
                let types = self.pdb.types()?;
                let ids = self.pdb.ids()?;
                turbonop_par::join(|| types.build_offsets(), || ids.build_offsets());
                Ok((types, ids))
            },
            || -> Result<Vec<ModuleSites>> {
                turbonop_par::map_balanced(modules, 4, |module| {
                    let mut out = Vec::new();
                    let mut rust = false;
                    if let Some(stream) = self.pdb.module_stream(module)? {
                        rust = rust_names::is_rust(&stream);
                        let compiland = u32::try_from(module.index).unwrap_or(u32::MAX);
                        module_inline_sites(sections, compiland, stream.symbols(), &mut out);
                    }
                    let ids = numbered(&mut out);
                    Ok::<_, Error>((out, ids, rust))
                })
                .into_iter()
                .collect()
            },
        );
        let (types, ids) = indexed?;
        let modules = sites?;
        // Each inlinee named once, on every core: the distinct ids in the
        // order first seen, then named.
        let mut seen: HashMap<u32, u32> = HashMap::default();
        let mut distinct: Vec<(u32, bool)> = Vec::new();
        let all = modules
            .iter()
            .flat_map(|m| m.1.iter().map(move |&id| (id, m.2)));
        for (id, rust) in all {
            seen.entry(id).or_insert_with(|| {
                distinct.push((id, rust));
                u32::try_from(distinct.len() - 1).unwrap_or(u32::MAX)
            });
        }
        let named: Vec<(String, Option<u32>)> = turbonop_par::map_chunks(&distinct, 256, |part| {
            let formatter = TypeFormatter { types };
            part.iter()
                .map(|&(id, rust)| {
                    let found = inlinee(ids, &formatter, id);
                    let count = found
                        .as_ref()
                        .and_then(|(_, ty)| parameter_count(types, self::index(*ty)));
                    let name = found.map_or_else(
                        || format!("<inlinee {id:#x}>"),
                        |(n, _)| rust_names::spell(n, rust),
                    );
                    (name, count)
                })
                .collect()
        });
        // (Id records of one name are one function: an index per name.)
        let mut by_name: HashMap<&str, u32> = HashMap::default();
        let mut inlinees: Vec<String> = Vec::new();
        let mut params: Vec<Option<u32>> = Vec::new();
        let slot: Vec<u32> = named
            .iter()
            .map(|(name, count)| {
                *by_name.entry(name.as_str()).or_insert_with(|| {
                    inlinees.push(name.clone());
                    params.push(*count);
                    u32::try_from(inlinees.len() - 1).unwrap_or(u32::MAX)
                })
            })
            .collect();
        let mut sites = Vec::with_capacity(modules.iter().map(|m| m.0.len()).sum());
        for (module, ids, _) in modules {
            let slots: Vec<Option<u32>> = ids
                .iter()
                .map(|id| slot.get(*seen.get(id)? as usize).copied())
                .collect();
            sites.extend(module.into_iter().map(|mut s| {
                let found = slots.get(s.inlinee as usize).copied().flatten();
                s.inlinee = found.unwrap_or(u32::MAX);
                s
            }));
        }
        Ok(crate::InlineSites {
            inlinees,
            params,
            sites,
            unplaced: None,
            only_named: Vec::new(),
        })
    }
}

/// `sites`' distinct inlinees, in the order first seen, each site's
/// replaced by its place among them.
pub(super) fn numbered(sites: &mut [crate::InlineSite]) -> Vec<u32> {
    let mut places: HashMap<u32, u32> = HashMap::default();
    let mut distinct = Vec::new();
    for s in sites {
        s.inlinee = *places.entry(s.inlinee).or_insert_with(|| {
            distinct.push(s.inlinee);
            u32::try_from(distinct.len() - 1).unwrap_or(u32::MAX)
        });
    }
    distinct
}

/// An inline site's record, and where it is.
pub(super) struct SiteRecord<'r> {
    /// The inlined function's id record.
    pub inlinee: u32,
    /// The start of the outermost procedure around it.
    pub function: u64,
    /// How many sites enclose it.
    pub depth: u32,
    /// Its code and lines (see [`turbonop_codeview::annotations`]).
    pub annotations: &'r [u8],
}

/// Gives `f` each of one module's inline sites.
pub(super) fn each_site<'r>(
    sections: &[(u32, u32)],
    records: SymbolIter<'r>,
    mut f: impl FnMut(SiteRecord<'r>),
) {
    // The open scopes: each one's procedure start, and how many inline
    // sites it is within.
    let mut scopes: Vec<(Option<u64>, u32)> = Vec::new();
    for record in records {
        if kind::closes_scope(record.kind) {
            scopes.pop();
        }
        if !kind::opens_scope(record.kind) {
            continue;
        }
        let (enclosing, depth) = scopes.last().copied().unwrap_or((None, 0));
        match record.parse() {
            Ok(Symbol::Procedure {
                offset, segment, ..
            }) => {
                // A procedure in an inlined copy is still its own.
                scopes.push((rva_in(sections, segment, offset), 0));
            }
            Ok(Symbol::InlineSite {
                inlinee,
                annotations,
                ..
            }) => {
                scopes.push((enclosing, depth + 1));
                if let Some(function) = enclosing {
                    f(SiteRecord {
                        inlinee: inlinee.0,
                        function,
                        depth,
                        annotations,
                    });
                }
            }
            _ => scopes.push((enclosing, depth)),
        }
    }
}

/// One module's inline sites, each with its inlinee's id record (for the
/// caller to name).
pub(super) fn module_inline_sites(
    sections: &[(u32, u32)],
    compiland: u32,
    records: SymbolIter<'_>,
    out: &mut Vec<crate::InlineSite>,
) {
    each_site(sections, records, |site| {
        let decoded = turbonop_codeview::annotations::decode(site.annotations);
        let base = site.function;
        out.push(crate::InlineSite {
            inlinee: site.inlinee,
            function: base,
            ranges: decoded
                .ranges
                .iter()
                .map(|&(o, l)| (base + u64::from(o), u64::from(l)))
                .collect(),
            compiland,
            depth: site.depth,
        });
    });
}

/// Set in a data symbol's flags while its enclosing function is an
/// inlinee id still to be named (data symbols' flags are otherwise 0).
pub(super) const INLINEE_PENDING: u32 = 1 << 31;

/// Set with it if the module is rustc's.
pub(super) const RUST_PENDING: u32 = 1 << 30;

pub(crate) fn inlinee_name(
    ids: &turbonop_pdb::TypeStream<'_>,
    formatter: &TypeFormatter<'_>,
    id: u32,
) -> Option<String> {
    inlinee(ids, formatter, id).map(|(name, _)| name)
}

/// An inlined function's qualified name and type, from its id record
/// (`LF_FUNC_ID`: scope string, type, name; `LF_MFUNC_ID`: class, type,
/// name).
pub(super) fn inlinee(
    ids: &turbonop_pdb::TypeStream<'_>,
    formatter: &TypeFormatter<'_>,
    id: u32,
) -> Option<(String, TypeRef)> {
    use turbonop_codeview::types::leaf;
    let rec = ids.record(TypeIndex(id))?;
    let mut r = Reader::new(rec.data);
    let scope = r.u32_le().ok()?;
    let ty = r.u32_le().ok()?;
    let name = super::cpp_names::unhashed(lossy(r.cstr().ok()?));
    let qualified = match rec.kind {
        leaf::LF_FUNC_ID if scope != 0 => {
            let s = ids.record(TypeIndex(scope)).and_then(|s| s.name());
            match s {
                Some(s) if !s.is_empty() => {
                    format!("{}::{name}", super::cpp_names::respell(lossy(s)))
                }
                _ => name,
            }
        }
        leaf::LF_FUNC_ID => name,
        leaf::LF_MFUNC_ID => {
            let class = super::cpp_names::respell(formatter.name(TypeIndex(scope)));
            // Id records name constructors and destructors `{ctor}` and
            // `{dtor}`; procedures, by the class's own name.
            // (A lambda's class, `<lambda_1>`, has no name of its own to
            // give them: they keep the id record's.)
            let name = match (name.as_str(), last_component(&class)) {
                ("{ctor}", own) if !own.is_empty() => own.to_string(),
                ("{dtor}", own) if !own.is_empty() => format!("~{own}"),
                _ => name,
            };
            format!("{class}::{name}")
        }
        _ => return None,
    };
    Some((qualified, TypeRef(u64::from(ty))))
}

/// The last `::`-separated component of a qualified name, ignoring `::`
/// within template arguments, without its template arguments.
pub(crate) fn last_component(name: &str) -> &str {
    let bytes = name.as_bytes();
    let mut depth = 0i32;
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'<' | b'(' => depth += 1,
            b'>' | b')' => depth -= 1,
            b':' if depth == 0 && bytes.get(i + 1) == Some(&b':') => {
                start = i + 2;
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    let last = &name[start..];
    last.find('<').map_or(last, |t| &last[..t])
}
