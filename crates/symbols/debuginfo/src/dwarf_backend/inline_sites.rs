//! Where functions were inlined.

use super::*;

impl<'data> DwarfInfo<'data> {
    /// Every inline site (see [`crate::DebugInfo::inline_sites`]); or only
    /// those of `compiland`, or of the function at `only`.
    pub fn inline_sites_in(
        &self,
        compiland: Option<u32>,
        only: Option<u64>,
    ) -> Result<InlineSites> {
        // Each unit's sites, by their functions' DIEs (each reference to one
        // followed once); then the functions, numbered as they are met, and
        // each named once.
        #[derive(Default)]
        struct Found {
            sites: Vec<(TypeRef, InlineSite)>,
            origins: HashMap<TypeRef, TypeRef>,
        }
        let units = self.walk(Threads::Pool, |found: &mut Found, w| {
            let d = w.die;
            if w.stack.is_empty() && compiland.is_some_and(|c| w.meta.compiland != Some(c)) {
                return Walk::Over;
            }
            if d.tag != DW_TAG_INLINED_SUBROUTINE {
                // (Another function, not one nested in this.)
                let another = only.is_some_and(|only| {
                    d.tag == DW_TAG_SUBPROGRAM
                        && w.stack.iter().all(|f| f.tag != DW_TAG_SUBPROGRAM)
                        && (self.ranges(w.unit, d).first()).is_some_and(|r| r.0 != only)
                });
                return if another { Walk::Over } else { Walk::Into };
            }
            let ranges = self.ranges(w.unit, d);
            let function = w
                .stack
                .iter()
                .find(|f| f.tag == DW_TAG_SUBPROGRAM)
                .and_then(|f| f.low_pc);
            let (Some(function), Some(compiland)) = (function, w.meta.compiland) else {
                return Walk::Into;
            };
            if ranges.is_empty() {
                return Walk::Into;
            }
            let depth = w
                .stack
                .iter()
                .filter(|f| f.tag == DW_TAG_INLINED_SUBROUTINE)
                .count();
            let of = d
                .attr(DW_AT_SPECIFICATION)
                .or_else(|| d.attr(DW_AT_ABSTRACT_ORIGIN))
                .and_then(|a| self.reference(w.unit, a))
                .unwrap_or(w.at);
            let origin = *(found.origins)
                .entry(of)
                .or_insert_with(|| self.origin(of).0);
            found.sites.push((
                origin,
                InlineSite {
                    inlinee: 0,
                    function,
                    ranges,
                    compiland,
                    depth: u32::try_from(depth).unwrap_or(u32::MAX),
                },
            ));
            Walk::Into
        });
        let mut origins: Vec<TypeRef> = Vec::new();
        let mut by_origin: HashMap<u64, u32> = HashMap::default();
        let mut sites = Vec::with_capacity(units.iter().map(|u| u.sites.len()).sum());
        for (origin, mut site) in units.into_iter().flat_map(|u| u.sites) {
            site.inlinee = *by_origin.entry(origin.0).or_insert_with(|| {
                origins.push(origin);
                u32::try_from(origins.len() - 1).unwrap_or(u32::MAX)
            });
            sites.push(site);
        }
        // A function inlined in several units is described in each: it is the
        // one its symbol is of.
        let described = turbonop_par::map(&origins, 256, |&origin| {
            (
                self.qualified_name(origin),
                self.parameter_count(origin),
                self.program_wide_symbol(origin),
                self.has_only_a_name(origin),
            )
        });
        let mut inlinees = Vec::new();
        let mut params = Vec::new();
        let mut only_named = Vec::new();
        let mut by_symbol: HashMap<String, u32> = HashMap::default();
        let mut numbers = Vec::with_capacity(described.len());
        for (name, count, symbol, only) in described {
            let next = u32::try_from(inlinees.len()).unwrap_or(u32::MAX);
            let number = match symbol {
                Some(symbol) => *by_symbol.entry(symbol).or_insert(next),
                None => next,
            };
            if number == next {
                inlinees.push(name);
                params.push(count);
                only_named.push(only);
            }
            numbers.push(number);
        }
        for site in &mut sites {
            site.inlinee = numbers[site.inlinee as usize];
        }
        Ok(InlineSites {
            inlinees,
            params,
            only_named,
            sites,
            unplaced: None,
        })
    }

    /// Whether all that a function's DIE says is its name, as Clang's (and
    /// rustc's) are with line tables only.
    fn has_only_a_name(&self, r: TypeRef) -> bool {
        self.die(r).is_some_and(|(_, _, d)| {
            d.attr(DW_AT_NAME).is_some()
                && [
                    DW_AT_DECL_FILE,
                    DW_AT_DECL_LINE,
                    DW_AT_TYPE,
                    DW_AT_EXTERNAL,
                    DW_AT_LINKAGE_NAME,
                ]
                .iter()
                .all(|&a| d.attr(a).is_none())
        })
    }

    /// The symbol of a function that is one in the whole program, by its
    /// name: one other units see, or any of Rust's (whose names are never
    /// two functions'). `None` if it isn't recorded.
    fn program_wide_symbol(&self, r: TypeRef) -> Option<String> {
        let symbol = self.linkage_attribute(r)?;
        // (`_GLOBAL__N_`: in a namespace with no name, each unit's own.)
        let one = turbonop_demangle::rust::is_rust(&symbol)
            || self.is_external(r) && !symbol.contains("_GLOBAL__N_");
        one.then_some(symbol)
    }
}
