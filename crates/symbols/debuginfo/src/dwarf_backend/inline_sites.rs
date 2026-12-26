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
        let (inlinees, params) = turbonop_par::map(&origins, 256, |&origin| {
            (self.qualified_name(origin), self.parameter_count(origin))
        })
        .into_iter()
        .unzip();
        Ok(InlineSites {
            inlinees,
            params,
            sites,
            unplaced: None,
        })
    }
}
