//! What a DIE is called: its own name, its declaration's, or its scopes'.

use super::*;

impl<'data> DwarfInfo<'data> {
    /// The DIE a declaration's definition, or an inlined or out-of-line
    /// copy, is of (following `DW_AT_specification` and
    /// `DW_AT_abstract_origin`), and the first name along the way.
    pub(super) fn origin(&self, r: TypeRef) -> (TypeRef, Option<String>) {
        let mut at = r;
        let mut name = None;
        for _ in 0..MAX_CHAIN {
            let Some((u, _, d)) = self.die(at) else { break };
            if name.is_none() {
                name = Self::string(&u, &d, DW_AT_NAME);
            }
            let next = d
                .attr(DW_AT_SPECIFICATION)
                .or_else(|| d.attr(DW_AT_ABSTRACT_ORIGIN))
                .and_then(|a| self.reference(&u, a));
            match next {
                Some(n) if n != at => at = n,
                _ => break,
            }
        }
        (at, name)
    }

    /// The enclosing scope of every DIE in a namespace, class, structure,
    /// union, or enumeration.
    pub(super) fn parents(&self) -> &Parents {
        turbonop_par::once(&self.parents, || Parents::read(self))
    }

    /// The qualified name of the DIE `r` names (that of what it defines or
    /// is a copy of): its scopes' names and its own, joined by `::`.
    pub fn qualified_name(&self, r: TypeRef) -> String {
        let (decl, name) = self.origin(r);
        let parents = self.parents();
        self.qualified_in(decl, name, |at| {
            parents.get(self.unit_index_of(TypeRef(at))?, at)
        })
    }

    /// The qualified name of the DIE `decl` (named `name`, if it is), by
    /// the enclosing scopes `parent` gives.
    pub(super) fn qualified_in(
        &self,
        decl: TypeRef,
        name: Option<String>,
        parent: impl Fn(u64) -> Option<u64>,
    ) -> String {
        let mut parts = vec![name.unwrap_or_else(|| self.anonymous(decl))];
        let mut at = decl.0;
        while let Some(p) = parent(at) {
            if parts.len() >= MAX_SCOPES || p == at {
                break;
            }
            let Some((u, _, d)) = self.die(TypeRef(p)) else {
                break;
            };
            parts.push(
                Self::string(&u, &d, DW_AT_NAME).unwrap_or_else(|| self.anonymous(TypeRef(p))),
            );
            at = p;
        }
        parts.reverse();
        let mut out = parts.join("::");
        if out.len() > MAX_NAME {
            let mut end = MAX_NAME;
            while !out.is_char_boundary(end) {
                end -= 1;
            }
            out.truncate(end);
            out.push_str("...");
        }
        out
    }

    /// What an unnamed DIE is called, as LLVM's tools call it.
    pub(super) fn anonymous(&self, r: TypeRef) -> String {
        let tag = self.die(r).map_or(0, |(_, _, d)| d.tag);
        match tag {
            DW_TAG_NAMESPACE => "(anonymous namespace)",
            DW_TAG_CLASS_TYPE => "(anonymous class)",
            DW_TAG_STRUCTURE_TYPE => "(anonymous struct)",
            DW_TAG_UNION_TYPE => "(anonymous union)",
            DW_TAG_ENUMERATION_TYPE => "(anonymous enum)",
            _ => "(anonymous)",
        }
        .to_string()
    }

    /// The symbol a function says it has (its `DW_AT_linkage_name`), through
    /// its specification or origin.
    pub(super) fn linkage_attribute(&self, r: TypeRef) -> Option<String> {
        self.along(r, |u, d| {
            Self::string(u, d, DW_AT_LINKAGE_NAME)
                .or_else(|| Self::string(u, d, DW_AT_MIPS_LINKAGE_NAME))
        })
    }

    /// Whether a function is said to be visible outside its unit, by itself,
    /// its specification, or its origin.
    pub(super) fn is_external(&self, r: TypeRef) -> bool {
        self.along(r, |_, d| d.flag(DW_AT_EXTERNAL).then_some(()))
            .is_some()
    }

    /// What `of` first gives of the DIE `r`, its specification, its origin,
    /// and so on.
    fn along<T>(&self, r: TypeRef, of: impl Fn(&Unit<'_>, &Die<'_>) -> Option<T>) -> Option<T> {
        let mut at = r;
        for _ in 0..MAX_CHAIN {
            let (u, _, d) = self.die(at)?;
            if let Some(found) = of(&u, &d) {
                return Some(found);
            }
            at = d
                .attr(DW_AT_SPECIFICATION)
                .or_else(|| d.attr(DW_AT_ABSTRACT_ORIGIN))
                .and_then(|a| self.reference(&u, a))
                .filter(|&n| n != at)?;
        }
        None
    }

    /// The name of a function's symbol: its `DW_AT_linkage_name` (or
    /// `DW_AT_MIPS_linkage_name`), else its name (C's), through its
    /// specification or origin.
    pub(super) fn linkage_name(&self, r: TypeRef) -> Option<String> {
        let mut at = r;
        let mut name = None;
        for _ in 0..MAX_CHAIN {
            let (u, _, d) = self.die(at)?;
            if let Some(l) = Self::string(&u, &d, DW_AT_LINKAGE_NAME)
                .or_else(|| Self::string(&u, &d, DW_AT_MIPS_LINKAGE_NAME))
            {
                return Some(l);
            }
            if name.is_none() {
                name = Self::string(&u, &d, DW_AT_NAME);
            }
            match d
                .attr(DW_AT_SPECIFICATION)
                .or_else(|| d.attr(DW_AT_ABSTRACT_ORIGIN))
                .and_then(|a| self.reference(&u, a))
            {
                Some(n) if n != at => at = n,
                _ => break,
            }
        }
        name
    }
}
