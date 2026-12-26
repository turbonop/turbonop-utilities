//! Functions and data, and the definitions of variables.

use super::*;

impl<'data> DwarfInfo<'data> {
    /// The functions, blocks, and variables (see [`crate::DebugInfo::symbols`]).
    pub fn symbols(&self) -> Result<Vec<Symbol>> {
        let units = self.walk(Threads::Pool, |out: &mut Vec<Symbol>, w| {
            let d = w.die;
            let u = w.unit;
            let compiland = w.meta.compiland;
            let function = w
                .stack
                .iter()
                .rev()
                .find(|f| f.tag == DW_TAG_SUBPROGRAM)
                .copied();
            match d.tag {
                DW_TAG_SUBPROGRAM => {
                    if d.flag(DW_AT_DECLARATION) {
                        return Walk::Into;
                    }
                    let ranges = self.ranges(u, d);
                    let Some(&(addr, size)) = ranges.first() else {
                        return Walk::Into;
                    };
                    let (decl, name) = self.origin(w.at);
                    // (What the compiler made has no name in the source,
                    // only its symbol's: `_GLOBAL__sub_I_x.cpp`, a thunk's.)
                    let name = match name {
                        None => self.linkage_name(w.at),
                        Some(_) => None,
                    }
                    .unwrap_or_else(|| self.qualified_name(w.at));
                    out.push(Symbol {
                        kind: SymbolKind::Function,
                        addr,
                        size: Some(size),
                        name,
                        compiland,
                        global: self.external(decl),
                        thread_local: false,
                        parent: None,
                        function: None,
                        type_index: w.at.0,
                        flags: 0,
                    });
                    // Pieces of the function elsewhere.
                    if ranges.len() < 2 {
                        return Walk::Into;
                    }
                    let name = self.qualified_name(w.at);
                    for &(at, size) in &ranges[1..] {
                        out.push(Symbol {
                            kind: SymbolKind::SeparatedBlock,
                            addr: at,
                            size: Some(size),
                            name: name.clone(),
                            compiland,
                            global: false,
                            thread_local: false,
                            parent: Some(addr),
                            function: None,
                            type_index: w.at.0,
                            flags: 0,
                        });
                    }
                }
                DW_TAG_LEXICAL_BLOCK | DW_TAG_LABEL => {
                    let kind = if d.tag == DW_TAG_LABEL {
                        SymbolKind::Label
                    } else {
                        SymbolKind::Block
                    };
                    let mut ranges = self.ranges(u, d);
                    if d.tag == DW_TAG_LABEL
                        && let Some(low) = Self::uint(u, d, DW_AT_LOW_PC)
                    {
                        ranges = match self.image_addr(u.source, low) {
                            Some(low) => vec![(low, 0)],
                            None => Vec::new(),
                        };
                    }
                    for (addr, size) in ranges {
                        out.push(Symbol {
                            kind,
                            addr,
                            size: (size > 0).then_some(size),
                            name: Self::string(u, d, DW_AT_NAME).unwrap_or_default(),
                            compiland,
                            global: false,
                            thread_local: false,
                            parent: function.and_then(|f| f.low_pc),
                            function: None,
                            type_index: 0,
                            flags: 0,
                        });
                    }
                }
                DW_TAG_VARIABLE => {
                    let Some((addr, tls)) = self.variable_address(u, d) else {
                        return Walk::Into;
                    };
                    let (decl, _) = self.origin(w.at);
                    let mut ty = self.declared_type(w.at);
                    let mut size = self.type_size(ty);
                    let mut name = self.qualified_name(w.at);
                    // (Clang 21 and later describe a class's vtable as a
                    // variable of one pointer in it, at first named
                    // `_vtable$`: named here as its symbol is, its size
                    // not said.)
                    if let Some(class) = name
                        .strip_suffix("::__clang_vtable")
                        .or_else(|| name.strip_suffix("::_vtable$"))
                    {
                        name = format!("vtable for {class}");
                        size = None;
                        ty = TypeRef(0);
                    }
                    let enclosing = function.and_then(|f| self.enclosing(f.at));
                    out.push(Symbol {
                        kind: SymbolKind::Data,
                        addr,
                        size,
                        name,
                        compiland,
                        global: self.external(decl),
                        thread_local: tls,
                        parent: function.and_then(|f| f.low_pc),
                        function: enclosing.map(Box::new),
                        type_index: ty.0,
                        flags: 0,
                    });
                }
                _ => {}
            }
            Walk::Into
        });
        let mut out: Vec<Symbol> = units.into_iter().flatten().collect();
        turbonop_par::sort_by(&mut out, |a, b| {
            (a.addr, a.kind, &a.name).cmp(&(b.addr, b.kind, &b.name))
        });
        out.dedup_by(|a, b| a.addr == b.addr && a.kind == b.kind && a.name == b.name);
        Ok(out)
    }

    /// Where a variable is, if it is at one address (for thread-local
    /// data, its offset in its block), and whether it is thread-local.
    /// None for one the linker discarded.
    pub(super) fn variable_address(&self, u: &Unit<'_>, d: &Die<'_>) -> Option<(u64, bool)> {
        let (raw, tls, based) = static_address(u, &d.attr(DW_AT_LOCATION)?.value)?;
        let addr = if tls {
            self.image_addr(u.source, raw)
        } else {
            self.image_data_addr(u.source, raw)
        }?;
        // (A discarded variable's address, as the linker left it: in
        // linear memory, before it is placed there. One from a module's
        // memory base is valid at 0.)
        let wasm = matches!(self.arch, Arch::Wasm32 | Arch::Wasm64);
        let discarded =
            self.linked && !tls && !based && !u.is_valid_address(if wasm { raw } else { addr });
        (!discarded).then_some((addr, tls))
    }

    /// The variables (see [`crate::DebugInfo::data_symbols`]).
    pub fn data_symbols(&self) -> Vec<DataSymbol> {
        let units = self.scan(
            Threads::Pool,
            is_located_variable,
            |out: &mut Vec<DataSymbol>, u, m, d| {
                let at = to_ref(m.file, m.section, d.offset);
                if let Some((addr, false)) = self.variable_address(u, d)
                && let Some(size) = self.type_size(self.declared_type(at))
                && size > 0
                // (A string literal has none.)
                && let name = self.linkage_name(at).unwrap_or_default()
                // (A class's vtable, described as one pointer in it.)
                && !name.starts_with("_ZTV")
                {
                    out.push(DataSymbol { addr, size, name });
                }
            },
        );
        let mut out: Vec<DataSymbol> = units.into_iter().flatten().collect();
        out.sort_by(|a, b| {
            (a.addr, std::cmp::Reverse(a.size), &a.name).cmp(&(
                b.addr,
                std::cmp::Reverse(b.size),
                &b.name,
            ))
        });
        out.dedup();
        out
    }

    /// What the linker did to functions, as a linked file's subprograms
    /// show it (see [`crate::DiscardedFunctions`]); nothing in an object.
    pub fn discarded_functions(&self) -> Result<crate::DiscardedFunctions> {
        let mut out = crate::DiscardedFunctions::default();
        if !self.linked {
            return Ok(out);
        }
        // Kept: each function's qualified name, and (address, compiland,
        // name) of each; dropped: its qualified and its symbol's name.
        // What kept code calls: its call sites' origins.
        #[derive(Default)]
        struct Found {
            kept: Vec<(u64, Option<u32>, String)>,
            dropped: Vec<(String, TypeRef, bool)>,
            called: turbonop_hash::Set<TypeRef>,
        }
        let units = self.walk(Threads::Pool, |found: &mut Found, w| {
            let d = w.die;
            if matches!(d.tag, DW_TAG_CALL_SITE | DW_TAG_GNU_CALL_SITE) {
                let in_kept = w
                    .stack
                    .iter()
                    .rev()
                    .find(|f| f.tag == DW_TAG_SUBPROGRAM)
                    .is_some_and(|f| f.low_pc.is_some());
                if in_kept
                    && let Some(r) = d
                        .attr(DW_AT_CALL_ORIGIN)
                        .or_else(|| d.attr(DW_AT_ABSTRACT_ORIGIN))
                        .and_then(|a| self.reference(w.unit, a))
                {
                    found.called.insert(r);
                }
                return Walk::Over;
            }
            if d.tag != DW_TAG_SUBPROGRAM
                || d.flag(DW_AT_DECLARATION)
                || d.attr(DW_AT_LOW_PC).is_none() && d.attr(DW_AT_RANGES).is_none()
            {
                return Walk::Into;
            }
            let name = self.qualified_name(w.at);
            match self.ranges(w.unit, d).first() {
                Some(&(at, _)) => found.kept.push((at, w.meta.compiland, name)),
                None => {
                    // (Without `external`, a name that isn't its symbol's
                    // is no other unit's.)
                    let external = self.linkage_attribute(w.at).is_some() || self.is_external(w.at);
                    found.dropped.push((name, w.at, external));
                }
            }
            Walk::Into
        });
        let mut kept = Vec::new();
        let mut dropped = Vec::new();
        let mut called = turbonop_hash::Set::default();
        for mut unit in units {
            kept.append(&mut unit.kept);
            dropped.append(&mut unit.dropped);
            called.extend(unit.called);
        }
        let kept_names: turbonop_hash::Set<&str> = kept.iter().map(|k| k.2.as_str()).collect();
        dropped.retain(|(n, ..)| !n.is_empty() && !kept_names.contains(n.as_str()));
        // A dropped function kept code calls wasn't collected (nothing
        // refers to what is): it was folded into another, whose code its
        // calls reach (mold, which keeps no symbol of it). It is the one
        // called if it is the same DIE, or another unit's of its symbol: a
        // name alone can be an overload's, or (with line tables only, which
        // have no scopes) any class's.
        let called: Vec<TypeRef> = called.into_iter().collect();
        let called =
            turbonop_par::map(&called, 1024, |&r| (self.origin(r).0, self.linkage_name(r)));
        let called_here: turbonop_hash::Set<TypeRef> = called.iter().map(|c| c.0).collect();
        let called_symbols: turbonop_hash::Set<&str> =
            called.iter().filter_map(|c| c.1.as_deref()).collect();
        for (_, at, external) in dropped {
            let Some(symbol) = self.linkage_name(at) else {
                continue;
            };
            if called_here.contains(&self.origin(at).0)
                || external && called_symbols.contains(symbol.as_str())
            {
                out.called.push(symbol.clone());
            }
            out.dropped.push(symbol);
        }
        out.called.sort_unstable();
        out.called.dedup();
        out.dropped.sort_unstable();
        out.dropped.dedup();
        kept.sort_unstable();
        // Functions of different names with code at one address: folded.
        // (A compiler's aliases have no definitions of their own; gold
        // points a folded function's at the kept one's code, in its
        // compiland too.)
        out.shared = kept
            .chunk_by(|a, b| a.0 == b.0)
            .any(|at| at.iter().any(|a| at.iter().any(|b| a.2 != b.2)));
        Ok(out)
    }

    /// The definitions of the variables at `wanted`'s (address,
    /// compiland) pairs: where each is declared, and whether it is
    /// constant.
    pub fn variable_definitions(
        &self,
        wanted: &turbonop_hash::Set<(u64, u32)>,
    ) -> Result<HashMap<(u64, u32), crate::VariableDefinition>> {
        if wanted.is_empty() {
            return Ok(HashMap::default());
        }
        type Found = Vec<((u64, u32), crate::VariableDefinition)>;
        let units = self.scan(
            Threads::Pool,
            is_located_variable,
            |out: &mut Found, u, m, d| {
                if let Some(compiland) = m.compiland
                    && let Some(loc) = d.attr(DW_AT_LOCATION)
                    && let Some((addr, false, _)) = static_address(u, &loc.value)
                    && let Some(addr) = self.image_data_addr(u.source, addr)
                    && wanted.contains(&(addr, compiland))
                {
                    let at = to_ref(m.file, m.section, d.offset);
                    out.push((
                        (addr, compiland),
                        crate::VariableDefinition {
                            declared: self.type_definition(at),
                            constant: self.constant(self.declared_type(at)),
                        },
                    ));
                }
            },
        );
        // (Of several at one address, the last.)
        Ok(units.into_iter().flatten().collect())
    }

    /// Whether `ty` is `const` (through typedefs and qualifiers; an array
    /// by its elements).
    pub(super) fn constant(&self, ty: TypeRef) -> bool {
        let mut at = ty;
        for _ in 0..MAX_CHAIN {
            let Some((u, _, d)) = self.die(at) else {
                return false;
            };
            match d.tag {
                DW_TAG_CONST_TYPE => return true,
                DW_TAG_TYPEDEF
                | DW_TAG_VOLATILE_TYPE
                | DW_TAG_ATOMIC_TYPE
                | DW_TAG_LLVM_PTRAUTH_TYPE
                | DW_TAG_ARRAY_TYPE => {
                    at = self.type_of(&u, &d);
                }
                _ => return false,
            }
        }
        false
    }

    /// Whether the declaration `decl` has external linkage.
    pub(super) fn external(&self, decl: TypeRef) -> bool {
        self.die(decl)
            .is_some_and(|(_, _, d)| d.flag(DW_AT_EXTERNAL))
    }

    /// The type a DIE declares (its own, or its declaration's).
    pub(super) fn declared_type(&self, r: TypeRef) -> TypeRef {
        let mut at = r;
        for _ in 0..MAX_CHAIN {
            let Some((u, _, d)) = self.die(at) else {
                return TypeRef(0);
            };
            if d.attr(DW_AT_TYPE).is_some() {
                return self.type_of(&u, &d);
            }
            match d
                .attr(DW_AT_SPECIFICATION)
                .or_else(|| d.attr(DW_AT_ABSTRACT_ORIGIN))
                .and_then(|a| self.reference(&u, a))
            {
                Some(n) if n != at => at = n,
                _ => return VOID,
            }
        }
        TypeRef(0)
    }

    /// The function the subprogram DIE `r` is, for a variable in it.
    pub(super) fn enclosing(&self, r: TypeRef) -> Option<EnclosingFunction> {
        let (decl, _) = self.origin(r);
        let (u, a, d) = self.die(decl)?;
        let params = u
            .children(a, &d)
            .iter()
            .filter(|c| c.tag == DW_TAG_FORMAL_PARAMETER && !c.flag(DW_AT_ARTIFICIAL))
            .map(|c| {
                (
                    Self::string(&u, c, DW_AT_NAME).unwrap_or_default(),
                    self.type_of(&u, c),
                )
            })
            .collect();
        Some(EnclosingFunction {
            name: self.qualified_name(r),
            ty: decl,
            params,
        })
    }
}
