//! The debug information of a static library: each object's own, at the
//! addresses the library's view gives it
//! ([`turbonop_image::static_library`]).
//!
//! Each object is one compiland, whatever its debug information makes of
//! it, named as the library names it; what it contributes is its sections.
//! An object may have no debug information, or another kind than the next.
//!
//! A [`TypeRef`] says whose type it is, the object's number in the bits that
//! a DWARF one has a split file's in. (So what an object's split DWARF files
//! would say of types isn't read.)

use turbonop_core::Result;
use turbonop_hash::{Map as HashMap, Set as HashSet};
use turbonop_image::{ImageView, StaticLibrary};

use crate::dwarf_backend::VOID;
use crate::layout::{Layout, Part};
use crate::{
    Annotation, CallSiteValue, Class, Compiland, CompileOptions, Contribution, DataSymbol,
    DebugInfo, EnclosingFunction, Enumerators, Frame, FunctionVariables, InlineSites, Locator,
    Recorded, SourceLines, Symbol, TypeRef, TypeShape, TypeSpelling, VariableDefinition,
};

/// Where an object's number is in a [`TypeRef`], and how many there may be.
/// (The bit above, DWARF sets for a `.debug_types` one.)
const MEMBER_SHIFT: u32 = 40;
const MEMBER_BITS: u64 = ((1 << 23) - 1) << MEMBER_SHIFT;

/// An index, as the shared model numbers compilands, files, and inlinees.
fn number(index: usize) -> u32 {
    u32::try_from(index).unwrap_or(u32::MAX)
}

/// A static library's debug information.
pub struct StaticLibraryInfo<'data> {
    members: Vec<Member<'data>>,
    /// The object that a type of none is asked of: the first with debug
    /// information.
    typed: usize,
    contributions: Vec<Contribution>,
}

/// An object's.
struct Member<'data> {
    compiland: Compiland,
    base: u64,
    /// Whether 0 is an address in it (a Mach-O object's).
    has_zero: bool,
    debug: DebugInfo<'data>,
}

impl Member<'_> {
    /// An address of the object's, in the library (see
    /// [`turbonop_image::static_library::Member::in_library`]).
    fn moved(&self, address: u64) -> u64 {
        if address == 0 && !self.has_zero {
            0
        } else {
            self.base.saturating_add(address)
        }
    }
}

/// `ty`, a type of object `member`, in the library.
fn wrapped(member: usize, ty: TypeRef) -> TypeRef {
    let member = (member as u64) << MEMBER_SHIFT;
    if ty.0 == 0 || ty == VOID {
        return ty;
    }
    if ty.0 & MEMBER_BITS != 0 || member & !MEMBER_BITS != 0 {
        return TypeRef(0);
    }
    TypeRef(ty.0 | member)
}

impl<'data> StaticLibraryInfo<'data> {
    /// That of `library`, the file at `path`, whose objects' is `debug`, by
    /// their numbers. (An object with none there has
    /// [`DebugInfo::none`].)
    pub fn new(
        library: &StaticLibrary<'data>,
        path: &str,
        debug: Vec<Option<DebugInfo<'data>>>,
    ) -> Self {
        let mut contributions = Vec::new();
        for (m, compiland) in library.members().iter().zip(0u32..) {
            let sections = m.image.sections().iter();
            let sections = sections.filter(|s| m.image.is_laid_out(s));
            contributions.extend(sections.map(|s| Contribution {
                addr: m.in_library(s.address),
                size: s.vm_size,
                compiland,
                characteristics: s.raw_flags,
            }));
        }
        contributions.sort_by_key(|c| c.addr);
        let mut debug = debug.into_iter();
        let members: Vec<Member<'data>> = library
            .members()
            .iter()
            .map(|m| Member {
                compiland: Compiland {
                    name: m.name().into_owned(),
                    library: path.to_string(),
                },
                base: m.base,
                has_zero: m.image.format() == turbonop_image::Format::MachO,
                debug: debug
                    .next()
                    .flatten()
                    .unwrap_or_else(|| DebugInfo::none(&m.image)),
            })
            .collect();
        let typed = members.iter().position(|m| !m.debug.is_none()).unwrap_or(0);
        Self {
            members,
            typed,
            contributions,
        }
    }

    /// Whether no object has debug information.
    pub fn is_none(&self) -> bool {
        self.members.iter().all(|m| m.debug.is_none())
    }

    /// The debug information of its objects, in its order.
    pub fn debug(&self) -> impl Iterator<Item = &DebugInfo<'data>> {
        self.members.iter().map(|m| &m.debug)
    }

    /// The object that `address` is in, and the address there.
    fn at(&self, address: u64) -> Option<(usize, u64)> {
        let i = self.members.partition_point(|m| m.base <= address);
        let i = i.checked_sub(1)?;
        Some((i, address - self.members[i].base))
    }

    /// The object whose `ty` is, and the type there.
    fn of(&self, ty: TypeRef) -> Option<(usize, &DebugInfo<'data>, TypeRef)> {
        let (i, own) = if ty.0 == 0 || ty == VOID {
            (self.typed, ty)
        } else {
            let member = (ty.0 & MEMBER_BITS) >> MEMBER_SHIFT;
            let own = TypeRef(ty.0 & !MEMBER_BITS);
            (usize::try_from(member).ok()?, own)
        };
        Some((i, &self.members.get(i)?.debug, own))
    }

    /// What `f` makes of each object, on every core.
    fn each<R: Send>(
        &self,
        f: impl Fn(usize, &Member<'data>) -> Result<R> + Sync,
    ) -> Result<Vec<R>> {
        let all = turbonop_par::map_range(self.members.len(), 1, |i| f(i, &self.members[i]));
        all.into_iter().collect()
    }

    pub(crate) fn recorded(&self) -> Recorded {
        let mut all = Recorded::default();
        for m in &self.members {
            let own = m.debug.recorded();
            all.functions |= own.functions;
            all.lines |= own.lines;
            all.types |= own.types;
            all.overriding |= own.overriding;
        }
        all
    }

    pub(crate) fn compilands(&self) -> Vec<Compiland> {
        self.members.iter().map(|m| m.compiland.clone()).collect()
    }

    pub(crate) fn publics_matching(
        &self,
        keep: &(dyn Fn(&[u8]) -> bool + Sync),
    ) -> Vec<(u64, &[u8])> {
        let mut out = Vec::new();
        for m in &self.members {
            if let DebugInfo::Pdb(p) = &m.debug {
                let own = p.publics_matching(keep).into_iter();
                out.extend(own.map(|(address, name)| (m.moved(address), name)));
            }
        }
        out
    }

    pub(crate) fn contributions(&self) -> Vec<Contribution> {
        self.contributions.clone()
    }

    pub(crate) fn prepare(&self) {
        turbonop_par::map(&self.members, 1, |m| m.debug.prepare());
    }

    pub(crate) fn inline_sites(&self) -> Result<InlineSites> {
        let all = self.each(|_, m| m.debug.inline_sites())?;
        let mut out = InlineSites::default();
        let mut known: HashMap<(String, Option<u32>), u32> = HashMap::default();
        for (i, own) in all.into_iter().enumerate() {
            self.add_inline_sites(i, own, &mut known, &mut out);
        }
        Ok(out)
    }

    pub(crate) fn inline_sites_of(&self, function: u64) -> Result<InlineSites> {
        let mut out = InlineSites::default();
        if let Some((i, address)) = self.at(function) {
            let own = self.members[i].debug.inline_sites_of(None, address)?;
            self.add_inline_sites(i, own, &mut HashMap::default(), &mut out);
        }
        Ok(out)
    }

    /// Adds object `i`'s to `out`: a function inlined in several is one
    /// (`known`).
    fn add_inline_sites(
        &self,
        i: usize,
        own: InlineSites,
        known: &mut HashMap<(String, Option<u32>), u32>,
        out: &mut InlineSites,
    ) {
        let params = own.params.into_iter().chain(std::iter::repeat(None));
        let numbers: Vec<u32> = own
            .inlinees
            .into_iter()
            .zip(params)
            .map(|key| {
                *known.entry(key).or_insert_with_key(|(name, params)| {
                    out.inlinees.push(name.clone());
                    out.params.push(*params);
                    number(out.inlinees.len() - 1)
                })
            })
            .collect();
        let m = &self.members[i];
        out.sites.extend(own.sites.into_iter().filter_map(|mut s| {
            s.inlinee = *numbers.get(s.inlinee as usize)?;
            s.function = m.moved(s.function);
            for r in &mut s.ranges {
                r.0 = m.moved(r.0);
            }
            s.compiland = number(i);
            Some(s)
        }));
    }

    pub(crate) fn source_lines(&self, innermost: bool) -> Result<SourceLines> {
        let all = self.each(|_, m| {
            if innermost {
                m.debug.innermost_source_lines()
            } else {
                m.debug.source_lines()
            }
        })?;
        let mut out = SourceLines::default();
        let mut known: HashMap<String, u32> = HashMap::default();
        for (i, own) in all.into_iter().enumerate() {
            let files = own.files.into_iter();
            let numbers: Vec<u32> = files
                .map(|file| {
                    *known.entry(file).or_insert_with_key(|file| {
                        out.files.push(file.clone());
                        number(out.files.len() - 1)
                    })
                })
                .collect();
            let m = &self.members[i];
            out.spans.extend(own.spans.into_iter().filter_map(|mut s| {
                s.file = *numbers.get(s.file as usize)?;
                s.addr = m.moved(s.addr);
                s.compiland = number(i);
                Some(s)
            }));
        }
        out.spans.sort_by_key(|s| s.addr);
        Ok(out)
    }

    pub(crate) fn variables(&self, address: u64) -> Result<Option<FunctionVariables>> {
        let Some((i, own)) = self.at(address) else {
            return Ok(None);
        };
        let m = &self.members[i];
        let Some(mut found) = m.debug.variables(None, own)? else {
            return Ok(None);
        };
        found.start = m.moved(found.start);
        found.end = m.moved(found.end);
        for v in &mut found.variables {
            v.type_index = wrapped(i, TypeRef(v.type_index)).0;
            for r in &mut v.ranges {
                r.start = m.moved(r.start);
                r.end = m.moved(r.end);
                for g in &mut r.gaps {
                    g.0 = m.moved(g.0);
                }
            }
        }
        Ok(Some(found))
    }

    pub(crate) fn frame_base(&self, function: u64) -> Option<Vec<u8>> {
        let (i, address) = self.at(function)?;
        self.members[i].debug.frame_base(address)
    }

    pub(crate) fn call_site_values(
        &self,
        function: u64,
        return_address: u64,
    ) -> Vec<CallSiteValue> {
        let Some((i, address)) = self.at(function) else {
            return Vec::new();
        };
        let m = &self.members[i];
        let Some(back) = return_address.checked_sub(m.base) else {
            return Vec::new();
        };
        m.debug.call_site_values(address, back)
    }

    pub(crate) fn annotations(&self) -> Result<Option<Vec<Annotation>>> {
        let all = self.each(|i, m| {
            let own = m.debug.annotations()?;
            Ok(own.map(|own| {
                let own = own.into_iter().map(|a| Annotation {
                    addr: m.moved(a.addr),
                    compiland: number(i),
                    ..a
                });
                own.collect::<Vec<_>>()
            }))
        })?;
        if all.iter().all(Option::is_none) {
            return Ok(None);
        }
        Ok(Some(all.into_iter().flatten().flatten().collect()))
    }

    pub(crate) fn symbols(&self) -> Result<Vec<Symbol>> {
        let all = self.each(|i, m| {
            let mut own = m.debug.symbols()?;
            for s in &mut own {
                s.addr = m.moved(s.addr);
                s.compiland = Some(number(i));
                s.parent = s.parent.map(|p| m.moved(p));
                s.type_index = wrapped(i, TypeRef(s.type_index)).0;
                if let Some(f) = &mut s.function {
                    let params = std::mem::take(&mut f.params);
                    **f = EnclosingFunction {
                        name: std::mem::take(&mut f.name),
                        ty: wrapped(i, f.ty),
                        params: params
                            .into_iter()
                            .map(|(n, t)| (n, wrapped(i, t)))
                            .collect(),
                    };
                }
            }
            Ok(own)
        })?;
        let mut all: Vec<Symbol> = all.into_iter().flatten().collect();
        // (Each object's are sorted: only those at 0, laid out nowhere, are
        // out of place.)
        all.sort_by_key(|s| s.addr);
        Ok(all)
    }

    pub(crate) fn data_symbols(&self) -> Option<Vec<DataSymbol>> {
        let mut out: Option<Vec<DataSymbol>> = None;
        for m in &self.members {
            let Some(own) = m.debug.data_symbols() else {
                continue;
            };
            let own = own.into_iter().map(|d| DataSymbol {
                addr: m.moved(d.addr),
                ..d
            });
            out.get_or_insert_default().extend(own);
        }
        out
    }

    pub(crate) fn compile_options(&self) -> Result<Vec<CompileOptions>> {
        self.each(|_, m| {
            // (Its units' are the same, but those of what was merged into
            // one object: the first's.)
            let own = m.debug.compile_options()?;
            Ok(own.into_iter().next().unwrap_or_default())
        })
    }

    pub(crate) fn has_rust(&self) -> bool {
        self.members.iter().any(|m| m.debug.has_rust())
    }

    pub(crate) fn rust_compilands(&self) -> Vec<bool> {
        let of = |m: &Member<'_>| m.debug.rust_compilands().contains(&true);
        self.members.iter().map(of).collect()
    }

    pub(crate) fn variable_definitions(
        &self,
        wanted: &HashSet<(u64, u32)>,
    ) -> Result<HashMap<(u64, u32), VariableDefinition>> {
        // (Of an object, any unit's: which one's, its compiland doesn't
        // say.)
        let mut by_member: HashMap<usize, HashSet<u64>> = HashMap::default();
        for &(address, _) in wanted {
            if let Some((i, own)) = self.at(address) {
                by_member.entry(i).or_default().insert(own);
            }
        }
        let mut out = HashMap::default();
        for (i, addresses) in by_member {
            let m = &self.members[i];
            let units = number(m.debug.compilands()?.len());
            let mut own_wanted = HashSet::default();
            for &a in &addresses {
                own_wanted.extend((0..units).map(|u| (a, u)));
            }
            for ((address, _), found) in m.debug.variable_definitions(&own_wanted)? {
                out.insert((m.moved(address), number(i)), found);
            }
        }
        Ok(out)
    }

    pub(crate) fn classes(&self) -> Result<Vec<Class>> {
        self.classes_by(DebugInfo::classes)
    }

    /// Each once, though several objects define it: the first's.
    pub(crate) fn program_classes(&self) -> Result<Vec<Class>> {
        let mut all = self.classes_by(DebugInfo::program_classes)?;
        // (An unnamed one is its object's own.)
        let mut known: HashSet<String> = HashSet::default();
        all.retain(|c| c.name.is_empty() || known.insert(c.name.clone()));
        Ok(all)
    }

    fn classes_by(
        &self,
        of: impl Fn(&DebugInfo<'data>) -> Result<Vec<Class>> + Sync,
    ) -> Result<Vec<Class>> {
        let all = self.each(|i, m| {
            let mut own = of(&m.debug)?;
            for c in &mut own {
                c.ty = wrapped(i, c.ty);
                for b in &mut c.bases {
                    *b = wrapped(i, *b);
                }
                for f in &mut c.methods {
                    f.ty = wrapped(i, f.ty);
                }
            }
            Ok(own)
        })?;
        Ok(all.into_iter().flatten().collect())
    }

    pub(crate) fn layouts_name_types(&self) -> bool {
        self.members.iter().all(|m| m.debug.layouts_name_types())
    }

    pub(crate) fn type_shape(&self, ty: TypeRef) -> TypeShape {
        let Some((i, debug, own)) = self.of(ty) else {
            return TypeShape::Unknown;
        };
        let mut shape = debug.type_shape(own);
        match &mut shape {
            TypeShape::Pointer { target: t, .. }
            | TypeShape::Modified { base: t, .. }
            | TypeShape::Array { element: t, .. } => *t = wrapped(i, *t),
            TypeShape::Function {
                ret, args, class, ..
            } => {
                *ret = wrapped(i, *ret);
                for a in args {
                    *a = wrapped(i, *a);
                }
                *class = class.map(|c| wrapped(i, c));
            }
            TypeShape::Basic { .. }
            | TypeShape::Udt { .. }
            | TypeShape::Enum { .. }
            | TypeShape::Unknown => {}
        }
        shape
    }

    pub(crate) fn type_size(&self, ty: TypeRef) -> Option<u64> {
        let (_, debug, own) = self.of(ty)?;
        debug.type_size(own)
    }

    pub(crate) fn enumerators(&self, ty: TypeRef) -> Option<Enumerators> {
        let (_, debug, own) = self.of(ty)?;
        debug.enumerators(own)
    }

    pub(crate) fn type_name(&self, ty: TypeRef) -> String {
        let found = self.of(ty);
        found.map_or_else(String::new, |(_, debug, own)| debug.type_name(own))
    }

    pub(crate) fn type_name_as(&self, ty: TypeRef, spelling: TypeSpelling) -> String {
        let found = self.of(ty);
        found.map_or_else(String::new, |(_, debug, own)| {
            debug.type_name_as(own, spelling)
        })
    }

    pub(crate) fn compiland_spelling(&self, compiland: u32) -> TypeSpelling {
        let member = self.members.get(compiland as usize);
        member.map_or(TypeSpelling::Cpp, |m| m.debug.compiland_spelling(0))
    }

    pub(crate) fn type_spelling(&self, ty: TypeRef) -> TypeSpelling {
        let found = self.of(ty);
        found.map_or(TypeSpelling::Cpp, |(_, debug, own)| {
            debug.type_spelling(own)
        })
    }

    pub(crate) fn layout(&self, ty: TypeRef) -> Option<Layout> {
        let (i, debug, own) = self.of(ty)?;
        Some(wrapped_layout(i, debug.layout(own)?))
    }

    /// One of each key: the first object's that is complete, if any's is.
    pub(crate) fn layouts(&self) -> Result<Vec<Layout>> {
        let all = self.each(|_, m| m.debug.layouts())?;
        let mut known: HashMap<String, usize> = HashMap::default();
        let mut out: Vec<Layout> = Vec::new();
        for (i, own) in all.into_iter().enumerate() {
            for l in own {
                match known.get(&l.key) {
                    Some(&at) if out[at].incomplete && !l.incomplete => {
                        out[at] = wrapped_layout(i, l);
                    }
                    Some(_) => {}
                    None => {
                        known.insert(l.key.clone(), out.len());
                        out.push(wrapped_layout(i, l));
                    }
                }
            }
        }
        Ok(out)
    }

    pub(crate) fn type_definition(&self, ty: TypeRef) -> Option<(String, u32)> {
        let (_, debug, own) = self.of(ty)?;
        debug.type_definition(own)
    }

    pub(crate) fn register_name(&self, arch: turbonop_core::Arch, n: u16) -> Option<String> {
        self.members.get(self.typed)?.debug.register_name(arch, n)
    }
}

/// `layout`, of a type of object `member`, in the library.
fn wrapped_layout(member: usize, mut layout: Layout) -> Layout {
    let part = |p: &mut Part| p.ty = wrapped(member, p.ty);
    layout.ty = wrapped(member, layout.ty);
    layout.parts.iter_mut().for_each(part);
    for v in &mut layout.variant_parts {
        v.discriminant.iter_mut().for_each(part);
        for variant in &mut v.variants {
            variant.parts.iter_mut().for_each(part);
        }
    }
    layout
}

/// Finds frames in a library: each object's locator, made when an address
/// in it is first asked for.
pub(crate) struct LibraryLocator<'a, 'data> {
    library: &'a StaticLibraryInfo<'data>,
    locators: HashMap<usize, Locator<'a, 'data>>,
}

impl<'a, 'data> LibraryLocator<'a, 'data> {
    pub(crate) fn new(library: &'a StaticLibraryInfo<'data>) -> Self {
        Self {
            library,
            locators: HashMap::default(),
        }
    }

    pub(crate) fn frames(&mut self, address: u64) -> Vec<Frame> {
        let Some((i, own)) = self.library.at(address) else {
            return Vec::new();
        };
        let m = &self.library.members[i];
        let locator = self
            .locators
            .entry(i)
            .or_insert_with(|| Locator::new(&m.debug));
        let mut frames = locator.frames(own);
        for f in &mut frames {
            f.start = f.start.map(|s| m.moved(s));
        }
        frames
    }
}
