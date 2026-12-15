//! What code generation is told of the link: the roots, the imports and the
//! dead ([`lists`]).

use super::Opened;
use crate::index::{FileId, GlobalId, List, Place, SectionId, SymbolId};
use crate::object::{Object, Selection, SymbolKind};
use crate::resolve::{Def, FileKind, LtcgView};
use turbonop_c2::{Handle, Lists, PublicKind};
use turbonop_hash::{Map, Set};

/// `CodeGen6`'s three lists, as link.exe makes them (docs/turbonop-link-c2.md),
/// from one walk of what is reachable before code generation, across the
/// native objects' sections and the IL's definitions (`RgISymRefs`):
///
/// - **The roots:** the IL definitions that a live native section names,
///   or whose COMDAT a live native section has a copy of; and the entry
///   point, the exports and the `/INCLUDE`s.
/// - **The imports:** the IL's references that resolved to an import's
///   thunk (a function imported without `__declspec(dllimport)`).
/// - **The dead:** with `/OPT:REF`, the IL's COMDATs and data (kind 4)
///   that won and that the walk doesn't reach.
///
/// The walk starts from the entry point, the exports and the `/INCLUDE`s,
/// the native sections `/OPT:REF` keeps anyway (not COMDATs; every one
/// without `/OPT:REF`), and the IL's definitions that aren't COMDATs. A
/// live native section leads to what its relocations name and to its
/// associative sections; an IL definition to what it refers to (a weak
/// alias, kind 6, to its default). A handle no object lists leads nowhere,
/// as link.exe's lists show.
pub(super) fn lists(opened: &[Opened], link: &LtcgView<'_>) -> Lists {
    let il = Il::new(opened, link);
    let native = Native::new(&il);
    let mut walk = Walk::new(&il, &native);
    walk.start_named();
    walk.start_native();
    walk.start_il();
    walk.run();
    walk.root_live_references();
    let lists = Lists {
        imports: il.direct_imports(),
        dead: if link.config.gc_sections() {
            il.dead(&walk.live)
        } else {
            Vec::new()
        },
        roots: walk.roots,
    };
    if link.config.time {
        crate::tell(&format!(
            "turbonop-link:   LTCG lists: {} roots, {} imports, {} dead",
            lists.roots.len(),
            lists.imports.len(),
            lists.dead.len()
        ));
    }
    lists
}

/// A public of the IL's: its object (an index into those opened), and its
/// index there.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Public {
    object: usize,
    index: usize,
}

/// A section of a native object: its file, and its index there.
type Section = (FileId, SectionId);

/// The IL of the link: the `/GL` objects' publics, and how to find them.
struct Il<'a> {
    opened: &'a [Opened],
    link: &'a LtcgView<'a>,
    /// Each stand-in's object, by its file.
    by_place: Map<FileId, usize>,
    /// Each name's first definition.
    first_definition: Map<&'a [u8], Public>,
    /// Each object's publics by their handles. (A definition refers to its
    /// own object's publics. Handles are unique within an object only: a
    /// reference's may be another object's too.)
    by_handle: Vec<Map<Handle, usize>>,
    /// Every object's publics by their handles, in the objects' order.
    anywhere: Map<Handle, Vec<Public>>,
}

impl<'a> Il<'a> {
    fn new(opened: &'a [Opened], link: &'a LtcgView<'a>) -> Il<'a> {
        let mut il = Il {
            opened,
            link,
            by_place: Map::default(),
            first_definition: Map::default(),
            by_handle: Vec::with_capacity(opened.len()),
            anywhere: Map::default(),
        };
        for (object, o) in opened.iter().enumerate() {
            il.by_place.insert(o.place, object);
            for &index in &o.definitions {
                il.first_definition
                    .entry(&o.object.publics[index].name)
                    .or_insert(Public { object, index });
            }
            let mut by_handle = Map::default();
            for (index, p) in o.object.publics.iter().enumerate() {
                by_handle.entry(p.handle).or_insert(index);
                let public = Public { object, index };
                il.anywhere.entry(p.handle).or_default().push(public);
            }
            il.by_handle.push(by_handle);
        }
        il
    }

    fn public(&self, p: Public) -> &'a turbonop_c2::Public {
        &self.opened[p.object].object.publics[p.index]
    }

    /// Global `g`'s definition, aliases followed, if it is the IL's.
    fn winner(&self, g: GlobalId) -> Option<Public> {
        let g = crate::resolve::definition(self.link.globals, g);
        let Def::Section { file, section, .. } = self.link.globals[g].def else {
            return None;
        };
        let &object = self.by_place.get(&file)?;
        let definition = section.index().checked_sub(1)?;
        let &index = self.opened[object].definitions.get(definition)?;
        Some(Public { object, index })
    }

    /// The public of `handle`, which a definition of `object` refers to: its
    /// own object's (a definition's references are also other objects'
    /// publics, the back end's symbols being one per name), else the latest
    /// object opened by then that lists it: the back end's handles are
    /// pointers, which an object opened later may reuse.
    fn referred(&self, object: usize, handle: Handle) -> Option<Public> {
        if let Some(&index) = self.by_handle[object].get(&handle) {
            return Some(Public { object, index });
        }
        let all = self.anywhere.get(&handle)?;
        all.iter().rev().find(|p| p.object <= object).copied()
    }

    /// `object`'s definitions named `name`.
    fn definitions(&self, object: usize, name: &[u8]) -> impl Iterator<Item = Public> {
        let o = &self.opened[object];
        o.definitions
            .iter()
            .filter(move |&&index| o.object.publics[index].name == name)
            .map(move |&index| Public { object, index })
    }

    /// The imports called directly.
    fn direct_imports(&self) -> Vec<Handle> {
        let link = self.link;
        let is_thunk = |name: &[u8]| {
            link.names.get(name).is_some_and(|g| {
                let g = crate::resolve::definition(link.globals, g);
                matches!(link.globals[g].def, Def::ImportThunk(_))
            })
        };
        self.opened
            .iter()
            .flat_map(|o| &o.object.publics)
            .filter(|p| p.kind == PublicKind::Reference && is_thunk(&p.name))
            .map(|p| p.handle)
            .collect()
    }

    /// The dead: the COMDATs and data that aren't reached (not in `live`),
    /// each name's first copy (the copy that won, if the IL's won; else the
    /// IL's first, as link.exe lists the IL's copy of a COMDAT a native
    /// object won when nothing reaches it).
    fn dead(&self, live: &Set<Public>) -> Vec<Handle> {
        let mut dead = Vec::new();
        for (object, o) in self.opened.iter().enumerate() {
            for &index in &o.definitions {
                let public = Public { object, index };
                let p = self.public(public);
                let global = self.link.names.get(&p.name);
                let ours = match global.and_then(|g| self.winner(g)) {
                    Some(w) => w == public,
                    None => self.first_definition.get(&p.name[..]) == Some(&public),
                };
                if p.kind != PublicKind::Static
                    && (p.comdat.is_some() || p.kind == PublicKind::Data)
                    && !live.contains(&public)
                    && ours
                {
                    dead.push(p.handle);
                }
            }
        }
        dead
    }
}

/// A native object of the link.
#[derive(Clone, Copy)]
struct NativeObject<'a> {
    file: FileId,
    object: &'a Object,
    /// Each symbol's global, if it has one.
    globals: &'a List<SymbolId, Option<GlobalId>>,
    /// Whether the link keeps each section (not another object's copy).
    kept: &'a List<SectionId, bool>,
}

impl NativeObject<'_> {
    fn is_kept(&self, section: SectionId) -> bool {
        self.kept.get(section).copied().unwrap_or(true)
    }

    /// Symbol `k`'s global.
    fn global(&self, k: SymbolId) -> Option<GlobalId> {
        self.globals.get(k).copied().flatten()
    }

    /// Symbol `k`'s section, if the symbol is the object's own.
    fn local_section(&self, k: SymbolId) -> Option<SectionId> {
        match self.object.symbols.get(k)?.kind {
            SymbolKind::Local { section, .. } => Some(section),
            _ => None,
        }
    }
}

/// The native objects' sections.
#[derive(Default)]
struct Native {
    /// Each one's associative sections.
    children: Map<Section, Vec<SectionId>>,
    /// The globals each defines (those that won).
    defines: Map<Section, Vec<GlobalId>>,
    /// The globals each file has a copy of that lost.
    lost: Map<FileId, Vec<GlobalId>>,
}

/// File `f`, if it is a native object (not a `/GL` object's stand-in, nor
/// an import library's own piece).
fn native_object<'a>(il: &Il<'a>, f: FileId) -> Option<NativeObject<'a>> {
    let file = il.link.files.get(f)?;
    if il.by_place.contains_key(&f) || file.idata.is_some() {
        return None;
    }
    match &file.kind {
        FileKind::Object {
            object,
            globals,
            kept,
        } => Some(NativeObject {
            file: f,
            object,
            globals,
            kept,
        }),
        FileKind::Import { .. } => None,
    }
}

/// The native objects, in the files' order.
fn native_objects<'a>(il: &Il<'a>) -> impl Iterator<Item = NativeObject<'a>> {
    il.link
        .files
        .places()
        .filter_map(move |f| native_object(il, f))
}

impl Native {
    fn new(il: &Il<'_>) -> Native {
        let mut native = Native::default();
        for o in native_objects(il) {
            for (s, section) in o.object.sections.enumerate() {
                if let Some(Selection::Associative(parent)) = section.comdat {
                    native.children.entry((o.file, parent)).or_default().push(s);
                }
            }
            for (k, symbol) in o.object.symbols.enumerate() {
                if let SymbolKind::Defined { section, .. } = symbol.kind
                    && let Some(g) = o.global(k)
                {
                    let copies = if o.is_kept(section) {
                        native.defines.entry((o.file, section)).or_default()
                    } else {
                        native.lost.entry(o.file).or_default()
                    };
                    copies.push(g);
                }
            }
        }
        native
    }
}

/// A step of the walk.
enum Item {
    /// An IL definition.
    Il(Public),
    /// A native object's section.
    Native(Section),
}

/// The walk of what is reachable.
struct Walk<'a> {
    il: &'a Il<'a>,
    native: &'a Native,
    /// The roots' handles, as they were found.
    roots: Vec<Handle>,
    /// The roots.
    rooted: Set<Public>,
    /// The IL reached.
    live: Set<Public>,
    /// The native sections reached.
    live_sections: Set<Section>,
    /// The files any of whose sections is reached.
    live_files: Set<FileId>,
    /// What is yet to be walked.
    work: Vec<Item>,
}

impl<'a> Walk<'a> {
    fn new(il: &'a Il<'a>, native: &'a Native) -> Walk<'a> {
        Walk {
            il,
            native,
            roots: Vec::new(),
            rooted: Set::default(),
            live: Set::default(),
            live_sections: Set::default(),
            live_files: Set::default(),
            work: Vec::new(),
        }
    }

    /// Makes `p` a root.
    fn root(&mut self, p: Public) {
        if self.rooted.insert(p) {
            self.roots.push(self.il.public(p).handle);
        }
    }

    /// Starts from the entry point, the exports, the `/INCLUDE`s.
    fn start_named(&mut self) {
        let link = self.il.link;
        let exports = link.config.exports.iter().map(crate::exports::target);
        let includes = link.config.includes.iter().map(String::as_str);
        let named = exports
            .chain(includes)
            .filter_map(|n| link.names.get(n.as_bytes()));
        for g in link.entry.into_iter().chain(named) {
            self.reach(g, true);
        }
    }

    /// Starts from the native sections kept anyway.
    fn start_native(&mut self) {
        let gc = self.il.link.config.gc_sections();
        for o in native_objects(self.il) {
            for (s, section) in o.object.sections.enumerate() {
                if o.is_kept(s) && section.is_image(o.object) && (!gc || section.comdat.is_none()) {
                    self.work.push(Item::Native((o.file, s)));
                }
            }
        }
    }

    /// Starts from the IL's statics, its definitions that aren't COMDATs
    /// (kind 4, data, the back end leaves out as it does a COMDAT: link.exe
    /// lists it with them), and its weak aliases' defaults (`??_E`'s
    /// `??_G`): the object refers to it, as a weak external's record does
    /// [obs: link.exe's dead list for llvm-min-tblgen, 3,655 names,
    /// matched].
    fn start_il(&mut self) {
        let il = self.il;
        for (object, o) in il.opened.iter().enumerate() {
            for (index, p) in o.object.publics.iter().enumerate() {
                if p.kind == PublicKind::Static
                    || (p.kind == PublicKind::Definition && p.comdat.is_none())
                {
                    self.work.push(Item::Il(Public { object, index }));
                }
                if p.kind == PublicKind::WeakAlias
                    && let Some(default) = p.default.as_deref()
                {
                    let first = il.first_definition.get(default).copied();
                    let all = il.definitions(object, default).chain(first);
                    self.work.extend(all.map(Item::Il));
                }
            }
        }
    }

    /// Walks from what it started from to the end.
    fn run(&mut self) {
        while let Some(item) = self.work.pop() {
            match item {
                Item::Native(section) if self.live_sections.insert(section) => {
                    self.walk_native(section);
                }
                Item::Il(p) if self.live.insert(p) => self.walk_il(p),
                _ => {}
            }
        }
    }

    /// What global `g` leads to (aliases followed): an IL definition (a
    /// root, if `from_native`), or a native section.
    fn reach(&mut self, g: GlobalId, from_native: bool) {
        /// The longest chain of aliases followed, so that a cycle ends.
        const LONGEST_ALIAS_CHAIN: usize = 64;
        let il = self.il;
        let mut t = g;
        for _ in 0..LONGEST_ALIAS_CHAIN {
            let global = &il.link.globals[t];
            // (A weak external not yet defined: its default.)
            if global.def == Def::Undefined
                && let Some((f, k, _)) = global.weak
                && let Some(FileKind::Object { globals, .. }) =
                    il.link.files.get(f).map(|f| &f.kind)
            {
                match globals.get(k) {
                    Some(&Some(n)) if n != t => {
                        t = n;
                        continue;
                    }
                    _ => {
                        if let Some(o) = native_object(il, f)
                            && let Some(section) = o.local_section(k)
                        {
                            self.work.push(Item::Native((f, section)));
                        }
                        return;
                    }
                }
            }
            match global.def {
                Def::Alias(n) | Def::LocalImport(n) => t = n,
                Def::Section { file, section, .. } => {
                    if let Some(p) = il.winner(t) {
                        if from_native {
                            self.root(p);
                        }
                        self.work.push(Item::Il(p));
                    } else if native_object(il, file).is_some() {
                        self.work.push(Item::Native((file, section)));
                    }
                    return;
                }
                _ => return,
            }
        }
    }

    /// Roots the IL's copy of global `g`, if it has one.
    fn root_copy(&mut self, g: GlobalId) {
        let name = self.il.link.globals[g].name;
        if let Some(&p) = self.il.first_definition.get(name) {
            self.root(p);
            self.work.push(Item::Il(p));
        }
    }

    /// What a live native section leads to.
    fn walk_native(&mut self, (f, s): Section) {
        fn all<K: std::hash::Hash + Eq, T>(m: &Map<K, Vec<T>>, k: K) -> &[T] {
            m.get(&k).map_or(&[], Vec::as_slice)
        }
        let native = self.native;
        // A file's copies that lost to the IL's: the IL's are rooted once
        // the file is in the image (as link.exe roots the IL's vtables and
        // RTTI that a native member also has).
        if self.live_files.insert(f) {
            for &g in all(&native.lost, f) {
                self.root_copy(g);
            }
        }
        let Some(o) = native_object(self.il, f) else {
            return;
        };
        let Some(section) = o.object.sections.get(s) else {
            return;
        };
        for &child in all(&native.children, (f, s)) {
            self.work.push(Item::Native((f, child)));
        }
        for relocation in section.relocations(o.object) {
            let k = SymbolId::of(relocation);
            if let Some(g) = o.global(k) {
                self.reach(g, true);
            } else if let Some(section) = o.local_section(k) {
                self.work.push(Item::Native((f, section)));
            }
        }
        // A copy of a COMDAT the IL has too: the IL's is rooted (as link.exe
        // roots it, whichever copy won).
        for &g in all(&native.defines, (f, s)) {
            self.root_copy(g);
        }
    }

    /// What a live IL definition leads to.
    fn walk_il(&mut self, p: Public) {
        let il = self.il;
        // (Handle 0 refers to nothing: an empty field, as a throw's
        // information has.)
        for &handle in il
            .public(p)
            .references
            .iter()
            .filter(|&&h| h != Handle::NONE)
        {
            let Some(r) = il.referred(p.object, handle) else {
                continue;
            };
            let referred = il.public(r);
            match referred.kind {
                // A reference: what it resolved to.
                PublicKind::Reference => self.reach_name(&referred.name),
                // A definition, and (a copy that lost) the copy that won.
                PublicKind::Definition | PublicKind::Data => {
                    self.work.push(Item::Il(r));
                    self.reach_name(&referred.name);
                }
                PublicKind::Static => self.work.push(Item::Il(r)),
                // A weak alias: its default, this object's or the copy that
                // won.
                PublicKind::WeakAlias => {
                    let default = referred.default.as_deref();
                    if let Some(default) = default {
                        let own = il.definitions(r.object, default);
                        self.work.extend(own.map(Item::Il));
                    }
                    self.reach_name(&referred.name);
                    if let Some(default) = default {
                        self.reach_name(default);
                    }
                }
                // (Another kind: what it leads to isn't known.)
                _ => {}
            }
        }
    }

    /// What the global `name` leads to, from the IL.
    fn reach_name(&mut self, name: &[u8]) {
        if let Some(g) = self.il.link.names.get(name) {
            self.reach(g, false);
        }
    }

    /// Also roots: the live IL definitions that a native section refers to,
    /// live or not (as link.exe roots `SplitString`, which only a function
    /// nothing calls refers to, and the IL itself reaches; but not one the IL
    /// doesn't reach).
    fn root_live_references(&mut self) {
        let il = self.il;
        for o in native_objects(il) {
            for (s, section) in o.object.sections.enumerate() {
                if !o.is_kept(s) || !section.is_image(o.object) {
                    continue;
                }
                for relocation in section.relocations(o.object) {
                    if let Some(g) = o.global(SymbolId::of(relocation))
                        && let Some(p) = il.winner(g)
                        && self.live.contains(&p)
                    {
                        self.root(p);
                    }
                }
            }
        }
    }
}
