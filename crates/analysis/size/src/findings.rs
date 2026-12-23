//! Findings: patterns in a binary that waste space, with what they cost.
//!
//! - **Duplicate data**: a file-scope `static` (or non-`extern` `const`)
//!   variable defined in a header gets one copy per compiland that
//!   includes it. Copies with the same name, size, and bytes at different
//!   addresses are duplicates; all but one are wasted (SizeBench's
//!   "Duplicate Data", and its numbers).
//! - **Template families**: instantiations of one template (functions and
//!   data whose names differ only in template arguments), with their
//!   count, total size, and how alike their code is: where template bloat
//!   is.
//! - **Wasteful virtuals**: virtual functions no derived class overrides,
//!   and pure ones exactly one implements (SizeBench's "Wasteful
//!   Virtuals", and its numbers): each costs a vtable slot in its class
//!   and every class derived from it.

use std::collections::BTreeMap;
use turbonop_hash::Map as HashMap;

use turbonop_image::{AnyImage, ImageView};

use crate::Size;
use crate::symbols::{Symbol, SymbolKind};

/// One duplicated variable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateData {
    pub name: String,
    /// One copy's size.
    pub size: Size,
    /// Each copy: its address and compiland.
    pub copies: Vec<(u64, u32)>,
}

impl DuplicateData {
    /// The bytes all copies but one take.
    pub fn wasted(&self) -> Size {
        let extra = self.copies.len().saturating_sub(1) as u64;
        Size::new(self.size.file * extra, self.size.vm * extra)
    }
}

/// The duplicated variables of an image, most wasteful first: copies of
/// one file-scope variable, by name, size, and bytes, in several
/// compilands, and constant (by its type, as the debug information gives
/// it: a variable that isn't `const` is each compiland's own state, which
/// one definition would share). Where the debug information records
/// definitions (DWARF), copies are of one definition (declared at one line
/// of one file: a header's): variables that are only alike (a `static int
/// count` in each of several files) are each its own.
pub fn duplicate_data(
    image: &AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    symbols: &[Symbol],
) -> Vec<DuplicateData> {
    // Candidates by (name, size).
    let mut groups: BTreeMap<(&str, u64, u64), Vec<&Symbol>> = BTreeMap::new();
    for s in symbols {
        if s.kind == SymbolKind::Data
            && s.file_static
            && !s.folded
            && s.compiland.is_some()
            && (s.size.file > 0 || s.size.vm > 0)
        {
            groups
                .entry((s.name.as_str(), s.size.file, s.size.vm))
                .or_default()
                .push(s);
        }
    }
    groups.retain(|_, members| members.len() > 1);
    let wanted: turbonop_hash::Set<(u64, u32)> = groups
        .values()
        .flatten()
        .map(|s| (s.addr, s.compiland.expect("filtered")))
        .collect();
    // (Of every debug information's: whether each is constant; DWARF's,
    // where each is declared.)
    let definitions =
        (!wanted.is_empty()).then(|| debug.variable_definitions(&wanted).unwrap_or_default());
    let bytes = |s: &Symbol| image.bytes_at(s.addr, s.size.file);
    // (A PDB's types don't always say `const`, a `static const`'s say
    // only its type's: one in a section that isn't writable is constant
    // too.)
    let writable: Vec<(u64, u64)> = image
        .sections()
        .iter()
        .filter(|s| s.flags.contains(turbonop_image::SectionFlags::WRITE))
        .filter_map(|s| Some((s.address, s.end()?)))
        .collect();
    let read_only = |s: &Symbol| !writable.iter().any(|&(a, e)| s.addr >= a && s.addr < e);
    let pdb = debug.pdb().is_some();
    let mut out = Vec::new();
    for ((name, file, vm), members) in groups {
        // Copies agree byte for byte (some same-named variables, such as
        // MIDL's `__midl_frag<n>`, differ), and are of one definition.
        type Cluster<'a> = (Option<&'a [u8]>, Option<&'a (String, u32)>, DuplicateData);
        let mut clusters: Vec<Cluster<'_>> = Vec::new();
        for s in members {
            let b = bytes(s);
            let compiland = s.compiland.expect("filtered");
            let declared = match &definitions {
                Some(defs) => match defs.get(&(s.addr, compiland)) {
                    Some(d) if d.constant || (pdb && read_only(s)) => d.declared.as_ref(),
                    None if pdb && read_only(s) => None,
                    _ => continue,
                },
                None => None,
            };
            match clusters.iter_mut().find(|(cb, cd, d)| {
                *cb == b && *cd == declared && d.copies.iter().all(|c| c.0 != s.addr)
            }) {
                Some((_, _, d)) => {
                    if d.copies.iter().all(|c| c.1 != compiland) {
                        d.copies.push((s.addr, compiland));
                    }
                }
                None => clusters.push((
                    b,
                    declared,
                    DuplicateData {
                        name: name.to_string(),
                        size: Size::new(file, vm),
                        copies: vec![(s.addr, compiland)],
                    },
                )),
            }
        }
        out.extend(
            clusters
                .into_iter()
                .map(|(_, _, d)| d)
                .filter(|d| d.copies.len() > 1),
        );
    }
    out.sort_by(|a, b| {
        let (wa, wb) = (a.wasted(), b.wasted());
        wb.file
            .max(wb.vm)
            .cmp(&wa.file.max(wa.vm))
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

/// A class whose virtual functions cost vtable slots for nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WastefulVirtual {
    pub class: String,
    /// What one wasted slot costs: a pointer in the class's vtable and in
    /// each of its derived classes' (SizeBench's measure).
    pub per_slot: u64,
    /// Pure virtual functions exactly one derived class implements: the
    /// function could be that class's.
    pub pure_with_one_override: Vec<String>,
    /// Virtual functions no derived class overrides: they needn't be
    /// virtual.
    pub unoverridden: Vec<String>,
    /// A COM interface, or derived from one (see [`is_com_name`]): its
    /// virtual functions are an ABI others call through, which the
    /// analysis can't see, so its "wasted" slots usually aren't. Reports
    /// leave them out unless asked, as SizeBench does.
    pub com: bool,
}

/// Whether `name` is a class that makes the classes derived from it COM
/// types (SizeBench's heuristic): `IUnknown`, C++/WinRT's `IUnknown` (its
/// ABI type), and C++/WinRT's `producer<>` and `root_implements<>`, which
/// implement COM vtables by hand.
pub fn is_com_name(name: &str) -> bool {
    name == "IUnknown"
        || name == "winrt::impl::abi<winrt::Windows::Foundation::IUnknown,void>::type"
        || name.starts_with("winrt::impl::producer<")
        || name.starts_with("winrt::impl::root_implements<")
}

impl WastefulVirtual {
    pub fn wasted(&self) -> u64 {
        (self.pure_with_one_override.len() + self.unoverridden.len()) as u64 * self.per_slot
    }
}

/// Classes with wasteful virtual functions, most wasteful first, as
/// SizeBench finds them: a virtual function (not a destructor) is the
/// class's that introduces it, and is wasted if it is pure and exactly
/// one derived class (at any depth) overrides it, or not pure and none
/// does.
/// Functions are matched by name, arguments, and qualifiers. `word` is
/// the size of a pointer.
pub fn wasteful_virtuals(
    classes: &[turbonop_debuginfo::Class],
    namer: &mut crate::names::Namer<'_, '_>,
    word: u64,
) -> Vec<WastefulVirtual> {
    use turbonop_debuginfo::MethodKind;
    let index: HashMap<turbonop_debuginfo::TypeRef, usize> =
        classes.iter().enumerate().map(|(i, c)| (c.ty, i)).collect();
    // Every class's descendants (direct or not), each once. (Base lists
    // are untrusted: a walk visits each class once, so cycles end.)
    let mut derived: Vec<Vec<usize>> = vec![Vec::new(); classes.len()];
    let mut seen = vec![usize::MAX; classes.len()];
    for (i, c) in classes.iter().enumerate() {
        let mut stack: Vec<turbonop_debuginfo::TypeRef> = c.bases.clone();
        while let Some(b) = stack.pop() {
            let Some(&j) = index.get(&b) else { continue };
            if j == i || seen[j] == i {
                continue;
            }
            seen[j] = i;
            derived[j].push(i);
            stack.extend(classes[j].bases.iter().copied());
        }
    }
    // Each class's methods: (signature, virtual, pure). Only those of
    // classes in a hierarchy (with a base or a class derived from them)
    // are ever compared; they are named on every core.
    let mut in_hierarchy: Vec<bool> = derived.iter().map(|d| !d.is_empty()).collect();
    for d in derived.iter().flatten() {
        in_hierarchy[*d] = true;
    }
    let numbered: Vec<(usize, &turbonop_debuginfo::Class)> = classes.iter().enumerate().collect();
    let base = &*namer;
    let methods: Vec<Vec<(String, bool, bool)>> = turbonop_par::map_chunks(&numbered, 64, |part| {
        let mut namer = base.fork();
        part.iter()
            .map(|&(i, c)| {
                if !in_hierarchy[i] {
                    return Vec::new();
                }
                c.methods
                    .iter()
                    .map(|m| {
                        let is_static = m.kind == MethodKind::Static;
                        let signature = format!(
                            "{}{}{}",
                            if is_static { "static " } else { "" },
                            m.name,
                            namer.signature_suffix(m.ty)
                        );
                        (
                            signature,
                            m.kind.is_virtual() && !is_static,
                            m.kind.is_pure(),
                        )
                    })
                    .collect()
            })
            .collect()
    });
    // Whether a base of class `i` (at any depth) declares virtual
    // `signature`; each class is visited once.
    let in_base = |i: usize, signature: &str| -> bool {
        let mut visited = turbonop_hash::Set::default();
        let mut stack: Vec<turbonop_debuginfo::TypeRef> = classes[i].bases.clone();
        while let Some(b) = stack.pop() {
            let Some(&j) = index.get(&b) else { continue };
            if !visited.insert(j) {
                continue;
            }
            if methods[j].iter().any(|(s, v, _)| *v && s == signature) {
                return true;
            }
            stack.extend(classes[j].bases.iter().copied());
        }
        false
    };
    // Whether class `i` is a COM type: it or a base (at any depth) has a
    // COM name; each class is visited once.
    let com = |i: usize| -> bool {
        if is_com_name(&classes[i].name) {
            return true;
        }
        let mut visited = turbonop_hash::Set::default();
        let mut stack: Vec<turbonop_debuginfo::TypeRef> = classes[i].bases.clone();
        while let Some(b) = stack.pop() {
            let Some(&j) = index.get(&b) else { continue };
            if !visited.insert(j) {
                continue;
            }
            if is_com_name(&classes[j].name) {
                return true;
            }
            stack.extend(classes[j].bases.iter().copied());
        }
        false
    };
    let mut out = Vec::new();
    for (i, c) in classes.iter().enumerate() {
        if derived[i].is_empty() {
            continue;
        }
        let mut item = WastefulVirtual {
            class: c.name.clone(),
            per_slot: (derived[i].len() as u64 + 1) * word,
            pure_with_one_override: Vec::new(),
            unoverridden: Vec::new(),
            com: false,
        };
        for (signature, is_virtual, is_pure) in &methods[i] {
            if !is_virtual || signature.contains('~') {
                continue;
            }
            if in_base(i, signature) {
                continue;
            }
            let overrides = derived[i]
                .iter()
                .filter(|&&d| {
                    methods[d]
                        .iter()
                        .any(|(s, v, p)| s == signature && !(*p && *v))
                })
                .take(2)
                .count();
            if *is_pure && overrides == 1 {
                item.pure_with_one_override.push(signature.clone());
            } else if !is_pure && overrides == 0 {
                item.unoverridden.push(signature.clone());
            }
        }
        if item.wasted() > 0 {
            item.com = com(i);
            item.pure_with_one_override.sort();
            item.unoverridden.sort();
            out.push(item);
        }
    }
    out.sort_by(|a, b| {
        b.wasted()
            .cmp(&a.wasted())
            .then_with(|| a.class.cmp(&b.class))
    });
    out
}

/// A template's instantiations.
#[derive(Clone, Debug, PartialEq)]
pub struct TemplateFamily {
    /// The name with template arguments elided: `std::vector<>::push_back`.
    pub family: String,
    pub instances: usize,
    pub size: Size,
    /// The largest instance: its name and size.
    pub largest: (String, Size),
    /// How alike the instances' code is, 0 to 1: the share of equal bytes
    /// at equal offsets, averaged over pairs of instances (as SizeBench's
    /// template foldability measures it). Nearly identical instances are
    /// candidates for a type-independent base or helper. `None` without
    /// two functions in one piece to compare.
    pub similarity: Option<f32>,
    /// Its functions (in one piece, with code): their names and sizes,
    /// largest first, to compare two of.
    pub functions: Vec<(String, u64)>,
}

/// The share of bytes of `a` and `b` that are equal at equal offsets, of
/// the longer one's length.
pub fn similarity(a: &[u8], b: &[u8]) -> f32 {
    let longer = a.len().max(b.len());
    if longer == 0 {
        return 1.0;
    }
    let same = a.iter().zip(b).filter(|(x, y)| x == y).count();
    same as f32 / longer as f32
}

/// The most bytes compared for the families' similarities, in all: far more
/// than any image's functions are (each is compared twice), but those of a
/// damaged one can overlap. Families past it have no similarity.
const MOST_COMPARED: u64 = 1 << 32;

/// `name` with every template argument list emptied (`f<int>` becomes
/// `f<>`) and its parameter list removed, if it has template arguments.
pub fn template_family(name: &str) -> Option<String> {
    let name = strip_parameters(name);
    if !name.contains('<') {
        return None;
    }
    let mut out = String::with_capacity(name.len());
    let mut depth = 0usize;
    let mut chars = name.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let operator_before = name[..i].ends_with("operator");
        match c {
            '<' if operator_before => {
                // `operator<`, `operator<<`, `operator<=`, `operator<=>`.
                let operator = less_than_operator(&name[i..]);
                out.push_str(operator);
                for _ in 1..operator.len() {
                    chars.next();
                }
            }
            '>' if operator_before => out.push('>'),
            '-' if depth == 0 && name[i..].starts_with("->") && operator_before => {
                out.push_str("->");
                chars.next();
            }
            '<' => {
                if depth == 0 {
                    out.push('<');
                }
                depth += 1;
            }
            '>' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    out.push('>');
                }
            }
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    (out.len() < name.len()).then_some(out)
}

/// The operator that `text` begins with, one with a `<` first: what
/// follows can be its template arguments (`<<<char>` is `<<` of `char`,
/// and `<<char>` is `<`).
fn less_than_operator(text: &str) -> &'static str {
    let is = |operator: &&&str| text.starts_with(**operator);
    if let Some(operator) = ["<=>", "<=", "<<="].iter().find(is) {
        return operator;
    }
    match text.strip_prefix("<<") {
        Some(after) if after.is_empty() || after.starts_with([' ', '<', ':', '(', '[']) => "<<",
        _ => "<",
    }
}

/// A function name without its parameter list (and the qualifiers after
/// it): `C::f(int) const` becomes `C::f`.
pub fn strip_parameters(name: &str) -> &str {
    let trimmed = name.trim_end();
    let mut end = trimmed.len();
    // Qualifiers after the parameters.
    for q in [" const", " volatile", " &&", " &", " override", " final"] {
        if let Some(t) = trimmed[..end].strip_suffix(q) {
            end = t.len();
        }
    }
    let body = &trimmed[..end];
    if !body.ends_with(')') {
        return name;
    }
    let mut depth = 0i32;
    for (i, c) in body.char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' => {
                depth -= 1;
                if depth == 0 {
                    // `operator()` keeps its name's parentheses.
                    let head = &body[..i];
                    return if head.is_empty() || head.ends_with("operator") {
                        name
                    } else {
                        head
                    };
                }
            }
            _ => {}
        }
    }
    name
}

/// Template families with at least two instances, largest first.
pub fn template_families(image: Option<&AnyImage<'_>>, symbols: &[Symbol]) -> Vec<TemplateFamily> {
    let mut families: HashMap<String, TemplateFamily> = HashMap::default();
    // Each family's functions in one piece: (address, size).
    let mut code: HashMap<String, Vec<(u64, u64)>> = HashMap::default();
    for s in symbols.iter().filter(|s| {
        !s.folded
            && matches!(
                s.kind,
                SymbolKind::Function
                    | SymbolKind::PrimaryBlock
                    | SymbolKind::SeparatedBlock
                    | SymbolKind::Data
            )
    }) {
        let name = s.name.strip_prefix("Block of code in ").unwrap_or(&s.name);
        let Some(family) = template_family(name) else {
            continue;
        };
        let one_piece = s.kind == SymbolKind::Function && s.size.file > 0;
        if one_piece {
            code.entry(family.clone())
                .or_default()
                .push((s.addr, s.size.file));
        }
        let f = families
            .entry(family.clone())
            .or_insert_with(|| TemplateFamily {
                family,
                instances: 0,
                size: Size::default(),
                largest: (String::new(), Size::default()),
                similarity: None,
                functions: Vec::new(),
            });
        if one_piece {
            f.functions.push((s.name.clone(), s.size.file));
        }
        // Blocks of one function are one instance.
        if s.kind != SymbolKind::SeparatedBlock {
            f.instances += 1;
        }
        f.size += s.size;
        if s.size.file.max(s.size.vm) > f.largest.1.file.max(f.largest.1.vm) {
            f.largest = (s.name.clone(), s.size);
        }
    }
    let mut out: Vec<TemplateFamily> = families.into_values().filter(|f| f.instances > 1).collect();
    for f in &mut out {
        f.functions
            .sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    }
    if let Some(image) = image {
        let mut compared = 0u64;
        for f in &mut out {
            let Some(list) = code.get(&f.family) else {
                continue;
            };
            compared = list
                .iter()
                .fold(compared, |n, l| n.saturating_add(l.1.saturating_mul(2)));
            if compared > MOST_COMPARED {
                break;
            }
            let pairs: Vec<f32> = list
                .windows(2)
                .filter_map(|w| {
                    let a = image.bytes_at(w[0].0, w[0].1)?;
                    let b = image.bytes_at(w[1].0, w[1].1)?;
                    Some(similarity(a, b))
                })
                .collect();
            if !pairs.is_empty() {
                f.similarity = Some(pairs.iter().sum::<f32>() / pairs.len() as f32);
            }
        }
    }
    out.sort_by(|a, b| {
        b.size
            .file
            .max(b.size.vm)
            .cmp(&a.size.file.max(a.size.vm))
            .then_with(|| a.family.cmp(&b.family))
    });
    out
}

/// Every finding of an image.
pub struct Findings {
    pub duplicates: Vec<DuplicateData>,
    pub families: Vec<TemplateFamily>,
    pub virtuals: Vec<WastefulVirtual>,
}

/// The findings of `image`, with its debug information and symbols.
pub fn find(
    image: &AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    symbols: &[Symbol],
) -> Findings {
    let word = u64::from(image.arch().pointer_size().unwrap_or(8));
    // (Three analyses, independent: at once.)
    let virtuals = || match debug.classes() {
        Ok(classes) => {
            let mut namer = crate::names::Namer::new(debug);
            wasteful_virtuals(&classes, &mut namer, word)
        }
        Err(_) => Vec::new(),
    };
    let ((duplicates, families), virtuals) = turbonop_par::join(
        || {
            turbonop_par::join(
                || duplicate_data(image, debug, symbols),
                || template_families(Some(image), symbols),
            )
        },
        virtuals,
    );
    Findings {
        duplicates,
        families,
        virtuals,
    }
}

/// One item of a finding in two builds: its name, and its bytes (wasted, or
/// for template families, taken) and count (copies, instances) in each,
/// absent where it isn't.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub name: String,
    pub base: Option<(u64, usize)>,
    pub new: Option<(u64, usize)>,
}

impl Change {
    /// The change in bytes.
    pub fn delta(&self) -> i128 {
        i128::from(self.new.map_or(0, |n| n.0)) - i128::from(self.base.map_or(0, |b| b.0))
    }
}

/// One kind of finding in two builds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compared {
    /// Its bytes in the base.
    pub base: u64,
    /// Its bytes in the new build.
    pub new: u64,
    /// The items that changed, largest change first.
    pub changes: Vec<Change>,
}

impl Compared {
    /// One kind's items (name, bytes, and count) in both.
    fn of(base: Vec<(String, u64, usize)>, new: Vec<(String, u64, usize)>) -> Self {
        let total = |items: &[(String, u64, usize)]| items.iter().map(|i| i.1).sum();
        Compared {
            base: total(&base),
            new: total(&new),
            changes: changes(base, new),
        }
    }
}

/// The findings of two builds compared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comparison {
    /// The file bytes duplicated variables waste.
    pub duplicates: Compared,
    /// Template families' file bytes.
    pub families: Compared,
    /// The bytes wasteful virtual functions' slots take.
    pub virtuals: Compared,
}

/// The items of one finding that changed, by name: largest change first.
fn changes(base: Vec<(String, u64, usize)>, new: Vec<(String, u64, usize)>) -> Vec<Change> {
    let mut map: std::collections::BTreeMap<String, Change> = std::collections::BTreeMap::new();
    for (name, bytes, count) in base {
        map.entry(name.clone())
            .or_insert(Change {
                name,
                base: None,
                new: None,
            })
            .base = Some((bytes, count));
    }
    for (name, bytes, count) in new {
        map.entry(name.clone())
            .or_insert(Change {
                name,
                base: None,
                new: None,
            })
            .new = Some((bytes, count));
    }
    let mut out: Vec<Change> = map.into_values().filter(|c| c.base != c.new).collect();
    out.sort_by(|a, b| {
        b.delta()
            .abs()
            .cmp(&a.delta().abs())
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

/// The findings of an image compared with a base build's. COM classes'
/// wasteful virtuals are left out unless `com`.
pub fn compare(new: &Findings, base: &Findings, com: bool) -> Comparison {
    let dups = |f: &Findings| -> Vec<(String, u64, usize)> {
        f.duplicates
            .iter()
            .map(|d| (d.name.clone(), d.wasted().file, d.copies.len()))
            .collect()
    };
    let families = |f: &Findings| -> Vec<(String, u64, usize)> {
        f.families
            .iter()
            .map(|t| (t.family.clone(), t.size.file, t.instances))
            .collect()
    };
    let virtuals = |f: &Findings| -> Vec<(String, u64, usize)> {
        f.virtuals
            .iter()
            .filter(|v| com || !v.com)
            .map(|v| {
                (
                    v.class.clone(),
                    v.wasted(),
                    v.pure_with_one_override.len() + v.unoverridden.len(),
                )
            })
            .collect()
    };
    Comparison {
        duplicates: Compared::of(dups(base), dups(new)),
        families: Compared::of(families(base), families(new)),
        virtuals: Compared::of(virtuals(base), virtuals(new)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters() {
        assert_eq!(strip_parameters("C::f(int, char*) const"), "C::f");
        assert_eq!(strip_parameters("f(void (*)(int))"), "f");
        assert_eq!(strip_parameters("C::operator()(int)"), "C::operator()");
        assert_eq!(strip_parameters("operator()"), "operator()");
        assert_eq!(strip_parameters("f<void(int)>(int)"), "f<void(int)>");
        assert_eq!(strip_parameters("data"), "data");
        assert_eq!(strip_parameters("x (in f())"), "x ");
        assert_eq!(strip_parameters("f() &&"), "f");
    }

    #[test]
    fn families() {
        assert_eq!(
            template_family("std::vector<int,std::allocator<int> >::push_back(const int&)")
                .as_deref(),
            Some("std::vector<>::push_back")
        );
        assert_eq!(
            template_family("twice<__int64>(__int64)").as_deref(),
            Some("twice<>")
        );
        assert_eq!(template_family("f(int)"), None);
        assert_eq!(
            template_family("C<int>::operator<(const C<int>&) const").as_deref(),
            Some("C<>::operator<")
        );
        assert_eq!(
            template_family("std::basic_ostream<char>::operator<<(int)").as_deref(),
            Some("std::basic_ostream<>::operator<<")
        );
        // (Their own arguments, too, however little is between.)
        for (name, family) in [
            ("operator<<<char>(int)", "operator<<<>"),
            ("operator<< <char>(int)", "operator<< <>"),
            ("operator<<char>(char)", "operator<<>"),
            ("operator<=><int>(int)", "operator<=><>"),
            ("operator><int>(int)", "operator><>"),
        ] {
            assert_eq!(template_family(name).as_deref(), Some(family), "{name}");
        }
        assert_eq!(
            template_family("S<int>::operator->()").as_deref(),
            Some("S<>::operator->")
        );
        assert_eq!(
            template_family("A<B<C<D> > >::x").as_deref(),
            Some("A<>::x")
        );
        // Unbalanced names don't panic.
        assert_eq!(template_family("a<b").as_deref(), Some("a<"));
        let _ = template_family("a>b<");
    }

    fn sym(
        name: &str,
        kind: SymbolKind,
        size: u64,
        addr: u64,
        compiland: u32,
        file_static: bool,
    ) -> Symbol {
        Symbol {
            addr,
            size: Size::new(size, size),
            kind,
            folded: false,
            name: name.into(),
            compiland: Some(compiland),
            file_static,
        }
    }

    #[test]
    fn template_family_totals() {
        let symbols = [
            sym("v<int>::f()", SymbolKind::Function, 10, 0x1000, 0, false),
            sym("v<char>::f()", SymbolKind::Function, 30, 0x1010, 0, false),
            sym(
                "Block of code in v<long>::f()",
                SymbolKind::PrimaryBlock,
                5,
                0x1040,
                0,
                false,
            ),
            sym(
                "Block of code in v<long>::f()",
                SymbolKind::SeparatedBlock,
                5,
                0x9000,
                0,
                false,
            ),
            sym("w<int>::g()", SymbolKind::Function, 100, 0x2000, 0, false),
            sym("plain()", SymbolKind::Function, 1000, 0x3000, 0, false),
        ];
        let f = template_families(None, &symbols);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].family, "v<>::f");
        assert_eq!(f[0].instances, 3);
        assert_eq!(f[0].size, Size::new(50, 50));
        assert_eq!(f[0].largest.0, "v<char>::f()");
        assert_eq!(f[0].similarity, None);
    }

    #[test]
    fn cyclic_class_hierarchies_end() {
        use turbonop_debuginfo::{Class, TypeRef};
        // A and B each derive from both: a cycle with branching.
        let class = |n: &str, ty: u32, bases: &[u32]| Class {
            name: n.into(),
            recorded: None,
            ty: TypeRef(u64::from(ty)),
            bases: bases.iter().map(|b| TypeRef(u64::from(*b))).collect(),
            methods: vec![turbonop_debuginfo::Method {
                name: "f".into(),
                ty: TypeRef(0),
                kind: turbonop_debuginfo::MethodKind::IntroVirtual,
            }],
        };
        let classes: Vec<Class> = (0..40)
            .map(|i| {
                class(
                    &format!("C{i}"),
                    0x1000 + i,
                    &[0x1000 + (i + 1) % 40, 0x1000 + (i + 2) % 40],
                )
            })
            .collect();
        let pdb = std::fs::read(format!(
            "{}/../../../testdata/sizebench/bin/PEParser.Tests.Dllx64.pdb",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let debug = turbonop_debuginfo::DebugInfo::parse(&pdb).unwrap();
        let mut namer = crate::names::Namer::new(&debug);
        // Every class declares f, which a base (by the cycle) declares
        // too, so nothing is reported; the walks must end.
        assert!(wasteful_virtuals(&classes, &mut namer, 8).is_empty());
    }

    #[test]
    fn com_classes_are_marked() {
        use turbonop_debuginfo::{Class, Method, MethodKind, TypeRef};
        let class = |n: &str, ty: u32, bases: &[u32], methods: &[&str]| Class {
            name: n.into(),
            recorded: None,
            ty: TypeRef(u64::from(ty)),
            bases: bases.iter().map(|b| TypeRef(u64::from(*b))).collect(),
            methods: methods
                .iter()
                .map(|m| Method {
                    name: (*m).into(),
                    ty: TypeRef(0),
                    kind: MethodKind::IntroVirtual,
                })
                .collect(),
        };
        // IWidget derives from IUnknown (and Widget from it); Shape isn't
        // COM; a C++/WinRT producer<> is.
        let classes = vec![
            class("IUnknown", 1, &[], &["QueryInterface"]),
            class("IWidget", 2, &[1], &["Paint"]),
            class("Widget", 3, &[2], &[]),
            class("Shape", 4, &[], &["Area"]),
            class("Square", 5, &[4], &[]),
            class("winrt::impl::producer<A,B>", 6, &[], &["Get"]),
            class("A", 7, &[6], &[]),
        ];
        let pdb = std::fs::read(format!(
            "{}/../../../testdata/sizebench/bin/PEParser.Tests.Dllx64.pdb",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let debug = turbonop_debuginfo::DebugInfo::parse(&pdb).unwrap();
        let mut namer = crate::names::Namer::new(&debug);
        let found = wasteful_virtuals(&classes, &mut namer, 8);
        let com: BTreeMap<&str, bool> = found.iter().map(|w| (w.class.as_str(), w.com)).collect();
        assert_eq!(com.get("IUnknown"), Some(&true));
        assert_eq!(com.get("IWidget"), Some(&true));
        assert_eq!(com.get("Shape"), Some(&false));
        assert_eq!(com.get("winrt::impl::producer<A,B>"), Some(&true));
        assert!(is_com_name(
            "winrt::impl::abi<winrt::Windows::Foundation::IUnknown,void>::type"
        ));
        assert!(is_com_name("winrt::impl::root_implements<D,I>"));
        assert!(!is_com_name("IUnknownish"));
    }

    #[test]
    fn compared_totals_follow_com() {
        let class = |name: &str, functions: usize, com: bool| WastefulVirtual {
            class: name.into(),
            per_slot: 16,
            pure_with_one_override: Vec::new(),
            unoverridden: vec!["f()".into(); functions],
            com,
        };
        let findings = |virtuals: Vec<WastefulVirtual>| Findings {
            duplicates: Vec::new(),
            families: Vec::new(),
            virtuals,
        };
        let base = findings(vec![class("Shape", 1, false), class("IWidget", 2, true)]);
        let new = findings(vec![class("Shape", 3, false), class("IWidget", 7, true)]);
        // Each total, and what the items add up to: the same change.
        let totals = |com: bool| {
            let v = compare(&new, &base, com).virtuals;
            let sum = |of: fn(&Change) -> Option<(u64, usize)>| -> u64 {
                v.changes.iter().filter_map(of).map(|c| c.0).sum()
            };
            assert_eq!((v.base, v.new), (sum(|c| c.base), sum(|c| c.new)));
            (v.base, v.new)
        };
        assert_eq!(totals(false), (16, 48));
        assert_eq!(totals(true), (48, 160));
    }

    #[test]
    fn byte_similarity() {
        assert_eq!(similarity(b"abcd", b"abcd"), 1.0);
        assert_eq!(similarity(b"abcd", b"abxd"), 0.75);
        assert_eq!(similarity(b"ab", b"abcd"), 0.5);
        assert_eq!(similarity(b"", b""), 1.0);
        assert_eq!(similarity(b"", b"a"), 0.0);
    }
}
