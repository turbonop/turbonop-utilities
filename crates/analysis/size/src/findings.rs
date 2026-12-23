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
    let virtuals = match debug.classes() {
        Ok(classes) => {
            let mut namer = crate::names::Namer::new(debug);
            wasteful_virtuals(&classes, &mut namer, word)
        }
        Err(_) => Vec::new(),
    };
    Findings {
        duplicates: duplicate_data(image, debug, symbols),
        families: template_families(Some(image), symbols),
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

/// The findings of an image compared with a base build's: for each
/// finding, its total in each, and the items that changed (wasted bytes of
/// duplicated variables and of virtual function slots; template families'
/// bytes), largest change first, at most `limit` (0: all) each. As text
/// and as JSON. COM classes' wasteful virtuals are left out unless `com`.
pub fn compare(new: &Findings, base: &Findings, limit: usize, com: bool) -> (String, String) {
    use std::fmt::Write as _;
    let limit = if limit == 0 { usize::MAX } else { limit };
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
    let sections: [(&str, &str, &str, Vec<Change>); 3] = [
        (
            "duplicate_data",
            "Duplicate data (wasted file bytes)",
            "copies",
            changes(dups(base), dups(new)),
        ),
        (
            "template_families",
            "Template families (bytes)",
            "instances",
            changes(families(base), families(new)),
        ),
        (
            "wasteful_virtuals",
            "Wasteful virtuals (wasted bytes)",
            "functions",
            changes(virtuals(base), virtuals(new)),
        ),
    ];
    let totals = |f: &Findings| -> [u64; 3] {
        [
            f.duplicates.iter().map(|d| d.wasted().file).sum(),
            f.families.iter().map(|t| t.size.file).sum(),
            // (As the items are: COM classes' only if asked for.)
            virtuals(f).iter().map(|v| v.1).sum(),
        ]
    };
    let (tb, tn) = (totals(base), totals(new));
    let mut text = String::new();
    let mut json = serde_json::Map::new();
    for (i, (key, title, unit, list)) in sections.iter().enumerate() {
        let delta = i128::from(tn[i]) - i128::from(tb[i]);
        let _ = writeln!(
            text,
            "{title}: {} -> {} ({delta:+}), {} changed",
            tb[i],
            tn[i],
            list.len()
        );
        for c in list.iter().take(limit) {
            let count =
                |v: Option<(u64, usize)>| v.map_or_else(|| "none".to_string(), |v| v.1.to_string());
            let _ = writeln!(
                text,
                "  {:>+10}  {} ({} -> {} {unit})",
                c.delta(),
                c.name,
                count(c.base),
                count(c.new)
            );
        }
        left_out(&mut text, list.len(), limit);
        json.insert(
            (*key).to_string(),
            serde_json::json!({
                "base": tb[i],
                "new": tn[i],
                "changed": list.len(),
                "changes": list.iter().take(limit).map(|c| serde_json::json!({
                    "name": c.name,
                    "base": c.base.map(|b| b.0),
                    "new": c.new.map(|n| n.0),
                    "baseCount": c.base.map(|b| b.1),
                    "newCount": c.new.map(|n| n.1),
                })).collect::<Vec<_>>(),
            }),
        );
    }
    let mut j = serde_json::to_string_pretty(&serde_json::Value::Object(json)).unwrap_or_default();
    j.push('\n');
    (text, j)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_comparison_says_what_it_leaves_out() {
        let duplicate = |i: usize| DuplicateData {
            name: format!("table{i}"),
            size: Size { file: 8, vm: 8 },
            copies: vec![(0, 0), (8, 1)],
        };
        let new = Findings {
            duplicates: (0..10).map(duplicate).collect(),
            families: Vec::new(),
            virtuals: Vec::new(),
        };
        let base = Findings {
            duplicates: Vec::new(),
            families: Vec::new(),
            virtuals: Vec::new(),
        };
        let compared = |limit: usize| {
            let (text, json) = compare(&new, &base, limit, false);
            let json: serde_json::Value = serde_json::from_str(&json).unwrap();
            let j = &json["duplicate_data"];
            assert_eq!(j["changed"], 10);
            (text, j["changes"].as_array().unwrap().len())
        };
        let (text, listed) = compared(3);
        assert!(text.contains("  (7 more; --limit 0 lists all)\n"), "{text}");
        assert_eq!(listed, 3);
        let (text, listed) = compared(0);
        assert!(!text.contains("more"), "{text}");
        assert_eq!(listed, 10);
    }

    #[test]
    fn ellipses() {
        assert_eq!(ellipsize("short", 10), "short");
        assert_eq!(ellipsize("abcdefghij", 4), "abcd...");
        assert_eq!(ellipsize("ééééé", 2), "éé...");
    }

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
        // Each total, and what the listed items add up to: the same change.
        let totals = |com: bool| {
            let (text, json) = compare(&new, &base, 0, com);
            let json: serde_json::Value = serde_json::from_str(&json).unwrap();
            let v = &json["wasteful_virtuals"];
            let sum = |key: &str| -> u64 {
                let changes = v["changes"].as_array().unwrap();
                changes.iter().map(|c| c[key].as_u64().unwrap()).sum()
            };
            let (base, new) = (v["base"].as_u64().unwrap(), v["new"].as_u64().unwrap());
            assert_eq!((base, new), (sum("base"), sum("new")));
            assert!(text.contains(&format!(
                "Wasteful virtuals (wasted bytes): {base} -> {new} (+{})",
                new - base
            )));
            (base, new)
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

/// Says how many of `count` items a list cut to `limit` leaves out, if any.
fn left_out(text: &mut String, count: usize, limit: usize) {
    use std::fmt::Write as _;
    if count > limit {
        let _ = writeln!(text, "  ({} more; --limit 0 lists all)", count - limit);
    }
}

/// What [`report`] lists, and how much of it.
#[derive(Clone, Copy, Debug)]
pub struct ReportOptions {
    /// Items per finding (0: all).
    pub limit: usize,
    /// Wasteful virtuals of COM classes too (see [`WastefulVirtual::com`]);
    /// the JSON marks each class's.
    pub com: bool,
}

/// The findings as JSON: each kind's count, totals, and first items.
#[derive(serde::Serialize)]
struct Json<'a> {
    duplicate_data: Section<DupTotals, DupJson<'a>>,
    template_families: Section<SizeTotal, FamilyJson<'a>>,
    wasteful_virtuals: Section<WastedTotal, VirtualJson<'a>>,
}

#[derive(serde::Serialize)]
struct Section<T, I> {
    count: usize,
    #[serde(flatten)]
    totals: T,
    items: Vec<I>,
}

#[derive(serde::Serialize)]
struct DupTotals {
    wasted_file: u64,
    wasted_vm: u64,
}

#[derive(serde::Serialize)]
struct SizeTotal {
    size: u64,
}

#[derive(serde::Serialize)]
struct WastedTotal {
    wasted: u64,
    /// The COM classes' (counted in `wasted`, and listed, only with `-com`).
    com_count: usize,
    com_wasted: u64,
}

#[derive(serde::Serialize)]
struct DupJson<'a> {
    name: &'a str,
    file_size: u64,
    vm_size: u64,
    copies: usize,
    wasted_file: u64,
    wasted_vm: u64,
    compilands: Vec<CopyJson>,
}

#[derive(serde::Serialize)]
struct CopyJson {
    rva: String,
    compiland: String,
}

#[derive(serde::Serialize)]
struct FamilyJson<'a> {
    family: &'a str,
    instances: usize,
    file_size: u64,
    vm_size: u64,
    largest: &'a str,
    largest_size: u64,
    similarity: Option<f64>,
    /// Its functions' names, largest first, to compare: all if all items
    /// were asked for, else the first 50 of `function_count`.
    functions: Vec<&'a str>,
    function_count: usize,
}

#[derive(serde::Serialize)]
struct VirtualJson<'a> {
    class: &'a str,
    wasted: u64,
    per_slot: u64,
    pure_with_one_override: &'a [String],
    never_overridden: &'a [String],
    com: bool,
}
/// Every finding of an image, as text and as JSON (`{"duplicate_data":
/// {...}, "template_families": {...}}`). `compiland_name` names a symbol's
/// compiland.
pub fn report(
    image: &AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    symbols: &[Symbol],
    compiland_name: &dyn Fn(u32) -> String,
    options: ReportOptions,
) -> (String, String) {
    use std::fmt::Write as _;
    let limit = if options.limit == 0 {
        usize::MAX
    } else {
        options.limit
    };
    // (Asked for all, nothing is cut short: not names, either.)
    let cut = |length: usize| if limit == usize::MAX { limit } else { length };
    let word = u64::from(image.arch().pointer_size().unwrap_or(8));
    // (Three analyses, independent: at once.)
    let virtuals = || match debug.classes() {
        Ok(classes) => {
            let mut namer = crate::names::Namer::new(debug);
            wasteful_virtuals(&classes, &mut namer, word)
        }
        Err(_) => Vec::new(),
    };
    let ((dups, families), virtuals) = turbonop_par::join(
        || {
            turbonop_par::join(
                || duplicate_data(image, debug, symbols),
                || template_families(Some(image), symbols),
            )
        },
        virtuals,
    );
    // COM classes' slots are interfaces others call through: shown only
    // when asked for.
    let (com_count, com_wasted) = virtuals
        .iter()
        .filter(|v| v.com)
        .fold((0, 0), |(n, w), v| (n + 1, w + v.wasted()));
    let virtuals: Vec<&WastefulVirtual> =
        virtuals.iter().filter(|v| options.com || !v.com).collect();
    let wasted_slots: u64 = virtuals.iter().map(|v| v.wasted()).sum();
    let wasted = dups.iter().fold(Size::default(), |a, d| a + d.wasted());
    // (In Rust's terms, or C++'s.)
    let rust = crate::cargo_profile::is_rust_program(debug, symbols);
    let mut text = String::new();
    let _ = writeln!(
        text,
        "Duplicate data: {} variables defined in several compilands; {} file bytes wasted ({} in memory).",
        dups.len(),
        wasted.file,
        wasted.vm
    );
    if !dups.is_empty() {
        let _ = writeln!(
            text,
            "{}",
            if rust {
                "Each codegen unit that uses it has a copy: lto = true in the Cargo profile (or codegen-units = 1, for the copies of one crate) leaves one copy of what is the same."
            } else {
                "A file-scope `static` or non-`extern` `const` in a header gets a copy in every compiland that includes it; make it `inline constexpr` (C++17) or `extern` with one definition."
            }
        );
        let _ = writeln!(
            text,
            "{:>10} {:>10} {:>7}  Variable",
            "Wasted", "Size", "Copies"
        );
        for d in dups.iter().take(limit) {
            let w = d.wasted();
            let _ = writeln!(
                text,
                "{:>10} {:>10} {:>7}  {}",
                w.file.max(w.vm),
                d.size.file.max(d.size.vm),
                d.copies.len(),
                d.name
            );
        }
        left_out(&mut text, dups.len(), limit);
    }
    let _ = writeln!(text);
    let in_templates = families.iter().fold(Size::default(), |a, f| a + f.size);
    let _ = writeln!(
        text,
        "{}: {} {} with several instantiations, {} bytes in all.",
        if rust {
            "Generic families"
        } else {
            "Template families"
        },
        families.len(),
        if rust { "generics" } else { "templates" },
        in_templates.file.max(in_templates.vm)
    );
    if !families.is_empty() {
        let _ = writeln!(
            text,
            "{}",
            if rust {
                "Instances whose code is nearly identical (similarity near 100%) can share a non-generic inner function; many instances of a small generic often come from a type parameter that could be a `&dyn` or a slice. (`hexcavator generics` says which crates they are for.)"
            } else {
                "Instances whose code is nearly identical (similarity near 100%) can share a type-independent base or helper; many instances of a small template often come from a parameter that needn't be one."
            }
        );
        let _ = writeln!(
            text,
            "{:>10} {:>9} {:>7}  {} (largest instance)",
            "Size",
            "Instances",
            "Similar",
            if rust { "Generic" } else { "Template" }
        );
        for f in families.iter().take(limit) {
            let similar = f
                .similarity
                .map_or_else(|| "-".to_string(), |s| format!("{:.0}%", s * 100.0));
            let _ = writeln!(
                text,
                "{:>10} {:>9} {:>7}  {}  ({}: {})",
                f.size.file.max(f.size.vm),
                f.instances,
                similar,
                f.family,
                ellipsize(&f.largest.0, cut(120)),
                f.largest.1.file.max(f.largest.1.vm)
            );
        }
        left_out(&mut text, families.len(), limit);
    }
    let _ = writeln!(text);
    let _ = writeln!(
        text,
        "Wasteful virtuals: {} classes with virtual functions that needn't be; {} bytes of vtable slots.",
        virtuals.len(),
        wasted_slots
    );
    if com_count > 0 && !options.com {
        let _ = writeln!(
            text,
            "({com_count} COM classes, {com_wasted} bytes, are left out: their virtual functions are interfaces that other code calls. -com includes them.)"
        );
    }
    if !virtuals.is_empty() {
        let _ = writeln!(
            text,
            "A virtual function no derived class overrides needn't be virtual; a pure one exactly one derived class implements could be that class's. Each costs a vtable slot in the class and in every class derived from it (and an indirect call)."
        );
        let _ = writeln!(text, "{:>10} {:>8}  Class: functions", "Wasted", "Per slot");
        for v in virtuals.iter().take(limit) {
            let functions: Vec<String> = v
                .pure_with_one_override
                .iter()
                .map(|f| format!("{f} (pure, one override)"))
                .chain(
                    v.unoverridden
                        .iter()
                        .map(|f| format!("{f} (never overridden)")),
                )
                .collect();
            let _ = writeln!(
                text,
                "{:>10} {:>8}  {}: {}",
                v.wasted(),
                v.per_slot,
                v.class,
                ellipsize(&functions.join("; "), cut(240))
            );
        }
        left_out(&mut text, virtuals.len(), limit);
    }
    let json = Json {
        duplicate_data: Section {
            count: dups.len(),
            totals: DupTotals {
                wasted_file: wasted.file,
                wasted_vm: wasted.vm,
            },
            items: dups
                .iter()
                .take(limit)
                .map(|d| {
                    let w = d.wasted();
                    DupJson {
                        name: &d.name,
                        file_size: d.size.file,
                        vm_size: d.size.vm,
                        copies: d.copies.len(),
                        wasted_file: w.file,
                        wasted_vm: w.vm,
                        compilands: d
                            .copies
                            .iter()
                            .map(|(addr, c)| CopyJson {
                                rva: format!("0x{addr:x}"),
                                compiland: compiland_name(*c),
                            })
                            .collect(),
                    }
                })
                .collect(),
        },
        template_families: Section {
            count: families.len(),
            totals: SizeTotal {
                size: in_templates.file.max(in_templates.vm),
            },
            items: families
                .iter()
                .take(limit)
                .map(|f| FamilyJson {
                    family: &f.family,
                    instances: f.instances,
                    file_size: f.size.file,
                    vm_size: f.size.vm,
                    largest: &f.largest.0,
                    largest_size: f.largest.1.file.max(f.largest.1.vm),
                    // Three decimals are all that mean anything.
                    similarity: f
                        .similarity
                        .map(|s| (f64::from(s) * 1000.0).round() / 1000.0),
                    functions: f
                        .functions
                        .iter()
                        .take(cut(50))
                        .map(|(n, _)| n.as_str())
                        .collect(),
                    function_count: f.functions.len(),
                })
                .collect(),
        },
        wasteful_virtuals: Section {
            count: virtuals.len(),
            totals: WastedTotal {
                wasted: wasted_slots,
                com_count,
                com_wasted,
            },
            items: virtuals
                .iter()
                .take(limit)
                .map(|v| VirtualJson {
                    class: &v.class,
                    wasted: v.wasted(),
                    per_slot: v.per_slot,
                    pure_with_one_override: &v.pure_with_one_override,
                    never_overridden: &v.unoverridden,
                    com: v.com,
                })
                .collect(),
        },
    };
    let mut json = serde_json::to_string(&json).unwrap_or_default();
    json.push('\n');
    (text, json)
}

/// `s`, cut to about `max` characters (on a character boundary) with an
/// ellipsis if longer.
fn ellipsize(s: &str, max: usize) -> std::borrow::Cow<'_, str> {
    match s.char_indices().nth(max) {
        Some((i, _)) => std::borrow::Cow::Owned(format!("{}...", &s[..i])),
        None => std::borrow::Cow::Borrowed(s),
    }
}
