//! Function templates (and generic functions): what their instances take,
//! and what folding those that are identical would save.

use std::collections::{BTreeSet, HashMap};

use serde::Serialize;
use turbonop_advice::findings::similarity;
use turbonop_image::{AnyImage, ImageView, SymbolKind as ImageSymbolKind};
use turbonop_program::Program;
use turbonop_program_model::symbols::{BLOCK_OF, SymbolKind};
use turbonop_program_model::templates::{strip_parameters, template_family};
use turbonop_references::fingerprint::Mode;

use super::list::total;
use crate::{Address, Error, Session};

/// The templates that have several instances.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Templates {
    /// How many there are.
    pub template_count: usize,
    /// The bytes of code of all their instances.
    pub size: u64,
    /// The bytes that folding identical ones would save, of them all.
    pub saving: u64,
    /// As many as were asked for: those that folding would save the most
    /// of first, and then the largest.
    pub templates: Vec<Template>,
    /// Why it has none, if it is a .NET assembly.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A template: the functions of one name, but for its template arguments.
/// (Overloads of a name are one template's here.)
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Template {
    /// Its name, its arguments left out (`Box<>::get`).
    pub name: String,
    /// The bytes of code of its instances.
    pub size: u64,
    /// How many instances the image names, those that were folded too. (By
    /// name: one can have several copies. But .NET's instances are all named
    /// alike: each copy is one.)
    pub instance_count: usize,
    /// How many of them have code of their own: what was left after the
    /// linker's folding.
    pub copy_count: usize,
    /// How many there would be if every copy that is identical to another
    /// (the same code, that refers to the same things) and that the linker
    /// may fold were folded.
    pub distinct_count: usize,
    /// The bytes that would save.
    pub saving: u64,
    /// How alike the copies are, in thousandths: the bytes that are equal
    /// at equal offsets, of the longer's, for each copy and the next. No
    /// more than a hint of what they could share. None, for one copy.
    /// (Serialized as a number from 0 to 1, as every likeness is.)
    #[serde(serialize_with = "crate::thousandths_if_known")]
    pub similarity: Option<u16>,
    /// Its distinct bodies, those with the most to save first.
    pub bodies: Vec<Body>,
    /// The instances folded into a function that is none of its.
    pub folded_elsewhere: Vec<String>,
}

/// Copies that are identical.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Body {
    /// The bytes of code of each.
    pub size: u64,
    /// The copies.
    pub copies: Vec<Copy>,
}

/// An instance with code of its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Copy {
    /// Where it is, relative to the image's start.
    pub rva: Address,
    /// Its name, and those of the instances folded into it.
    pub names: Vec<String>,
}

/// An instance with code of its own: its address, its size, whether that is
/// all of it (not a function's first block), and its names.
type FoundCopy = (u64, u64, bool, BTreeSet<String>);

/// A template as its symbols are gone through.
#[derive(Default)]
struct Found {
    size: u64,
    /// Those with code of their own.
    copies: Vec<FoundCopy>,
    /// Those with none: whose address each has, and its name.
    folded: Vec<(u64, String)>,
}

/// The most bytes compared for similarities, in all: far more than any
/// image's functions are, but those of a damaged one can overlap.
const MOST_COMPARED: u64 = 1 << 32;

/// Why debug information alone has no answer.
pub(super) fn no_code() -> Error {
    Error::NotFound(
        "what function templates' instances take needs the image, not its debug information alone"
            .into(),
    )
}

/// The templates of `program` (whose names have `filter`, in any case).
pub(super) fn templates(
    session: &Session,
    program: &Program<'_>,
    filter: Option<&str>,
    limit: usize,
) -> Result<Templates, Error> {
    let mut found: HashMap<String, Found> = HashMap::new();
    for s in program.symbols()? {
        let name = s.name.strip_prefix(BLOCK_OF).unwrap_or(&s.name);
        let whole = match s.kind {
            SymbolKind::Function => true,
            SymbolKind::PrimaryBlock | SymbolKind::SeparatedBlock => false,
            _ => continue,
        };
        let Some(template) = template_of(name) else {
            continue;
        };
        let size = s.size.file.max(s.size.vm);
        let t = found.entry(template).or_default();
        t.size = t.size.saturating_add(size);
        if s.folded {
            t.folded.push((s.addr, name.to_string()));
        } else if s.kind != SymbolKind::SeparatedBlock {
            let names = BTreeSet::from([name.to_string()]);
            t.copies.push((s.addr, size, whole, names));
        }
    }
    if let Some(filter) = filter {
        let filter = filter.to_lowercase();
        found.retain(|name, _| name.to_lowercase().contains(&filter));
    }
    session.check()?;
    // (A file of DWARF has an image's symbols, and none of its code: what
    // is identical can't be told.)
    let copies = || found.values().flat_map(|t| &t.copies).filter(|c| c.1 > 0);
    let has_code = |c: &FoundCopy| program.image.bytes_at(c.0, c.1).is_some();
    if copies().next().is_some() && !copies().any(has_code) {
        return Err(no_code());
    }
    let aliases = aliases(&program.image);
    // (.NET's names have a method's parameters, not what they stand for:
    // `Resize<T>` is every instance's, each with code of its own.)
    let named_alike = program.debug.native_aot().is_some();
    let mut list: Vec<(Template, Found)> = found
        .into_iter()
        .filter_map(|(name, mut t)| {
            let folded_elsewhere = settle(&name, &mut t, &aliases);
            let names = t.copies.iter().flat_map(|c| &c.3).chain(&folded_elsewhere);
            let instances = if named_alike {
                names.count()
            } else {
                names.collect::<BTreeSet<_>>().len()
            };
            let template = Template {
                name,
                size: t.size,
                instance_count: instances,
                copy_count: t.copies.len(),
                distinct_count: 0,
                saving: 0,
                similarity: None,
                bodies: Vec::new(),
                folded_elsewhere,
            };
            (instances > 1).then_some((template, t))
        })
        .collect();
    session.check()?;
    // (Costly to find: only if some are to be compared.)
    if list.iter().any(|(_, t)| t.copies.len() > 1) {
        let x = program.references()?;
        let classes = program.fingerprints(Mode::Foldable)?;
        session.check()?;
        let class = |address: u64| {
            let node = x.graph.node_starting_at(address)?;
            classes.classes.get(node as usize).copied()
        };
        let mut compared = 0;
        for (template, t) in &mut list {
            template.similarity = alike(&program.image, &t.copies, &mut compared);
            fold(template, t, &class);
        }
    } else {
        for (template, t) in &mut list {
            fold(template, t, &|_| None);
        }
    }
    let mut list: Vec<Template> = list.into_iter().map(|(template, _)| template).collect();
    list.sort_by(|a, b| {
        (b.saving, b.size)
            .cmp(&(a.saving, a.size))
            .then_with(|| a.name.cmp(&b.name))
    });
    let (templates, size, saving) = (
        list.len(),
        total(list.iter().map(|t| t.size)),
        total(list.iter().map(|t| t.saving)),
    );
    list.truncate(limit);
    Ok(Templates {
        template_count: templates,
        size,
        saving,
        templates: list,
        notes: crate::managed::note(program, crate::managed::templates(program))
            .into_iter()
            .collect(),
    })
}

/// Gives each of `t`'s copies the names folded into it: those of the
/// symbols, or the image's own (`aliases`), if it has more. The names
/// folded into no copy of its.
fn settle(template: &str, t: &mut Found, aliases: &HashMap<u64, Vec<String>>) -> Vec<String> {
    t.copies.sort_by_key(|c| c.0);
    let mut elsewhere = Vec::new();
    for (address, name) in std::mem::take(&mut t.folded) {
        match t.copies.binary_search_by_key(&address, |c| c.0) {
            Ok(i) => {
                t.copies[i].3.insert(name);
            }
            Err(_) => elsewhere.push(name),
        }
    }
    for (address, _, _, names) in &mut t.copies {
        let others: BTreeSet<String> = aliases
            .get(address)
            .into_iter()
            .flatten()
            // (With what it returns before its name, if C++'s.)
            .filter(|n| {
                template_of(n).is_some_and(|n| {
                    n.strip_suffix(template)
                        .is_some_and(|before| before.is_empty() || before.ends_with(' '))
                })
            })
            .cloned()
            .collect();
        if others.len() > names.len() {
            *names = others;
        }
    }
    elsewhere.sort();
    elsewhere.dedup();
    elsewhere
}

/// The names of an image's own functions, where several are at one
/// address: DWARF describes no function that was folded into another. (A
/// PDB names them all.)
fn aliases(image: &AnyImage<'_>) -> HashMap<u64, Vec<String>> {
    if image.pe().is_some() {
        return HashMap::new();
    }
    let mut at: HashMap<u64, Vec<&[u8]>> = HashMap::new();
    let symbols = image.symbols();
    for s in &symbols {
        if s.kind == ImageSymbolKind::Function {
            at.entry(s.address).or_default().push(s.name);
        }
    }
    let mut demangler = turbonop_demangle::Demangler::new();
    let prefix = image.symbol_prefix();
    at.into_iter()
        .filter(|(_, names)| names.len() > 1)
        .map(|(address, names)| {
            let name = |n: &[u8]| demangler.source_name(&String::from_utf8_lossy(n), 0, prefix);
            (address, names.into_iter().map(name).collect())
        })
        .collect()
}

/// Puts `t`'s copies together by what they are (`class`, of an address):
/// `template`'s bodies, and what folding them would save.
fn fold(template: &mut Template, t: &mut Found, class: &dyn Fn(u64) -> Option<u64>) {
    let mut bodies: Vec<Body> = Vec::new();
    let mut of_class: HashMap<u64, usize> = HashMap::new();
    for (address, size, whole, names) in std::mem::take(&mut t.copies) {
        let copy = Copy {
            rva: Address(address),
            names: names.into_iter().collect(),
        };
        // (A function in several blocks is like no other.)
        let known = whole.then(|| class(address)).flatten();
        if let Some(known) = known {
            if let Some(&i) = of_class.get(&known) {
                bodies[i].copies.push(copy);
                continue;
            }
            of_class.insert(known, bodies.len());
        }
        bodies.push(Body {
            size,
            copies: vec![copy],
        });
    }
    let saving = |b: &Body| b.size.saturating_mul(b.copies.len() as u64 - 1);
    bodies.sort_by_key(|b| std::cmp::Reverse((saving(b), b.size)));
    template.distinct_count = bodies.len();
    template.saving = total(bodies.iter().map(saving));
    template.bodies = bodies;
}

/// How alike `copies` (by address) are: see [`Template::similarity`].
fn alike(image: &AnyImage<'_>, copies: &[FoundCopy], compared: &mut u64) -> Option<u16> {
    let shares: Vec<f32> = copies
        .windows(2)
        .filter(|w| w[0].2 && w[1].2)
        .map_while(|w| {
            *compared = compared.saturating_add(w[0].1).saturating_add(w[1].1);
            (*compared <= MOST_COMPARED).then_some(w)
        })
        .filter_map(|w| {
            let code = |c: &FoundCopy| image.bytes_at(c.0, c.1);
            Some(similarity(code(&w[0])?, code(&w[1])?))
        })
        .collect();
    let average = shares.iter().sum::<f32>() / shares.len() as f32;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // (0 to 1,000.)
    (!shares.is_empty()).then(|| (average * 1000.0).round() as u16)
}

/// The template that the function `name` is an instance of: its name, with
/// the arguments of every template left out; none, if it has none.
fn template_of(name: &str) -> Option<String> {
    let name = strip_parameters(name);
    // (A Rust function's, as its symbol has them: `f::<T>`.)
    let family = |name: &str| template_family(&name.replace("::<", "<"));
    // What a compiler names in angle brackets (`<lambda_1>`) is no
    // template's argument; nor are what a Rust `impl` is of, and for
    // (`<Box<T> as Drop>::drop`), though those can have their own.
    let (mut head, mut rest) = (String::new(), name);
    let mut templated = false;
    if rest.starts_with('<')
        && let Some(end) = closing(rest)
    {
        // (With an end that no parameter list has, to keep `Fn(A)`'s.)
        let within = format!("{}\u{3}", &rest[1..end]);
        let bare = family(&within);
        templated |= bare.is_some();
        head = format!("<{}>", bare.unwrap_or(within).replace('\u{3}', ""));
        rest = &rest[end + 1..];
    }
    let mut kept = String::with_capacity(rest.len());
    while let Some(open) = rest.find('<') {
        let (before, from) = rest.split_at(open);
        kept.push_str(before);
        let made_up = ["<lambda", "<unnamed"].iter().any(|m| from.starts_with(m));
        // (To the bracket that is next: they have none within.)
        let end = from[1..].find(['<', '>']).map(|i| i + 1);
        match end.filter(|&i| made_up && from[i..].starts_with('>')) {
            // (As what no name has: put back below.)
            Some(end) => {
                kept.push('\u{1}');
                kept.push_str(&from[1..end]);
                kept.push('\u{2}');
                rest = &from[end + 1..];
            }
            None => {
                kept.push('<');
                rest = &from[1..];
            }
        }
    }
    kept.push_str(rest);
    let bare = family(&kept);
    templated |= bare.is_some();
    let bare = bare
        .unwrap_or(kept)
        .replace('\u{1}', "<")
        .replace('\u{2}', ">");
    templated.then(|| head + &bare)
}

/// Where the angle bracket that `text` begins with is closed.
fn closing(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (i, c) in text.char_indices() {
        match c {
            '<' => depth += 1,
            // (Not an arrow's.)
            '>' if !text[..i].ends_with('-') => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_template_is_a_name_without_its_arguments() {
        for (name, template) in [
            ("f<int>(int)", "f<>"),
            ("f::<u8>", "f<>"),
            ("Box<A<B>, C>::get<int>(char) const", "Box<>::get<>"),
            ("<Box<T> as Drop>::drop", "<Box<> as Drop>::drop"),
            ("<Vec<<T as X>::Y> as Drop>::drop", "<Vec<> as Drop>::drop"),
            ("<u8 as Into<u16>>::into", "<u8 as Into<>>::into"),
            ("operator<<<char>(int)", "operator<<<>"),
            (
                "sort<int>::<lambda_1>::operator()(int)",
                "sort<>::<lambda_1>::operator()",
            ),
        ] {
            assert_eq!(template_of(name).as_deref(), Some(template), "{name}");
        }
        for name in [
            "f",
            "f(std::vector<int>)",
            "<lambda_1>::operator()(int)",
            "<u8 as Weight>::weight",
            "operator<(A, B)",
            "operator->",
            // (Damaged.)
            "",
            "<",
            ">",
            "f>",
        ] {
            assert_eq!(template_of(name), None, "{name}");
        }
        // (Any nesting: nothing recurses.)
        let deep = "<".repeat(100_000) + &">".repeat(100_000);
        let _ = template_of(&deep);
        let _ = template_of("<\u{e9}");
        let _ = template_of(&"<lambda".repeat(10_000));
    }
}
