//! Of a .NET image compiled ahead of time: the generic types and methods
//! whose native code it has several instances of.

use turbonop_hash::Map as HashMap;
use turbonop_image::AnyImage;
use turbonop_program_model::Size;
use turbonop_program_model::symbols::{Symbol, SymbolKind};
use turbonop_program_model::templates::dotnet_family;

use crate::findings::{TemplateFamily, compare_instances};

/// The generic types and methods of a .NET image that were instantiated
/// ahead of time, by the native code of their instances: those with two or
/// more, largest first.
pub(crate) fn find(image: &AnyImage<'_>, symbols: &[Symbol]) -> Vec<TemplateFamily> {
    let native = symbols.iter().filter(|s| s.kind == SymbolKind::NativeCode);
    of(image, native)
}

/// What there is besides of what is named after it, by its names' starts: of
/// a program without IL.
const OF_IT: [&str; 2] = ["[dehydrated] ", "[GC information] "];

/// Those of `symbols`, each an instance's.
pub(crate) fn of<'a>(
    image: &AnyImage<'_>,
    symbols: impl Iterator<Item = &'a Symbol>,
) -> Vec<TemplateFamily> {
    let mut families: HashMap<String, TemplateFamily> = HashMap::default();
    let mut code: HashMap<String, Vec<(u64, u64)>> = HashMap::default();
    for s in symbols.filter(|s| !s.folded) {
        let prefix = turbonop_debuginfo::clr_native::NATIVE;
        let name = s.name.strip_prefix(prefix).unwrap_or(&s.name).trim_start();
        let of_it = OF_IT.iter().find_map(|start| name.strip_prefix(start));
        let Some(family) = dotnet_family(of_it.unwrap_or(name)) else {
            continue;
        };
        // (A handler's code, or that kept apart, is its method's instance's.)
        let (family, part) = match family.rfind(" [") {
            Some(at) if family[at..].starts_with(" [funclet") => (family[..at].to_string(), true),
            Some(at) if family[at..].starts_with(" [cold") => (family[..at].to_string(), true),
            _ => (family, of_it.is_some()),
        };
        let f = families
            .entry(family.clone())
            .or_insert_with(|| TemplateFamily {
                family: family.clone(),
                instances: 0,
                size: Size::default(),
                largest: (String::new(), Size::default()),
                similarity: None,
                functions: Vec::new(),
            });
        f.size += s.size;
        f.functions.push((s.name.clone(), s.size.file));
        if !part {
            f.instances += 1;
            code.entry(family).or_default().push((s.addr, s.size.file));
        }
        if s.size.file > f.largest.1.file {
            f.largest = (s.name.clone(), s.size);
        }
    }
    let mut out: Vec<TemplateFamily> = families.into_values().filter(|f| f.instances > 1).collect();
    for f in &mut out {
        f.functions
            .sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    }
    compare_instances(image, &mut out, &code);
    out.sort_by(|a, b| {
        let size = b.size.file.cmp(&a.size.file);
        size.then_with(|| a.family.cmp(&b.family))
    });
    out
}
