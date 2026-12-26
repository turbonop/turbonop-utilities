//! The types the PDB describes, in .NET's terms. The compiler records them
//! under its own names, and says that each class is as large as a reference
//! to it, and a reference nothing: their method tables say how large their
//! objects are.
//!
//! (Checked by the two: of testdata/clr/aot/Ahead.exe, no object of 463
//! classes is smaller than its members, and all but the smallest end less
//! than a pointer after the last of them, but for those whose members the
//! compiler left out.)

use super::NativeAotInfo;
use crate::TypeShape;
use crate::layout::{Layout, Part, PartKind, fill};

/// What the compiler calls the types it has none for: a name's start, and
/// what it is of the type whose name the rest is.
const STATICS: [(&str, &str); 3] = [
    ("__type__GCSTATICS", "GC statics"),
    ("__type__NONGCSTATICS", "non-GC statics"),
    ("__type__THREADSTATICS", "thread statics"),
];

/// How deep a type's name, or its base types, are followed (a damaged file's
/// may go round).
const MAX_DEPTH: u32 = 64;

/// The IL's name of what CodeView has a number for.
fn primitive(name: &str) -> Option<&'static str> {
    Some(match name {
        "Object" => "object",
        "String" => "string",
        "IntPtr" => "native int",
        "UIntPtr" => "native uint",
        "bool" => "bool",
        "char16_t" | "wchar_t" => "char",
        "__int8" | "signed char" => "int8",
        "unsigned __int8" | "unsigned char" => "uint8",
        "short" => "int16",
        "unsigned short" => "uint16",
        "int" => "int32",
        "unsigned int" => "uint32",
        "__int64" => "int64",
        "unsigned __int64" => "uint64",
        "float" => "float32",
        "double" => "float64",
        _ => return None,
    })
}

impl NativeAotInfo<'_> {
    /// The name that .NET has for the type the compiler calls `name`; none if
    /// it isn't known, or isn't one of .NET's.
    fn dotnet_type(&self, name: &str, depth: u32) -> Option<String> {
        if depth > MAX_DEPTH {
            return None;
        }
        let its = |name: &str| self.dotnet_type(name, depth + 1);
        let types = self.parts().ok()?;
        if let Some(known) = types.names.ty(name) {
            return Some(known.to_string());
        }
        for (start, what) in STATICS {
            if let Some(of) = name.strip_prefix(start) {
                return Some(format!("[{what}] {}", its(of).unwrap_or_else(|| of.into())));
            }
        }
        let (generic, arguments) = name.strip_suffix('>')?.split_once('<')?;
        let mut all = Vec::new();
        for argument in split(arguments) {
            all.push(primitive(argument).map_or_else(|| its(argument), |p| Some(p.into()))?);
        }
        if generic == "__Array" {
            return Some(format!("{}[]", all.first()?));
        }
        Some(format!("{}<{}>", types.names.ty(generic)?, all.join(", ")))
    }

    /// `name`, a type's as the debug information has it, as .NET has it if
    /// that is known: a reference to an object is by its type's name alone.
    pub(crate) fn dotnet_name(&self, name: String) -> String {
        if let Some(of) = name.strip_suffix(" &") {
            let known = match of {
                "Object" | "String" => primitive(of).map(str::to_string),
                _ => self.dotnet_type(of, 0),
            };
            let Some(known) = known else { return name };
            let is_object = |p: &super::Parts| p.references.contains_key(&known);
            let is_reference = known.ends_with("[]")
                || known == "object"
                || known == "string"
                || self.parts().is_ok_and(is_object);
            return if is_reference { known } else { known + "&" };
        }
        self.dotnet_type(&name, 0).unwrap_or(name)
    }

    /// `layout`, of the debug information, as .NET has it: if it is one of
    /// .NET's types. (One that the image has no name for keeps the
    /// compiler's.)
    pub(crate) fn dotnet_layout(&self, layout: Layout) -> Layout {
        let name = match &*layout.name {
            "Object" | "String" => primitive(&layout.name).map(str::to_string),
            name => self.dotnet_type(name, 0),
        };
        let (mut parts, is_base_unknown) = self.members(&layout, 0);
        let end = end_of(&parts);
        let is_known = name.is_some();
        // (The C++ of the runtime says how large its classes and references
        // are.)
        let is_cpp = |p: &Part| layout.parts.iter().any(|l| l == p);
        if !is_known && end <= layout.size && parts.iter().all(is_cpp) {
            return layout;
        }
        let name = name.unwrap_or_else(|| layout.name.clone());
        let is_statics = name.starts_with('[');
        let has_base = layout.parts.iter().any(|p| p.kind == PartKind::Base);
        let is_object = name == "object" || (has_base && !is_statics) || end > layout.size;
        for p in &mut parts {
            if !p.type_name.is_empty() {
                let its = std::mem::take(&mut p.type_name);
                p.type_name = match primitive(&its) {
                    Some(known) => known.into(),
                    None => self.dotnet_name(its),
                };
            }
        }
        let made = self
            .parts()
            .ok()
            .and_then(|p| p.references.get(&name).copied().flatten());
        let size = match made {
            Some(size) if is_object => size.max(end),
            _ if is_object || is_statics => end,
            _ => layout.size,
        };
        // (Its members are up to where its own type's first is.)
        if is_base_unknown && is_object {
            let next = parts.iter().map(|p| p.offset).filter(|&at| at > 0).min();
            if let Some(base) = parts.iter_mut().find(|p| p.offset == 0) {
                base.size = next.unwrap_or(size).max(base.size);
            }
        }
        let mut out = fill(name, size, layout.union, parts);
        out.ty = layout.ty;
        out.key = layout.key;
        // (Of a class with no method table, only that its members are in it.)
        out.sized = layout.sized && (!is_object || made.is_some());
        // (The compiler leaves members out that no code uses: an object ends
        // less than a pointer after its last one, but for the smallest.)
        let word = u64::from(self.program.pointer_size());
        let is_more = is_object && size > 2 * word && size - end.min(size) >= word;
        out.incomplete = layout.incomplete || !out.sized || is_more;
        out
    }

    /// The parts of `layout` but its holes, with the sizes they take: a base
    /// type's to the end of its last member, where the next type's are; and a
    /// reference's. And whether how large its base type is isn't known.
    fn members(&self, layout: &Layout, depth: u32) -> (Vec<Part>, bool) {
        let holes = [PartKind::Padding, PartKind::TailPadding];
        let parts = layout.parts.iter().filter(|p| !holes.contains(&p.kind));
        let mut parts: Vec<Part> = parts.cloned().collect();
        // (A .NET type has one base type, at its start.)
        let base = parts
            .iter()
            .position(|p| p.kind == PartKind::Base && p.offset == 0);
        let mut is_unknown = false;
        if let Some(p) = base.and_then(|i| parts.get_mut(i)) {
            let its = match depth < MAX_DEPTH {
                true => self.debug.layout(p.ty),
                false => None,
            };
            let its = its.map(|b| self.members(&b, depth + 1));
            match its {
                Some((its, unknown)) if !unknown || its.len() > 1 => {
                    p.size = end_of(&its).max(p.size);
                }
                _ => is_unknown = true,
            }
        }
        for p in &mut parts {
            let shape = || self.debug.type_shape(p.ty);
            if p.size == 0 && matches!(shape(), TypeShape::Pointer { .. }) {
                p.size = u64::from(self.program.pointer_size());
            }
        }
        (parts, is_unknown)
    }
}

/// Where the last of `parts` ends.
fn end_of(parts: &[Part]) -> u64 {
    let ends = parts.iter().map(|p| p.offset.saturating_add(p.size));
    ends.max().unwrap_or(0)
}

/// The arguments of a generic type, `A,B<C,D>`.
fn split(arguments: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut from) = (0u32, 0);
    for (i, c) in arguments.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(arguments[from..i].trim());
                from = i + 1;
            }
            _ => {}
        }
    }
    out.push(arguments[from..].trim());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_apart() {
        assert_eq!(split("A"), ["A"]);
        assert_eq!(split("A,B<C, D>,E"), ["A", "B<C, D>", "E"]);
        assert_eq!(split("A>,B"), ["A>", "B"]);
    }
}
