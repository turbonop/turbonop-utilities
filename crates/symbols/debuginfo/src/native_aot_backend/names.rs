//! What the compiler's own names in a PDB (or a symbol table) are of: a
//! method's or type's, with what they are of it before.

use turbonop_hash::Map;

/// What a name that starts (and ends) so is, of a type or a method.
const DATA: [(&str, &str, &str); 15] = [
    ("??_7", "@@6B@", "method table"),
    ("__SealedVTable_??_7", "@@6B@", "sealed virtual methods"),
    ("__InterfaceDispatchMap_", "", "interface dispatch map"),
    ("__writableData", "", "writable data"),
    ("?__GCSTATICS@", "@@", "GC statics"),
    (
        "?__GCSTATICS@",
        "@@__PreInitData",
        "preinitialized GC statics",
    ),
    ("?__NONGCSTATICS@", "@@", "non-GC statics"),
    ("?__THREADSTATICS@", "@@", "thread statics"),
    ("?__THREADSTATICINDEX@", "@@", "thread statics' index"),
    ("__RuntimeType_", "", "RuntimeType"),
    ("__FrozenObj_", "", "frozen object"),
    ("__GenericDict_", "", "generic dictionary"),
    ("__readonlydata_", "", "read-only data"),
    ("__ehinfo_", "", "exception clauses"),
    ("_associatedData_", "", "associated data"),
];

/// The same, of code; or a method's own name.
const CODE: [(&str, &str, &str); 5] = [
    ("__GetGCStaticBase_", "", "GC statics' base"),
    ("__GetNonGCStaticBase_", "", "non-GC statics' base"),
    ("__GetThreadStaticBase_", "", "thread statics' base"),
    ("unbox_", "", "unboxing stub"),
    ("", "", ""),
];

/// A type or method: its name, and its compiland.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Named {
    pub(super) name: String,
    pub(super) compiland: u32,
    /// Whether it is code.
    pub(super) is_code: bool,
}

/// The types and methods by the compiler's names for them.
#[derive(Clone, Debug, Default)]
pub(super) struct Names {
    /// `None`: of more than one.
    known: Map<String, Option<Named>>,
}

impl Names {
    /// Adds those of `more` that these don't have.
    pub(super) fn or(&mut self, more: Self) {
        for (mangled, named) in more.known {
            self.known.entry(mangled).or_insert(named);
        }
    }

    /// The compiler calls `named` so.
    pub(super) fn add(&mut self, mangled: &str, named: Named) {
        let known = self
            .known
            .entry(mangled.to_string())
            .or_insert_with(|| Some(named.clone()));
        if known.as_ref().is_some_and(|k| *k != named) {
            *known = None;
        }
    }

    /// The name of the type that the compiler calls `mangled`.
    pub(super) fn ty(&self, mangled: &str) -> Option<&str> {
        let known = self.known.get(mangled)?.as_ref()?;
        (!known.is_code).then_some(known.name.as_str())
    }

    /// What `symbol` is, named so, if it is something of a type's or
    /// method's: `[GC statics] Shapes.Shape`.
    pub(super) fn of(&self, symbol: &str) -> Option<Named> {
        let data = DATA.iter().map(|w| (w, false));
        let mut all = data.chain(CODE.iter().map(|w| (w, true)));
        all.find_map(|((before, after, word), is_code)| {
            let mangled = symbol.strip_prefix(before)?.strip_suffix(after)?;
            // (A boxed value type's method table, the only one it has, and
            // what is of its boxed form's methods.)
            let mangled = mangled
                .strip_prefix("Boxed_")
                .or_else(|| mangled.strip_prefix("<Boxed>"))
                .unwrap_or(mangled);
            let known = self.known.get(mangled)?.as_ref()?;
            let name = if word.is_empty() {
                known.name.clone()
            } else {
                format!("[{word}] {}", known.name)
            };
            Some(Named {
                name,
                compiland: known.compiland,
                is_code: is_code && (!word.is_empty() || known.is_code),
            })
        })
    }
}

/// Whether `symbol` is the compiler's name for a function's unwind data,
/// which the image says itself (`_unwind0Ahead_Program__Main`).
pub(super) fn is_unwind(symbol: &str) -> bool {
    let rest = symbol.strip_prefix("_unwind");
    rest.is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn of_types_and_methods() {
        let mut names = Names::default();
        let shape = Named {
            name: "Shapes.Shape".into(),
            compiland: 3,
            is_code: false,
        };
        names.add("Ahead_Shapes_Shape", shape.clone());
        names.add("Ahead_Shapes_Shape", shape);
        let of = |s: &str| names.of(s).map(|n| (n.name, n.compiland));
        assert_eq!(
            of("?__GCSTATICS@Ahead_Shapes_Shape@@"),
            Some(("[GC statics] Shapes.Shape".into(), 3))
        );
        assert_eq!(
            of("??_7Boxed_Ahead_Shapes_Shape@@6B@"),
            Some(("[method table] Shapes.Shape".into(), 3))
        );
        assert_eq!(of("Ahead_Shapes_Shape"), Some(("Shapes.Shape".into(), 3)));
        assert_eq!(of("__writableDataAhead_Shapes_Square"), None);
        // (Two that the compiler calls alike.)
        let other = Named {
            name: "Shapes_Shape".into(),
            compiland: 4,
            is_code: false,
        };
        names.add("Ahead_Shapes_Shape", other);
        assert_eq!(names.of("Ahead_Shapes_Shape"), None);
    }

    #[test]
    fn unwind_data() {
        assert!(is_unwind("_unwind0Ahead_Program__Main"));
        assert!(!is_unwind("_unwind_all") && !is_unwind("unwind0"));
    }
}
