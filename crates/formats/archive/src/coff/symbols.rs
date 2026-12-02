//! The symbols an archive's index lists for a member, as `lib.exe` and
//! `llvm-lib` choose them (measured with MSVC 14.52 and LLVM 24, on
//! objects made to hold every kind of symbol): a COFF object's read
//! through the object view ([`object_symbols`], [`lists`]), an import
//! object's from its header ([`import_symbols`]), with ARM64EC's names
//! `turbonop_coff::arm64ec`'s.
//!
//! **A COFF object** (or `/bigobj` object): its symbols in symbol-table
//! order, those that are:
//!
//! | Symbol | `lib.exe` | `llvm-lib` |
//! |---|---|---|
//! | external, in a section or absolute (-1) | listed | listed |
//! | external, undefined with a value (common) | listed | listed |
//! | external, undefined | not | not |
//! | external, in the debug section (-2) | refused (LNK1234) | listed |
//! | weak external, in a section, absolute, or with a value | listed | only if an alias |
//! | weak external, undefined: an alias (`IMAGE_WEAK_EXTERN_SEARCH_ALIAS`) | listed | listed |
//! | weak external, undefined: no library, library search, anti-dependency | not | not |
//! | weak external without an auxiliary record or with another kind | refused (LNK1129) | not |
//! | static, label, section, function, file, CLR token, and the rest | not | not |
//!
//! In an ARM64EC or ARM64X archive, the symbols of ARM64EC and x64 objects
//! go into `/<ECSYMBOLS>/`, and the rest into the linker members.
//!
//! **An import object** (`S` its symbol):
//!
//! | Import | Listed |
//! |---|---|
//! | code or constant | `__imp_S` and `S` |
//! | data | `__imp_S` |
//!
//! For ARM64EC (all in `/<ECSYMBOLS>/`), with `D` the symbol demangled
//! (`#` removed from the front, or `$$h` from a C++ name) and `M` its
//! mangled form:
//!
//! | Import | `lib.exe` | `llvm-lib` |
//! |---|---|---|
//! | code | `M`, `D`, `__imp_D`, `__imp_aux_D` | the same |
//! | constant | `M`, `D`, `__imp_D`, `__imp_aux_D` | `D`, `__imp_D`, `__imp_aux_D` |
//! | data | `__imp_D` | the same |
//!
//! (A constant's C++ name that isn't a function's has no mangled form, and
//! `lib.exe` lists an empty name for it: measured for `?CppConst@@3HA`.)
//!
//! **An LTCG (`/GL`) object**'s symbols come from the compiler's
//! intermediate language, which `lib.exe` has the compiler read; they are
//! not computed here.
//!
//! `lib /DEF` also lists the import descriptor objects' symbols in
//! `/<ECSYMBOLS>/` of an ARM64EC import library, as well as in the linker
//! members. (The same objects in an archive of objects are only in the
//! linker members.) That is for the import library's writer to add.

use alloc::borrow::Cow;
use alloc::vec::Vec;
use core::fmt;

use turbonop_coff::Machine;
use turbonop_coff::arm64ec::{self, is_ec_machine};
use turbonop_coff_object::ObjectFile;
use turbonop_coff_object::import_object::{ImportObject, ImportType};
use turbonop_coff_object::ltcg::LtcgObject;
use turbonop_object::{Binding, Definition, ObjectSymbol, ObjectView, WeakSearch};

use crate::coff::{Contents, Definer, Index, MemberSymbol, MemberSymbols, Tool};

/// Why a member's symbols weren't computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolsError {
    /// An LTCG (`/GL`) object, whose symbols only the compiler can list.
    Ltcg,
    /// Neither a COFF object nor an import object.
    NotAnObject,
    /// The object is damaged.
    Malformed(turbonop_core::Error),
    /// `lib.exe` refuses the object: an external symbol in the debug
    /// section (LNK1234), or a weak external without a usable auxiliary
    /// record (LNK1129).
    Refused {
        /// The symbol's index in the symbol table.
        symbol: usize,
    },
}

impl fmt::Display for SymbolsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SymbolsError::Ltcg => f.write_str("an LTCG object"),
            SymbolsError::NotAnObject => f.write_str("not an object"),
            SymbolsError::Malformed(e) => write!(f, "{e}"),
            SymbolsError::Refused { symbol } => {
                write!(f, "lib.exe refuses symbol {symbol}")
            }
        }
    }
}

impl core::error::Error for SymbolsError {}

/// Whether `name` is one of the symbols of an import library's descriptor
/// objects: `__IMPORT_DESCRIPTOR_<dll>`, `__NULL_IMPORT_DESCRIPTOR`, or
/// `\x7f<dll>_NULL_THUNK_DATA`.
pub fn is_import_descriptor(name: &[u8]) -> bool {
    name.starts_with(b"__IMPORT_DESCRIPTOR_")
        || name == b"__NULL_IMPORT_DESCRIPTOR"
        || (name.starts_with(b"\x7f") && name.ends_with(b"_NULL_THUNK_DATA"))
}

/// The symbols `tool` lists in the index for the member `data`, in the
/// member's order. `ec_archive` is whether the archive is ARM64EC or
/// ARM64X (has a `/<ECSYMBOLS>/`).
///
/// # Errors
///
/// For an LTCG object, a member that is neither a COFF object nor an
/// import object, a damaged one, and one `lib.exe` refuses.
pub fn member_symbols(
    data: &[u8],
    tool: Tool,
    ec_archive: bool,
) -> Result<MemberSymbols<'_>, SymbolsError> {
    if ImportObject::is_import_object(data) {
        let import = ImportObject::parse(data).map_err(SymbolsError::Malformed)?;
        return Ok(import_symbols(&import, tool, ec_archive));
    }
    if LtcgObject::is_ltcg(data) {
        return Err(SymbolsError::Ltcg);
    }
    let file = ObjectFile::parse(data).map_err(|_| SymbolsError::NotAnObject)?;
    // (A symbol table that can't be read is an error, not an object
    // without symbols.)
    file.symbols().map_err(SymbolsError::Malformed)?;
    object_symbols(&file, tool, ec_archive)
}

/// The symbols `tool` lists in the index for a COFF object read through
/// the object view (an `ObjectFile`, one read from a
/// `turbonop_coff_object::Skeleton`'s bytes with `ObjectFile::parse_at`, or
/// a model), in its symbol table's order ([`lists`]): in
/// `/<ECSYMBOLS>/` for an ARM64EC or x64 object of an ARM64EC or ARM64X
/// archive (`ec_archive`), else in the linker members.
///
/// # Errors
///
/// If `lib.exe` refuses a symbol ([`SymbolsError::Refused`]).
pub fn object_symbols<'d, O: ObjectView<'d>>(
    object: &O,
    tool: Tool,
    ec_archive: bool,
) -> Result<MemberSymbols<'d>, SymbolsError> {
    let mut symbols = Vec::new();
    // (Neither tool lists a local symbol.)
    for s in object.external_symbols() {
        if lists(tool, &s)? {
            symbols.push(MemberSymbol {
                name: Cow::Borrowed(s.name),
                definer: match s.definition {
                    Definition::Common { .. } => Definer::Common,
                    // (A listed symbol that is undefined is a weak
                    // external: with a value, which lib.exe treats as a
                    // common one, or an alias.)
                    Definition::Undefined if s.value != 0 => Definer::Common,
                    Definition::Undefined => Definer::Alias,
                    _ => Definer::Defined,
                },
            });
        }
    }
    let ec = ec_archive
        && matches!(object.machine(), turbonop_object::Machine::Coff(m) if is_ec_machine(Machine(m)));
    Ok(if ec {
        MemberSymbols {
            symbols: Vec::new(),
            ec_symbols: symbols,
        }
    } else {
        MemberSymbols {
            symbols,
            ec_symbols: Vec::new(),
        }
    })
}

/// Whether `tool` lists a COFF object's `symbol` (see the module's
/// documentation): an external one defined, absolute, or common (one in
/// the debug section `llvm-lib` only); a weak external that `lib.exe`
/// lists when it is defined, absolute, or has a value, or is an alias, and
/// `llvm-lib` when it is an alias.
///
/// # Errors
///
/// [`SymbolsError::Refused`] for a symbol `lib.exe` refuses: an external
/// one in the debug section, a weak external without a record or with a
/// search kind not in the specification.
pub fn lists(tool: Tool, symbol: &ObjectSymbol<'_>) -> Result<bool, SymbolsError> {
    let s = symbol;
    let refused = SymbolsError::Refused { symbol: s.index };
    Ok(match s.binding {
        Binding::Global => match (s.definition, tool) {
            (Definition::Undefined, _) => false,
            (Definition::Debug, Tool::LibExe) => return Err(refused),
            _ => true,
        },
        Binding::Weak => {
            let search = s.weak_external.map(|w| w.search);
            match tool {
                Tool::LibExe if s.definition != Definition::Undefined || s.value != 0 => true,
                Tool::LibExe => match search {
                    Some(
                        WeakSearch::NoLibrary | WeakSearch::Library | WeakSearch::AntiDependency,
                    ) => false,
                    Some(WeakSearch::Alias) => true,
                    Some(WeakSearch::Other(_)) | None => return Err(refused),
                },
                Tool::LlvmLib => search == Some(WeakSearch::Alias),
            }
        }
        Binding::Local | Binding::Other(_) => false,
    })
}

impl<'a> Contents<'a> {
    /// The index made again from its members' symbols, each member's given
    /// in archive order, as `tool` builds it ([`Index::build`]), with an
    /// `/<ECSYMBOLS>/` if the archive had one; the second linker member
    /// lists the members in archive order.
    pub fn set_index(&mut self, members: impl IntoIterator<Item = MemberSymbols<'a>>, tool: Tool) {
        let ec = self.index.ec_symbols.is_some();
        let members = members
            .into_iter()
            .enumerate()
            .map(|(i, s)| (u32::try_from(i).unwrap_or(u32::MAX), s));
        self.index = Index::build(members, tool, ec);
    }

    /// The index computed again from the members as `tool` lists their
    /// symbols ([`member_symbols`]; a member that is no object, a resource
    /// file, defines none), as after a member's data is replaced (a model
    /// of it written again: see `turbonop_object_any::AnyModel`). An
    /// import object's are as `lib /DEF` lists them ([`import_symbols`];
    /// what `lib.exe` lists when it archives one again,
    /// [`archived_import_symbols`], and an LTCG object's, are a caller's to
    /// give [`set_index`](Self::set_index)).
    ///
    /// # Errors
    ///
    /// As [`member_symbols`]'s, but for members that are no objects, for
    /// the first member that has one; the index is then as it was.
    pub fn reindex(&mut self, tool: Tool) -> Result<(), SymbolsError> {
        let ec = self.index.ec_symbols.is_some();
        let members: Vec<MemberSymbols<'a>> = self
            .members
            .iter()
            .map(|m| match member_symbols(m.data, tool, ec) {
                Err(SymbolsError::NotAnObject) => Ok(MemberSymbols::default()),
                other => other,
            })
            .collect::<Result<_, _>>()?;
        self.set_index(members, tool);
        Ok(())
    }
}

fn concat<'a>(prefix: &[u8], name: &[u8]) -> Cow<'a, [u8]> {
    let mut v = Vec::with_capacity(prefix.len() + name.len());
    v.extend_from_slice(prefix);
    v.extend_from_slice(name);
    Cow::Owned(v)
}

/// An import object's symbols that `tool` lists, in the order `llvm-lib`
/// lists them.
pub fn import_symbols<'a>(
    import: &ImportObject<'a>,
    tool: Tool,
    ec_archive: bool,
) -> MemberSymbols<'a> {
    let s = import.symbol;
    let ec = import.machine == Machine::ARM64EC;
    let symbols: Vec<Cow<'a, [u8]>> = if ec {
        let d = arm64ec::demangle(s);
        match import.kind {
            ImportType::Data => alloc::vec![concat(b"__imp_", s)],
            kind => {
                let mut v = Vec::with_capacity(4);
                let mangled = match (kind, tool) {
                    (ImportType::Const, Tool::LlvmLib) => None,
                    (ImportType::Const, Tool::LibExe) => {
                        Some(arm64ec::mangle(s).unwrap_or(Cow::Borrowed(&[])))
                    }
                    _ => arm64ec::mangle(s),
                };
                if let Some(m) = mangled {
                    v.push(m);
                }
                v.push(concat(b"__imp_", &d));
                v.push(concat(b"__imp_aux_", &d));
                v.push(d);
                v
            }
        }
    } else {
        match import.kind {
            ImportType::Data => alloc::vec![concat(b"__imp_", s)],
            _ => alloc::vec![concat(b"__imp_", s), Cow::Borrowed(s)],
        }
    };
    let symbols: Vec<MemberSymbol<'a>> = symbols.into_iter().map(MemberSymbol::defined).collect();
    if ec_archive && is_ec_machine(import.machine) {
        MemberSymbols {
            symbols: Vec::new(),
            ec_symbols: symbols,
        }
    } else {
        MemberSymbols {
            symbols,
            ec_symbols: Vec::new(),
        }
    }
}

/// An import object's symbols as `lib.exe` 14.52 lists them when it
/// archives the object again (an input object, or a library's member),
/// rather than making it from a `.def` file ([`import_symbols`]): in an
/// ARM64EC or ARM64X archive (`/MACHINE:ARM64EC` or `ARM64X` given), with
/// `S` the symbol, `D` it demangled and `M` mangled (measured on import
/// libraries `lib /DEF` made and archived again):
///
/// | Import | ARM64 (linker members) | ARM64EC and x64 (`/<ECSYMBOLS>/`) |
/// |---|---|---|
/// | code | `S`, `__imp_S`, `__imp_aux_S`, `__auximpcopy_S` | `M`, `D`, `__imp_D`, `__imp_aux_D`, `__auximpcopy_D`, `__impchk_D` |
/// | constant | `S`, `__imp_S`, `__imp_aux_S`, `__auximpcopy_S` | `D`, `__imp_D`, `__imp_aux_D`, `__auximpcopy_D` |
/// | data | `__imp_S`, `__imp_aux_S`, `__auximpcopy_S` | `__imp_D`, `__imp_aux_D`, `__auximpcopy_D` |
///
/// In any other archive, `__imp_D` and `D` (code and constants) or
/// `__imp_D` (data), in the linker members, for every machine.
pub fn archived_import_symbols<'a>(
    import: &ImportObject<'a>,
    ec_archive: bool,
) -> MemberSymbols<'a> {
    let s = import.symbol;
    let ec_machine = is_ec_machine(import.machine);
    let d = if ec_machine {
        arm64ec::demangle(s)
    } else {
        Cow::Borrowed(s)
    };
    let mut v: Vec<Cow<'a, [u8]>> = Vec::with_capacity(6);
    if ec_archive {
        if ec_machine
            && import.kind == ImportType::Code
            && let Some(m) = arm64ec::mangle(s)
        {
            v.push(m);
        }
        v.push(concat(b"__imp_", &d));
        v.push(concat(b"__imp_aux_", &d));
        v.push(concat(b"__auximpcopy_", &d));
        if ec_machine && import.kind == ImportType::Code {
            v.push(concat(b"__impchk_", &d));
        }
        if import.kind != ImportType::Data {
            v.push(d);
        }
    } else {
        v.push(concat(b"__imp_", &d));
        if import.kind != ImportType::Data {
            v.push(d);
        }
    }
    let symbols: Vec<MemberSymbol<'a>> = v.into_iter().map(MemberSymbol::defined).collect();
    if ec_archive && ec_machine {
        MemberSymbols {
            symbols: Vec::new(),
            ec_symbols: symbols,
        }
    } else {
        MemberSymbols {
            symbols,
            ec_symbols: Vec::new(),
        }
    }
}
