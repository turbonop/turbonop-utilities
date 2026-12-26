//! The PDB backend.

pub(crate) mod cpp_names;
mod rust_enums;
pub(crate) mod rust_names;

mod build;
mod inline_sites;
mod inlined_lines;
mod lines;
mod managed;
mod symbols;
mod types;
mod variables;

use turbonop_hash::Map as HashMap;
use turbonop_hash::Set as HashSet;

use turbonop_codeview::symbols::{Symbol, SymbolIter, kind};
use turbonop_codeview::{TypeFormatter, TypeIndex};
use turbonop_core::{Error, ErrorKind, Reader, Result};
use turbonop_image::DebugId;
use turbonop_pdb::{Pdb, info};

pub use build::{build_info, codeview_language};
pub(crate) use inline_sites::{inlinee_name, last_component};
pub(crate) use lines::{function_line_blocks, line_spans};
pub(crate) use managed::{ManagedLocal, ManagedMethods};

use inline_sites::{INLINEE_PENDING, RUST_PENDING, inlinee};
use symbols::parameter_count;
use types::{index, simple_shape, to_ref};

use crate::{
    BasicType, Class, Compiland, Contribution, EnclosingFunction, Group, Method, MethodKind,
    PointerKind, Qualifiers, Symbol as DebugSymbol, SymbolKind, TypeRef, TypeShape,
};

/// The name of the module that holds what the linker itself produced.
pub const LINKER_MODULE: &[u8] = b"* Linker *";

/// What the debug information records about the link.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkerInfo {
    /// The linker's environment block (`S_ENVBLOCK`): key/value pairs such
    /// as `cwd`, `exe`, `pdb`, and `cmd`.
    pub environment: Vec<(String, String)>,
    /// Whether this is a minimal (`/DEBUG:FASTLINK`) PDB, whose module
    /// symbols stay in the objects' own PDBs.
    pub minimal: bool,
}

impl LinkerInfo {
    /// The value of `key` in the environment block.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.environment
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// The linker command line (its arguments; see also `exe`).
    pub fn command_line(&self) -> Option<&str> {
        self.get("cmd")
    }
}

pub struct PdbInfo<'data> {
    pdb: Pdb<'data>,
    /// Section (virtual address, virtual size), from the PDB's copy of the
    /// image's section headers; section `n` is at index `n - 1`.
    sections: Vec<(u32, u32)>,
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

impl<'data> PdbInfo<'data> {
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        turbonop_pdb::check(data)?;
        Self::of(Pdb::parse(data)?)
    }

    fn of(pdb: Pdb<'data>) -> Result<Self> {
        let sections = pdb
            .sections()?
            .into_iter()
            .map(|(va, size, _)| (va, size))
            .collect();
        Ok(Self { pdb, sections })
    }

    /// The PDB a source reads (by range: a file not mapped).
    pub fn parse_source(source: &'data dyn turbonop_core::Source) -> Result<Self> {
        Self::of(Pdb::parse_source(source)?)
    }

    /// The public symbols whose (raw, mangled) names `keep` keeps: each
    /// one's address (RVA) and name. (`keep` sees every public: a test of
    /// its bytes, before anything is demangled.)
    pub fn publics_matching(&self, keep: impl Fn(&[u8]) -> bool + Sync) -> Vec<(u64, &[u8])> {
        let records = self.pdb.live_symbol_records();
        turbonop_par::map_chunks(&records, 8192, |part| {
            part.iter()
                .filter_map(|r| match r.parse().ok()? {
                    Symbol::Public {
                        offset,
                        segment,
                        name,
                        ..
                    } if keep(name) => Some((rva_in(&self.sections, segment, offset)?, name)),
                    _ => None,
                })
                .collect()
        })
    }

    pub fn pdb(&self) -> &Pdb<'data> {
        &self.pdb
    }

    /// The source links given to the linker, each a stream (`sourcelink$1`
    /// and so on, and an empty one after them; `sourcelink`, of a converted
    /// portable PDB).
    pub(crate) fn source_links(&self) -> Vec<Vec<u8>> {
        let info = self.pdb.info();
        let links = info.named_streams().iter().filter(|(name, _)| {
            let rest = name.strip_prefix(b"sourcelink");
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(b"$"))
        });
        let read = links.filter_map(|&(_, index)| self.pdb.msf().stream(index).ok());
        read.map(|data| data.to_vec())
            .filter(|link| !link.is_empty())
            .collect()
    }

    /// The sections' (virtual address, virtual size); section `n` is at
    /// index `n - 1`.
    pub(crate) fn section_table(&self) -> &[(u32, u32)] {
        &self.sections
    }

    /// The RVA of `section:offset` (1-based section).
    fn rva(&self, section: u16, offset: u32) -> Option<u64> {
        let (va, _) = *self.sections.get(usize::from(section).checked_sub(1)?)?;
        Some(u64::from(va) + u64::from(offset))
    }

    pub fn matches(&self, id: &DebugId<'_>) -> bool {
        match *id {
            DebugId::Pdb { guid, age, .. } => {
                let info = self.pdb.info();
                // The age the image records is the DBI stream's age; the
                // info stream's age can be higher (it counts every write).
                let dbi_age = self.pdb.dbi().map(|d| d.header.age.get()).ok();
                info.guid() == guid && (dbi_age == Some(age) || info.age() == age)
            }
            // (PDB 2.0, and other formats' identities: not this PDB.)
            _ => false,
        }
    }

    pub fn compilands(&self) -> Result<Vec<Compiland>> {
        let dbi = self.pdb.dbi()?;
        Ok(dbi
            .modules()
            .iter()
            .map(|m| Compiland {
                name: lossy(m.name),
                library: lossy(m.object_name),
            })
            .collect())
    }

    /// Whether any object is rustc's, by its name, or (of the first few
    /// thousand, whose first page is read) its language (see
    /// [`crate::DebugInfo::has_rust`]).
    pub fn has_rust(&self) -> bool {
        const MOST: usize = 4096;
        let Ok(dbi) = self.pdb.dbi() else {
            return false;
        };
        let modules = dbi.modules();
        modules.iter().any(|m| m.name.ends_with(b".rcgu.o"))
            || modules.iter().take(MOST).any(|m| self.is_rust_module(m))
    }

    /// See [`crate::DebugInfo::rust_compilands`].
    pub fn rust_compilands(&self) -> Vec<bool> {
        let Ok(dbi) = self.pdb.dbi() else {
            return Vec::new();
        };
        turbonop_par::map_chunks(dbi.modules(), 64, |part| {
            part.iter().map(|m| self.is_rust_module(m)).collect()
        })
    }

    /// Whether rustc made `module`. (Only its first page is read, which
    /// says so.)
    fn is_rust_module(&self, module: &turbonop_pdb::Module<'_>) -> bool {
        module
            .stream()
            .and_then(|s| self.pdb.msf().stream_range(s, 0, 4096).ok())
            .is_some_and(|data| rust_names::is_rust(&turbonop_pdb::ModuleStream::new(data, module)))
    }

    pub fn contributions(&self) -> Result<Vec<Contribution>> {
        let dbi = self.pdb.dbi()?;
        let contribs = dbi.section_contribs()?;
        let mut out = Vec::with_capacity(contribs.len());
        for c in contribs.iter() {
            let (Ok(offset), Ok(size)) =
                (u32::try_from(c.offset.get()), u64::try_from(c.size.get()))
            else {
                continue;
            };
            let Some(addr) = self.rva(c.section.get(), offset) else {
                continue;
            };
            out.push(Contribution {
                addr,
                size,
                compiland: u32::from(c.module_index.get()),
                characteristics: c.characteristics.get(),
            });
        }
        // The DBI stream sorts by section and offset; sections are sorted by
        // address in every image we have seen, but don't rely on it.
        out.sort_by_key(|c| (c.addr, c.size));
        Ok(out)
    }

    /// The `* Linker *` module's symbols.
    fn linker_symbols(&self, mut f: impl FnMut(Symbol<'_>)) -> Result<()> {
        let dbi = self.pdb.dbi()?;
        let Some(module) = dbi.modules().iter().find(|m| m.name == LINKER_MODULE) else {
            return Ok(());
        };
        let Some(stream) = self.pdb.module_stream(module)? else {
            return Ok(());
        };
        for record in stream.symbols() {
            if let Ok(symbol) = record.parse() {
                f(symbol);
            }
        }
        Ok(())
    }

    pub fn groups(&self) -> Result<Vec<Group>> {
        let mut out = Vec::new();
        self.linker_symbols(|symbol| {
            if let Symbol::CoffGroup {
                size,
                characteristics,
                offset,
                segment,
                name,
            } = symbol
                && let Some(addr) = self.rva(segment, offset)
            {
                out.push(Group {
                    name: lossy(name),
                    addr,
                    size: u64::from(size),
                    characteristics,
                });
            }
        })?;
        out.sort_by_key(|g| (g.addr, g.size));
        Ok(out)
    }

    /// See [`crate::DebugInfo::prepare`].
    pub(crate) fn prepare(&self) {
        if let Ok(types) = self.pdb.types() {
            types.build_offsets();
        }
    }

    /// Which kinds of thing its modules and type stream hold.
    pub fn recorded(&self) -> crate::Recorded {
        let types = self.pdb.types().is_ok_and(|t| !t.is_empty());
        let mut out = crate::Recorded {
            types,
            overriding: types,
            ..crate::Recorded::default()
        };
        if let Ok(dbi) = self.pdb.dbi() {
            for m in dbi.modules().iter().filter(|m| m.stream().is_some()) {
                // (Every module's symbols begin with a signature, and the
                // linker's own module has some whatever else was stripped.)
                out.functions |= m.name != LINKER_MODULE && m.header.sym_byte_size.get() > 4;
                out.lines |= m.header.c13_byte_size.get() > 0 || m.header.c11_byte_size.get() > 0;
            }
        }
        out
    }
}

/// The RVA of `section:offset` (1-based section), given the sections'
/// virtual addresses.
pub(crate) fn rva_in(sections: &[(u32, u32)], section: u16, offset: u32) -> Option<u64> {
    let (va, _) = *sections.get(usize::from(section).checked_sub(1)?)?;
    Some(u64::from(va) + u64::from(offset))
}

fn symbol(kind: SymbolKind, addr: u64, name: &[u8]) -> DebugSymbol {
    DebugSymbol {
        kind,
        addr,
        size: None,
        name: match kind {
            // (As linked.)
            SymbolKind::Public => lossy(name),
            _ => cpp_names::unhashed(lossy(name)),
        },
        compiland: None,
        global: false,
        thread_local: false,
        parent: None,
        function: None,
        type_index: 0,
        flags: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::build::parse_env_block;
    use super::symbols::module_symbols;
    use super::variables::def_range;
    use super::*;

    #[test]
    fn def_ranges() {
        use crate::Place;
        // One section, at RVA 0x1000.
        let sections = [(0x1000u32, 0x1000u32)];
        let range = |offset: u32, len: u16| {
            let mut b = offset.to_le_bytes().to_vec();
            b.extend_from_slice(&1u16.to_le_bytes());
            b.extend_from_slice(&len.to_le_bytes());
            b
        };
        // In rcx (330) from +0x10 for 0x20 bytes, but for a gap at +4 of 2.
        let mut data = 330u16.to_le_bytes().to_vec();
        data.extend_from_slice(&[0, 0]);
        data.extend(range(0x10, 0x20));
        data.extend_from_slice(&4u16.to_le_bytes());
        data.extend_from_slice(&2u16.to_le_bytes());
        let r = def_range(&sections, kind::S_DEFRANGE_REGISTER, &data, (0, 0)).unwrap();
        assert_eq!(
            (r.start, r.end, r.place.clone()),
            (0x1010, 0x1030, Place::Register(330))
        );
        assert_eq!(r.gaps, [(0x1014, 2)]);
        // A field (at 4) in edx (19).
        let mut data = 19u16.to_le_bytes().to_vec();
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(&4u32.to_le_bytes());
        data.extend(range(0, 8));
        let r = def_range(&sections, kind::S_DEFRANGE_SUBFIELD_REGISTER, &data, (0, 0)).unwrap();
        assert_eq!(
            r.place,
            Place::Field {
                register: 19,
                field: 4
            }
        );
        // [rsp+0x40] (335).
        let mut data = 335u16.to_le_bytes().to_vec();
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(&0x40i32.to_le_bytes());
        data.extend(range(0, 8));
        let r = def_range(&sections, kind::S_DEFRANGE_REGISTER_REL, &data, (0, 0)).unwrap();
        assert_eq!(
            r.place,
            Place::Relative {
                register: 335,
                offset: 0x40
            }
        );
        // The frame, over the whole function.
        let r = def_range(
            &sections,
            kind::S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE,
            &(-8i32).to_le_bytes(),
            (0x1000, 0x1080),
        )
        .unwrap();
        assert_eq!(
            (r.start, r.end, r.place),
            (
                0x1000,
                0x1080,
                Place::Frame {
                    offset: -8,
                    param: false
                }
            )
        );
        // DIA programs aren't read; truncated records give nothing; a
        // section not there, nothing.
        assert!(def_range(&sections, kind::S_DEFRANGE, &[1, 2, 3, 4], (0, 0)).is_none());
        for n in 0..data.len() - 1 {
            assert!(
                def_range(&sections, kind::S_DEFRANGE_REGISTER_REL, &data[..n], (0, 0)).is_none()
            );
        }
        assert!(def_range(&[], kind::S_DEFRANGE_REGISTER_REL, &data, (0, 0)).is_none());
    }

    fn record(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
        let mut body = body.to_vec();
        while !(body.len() + 2).is_multiple_of(4) {
            body.push(0);
        }
        out.extend_from_slice(&u16::try_from(body.len() + 2).unwrap().to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&body);
    }

    fn cstr(body: &mut Vec<u8>, s: &str) {
        body.extend_from_slice(s.as_bytes());
        body.push(0);
    }

    fn procedure(out: &mut Vec<u8>, offset: u32, ty: u32, name: &str) {
        let mut b = Vec::new();
        for v in [0u32, 0, 0, 0x10, 0, 0, ty, offset] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&1u16.to_le_bytes());
        b.push(0);
        cstr(&mut b, name);
        record(out, kind::S_GPROC32, &b);
    }

    fn local(out: &mut Vec<u8>, ty: u32, flags: u16, name: &str) {
        let mut b = ty.to_le_bytes().to_vec();
        b.extend_from_slice(&flags.to_le_bytes());
        cstr(&mut b, name);
        record(out, kind::S_LOCAL, &b);
    }

    fn data(out: &mut Vec<u8>, offset: u32, ty: u32, name: &str) {
        let mut b = ty.to_le_bytes().to_vec();
        b.extend_from_slice(&offset.to_le_bytes());
        b.extend_from_slice(&2u16.to_le_bytes());
        cstr(&mut b, name);
        record(out, kind::S_LDATA32, &b);
    }

    fn inline_site(out: &mut Vec<u8>, inlinee: u32) {
        let mut b = Vec::new();
        for v in [0u32, 0, inlinee] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        record(out, kind::S_INLINESITE, &b);
    }

    fn walk(stream: &[u8]) -> Vec<DebugSymbol> {
        let mut out = Vec::new();
        module_symbols(
            &[(0x1000, 0x1000), (0x2000, 0x1000)],
            3,
            SymbolIter::new(stream, 0),
            &mut out,
        );
        out
    }

    #[test]
    fn statics_know_their_functions_and_parameters() {
        let mut s = Vec::new();
        procedure(&mut s, 0x10, 0x1001, "C::f");
        local(&mut s, 0x1002, 1, "this");
        local(&mut s, 0x74, 1, "x");
        local(&mut s, 0x74, 0, "y");
        data(&mut s, 0, 0x74, "counter");
        inline_site(&mut s, 0x1234);
        local(&mut s, 0x22, 1, "p");
        data(&mut s, 4, 0x74, "inner");
        record(&mut s, kind::S_INLINESITE_END, &[]);
        // A block inside the function: still the function's.
        let mut b = vec![0u8; 12];
        b.extend_from_slice(&0x14u32.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        cstr(&mut b, "");
        record(&mut s, kind::S_BLOCK32, &b);
        local(&mut s, 0x74, 1, "not_a_parameter");
        data(&mut s, 8, 0x74, "in_block");
        record(&mut s, kind::S_END, &[]);
        record(&mut s, kind::S_END, &[]);
        data(&mut s, 12, 0x74, "file_scope");
        let out = walk(&s);
        let find = |n: &str| out.iter().find(|d| d.name == n).unwrap();
        let counter = find("counter");
        assert_eq!(counter.addr, 0x2000);
        assert_eq!(counter.parent, Some(0x1010));
        assert_eq!(counter.compiland, Some(3));
        let f = counter.function.as_deref().unwrap();
        assert_eq!((f.name.as_str(), f.ty), ("C::f", TypeRef(0x1001)));
        assert_eq!(f.params, [("x".to_string(), TypeRef(0x74))]);
        // In an inlined copy: the inlinee's (named later, from its id).
        let inner = find("inner");
        assert_eq!(inner.parent, Some(0x1010));
        assert_eq!(inner.flags & INLINEE_PENDING, INLINEE_PENDING);
        let f = inner.function.as_deref().unwrap();
        assert_eq!(f.ty, TypeRef(0x1234));
        assert_eq!(f.params, [("p".to_string(), TypeRef(0x22))]);
        // In a block of the function: the function's, whose parameters
        // are its own scope's only.
        let f = find("in_block").function.as_deref().unwrap();
        assert_eq!(f.name, "C::f");
        assert_eq!(f.params.len(), 1);
        let outside = find("file_scope");
        assert_eq!((outside.parent, outside.function.is_none()), (None, true));
    }

    #[test]
    fn unbalanced_scopes_do_not_panic() {
        let mut s = Vec::new();
        record(&mut s, kind::S_END, &[]);
        record(&mut s, kind::S_INLINESITE_END, &[]);
        data(&mut s, 0, 0x74, "a");
        for _ in 0..1000 {
            inline_site(&mut s, 0x1000);
        }
        data(&mut s, 4, 0x74, "deep");
        let out = walk(&s);
        assert!(
            out.iter()
                .find(|d| d.name == "a")
                .unwrap()
                .function
                .is_none()
        );
        assert!(
            out.iter()
                .find(|d| d.name == "deep")
                .unwrap()
                .function
                .is_some()
        );
    }

    #[test]
    fn last_components() {
        assert_eq!(last_component("A"), "A");
        assert_eq!(last_component("ns::A"), "A");
        assert_eq!(last_component("ns::A<x::y, z>"), "A");
        assert_eq!(last_component("a::B<c::D>::E<f::G>"), "E");
        assert_eq!(last_component(""), "");
        // A lambda's class: nothing outside its brackets.
        assert_eq!(last_component("`f'::`2'::<lambda_1>"), "");
    }

    #[test]
    fn env_block() {
        let data = b"\0cwd\0C:\\src\0cmd\0 /DLL /DEBUG\0\0";
        assert_eq!(
            parse_env_block(data).unwrap(),
            [
                ("cwd".to_string(), "C:\\src".to_string()),
                ("cmd".to_string(), " /DLL /DEBUG".to_string())
            ]
        );
    }

    #[test]
    fn env_block_edge_cases() {
        // Only the flags byte; no terminator.
        assert!(parse_env_block(b"\0").unwrap().is_empty());
        // Terminator right away.
        assert!(parse_env_block(b"\0\0").unwrap().is_empty());
        // Empty input lacks the flags byte.
        assert!(parse_env_block(b"").is_err());
        // A key with no value.
        assert!(parse_env_block(b"\0cwd\0").is_err());
        // A key with no terminator.
        assert!(parse_env_block(b"\0cwd").is_err());
        // An empty value is fine.
        assert_eq!(
            parse_env_block(b"\0src\0\0\0").unwrap(),
            [("src".to_string(), String::new())]
        );
    }
}
