//! A .NET assembly's (or module's) CLI metadata as debug information, with
//! its portable PDB, if it has one: its types are its compilands, their
//! namespaces its libraries, its methods' IL its functions' code, and its
//! PDB's sequence points its source lines.
//!
//! The metadata is in the image: [`DebugInfo::parse`](crate::DebugInfo::parse)
//! reads it from a managed PE image, and a portable PDB from its own file;
//! [`ClrInfo::join`] puts the two together. A PDB alone has its documents
//! and names no method (it numbers them).
//!
//! What the metadata doesn't have, it says: a type's fields have no places
//! unless its layout is explicit (the runtime decides them otherwise:
//! ECMA-335 II.10.1.2), and nothing is inlined (the runtime's compiler
//! does that as it runs).

use std::sync::OnceLock;

use turbonop_clr::signature::{self, TypeSig};
use turbonop_clr::tables::{
    ClassLayoutRow, DocumentRow, FieldLayoutRow, FieldRVARow, FieldRow, GenericParamRow,
    LocalScopeRow, LocalVariableRow, MethodDefRow, ParamRow, StandAloneSigRow, TableId, TypeDefRow,
};
use turbonop_clr::{CliImage, Metadata, Token, pdb};
use turbonop_core::{Error, ErrorKind, Result};
use turbonop_image::DebugId;
use turbonop_pe_image::{CodeView, ImageFile, debug_type};

use crate::clr_native::{NativeCode, definition};
use crate::layout::{Layout, Part, PartKind};
use crate::{
    Compiland, Contribution, Frame, FunctionVariables, LineSpan, Place, Recorded, SourceLines,
    Symbol, SymbolKind, TypeRef, TypeShape, VarRange, Variable,
};

/// The library of types in no namespace.
pub const GLOBAL_NAMESPACE: &str = "[global namespace]";

/// A managed image's metadata, a portable PDB, or both.
pub struct ClrInfo<'data> {
    image: Option<CliImage<'data>>,
    pdb: Option<Metadata<'data>>,
    names: OnceLock<Names>,
    methods: OnceLock<Vec<Method>>,
    native: OnceLock<Option<NativeCode<'data>>>,
}

/// The names of an assembly's types, methods, and fields, each by its row
/// (the first is at index 0).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Names {
    /// `Ns.Outer/Inner`.
    pub types: Vec<String>,
    /// Each type's namespace (its outermost type's), or
    /// [`GLOBAL_NAMESPACE`].
    pub namespaces: Vec<String>,
    /// `Ns.Type::Name<T>(int32, string)`.
    pub methods: Vec<String>,
    /// `Ns.Type::name`.
    pub fields: Vec<String>,
}

/// Where a method's IL is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Method {
    /// Its row in the MethodDef table.
    pub rid: u32,
    /// Its body's address: its header's.
    pub addr: u64,
    /// Its instructions'.
    pub code: u64,
    /// Its instructions' size.
    pub code_size: u64,
    /// The whole body's size: the header, the instructions, and the
    /// exception clauses.
    pub size: u64,
}

/// The row a table's `index`th is: rows count from one. (A table has fewer
/// than 2^24.)
fn row_id(index: usize) -> u32 {
    u32::try_from(index).map_or(u32::MAX, |i| i.saturating_add(1))
}

impl Names {
    /// The names `md` gives.
    pub fn of(md: &Metadata<'_>) -> Self {
        let n = |t| md.tables().rows(t) as usize;
        let types: Vec<String> = turbonop_par::map_range(n(TableId::TypeDef), 1024, |i| {
            let rid = row_id(i);
            md.type_def_name(rid)
                .unwrap_or_else(|_| format!("[TypeDef {rid}]"))
        });
        let namespaces: Vec<String> = turbonop_par::map_range(n(TableId::TypeDef), 1024, |i| {
            let mut t = row_id(i);
            for _ in 0..64 {
                match md.enclosing_type(t) {
                    Some(o) => t = o,
                    None => break,
                }
            }
            let ns = md
                .row::<TypeDefRow>(t)
                .map(|r| md.string(r.type_namespace).into_owned())
                .unwrap_or_default();
            if ns.is_empty() {
                GLOBAL_NAMESPACE.into()
            } else {
                ns
            }
        });
        let type_of = |owner: Option<u32>| match owner
            .and_then(|t| types.get((t as usize).checked_sub(1)?))
        {
            Some(t) => t.clone(),
            None => "[no type]".into(),
        };
        let methods = turbonop_par::map_range(n(TableId::MethodDef), 512, |i| {
            let rid = row_id(i);
            let Some(m) = md.row::<MethodDefRow>(rid) else {
                return String::new();
            };
            let generics: Vec<String> = md
                .generic_params(Token::new(TableId::MethodDef, rid))
                .into_iter()
                .filter_map(|g| md.row::<GenericParamRow>(g))
                .map(|g| md.string(g.name).into_owned())
                .collect();
            let generics = if generics.is_empty() {
                String::new()
            } else {
                format!("<{}>", generics.join(", "))
            };
            let params = md
                .blob(m.signature)
                .and_then(signature::parse_method_sig)
                .map_or_else(
                    |_| "?".into(),
                    |sig| {
                        let mut list: Vec<String> = sig
                            .params
                            .iter()
                            .map(|p| md.type_sig_name(p).unwrap_or_else(|_| "?".into()))
                            .collect();
                        if let Some(s) = sig.sentinel
                            && s <= list.len()
                        {
                            list.insert(s, "...".into());
                        }
                        list.join(", ")
                    },
                );
            format!(
                "{}::{}{generics}({params})",
                type_of(md.method_owner(rid)),
                md.string(m.name)
            )
        });
        let fields = turbonop_par::map_range(n(TableId::Field), 1024, |i| {
            let rid = row_id(i);
            let name = md
                .row::<FieldRow>(rid)
                .map(|f| md.string(f.name).into_owned())
                .unwrap_or_default();
            format!("{}::{name}", type_of(md.field_owner(rid)))
        });
        Self {
            types,
            namespaces,
            methods,
            fields,
        }
    }

    fn name(list: &[String], rid: u32) -> Option<&str> {
        list.get((rid as usize).checked_sub(1)?).map(String::as_str)
    }

    /// Method `rid`'s.
    pub fn method(&self, rid: u32) -> Option<&str> {
        Self::name(&self.methods, rid)
    }

    /// Field `rid`'s.
    pub fn field(&self, rid: u32) -> Option<&str> {
        Self::name(&self.fields, rid)
    }
}

/// The size of a field's initial data, from its type: a primitive's, or a
/// value type's explicit size (ClassLayout).
pub fn field_data_size(md: &Metadata<'_>, field: u32) -> Option<u64> {
    match field_type(md, field)? {
        TypeSig::Primitive(p) => p.size().map(u64::from),
        TypeSig::ValueType(t) if t.table() == Some(TableId::TypeDef) => class_size(md, t.rid()),
        _ => None,
    }
}

/// A field's type.
pub fn field_type(md: &Metadata<'_>, field: u32) -> Option<TypeSig> {
    let f: FieldRow = md.row(field)?;
    signature::parse_field_sig(md.blob(f.signature).ok()?).ok()
}

/// The size a type's declaration gives it (ClassLayout), if it does.
fn class_size(md: &Metadata<'_>, typedef: u32) -> Option<u64> {
    let l: ClassLayoutRow = md.row(md.class_layout(typedef)?)?;
    (l.class_size > 0).then_some(u64::from(l.class_size))
}

/// `TypeAttributes.LayoutMask`, and its `ExplicitLayout`.
const LAYOUT_MASK: u32 = 0x18;
const EXPLICIT_LAYOUT: u32 = 0x10;
/// `FieldAttributes.Static`.
const STATIC: u16 = 0x10;

/// The most a compressed portable PDB may say it holds.
const MAX_EMBEDDED: usize = 1 << 30;

/// The portable PDB embedded in `pe` (its debug directory's entry: `MPDB`,
/// its size, and it deflated), if it has one that inflates.
pub fn embedded_pdb(pe: &ImageFile<'_>) -> Option<Vec<u8>> {
    let entries = pe.debug_directories().ok()?;
    let entry = entries
        .iter()
        .find(|d| d.kind.get() == debug_type::EMBEDDED_PDB)?;
    let start = usize::try_from(entry.pointer_to_raw_data.get()).ok()?;
    let len = usize::try_from(entry.size_of_data.get()).ok()?;
    let data = pe.data().get(start..start.checked_add(len)?)?;
    let (head, deflated) = data.split_first_chunk::<8>()?;
    let (magic, size) = head.split_first_chunk::<4>()?;
    let size = u32::from_le_bytes(size.try_into().ok()?) as usize;
    if magic != b"MPDB" || size > MAX_EMBEDDED {
        return None;
    }
    let pdb = miniz_oxide::inflate::decompress_to_vec_with_limit(deflated, size).ok()?;
    (pdb.len() == size).then_some(pdb)
}

impl<'data> ClrInfo<'data> {
    /// What `data` holds: a managed PE image's metadata, or a portable PDB.
    ///
    /// # Errors
    ///
    /// If it is neither, or is damaged.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        if turbonop_clr::pdb::is_metadata_file(data) {
            let md = Metadata::parse(data)?;
            if !pdb::is_pdb(&md) {
                return Err(Error::new(ErrorKind::Unsupported, 0, "not a portable PDB"));
            }
            return Ok(Self::new(None, Some(md)));
        }
        Self::of_image(&ImageFile::parse(data)?)
    }

    /// The metadata of the managed image `pe`.
    ///
    /// # Errors
    ///
    /// If it isn't managed, or its metadata is damaged.
    pub fn of_image(pe: &ImageFile<'data>) -> Result<Self> {
        let cli = CliImage::parse(pe)?.ok_or(Error::new(
            ErrorKind::Unsupported,
            0,
            "not a managed image (no CLI header)",
        ))?;
        Ok(Self::new(Some(cli), None))
    }

    fn new(image: Option<CliImage<'data>>, pdb: Option<Metadata<'data>>) -> Self {
        Self {
            image,
            pdb,
            names: OnceLock::new(),
            methods: OnceLock::new(),
            native: OnceLock::new(),
        }
    }

    /// This one, with the metadata of the managed image `pe`, whose PDB it
    /// is.
    ///
    /// # Errors
    ///
    /// As [`ClrInfo::of_image`].
    pub fn join(self, pe: &ImageFile<'data>) -> Result<Self> {
        let of_image = Self::of_image(pe)?;
        Ok(Self::new(of_image.image, self.pdb))
    }

    /// The managed image, if this is more than its PDB.
    pub fn image(&self) -> Option<&CliImage<'data>> {
        self.image.as_ref()
    }

    /// The portable PDB, if there is one.
    pub fn pdb(&self) -> Option<&Metadata<'data>> {
        self.pdb.as_ref()
    }

    fn metadata(&self) -> Option<&Metadata<'data>> {
        self.image.as_ref().map(CliImage::metadata)
    }

    /// The names of the image's types and their members.
    pub fn names(&self) -> &Names {
        turbonop_par::once(&self.names, || {
            self.metadata().map(Names::of).unwrap_or_default()
        })
    }

    /// The methods with IL, by address (of several at one, the first by
    /// row).
    pub fn methods(&self) -> &[Method] {
        let methods: &Vec<Method> = turbonop_par::once(&self.methods, || {
            let Some(cli) = &self.image else {
                return Vec::new();
            };
            let bodies = cli.method_bodies();
            let mut all: Vec<Method> = bodies
                .iter()
                .filter_map(|(rid, body)| {
                    let body = body.as_ref().ok()?;
                    let addr = u64::from(cli.metadata().row::<MethodDefRow>(*rid)?.rva);
                    Some(Method {
                        rid: *rid,
                        addr,
                        code: addr + u64::from(body.header_size),
                        code_size: body.code.len() as u64,
                        size: u64::from(body.size),
                    })
                })
                .collect();
            all.sort_by_key(|m| (m.addr, m.rid));
            all.dedup_by_key(|m| m.addr);
            all
        });
        methods
    }

    /// The method whose row is `rid`, if it has IL.
    fn method(&self, rid: u32) -> Option<Method> {
        let cli = self.image.as_ref()?;
        let addr = u64::from(cli.metadata().row::<MethodDefRow>(rid)?.rva);
        let all = self.methods();
        let i = all.binary_search_by_key(&addr, |m| m.addr).ok()?;
        // (Of several with one body, its own sequence points.)
        all.get(i).map(|&m| Method { rid, ..m })
    }

    /// The method whose body `addr` is in.
    pub fn method_at(&self, addr: u64) -> Option<&Method> {
        let all = self.methods();
        let i = all.partition_point(|m| m.addr <= addr).checked_sub(1)?;
        all.get(i).filter(|m| addr - m.addr < m.size)
    }

    /// The image's native code, if it is ReadyToRun.
    pub fn native(&self) -> Option<&NativeCode<'data>> {
        self.native
            .get_or_init(|| NativeCode::of(self.image.as_ref()?))
            .as_ref()
    }

    pub(crate) fn matches(&self, id: &DebugId<'_>) -> bool {
        let DebugId::Pdb { guid, .. } = id else {
            return false;
        };
        if let Some(pdb) = &self.pdb {
            return pdb.pdb().is_some_and(|p| p.id[..16] == guid[..]);
        }
        // (An image's own metadata is of every PDB it names.)
        self.image.as_ref().is_some_and(|i| {
            let mut records = i.pe().debug_entries().filter_map(|e| e.codeview());
            records.any(|r| matches!(r, CodeView::Rsds { guid: g, .. } if g == *guid))
        })
    }

    pub(crate) fn recorded(&self) -> Recorded {
        Recorded {
            functions: self.image.is_some(),
            lines: self.pdb.is_some(),
            types: self.image.is_some(),
            overriding: false,
        }
    }

    /// Its types.
    pub(crate) fn compilands(&self) -> Vec<Compiland> {
        let names = self.names();
        let each = names.types.iter().zip(&names.namespaces);
        each.map(|(name, namespace)| Compiland {
            name: name.clone(),
            library: namespace.clone(),
        })
        .collect()
    }

    /// Its methods' IL and its fields' initial data, each its type's.
    pub(crate) fn contributions(&self) -> Vec<Contribution> {
        let of = |s: Symbol| {
            Some(Contribution {
                addr: s.addr,
                size: s.size?,
                compiland: s.compiland?,
                characteristics: 0,
            })
        };
        self.symbols().into_iter().filter_map(of).collect()
    }

    /// The compiland a type (its row) is.
    fn compiland(&self, typedef: Option<u32>) -> Option<u32> {
        let i = typedef?.checked_sub(1)?;
        ((i as usize) < self.names().types.len()).then_some(i)
    }

    /// Its methods with IL, and its fields with initial data.
    pub(crate) fn symbols(&self) -> Vec<Symbol> {
        let Some(md) = self.metadata() else {
            return Vec::new();
        };
        let names = self.names();
        let symbol = |kind, addr, size, name: &str, owner, token: Token| Symbol {
            kind,
            addr,
            size: Some(size),
            name: name.to_string(),
            compiland: self.compiland(owner),
            global: true,
            thread_local: false,
            parent: None,
            function: None,
            type_index: u64::from(token.0),
            flags: 0,
        };
        let mut out: Vec<Symbol> = self
            .methods()
            .iter()
            .filter_map(|m| {
                let name = names.method(m.rid)?;
                let token = Token::new(TableId::MethodDef, m.rid);
                let owner = md.method_owner(m.rid);
                Some(symbol(
                    SymbolKind::Function,
                    m.addr,
                    m.size,
                    name,
                    owner,
                    token,
                ))
            })
            .collect();
        for (_, r) in md.tables().iter::<FieldRVARow>() {
            if r.rva != 0
                && let Some(size) = field_data_size(md, r.field)
                && let Some(name) = names.field(r.field)
            {
                let token = Token::new(TableId::Field, r.field);
                let owner = md.field_owner(r.field);
                let addr = u64::from(r.rva);
                out.push(symbol(SymbolKind::Data, addr, size, name, owner, token));
            }
        }
        if let Some(native) = self.native() {
            for (i, f) in native.functions().iter().enumerate() {
                let range = native.range(i);
                let method = native.method_of(i);
                let token = method.and_then(|m| definition(md, &m.method));
                let owner = token.and_then(|t| md.method_owner(t.rid()));
                let size = range.end - range.start;
                let token = token.unwrap_or(Token(0));
                out.push(symbol(
                    SymbolKind::Function,
                    range.start,
                    size,
                    &f.name,
                    owner,
                    token,
                ));
            }
        }
        out.sort_by(|a, b| (a.addr, a.kind, &a.name).cmp(&(b.addr, b.kind, &b.name)));
        out
    }

    /// A method's sequence points that have a source, each with how far it
    /// goes: (IL offset, size, document, line). Hidden ones end the one
    /// before.
    fn points(&self, method: &Method) -> Vec<(u64, u64, u32, u32)> {
        let Some(pdb) = &self.pdb else {
            return Vec::new();
        };
        let Ok(Some(found)) = pdb::method_sequence_points(pdb, method.rid) else {
            return Vec::new();
        };
        let points = &found.points;
        let mut out = Vec::with_capacity(points.len());
        for (i, p) in points.iter().enumerate() {
            let start = u64::from(p.il_offset);
            let end = points
                .get(i + 1)
                .map_or(method.code_size, |n| u64::from(n.il_offset))
                .min(method.code_size);
            if !p.is_hidden() && end > start {
                out.push((start, end - start, p.document, p.start_line));
            }
        }
        out
    }

    /// Its PDB's sequence points, at their instructions' addresses. (A
    /// method's header is its first line's; its exception clauses are
    /// none's.)
    pub(crate) fn source_lines(&self) -> SourceLines {
        let Some(pdb) = &self.pdb else {
            return SourceLines::default();
        };
        let files = (1..=pdb.tables().rows(TableId::Document))
            .map(|d| {
                let row = pdb.row::<DocumentRow>(d);
                row.and_then(|r| pdb::document_name(pdb, r.name).ok())
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>();
        let md = self.metadata();
        let per = turbonop_par::map(self.methods(), 256, |m| {
            let compiland = self.compiland(md.and_then(|md| md.method_owner(m.rid)));
            let span = |(at, size, document, line): (u64, u64, u32, u32)| {
                let file = document.checked_sub(1)?;
                ((file as usize) < files.len()).then_some(LineSpan {
                    addr: m.code + at,
                    size,
                    file,
                    line,
                    compiland: compiland.unwrap_or(0),
                })
            };
            let points = self.points(m);
            let header = points.first().and_then(|&(_, _, document, line)| {
                let first = span((0, m.code - m.addr, document, line))?;
                Some(LineSpan {
                    addr: m.addr,
                    ..first
                })
            });
            let spans = points.into_iter().filter_map(span);
            header.into_iter().chain(spans).collect::<Vec<_>>()
        });
        let mut spans: Vec<LineSpan> = per.into_iter().flatten().collect();
        spans.extend(self.native_lines(files.len()));
        spans.sort_by_key(|s| s.addr);
        SourceLines { files, spans }
    }

    /// The source lines of the native code of function `index`: (address,
    /// size, document, line).
    fn native_points(&self, index: usize) -> Vec<(u64, u64, u32, u32)> {
        let Some((native, md)) = self.native().zip(self.metadata()) else {
            return Vec::new();
        };
        let method = native
            .method_of(index)
            .and_then(|m| definition(md, &m.method));
        // (Its IL's, of which the image may have none: a method's of an
        // assembly this one was compiled with.)
        let Some(method) = method.and_then(|t| self.method(t.rid())) else {
            return Vec::new();
        };
        let points = self.points(&method);
        let start = native.range(index).start;
        let of = |(at, size, il): (u64, u64, u32)| {
            let il = u64::from(il);
            let after = points.partition_point(|p| p.0 <= il);
            let p = points.get(after.checked_sub(1)?)?;
            (il - p.0 < p.1).then_some((start + at, size, p.2, p.3))
        };
        native.il_of(index).into_iter().filter_map(of).collect()
    }

    /// The source lines of the native code, whose files are the first
    /// `files` documents.
    fn native_lines(&self, files: usize) -> Vec<LineSpan> {
        let Some((native, md)) = self.native().zip(self.metadata()) else {
            return Vec::new();
        };
        let all = turbonop_par::map_range(native.functions().len(), 256, |i| {
            let method = native.method_of(i).and_then(|m| definition(md, &m.method));
            let compiland = self.compiland(method.and_then(|t| md.method_owner(t.rid())));
            let points = self.native_points(i).into_iter();
            let spans = points.filter_map(|(addr, size, document, line)| {
                let file = document.checked_sub(1)?;
                ((file as usize) < files).then_some(LineSpan {
                    addr,
                    size,
                    file,
                    line,
                    compiland: compiland.unwrap_or(0),
                })
            });
            spans.collect::<Vec<_>>()
        });
        all.into_iter().flatten().collect()
    }

    /// The frame of the native code at `addr`.
    fn native_frame(&self, addr: u64) -> Option<Frame> {
        let native = self.native()?;
        let index = native.function_at(addr)?;
        let points = self.native_points(index);
        let place = points.iter().find(|p| addr >= p.0 && addr - p.0 < p.1);
        let place = place.and_then(|&(.., document, line)| {
            let file = pdb::document_row_name(self.pdb.as_ref()?, document).ok()??;
            Some((file, line))
        });
        let (file, line) = place.unzip();
        Some(Frame {
            function: native.functions().get(index)?.name.clone(),
            decorated: false,
            start: Some(native.range(index).start),
            file,
            line: line.unwrap_or(0),
            inlined: false,
        })
    }

    pub(crate) fn frames(&self, addr: u64) -> Vec<Frame> {
        let Some(method) = self.method_at(addr) else {
            return self.native_frame(addr).into_iter().collect();
        };
        let points = self.points(method);
        // (Its header is its first line's.)
        let point = match addr.checked_sub(method.code) {
            Some(at) => points.iter().find(|p| at >= p.0 && at - p.0 < p.1),
            None => points.first(),
        };
        let place = point.and_then(|&(.., document, line)| {
            let file = pdb::document_row_name(self.pdb.as_ref()?, document).ok()??;
            Some((file, line))
        });
        let (file, line) = place.unzip();
        vec![Frame {
            function: self
                .names()
                .method(method.rid)
                .unwrap_or_default()
                .to_string(),
            decorated: false,
            start: Some(method.addr),
            file,
            line: line.unwrap_or(0),
            inlined: false,
        }]
    }

    /// The parameters and locals of the method at `addr`: each in its slot,
    /// over the whole method (a local, over its scope, if the PDB says; its
    /// name, only the PDB does).
    pub(crate) fn variables(&self, addr: u64) -> Option<FunctionVariables> {
        let cli = self.image.as_ref()?;
        let md = cli.metadata();
        let all = self.methods();
        let i = all.binary_search_by_key(&addr, |m| m.addr).ok()?;
        let m = all[i];
        let row: MethodDefRow = md.row(m.rid)?;
        let sig = md
            .blob(row.signature)
            .and_then(signature::parse_method_sig)
            .ok()?;
        let end = m.code + m.code_size;
        let whole = (m.code, end);
        let variable = |name: String, ty: String, param, slot, (start, end)| Variable {
            name,
            type_index: 0,
            type_name: Some(ty),
            param,
            inlined: false,
            ranges: vec![VarRange {
                start,
                end,
                gaps: Vec::new(),
                place: Place::Slot { slot, param },
            }],
        };
        let mut variables = Vec::new();
        let mut first = 0;
        if sig.has_this() && !sig.explicit_this() {
            let owner = md
                .method_owner(m.rid)
                .and_then(|t| md.type_def_name(t).ok());
            let ty = owner.unwrap_or_default();
            variables.push(variable("this".into(), ty, true, 0, whole));
            first = 1;
        }
        let names: turbonop_hash::Map<u32, String> = md
            .method_params(m.rid)
            .filter_map(|p| md.row::<ParamRow>(p))
            .map(|p| (u32::from(p.sequence), md.string(p.name).into_owned()))
            .collect();
        for (n, ty) in (0u32..).zip(&sig.params) {
            let name = names.get(&(n + 1)).filter(|n| !n.is_empty()).cloned();
            let ty = md.type_sig_name(ty).unwrap_or_else(|_| "?".into());
            let slot = first + n;
            let name = name.unwrap_or_else(|| format!("A_{slot}"));
            variables.push(variable(name, ty, true, slot, whole));
        }
        let body = cli.method_body(m.rid).ok()??;
        let locals = (body.local_var_sig.table() == Some(TableId::StandAloneSig))
            .then(|| md.row::<StandAloneSigRow>(body.local_var_sig.rid()))
            .flatten()
            .and_then(|s| {
                let blob = md.blob(s.signature).ok()?;
                signature::parse_local_sig(blob).ok()
            })
            .unwrap_or_default();
        // (Compilers use a slot again for another scope's local.)
        let mut named = vec![false; locals.len()];
        let type_of = |slot: u32| {
            let ty = locals.get(slot as usize)?;
            Some(md.type_sig_name(ty).unwrap_or_else(|_| "?".into()))
        };
        if let Some(pdb) = &self.pdb {
            for scope in pdb.local_scopes(m.rid) {
                let Some(s) = pdb.row::<LocalScopeRow>(scope) else {
                    continue;
                };
                let start = m.code.saturating_add(u64::from(s.start_offset)).min(end);
                let stop = start.saturating_add(u64::from(s.length)).min(end);
                for v in pdb.scope_variables(scope) {
                    let Some(v) = pdb.row::<LocalVariableRow>(v) else {
                        continue;
                    };
                    let slot = u32::from(v.index);
                    let Some(ty) = type_of(slot) else { continue };
                    named[slot as usize] = true;
                    let name = pdb.string(v.name).into_owned();
                    variables.push(variable(name, ty, false, slot, (start, stop)));
                }
            }
        }
        for (slot, named) in (0u32..).zip(named) {
            if !named && let Some(ty) = type_of(slot) {
                variables.push(variable(format!("V_{slot}"), ty, false, slot, whole));
            }
        }
        Some(FunctionVariables {
            start: m.addr,
            end: m.addr + m.size,
            variables,
            ..FunctionVariables::default()
        })
    }

    /// A type (its token), a method, or a field, as a type is named.
    pub(crate) fn type_name(&self, ty: TypeRef) -> String {
        let (Some(md), Ok(token)) = (self.metadata(), u32::try_from(ty.0)) else {
            return String::new();
        };
        let token = Token(token);
        match token.table() {
            Some(TableId::Field) => field_type(md, token.rid())
                .and_then(|t| md.type_sig_name(&t).ok())
                .unwrap_or_default(),
            Some(TableId::TypeDef | TableId::TypeRef | TableId::TypeSpec) => {
                md.type_token_name(token)
            }
            _ => String::new(),
        }
    }

    pub(crate) fn type_shape(&self, ty: TypeRef) -> TypeShape {
        match self.typedef(ty) {
            Some(rid) => TypeShape::Udt {
                name: Names::name(&self.names().types, rid)
                    .unwrap_or_default()
                    .to_string(),
            },
            None => TypeShape::Unknown,
        }
    }

    /// The type definition `ty` is, by its row.
    fn typedef(&self, ty: TypeRef) -> Option<u32> {
        let md = self.metadata()?;
        let token = Token(u32::try_from(ty.0).ok()?);
        (token.table() == Some(TableId::TypeDef) && md.has_row(token)).then(|| token.rid())
    }

    pub(crate) fn type_size(&self, ty: TypeRef) -> Option<u64> {
        let md = self.metadata()?;
        let token = Token(u32::try_from(ty.0).ok()?);
        match token.table()? {
            TableId::TypeDef => class_size(md, token.rid()),
            TableId::Field => field_data_size(md, token.rid()),
            _ => None,
        }
    }

    /// A type's fields with their declared types: where they are, if its
    /// layout is explicit.
    pub(crate) fn layout(&self, ty: TypeRef) -> Option<Layout> {
        let rid = self.typedef(ty)?;
        let md = self.metadata()?;
        let row: TypeDefRow = md.row(rid)?;
        let name = Names::name(&self.names().types, rid)?.to_string();
        let explicit = row.flags & LAYOUT_MASK == EXPLICIT_LAYOUT;
        let mut parts = Vec::new();
        let base = row.extends;
        if !base.is_null() {
            let base = base.token_or_null();
            let base_name = md.type_token_name(base);
            let implied = ["System.Object", "System.ValueType"];
            if !implied
                .iter()
                .any(|i| base_name.ends_with(&format!("]{i}")))
            {
                let mut part = Part::new(0, 0, PartKind::Base);
                part.type_name = base_name;
                if base.table() == Some(TableId::TypeDef) {
                    part.ty = TypeRef(u64::from(base.0));
                }
                parts.push(part);
            }
        }
        let mut known = explicit && parts.is_empty();
        let mut end = 0u64;
        for f in md.type_fields(rid) {
            let Some(field) = md.row::<FieldRow>(f) else {
                continue;
            };
            if field.flags & STATIC != 0 {
                continue;
            }
            let sig = field_type(md, f);
            let size = field_data_size(md, f);
            let offset = md
                .field_layout(f)
                .and_then(|l| md.row::<FieldLayoutRow>(l))
                .map(|l| u64::from(l.offset));
            known &= size.is_some() && offset.is_some();
            let mut part = Part::new(offset.unwrap_or(0), size.unwrap_or(0), PartKind::Member);
            part.name = md.string(field.name).into_owned();
            part.type_name = sig
                .as_ref()
                .and_then(|t| md.type_sig_name(t).ok())
                .unwrap_or_else(|| "?".into());
            if let Some(TypeSig::ValueType(t)) = sig
                && t.table() == Some(TableId::TypeDef)
            {
                part.ty = TypeRef(u64::from(t.0));
            }
            end = end.max(part.offset + part.size);
            parts.push(part);
        }
        let declared = class_size(md, rid);
        // (Without a size of its own, an explicit layout's is its fields',
        // rounded up as the runtime aligns it: at least that much.)
        let size = declared.unwrap_or(0).max(end);
        // (One of a size and no fields is data that nothing here describes:
        // none of it is known to be padding.)
        let mut layout = if known && declared.is_some() && !parts.is_empty() {
            parts.sort_by_key(|p| p.offset);
            let union = is_union(&parts);
            crate::layout::fill(name, size, union, parts)
        } else {
            let mut layout = crate::layout::fill(name, size, false, Vec::new());
            layout.parts = parts;
            layout.padding = 0;
            layout.incomplete = true;
            layout
        };
        layout.ty = ty;
        layout.key.clone_from(&layout.name);
        layout.placed = explicit;
        layout.sized = declared.is_some() && explicit;
        Some(layout)
    }

    /// Every type's (see [`ClrInfo::layout`]) but the enumerations', the
    /// interfaces', and `<Module>`.
    pub(crate) fn layouts(&self) -> Vec<Layout> {
        let Some(md) = self.metadata() else {
            return Vec::new();
        };
        /// `TypeAttributes.Interface`.
        const INTERFACE: u32 = 0x20;
        let rows = md.tables().rows(TableId::TypeDef) as usize;
        let of = |i: usize| {
            // (The first is `<Module>`, whose members are the module's.)
            let rid = u32::try_from(i + 1).ok().filter(|&r| r > 1)?;
            let row: TypeDefRow = md.row(rid)?;
            if row.flags & INTERFACE != 0
                || md
                    .type_token_name(row.extends.token_or_null())
                    .ends_with("]System.Enum")
            {
                return None;
            }
            let token = Token::new(TableId::TypeDef, rid);
            self.layout(TypeRef(u64::from(token.0)))
        };
        turbonop_par::map_range(rows, 256, of)
            .into_iter()
            .flatten()
            .collect()
    }
}

/// Whether each of `parts` is at the start, as a union's are.
fn is_union(parts: &[Part]) -> bool {
    parts.len() > 1 && parts.iter().all(|p| p.offset == 0)
}
