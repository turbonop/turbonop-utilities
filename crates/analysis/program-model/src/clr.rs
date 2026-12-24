//! .NET images: a size model and symbols from the CLI metadata (as
//! [`crate::map`] makes them from a linker map), for images that have no
//! PDB to say who contributed what.
//!
//! Each type is a compiland (`Ns.Outer/Inner`), in a library that is its
//! namespace (`[global namespace]` for none), and owns:
//!
//! - its methods' IL bodies (a symbol each, `Ns.Type::Name(int32, string)`)
//!   and its fields' initial data (FieldRVA);
//! - its metadata rows: its TypeDef row, its fields', methods', and
//!   parameters' rows, its properties, events, interfaces, overrides,
//!   generic parameters, layouts, constants, marshalling, P/Invoke, and
//!   the custom attributes on any of them; and its methods' local
//!   signatures (StandAloneSig);
//! - the heap entries (strings, blobs, user strings) that only it refers
//!   to. An entry two owners (or any row no type owns) refer to is the
//!   heap's.
//!
//! What a member owns is a symbol named `[metadata] <member>` (kind
//! [`SymbolKind::ClrMetadata`]), charged to the member's label, as a
//! function's unwind data is. What no type owns is named for what it is:
//! a table's rows (`[CLR metadata: TypeRef]`), a heap's shared entries
//! (`[CLR heap: #Strings]`), the metadata's headers, the CLI header,
//! each embedded resource (`[CLR resource: Name]`), the strong-name
//! signature, v-table fixups, and a ReadyToRun image's header and sections.
//!
//! A ReadyToRun image's native code isn't charged to its methods yet: its
//! sections are labeled as wholes.

use turbonop_hash::Map as HashMap;

use turbonop_clr::tables::{ColumnKind, FieldRVARow, MethodDefRow, TableId};
use turbonop_clr::{CliImage, CodedIndex, Metadata, Token, signature};
use turbonop_core::{Error, ErrorKind, Result};
use turbonop_debuginfo::clr_backend::{Names, field_data_size};
use turbonop_debuginfo::{Compiland, Contribution, Group as DebugGroup};
use turbonop_image::AnyImage;
use turbonop_isa::{Format as _, Isa as _};
use turbonop_msil::{MetadataNames, Msil, Syntax};

use crate::builder::{Identity, Origins};
use crate::pe::PeImage;
use crate::symbols::{Symbol, SymbolKind};
use crate::{Model, Size};

/// The library of types in no namespace.
pub use turbonop_debuginfo::clr_backend::GLOBAL_NAMESPACE;

/// The library of what no type owns.
pub const CLR_LIBRARY: &str = "[CLR]";

/// Whether `data` is a managed PE image (one with CLI metadata that reads).
pub fn is_managed(data: &[u8]) -> bool {
    matches!(CliImage::parse_bytes(data), Ok(Some(_)))
}

/// Who owns a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Owner {
    Type(u32),
    Method(u32),
    Field(u32),
    /// More than one owner, or none.
    Shared,
}

impl Owner {
    fn merge(self, other: Owner) -> Owner {
        if self == other { self } else { Owner::Shared }
    }
}

/// What a range is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum What {
    /// A method's IL body.
    Code(u32),
    /// A field's initial data.
    Data(u32),
    /// An owner's metadata.
    Meta(Owner),
    /// A structure no type owns: its index in the structure names, and
    /// its kind.
    Structure(u32, SymbolKind),
}

struct Piece {
    rva: u64,
    len: u64,
    what: What,
}

/// Which members belong to which types, from the metadata.
struct Owners<'m, 'd> {
    md: &'m Metadata<'d>,
    param_method: Vec<u32>,
    property_type: Vec<u32>,
    event_type: Vec<u32>,
    local_sig_method: HashMap<u32, Owner>,
}

impl<'m, 'd> Owners<'m, 'd> {
    fn new(md: &'m Metadata<'d>) -> Self {
        let rows = |t| md.tables().rows(t) as usize + 1;
        let mut param_method = vec![0; rows(TableId::Param)];
        for m in 1..=md.tables().rows(TableId::MethodDef) {
            for p in md.method_params(m) {
                if let Some(slot) = param_method.get_mut(p as usize) {
                    *slot = m;
                }
            }
        }
        let mut property_type = vec![0; rows(TableId::Property)];
        let mut event_type = vec![0; rows(TableId::Event)];
        for t in 1..=md.tables().rows(TableId::TypeDef) {
            for p in md.type_properties(t) {
                if let Some(slot) = property_type.get_mut(p as usize) {
                    *slot = t;
                }
            }
            for e in md.type_events(t) {
                if let Some(slot) = event_type.get_mut(e as usize) {
                    *slot = t;
                }
            }
        }
        Self {
            md,
            param_method,
            property_type,
            event_type,
            local_sig_method: HashMap::default(),
        }
    }

    fn of_list(list: &[u32], rid: u32, wrap: fn(u32) -> Owner) -> Owner {
        match list.get(rid as usize) {
            Some(&o) if o != 0 => wrap(o),
            _ => Owner::Shared,
        }
    }

    /// Who owns what `token` names.
    fn of_token(&self, token: Token, depth: u32) -> Owner {
        let md = self.md;
        if !md.has_row(token) || depth > 4 {
            return Owner::Shared;
        }
        let rid = token.rid();
        match token.table() {
            Some(TableId::TypeDef) => Owner::Type(rid),
            Some(TableId::MethodDef) => Owner::Method(rid),
            Some(TableId::Field) => Owner::Field(rid),
            Some(TableId::Param) => Self::of_list(&self.param_method, rid, Owner::Method),
            Some(TableId::Property) => Self::of_list(&self.property_type, rid, Owner::Type),
            Some(TableId::Event) => Self::of_list(&self.event_type, rid, Owner::Type),
            Some(TableId::InterfaceImpl) => md
                .tables()
                .column(TableId::InterfaceImpl, rid, 0)
                .map_or(Owner::Shared, |c| {
                    self.of_token(Token::new(TableId::TypeDef, c), depth + 1)
                }),
            Some(TableId::GenericParam) => md
                .tables()
                .column(TableId::GenericParam, rid, 2)
                .map_or(Owner::Shared, |c| {
                    let owner = CodedIndex::new(turbonop_clr::CodedIndexKind::TypeOrMethodDef, c);
                    self.of_token(owner.token_or_null(), depth + 1)
                }),
            Some(TableId::GenericParamConstraint) => md
                .tables()
                .column(TableId::GenericParamConstraint, rid, 0)
                .map_or(Owner::Shared, |g| {
                    self.of_token(Token::new(TableId::GenericParam, g), depth + 1)
                }),
            _ => Owner::Shared,
        }
    }

    fn of_coded(&self, table: TableId, rid: u32, column: usize) -> Owner {
        let Some(raw) = self.md.tables().column(table, rid, column) else {
            return Owner::Shared;
        };
        let ColumnKind::Coded(kind) = table.columns()[column].kind else {
            return Owner::Shared;
        };
        let c = CodedIndex::new(kind, raw);
        if c.is_null() {
            return Owner::Shared;
        }
        self.of_token(c.token_or_null(), 0)
    }

    fn of_column(&self, table: TableId, rid: u32, column: usize, target: TableId) -> Owner {
        self.md
            .tables()
            .column(table, rid, column)
            .map_or(Owner::Shared, |r| self.of_token(Token::new(target, r), 0))
    }

    /// Who owns row `rid` of `table`.
    fn of_row(&self, table: TableId, rid: u32) -> Owner {
        use TableId as T;
        match table {
            T::TypeDef
            | T::MethodDef
            | T::Field
            | T::Param
            | T::Property
            | T::Event
            | T::InterfaceImpl
            | T::GenericParam
            | T::GenericParamConstraint => self.of_token(Token::new(table, rid), 0),
            T::Constant => self.of_coded(table, rid, 1),
            T::CustomAttribute | T::FieldMarshal | T::ImplMap => {
                self.of_coded(table, rid, if table == T::ImplMap { 1 } else { 0 })
            }
            T::DeclSecurity => self.of_coded(table, rid, 1),
            T::ClassLayout => self.of_column(table, rid, 2, T::TypeDef),
            T::FieldLayout | T::FieldRVA => self.of_column(table, rid, 1, T::Field),
            T::EventMap | T::PropertyMap | T::MethodImpl | T::NestedClass => {
                self.of_column(table, rid, 0, T::TypeDef)
            }
            T::MethodSemantics => self.of_column(table, rid, 1, T::MethodDef),
            T::StandAloneSig => self
                .local_sig_method
                .get(&rid)
                .copied()
                .unwrap_or(Owner::Shared),
            _ => Owner::Shared,
        }
    }
}

/// The NUL-terminated runs of `#Strings`: their starts, sorted.
fn string_runs(heap: &[u8]) -> Vec<u32> {
    let mut starts = Vec::new();
    let mut at = 0usize;
    while at < heap.len() {
        starts.push(at as u32);
        at += heap[at..]
            .iter()
            .position(|&b| b == 0)
            .map_or(heap.len() - at, |n| n + 1);
    }
    starts
}

fn blob_extent(heap: &[u8], at: u32) -> Option<u64> {
    let rest = heap.get(at as usize..)?;
    let (len, n) = turbonop_clr::reader::decode_compressed_u32(rest)?;
    let end = n as u64 + u64::from(len);
    (end <= rest.len() as u64).then_some(end)
}

struct Builder {
    pieces: Vec<Piece>,
    structures: Vec<String>,
    structure_index: HashMap<String, u32>,
}

impl Builder {
    fn structure(&mut self, name: &str) -> u32 {
        if let Some(&i) = self.structure_index.get(name) {
            return i;
        }
        let i = self.structures.len() as u32;
        self.structures.push(name.to_string());
        self.structure_index.insert(name.to_string(), i);
        i
    }

    fn add(&mut self, rva: u64, len: u64, what: What) {
        if len > 0 {
            self.pieces.push(Piece { rva, len, what });
        }
    }

    fn add_structure(&mut self, rva: u64, len: u64, name: &str, kind: SymbolKind) {
        let s = self.structure(name);
        self.add(rva, len, What::Structure(s, kind));
    }

    /// Labels what isn't yet labeled in `[rva, rva + len)` as `name`.
    fn fill(&mut self, rva: u64, len: u64, name: &str, kind: SymbolKind) {
        let end = rva.saturating_add(len);
        let mut covered: Vec<(u64, u64)> = self
            .pieces
            .iter()
            .filter(|p| p.rva < end && p.rva + p.len > rva)
            .map(|p| (p.rva, p.rva + p.len))
            .collect();
        covered.sort_unstable();
        let mut at = rva;
        let mut gaps = Vec::new();
        for (s, e) in covered {
            if s > at {
                gaps.push((at, s));
            }
            at = at.max(e);
        }
        if at < end {
            gaps.push((at, end));
        }
        for (s, e) in gaps {
            self.add_structure(s, e - s, name, kind);
        }
    }
}

/// The metadata's pieces: every table's rows, and every heap's entries,
/// by owner.
fn metadata_pieces(
    cli: &CliImage<'_>,
    owners: &Owners<'_, '_>,
    user_strings: &HashMap<u32, Owner>,
    b: &mut Builder,
) {
    let md = cli.metadata();
    let base = u64::from(cli.header().metadata.rva);
    let tables = md.tables();
    // Heap entries' owners, from every row that refers to them.
    let strings = md.strings().data();
    let runs = string_runs(strings);
    let mut string_owner: HashMap<u32, Owner> = HashMap::default();
    let mut blob_owner: HashMap<u32, Owner> = HashMap::default();
    if let Some(ts) = md.tables_stream() {
        let ts_at = base + u64::from(ts.offset);
        let first = TableId::ALL
            .iter()
            .map(|&t| tables.layout(t))
            .filter(|l| l.rows > 0)
            .map(|l| l.offset)
            .min()
            .unwrap_or(tables.end());
        b.add_structure(
            ts_at,
            u64::from(first),
            "[CLR metadata: tables header]",
            SymbolKind::ClrMetadata,
        );
        for &t in TableId::ALL {
            let l = *tables.layout(t);
            if l.rows == 0 {
                continue;
            }
            let shared = b.structure(&format!("[CLR metadata: {t}]"));
            let cols = t.columns();
            for rid in 1..=l.rows {
                let owner = owners.of_row(t, rid);
                let at = ts_at + u64::from(l.offset) + u64::from(rid - 1) * u64::from(l.row_size);
                let what = match owner {
                    Owner::Shared => What::Structure(shared, SymbolKind::ClrMetadata),
                    o => What::Meta(o),
                };
                b.add(at, u64::from(l.row_size), what);
                let Some(values) = tables.columns(t, rid) else {
                    continue;
                };
                for (c, col) in cols.iter().enumerate() {
                    let v = values[c];
                    match col.kind {
                        ColumnKind::Str if v != 0 => {
                            let i = runs.partition_point(|&s| s <= v);
                            if let Some(&start) = i.checked_sub(1).and_then(|i| runs.get(i)) {
                                let e = string_owner.entry(start).or_insert(owner);
                                *e = e.merge(owner);
                            }
                        }
                        ColumnKind::Blob if v != 0 => {
                            let e = blob_owner.entry(v).or_insert(owner);
                            *e = e.merge(owner);
                        }
                        _ => {}
                    }
                }
            }
        }
        b.fill(
            ts_at,
            u64::from(ts.size),
            "[CLR metadata: tables padding]",
            SymbolKind::ClrMetadata,
        );
    }
    let heap_at = |name: &[u8]| {
        md.stream(name)
            .map(|s| (base + u64::from(s.offset), u64::from(s.size)))
    };
    if let Some((at, size)) = heap_at(b"#Strings") {
        for (i, &start) in runs.iter().enumerate() {
            if let Some(&o) = string_owner.get(&start)
                && o != Owner::Shared
            {
                let end = runs
                    .get(i + 1)
                    .map_or(strings.len() as u64, |&n| u64::from(n));
                b.add(at + u64::from(start), end - u64::from(start), What::Meta(o));
            }
        }
        b.fill(at, size, "[CLR heap: #Strings]", SymbolKind::ClrMetadata);
    }
    if let Some((at, size)) = heap_at(b"#Blob") {
        let heap = md.blobs().data();
        for (&offset, &o) in &blob_owner {
            if o != Owner::Shared
                && let Some(len) = blob_extent(heap, offset)
            {
                b.add(at + u64::from(offset), len, What::Meta(o));
            }
        }
        b.fill(at, size, "[CLR heap: #Blob]", SymbolKind::ClrMetadata);
    }
    if let Some((at, size)) = heap_at(b"#US") {
        let heap = md.user_strings().data();
        for (&offset, &o) in user_strings {
            if o != Owner::Shared
                && let Some(len) = blob_extent(heap, offset)
            {
                b.add(at + u64::from(offset), len, What::Meta(o));
            }
        }
        b.fill(at, size, "[CLR heap: #US]", SymbolKind::ClrMetadata);
    }
    for s in md.streams() {
        let name = String::from_utf8_lossy(s.name);
        if !matches!(&*name, "#~" | "#-" | "#Strings" | "#Blob" | "#US") {
            b.fill(
                base + u64::from(s.offset),
                u64::from(s.size),
                &format!("[CLR heap: {name}]"),
                SymbolKind::ClrMetadata,
            );
        }
    }
    let size = u64::from(cli.header().metadata.size);
    b.fill(
        base,
        size,
        "[CLR metadata headers]",
        SymbolKind::ClrMetadata,
    );
}

/// What the metadata of a managed image, `pe`, says of where its bytes are
/// from, and its symbols.
fn origins(
    pe: &turbonop_pe_image::ImageFile<'_>,
    image: &PeImage,
) -> Result<(Origins, Vec<Symbol>)> {
    let cli = CliImage::parse(pe)?.ok_or(Error::new(
        ErrorKind::Unsupported,
        0,
        "not a managed image (no CLI header)",
    ))?;
    let md = cli.metadata();
    let mut origins = Origins {
        groups: Vec::new(),
        compilands: Vec::new(),
        contributions: Vec::new(),
        identity: Identity::ByName,
    };
    let mut owners = Owners::new(md);
    let names = Names::of(md);
    let mut b = Builder {
        pieces: Vec::new(),
        structures: Vec::new(),
        structure_index: HashMap::default(),
    };

    // IL bodies (on every core), and what they claim: their local
    // signatures and the user strings they load.
    let bodies = cli.method_bodies();
    let claims: Vec<(u32, u32, Vec<u32>)> = turbonop_par::map(&bodies, 256, |(rid, body)| {
        let Ok(body) = body else {
            return (*rid, 0, Vec::new());
        };
        let strings: Vec<u32> = turbonop_msil::instructions(body.code)
            .flatten()
            .filter_map(|(_, i)| match i.operand() {
                turbonop_msil::Operand::Token(t) => Some(Token(t))
                    .filter(|t| t.is_user_string())
                    .map(Token::rid),
                _ => None,
            })
            .collect();
        let sig = if body.local_var_sig.table() == Some(TableId::StandAloneSig) {
            body.local_var_sig.rid()
        } else {
            0
        };
        (*rid, sig, strings)
    });
    let mut user_strings: HashMap<u32, Owner> = HashMap::default();
    for (rid, sig, strings) in &claims {
        let o = Owner::Method(*rid);
        if *sig != 0 {
            let e = owners.local_sig_method.entry(*sig).or_insert(o);
            *e = e.merge(o);
        }
        for &s in strings {
            let e = user_strings.entry(s).or_insert(o);
            *e = e.merge(o);
        }
    }
    let mut seen_rva = turbonop_hash::Set::default();
    for (rid, body) in &bodies {
        let (Ok(body), Some(m)) = (body, md.row::<MethodDefRow>(*rid)) else {
            continue;
        };
        if seen_rva.insert(m.rva) {
            b.add(u64::from(m.rva), u64::from(body.size), What::Code(*rid));
        }
    }
    // Fields' initial data.
    for (_, r) in md.tables().iter::<FieldRVARow>() {
        if r.rva != 0
            && let Some(size) = field_data_size(md, r.field)
        {
            b.add(u64::from(r.rva), size, What::Data(r.field));
        }
    }
    metadata_pieces(&cli, &owners, &user_strings, &mut b);

    // The CLI header's other parts.
    let h = *cli.header();
    let dir = |d: turbonop_clr::Directory| (u64::from(d.rva), u64::from(d.size));
    let header_dir = pe
        .data_directory(turbonop_pe_image::directory::COM_DESCRIPTOR)
        .map(|d| (u64::from(d.virtual_address.get()), u64::from(d.size.get())));
    if let Some((at, size)) = header_dir {
        b.add_structure(at, size, "[CLR header]", SymbolKind::PeDirectory);
    }
    for r in cli.embedded_resources().into_iter().flatten() {
        let name = md
            .row::<turbonop_clr::tables::ManifestResourceRow>(r.rid)
            .map(|m| md.string(m.name).into_owned())
            .unwrap_or_default();
        let at = u64::from(h.resources.rva) + u64::from(r.offset);
        b.add_structure(
            at,
            4 + r.data.len() as u64,
            &format!("[CLR resource: {name}]"),
            SymbolKind::ClrResource,
        );
    }
    if !h.resources.is_empty() {
        let (at, size) = dir(h.resources);
        b.fill(at, size, "[CLR resources]", SymbolKind::ClrResource);
    }
    for (d, name) in [
        (h.strong_name_signature, "[CLR strong-name signature]"),
        (h.vtable_fixups, "[CLR v-table fixups]"),
        (
            h.export_address_table_jumps,
            "[CLR export address table jumps]",
        ),
    ] {
        if !d.is_empty() {
            let (at, size) = dir(d);
            b.add_structure(at, size, name, SymbolKind::PeDirectory);
        }
    }
    if let Ok(Some(r2r)) = cli.ready_to_run() {
        let (at, _) = dir(h.managed_native_header);
        b.add_structure(
            at,
            16 + 12 * r2r.sections.len() as u64,
            "[ReadyToRun header]",
            SymbolKind::PeDirectory,
        );
        for s in &r2r.sections {
            let name = turbonop_clr::r2r::section_name(s.ty).map_or_else(
                || format!("[ReadyToRun section {}]", s.ty),
                |n| format!("[ReadyToRun {n}]"),
            );
            b.fill(
                u64::from(s.rva),
                u64::from(s.size),
                &name,
                SymbolKind::PeDirectory,
            );
        }
    } else if !h.managed_native_header.is_empty() {
        let (at, size) = dir(h.managed_native_header);
        b.add_structure(
            at,
            size,
            "[CLR managed native header]",
            SymbolKind::PeDirectory,
        );
    }

    // Groups: the CLI header's directories.
    let mut groups: Vec<DebugGroup> = Vec::new();
    let sections: Vec<(u64, u64, u32)> = image
        .sections
        .iter()
        .map(|s| {
            (
                s.addr,
                s.addr.saturating_add(s.vm_size.max(s.raw_size)),
                s.characteristics,
            )
        })
        .collect();
    let section_of = |rva: u64| {
        sections
            .iter()
            .find(|s| rva >= s.0 && rva < s.1)
            .map(|s| s.2)
    };
    let mut add_group = |name: &str, (at, size): (u64, u64)| {
        if at == 0 || size == 0 {
            return;
        }
        let Some(characteristics) = section_of(at) else {
            return;
        };
        if groups
            .iter()
            .any(|g| at < g.addr.saturating_add(g.size) && g.addr < at + size)
        {
            return;
        }
        groups.push(DebugGroup {
            name: name.into(),
            addr: at,
            size,
            characteristics,
        });
    };
    if let Some(d) = header_dir {
        add_group("[CLR header]", d);
    }
    add_group("[CLR metadata]", dir(h.metadata));
    add_group("[CLR resources]", dir(h.resources));
    add_group("[CLR strong-name signature]", dir(h.strong_name_signature));
    add_group("[CLR v-table fixups]", dir(h.vtable_fixups));
    add_group("[ReadyToRun header]", dir(h.managed_native_header));

    // Compilands: each type, then each structure.
    for (t, name) in names.types.iter().enumerate() {
        origins.compilands.push(Compiland {
            name: name.clone(),
            library: names.namespaces[t].clone(),
        });
    }
    let types = names.types.len() as u32;
    for s in &b.structures {
        origins.compilands.push(Compiland {
            name: s.clone(),
            library: CLR_LIBRARY.into(),
        });
    }
    // The pieces, in address order, not overlapping (the first of two
    // that do keeps the bytes), adjacent ones of one owner merged.
    let mut pieces = std::mem::take(&mut b.pieces);
    pieces.sort_by_key(|p| (p.rva, std::cmp::Reverse(p.len)));
    let mut merged: Vec<Piece> = Vec::with_capacity(pieces.len());
    for mut p in pieces {
        if let Some(last) = merged.last_mut() {
            let end = last.rva + last.len;
            if p.rva < end {
                let new_start = end.min(p.rva + p.len);
                p.len = (p.rva + p.len).saturating_sub(new_start);
                p.rva = new_start;
                if p.len == 0 {
                    continue;
                }
            }
            if p.rva == last.rva + last.len && p.what == last.what {
                last.len += p.len;
                continue;
            }
        }
        merged.push(p);
    }
    // What no directory's group covers (IL bodies, field data, ReadyToRun
    // sections): a group of each run of it (gaps of alignment padding
    // inside), so that it's attributed.
    let in_group = |at: u64, groups: &[DebugGroup]| {
        groups
            .iter()
            .any(|g| at >= g.addr && at < g.addr.saturating_add(g.size))
    };
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for p in &merged {
        if in_group(p.rva, &groups) {
            continue;
        }
        match runs.last_mut() {
            Some(r)
                if p.rva <= r.1 + 16 && !groups.iter().any(|g| g.addr >= r.1 && g.addr < p.rva) =>
            {
                r.1 = p.rva + p.len;
            }
            _ => runs.push((p.rva, p.rva + p.len)),
        }
    }
    for (start, end) in runs {
        if let Some(characteristics) = section_of(start) {
            groups.push(DebugGroup {
                name: "[CLR IL and data]".into(),
                addr: start,
                size: end - start,
                characteristics,
            });
        }
    }
    groups.sort_by_key(|g| g.addr);
    origins.groups = groups;
    let method_type = |m: u32| md.method_owner(m);
    let field_type = |f: u32| md.field_owner(f);
    let type_compiland = |t: Option<u32>| t.filter(|&t| t >= 1 && t <= types).map(|t| t - 1);
    let mut symbols = Vec::with_capacity(merged.len());
    for p in merged {
        let (compiland, kind, name) = match p.what {
            What::Code(m) => (
                type_compiland(method_type(m)),
                SymbolKind::Function,
                names.methods[m as usize - 1].clone(),
            ),
            What::Data(f) => (
                type_compiland(field_type(f)),
                SymbolKind::Data,
                names.fields[f as usize - 1].clone(),
            ),
            What::Meta(o) => {
                let (t, name) = match o {
                    Owner::Type(t) => (Some(t), names.types[t as usize - 1].clone()),
                    Owner::Method(m) => (method_type(m), names.methods[m as usize - 1].clone()),
                    Owner::Field(f) => (field_type(f), names.fields[f as usize - 1].clone()),
                    Owner::Shared => (None, String::new()),
                };
                (
                    type_compiland(t),
                    SymbolKind::ClrMetadata,
                    format!("[metadata] {name}"),
                )
            }
            What::Structure(s, kind) => (Some(types + s), kind, b.structures[s as usize].clone()),
        };
        let Some(compiland) = compiland else { continue };
        let characteristics = section_of(p.rva).unwrap_or(0);
        origins.contributions.push(Contribution {
            addr: p.rva,
            size: p.len,
            compiland,
            characteristics,
        });
        symbols.push(Symbol {
            addr: p.rva,
            size: Size::new(p.len, p.len),
            kind,
            folded: false,
            name,
            compiland: Some(compiland),
            file_static: false,
        });
    }
    Ok((origins, symbols))
}

/// The size model of a managed image from its metadata, and its symbols.
pub fn model(image: &AnyImage<'_>) -> Result<(Model, Vec<Symbol>)> {
    let laid_out = PeImage::read(image)?;
    let pe = image
        .pe()
        .ok_or(Error::new(ErrorKind::Unsupported, 0, "not a PE image"))?;
    let (origins, symbols) = origins(pe, &laid_out)?;
    let layout = laid_out.layout(&origins.groups);
    Ok((crate::builder::build(layout, &origins), symbols))
}

/// The namespace each type compiland's symbols are in (`crates` for a
/// managed image): by compiland index.
pub fn namespace_of(model: &Model, compiland: u32) -> Option<&str> {
    let c = model.compilands.get(compiland as usize)?;
    let lib = &model.libraries.get(c.library as usize)?.name;
    (lib != CLR_LIBRARY).then_some(lib.as_str())
}

/// Why a method's IL couldn't be listed.
#[derive(Debug)]
#[non_exhaustive]
pub enum Unlisted {
    /// The image has no managed code.
    NotManaged,
    /// Its metadata, or the method's body, couldn't be read.
    Unread(Error),
    /// No method has the name.
    NoMethod(String),
    /// Several methods have the name.
    Several {
        /// The name.
        name: String,
        /// Each method's whole name.
        methods: Vec<String>,
    },
}

impl std::fmt::Display for Unlisted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        /// The most methods named in a message.
        const NAMED: usize = 10;
        match self {
            Unlisted::NotManaged => f.write_str("not a managed image"),
            Unlisted::Unread(error) => error.fmt(f),
            Unlisted::NoMethod(name) => write!(f, "no method named {name}"),
            Unlisted::Several { name, methods } => write!(
                f,
                "{} methods are named {name}: {}{}",
                methods.len(),
                methods[..methods.len().min(NAMED)].join("; "),
                if methods.len() > NAMED { "; ..." } else { "" }
            ),
        }
    }
}

impl std::error::Error for Unlisted {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Unlisted::Unread(error) => Some(error),
            _ => None,
        }
    }
}

/// `-disassemble` for a managed image: the method named `function` (as the
/// symbols name it, `Ns.Type::Name(int32)`; or without its parameters, or
/// as `Type::Name` or `Name`, if just one method is), its IL listed: its
/// header, its exception clauses, and each instruction with tokens named.
///
/// # Errors
///
/// If the image isn't managed or can't be read, or not just one method has
/// the name.
pub fn listing(data: &[u8], function: &str) -> std::result::Result<String, Unlisted> {
    let cli = CliImage::parse_bytes(data)
        .map_err(Unlisted::Unread)?
        .ok_or(Unlisted::NotManaged)?;
    let (m, name) = method_named(&Names::of(cli.metadata()), function)?;
    listing_of(&cli, m, &name)
}

/// The IL of the method whose row is `m`, and whose name `name`, as
/// [`listing`] has it.
///
/// # Errors
///
/// If its body can't be read.
pub fn listing_of(cli: &CliImage<'_>, m: u32, name: &str) -> std::result::Result<String, Unlisted> {
    use std::fmt::Write as _;
    let md = cli.metadata();
    let mut out = format!("{name}:\n");
    let Some(body) = cli.method_body(m).map_err(Unlisted::Unread)? else {
        let _ = writeln!(out, "  // {NO_BODY}");
        return Ok(out);
    };
    let mut heading = heading(cli, m, &body).into_iter();
    // (What isn't a clause is a comment.)
    for l in heading
        .by_ref()
        .take(1 + usize::from(has_locals(md, &body)))
    {
        let _ = writeln!(out, "  // {l}");
    }
    for l in heading {
        let _ = writeln!(out, "  {l}");
    }
    let token_names = MetadataNames(md);
    let context = Msil.context(body.code, 0);
    for i in turbonop_msil::instructions(body.code) {
        match i {
            Ok((offset, i)) => {
                let _ = write!(out, "  IL_{offset:04x}: ");
                let at = u64::from(offset);
                Msil.format(&context, &i, at, Syntax::Il, &token_names, &mut out);
                out.push('\n');
            }
            Err(turbonop_msil::Error::Unknown { offset, value }) => {
                let _ = writeln!(out, "  IL_{offset:04x}: (unknown opcode {value:#x})");
            }
            Err(turbonop_msil::Error::Truncated { offset, .. }) => {
                let _ = writeln!(out, "  IL_{offset:04x}: (truncated)");
            }
        }
    }
    Ok(out)
}

/// What is said of a method with no IL.
pub const NO_BODY: &str = "no IL body (abstract, extern, native, or runtime-implemented)";

/// The method `function` names (all of its name, or the end of it without
/// its parameters, if just one's is that): its row, and its name.
///
/// # Errors
///
/// If none has the name, or several do.
pub fn method_named(names: &Names, function: &str) -> std::result::Result<(u32, String), Unlisted> {
    let all = || (1u32..).zip(&names.methods);
    let answers = |n: &str| {
        let bare = n.split('(').next().unwrap_or(n);
        bare == function
            || bare
                .strip_suffix(function)
                .is_some_and(|before| before.ends_with(['.', ':', '/']))
    };
    let mut found: Vec<(u32, &String)> = all().filter(|(_, n)| *n == function).collect();
    if found.is_empty() {
        found = all().filter(|(_, n)| answers(n)).collect();
    }
    match found[..] {
        [(m, name)] => Ok((m, name.clone())),
        [] => Err(Unlisted::NoMethod(function.to_string())),
        _ => Err(Unlisted::Several {
            name: function.to_string(),
            methods: found.into_iter().map(|(_, n)| n.clone()).collect(),
        }),
    }
}

/// The method whose body is at `rva`: its row, and its name.
pub fn method_at(md: &Metadata<'_>, names: &Names, rva: u64) -> Option<(u32, String)> {
    (1u32..)
        .zip(&names.methods)
        .find(|&(m, _)| {
            md.row::<MethodDefRow>(m)
                .is_some_and(|r| r.rva != 0 && u64::from(r.rva) == rva)
        })
        .map(|(m, name)| (m, name.clone()))
}

fn has_locals(md: &Metadata<'_>, body: &turbonop_clr::body::MethodBody<'_>) -> bool {
    locals(md, body).is_some()
}

/// The types of the locals of `body`, as IL names them.
fn locals(md: &Metadata<'_>, body: &turbonop_clr::body::MethodBody<'_>) -> Option<Vec<String>> {
    if body.local_var_sig.table() != Some(TableId::StandAloneSig) {
        return None;
    }
    let row = md.row::<turbonop_clr::tables::StandAloneSigRow>(body.local_var_sig.rid())?;
    let locals = signature::parse_local_sig(md.blob(row.signature).ok()?).ok()?;
    let name = |t| md.type_sig_name(t).unwrap_or_else(|_| "?".into());
    Some(locals.iter().map(name).collect())
}

/// What there is to say of the method `m`'s body besides its instructions,
/// a line each: its size and header, its locals' types if it has any, and
/// its protected regions with their handlers.
pub fn heading(
    cli: &CliImage<'_>,
    m: u32,
    body: &turbonop_clr::body::MethodBody<'_>,
) -> Vec<String> {
    let md = cli.metadata();
    let row: Option<MethodDefRow> = md.row(m);
    let mut out = vec![format!(
        "RVA {:#x}: {} bytes ({} header, {} code), {} header, max stack {}{}",
        row.map_or(0, |r| r.rva),
        body.size,
        body.header_size,
        body.code.len(),
        if body.fat { "fat" } else { "tiny" },
        body.max_stack,
        if body.init_locals() {
            ", locals zeroed"
        } else {
            ""
        }
    )];
    out.extend(locals(md, body).map(|l| format!("locals ({})", l.join(", "))));
    out.extend(body.clauses.iter().map(|c| {
        use turbonop_clr::body::ClauseKind;
        let what = match c.kind {
            ClauseKind::Catch(t) => format!("catch {}", md.type_token_name(t)),
            ClauseKind::Filter(f) => format!("filter IL_{f:04x}"),
            ClauseKind::Finally => "finally".into(),
            ClauseKind::Fault => "fault".into(),
            ClauseKind::Unknown(f) => format!("flags {f:#x}"),
        };
        format!(
            ".try IL_{:04x} to IL_{:04x}, handler IL_{:04x} to IL_{:04x}: {what}",
            c.try_offset,
            c.try_offset.saturating_add(c.try_length),
            c.handler_offset,
            c.handler_offset.saturating_add(c.handler_length)
        )
    }));
    out
}

/// The CustomAttribute rows' owners (for tests).
#[cfg(test)]
fn attribute_owners(md: &Metadata<'_>) -> Vec<Owner> {
    let owners = Owners::new(md);
    md.tables()
        .iter::<turbonop_clr::tables::CustomAttributeRow>()
        .map(|(rid, _)| owners.of_row(TableId::CustomAttribute, rid))
        .collect()
}

#[cfg(test)]
#[path = "clr_tests.rs"]
mod tests;
