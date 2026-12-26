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
//! A ReadyToRun image's native code is its methods' too, apart from their
//! IL: a symbol for each function, `[native] Ns.Type::Name(int32)`, for its
//! unwind and garbage collection information, and for its entry in the
//! table of functions; and one for each cell the runtime fills in, named
//! for what it is filled with. Code compiled for another assembly's type (an
//! instantiation this one uses) is that type's, in a library with that
//! assembly's name. Its other tables are labeled as wholes.

mod lexical;
mod listing;
mod mixed;
mod native;
mod owners;
mod pieces;

use turbonop_clr::CliImage;
#[cfg(test)]
use turbonop_clr::Metadata;
use turbonop_clr::tables::{FieldRVARow, MethodDefRow, TableId};
use turbonop_clr::{Directory, Token};
use turbonop_core::{Error, ErrorKind, Result};
use turbonop_debuginfo::clr_backend::field_data_size;
use turbonop_debuginfo::{Compiland, Contribution, Group as DebugGroup};
use turbonop_hash::Map as HashMap;
use turbonop_image::AnyImage;

use self::native::Native;
use self::owners::{Owner, Owners};
use self::pieces::{Builder, Piece, What, metadata_pieces};
use crate::builder::{Identity, Origins};
use crate::pe::PeImage;
use crate::symbols::{Symbol, SymbolKind};
use crate::{Model, Size};

pub use self::lexical::lexical;
pub use self::listing::{
    CLAUSE, NO_BODY, Unlisted, heading, listing, listing_of, method_at, method_named,
};
pub use self::mixed::is_mixed;
pub(crate) use self::mixed::with_managed;

/// The library of types in no namespace.
pub use turbonop_debuginfo::clr_backend::GLOBAL_NAMESPACE;

/// The library of what no type owns.
pub const CLR_LIBRARY: &str = "[CLR]";

/// Whether `data` is a managed PE image (one with CLI metadata that reads).
pub fn is_managed(data: &[u8]) -> bool {
    matches!(CliImage::parse_bytes(data), Ok(Some(_)))
}

/// The IL bodies' pieces, and the owners of the user strings they load; the
/// local signatures' are put with `owners`.
fn method_pieces(
    cli: &CliImage<'_>,
    owners: &mut Owners<'_, '_>,
    b: &mut Builder,
) -> HashMap<u32, Owner> {
    let md = cli.metadata();
    // (On every core.)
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
    user_strings
}

/// A directory's address and size.
fn extent(d: Directory) -> (u64, u64) {
    (u64::from(d.rva), u64::from(d.size))
}

/// Where the CLI header is.
fn cli_header(pe: &turbonop_pe_image::ImageFile<'_>) -> Option<(u64, u64)> {
    let d = pe.data_directory(turbonop_pe_image::directory::COM_DESCRIPTOR)?;
    let (rva, size) = (d.virtual_address.get(), d.size.get());
    Some((u64::from(rva), u64::from(size)))
}

/// The pieces of what the CLI header locates besides the metadata: the
/// resources, the strong-name signature, the tables of native code.
fn header_pieces(cli: &CliImage<'_>, native: Option<&Native<'_, '_>>, b: &mut Builder) {
    let h = cli.header();
    let md = cli.metadata();
    if let Some((at, size)) = cli_header(cli.pe()) {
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
        let (at, size) = extent(h.resources);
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
            let (at, size) = extent(d);
            b.add_structure(at, size, name, SymbolKind::PeDirectory);
        }
    }
    if let Some(native) = native {
        native.pieces(b);
    } else if !h.managed_native_header.is_empty() {
        let (at, size) = extent(h.managed_native_header);
        b.add_structure(
            at,
            size,
            "[CLR managed native header]",
            SymbolKind::PeDirectory,
        );
    }
}

/// `pieces` in address order, not overlapping (the first of two that do
/// keeps the bytes), adjacent ones of one owner merged.
fn apart(mut pieces: Vec<Piece>) -> Vec<Piece> {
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
    merged
}

/// The groups of the image: the CLI header's directories, and each run of
/// the other pieces (gaps of alignment padding inside), so that they are
/// attributed.
fn groups(
    cli: &CliImage<'_>,
    pieces: &[Piece],
    structures: &[String],
    section_of: &dyn Fn(u64) -> Option<u32>,
) -> Vec<DebugGroup> {
    let mut groups: Vec<DebugGroup> = Vec::new();
    let h = cli.header();
    let directories = [
        ("[CLR header]", cli_header(cli.pe()).unwrap_or_default()),
        ("[CLR metadata]", extent(h.metadata)),
        ("[CLR resources]", extent(h.resources)),
        (
            "[CLR strong-name signature]",
            extent(h.strong_name_signature),
        ),
        ("[CLR v-table fixups]", extent(h.vtable_fixups)),
        ("[ReadyToRun header]", extent(h.managed_native_header)),
    ];
    for (name, (at, size)) in directories {
        let is_there = groups
            .iter()
            .any(|g| at < g.addr.saturating_add(g.size) && g.addr < at + size);
        if at == 0 || size == 0 || is_there {
            continue;
        }
        if let Some(characteristics) = section_of(at) {
            groups.push(DebugGroup {
                name: name.into(),
                addr: at,
                size,
                characteristics,
            });
        }
    }
    groups.sort_by_key(|g| g.addr);
    let after = |at: u64| groups.partition_point(|g| g.addr <= at);
    let in_group = |at: u64| {
        after(at)
            .checked_sub(1)
            .is_some_and(|i| at - groups[i].addr < groups[i].size)
    };
    let kind = |p: &Piece| match p.what {
        What::Native(_) => "[ReadyToRun code]",
        What::Unwind(_) | What::Clauses(_) | What::Debug(_) | What::Entry(_) | What::Cell(_) => {
            "[ReadyToRun tables]"
        }
        What::Structure(s, _)
            if structures
                .get(s as usize)
                .is_some_and(|name| name.starts_with("[ReadyToRun ")) =>
        {
            "[ReadyToRun tables]"
        }
        _ => "[CLR IL and data]",
    };
    /// The most of a gap that is padding.
    const PADDING: u64 = 16;
    let mut runs: Vec<(u64, u64, &str)> = Vec::new();
    for p in pieces.iter().filter(|p| !in_group(p.rva)) {
        let name = kind(p);
        match runs.last_mut() {
            Some(r) if r.2 == name && p.rva <= r.1 + PADDING && after(r.1) == after(p.rva) => {
                r.1 = p.rva + p.len;
            }
            _ => runs.push((p.rva, p.rva + p.len, name)),
        }
    }
    let runs = runs.into_iter().filter_map(|(start, end, name)| {
        Some(DebugGroup {
            name: name.into(),
            addr: start,
            size: end - start,
            characteristics: section_of(start)?,
        })
    });
    let runs: Vec<DebugGroup> = runs.collect();
    groups.extend(runs);
    groups.sort_by_key(|g| g.addr);
    groups
}

/// What the metadata of a managed image, `pe`, says of where its bytes are
/// from, and its symbols.
fn origins(
    pe: &turbonop_pe_image::ImageFile<'_>,
    image: &PeImage,
) -> Result<(Origins, Vec<Symbol>)> {
    let info = turbonop_debuginfo::clr_backend::ClrInfo::of_image(pe)?;
    let cli = info.image().ok_or(Error::new(
        ErrorKind::Unsupported,
        0,
        "not a managed image (no CLI header)",
    ))?;
    let md = cli.metadata();
    let mut owners = Owners::new(md);
    let names = info.names();
    let native = info.native().map(|n| Native::new(n, md, names));
    let mut b = Builder::default();
    let user_strings = method_pieces(cli, &mut owners, &mut b);
    // Fields' initial data.
    for (_, r) in md.tables().iter::<FieldRVARow>() {
        if r.rva != 0
            && let Some(size) = field_data_size(md, r.field)
        {
            b.add(u64::from(r.rva), size, What::Data(r.field));
        }
    }
    metadata_pieces(cli, &owners, &user_strings, &mut b);
    header_pieces(cli, native.as_ref(), &mut b);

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
    let pieces = apart(std::mem::take(&mut b.pieces));
    let groups = groups(cli, &pieces, &b.structures, &section_of);

    // Compilands: each type, then each type of another assembly native code
    // is of, then each structure.
    let own = names.types.iter().zip(&names.namespaces);
    let compiland = |(name, library): (&String, &String)| Compiland {
        name: name.clone(),
        library: library.clone(),
    };
    let mut compilands: Vec<Compiland> = own.map(compiland).collect();
    let foreign = native.as_ref().map_or(&[][..], |n| n.foreign());
    compilands.extend(
        foreign
            .iter()
            .map(|(name, library)| compiland((name, library))),
    );
    let types = Types {
        info: &info,
        native: native.as_ref(),
        structures: compilands.len() as u32,
        names: &b.structures,
    };
    compilands.extend(b.structures.iter().map(|s| Compiland {
        name: s.clone(),
        library: CLR_LIBRARY.into(),
    }));
    let mut contributions = Vec::with_capacity(pieces.len());
    let mut symbols = Vec::with_capacity(pieces.len());
    for p in pieces {
        let Some((compiland, kind, name)) = types.describe(p.what) else {
            continue;
        };
        contributions.push(Contribution {
            addr: p.rva,
            size: p.len,
            compiland,
            characteristics: section_of(p.rva).unwrap_or(0),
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
    let origins = Origins {
        groups,
        compilands,
        contributions,
        identity: Identity::ByNameInCase,
    };
    Ok((origins, symbols))
}

/// What names a piece, and says what compiland it is of.
struct Types<'a, 'd> {
    info: &'a turbonop_debuginfo::clr_backend::ClrInfo<'d>,
    native: Option<&'a Native<'a, 'd>>,
    /// The first structure's compiland.
    structures: u32,
    /// The structures' names.
    names: &'a [String],
}

impl Types<'_, '_> {
    /// The compiland of type `t`.
    fn compiland(&self, t: Option<u32>) -> Option<u32> {
        let i = t?.checked_sub(1)?;
        ((i as usize) < self.info.names().types.len()).then_some(i)
    }

    /// A piece's compiland, its kind, and its name.
    fn describe(&self, what: What) -> Option<(u32, SymbolKind, String)> {
        let md = self.info.image()?.metadata();
        let names = self.info.names();
        let own = |list: &[String], rid: u32| list.get(rid as usize - 1).cloned();
        let of = |t: Option<u32>, kind, name| Some((self.compiland(t)?, kind, name));
        match what {
            What::Code(m) => of(
                md.method_owner(m),
                SymbolKind::Function,
                own(&names.methods, m)?,
            ),
            What::Data(f) => of(md.field_owner(f), SymbolKind::Data, own(&names.fields, f)?),
            What::Meta(o) => {
                let (t, name) = match o {
                    Owner::Type(t) => (Some(t), own(&names.types, t)?),
                    Owner::Method(m) => (md.method_owner(m), own(&names.methods, m)?),
                    Owner::Field(f) => (md.field_owner(f), own(&names.fields, f)?),
                    Owner::Shared => return None,
                };
                of(t, SymbolKind::ClrMetadata, format!("[metadata] {name}"))
            }
            What::Native(_)
            | What::Unwind(_)
            | What::Clauses(_)
            | What::Debug(_)
            | What::Entry(_)
            | What::Cell(_) => self.native?.describe(what),
            What::Structure(s, kind) => {
                let name = self.names.get(s as usize)?.clone();
                Some((self.structures + s, kind, name))
            }
        }
    }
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
mod tests;
