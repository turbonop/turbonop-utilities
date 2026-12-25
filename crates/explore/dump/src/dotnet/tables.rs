//! The tables' rows, a line each: with what its owner has in other tables
//! (a type's layout and interfaces, a method's parameters) under it.

use std::fmt::Write as _;
use std::io::{self, Write};

use turbonop_clr::attributes::EnumTypes;
use turbonop_clr::heaps::BlobIndex;
use turbonop_clr::signature::{self, StandAloneSig};
use turbonop_clr::tables::*;
use turbonop_clr::{CliImage, Metadata, TableId, Token};

use super::{Options, blob, bodies, boolean, coded, guid, or_undecodable, ranges, row_token, rows};

/// What a row's lines are made of.
pub(super) struct Context<'a, 'd> {
    options: &'a Options,
    cli: Option<&'a CliImage<'d>>,
    pub(super) metadata: &'a Metadata<'d>,
    /// Of a PDB's: its assembly's metadata, if that is at hand.
    pub(super) types: Option<&'a Metadata<'a>>,
    enums: EnumTypes,
}

/// What writes a row of a table.
pub(super) type WriteRow = fn(&Context<'_, '_>, u32, &mut String);

/// The tables whose rows have lines of their own, in the order written.
/// (Those of the others are under the rows that own them.)
const TABLES: [(TableId, WriteRow); 22] = [
    (TableId::Module, module),
    (TableId::TypeRef, type_ref),
    (TableId::TypeDef, type_def),
    (TableId::Field, field),
    (TableId::MethodDef, method_def),
    (TableId::Param, param),
    (TableId::MemberRef, member_ref),
    (TableId::Constant, constant),
    (TableId::CustomAttribute, custom_attribute),
    (TableId::DeclSecurity, decl_security),
    (TableId::StandAloneSig, stand_alone_sig),
    (TableId::Event, event),
    (TableId::Property, property),
    (TableId::MethodImpl, method_impl),
    (TableId::ModuleRef, module_ref),
    (TableId::TypeSpec, type_spec),
    (TableId::Assembly, assembly),
    (TableId::AssemblyRef, assembly_ref),
    (TableId::File, file),
    (TableId::ExportedType, exported_type),
    (TableId::ManifestResource, manifest_resource),
    (TableId::MethodSpec, method_spec),
];

/// Every row that `options` asks for. (`types`: of a PDB's, its assembly's
/// metadata.)
pub(super) fn dump(
    out: &mut dyn Write,
    options: &Options,
    cli: Option<&CliImage<'_>>,
    metadata: &Metadata<'_>,
    types: Option<&Metadata<'_>>,
) -> io::Result<()> {
    let cx = Context {
        options,
        cli,
        metadata,
        types,
        enums: EnumTypes::of(metadata),
    };
    let listed = || TABLES.iter().chain(&super::pdb::TABLES);
    for &(table, write) in listed() {
        if options.shows(table) {
            let count = metadata.tables().rows(table);
            rows(out, count, |rid, text| write(&cx, rid, text))?;
        }
    }
    // (Asked for by name: those under other rows, by their columns.)
    for &table in &options.only {
        if listed().any(|t| t.0 == table) {
            continue;
        }
        let count = metadata.tables().rows(table);
        rows(out, count, |rid, text| columns(metadata, table, rid, text))?;
    }
    Ok(())
}

/// A row by its columns, as they are.
fn columns(md: &Metadata<'_>, table: TableId, rid: u32, out: &mut String) {
    let _ = write!(out, "{}[{rid}]", table.name());
    if let Some(values) = md.tables().columns(table, rid) {
        for (column, value) in table.columns().iter().zip(values) {
            let _ = write!(out, " {}=0x{value:x}", column.name);
        }
    }
    out.push('\n');
}

/// The module.
fn module(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(m) = md.row::<ModuleRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "Module[{rid}] generation={} name={} mvid={} encid={} encbaseid={}",
        m.generation,
        md.string(m.name),
        guid(md, m.mvid),
        guid(md, m.enc_id),
        guid(md, m.enc_base_id)
    );
}

/// A type's signature.
fn type_spec(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let name = or_undecodable(cx.metadata.type_spec_name(rid));
    let _ = writeln!(out, "TypeSpec[{rid}] {name}");
}

/// A generic method instantiated.
fn method_spec(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let name = cx
        .metadata
        .member_name(Token::new(TableId::MethodSpec, rid));
    let _ = writeln!(out, "MethodSpec[{rid}] {}", or_undecodable(name));
}

/// The assembly.
fn assembly(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(a) = md.row::<AssemblyRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "Assembly[{rid}] hash=0x{:x} version={}.{}.{}.{} flags=0x{:x} key={} name={} culture={}",
        a.hash_alg_id,
        a.major_version,
        a.minor_version,
        a.build_number,
        a.revision_number,
        a.flags,
        blob(md, a.public_key),
        md.string(a.name),
        md.string(a.culture)
    );
}

/// A method.
fn method_def(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(m) = md.row::<MethodDefRow>(rid) else {
        return;
    };
    let owner = md.method_owner(rid).unwrap_or(0);
    let _ = writeln!(
        out,
        "MethodDef[{rid}] rva=0x{:x} impl=0x{:04x} flags=0x{:04x} name={} sig={} owner={}",
        m.rva,
        m.impl_flags,
        m.flags,
        md.string(m.name),
        method_sig(md, m.signature),
        row_token(TableId::TypeDef, owner)
    );
    let _ = writeln!(out, "  params {}", ranges(md.method_params(rid)));
    let token = Token::new(TableId::MethodDef, rid);
    generic_params(md, token, out);
    if let Some(i) = md.impl_map(token)
        && let Some(r) = md.row::<ImplMapRow>(i)
        && r.import_scope != 0
    {
        let _ = writeln!(
            out,
            "  import flags=0x{:04x} name={} module={}",
            r.mapping_flags,
            md.string(r.import_name),
            row_token(TableId::ModuleRef, r.import_scope)
        );
    }
    if cx.options.il
        && m.rva != 0
        && let Some(cli) = cx.cli
    {
        bodies::body(cli, m.rva, out);
    }
}

/// A type of another module.
fn type_ref(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(t) = md.row::<TypeRefRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "TypeRef[{rid}] scope={} ns={} name={} full={}",
        coded(t.resolution_scope),
        md.string(t.type_namespace),
        md.string(t.type_name),
        or_undecodable(md.type_ref_name(rid))
    );
}

/// A type, and its members' rows.
fn type_def(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(t) = md.row::<TypeDefRow>(rid) else {
        return;
    };
    let extends = if t.extends.is_null() {
        "-".to_string()
    } else {
        md.type_token_name(t.extends.token_or_null())
    };
    let _ = writeln!(
        out,
        "TypeDef[{rid}] flags=0x{:08x} ns={} name={} full={} extends={extends}",
        t.flags,
        md.string(t.type_namespace),
        md.string(t.type_name),
        or_undecodable(md.type_def_name(rid))
    );
    if let Some(e) = md.enclosing_type(rid) {
        let _ = writeln!(out, "  enclosing {}", row_token(TableId::TypeDef, e));
    }
    if let Some(l) = md
        .class_layout(rid)
        .and_then(|r| md.row::<ClassLayoutRow>(r))
        && (l.packing_size != 0 || l.class_size != 0)
    {
        let _ = writeln!(
            out,
            "  layout pack={} size={}",
            l.packing_size, l.class_size
        );
    }
    for i in md.interface_impls(rid) {
        let Some(r) = md.row::<InterfaceImplRow>(i) else {
            continue;
        };
        let _ = writeln!(
            out,
            "  InterfaceImpl[{i}] {}",
            md.type_token_name(r.interface.token_or_null())
        );
    }
    generic_params(md, Token::new(TableId::TypeDef, rid), out);
    let _ = writeln!(out, "  fields {}", ranges(md.type_fields(rid)));
    let _ = writeln!(out, "  methods {}", ranges(md.type_methods(rid)));
    let _ = writeln!(out, "  properties {}", ranges(md.type_properties(rid)));
    let _ = writeln!(out, "  events {}", ranges(md.type_events(rid)));
    let _ = writeln!(out, "  nested {}", ranges(md.nested_types(rid)));
}

/// A field.
fn field(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(f) = md.row::<FieldRow>(rid) else {
        return;
    };
    let sig = or_undecodable(
        md.blob(f.signature)
            .and_then(signature::parse_field_sig)
            .and_then(|t| md.type_sig_name(&t)),
    );
    let _ = writeln!(
        out,
        "Field[{rid}] flags=0x{:04x} name={} sig={sig} owner={}",
        f.flags,
        md.string(f.name),
        row_token(TableId::TypeDef, md.field_owner(rid).unwrap_or(0))
    );
    let token = Token::new(TableId::Field, rid);
    constant_of(md, token, out);
    if let Some(r) = md.field_rva(rid).and_then(|r| md.row::<FieldRVARow>(r))
        && r.rva != 0
    {
        let _ = writeln!(out, "  rva 0x{:x}", r.rva);
    }
    if let Some(l) = md
        .field_layout(rid)
        .and_then(|r| md.row::<FieldLayoutRow>(r))
    {
        let _ = writeln!(out, "  offset {}", l.offset.cast_signed());
    }
    marshal(md, token, out);
}

/// A parameter.
fn param(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(p) = md.row::<ParamRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "Param[{rid}] flags=0x{:04x} seq={} name={}",
        p.flags,
        p.sequence,
        md.string(p.name)
    );
    let token = Token::new(TableId::Param, rid);
    constant_of(md, token, out);
    marshal(md, token, out);
}

/// A member of another type.
fn member_ref(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(r) = md.row::<MemberRefRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "MemberRef[{rid}] parent={} name={} full={}",
        coded(r.class),
        md.string(r.name),
        or_undecodable(md.member_name(Token::new(TableId::MemberRef, rid)))
    );
}

/// A constant.
fn constant(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(c) = md.row::<ConstantRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "Constant[{rid}] type=0x{:02x} parent={} value={}",
        c.ty,
        coded(c.parent),
        blob(md, c.value)
    );
}

/// An attribute.
fn custom_attribute(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(c) = md.row::<CustomAttributeRow>(rid) else {
        return;
    };
    let value = match md.custom_attribute_value(rid, &cx.enums) {
        Ok(v) => v.text(),
        Err(_) => format!("undecodable {}", blob(md, c.value)),
    };
    let _ = writeln!(
        out,
        "CustomAttribute[{rid}] parent={} ctor={} value={value}",
        coded(c.parent),
        or_undecodable(md.member_name(c.ty.token_or_null()))
    );
}

/// A permission set.
fn decl_security(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(d) = md.row::<DeclSecurityRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "DeclSecurity[{rid}] action={} parent={} set={}",
        d.action,
        coded(d.parent),
        blob(md, d.permission_set)
    );
}

/// A signature of its own.
fn stand_alone_sig(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(s) = md.row::<StandAloneSigRow>(rid) else {
        return;
    };
    let sig = or_undecodable(
        md.blob(s.signature)
            .and_then(signature::parse_standalone_sig)
            .and_then(|s| match s {
                StandAloneSig::Locals(l) => l
                    .iter()
                    .map(|t| md.type_sig_name(t))
                    .collect::<turbonop_core::Result<Vec<_>>>()
                    .map(|v| format!("locals ({})", v.join(", "))),
                StandAloneSig::Method(m) => md.method_sig_name(&m),
                StandAloneSig::Field(_) => Err(turbonop_core::Error::new(
                    turbonop_core::ErrorKind::Malformed,
                    0,
                    "field",
                )),
            }),
    );
    let _ = writeln!(out, "StandAloneSig[{rid}] {sig}");
}

/// An event.
fn event(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(e) = md.row::<EventRow>(rid) else {
        return;
    };
    let (add, remove, raise, others) = event_accessors(md, Token::new(TableId::Event, rid));
    let _ = writeln!(
        out,
        "Event[{rid}] flags=0x{:04x} name={} type={} add={} remove={} raise={} others={}",
        e.event_flags,
        md.string(e.name),
        md.type_token_name(e.event_type.token_or_null()),
        row_token(TableId::MethodDef, add),
        row_token(TableId::MethodDef, remove),
        row_token(TableId::MethodDef, raise),
        join_rids(&others)
    );
}

/// A property.
fn property(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(p) = md.row::<PropertyRow>(rid) else {
        return;
    };
    let token = Token::new(TableId::Property, rid);
    let (get, set, others) = accessors(md, token);
    let sig = or_undecodable(
        md.blob(p.ty)
            .and_then(signature::parse_property_sig)
            .and_then(|m| md.method_sig_name(&m)),
    );
    let _ = writeln!(
        out,
        "Property[{rid}] flags=0x{:04x} name={} sig={sig} get={} set={} others={}",
        p.flags,
        md.string(p.name),
        row_token(TableId::MethodDef, get),
        row_token(TableId::MethodDef, set),
        join_rids(&others)
    );
    constant_of(md, token, out);
}

/// An override.
fn method_impl(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(m) = md.row::<MethodImplRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "MethodImpl[{rid}] class={} body={} decl={}",
        row_token(TableId::TypeDef, m.class),
        or_undecodable(md.member_name(m.method_body.token_or_null())),
        or_undecodable(md.member_name(m.method_declaration.token_or_null()))
    );
}

/// A native library or module.
fn module_ref(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(m) = md.row::<ModuleRefRow>(rid) else {
        return;
    };
    let _ = writeln!(out, "ModuleRef[{rid}] name={}", md.string(m.name));
}

/// An assembly referred to.
fn assembly_ref(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(a) = md.row::<AssemblyRefRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "AssemblyRef[{rid}] version={}.{}.{}.{} flags=0x{:x} key={} name={} culture={} hash={}",
        a.major_version,
        a.minor_version,
        a.build_number,
        a.revision_number,
        a.flags,
        blob(md, a.public_key_or_token),
        md.string(a.name),
        md.string(a.culture),
        blob(md, a.hash_value)
    );
}

/// A file of the assembly.
fn file(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(f) = md.row::<FileRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "File[{rid}] metadata={} name={} hash={}",
        boolean(f.flags & 1 == 0),
        md.string(f.name),
        blob(md, f.hash_value)
    );
}

/// A type another file has.
fn exported_type(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(e) = md.row::<ExportedTypeRow>(rid) else {
        return;
    };
    let forwarder = e.flags & 0x0020_0000 != 0
        && e.implementation.table() == Some(TableId::AssemblyRef)
        && !e.implementation.is_null();
    let _ = writeln!(
        out,
        "ExportedType[{rid}] flags=0x{:08x} forwarder={} typedef=0x{:x} ns={} name={} impl={}",
        e.flags,
        boolean(forwarder),
        e.type_def_id,
        md.string(e.type_namespace),
        md.string(e.type_name),
        coded(e.implementation)
    );
}

/// A resource.
fn manifest_resource(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(r) = md.row::<ManifestResourceRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "ManifestResource[{rid}] offset=0x{:x} flags=0x{:x} name={} impl={}",
        r.offset,
        r.flags,
        md.string(r.name),
        coded(r.implementation)
    );
    if cx.options.resources
        && r.implementation.is_null()
        && let Some(cli) = cx.cli
    {
        bodies::resource(cli, r.offset, out);
    }
}

fn method_sig(md: &Metadata<'_>, b: BlobIndex) -> String {
    or_undecodable(
        md.blob(b)
            .and_then(signature::parse_method_sig)
            .and_then(|m| md.method_sig_name(&m)),
    )
}

fn generic_params(md: &Metadata<'_>, owner: Token, out: &mut String) {
    for g in md.generic_params(owner) {
        let Some(r) = md.row::<GenericParamRow>(g) else {
            continue;
        };
        let _ = writeln!(
            out,
            "  GenericParam[{g}] index={} flags=0x{:04x} name={} owner={}",
            r.number,
            r.flags,
            md.string(r.name),
            coded(r.owner)
        );
        for c in md.generic_param_constraints(g) {
            let Some(r) = md.row::<GenericParamConstraintRow>(c) else {
                continue;
            };
            let _ = writeln!(
                out,
                "    GenericParamConstraint[{c}] {}",
                md.type_token_name(r.constraint.token_or_null())
            );
        }
    }
}

fn constant_of(md: &Metadata<'_>, parent: Token, out: &mut String) {
    if let Some(c) = md.constant(parent)
        && let Some(r) = md.row::<ConstantRow>(c)
    {
        let _ = writeln!(
            out,
            "  const Constant[{c}] type=0x{:02x} value={}",
            r.ty,
            blob(md, r.value)
        );
    }
}

fn marshal(md: &Metadata<'_>, parent: Token, out: &mut String) {
    if let Some(m) = md.field_marshal(parent)
        && let Some(r) = md.row::<FieldMarshalRow>(m)
        && r.native_type.0 != 0
    {
        let _ = writeln!(out, "  marshal {}", blob(md, r.native_type));
    }
}

/// A property's getter, setter, and others (by exact semantics, as SRM
/// matches them).
fn accessors(md: &Metadata<'_>, assoc: Token) -> (u32, u32, Vec<u32>) {
    let (mut get, mut set) = (0, 0);
    let mut others = Vec::new();
    for s in md.method_semantics(assoc) {
        let Some(r) = md.row::<MethodSemanticsRow>(s) else {
            continue;
        };
        match r.semantics {
            0x01 => set = r.method,
            0x02 => get = r.method,
            0x04 => others.push(r.method),
            _ => {}
        }
    }
    (get, set, others)
}

fn event_accessors(md: &Metadata<'_>, assoc: Token) -> (u32, u32, u32, Vec<u32>) {
    let (mut add, mut remove, mut raise) = (0, 0, 0);
    let mut others = Vec::new();
    for s in md.method_semantics(assoc) {
        let Some(r) = md.row::<MethodSemanticsRow>(s) else {
            continue;
        };
        match r.semantics {
            0x08 => add = r.method,
            0x10 => remove = r.method,
            0x20 => raise = r.method,
            0x04 => others.push(r.method),
            _ => {}
        }
    }
    (add, remove, raise, others)
}

fn join_rids(v: &[u32]) -> String {
    v.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
}
