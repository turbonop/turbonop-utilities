//! A portable PDB's tables: documents, methods' source lines, scopes, and
//! what the compiler adds for debuggers.

use std::fmt::Write as _;

use turbonop_clr::tables::*;
use turbonop_clr::{TableId, pdb};

use super::tables::{Context, WriteRow};
use super::{blob, coded, guid, or_undecodable, ranges, row_token};

/// What writes the rows of each, in the order written.
pub(super) const TABLES: [(TableId, WriteRow); 7] = [
    (TableId::Document, document),
    (TableId::MethodDebugInformation, method_debug_information),
    (TableId::LocalScope, local_scope),
    (TableId::LocalVariable, local_variable),
    (TableId::LocalConstant, local_constant),
    (TableId::ImportScope, import_scope),
    (TableId::CustomDebugInformation, custom_debug_information),
];

/// A source file.
fn document(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(d) = md.row::<DocumentRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "Document[{rid}] name={} hashalg={} hash={} language={}",
        or_undecodable(pdb::document_name(md, d.name)),
        guid(md, d.hash_algorithm),
        blob(md, d.hash),
        guid(md, d.language)
    );
}

/// A method's source lines.
fn method_debug_information(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(row) = md.row::<MethodDebugInformationRow>(rid) else {
        return;
    };
    let points = (row.sequence_points.0 != 0).then(|| {
        md.blob(row.sequence_points)
            .and_then(|b| pdb::sequence_points(b, row.document))
    });
    let locals = match &points {
        Some(Ok(p)) => p.local_signature,
        _ => 0,
    };
    let _ = writeln!(
        out,
        "MethodDebugInformation[{rid}] document={} kickoff={} localsig={}",
        row_token(TableId::Document, row.document),
        row_token(TableId::MethodDef, md.kickoff_method(rid).unwrap_or(0)),
        row_token(TableId::StandAloneSig, locals)
    );
    let points = match points {
        None => return,
        Some(Ok(p)) => p.points,
        Some(Err(_)) => {
            out.push_str("  sp undecodable\n");
            return;
        }
    };
    for p in points {
        let document = row_token(TableId::Document, p.document);
        let _ = write!(out, "  sp IL_{:04x} document={document} ", p.il_offset);
        let _ = match p.is_hidden() {
            true => writeln!(out, "hidden"),
            false => writeln!(
                out,
                "{}:{}-{}:{}",
                p.start_line, p.start_column, p.end_line, p.end_column
            ),
        };
    }
}

/// A scope of locals.
fn local_scope(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(s) = md.row::<LocalScopeRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "LocalScope[{rid}] method={} import={} start=0x{:x} length=0x{:x} variables={} constants={}",
        row_token(TableId::MethodDef, s.method),
        row_token(TableId::ImportScope, s.import_scope),
        s.start_offset,
        s.length,
        ranges(md.scope_variables(rid)),
        ranges(md.scope_constants(rid))
    );
}

/// A local's name.
fn local_variable(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(v) = md.row::<LocalVariableRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "LocalVariable[{rid}] flags=0x{:04x} index={} name={}",
        v.attributes,
        v.index,
        md.string(v.name)
    );
}

/// A local constant.
fn local_constant(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(c) = md.row::<LocalConstantRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "LocalConstant[{rid}] name={} sig={}",
        md.string(c.name),
        blob(md, c.signature)
    );
}

/// The namespaces and types a scope imports.
fn import_scope(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(s) = md.row::<ImportScopeRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "ImportScope[{rid}] parent={} imports={}",
        row_token(TableId::ImportScope, s.parent),
        blob(md, s.imports)
    );
}

/// What else a compiler says of something.
fn custom_debug_information(cx: &Context<'_, '_>, rid: u32, out: &mut String) {
    let md = cx.metadata;
    let Some(c) = md.row::<CustomDebugInformationRow>(rid) else {
        return;
    };
    let _ = writeln!(
        out,
        "CustomDebugInformation[{rid}] parent={} kind={} value={}",
        coded(c.parent),
        guid(md, c.kind),
        blob(md, c.value)
    );
}
