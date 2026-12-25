//! A portable PDB's tables: documents, methods' source lines, scopes, and
//! what the compiler adds for debuggers.

use std::fmt::Write as _;

use turbonop_clr::pdb::constants::Constant;
use turbonop_clr::pdb::custom::{self, Custom, EmbeddedSource, LocalSlot, Value};
use turbonop_clr::pdb::imports::imports;
use turbonop_clr::tables::*;
use turbonop_clr::{TableId, Token, pdb};

use super::tables::{Context, WriteRow};
use super::{MORE, blob, coded, guid, or_undecodable, ranges, row_token};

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
    let _ = match Constant::parse(md, cx.types, c.signature) {
        Ok(read) => writeln!(out, "{MORE}{} {}", read.type_name(cx.types), read.value),
        Err(_) => writeln!(out, "{MORE}undecodable"),
    };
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
    match md.blob(s.imports).and_then(imports) {
        Ok(all) => {
            for import in all {
                let _ = writeln!(out, "{MORE}{}", import.text(md, cx.types));
            }
        }
        Err(_) => {
            let _ = writeln!(out, "{MORE}undecodable");
        }
    }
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
    let Some(custom) = Custom::of_row(md, rid) else {
        return;
    };
    // (Of a kind that isn't known, its bytes are all there is to say.)
    let Some(kind) = custom.kind else { return };
    let _ = write!(out, "{MORE}{}", kind.name());
    match Value::parse(kind, custom.blob) {
        Ok(value) => {
            for (n, line) in lines(custom.parent.token(), &value).iter().enumerate() {
                let _ = match n {
                    0 => write!(out, ": {line}"),
                    _ => write!(out, "\n{MORE}  {line}"),
                };
            }
        }
        Err(_) => out.push_str(": undecodable"),
    }
    out.push('\n');
}

/// What custom debug information of `parent` says, in lines.
fn lines(parent: Option<Token>, value: &Value<'_>) -> Vec<String> {
    /// Texts, with commas between.
    fn joined(all: impl Iterator<Item = String>) -> Vec<String> {
        vec![all.collect::<Vec<_>>().join(", ")]
    }
    match value {
        Value::AsyncStepping { catches, awaits } => {
            let catches = catches.map(|at| format!("catches what it throws at IL_{at:04x}"));
            let awaits = awaits.iter().map(|a| {
                let mut line = format!("await at IL_{:04x}, to IL_{:04x}", a.yields, a.resumes);
                let method = Token::new(TableId::MethodDef, a.method);
                if Some(method) != parent {
                    let _ = write!(line, " of {}", row_token(TableId::MethodDef, a.method));
                }
                line
            });
            catches.into_iter().chain(awaits).collect()
        }
        Value::HoistedLocalScopes(scopes) => {
            let scope = |&(start, length): &(u32, u32)| match length {
                0 => "none".to_owned(),
                _ => format!("IL_{start:04x}-IL_{:04x}", start.saturating_add(length)),
            };
            joined(scopes.iter().map(scope))
        }
        Value::DynamicLocal(which) => {
            let which = (0usize..).zip(which).filter(|(_, is)| **is);
            joined(which.map(|(n, _)| n.to_string()))
        }
        Value::TupleElementNames(names) => {
            let name = |n: &String| if n.is_empty() { "-".into() } else { n.clone() };
            joined(names.iter().map(name))
        }
        Value::DefaultNamespace(name) => vec![name.clone()],
        Value::LocalSlots(slots) => joined(slots.iter().map(|slot| match *slot {
            LocalSlot::Temporary => "temporary".into(),
            LocalSlot::Local {
                kind,
                syntax_offset,
                ordinal,
            } => format!("{kind}@{syntax_offset}{}", nth(ordinal)),
        })),
        Value::Lambdas(l) => {
            let its = l.method.map_or("none".to_owned(), |m| m.to_string());
            let mut lines = vec![format!("method {its}")];
            for (n, at) in l.closures.iter().enumerate() {
                lines.push(format!("closure {n} @{at}"));
            }
            for (n, (at, closure)) in l.lambdas.iter().enumerate() {
                let closure = match closure {
                    -2 => "this".into(),
                    -1 => "no closure".into(),
                    n => format!("closure {n}"),
                };
                lines.push(format!("lambda {n} @{at} of {closure}"));
            }
            lines
        }
        Value::StateMachineStates(states) => {
            joined(states.iter().map(|(state, at)| format!("{state}@{at}")))
        }
        Value::EmbeddedSource(EmbeddedSource::Raw(text)) => vec![format!("{} bytes", text.len())],
        Value::EmbeddedSource(EmbeddedSource::Deflated { size, data }) => {
            vec![format!("{size} bytes, deflated to {}", data.len())]
        }
        Value::SourceLink(json) => {
            let text = String::from_utf8_lossy(json);
            text.lines().map(|l| l.trim_end().to_owned()).collect()
        }
        Value::CompilationReferences(references) => {
            let reference = |r: &custom::CompilationReference| {
                let mut line = format!(
                    "{} timestamp=0x{:08x} size=0x{:x} mvid={}",
                    r.name, r.timestamp, r.image_size, r.module_version_id
                );
                if !r.aliases.is_empty() {
                    let _ = write!(line, " aliases={}", r.aliases.join(","));
                }
                if !r.is_assembly {
                    line.push_str(" module");
                }
                if r.embeds_interop_types {
                    line.push_str(" embeds interop types");
                }
                line
            };
            let count = format!("{} files", references.len());
            let all = references.iter().map(reference);
            std::iter::once(count).chain(all).collect()
        }
        Value::CompilationOptions(options) => {
            let each = options
                .iter()
                .map(|(name, value)| format!("{name}={value}"));
            each.collect()
        }
        Value::TypeDocuments(documents) => {
            joined(documents.iter().map(|&d| row_token(TableId::Document, d)))
        }
        // (That it is there is all of it.)
        _ => Vec::new(),
    }
}

/// Which of several at one place it is: nothing, of the first.
fn nth(ordinal: u32) -> String {
    match ordinal {
        0 => String::new(),
        n => format!("#{n}"),
    }
}
