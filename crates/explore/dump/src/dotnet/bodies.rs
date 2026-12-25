//! Methods' IL, and resources.

use std::fmt::Write as _;

use turbonop_clr::CliImage;
use turbonop_clr::body::ClauseKind;
use turbonop_clr::names::quote;
use turbonop_clr::resources::{self, ResourceValue};
use turbonop_isa::{Format as _, Isa as _};
use turbonop_msil::{MetadataNames, Msil, Syntax};

use super::{MORE, boolean, hex, token};

/// The method body at `rva`: its header, its handlers, its instructions.
pub(super) fn body(cli: &CliImage<'_>, rva: u32, out: &mut String) {
    let md = cli.metadata();
    let Ok(b) = cli.method_body_at(rva) else {
        out.push_str("  body error\n");
        return;
    };
    let _ = writeln!(
        out,
        "  body maxstack={} size={} localsig={} initlocals={}",
        b.max_stack,
        b.size,
        token(b.local_var_sig),
        boolean(b.init_locals())
    );
    for c in &b.clauses {
        let what = match c.kind {
            ClauseKind::Catch(t) => format!("catch {}", md.type_token_name(t)),
            ClauseKind::Filter(f) => format!("filter IL_{f:04x}"),
            ClauseKind::Finally => "finally".into(),
            ClauseKind::Fault | ClauseKind::Unknown(_) => "fault".into(),
        };
        let _ = writeln!(
            out,
            "  .try IL_{:04x}+0x{:x} handler IL_{:04x}+0x{:x} {what}",
            c.try_offset, c.try_length, c.handler_offset, c.handler_length
        );
    }
    let names = MetadataNames(md);
    let context = Msil.context(b.code, 0);
    for i in turbonop_msil::instructions(b.code) {
        match i {
            Ok((offset, i)) => {
                let _ = write!(out, "  IL_{offset:04x}: ");
                Msil.format(&context, &i, u64::from(offset), Syntax::Il, &names, out);
                out.push('\n');
            }
            Err(turbonop_msil::Error::Unknown { offset, value }) => {
                let _ = writeln!(out, "  IL_{offset:04x}: unknown 0x{value:x}");
            }
            Err(turbonop_msil::Error::Truncated { offset, opcode }) => {
                let _ = match opcode {
                    Some(op) => writeln!(out, "  IL_{offset:04x}: {} truncated", op.mnemonic()),
                    None => writeln!(out, "  IL_{offset:04x}: truncated"),
                };
                return;
            }
        }
    }
}

/// The resource at `offset` in the file's: its size, and what a
/// `.resources` file has in it.
pub(super) fn resource(cli: &CliImage<'_>, offset: u32, out: &mut String) {
    let Ok((data, _)) = cli.resource_at(offset) else {
        out.push_str("  data unreadable\n");
        return;
    };
    let _ = writeln!(out, "  data size=0x{:x}", data.len());
    if !resources::is_resources(data) {
        return;
    }
    let set = match resources::parse_resources(data) {
        Ok(set) => set,
        Err(e) => {
            let _ = writeln!(out, "{MORE}its entries can't be read: {e}");
            return;
        }
    };
    let mut entries: Vec<_> = set.entries.iter().collect();
    entries.sort_by(|a, b| a.name.encode_utf16().cmp(b.name.encode_utf16()));
    for e in entries {
        let _ = writeln!(
            out,
            "  entry {} type={} data={}",
            quote(&e.name),
            e.type_name,
            hex(e.data)
        );
        if let Some(value) = value(&e.value()) {
            let _ = writeln!(out, "{MORE}{value}");
        }
    }
}

/// What a resource's value is, if it is one its bytes don't show.
fn value(value: &turbonop_core::Result<ResourceValue<'_>>) -> Option<String> {
    Some(match value {
        Ok(ResourceValue::String(text)) => quote(text),
        Ok(ResourceValue::Bool(b)) => boolean(*b).into(),
        Ok(ResourceValue::Char(c)) => quote(&String::from_utf16_lossy(&[*c])),
        Ok(ResourceValue::Int(n)) => n.to_string(),
        Ok(ResourceValue::UInt(n)) => n.to_string(),
        Ok(ResourceValue::Single(bits)) => f32::from_bits(*bits).to_string(),
        Ok(ResourceValue::Double(bits)) => f64::from_bits(*bits).to_string(),
        Ok(ResourceValue::Bytes(b) | ResourceValue::Stream(b)) => format!("{} bytes", b.len()),
        Ok(
            ResourceValue::Null
            | ResourceValue::Decimal(_)
            | ResourceValue::DateTime(_)
            | ResourceValue::TimeSpan(_)
            | ResourceValue::Other(_),
        ) => return None,
        Err(e) => format!("not readable: {e}"),
    })
}
