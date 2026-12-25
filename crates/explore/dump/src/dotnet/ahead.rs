//! A program that .NET compiled ahead of time (Native AOT): its runtime's
//! header and sections, its metadata's types and members, its resources and
//! string literals, and which method and type its functions and method
//! tables are of.

use std::fmt::Write as _;
use std::io::{self, Write};

use turbonop_core::Result;
use turbonop_image::{AnyImage, ImageView};
use turbonop_native_aot::metadata::{
    Event, FieldDefinition, FieldSignature, Method, Property, PropertySignature, ScopeDefinition,
    TypeDefinition,
};
use turbonop_native_aot::{Handle, Metadata, NativeAot, section_name};

use super::{Options, rows};

/// Dumps the program that `data` is, if it is one.
pub(super) fn dump(out: &mut dyn Write, options: &Options, data: &[u8]) -> Option<io::Result<()>> {
    let image = AnyImage::parse(data).ok()?;
    let program = NativeAot::find(&image)?;
    Some(dump_program(out, options, &image, &program))
}

fn dump_program(
    out: &mut dyn Write,
    options: &Options,
    image: &AnyImage<'_>,
    program: &NativeAot<'_>,
) -> io::Result<()> {
    if options.headers {
        out.write_all(header(program, image).as_bytes())?;
    }
    if options.tables {
        for (handle, scope) in scopes(program) {
            let Some(metadata) = program.metadata() else {
                break;
            };
            out.write_all(scope_line(metadata, handle, &scope).as_bytes())?;
            let mut types: Vec<(Handle, TypeDefinition)> = Vec::new();
            let read = metadata.for_each_type(&scope, &mut |h, t| types.push((h, t.clone())));
            types.sort_by_key(|(h, _)| h.offset);
            rows(out, count(types.len()), |n, text| {
                if let Some((handle, ty)) = types.get(n as usize - 1)
                    && let Err(e) = type_lines(metadata, *handle, ty, text)
                {
                    let _ = writeln!(text, "  undecodable: {e}");
                }
            })?;
            if let Err(e) = read {
                writeln!(out, "types undecodable: {e}")?;
            }
        }
    }
    if options.resources {
        match program.resources() {
            Ok(all) => {
                for r in all {
                    writeln!(
                        out,
                        "Resource {} {} address=0x{:x} size=0x{:x}",
                        r.assembly,
                        turbonop_clr::names::quote(&r.name),
                        image.shown_address(r.address),
                        r.size
                    )?;
                }
            }
            Err(e) => writeln!(out, "resources undecodable: {e}")?,
        }
    }
    if options.strings {
        let objects = program.frozen_objects();
        rows(out, count(objects.len()), |n, text| {
            let object = objects.get(n as usize - 1);
            if let Some((o, s)) = object.and_then(|o| Some((o, program.string(o)?))) {
                let address = image.shown_address(o.address);
                let _ = writeln!(text, "String 0x{address:x} {s}");
            }
        })?;
    }
    if options.native {
        native(out, image, program)?;
    }
    Ok(())
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The assemblies whose types the metadata has.
fn scopes<'d>(program: &NativeAot<'d>) -> Vec<(Handle, ScopeDefinition<'d>)> {
    let Some(metadata) = program.metadata() else {
        return Vec::new();
    };
    let handles = metadata.scopes().unwrap_or_default();
    let read = |h: Handle| Some((h, metadata.record(h).ok()?));
    handles.into_iter().filter_map(read).collect()
}

/// The runtime's header, its sections, the assemblies, and what can't be
/// read.
fn header(program: &NativeAot<'_>, image: &AnyImage<'_>) -> String {
    let mut out = String::new();
    let h = program.header();
    let _ = writeln!(
        out,
        "NativeAot version={}.{} ({}) flags=0x{:x} address=0x{:x} size=0x{:x}",
        h.major_version,
        h.minor_version,
        h.runtime().map_or("unknown", |r| r.name()),
        h.flags,
        image.shown_address(h.address),
        h.size
    );
    for s in &h.sections {
        let _ = write!(
            out,
            "  section {} {} address=0x{:x}",
            s.id,
            section_name(s.id).unwrap_or("unknown"),
            image.shown_address(s.address)
        );
        if let Some(size) = s.size {
            let _ = write!(out, " size=0x{size:x}");
        }
        out.push('\n');
    }
    if let Some((start, end)) = program.hydrated() {
        let _ = writeln!(
            out,
            "  the runtime writes 0x{:x} bytes at 0x{:x} from DehydratedData as it starts",
            end - start,
            image.shown_address(start)
        );
    }
    if let Some(metadata) = program.metadata() {
        for (handle, scope) in scopes(program) {
            out.push_str(&scope_line(metadata, handle, &scope));
        }
    }
    for problem in program.problems() {
        let _ = writeln!(out, "damaged: {problem}");
    }
    if let (_, Some(e)) = program.stack_trace_methods() {
        let _ = writeln!(out, "damaged: stack traces' table: {e}");
    }
    out
}

fn scope_line(metadata: &Metadata<'_>, handle: Handle, s: &ScopeDefinition<'_>) -> String {
    format!(
        "Assembly {handle} {} version={}.{}.{}.{} flags=0x{:x} module={} mvid={}\n",
        text(metadata, s.name),
        s.major_version,
        s.minor_version,
        s.build_number,
        s.revision_number,
        s.flags,
        text(metadata, s.module_name),
        super::hex(s.mvid)
    )
}

fn text(metadata: &Metadata<'_>, handle: Handle) -> String {
    metadata
        .text(handle)
        .map_or_else(|_| "undecodable".into(), std::borrow::Cow::into_owned)
}

/// A type, and its members under it.
fn type_lines(
    metadata: &Metadata<'_>,
    handle: Handle,
    ty: &TypeDefinition,
    out: &mut String,
) -> Result<()> {
    let name = metadata.type_name(handle);
    let _ = write!(out, "TypeDefinition {handle} {name} flags=0x{:x}", ty.flags);
    if !ty.base.is_null() {
        let _ = write!(out, " base={}", metadata.type_name(ty.base));
    }
    if ty.size != 0 || ty.packing_size != 0 {
        let _ = write!(out, " size={} packing={}", ty.size, ty.packing_size);
    }
    out.push('\n');
    for &i in &ty.interfaces {
        let _ = writeln!(out, "  implements {}", metadata.type_name(i));
    }
    attributes(metadata, &ty.custom_attributes, out);
    for &handle in &ty.fields {
        let f: FieldDefinition = metadata.record(handle)?;
        let signature: FieldSignature = metadata.record(f.signature)?;
        let _ = write!(
            out,
            "  Field {handle} {}: {} flags=0x{:x}",
            text(metadata, f.name),
            metadata.signature_type_name(signature.ty),
            f.flags
        );
        if let Some(value) = metadata.constant(f.default_value) {
            let _ = write!(out, " = {value}");
        }
        if f.offset != u32::MAX && f.offset != 0 {
            let _ = write!(out, " offset={}", f.offset);
        }
        out.push('\n');
        attributes(metadata, &f.custom_attributes, out);
    }
    for &handle in &ty.methods {
        let m: Method = metadata.record(handle)?;
        let its = metadata.method_name(handle, &name)?;
        let _ = writeln!(
            out,
            "  Method {handle} {} {}{}{} flags=0x{:x} implflags=0x{:x}",
            metadata.return_type(m.signature),
            its.name,
            its.generics,
            its.parameters,
            m.flags,
            m.implementation_flags
        );
        attributes(metadata, &m.custom_attributes, out);
    }
    for &handle in &ty.properties {
        let p: Property = metadata.record(handle)?;
        let signature: PropertySignature = metadata.record(p.signature)?;
        let _ = writeln!(
            out,
            "  Property {handle} {}: {}",
            text(metadata, p.name),
            metadata.signature_type_name(signature.ty)
        );
        attributes(metadata, &p.custom_attributes, out);
    }
    for &handle in &ty.events {
        let e: Event = metadata.record(handle)?;
        let _ = writeln!(
            out,
            "  Event {handle} {}: {}",
            text(metadata, e.name),
            metadata.signature_type_name(e.ty)
        );
    }
    Ok(())
}

fn attributes(metadata: &Metadata<'_>, handles: &[Handle], out: &mut String) {
    for &h in handles {
        let attribute = metadata
            .attribute(h)
            .unwrap_or_else(|e| format!("undecodable: {e}"));
        let _ = writeln!(out, "    [{attribute}]");
    }
}

/// Each function whose method the image names, and each method table that
/// its tables lead to.
fn native(out: &mut dyn Write, image: &AnyImage<'_>, program: &NativeAot<'_>) -> io::Result<()> {
    let functions = program.functions();
    let assembly = |i: &Option<turbonop_native_aot::TypeIdentity>| {
        i.as_ref()
            .map_or_else(|| "-".to_string(), |i| i.assembly.clone())
    };
    rows(out, count(functions.len()), |n, text| {
        if let Some(f) = functions.get(n as usize - 1) {
            let _ = writeln!(
                text,
                "Function 0x{:x} [{}] {}{}",
                image.shown_address(f.address),
                assembly(&f.owner),
                f.name,
                if f.is_hidden {
                    " (hidden in stack traces)"
                } else {
                    ""
                }
            );
        }
    })?;
    let types = program.types();
    let name = |address: u64| {
        let known = program.type_at(address).and_then(|t| t.name.clone());
        known.unwrap_or_else(|| format!("0x{:x}", image.shown_address(address)))
    };
    rows(out, count(types.len()), |n, text| {
        let Some(t) = types.get(n as usize - 1) else {
            return;
        };
        let table = &t.table;
        let _ = write!(
            text,
            "MethodTable 0x{:x} [{}] {} {} size=0x{:x}",
            image.shown_address(table.address),
            assembly(&t.identity),
            t.name.as_deref().unwrap_or("unnamed"),
            if table.is_generic_definition() {
                "generic definition"
            } else {
                table.element.name()
            },
            table.end - table.start
        );
        if !table.is_generic_definition() {
            let _ = write!(
                text,
                " object={} methods={}",
                table.base_size,
                table.methods.len()
            );
        }
        if let Some(size) = table.component_size().filter(|_| table.parameters == 0) {
            let _ = write!(text, " element={size}");
        }
        if let Some(base) = table.related {
            let _ = write!(text, " of={}", name(base));
        }
        text.push('\n');
        for &i in table.interfaces.iter().flatten() {
            let _ = writeln!(text, "  implements {}", name(i));
        }
    })
}
