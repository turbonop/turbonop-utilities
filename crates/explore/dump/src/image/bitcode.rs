//! LLVM's bitstreams: bitcode as `llvm-dis` and `llvm-bcanalyzer` write it,
//! and the others (serialized diagnostics, optimization remarks) as
//! `llvm-bcanalyzer` does; and a static library's, if its objects are all
//! bitcode, one after another; and a universal file's, each architecture's.

use std::io::{self, Write};

use turbonop_archive::Archive;
use turbonop_llvm_bitcode::bitstream::{Stream, StreamKind};
use turbonop_llvm_bitcode::dump::{DumpOptions, analyze};
use turbonop_llvm_ir::text::{ModuleText, Style};
use turbonop_llvm_module::{Bitcode, Module};

use super::Options;
use crate::Error;

/// Whether `data` is shown here.
pub(super) fn is_shown(data: &[u8]) -> bool {
    Stream::new(data).is_ok_and(|s| s.kind != StreamKind::Unknown)
        || turbonop_image::is_bitcode(data)
        || turbonop_image::is_universal_bitcode(data)
}

/// Dumps the file `data`, named `name`; what can't be shown is added to
/// `notes`. The outer result is an output error.
///
/// With no option, each kind of block: how many, and what they take. With
/// `/headers`, every block and record; with `/symbols`, what each module
/// defines and declares; with `/disasm`, its IR.
pub(super) fn dump(
    out: &mut dyn Write,
    options: &Options,
    name: &str,
    data: &[u8],
    notes: &mut Vec<String>,
) -> io::Result<Result<(), Error>> {
    if turbonop_image::is_universal_bitcode(data) {
        let mut result = Ok(());
        for a in turbonop_macho::fat_archs(data).unwrap_or_default() {
            let architecture = a.cputype.arch_name(a.cpusubtype);
            let slice = turbonop_macho::SliceChoice::Architecture(a.cputype, a.cpusubtype);
            let Some((_, bytes)) = turbonop_macho::fat_slice(data, slice) else {
                continue;
            };
            let name = format!("{name}!/{architecture}");
            if let Err(e) = dump(out, options, &name, bytes, notes)?
                && let Err(before) = std::mem::replace(&mut result, Err(e))
            {
                notes.push(before.to_string());
            }
        }
        return Ok(result);
    }
    if let Ok(library) = Archive::parse(data) {
        let mut result = Ok(());
        for m in library.files() {
            let object = format!("{name}({})", String::from_utf8_lossy(&m.name));
            if !turbonop_llvm_bitcode::is_bitcode(m.data) {
                notes.push(format!("warning: {object}: not bitcode, so not shown"));
            } else if let Err(e) = dump(out, options, &object, m.data, notes)?
                && let Err(before) = std::mem::replace(&mut result, Err(e))
            {
                notes.push(before.to_string());
            }
        }
        return Ok(result);
    }
    let shows_ir = options.symbols || options.disasm;
    if options.headers || !shows_ir {
        let analysis = DumpOptions {
            records: options.headers,
            // (Every record, or how many there are of each kind.)
            histogram: !options.headers,
            ..DumpOptions::default()
        };
        let mut text = Vec::new();
        let analyzed = analyze(data, &analysis, Some(name), &mut text);
        // (On an error, what is before the damage.)
        out.write_all(&text)?;
        if let Err(e) = analyzed {
            return Ok(Err(Error::damaged(name)(e)));
        }
    }
    if !shows_ir {
        return Ok(Ok(()));
    }
    if !turbonop_llvm_bitcode::is_bitcode(data) {
        if !options.all {
            notes.push(format!(
                "warning: {name}: a bitstream, but not of IR: it has no symbols or instructions"
            ));
        }
        return Ok(Ok(()));
    }
    let bitcode = match Bitcode::parse(data) {
        Ok(bitcode) => bitcode,
        Err(e) => return Ok(Err(Error::damaged(name)(e))),
    };
    for e in bitcode.files.iter().filter_map(|f| f.rest.as_ref()) {
        notes.push(format!("warning: {name}: not all of it can be read: {e}"));
    }
    for (i, m) in bitcode.modules.iter().enumerate() {
        if i > 0 || options.headers {
            writeln!(out)?;
        }
        let Some(text) = ModuleText::new(&bitcode, i, Style::Assembly) else {
            continue;
        };
        if options.disasm {
            // (A sink can't fail: what was written last says whether all was.)
            let mut result = Ok(());
            text.write(name, &mut |s| {
                if result.is_ok() {
                    result = out.write_all(s.as_bytes());
                }
            });
            result?;
        } else {
            write_symbols(out, m, &text)?;
        }
        let bodies = m.bodies.iter().filter_map(|b| b.error.as_ref());
        for e in m.errors.iter().chain(bodies) {
            notes.push(format!("warning: {name}: not all of it can be read: {e}"));
        }
    }
    Ok(Ok(()))
}

/// What `m` defines and declares: each variable, alias, and function, a line
/// of IR, a function's without its body.
fn write_symbols(out: &mut dyn Write, m: &Module<'_>, text: &ModuleText<'_, '_>) -> io::Result<()> {
    let globals = m.globals.iter().map(|g| g.value);
    for value in globals.chain(m.aliases.iter().map(|a| a.value)) {
        if let Some(line) = text.global(value) {
            writeln!(out, "{line}")?;
        }
    }
    for i in 0..m.functions.len() {
        if let Some(line) = text.signature(i) {
            writeln!(out, "{line}")?;
        }
    }
    Ok(())
}
