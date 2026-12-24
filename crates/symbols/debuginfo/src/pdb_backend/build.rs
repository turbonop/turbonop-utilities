//! What the image was built with: the linker's information, and each
//! object's options.

use super::*;

impl<'data> PdbInfo<'data> {
    /// How each module was compiled: `S_COMPILE3`'s version, and the
    /// arguments of the command line `S_BUILDINFO` names (none recorded for
    /// what wasn't compiled, or when the PDB has no IDs stream).
    pub fn compile_options(&self) -> Result<Vec<crate::CompileOptions>> {
        let dbi = self.pdb.dbi()?;
        let ids = self.pdb.ids().ok();
        let mut out = Vec::new();
        for m in dbi.modules() {
            let mut o = crate::CompileOptions::default();
            if let Ok(Some(stream)) = self.pdb.module_stream(m) {
                // (Both come first, before the module's procedures.)
                for rec in stream.symbols().take(64) {
                    match rec.parse() {
                        Ok(Symbol::Compile3 {
                            flags,
                            frontend,
                            backend,
                            version,
                            ..
                        }) => {
                            // (Assemblers and tools leave the front end's
                            // version 0.)
                            let v = if frontend == [0; 4] {
                                backend
                            } else {
                                frontend
                            };
                            o.compiler =
                                format!("{} {}.{}.{}.{}", lossy(version), v[0], v[1], v[2], v[3]);
                            o.language = codeview_language(flags & 0xFF).into();
                        }
                        Ok(Symbol::BuildInfo { id }) => {
                            if let Some(ids) = ids {
                                let [cwd, _, source, _, cmd] = build_info(ids, id);
                                if let Some(cmd) = cmd {
                                    o.args = Some(crate::options::parse_msvc_command_line(&cmd));
                                }
                                o.directory = cwd.unwrap_or_default();
                                o.source = source.unwrap_or_default();
                            }
                        }
                        _ => {}
                    }
                }
            }
            out.push(o);
        }
        Ok(out)
    }

    pub fn linker_info(&self) -> Result<LinkerInfo> {
        let mut environment = Vec::new();
        let mut error = None;
        self.linker_symbols(|symbol| {
            if let Symbol::Other {
                kind: kind::S_ENVBLOCK,
                data,
            } = symbol
            {
                match parse_env_block(data) {
                    Ok(pairs) => environment = pairs,
                    Err(e) => error = Some(e),
                }
            }
        })?;
        if let Some(e) = error {
            return Err(e);
        }
        Ok(LinkerInfo {
            environment,
            minimal: self
                .pdb
                .info()
                .has_feature(info::feature::MINIMAL_DEBUG_INFO),
        })
    }
}

/// The name of a CodeView source language (`S_COMPILE3`'s `CV_CFL_*`):
/// `C`, `C++`, `MASM`, `LINK` (what the linker made), `Rust`, ...
pub fn codeview_language(l: u32) -> &'static str {
    match l {
        0 => "C",
        1 => "C++",
        2 => "Fortran",
        3 => "MASM",
        4 => "Pascal",
        5 => "Basic",
        6 => "COBOL",
        7 => "LINK",
        8 => "CVTRES",
        9 => "CVTPGD",
        10 => "C#",
        11 => "Visual Basic",
        12 => "ILASM",
        13 => "Java",
        14 => "JScript",
        15 => "MSIL",
        16 => "HLSL",
        17 => "Objective-C",
        18 => "Objective-C++",
        19 => "Swift",
        20 => "ALIASOBJ",
        21 => "Rust",
        22 => "Go",
        _ => "other",
    }
}

/// The strings of an `LF_BUILDINFO` record in the IDs stream: the working
/// directory, the tool, the source file, the PDB, and the command line's
/// arguments (those it has).
pub fn build_info(ids: &turbonop_pdb::tpi::TypeStream<'_>, id: TypeIndex) -> [Option<String>; 5] {
    let mut out = [None, None, None, None, None];
    let Some(rec) = ids.record(id) else {
        return out;
    };
    if rec.kind != turbonop_codeview::types::leaf::LF_BUILDINFO {
        return out;
    }
    let d = rec.data;
    let Some(count) = d
        .get(0..2)
        .map(|c| usize::from(u16::from_le_bytes([c[0], c[1]])))
    else {
        return out;
    };
    for (k, slot) in out.iter_mut().enumerate().take(count) {
        let Some(arg) = d.get(2 + 4 * k..6 + 4 * k) else {
            break;
        };
        let arg = u32::from_le_bytes([arg[0], arg[1], arg[2], arg[3]]);
        *slot = string_id(ids, arg, 0);
    }
    out
}

/// An `LF_STRING_ID`'s string: its substrings (`LF_SUBSTR_LIST`), then its
/// own text.
pub(super) fn string_id(
    ids: &turbonop_pdb::tpi::TypeStream<'_>,
    id: u32,
    depth: usize,
) -> Option<String> {
    use turbonop_codeview::types::leaf;
    if depth > 4 || id == 0 {
        return None;
    }
    let rec = ids.record(TypeIndex(id))?;
    if rec.kind != leaf::LF_STRING_ID {
        return None;
    }
    let d = rec.data;
    let sub = u32::from_le_bytes(d.get(0..4)?.try_into().ok()?);
    let text = d.get(4..)?;
    let text = &text[..turbonop_core::find_nul(text).unwrap_or(text.len())];
    let mut s = String::new();
    if sub != 0 {
        let list = ids.record(TypeIndex(sub))?;
        if list.kind == leaf::LF_SUBSTR_LIST {
            let ld = list.data;
            let n = u32::from_le_bytes(ld.get(0..4)?.try_into().ok()?) as usize;
            for i in 0..n.min(256) {
                let part = u32::from_le_bytes(ld.get(4 + 4 * i..8 + 4 * i)?.try_into().ok()?);
                if let Some(p) = string_id(ids, part, depth + 1) {
                    s.push_str(&p);
                }
            }
        }
    }
    s.push_str(&String::from_utf8_lossy(text));
    Some(s)
}

/// Parses an `S_ENVBLOCK` body: a flags byte, then alternating key and
/// value strings, ending at an empty key.
pub(crate) fn parse_env_block(data: &[u8]) -> Result<Vec<(String, String)>> {
    let mut r = Reader::new(data);
    r.u8()?;
    let mut pairs = Vec::new();
    while !r.is_empty() {
        let key = r.cstr()?;
        if key.is_empty() {
            break;
        }
        let value = r.cstr().map_err(|_| {
            Error::new(
                ErrorKind::Truncated,
                r.position() as u64,
                "S_ENVBLOCK value",
            )
        })?;
        pairs.push((lossy(key), lossy(value)));
    }
    Ok(pairs)
}
