//! What a Windows PDB says of .NET code. It names each method by its token
//! in the assembly's metadata: C#'s and Visual Basic's compilers give its
//! instructions no address (each has an offset of the PDB's own, in a
//! section that isn't one of the image's), and C++/CLI's linker their
//! offset in the image's section. Either way the method's lines are at the
//! same offsets as the method itself, so a line's place is its distance
//! from the first instruction: its IL offset.

use turbonop_clr::pdb::HIDDEN_LINE;
use turbonop_codeview::symbols::{Symbol, SymbolIter, kind};
use turbonop_hash::Map as HashMap;

use super::{PdbInfo, function_line_blocks, lossy};

/// The methods a PDB describes.
#[derive(Debug, Default)]
pub(crate) struct ManagedMethods {
    /// The source files' paths.
    pub files: Vec<String>,
    /// Each method, by its token.
    by_token: HashMap<u32, ManagedMethod>,
}

/// What the PDB says of one method.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ManagedMethod {
    /// Its instructions' section, and offset there, as the PDB has them.
    place: (u16, u32),
    /// Its instructions' size.
    pub code_size: u32,
    /// Where each line's instructions start, in order.
    pub points: Vec<ManagedPoint>,
    /// Its locals (and not its parameters, which the metadata names).
    pub locals: Vec<ManagedLocal>,
}

/// Where a line's instructions start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ManagedPoint {
    pub il_offset: u32,
    /// Its file (its index), and its line there; none, if the instructions
    /// are no line's.
    pub place: Option<(u32, u32)>,
}

/// A method's local.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ManagedLocal {
    pub slot: u32,
    pub name: String,
    /// The instructions it is in scope of: where they start, and end.
    pub scope: (u32, u32),
}

impl ManagedMethods {
    /// Method `token`'s.
    pub fn get(&self, token: u32) -> Option<&ManagedMethod> {
        self.by_token.get(&token)
    }
}

/// `S_MANSLOT`'s flags: a parameter.
const PARAMETER: u16 = 1;

/// The methods in one module's records, each with its token.
fn methods_in(records: SymbolIter<'_>) -> Vec<(u32, ManagedMethod)> {
    let mut out: Vec<(u32, ManagedMethod)> = Vec::new();
    // The scopes open, the first the method's own.
    let mut scopes: Vec<(u32, u32)> = Vec::new();
    for record in records {
        if kind::closes_scope(record.kind) {
            scopes.pop();
            continue;
        }
        if scopes.is_empty() {
            if let Ok(Symbol::ManagedProcedure {
                token,
                offset,
                segment,
                len,
                ..
            }) = record.parse()
            {
                scopes.push((0, len));
                let method = ManagedMethod {
                    place: (segment, offset),
                    code_size: len,
                    ..ManagedMethod::default()
                };
                out.push((token, method));
            } else if kind::opens_scope(record.kind) {
                // (Native code: nothing in it is a method's.)
                scopes.push((0, 0));
                out.push((0, ManagedMethod::default()));
            }
            continue;
        }
        let Some((_, method)) = out.last_mut() else {
            continue;
        };
        let scope = scopes.last().copied().unwrap_or_default();
        match record.parse() {
            Ok(Symbol::Block { offset, len, .. }) => {
                let start = offset.saturating_sub(method.place.1).min(method.code_size);
                let end = start.saturating_add(len).min(method.code_size);
                scopes.push((start, end));
            }
            Ok(Symbol::ManagedSlot {
                slot, flags, name, ..
            }) if flags & PARAMETER == 0 => method.locals.push(ManagedLocal {
                slot,
                name: lossy(name),
                scope,
            }),
            _ if kind::opens_scope(record.kind) => scopes.push(scope),
            _ => {}
        }
    }
    out.retain(|(token, _)| *token != 0);
    out
}

impl PdbInfo<'_> {
    /// What it says of .NET methods: nothing, of an image that has none.
    pub(crate) fn managed_methods(&self) -> ManagedMethods {
        let (Ok(dbi), Ok(names)) = (self.pdb.dbi(), self.pdb.names()) else {
            return ManagedMethods::default();
        };
        // (A module's lines, each file by its name.)
        type Lines<'n> = HashMap<(u16, u32), Vec<(u32, &'n str, u32)>>;
        let per = turbonop_par::map_balanced(dbi.modules(), 8, |module| {
            let Ok(Some(stream)) = self.pdb.module_stream(module) else {
                return (Vec::new(), Lines::default());
            };
            let methods = methods_in(stream.symbols());
            let mut lines = Lines::default();
            if methods.is_empty() {
                return (methods, lines);
            }
            for group in function_line_blocks(&stream) {
                for block in group {
                    let file = stream
                        .file_checksum(block.file)
                        .and_then(|c| names.string(c.name))
                        .unwrap_or("");
                    let entries = block.lines.iter();
                    let entries = entries.map(|l| (l.offset.get(), file, l.line()));
                    let at = (block.segment, block.offset);
                    lines.entry(at).or_default().extend(entries);
                }
            }
            (methods, lines)
        });
        let mut out = ManagedMethods::default();
        let mut indexes: HashMap<&str, u32> = HashMap::default();
        for (methods, mut lines) in per {
            for (token, mut method) in methods {
                let mut its = lines.remove(&method.place).unwrap_or_default();
                its.sort_by_key(|l| l.0);
                method.points = its
                    .into_iter()
                    .map(|(il_offset, file, line)| ManagedPoint {
                        il_offset,
                        place: (line != HIDDEN_LINE && !file.is_empty()).then(|| {
                            let index = *indexes.entry(file).or_insert_with(|| {
                                out.files.push(file.to_string());
                                u32::try_from(out.files.len() - 1).unwrap_or(u32::MAX)
                            });
                            (index, line)
                        }),
                    })
                    .collect();
                out.by_token.entry(token).or_insert(method);
            }
        }
        out
    }
}
