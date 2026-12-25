//! Where a function's instructions are from: the source line of each, and
//! the functions inlined there (`DILocation`, and the scopes it is in).

use turbonop_hash::Map as HashMap;
use turbonop_llvm_bitcode::tables::{
    METADATA_COMPOSITE_TYPE, METADATA_LEXICAL_BLOCK, METADATA_LEXICAL_BLOCK_FILE,
    METADATA_LOCATION, METADATA_NAMESPACE, METADATA_SUBPROGRAM,
};
use turbonop_llvm_module::{DiFile, FunctionBody, MetadataView, Module};

use super::{BitcodeInfo, Namer, Object, index, text};
use crate::locate::MAX_FRAMES;
use crate::{Frame, InlineSite, InlineSites, LineSpan, SourceLines};

/// A `DIFile`'s path.
pub(super) fn path(file: &DiFile<'_>) -> String {
    let (name, directory) = (text(file.filename), text(file.directory));
    let has_drive = |p: &str| p.as_bytes().get(1) == Some(&b':');
    let is_absolute = name.starts_with(['/', '\\', '<']) || has_drive(&name);
    if is_absolute || directory.is_empty() {
        return name;
    }
    let separator = if has_drive(&directory) || directory.contains('\\') {
        '\\'
    } else {
        '/'
    };
    format!(
        "{}{separator}{name}",
        directory.trim_end_matches(['/', '\\'])
    )
}

/// One function some code is of: the function itself, or one inlined there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Level {
    /// Its `DISubprogram`'s metadata ID.
    subprogram: u32,
    /// The `DIFile`'s of the code in it: where it is, or where the call
    /// inlined into it is.
    file: Option<u32>,
    line: u32,
    /// The location it was inlined at, by its metadata ID.
    inlined_at: Option<u32>,
}

/// Runs of the file: each's address and size.
type Ranges = Vec<(u64, u64)>;

/// An operand that refers to metadata: its ID plus one, or 0.
pub(super) fn reference(ops: &[u64], i: usize) -> Option<u32> {
    u32::try_from(ops.get(i)?.checked_sub(1)?).ok()
}

/// What a function's metadata says, each thing looked up once.
struct Scopes<'a, 'd> {
    view: MetadataView<'a, 'd>,
    /// Each scope's file and subprogram.
    known: HashMap<u32, Option<(Option<u32>, u32)>>,
    paths: HashMap<u32, String>,
    names: HashMap<u32, String>,
    namer: Namer,
}

impl<'a, 'd> Scopes<'a, 'd> {
    fn new(m: &'a Module<'d>, body: &'a FunctionBody<'d>) -> Self {
        Self {
            view: body.metadata(m),
            known: HashMap::default(),
            paths: HashMap::default(),
            names: HashMap::default(),
            namer: Namer::new(),
        }
    }

    /// The file and subprogram scope `id` is in.
    fn scope(&mut self, id: u32) -> Option<(Option<u32>, u32)> {
        if let Some(&known) = self.known.get(&id) {
            return known;
        }
        let mut file = None;
        let mut at = id;
        let mut found = None;
        for _ in 0..MAX_FRAMES {
            let Some((code, ops)) = self.view.node(at) else {
                break;
            };
            match code {
                METADATA_SUBPROGRAM => {
                    found = Some((file.or_else(|| reference(ops, 4)), at));
                    break;
                }
                METADATA_LEXICAL_BLOCK | METADATA_LEXICAL_BLOCK_FILE => {
                    file = file.or_else(|| reference(ops, 2));
                    let Some(parent) = reference(ops, 1) else {
                        break;
                    };
                    at = parent;
                }
                _ => break,
            }
        }
        self.known.insert(id, found);
        found
    }

    /// The functions the code at a location is of, innermost first.
    fn levels(&mut self, line: u32, scope: Option<u32>, inlined_at: Option<u32>) -> Vec<Level> {
        let mut out = Vec::new();
        let (mut line, mut scope, mut inlined_at) = (line, scope, inlined_at);
        while let Some(id) = scope
            && out.len() < MAX_FRAMES
        {
            let Some((file, subprogram)) = self.scope(id) else {
                break;
            };
            out.push(Level {
                subprogram,
                file,
                line,
                inlined_at,
            });
            // [distinct, line, column, scope, where it was inlined + 1]
            let outer = inlined_at.and_then(|at| self.view.node(at));
            let Some((METADATA_LOCATION, ops)) = outer else {
                break;
            };
            line = ops.get(1).map_or(0, |&l| u32::try_from(l).unwrap_or(0));
            scope = ops.get(3).and_then(|&s| u32::try_from(s).ok());
            inlined_at = reference(ops, 4);
        }
        out
    }

    fn path(&mut self, file: u32) -> &str {
        let view = &self.view;
        self.paths
            .entry(file)
            .or_insert_with(|| view.file(file).as_ref().map(path).unwrap_or_default())
    }

    /// Subprogram `id`'s name: its linkage name demangled, or its name with
    /// the namespaces and classes it is in.
    fn name(&mut self, id: u32) -> String {
        if let Some(known) = self.names.get(&id) {
            return known.clone();
        }
        let linkage = self.view.subprogram(id).map(|s| text(s.linkage_name));
        let name = match linkage {
            Some(name) if !name.is_empty() => self.namer.name(&name),
            _ => qualified(&self.view, id),
        };
        self.names.insert(id, name.clone());
        name
    }
}

/// The name of the subprogram, type, or namespace `id`, with what it is in.
fn qualified(view: &MetadataView<'_, '_>, id: u32) -> String {
    let mut names: Vec<String> = Vec::new();
    let mut at = Some(id);
    while let Some((code, ops)) = at.and_then(|id| view.node(id)) {
        let (scope, name) = match code {
            METADATA_SUBPROGRAM => (1, 2),
            METADATA_COMPOSITE_TYPE => (5, 2),
            // (Old bitcode's has a file between.)
            METADATA_NAMESPACE if ops.len() == 5 => (1, 3),
            METADATA_NAMESPACE => (1, 2),
            _ => break,
        };
        let name = reference(ops, name).and_then(|n| view.string(n));
        names.push(match name {
            Some(name) if !name.is_empty() => text(name),
            _ if code == METADATA_NAMESPACE => "(anonymous namespace)".into(),
            _ => "(anonymous)".into(),
        });
        at = reference(ops, scope);
        if names.len() >= MAX_FRAMES {
            break;
        }
    }
    names.reverse();
    names.join("::")
}

/// Each function with a body, with what `f` makes of it, on every core, in
/// their order.
fn each_body<'i, 'd, T: Send>(
    info: &'i BitcodeInfo<'d>,
    f: impl Fn(&'i Object, &'i Module<'d>, &'i FunctionBody<'d>) -> T + Sync,
) -> Vec<T> {
    let objects = info.contents().objects.iter();
    let bodies: Vec<_> = objects
        .filter_map(|o| info.body(o).map(|(m, b)| (o, m, b)))
        .collect();
    turbonop_par::map_balanced(&bodies, 16, |&(o, m, b)| f(o, m, b))
}

/// Each instruction's own source location, where it has one: its file and
/// line.
pub(super) fn places(m: &Module<'_>, body: &FunctionBody<'_>) -> Vec<Option<(String, u32)>> {
    let mut scopes = Scopes::new(m, body);
    let locations = body.instructions.iter().map(|i| i.debug_loc);
    locations
        .map(|l| {
            let l = l.filter(|l| l.line != 0)?;
            let (file, _) = scopes.scope(l.scope?)?;
            Some((scopes.path(file?).to_string(), l.line))
        })
        .collect()
}

/// The line of each instruction, for all it takes. What of a function's
/// block is no instruction's, and an instruction without a line, is at the
/// line the function is declared.
pub(super) fn source_lines(info: &BitcodeInfo<'_>) -> SourceLines {
    let per = each_body(info, |object, m, body| {
        let declared = body.subprogram(m);
        let mut spans: Vec<(u64, u64, String, u32)> = Vec::new();
        let Some(declared) = declared else {
            return (object, spans);
        };
        let line = u32::try_from(declared.line).unwrap_or(0);
        let own = (declared.file.as_ref().map(path).unwrap_or_default(), line);
        let mut add = |start: u64, end: u64, (file, line): (String, u32)| {
            if start >= end || file.is_empty() {
                return;
            }
            match spans.last_mut() {
                Some(s) if s.0 + s.1 == start && s.3 == line && s.2 == file => s.1 += end - start,
                _ => spans.push((start, end - start, file, line)),
            }
        };
        let mut at = object.addr;
        for (place, r) in places(m, body)
            .into_iter()
            .zip(info.instruction_ranges(object, body))
        {
            add(at, r.start, own.clone());
            add(r.start.max(at), r.end, place.unwrap_or_else(|| own.clone()));
            at = at.max(r.end);
        }
        add(at, object.addr.saturating_add(object.size), own);
        (object, spans)
    });
    let mut out = SourceLines::default();
    let mut known: HashMap<String, u32> = HashMap::default();
    for (object, spans) in per {
        for (addr, size, file, line) in spans {
            let file = *known.entry(file).or_insert_with_key(|f| {
                out.files.push(f.clone());
                index(out.files.len() - 1)
            });
            out.spans.push(LineSpan {
                addr,
                size,
                file,
                line,
                compiland: object.compiland,
            });
        }
    }
    out.spans.sort_by_key(|s| s.addr);
    out
}

/// The functions the instruction at `addr` is of, innermost first.
pub(super) fn frames(info: &BitcodeInfo<'_>, addr: u64) -> Vec<Frame> {
    let Some((object, (m, body))) = info.object_at(addr).and_then(|o| Some((o, info.body(o)?)))
    else {
        return Vec::new();
    };
    let mut scopes = Scopes::new(m, body);
    let ranges = info.instruction_ranges(object, body);
    let here = body
        .instructions
        .iter()
        .zip(ranges)
        .find(|(_, r)| r.contains(&addr));
    let loc = here.and_then(|(i, _)| i.debug_loc);
    let levels = loc.map_or_else(Vec::new, |l| scopes.levels(l.line, l.scope, l.inlined_at));
    let mut frames: Vec<Frame> = Vec::new();
    for level in &levels {
        let is_inlined = level.inlined_at.is_some();
        frames.push(Frame {
            function: if is_inlined {
                scopes.name(level.subprogram)
            } else {
                object.name.clone()
            },
            decorated: false,
            start: (!is_inlined).then_some(object.addr),
            file: level.file.map(|f| scopes.path(f).to_string()),
            line: level.line,
            inlined: is_inlined,
        });
    }
    if frames.last().is_none_or(|f| f.inlined) {
        let declared = body.subprogram(m).filter(|_| frames.is_empty());
        frames.push(Frame {
            function: object.name.clone(),
            decorated: false,
            start: Some(object.addr),
            file: declared.as_ref().and_then(|d| d.file.as_ref().map(path)),
            line: declared.map_or(0, |d| u32::try_from(d.line).unwrap_or(0)),
            inlined: false,
        });
    }
    frames
}

/// The copies inlined into every function, or the one at `function`.
pub(super) fn inline_sites(info: &BitcodeInfo<'_>, function: Option<u64>) -> InlineSites {
    let per = each_body(info, |object, m, body| {
        if function.is_some_and(|f| f != object.addr) {
            return (object, Vec::new());
        }
        let mut scopes = Scopes::new(m, body);
        // Each site is one location something was inlined at (and what was).
        let mut sites: Vec<(Level, Ranges, u32)> = Vec::new();
        let mut by_place: HashMap<(u32, u32), usize> = HashMap::default();
        for (i, r) in body
            .instructions
            .iter()
            .zip(info.instruction_ranges(object, body))
        {
            let Some(l) = i
                .debug_loc
                .filter(|l| l.inlined_at.is_some() && !r.is_empty())
            else {
                continue;
            };
            let levels = scopes.levels(l.line, l.scope, l.inlined_at);
            for (i, level) in levels.iter().enumerate() {
                let Some(at) = level.inlined_at else { break };
                let site = *by_place.entry((at, level.subprogram)).or_insert_with(|| {
                    let within = levels[i + 1..].iter().filter(|l| l.inlined_at.is_some());
                    sites.push((*level, Vec::new(), index(within.count())));
                    sites.len() - 1
                });
                let ranges = &mut sites[site].1;
                match ranges.last_mut() {
                    Some(last) if last.0 + last.1 == r.start => last.1 += r.end - r.start,
                    _ => ranges.push((r.start, r.end - r.start)),
                }
            }
        }
        let sites: Vec<(String, Ranges, u32)> = sites
            .into_iter()
            .map(|(level, ranges, depth)| (scopes.name(level.subprogram), ranges, depth))
            .collect();
        (object, sites)
    });
    let mut out = InlineSites::default();
    let mut known: HashMap<String, u32> = HashMap::default();
    for (object, sites) in per {
        for (name, ranges, depth) in sites {
            let inlinee = *known.entry(name).or_insert_with_key(|n| {
                out.inlinees.push(n.clone());
                out.params.push(None);
                index(out.inlinees.len() - 1)
            });
            out.sites.push(InlineSite {
                inlinee,
                function: object.addr,
                ranges,
                compiland: object.compiland,
                depth,
            });
        }
    }
    out
}
