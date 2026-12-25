//! The lines and locals of IL, in the PDB that has them: a portable one, or
//! a Windows one (`csc -debug:full`), which names the methods by their
//! tokens.

use std::sync::OnceLock;

use turbonop_clr::tables::{DocumentRow, LocalScopeRow, LocalVariableRow, TableId};
use turbonop_clr::{Token, pdb};

use super::{ClrInfo, Method};
use crate::pdb_backend::{ManagedMethods, PdbInfo};

/// A Windows PDB, and what it says of .NET methods.
pub(super) struct WindowsPdb<'data> {
    pub(super) pdb: Box<PdbInfo<'data>>,
    methods: OnceLock<ManagedMethods>,
}

impl WindowsPdb<'_> {
    fn methods(&self) -> &ManagedMethods {
        turbonop_par::once(&self.methods, || self.pdb.managed_methods())
    }
}

/// The lines of one place in a method's IL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Point {
    /// Its first instruction's offset in the IL.
    pub at: u64,
    /// Its instructions' size.
    pub size: u64,
    /// Its source file: the document's index.
    pub file: u32,
    /// Its line there.
    pub line: u32,
}

/// A local that a PDB names.
pub(super) struct NamedLocal {
    pub slot: u32,
    pub name: String,
    /// The instructions it is in scope of: the offset of the first, and
    /// their size.
    pub scope: (u32, u32),
}

impl<'data> ClrInfo<'data> {
    /// This one, whose PDB `pdb` is: a Windows one.
    #[must_use]
    pub fn with_windows_pdb(mut self, pdb: Box<PdbInfo<'data>>) -> Self {
        self.windows = Some(WindowsPdb {
            pdb,
            methods: OnceLock::new(),
        });
        self
    }

    /// The source files' paths (a document's, or a Windows PDB's file's).
    pub(super) fn files(&self) -> Vec<String> {
        if let Some(pdb) = &self.pdb {
            let documents = 1..=pdb.tables().rows(TableId::Document);
            let name = |d| {
                let row = pdb.row::<DocumentRow>(d);
                row.and_then(|r| pdb::document_name(pdb, r.name).ok())
                    .unwrap_or_default()
            };
            return documents.map(name).collect();
        }
        let windows = self.windows.as_ref();
        windows.map_or_else(Vec::new, |w| w.methods().files.clone())
    }

    /// The path of source file `file`.
    pub(super) fn file(&self, file: u32) -> Option<String> {
        if let Some(pdb) = &self.pdb {
            return pdb::document_row_name(pdb, file.checked_add(1)?).ok()?;
        }
        let files = &self.windows.as_ref()?.methods().files;
        files.get(file as usize).cloned()
    }

    /// A method's sequence points that have a source, each with how far it
    /// goes. Hidden ones end the one before.
    pub(super) fn points(&self, method: &Method) -> Vec<Point> {
        let points: Vec<(u32, Option<(u32, u32)>)> = if let Some(pdb) = &self.pdb {
            let Ok(Some(found)) = pdb::method_sequence_points(pdb, method.rid) else {
                return Vec::new();
            };
            let place = |p: &pdb::SequencePoint| {
                let file = p.document.checked_sub(1).filter(|_| !p.is_hidden())?;
                Some((file, p.start_line))
            };
            let points = found.points.iter();
            points.map(|p| (p.il_offset, place(p))).collect()
        } else {
            let token = Token::new(TableId::MethodDef, method.rid);
            let windows = self.windows.as_ref();
            let Some(found) = windows.and_then(|w| w.methods().get(token.0)) else {
                return Vec::new();
            };
            let points = found.points.iter();
            points.map(|p| (p.il_offset, p.place)).collect()
        };
        let mut out = Vec::with_capacity(points.len());
        for (i, &(at, place)) in points.iter().enumerate() {
            let start = u64::from(at);
            let end = points
                .get(i + 1)
                .map_or(method.code_size, |n| u64::from(n.0))
                .min(method.code_size);
            if let Some((file, line)) = place
                && end > start
            {
                out.push(Point {
                    at: start,
                    size: end - start,
                    file,
                    line,
                });
            }
        }
        out
    }

    /// The names a PDB gives method `rid`'s locals. (Compilers use a slot
    /// again for another scope's local.)
    pub(super) fn named_locals(&self, rid: u32) -> Vec<NamedLocal> {
        let Some(pdb) = &self.pdb else {
            let token = Token::new(TableId::MethodDef, rid);
            let windows = self.windows.as_ref();
            let method = windows.and_then(|w| w.methods().get(token.0));
            let locals = method.map_or(&[][..], |m| &m.locals);
            let of = |l: &crate::pdb_backend::ManagedLocal| NamedLocal {
                slot: l.slot,
                name: l.name.clone(),
                scope: (l.scope.0, l.scope.1.saturating_sub(l.scope.0)),
            };
            return locals.iter().map(of).collect();
        };
        let mut out = Vec::new();
        for scope in pdb.local_scopes(rid) {
            let Some(s) = pdb.row::<LocalScopeRow>(scope) else {
                continue;
            };
            let rows = pdb.scope_variables(scope);
            let variables = rows.filter_map(|v| pdb.row::<LocalVariableRow>(v));
            out.extend(variables.map(|v| NamedLocal {
                slot: u32::from(v.index),
                name: pdb.string(v.name).into_owned(),
                scope: (s.start_offset, s.length),
            }));
        }
        out
    }
}
