//! A module's stream: its symbols (renumbered, each 4-byte aligned, each
//! scope's `pParent` and `pEnd` set to where its records now are), its C13
//! subsections, and the records it gives the globals (data, typedefs and
//! constants at file scope; `S_PROCREF`s for its procedures), as link.exe
//! (and LLVM, in lld's `PDB.cpp`) route them.

use crate::dbi::ModuleId;
use crate::merge::{MergedIndex, SourceIndex};
use turbonop_codeview::c13::CV_SIGNATURE_C13;
use turbonop_codeview::symbol_refs;
use turbonop_codeview::symbols::kind::*;
use turbonop_codeview::type_refs::Ref;

/// A module being built.
#[derive(Debug, Default)]
pub struct ModuleStream {
    /// The stream's start: its signature (once there is anything), then
    /// the symbols: offsets here are the stream's. (The C13 subsections
    /// are added after them in place when it's finished.)
    symbols: Vec<u8>,
    /// The C13 subsections.
    c13: Vec<u8>,
    /// Records for the globals stream: whole, one after another (each
    /// 4-byte aligned, its length first; [`crate::gsi::records`]).
    pub globals: Vec<u8>,
    /// Open scopes: each one's record offset (in the stream).
    scopes: Vec<u32>,
    /// Whether a record closed a scope none had opened, or is too long to
    /// be written ([`ModuleStream::is_malformed`]).
    malformed: bool,
    /// Each S_FILESTATIC's record offset (in the stream), in order.
    file_statics: Vec<u32>,
    /// Kinds seen that are neither known to have no index fields nor
    /// known to have them (left as they were).
    pub unknown_kinds: Vec<u16>,
    /// A record's index fields, found in turn: room kept from record to
    /// record (and module to module, in a reused stream).
    refs: Vec<Ref>,
}

/// The longest record's length field: its size, padded to 4 bytes, must
/// still be one.
const LONGEST: usize = 0xFFFE;

/// The most a symbol record holds after its length and kind.
const MOST_BODY: usize = 0xFFFC;

/// A symbol record's body that ends in a name, the name cut (its NUL kept)
/// if the record would be too long.
pub fn fitting(body: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if body.len() <= MOST_BODY {
        return body.into();
    }
    let mut cut = body[..MOST_BODY].to_vec();
    cut[MOST_BODY - 1] = 0;
    cut.into()
}

/// The stream's signature's length, before its first record.
const SIGNATURE_LEN: usize = size_of::<u32>();

/// A symbol record's length and kind, before its body.
const RECORD_HEADER: usize = 4;

/// Where a scope's record (from its length) has the scope's parent's
/// offset (`pParent`), its end's (`pEnd`), and, for some, the next
/// scope's (`pNext`): each 4 bytes.
const SCOPE_PARENT: usize = 4;
const SCOPE_END: usize = 8;
const SCOPE_NEXT: usize = 12;

/// Where an `S_FILESTATIC` (from its length) has its module file name
/// (an offset in the object's string table): after its type.
const FILE_STATIC_NAME: usize = 8;

/// Where a procedure's record (from its length) has its type, or an
/// `S_*PROC32_ID`'s its id.
const PROCEDURE_TYPE: usize = 28;

/// An open scope's place ([`ModuleStream::scopes`]) when its record has no
/// field for the scope's end.
const NO_PLACE: u32 = u32::MAX;

/// The module stream's global references list after the C13 subsections:
/// its size, 0 (none).
const NO_GLOBAL_REFS: [u8; 4] = [0; 4];

/// Kinds `symbol_refs` gives no layout for, but known to hold no type or id
/// index: where a parameter is known on entry to its function (the
/// compiler's back end writes them for `/O2 /GL`), its value, and a global's
/// address (its offset and section).
const WITHOUT_INDICES: [u16; 2] = [S_DEFRANGE_CONSTVAL_ON_ENTRY, S_DEFRANGE_GLOBALSYM_ON_ENTRY];

/// Whether a scope of `kind` has a `pNext` field (after `pEnd`).
fn has_next(kind: u16) -> bool {
    matches!(
        kind,
        S_GPROC32
            | S_LPROC32
            | S_GPROC32_ID
            | S_LPROC32_ID
            | S_LPROC32_DPC
            | S_LPROC32_DPC_ID
            | S_THUNK32
            | S_GMANPROC
            | S_LMANPROC
    )
}

/// The little-endian `u16` at `b[o..]`, which the caller has checked is
/// there.
fn u16_at(b: &[u8], o: usize) -> u16 {
    turbonop_core::u16_le_at(b, o).expect("a u16 in bounds")
}

fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

impl ModuleStream {
    /// The offset (in the stream) the next record will have.
    fn next(&self) -> u32 {
        u32::try_from(self.symbols.len().max(SIGNATURE_LEN)).expect("a module under 4 GB")
    }

    /// Room for `symbols` more bytes of symbol records and `c13` of C13
    /// subsections, made at once (a module's, known before it's built).
    pub fn reserve(&mut self, symbols: usize, c13: usize) {
        self.started().reserve(symbols);
        self.c13.reserve(c13);
    }

    /// The symbols, the signature first.
    fn started(&mut self) -> &mut Vec<u8> {
        if self.symbols.is_empty() {
            self.symbols
                .extend_from_slice(&CV_SIGNATURE_C13.to_le_bytes());
        }
        &mut self.symbols
    }

    /// Rewrites each S_FILESTATIC's module file name (an offset into the
    /// object's string table) by `f` (to the PDB's `/names`).
    pub fn remap_file_statics(&mut self, f: &mut dyn FnMut(u32) -> u32) {
        // S_FILESTATIC: type, the file name's offset, flags, name. (Each
        // one's offset kept as it was added: the name's offset there.)
        for &at in &self.file_statics {
            let at = at as usize + FILE_STATIC_NAME;
            let field = &mut self.symbols[at..at + 4];
            let old = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
            field.copy_from_slice(&f(old).to_le_bytes());
        }
    }

    /// Adds the symbol records `data` (a `DEBUG_S_SYMBOLS` subsection's),
    /// with `map` renumbering a type (`false`) or id (`true`) index, for
    /// module `module`. Whether they were all added: one that
    /// runs past the end of `data`, or is too short to be one, isn't, nor
    /// is anything after it.
    pub fn add_symbols(
        &mut self,
        data: &[u8],
        map: &dyn Fn(SourceIndex, bool) -> MergedIndex,
        func_type: &dyn Fn(MergedIndex) -> MergedIndex,
        module: ModuleId,
    ) -> bool {
        self.add_symbols_patched(data, &|_, _| {}, map, func_type, module, &|_| true)
    }

    /// [`Self::add_symbols`], each record's copy first patched by `patch`
    /// (given its offset in `data`): relocated, as the records are read
    /// from an object's section and its relocations; of its global
    /// typedefs (S_UDT), only those `typedef_kept` says go to the globals.
    pub fn add_symbols_patched(
        &mut self,
        data: &[u8],
        patch: &dyn Fn(usize, &mut [u8]),
        map: &dyn Fn(SourceIndex, bool) -> MergedIndex,
        func_type: &dyn Fn(MergedIndex) -> MergedIndex,
        module: ModuleId,
        typedef_kept: &dyn Fn(&[u8]) -> bool,
    ) -> bool {
        let mut at = 0usize;
        let mut refs = std::mem::take(&mut self.refs);
        // (The records grow only by their padding, a few by more.)
        self.started().reserve(data.len());
        // (Each record copied to the stream's end and changed there: those
        // that go to the globals alone taken back off.)
        while at + RECORD_HEADER <= data.len() {
            let len = usize::from(u16_at(data, at));
            let end = at + 2 + len;
            if len < 2 || end > data.len() {
                break;
            }
            if len > LONGEST {
                self.malformed = true;
                at = data.len();
                break;
            }
            let kind = u16_at(data, at + 2);
            let start = self.symbols.len();
            let offset = u32::try_from(start).expect("a module under 4 GB");
            self.symbols.extend_from_slice(&data[at..end]);
            patch(at, &mut self.symbols[start..]);
            at = end;
            // Renumbered.
            refs.clear();
            // (A kind whose layout isn't known is kept as it was.)
            if symbol_refs::refs(kind, &self.symbols[start + RECORD_HEADER..], &mut refs).is_err()
                && !WITHOUT_INDICES.contains(&kind)
                && !self.unknown_kinds.contains(&kind)
            {
                self.unknown_kinds.push(kind);
            }
            for r in &refs {
                let o = start + RECORD_HEADER + r.offset as usize;
                let s = &self.symbols;
                let ti = u32::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3]]);
                put32(&mut self.symbols, o, map(SourceIndex::new(ti), r.id).raw());
            }
            // An old object's records with length-prefixed names (an
            // import library's descriptor objects': C11's S_OBJNAME_ST and
            // S_COMPILE2_ST) become those with NUL-terminated ones, as
            // link.exe writes them.
            let kind = match st_to_sz(kind, &self.symbols[start..]) {
                Some(r) => {
                    self.symbols.truncate(start);
                    self.symbols.extend_from_slice(&r);
                    u16_at(&self.symbols, start + 2)
                }
                None => kind,
            };
            // A procedure named by its id (S_GPROC32_ID) becomes one named
            // by its type, and S_PROC_ID_END an S_END, as link.exe writes
            // them (DIA reads only those).
            let kind = match kind {
                S_GPROC32_ID | S_LPROC32_ID | S_LPROC32_DPC_ID
                    if self.symbols.len() - start >= PROCEDURE_TYPE + 4 =>
                {
                    let at = start + PROCEDURE_TYPE;
                    let id = u32::from_le_bytes(self.symbols[at..at + 4].try_into().expect("4"));
                    let ty = func_type(MergedIndex::new(id));
                    put32(&mut self.symbols, at, ty.raw());
                    let k = match kind {
                        S_GPROC32_ID => S_GPROC32,
                        S_LPROC32_ID => S_LPROC32,
                        _ => S_LPROC32_DPC,
                    };
                    self.symbols[start + 2..start + 4].copy_from_slice(&k.to_le_bytes());
                    k
                }
                S_PROC_ID_END => {
                    self.symbols[start + 2..start + 4].copy_from_slice(&S_END.to_le_bytes());
                    S_END
                }
                k => k,
            };
            // Aligned to 4, the length with it.
            let n = (self.symbols.len() - start).next_multiple_of(4);
            self.symbols.resize(start + n, 0);
            let l = u16::try_from(n - 2).expect("a record under 64 KB");
            self.symbols[start..start + 2].copy_from_slice(&l.to_le_bytes());
            let depth = self.scopes.len();
            let rec = start..start + n;
            match kind {
                S_GDATA32 | S_GTHREAD32 | S_PROCREF | S_LPROCREF | S_DATAREF | S_CONSTANT
                    if depth == 0 =>
                {
                    self.globals.extend_from_slice(&self.symbols[rec]);
                    self.symbols.truncate(start);
                    continue;
                }
                S_UDT if depth == 0 => {
                    if typedef_kept(&self.symbols[rec.clone()]) {
                        self.globals.extend_from_slice(&self.symbols[rec]);
                    }
                    self.symbols.truncate(start);
                    continue;
                }
                S_LDATA32 | S_LTHREAD32 if depth == 0 => {
                    self.globals.extend_from_slice(&self.symbols[rec.clone()]);
                }
                _ => {}
            }
            if opens_scope(kind) && n < SCOPE_END + 4 {
                // (Too short to say where its scope ends.)
                self.scopes.push(NO_PLACE);
            } else if opens_scope(kind) {
                put32(
                    &mut self.symbols,
                    start + SCOPE_PARENT,
                    (self.scopes.last().copied())
                        .filter(|&open| open != NO_PLACE)
                        .unwrap_or(0),
                );
                put32(&mut self.symbols, start + SCOPE_END, 0);
                if has_next(kind) && n >= SCOPE_NEXT + 4 {
                    put32(&mut self.symbols, start + SCOPE_NEXT, 0);
                }
                if depth == 0
                    && matches!(
                        kind,
                        S_GPROC32
                            | S_LPROC32
                            | S_GPROC32_ID
                            | S_LPROC32_ID
                            | S_LPROC32_DPC
                            | S_LPROC32_DPC_ID
                    )
                {
                    procref(&self.symbols[rec], kind, offset, module, &mut self.globals);
                }
                self.scopes.push(offset);
            } else if closes_scope(kind) {
                match self.scopes.pop() {
                    Some(NO_PLACE) => {}
                    Some(open) => put32(&mut self.symbols, open as usize + SCOPE_END, offset),
                    None => self.malformed = true,
                }
            }
            if kind == S_FILESTATIC && n >= FILE_STATIC_NAME + 4 {
                self.file_statics.push(offset);
            }
        }
        self.refs = refs;
        at == data.len()
    }

    /// Whether the symbols added can't be a module's: a scope is still open,
    /// one was closed that wasn't open, or a record is too long. (Not if
    /// any is of a kind not known, which may open a scope.)
    pub fn is_malformed(&self) -> bool {
        self.unknown_kinds.is_empty() && (self.malformed || !self.scopes.is_empty())
    }

    /// Adds a C13 subsection (`kind`, `data`), padded to 4.
    pub fn add_subsection(&mut self, kind: u32, data: &[u8]) {
        self.add_subsection_patched(kind, data, &mut |_| {});
    }

    /// [`Self::add_subsection`], its copy then changed by `patch` (given
    /// the copy of `data`): relocated in place, not copied first.
    pub fn add_subsection_patched(
        &mut self,
        kind: u32,
        data: &[u8],
        patch: &mut dyn FnMut(&mut [u8]),
    ) {
        self.c13.extend_from_slice(&kind.to_le_bytes());
        self.c13
            .extend_from_slice(&u32::try_from(data.len()).expect("small").to_le_bytes());
        let at = self.c13.len();
        self.c13.extend_from_slice(data);
        patch(&mut self.c13[at..]);
        while !self.c13.len().is_multiple_of(4) {
            self.c13.push(0);
        }
    }

    /// Adds one record built by the linker (`* Linker *`'s). One too long
    /// for a record (its name, last in it) is cut short.
    pub fn add_record(&mut self, kind: u16, body: &[u8]) {
        let body = &*fitting(body);
        let n = (RECORD_HEADER + body.len()).next_multiple_of(4);
        let l = u16::try_from(n - 2).expect("small");
        if kind == S_FILESTATIC && n >= FILE_STATIC_NAME + 4 {
            self.file_statics.push(self.next());
        }
        self.started().extend_from_slice(&l.to_le_bytes());
        self.symbols.extend_from_slice(&kind.to_le_bytes());
        self.symbols.extend_from_slice(body);
        while !self.symbols.len().is_multiple_of(4) {
            self.symbols.push(0);
        }
    }

    /// Whether the module has nothing for a stream.
    pub fn is_empty(&self) -> bool {
        self.symbols.len() <= SIGNATURE_LEN && self.c13.is_empty()
    }

    /// Gives back the room the symbols and globals were made with but
    /// don't use (the symbols made room for every record, and the globals
    /// among them leave): each copied into a buffer of its size, the
    /// symbols' with room for the C13 subsections and `more` bytes of
    /// those still to be added, so that [`ModuleStream::finish`] needn't
    /// grow it. A module's buffers are made for its input's records; while
    /// all of a link's modules wait to be finished, their unused room
    /// would stay (on chrome.dll, 1.3 GB of the symbols' 3.6 and 0.45 GB
    /// of the globals' 1.1).
    pub fn compact(&mut self, more: usize) {
        let want = self.symbols.len() + self.c13.len() + more + NO_GLOBAL_REFS.len();
        // (Copied only if it gives back more than an eighth.)
        if self.symbols.capacity() > want + want / 8 {
            let mut s = Vec::with_capacity(want);
            s.extend_from_slice(&self.symbols);
            self.symbols = s;
        }
        let n = self.globals.len();
        if self.globals.capacity() > n + n / 8 {
            self.globals = self.globals.as_slice().to_vec();
        }
    }

    /// Its buffers' room in all (bytes).
    pub fn capacity(&self) -> usize {
        self.symbols.capacity() + self.c13.capacity() + self.globals.capacity()
    }

    /// It, built, its symbols' buffer with room for its C13 subsections
    /// and `more` bytes of those still to be added (so that
    /// [`ModuleStream::finish`] needn't grow it): grown now only if the
    /// room [`ModuleStream::reserve`]d was short. Its record fields' room
    /// given back.
    pub fn sized(mut self, more: usize) -> ModuleStream {
        self.symbols
            .reserve(self.c13.len() + more + NO_GLOBAL_REFS.len());
        self.refs = Vec::new();
        self
    }

    /// The symbols' size, with the signature (`SymByteSize`).
    pub fn sym_bytes(&self) -> u32 {
        self.next()
    }

    /// The C13 subsections' size.
    pub fn c13_bytes(&self) -> u32 {
        u32::try_from(self.c13.len()).expect("small")
    }

    /// The stream [`ModuleStream::finish`] gives, in pieces, not copied
    /// together: the signature and the symbols, the C13 subsections, the
    /// empty global references list.
    pub fn pieces(&self) -> [&[u8]; 3] {
        const SIGNATURE: [u8; 4] = CV_SIGNATURE_C13.to_le_bytes();
        let symbols: &[u8] = if self.symbols.is_empty() {
            &SIGNATURE
        } else {
            &self.symbols
        };
        [symbols, &self.c13, &NO_GLOBAL_REFS]
    }

    /// The stream's length ([`ModuleStream::pieces`]'s).
    pub fn stream_len(&self) -> usize {
        self.pieces().iter().map(|p| p.len()).sum()
    }

    /// The stream: signature (4, C13), symbols, C13 subsections, and an
    /// empty global references list.
    pub fn finish(mut self) -> Vec<u8> {
        let c13 = std::mem::take(&mut self.c13);
        let mut out = std::mem::take(self.started());
        out.reserve_exact(c13.len() + NO_GLOBAL_REFS.len());
        out.extend_from_slice(&c13);
        out.extend_from_slice(&NO_GLOBAL_REFS);
        out
    }
}

/// `rec` (a whole record of `kind`), its length-prefixed name made
/// NUL-terminated, if it is one link.exe converts: `S_OBJNAME_ST` (its
/// signature, then its name) as `S_OBJNAME`, `S_COMPILE2_ST` (flags,
/// machine, six version numbers, then its version string) as
/// `S_COMPILE2`.
fn st_to_sz(kind: u16, rec: &[u8]) -> Option<Vec<u8>> {
    let (fixed, now) = match kind {
        S_OBJNAME_ST => (4, S_OBJNAME),
        S_COMPILE2_ST => (18, S_COMPILE2),
        _ => return None,
    };
    let body = rec.get(RECORD_HEADER..)?;
    let n = usize::from(*body.get(fixed)?);
    let name = body.get(fixed + 1..fixed + 1 + n)?;
    let mut out = Vec::with_capacity(RECORD_HEADER + fixed + n + 1);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&now.to_le_bytes());
    out.extend_from_slice(&body[..fixed]);
    out.extend_from_slice(name);
    out.push(0);
    let l = u16::try_from(out.len() - 2).ok()?;
    out[..2].copy_from_slice(&l.to_le_bytes());
    Some(out)
}

/// `S_PROCREF` (or `S_LPROCREF`) for a procedure record `rec` at `offset`
/// in module `module`'s stream, added to `out`.
fn procref(rec: &[u8], kind: u16, offset: u32, module: ModuleId, out: &mut Vec<u8>) {
    let body = &rec[RECORD_HEADER..];
    let r = turbonop_codeview::SymbolRecord {
        offset: 0,
        kind,
        data: body,
    };
    let name = r.name().unwrap_or_default();
    let refkind = if matches!(kind, S_GPROC32 | S_GPROC32_ID) {
        S_PROCREF
    } else {
        S_LPROCREF
    };
    let start = out.len();
    // (Its name's checksum, the procedure's offset, its module, its name.)
    let n = (RECORD_HEADER + 4 + 4 + 2 + name.len() + 1).next_multiple_of(4);
    out.extend_from_slice(&u16::try_from(n - 2).expect("small").to_le_bytes());
    out.extend_from_slice(&refkind.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&module.number().to_le_bytes());
    out.extend_from_slice(name);
    out.resize(start + n, 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name too long for its record is cut, not panicked on.
    #[test]
    fn a_record_too_long_is_cut() {
        let mut module = ModuleStream::default();
        let mut body = vec![b'n'; 70_000];
        body.push(0);
        module.add_record(S_OBJNAME, &body);
        module.add_record(S_OBJNAME, b"after\0");
        let length = usize::from(u16_at(&module.symbols, 4));
        assert_eq!(length + 2, 0x1_0000);
        assert_eq!(module.symbols[4 + length + 1], 0);
        assert_eq!(&module.symbols[4 + length + 2 + 4..][..6], b"after\0");
    }

    fn record(kind: u16, body: &[u8]) -> Vec<u8> {
        let length = u16::try_from(2 + body.len()).unwrap();
        [&length.to_le_bytes()[..], &kind.to_le_bytes()[..], body].concat()
    }

    /// What a parameter is on entry is kept as it was, as records with no
    /// index are; a kind nothing is known of is noted.
    #[test]
    fn a_parameters_value_on_entry_is_no_unknown_kind() {
        let value = record(S_DEFRANGE_CONSTVAL_ON_ENTRY, &77u32.to_le_bytes());
        let global = record(
            S_DEFRANGE_GLOBALSYM_ON_ENTRY,
            &[0x98, 0x85, 0, 0, 2, 0, 0, 0],
        );
        let unknown = record(0x1200, &[0; 4]);
        let mut module = ModuleStream::default();
        let symbols = [&value[..], &global, &unknown].concat();
        module.add_symbols(
            &symbols,
            &|_, _| panic!("no index"),
            &|t| t,
            ModuleId::new(1),
        );
        assert_eq!(module.unknown_kinds, [0x1200]);
        assert!(module.symbols.ends_with(&symbols));
    }

    /// A function's record, `S_GPROC32`.
    fn function() -> Vec<u8> {
        record(S_GPROC32, &[&[0; 35][..], b"f\0"].concat())
    }

    /// `records` added: the module, and whether all of them are in it.
    fn added(records: &[&[u8]]) -> (ModuleStream, bool) {
        let mut module = ModuleStream::default();
        let whole = module.add_symbols(
            &records.concat(),
            &|t, _| MergedIndex::same(t),
            &|t| t,
            ModuleId::new(0),
        );
        (module, whole)
    }

    /// Each scope's parent and end are where those records are now.
    #[test]
    fn scopes_say_where_they_end() {
        let block = record(S_BLOCK32, &[0; 19]);
        let end = record(S_END, &[]);
        let (module, whole) = added(&[&function(), &block, &end, &end]);
        assert!(whole && !module.is_malformed());
        let u32_at = |at: usize| turbonop_core::u32_le_at(&module.symbols, at).unwrap();
        let (f, b) = (4, 4 + 44);
        let (block_end, function_end) = (b + 24, b + 28);
        assert_eq!((u32_at(f + 4), u32_at(f + 8)), (0, function_end));
        let b = b as usize;
        assert_eq!((u32_at(b + 4), u32_at(b + 8)), (4, block_end));
    }

    /// What comes before a damaged record is kept, and nothing after it.
    #[test]
    fn a_damaged_record_ends_the_symbols() {
        let name = record(S_OBJNAME, b"\0\0\0\0a\0");
        let runs_past = [200, 0, 0x08, 0x11, 0, 0, 0, 0];
        for damage in [&runs_past[..], &[1, 0, 0x08, 0x11], &[9, 0]] {
            let (module, whole) = added(&[&name, damage]);
            assert!(!whole && !module.is_malformed());
            assert_eq!(module.sym_bytes(), 4 + 12, "its signature and the name");
            assert!(module.globals.is_empty());
        }
    }

    /// Scopes that don't begin and end in turn, and a record whose length
    /// can't be written once padded, aren't a module's.
    #[test]
    fn unbalanced_scopes_are_malformed() {
        let end = record(S_END, &[]);
        let too_long = [&[0xFF, 0xFF, 0x07, 0x11][..], &vec![0; 0xFFFD]].concat();
        for records in [
            &[&function()[..]][..],
            &[&end],
            &[&end, &function(), &end],
            &[&too_long],
        ] {
            assert!(added(records).0.is_malformed());
        }
        // (A record of a kind not known may be one that opens a scope.)
        assert!(!added(&[&record(0x7777, &[]), &end]).0.is_malformed());
    }
}
