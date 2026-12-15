//! Layer 3 on an image: its code as functions of blocks, lowered with
//! their blocks in any order and their metadata regenerated, as an
//! object's (docs/raising-images.md, "The layers, for images").
//!
//! An image's unwind information and exception-handling tables are its
//! own data, reached through `.pdata`: pieces, as an object's `.pdata`
//! and `.xdata` are sections, so layer 3 reads and regenerates them as it
//! does an object's. Its debug information is in its PDB's module
//! streams: each module's symbol records and C13 subsections are laid
//! into the module as a `.debug$S` section ([`ImageFunctions::new`]), each
//! address in a procedure's code a reference to the procedure's symbol
//! (`SECREL` and `SECTION`, as an object relocates it). So functions are
//! cut into blocks where an object's would be (at every address its
//! debug information names in its code), a function whose records can't
//! be rebuilt is kept in its order as an object's is, and lowering gives
//! the map each procedure's records were rebuilt over
//! ([`LoweredFunctions::procedures`]), for the PDB's rewrite
//! ([`with_pdb_functions`](super::with_pdb_functions)). The `.debug$S`
//! sections are the module's only while it is functions: lowering drops
//! them.

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use turbonop_codeview::rebuild::CodeMap;
use turbonop_codeview::symbol_refs::{self, Field};
use turbonop_codeview::symbols::{SymbolIter, kind};
use turbonop_isa::{Certainty, Part, Reference, Referent, Relation, SectionId, SymbolId};
use turbonop_isa_code::{Data, DataField, DataReference};

use crate::error::LowerError;
use crate::function::{self, FunctionError, FunctionModule};
use crate::module::{
    Contents, Definition, FormatData, Module, Section, SectionFormat, SectionKind, SymbolFormat,
};

/// A PDB module's debug information, as its stream holds it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModuleDebug {
    /// The module's index in the DBI.
    pub module: u16,
    /// Its symbol records, after the stream's signature (so the first is
    /// at stream offset 4).
    pub symbols: Vec<u8>,
    /// Its C13 subsections, each with its kind, length, and padding.
    pub c13: Vec<u8>,
}

/// Each module's debug information in `pdb` (a module with no stream has
/// none), read on every core.
///
/// # Errors
///
/// The DBI stream doesn't read.
pub fn read_modules(pdb: &turbonop_pdb::Pdb<'_>) -> Result<Vec<ModuleDebug>, turbonop_core::Error> {
    let dbi = pdb.dbi()?;
    let modules: Vec<(usize, turbonop_pdb::dbi::Module<'_>)> =
        dbi.modules().iter().copied().enumerate().collect();
    let read = turbonop_par::map_balanced(&modules, 2, |(k, m)| {
        let Ok(Some(stream)) = pdb.module_stream(m) else {
            return None;
        };
        let mut c13 = Vec::new();
        for (kind, data) in stream.subsections() {
            turbonop_codeview::c13::push_subsection(&mut c13, kind, data);
        }
        Some(ModuleDebug {
            module: u16::try_from(*k).unwrap_or(u16::MAX),
            symbols: stream.symbol_bytes().to_vec(),
            c13,
        })
    });
    let mut out: Vec<ModuleDebug> = read.into_iter().flatten().collect();
    if let Some(frames) = frames(pdb, &dbi, &out)? {
        out.push(frames);
    }
    Ok(out)
}

/// x86: the PDB's frame records (the DBI's frame data and FPO streams: a
/// linker moves its objects' `DEBUG_S_FRAMEDATA` and `.debug$F` there) as
/// `DEBUG_S_FRAMEDATA` subsections of a module of their own. Frame data
/// is a subsection for each procedure with records, its base the
/// procedure's start, as an object's is; an FPO record (in frame data's
/// form: its start, size, and prolog) is a subsection of its own, its
/// base its start, as an object relocates each one's start. So layer 3
/// finds each function's frame records as it finds an object's (and the
/// same labels in its code), and keeps each one's prolog whole. (Lowering
/// drops the module: the PDB's rewrite moves the records themselves.)
/// `None` if the PDB has none.
fn frames(
    pdb: &turbonop_pdb::Pdb<'_>,
    dbi: &turbonop_pdb::dbi::DbiStream<'_>,
    modules: &[ModuleDebug],
) -> Result<Option<ModuleDebug>, turbonop_core::Error> {
    use turbonop_pdb::dbi::dbg_stream;
    let stream = |which: usize| -> Result<Vec<u8>, turbonop_core::Error> {
        match dbi.debug_stream(which) {
            Some(s) => Ok(pdb.msf().stream(s)?.into_owned()),
            None => Ok(Vec::new()),
        }
    };
    let records: Vec<[u8; 32]> = stream(dbg_stream::NEW_FPO)?.as_chunks::<32>().0.to_vec();
    let fpo = stream(dbg_stream::FPO)?;
    if records.is_empty() && fpo.len() < 16 {
        return Ok(None);
    }
    let mut c13 = Vec::new();
    for f in fpo.as_chunks::<16>().0 {
        // (Its base, then the record: start 0, its size, its prolog.)
        let mut data = [0u8; 36];
        data[..4].copy_from_slice(&f[..4]);
        data[8..12].copy_from_slice(&f[4..8]);
        data[4 + 24] = f[14];
        turbonop_codeview::c13::push_subsection(&mut c13, 0xF5, &data);
    }
    // The procedures: (start RVA, length), sorted.
    let sections = pdb.sections()?;
    let mut procedures: Vec<(u32, u32)> = Vec::new();
    for m in modules {
        for r in SymbolIter::new(&m.symbols, 0) {
            if is_procedure(r.kind)
                && let (Some(len), Some(offset), Some(section)) =
                    (word(r.data, 12), word(r.data, 28), half(r.data, 32))
                && let Some(s) = usize::from(section)
                    .checked_sub(1)
                    .and_then(|k| sections.get(k))
            {
                procedures.push((s.0.wrapping_add(offset), len));
            }
        }
    }
    procedures.sort_unstable();
    // Each record by the procedure holding it (else by its own start).
    let mut by_base: BTreeMap<u32, Vec<[u8; 32]>> = BTreeMap::new();
    for mut r in records {
        let start = word(&r, 0).unwrap_or(0);
        let k = procedures.partition_point(|p| p.0 <= start);
        let base = k
            .checked_sub(1)
            .map(|k| procedures[k])
            .filter(|&(s, len)| start - s < len.max(1))
            .map_or(start, |p| p.0);
        r[..4].copy_from_slice(&(start - base).to_le_bytes());
        by_base.entry(base).or_default().push(r);
    }
    for (base, list) in by_base {
        let mut data = Vec::with_capacity(4 + 32 * list.len());
        data.extend_from_slice(&base.to_le_bytes());
        for r in list {
            data.extend_from_slice(&r);
        }
        turbonop_codeview::c13::push_subsection(&mut c13, 0xF5, &data);
    }
    Ok(Some(ModuleDebug {
        module: u16::MAX,
        symbols: Vec::new(),
        c13,
    }))
}

/// An image's module raised to functions of blocks, with its PDB's
/// modules' debug information as `.debug$S` sections.
#[derive(Clone, Debug)]
pub struct ImageFunctions<'data> {
    /// The functions. Its module's first [`pieces`](Self::pieces)
    /// sections are the image's; each after them is a PDB module's debug
    /// information.
    pub functions: FunctionModule<'data>,
    /// How many of the module's sections are the image's pieces.
    pub pieces: usize,
    /// Each procedure in the `.debug$S` sections: its section, its
    /// record's offset there, and its RVA in the image.
    procedures: Vec<(SectionId, u32, u32)>,
}

/// An image's functions, lowered.
#[derive(Clone, Debug)]
pub struct LoweredFunctions<'data> {
    /// What layer 3's lowering gives ([`FunctionModule::lower_with_metadata`]),
    /// its module the image's pieces only: [`lower`](super::lower) makes
    /// the image of it.
    pub lowered: function::Lowered<'data>,
    /// Each procedure whose records must be rebuilt: its old RVA, and the
    /// map its code moved over (its function's, clipped to its length, or
    /// joined from the functions it covers), sorted by RVA.
    pub procedures: Vec<(u32, CodeMap)>,
}

/// An image's functions lowered with its pinned pieces in their places
/// ([`ImageFunctions::lower_pinned`]).
#[derive(Clone, Debug)]
pub struct PinnedLowering<'data> {
    /// The functions, lowered.
    pub functions: LoweredFunctions<'data>,
    /// The image.
    pub image: super::Lowered,
    /// The functions kept in their order to keep pinned pieces in place,
    /// and why (layer 3's own are in the functions' [`kept`](function::Lowered::kept)).
    pub kept: Vec<(usize, ImageKeep)>,
    /// How many times the functions were lowered.
    pub passes: usize,
    /// The pieces moved to the overflow section
    /// ([`OVERFLOW`](super::OVERFLOW)), by the module's section order.
    pub moved_out: Vec<usize>,
}

/// Why a function of an image kept its order to keep pinned pieces in
/// their places.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ImageKeep {
    /// Its piece is pinned.
    Pinned,
    /// Its piece grew, and what grew would push a pinned piece from its
    /// place.
    Room,
}

impl core::fmt::Display for ImageKeep {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            ImageKeep::Pinned => "its piece keeps its place",
            ImageKeep::Room => "moved, it would push a piece that keeps its place",
        })
    }
}

/// How many pieces [`ImageFunctions::lower_pinned`] takes back from the
/// overflow section, one lowering each, before it moves none there.
const STAY: usize = 8;

impl<'data> ImageFunctions<'data> {
    /// `module` (an image's, [`raise`](super::raise)d) as functions of
    /// blocks ([`function::raise`]), with `debug` (its PDB's modules,
    /// [`read_modules`]) laid in as `.debug$S` sections.
    ///
    /// # Errors
    ///
    /// [`FunctionError`]: as [`function::raise`].
    pub fn new(
        mut module: Module<'data>,
        debug: &[ModuleDebug],
    ) -> Result<ImageFunctions<'data>, FunctionError> {
        let pieces = module.sections.len();
        let procedures = lay_in(&mut module, debug);
        let functions = function::raise(module)?;
        Ok(ImageFunctions {
            functions,
            pieces,
            procedures,
        })
    }

    /// The functions lowered with their blocks in `orders` and their
    /// metadata regenerated ([`FunctionModule::lower_with_metadata`]),
    /// the `.debug$S` sections dropped, and each rebuilt procedure's map
    /// by its RVA.
    ///
    /// # Errors
    ///
    /// [`LowerError`]: as [`FunctionModule::lower_with_metadata`]; or
    /// lowering made a section (a new `.xdata`) that an image has no
    /// piece for.
    pub fn lower(&self, orders: &[Vec<usize>]) -> Result<LoweredFunctions<'data>, LowerError> {
        self.lower_overflowing(orders, false)
    }

    /// [`lower`](Self::lower), and, where `overflow`, a table that would
    /// grow a pinned piece of data written in the overflow section
    /// ([`OVERFLOW`](super::OVERFLOW): a piece of its own there, after its
    /// code) rather than its function kept in order
    /// ([`FunctionModule::lower_with_metadata_overflowing`]). The image
    /// must have room for that section ([`can_overflow`](super::can_overflow)).
    ///
    /// # Errors
    ///
    /// As [`lower`](Self::lower).
    pub fn lower_overflowing(
        &self,
        orders: &[Vec<usize>],
        overflow: bool,
    ) -> Result<LoweredFunctions<'data>, LowerError> {
        let mut lowered = self
            .functions
            .lower_with_metadata_overflowing(orders, overflow)?;
        let debug = self.debug_sections();
        let module = &mut lowered.module;
        let sections = &module.sections;
        // (After the pieces and the `.debug$S` sections, the section of
        // tables that overflowed, if any.)
        if sections.len() < self.pieces + debug
            || sections.len() > self.pieces + debug + usize::from(overflow)
            || sections[self.pieces..]
                .iter()
                .any(|s| !matches!(s.format, SectionFormat::New))
        {
            return Err(LowerError::Format);
        }
        let tables = sections.len() > self.pieces + debug;
        module.sections.drain(self.pieces..self.pieces + debug);
        if tables {
            // (Its symbol's section, now that the `.debug$S` sections are
            // gone.)
            let (from, to) = (self.pieces + debug, self.pieces);
            for symbol in &mut module.symbols {
                if let Definition::Label { section, .. } = &mut symbol.definition
                    && section.0 as usize == from
                {
                    *section = SectionId(u32::try_from(to).map_err(|_| LowerError::Layout)?);
                }
            }
            if !super::overflow_data(module, to) {
                return Err(LowerError::Format);
            }
        }
        let mut procedures: Vec<(u32, CodeMap)> = lowered
            .rebuilt
            .iter()
            .filter_map(|r| {
                let k = self
                    .procedures
                    .binary_search_by_key(&(r.section, r.procedure), |p| (p.0, p.1))
                    .ok()?;
                Some((self.procedures[k].2, r.map.clone()))
            })
            .collect();
        procedures.sort_by_key(|p| p.0);
        Ok(LoweredFunctions {
            lowered,
            procedures,
        })
    }

    /// The image as raised, lowered with every label layer 3 bound
    /// (each block's): the image the PDB describes, and what
    /// [`with_pdb_functions`](super::with_pdb_functions) maps from.
    ///
    /// # Errors
    ///
    /// [`LowerError`]: as [`lower`](super::lower).
    pub fn lower_original(&self) -> Result<super::Lowered, LowerError> {
        super::lower_pieces(&self.functions.module, self.pieces)
    }

    /// Whether function `f` is in a pinned piece
    /// ([`PieceFormat::pinned`](super::PieceFormat::pinned)): its code
    /// keeps its place, so its blocks keep their order.
    #[must_use]
    pub fn is_pinned(&self, f: usize) -> bool {
        self.functions
            .functions
            .get(f)
            .and_then(|function| {
                self.functions
                    .module
                    .sections
                    .get(function.section.0 as usize)
            })
            .is_some_and(|s| matches!(&s.format, SectionFormat::Pe(p) if p.pinned))
    }

    /// [`lower`](Self::lower), and the image lowered from it
    /// ([`lower`](super::lower)), keeping every pinned piece at its place:
    /// the functions in pinned pieces keep their order
    /// ([`ImageKeep::Pinned`]). Where the code that moved would push a
    /// pinned piece (the next section's, when a section of code can't
    /// grow past its end), the pieces that grew most ([`fit`](super::fit))
    /// go to a code section of their own after the last, if `overflow`
    /// allows and the image has room for it ([`overflow`](super::overflow));
    /// else they take their old sizes back, their functions in order
    /// ([`ImageKeep::Room`]), until it fits. `original` is the image as
    /// raised ([`lower_original`](Self::lower_original)).
    ///
    /// # Errors
    ///
    /// [`LowerError`]: as [`lower`](Self::lower) and [`lower`](super::lower);
    /// [`LowerError::Pinned`] where keeping every function in order doesn't
    /// keep a pinned piece's place.
    pub fn lower_pinned(
        &self,
        orders: &[Vec<usize>],
        original: &super::Lowered,
        overflow: bool,
    ) -> Result<PinnedLowering<'data>, LowerError> {
        let fm = &self.functions;
        let mut orders: Vec<Vec<usize>> = fm
            .functions
            .iter()
            .enumerate()
            .map(|(f, function)| match orders.get(f) {
                Some(o) if !o.is_empty() => o.clone(),
                _ => function.identity(),
            })
            .collect();
        let identity = |o: &[usize]| o.iter().enumerate().all(|(k, &b)| k == b);
        let mut kept: Vec<(usize, ImageKeep)> = Vec::new();
        for (f, function) in fm.functions.iter().enumerate() {
            if self.is_pinned(f) && !identity(&orders[f]) {
                orders[f] = function.identity();
                kept.push((f, ImageKeep::Pinned));
            }
        }
        let any_pinned = fm.module.sections[..self.pieces.min(fm.module.sections.len())]
            .iter()
            .any(|s| matches!(&s.format, SectionFormat::Pe(p) if p.pinned));
        let spans: Vec<u32> = original
            .sizes
            .iter()
            .zip(&original.rooms)
            .map(|(&s, &r)| s.saturating_add(r))
            .collect();
        // The pieces moved to the overflow section, sorted.
        let mut moved_out: Vec<usize> = Vec::new();
        // Pieces that went and couldn't reach what they name, sorted.
        let mut stay: Vec<usize> = Vec::new();
        let mut overflowing = overflow;
        // (Tables that would grow a pinned piece go to the overflow
        // section too, where it can be.)
        let tables_overflow = overflow && any_pinned && super::can_overflow(&fm.module);
        let mut passes = 0;
        loop {
            passes += 1;
            let mut lowered = self.lower_overflowing(&orders, tables_overflow)?;
            let module = &mut lowered.lowered.module;
            if !moved_out.is_empty() && super::overflow(module, &moved_out) != moved_out {
                return Err(LowerError::Layout);
            }
            if any_pinned {
                let mut fit = super::fit(module, module.sections.len(), &spans)?;
                // (Where the code that grew may go to the overflow section,
                // it does; the layout is fitted again.)
                while overflowing && !fit.restore.is_empty() {
                    let more: Vec<usize> = fit
                        .restore
                        .iter()
                        .copied()
                        .filter(|k| {
                            moved_out.binary_search(k).is_err() && stay.binary_search(k).is_err()
                        })
                        .collect();
                    let moved = super::overflow(module, &more);
                    if moved.is_empty() {
                        overflowing = false;
                        break;
                    }
                    moved_out.extend(moved);
                    moved_out.sort_unstable();
                    fit = super::fit(module, module.sections.len(), &spans)?;
                }
                if !fit.restore.is_empty() {
                    let mut progress = false;
                    for (f, function) in fm.functions.iter().enumerate() {
                        if !identity(&orders[f])
                            && fit
                                .restore
                                .binary_search(&(function.section.0 as usize))
                                .is_ok()
                        {
                            orders[f] = function.identity();
                            if !lowered.lowered.kept.iter().any(|k| k.function == f) {
                                kept.push((f, ImageKeep::Room));
                            }
                            progress = true;
                        }
                    }
                    if !progress {
                        return Err(LowerError::Pinned {
                            rva: fit
                                .restore
                                .first()
                                .and_then(|&k| original.rvas.get(k).copied())
                                .unwrap_or(0),
                        });
                    }
                    continue;
                }
            }
            let image = match super::lower(&lowered.lowered.module) {
                Ok(image) => image,
                // (Where code in the overflow section can't reach what it
                // names, ARM64's shorter branches and `ADR`: none goes
                // there, and what grew keeps its order instead.)
                Err(e) if !moved_out.is_empty() => {
                    // (The piece that can't reach stays, if it is one that
                    // went; after a few, or if it isn't, none go.)
                    let k = match e {
                        LowerError::Value { section, .. } => Some(section.0 as usize),
                        _ => None,
                    };
                    match k.map(|k| moved_out.binary_search(&k)) {
                        Some(Ok(i)) if stay.len() < STAY => {
                            stay.push(moved_out.remove(i));
                            stay.sort_unstable();
                        }
                        _ => {
                            moved_out.clear();
                            overflowing = false;
                        }
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            return Ok(PinnedLowering {
                functions: lowered,
                image,
                kept,
                passes,
                moved_out,
            });
        }
    }

    /// How many `.debug$S` sections were laid in.
    fn debug_sections(&self) -> usize {
        self.functions.module.sections.len() - self.pieces
    }

    /// Every function's original order.
    pub fn identity(&self) -> Vec<Vec<usize>> {
        self.functions.identity()
    }
}

/// Where the pieces are: each one's RVA and size, by section order, and
/// whether it holds code.
struct Pieces {
    starts: Vec<(u32, u32)>,
    code: Vec<bool>,
}

impl Pieces {
    /// The piece holding `rva`.
    fn holding(&self, rva: u32) -> Option<usize> {
        let k = self.starts.partition_point(|p| p.0 <= rva).checked_sub(1)?;
        (rva < self.starts[k].0 + self.starts[k].1).then_some(k)
    }
}

/// Lays each module's debug information into `module` as a `.debug$S`
/// section: the signature, a symbols subsection holding its records, then
/// its C13 subsections. Each address field in a procedure's records that
/// is in the procedure's code (and its piece) becomes a reference to the
/// symbol at the procedure's start (its offset a `SectionRelative`
/// addend, its section a `SectionIndex`), as an object relocates it; each
/// address in code of a record outside procedures (an assembler's label),
/// one to the symbol before it in its piece; each lines subsection's
/// start, a reference to the symbol there; and each x86 frame data
/// subsection's base, an image-relative reference to the symbol before it
/// in its piece. The
/// procedures: (section, record offset, RVA), sorted.
fn lay_in(module: &mut Module<'_>, debug: &[ModuleDebug]) -> Vec<(SectionId, u32, u32)> {
    let FormatData::Pe(format) = &module.format else {
        return Vec::new();
    };
    let section_rvas: Vec<u32> = format
        .image
        .sections
        .iter()
        .map(|s| s.virtual_address)
        .collect();
    let rva_of = |section: u16, offset: u32| -> Option<u32> {
        section_rvas
            .get(usize::from(section).checked_sub(1)?)?
            .checked_add(offset)
    };
    let pieces = Pieces {
        starts: module
            .sections
            .iter()
            .map(|s| match &s.format {
                SectionFormat::Pe(p) => (p.rva, p.size),
                _ => (u32::MAX, 0),
            })
            .collect(),
        code: module
            .sections
            .iter()
            .map(|s| matches!(s.contents, Contents::Code(_)))
            .collect(),
    };
    // The first symbol (by id) at each RVA that is at a label.
    let mut at_rva: BTreeMap<u32, SymbolId> = BTreeMap::new();
    for (k, s) in module.symbols.iter().enumerate() {
        if let (Definition::Label { .. }, SymbolFormat::Pe(f)) = (&s.definition, &s.format) {
            at_rva
                .entry(f.rva)
                .or_insert(SymbolId(u32::try_from(k).unwrap_or(u32::MAX)));
        }
    }
    let laid = turbonop_par::map_balanced(debug, 2, |m| section_of(m, &rva_of, &pieces, &at_rva));
    let mut procedures = Vec::new();
    for (data, list) in laid {
        let id = SectionId(u32::try_from(module.sections.len()).unwrap_or(u32::MAX));
        procedures.extend(list.into_iter().map(|(at, rva)| (id, at, rva)));
        module.sections.push(Section {
            name: Cow::Borrowed(b".debug$S"),
            kind: SectionKind::Debug,
            alignment: 4,
            flags: u64::from(
                turbonop_coff::section_characteristics::CNT_INITIALIZED_DATA
                    | turbonop_coff::section_characteristics::MEM_DISCARDABLE
                    | turbonop_coff::section_characteristics::MEM_READ,
            ),
            contents: Contents::Data(data),
            format: SectionFormat::New,
        });
    }
    procedures.sort_unstable();
    procedures
}

/// Where a symbols subsection's records start in the section laid in.
const RECORDS: u32 = 12;

/// One module's `.debug$S` section, and its procedures (record offset,
/// RVA).
fn section_of(
    m: &ModuleDebug,
    rva_of: &(impl Fn(u16, u32) -> Option<u32> + Sync),
    pieces: &Pieces,
    at_rva: &BTreeMap<u32, SymbolId>,
) -> (Data<turbonop_isa_any::AnyField>, Vec<(u32, u32)>) {
    let mut bytes = Vec::with_capacity(16 + m.symbols.len() + m.c13.len());
    bytes.extend_from_slice(&turbonop_codeview::c13::CV_SIGNATURE_C13.to_le_bytes());
    turbonop_codeview::c13::push_subsection(&mut bytes, 0xF1, &m.symbols);
    let c13_at = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    bytes.extend_from_slice(&m.c13);
    let mut references: Vec<DataReference<turbonop_isa_any::AnyField>> = Vec::new();
    let mut procedures = Vec::new();
    let mut reference = |bytes: &mut [u8], at: u32, section_at: u32, symbol, addend: i64| {
        if (section_at as usize + 2) > bytes.len() {
            return;
        }
        let Some(field) = bytes.get_mut(at as usize..at as usize + 4) else {
            return;
        };
        // (The bytes hold the addend, as an object's do; the section 0.)
        field.copy_from_slice(&i32::try_from(addend).unwrap_or(0).to_le_bytes());
        bytes[section_at as usize..section_at as usize + 2].fill(0);
        for (offset, width, relation, addend) in [
            (at, 4, Relation::SectionRelative, addend),
            (section_at, 2, Relation::SectionIndex, 0),
        ] {
            references.push(DataReference {
                offset,
                field: DataField::Width(width),
                reference: Reference {
                    referent: Referent::Symbol(symbol),
                    addend,
                    relation,
                    part: Part::Whole,
                    certainty: Certainty::Certain,
                },
            });
        }
    };
    // The procedures' records: (start RVA, length, its symbol, its piece).
    let mut open: Option<(u32, u32, Option<SymbolId>, Option<usize>)> = None;
    let mut depth = 0usize;
    let mut fields: Vec<(u32, u32)> = Vec::new();
    for r in SymbolIter::new(&m.symbols, 0) {
        let at = RECORDS + r.offset;
        if depth == 0 && is_procedure(r.kind) {
            let len = word(r.data, 12);
            let rva = word(r.data, 28).and_then(|o| rva_of(half(r.data, 32)?, o));
            open = match (len, rva) {
                (Some(len), Some(rva)) => {
                    procedures.push((at, rva));
                    Some((rva, len, at_rva.get(&rva).copied(), pieces.holding(rva)))
                }
                _ => None,
            };
        }
        if let Some((start, len, Some(symbol), piece)) = open {
            fields.clear();
            let _ = symbol_refs::fields(r.kind, r.data, |f| {
                if let Field::Address { offset, section } = f {
                    fields.push((offset, section));
                }
            });
            for &(offset, section) in &fields {
                let Some(rva) = word(r.data, offset as usize)
                    .and_then(|o| rva_of(half(r.data, section as usize)?, o))
                else {
                    continue;
                };
                // (Its end too: a label after its last instruction.)
                let end = start.saturating_add(len);
                if start <= rva && (rva < end && pieces.holding(rva) == piece || rva == end) {
                    reference(
                        &mut bytes,
                        at + 4 + offset,
                        at + 4 + section,
                        symbol,
                        i64::from(rva - start),
                    );
                }
            }
        }
        // A record outside procedures with an address in code (an
        // assembler's label, most often): a reference to the symbol
        // before it in its piece, as an object's names the label.
        if depth == 0 && !is_procedure(r.kind) {
            fields.clear();
            let _ = symbol_refs::fields(r.kind, r.data, |f| {
                if let Field::Address { offset, section } = f {
                    fields.push((offset, section));
                }
            });
            for &(offset, section) in &fields {
                let Some(rva) = word(r.data, offset as usize)
                    .and_then(|o| rva_of(half(r.data, section as usize)?, o))
                else {
                    continue;
                };
                let Some(piece) = pieces.holding(rva).filter(|&k| pieces.code[k]) else {
                    continue;
                };
                let Some((&from, &symbol)) = at_rva.range(pieces.starts[piece].0..=rva).next_back()
                else {
                    continue;
                };
                reference(
                    &mut bytes,
                    at + 4 + offset,
                    at + 4 + section,
                    symbol,
                    i64::from(rva - from),
                );
            }
        }
        if kind::opens_scope(r.kind) {
            depth += 1;
        } else if kind::closes_scope(r.kind) {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                open = None;
            }
        }
    }
    // Each lines subsection's start.
    let mut frame_references = Vec::new();
    if let Ok(subsections) = turbonop_codeview::c13::subsections(&m.c13) {
        let mut at = c13_at;
        for s in subsections {
            let len = u32::try_from(s.data.len()).unwrap_or(u32::MAX);
            let data = at + 8;
            if s.kind == 0xF2
                && let Some(rva) = word(s.data, 0).and_then(|o| rva_of(half(s.data, 4)?, o))
                && let Some(&symbol) = at_rva.get(&rva)
            {
                reference(&mut bytes, data, data + 4, symbol, 0);
            }
            // x86's frame data, with a base (an RVA, which an object's
            // relocation makes): a reference to the symbol before it in
            // its piece.
            if s.kind == 0xF5
                && s.data.len() % 32 == 4
                && let Some(rva) = word(s.data, 0)
                && let Some(piece) = pieces.holding(rva).filter(|&k| pieces.code[k])
                && let Some((&from, &symbol)) =
                    at_rva.range(pieces.starts[piece].0..=rva).next_back()
            {
                bytes[data as usize..data as usize + 4].fill(0);
                frame_references.push(DataReference {
                    offset: data,
                    field: DataField::Width(4),
                    reference: Reference {
                        referent: Referent::Symbol(symbol),
                        addend: i64::from(rva - from),
                        relation: Relation::ImageRelative,
                        part: Part::Whole,
                        certainty: Certainty::Certain,
                    },
                });
            }
            at = data + len + (len.wrapping_neg() & 3);
        }
    }
    references.extend(frame_references);
    references.sort_by_key(|r| r.offset);
    (
        Data {
            bytes,
            references,
            labels: Vec::new(),
        },
        procedures,
    )
}

/// Procedure records: `S_LPROC32`, `S_GPROC32`, their `_ID` and `_DPC`
/// kinds.
fn is_procedure(kind: u16) -> bool {
    matches!(kind, 0x110F | 0x1110 | 0x1146 | 0x1147 | 0x1155 | 0x1156)
}

fn word(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn half(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
