//! Folding an ELF static library's duplicate COMDAT groups (`--fold=identical`).
//!
//! **Units.** A unit is a COMDAT group (`SHT_GROUP` with `GRP_COMDAT`): its
//! member sections (relocation sections included, listed or not), the
//! symbols defined in them, and the FDEs in the member's `.eh_frame` whose
//! `pc_begin` names one of its sections. Its identity hash covers the
//! group's flags, each member section's name, type, flags, alignment,
//! entry size, and bytes, each relocation as (offset, type, target,
//! addend) with a target outside the unit named by its symbol's name and
//! one inside it by its section's place in the unit and its value, the
//! symbols it defines, its FDEs and their CIEs (bytes and relocations, the
//! CIE pointers left out), and the member's environment.
//!
//! **The environment** is what a synthesized member must carry for its
//! units: the class, byte order, OS ABI, `e_machine`, `e_flags`, and the
//! bytes of `.note.gnu.property`, `.note.GNU-stack` (its flags: an object
//! without it makes the stack executable), `.comment`, and the
//! architectures' attribute sections (`.ARM.attributes`, `.riscv.attributes`,
//! `.MIPS.abiflags`, `.gnu.attributes`). Only units of one environment fold
//! together, and each synthesized member copies its environment's.
//!
//! **What stops a unit folding** (`--locals=keep`): a relocation reaching
//! a local symbol outside it (a string literal in `.rodata.str1.1`, a
//! `static` function); a local symbol of it named from outside but by
//! `.eh_frame` and the debug sections; a section outside it whose
//! `SHF_LINK_ORDER` names one of it; an FDE whose LSDA is outside it; an
//! initializer or terminator entry in it (`.init_array`, `.fini_array`,
//! `.preinit_array`, `.ctors`, `.dtors`, with or without a priority, or a
//! `.gnu.warning` section). Clang puts an inline variable's or a template
//! static data member's dynamic initialization in the variable's group,
//! with its `.init_array` entry; moved into a synthesized member, it would
//! run at that member's place in the order rather than among its object's
//! initializers, whose relative order a link keeps. (GCC puts the guard
//! variable in a group of its own and the guarded initialization in the
//! object's `_GLOBAL__sub_I_` function, outside any group: those units are
//! data and fold.) Such an entry also gives its member side effects.
//!
//! **What folds.** The copies of a unit fold when every definition of
//! each of their names in the library is such a copy (so whichever copy a
//! link keeps is the same), and, under `--pull=preserve`, the member the
//! index sends each name to (its first definer) has no side effects of its
//! own: `.init_array`, `.fini_array`, `.preinit_array`, `.ctors`, or
//! `.dtors` (in a group or not), a section named like a C identifier (which
//! `__start_`/`__stop_` symbols collect), `.gnu.warning` sections, or
//! `SHF_GNU_RETAIN`. ELF has nothing like COFF's `NOLIBRARY` weak
//! externals, so a link that needed a folded name and nothing else of its
//! first definer no longer loads that member; these are the units for
//! which that could change what runs. (As for COFF, what a definer without
//! side effects loads in its turn isn't followed.)
//!
//! **Rewriting.** The first copy survives into a synthesized member (one
//! per set of members that held the copies, and environment), which keeps
//! its group (so libraries' copies still fold in a link), its FDEs and
//! their CIEs, and its environment's notes. Each member that held a copy
//! loses its sections; its definitions become weak undefined references
//! (which load nothing); its FDEs leave its `.eh_frame`; and it gains a
//! strong reference to the synthesized member's anchor (a hidden weak
//! absolute symbol, named for the synthesized member's contents), first
//! among its globals, so that whenever it is loaded, so is the code it gave
//! up, as for COFF, and the moved names come from there and not from
//! another library's copy. A synthesized member refers to names moved
//! into another one the same way.
//!
//! **Debug information.** In the member that gave a copy up, each
//! relocation from a `.debug_*` section to a local symbol of the copy (its
//! section's symbol) is removed and its place set to the value a linker
//! gives one to a discarded section (lld's: 1 in `.debug_loc` and
//! `.debug_ranges`, all ones in `.debug_names`, 0 elsewhere), as the link
//! of the original library would have for every copy but the one it kept.
//! The synthesized member gets a compile unit of its own describing its
//! units, built from the survivors' member's ([`dwarf`]): the DIEs of the
//! moved functions with the types they use, their line-table sequences,
//! and their range and location lists. Where that can't be built, the
//! synthesized member has none, and the reason is counted
//! ([`Report::debug_dropped`]).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use turbonop_elf::{
    Machine, OsAbi, SectionType, SymbolBinding, SymbolType, SymbolVisibility, group_flags,
    identification, section_flags, section_index, symbol_info,
};

use turbonop_elf_object::{
    Class, Data, Endian, Group, Header, Object, Relocation, Section, SectionId, Symbol, SymbolId,
};

use turbonop_core::leb128;
use turbonop_object::{Binding, Definition, ObjectSymbol, ObjectView};

use crate::hash::H128;

use crate::dwarf;
use crate::sections::{SectionKind, Sections};
use crate::{Input, Options, Pull};
pub(crate) mod eh_frame;

/// A map only looked up (its order is never seen).
type Map<K, V> = std::collections::HashMap<K, V, turbonop_hash::State>;

/// A member of the library written.
#[derive(Clone, Debug)]
pub struct Output {
    pub name: Vec<u8>,
    /// Its bytes: `None` for an input unchanged (`input`'s), and for one
    /// [`fold_parts`] gives as [`Output::written`].
    pub data: Option<Vec<u8>>,
    /// A rewritten member, as parts ([`fold_parts`]'s).
    pub written: Option<Written>,
    /// The input it is, if not synthesized.
    pub input: Option<usize>,
}

/// A rewritten member's bytes as parts in order, most of them its input's
/// (so that the member is written out without being gathered in memory),
/// and the symbols an archive's index takes from it.
#[derive(Clone, Debug, Default)]
pub struct Written {
    /// Bytes made for it, which [`Part::Made`] refers to.
    pub made: Vec<Vec<u8>>,
    pub parts: Vec<Part>,
    /// Its size (the parts' total).
    pub size: u64,
    /// What the index takes from it; `None` where the member's bytes must
    /// be read for it (a symbol table of an entry size not its class's, or
    /// of more symbols or sections than `turbonop_elf` reads).
    pub index: Option<Index>,
}

/// A stretch of a rewritten member's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// Its input's bytes at `start`.
    Input { start: usize, len: usize },
    /// Bytes of `made[buffer]` at `start`.
    Made {
        buffer: usize,
        start: usize,
        len: usize,
    },
}

impl Written {
    /// Each part's bytes, in order (`input`: the input member's bytes).
    pub fn slices<'s>(&'s self, input: &'s [u8]) -> impl Iterator<Item = &'s [u8]> + 's {
        self.parts.iter().map(move |&p| match p {
            Part::Input { start, len } => &input[start..start + len],
            Part::Made { buffer, start, len } => &self.made[buffer][start..start + len],
        })
    }

    /// The member's bytes, gathered.
    pub fn gather(&self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(usize::try_from(self.size).unwrap_or(0));
        for b in self.slices(input) {
            out.extend_from_slice(b);
        }
        out
    }
}

/// What an archive's index takes from a rewritten member: what the member
/// read back would give, its symbols on the object view (as the archive's
/// index rules read them: `turbonop_archive::unix::symbols::lists`).
#[derive(Clone, Debug, Default)]
pub struct Index {
    /// Whether a section's name starts `.gnu.lto_` (GCC's LTO objects, whose
    /// index GNU `ar` takes from their LTO symbol table: the member's bytes
    /// are read for it).
    pub lto: bool,
    /// The symbols, in order, but those neither archiver lists (undefined
    /// ones, and locals but commons).
    pub symbols: Vec<IndexSymbol>,
}

/// A symbol for [`Index`]: its name, and the rest of its view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexSymbol {
    pub name: Vec<u8>,
    /// Its view (its name empty: it is [`name`](Self::name)).
    pub symbol: ObjectSymbol<'static>,
}

impl IndexSymbol {
    /// Its view, named.
    pub fn view(&self) -> ObjectSymbol<'_> {
        ObjectSymbol {
            name: &self.name,
            ..self.symbol
        }
    }
}

/// What folding did.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub members: usize,
    /// Members passed through, by why.
    pub passed: BTreeMap<String, usize>,
    pub units: usize,
    /// Units that stayed, by why.
    pub kept: BTreeMap<&'static str, usize>,
    /// Distinct units with copies in two or more members.
    pub duplicated: usize,
    /// Distinct units folded, and the copies they had.
    pub folded: usize,
    pub copies: usize,
    pub synthesized: usize,
    /// Bytes of the units' sections removed from members, and written in
    /// synthesized members.
    pub removed_bytes: u64,
    pub synthesized_bytes: u64,
    /// Debug relocations of givers set to a tombstone.
    pub tombstoned: usize,
    /// Distinct folded units with debug information: those whose
    /// synthesized member describes them, and those whose doesn't (by
    /// why).
    pub debug_moved: usize,
    pub debug_dropped: usize,
    pub debug_dropped_why: BTreeMap<&'static str, usize>,
    /// In the synthesized members' DWARF: the root DIEs copied, the
    /// addresses written as tombstones (they named nothing moved), and the
    /// bytes of debug sections.
    pub debug_roots: usize,
    pub debug_tombstoned: usize,
    pub debug_bytes: u64,
    /// How long each phase took, in order (for `--stats`).
    pub phases: Vec<(&'static str, std::time::Duration)>,
}

/// The machines whose debug relocations can be tombstoned: the size of
/// each absolute relocation type a debug section uses.
pub(crate) fn debug_reloc_size(machine: Machine, kind: u32) -> Option<usize> {
    use turbonop_elf::relocation::{aarch64::*, i386::*, x86_64::*};
    match (machine, kind) {
        (Machine::X86_64, R_X86_64_64 | R_X86_64_DTPOFF64) => Some(8),
        (Machine::X86_64, R_X86_64_32 | R_X86_64_32S | R_X86_64_DTPOFF32) => Some(4),
        (Machine::AARCH64, R_AARCH64_ABS64) => Some(8),
        (Machine::AARCH64, R_AARCH64_ABS32) => Some(4),
        (Machine::AARCH64, R_AARCH64_ABS16) => Some(2),
        (Machine::I386, R_386_32 | R_386_TLS_LDO_32) => Some(4),
        _ => None,
    }
}

/// The value lld gives a debug section's relocation to a discarded
/// section.
fn tombstone(section: &[u8]) -> u64 {
    match section {
        b".debug_loc" | b".debug_ranges" => 1,
        b".debug_names" => u64::MAX,
        _ => 0,
    }
}

/// A unit of one member.
#[derive(Clone, Debug)]
struct Unit<'a> {
    /// The group section.
    group: usize,
    /// Its member sections (the group's list, then relocation sections for
    /// them the list leaves out).
    sections: Vec<usize>,
    /// The global names it defines.
    names: Vec<Cow<'a, [u8]>>,
    /// The symbols defined in its sections (indexes, in order).
    symbols: Vec<usize>,
    /// What its hash covers that is read without its contents: units with
    /// different keys have different hashes, so only units whose key is in
    /// two members or more are hashed (see `fold_parts`).
    key: u64,
    /// Its contents' hash: equal for copies (for a unit no other member's
    /// can be a copy of, one of its own).
    hash: u128,
    /// Why it can't fold, if it can't.
    blocked: Option<&'static str>,
    /// Its FDEs (indexes into the member's records).
    fdes: Vec<usize>,
    /// Whether debug sections refer to it.
    debug: bool,
    /// The names its relocations name that other units of its member
    /// define.
    comdat_refs: Vec<Cow<'a, [u8]>>,
    bytes: u64,
}

/// A member's `.eh_frame`: its records, and its relocations by offset with
/// each record's range of them.
struct Eh {
    section: usize,
    records: Vec<eh_frame::Record>,
    rels: Vec<Relocation>,
    ranges: Vec<std::ops::Range<usize>>,
}

impl Eh {
    /// Record `k`'s relocations.
    fn rels(&self, k: usize) -> &[Relocation] {
        &self.rels[self.ranges[k].clone()]
    }

    /// The index of record `k`'s CIE, if it is an FDE.
    fn cie(&self, k: usize) -> Option<usize> {
        eh_frame::index_of(&self.records, self.records[k].cie?)
    }
}

/// One member, read.
struct Parsed<'a> {
    obj: Option<Object<'a>>,
    why_not: Option<String>,
    env: u128,
    side_effects: bool,
    units: Vec<Unit<'a>>,
    /// Every global the member defines, with its unit (`None`: outside
    /// any).
    defs: Vec<(Cow<'a, [u8]>, Option<usize>)>,
    /// `.eh_frame`, if any.
    eh: Option<Eh>,
    /// Each section's unit.
    owner: Vec<Option<usize>>,
    /// An object whose definitions can't be read (another format).
    opaque: bool,
    /// Looked up once, not by every synthesized member it gives units to
    /// (a member can hold tens of thousands of sections): the symbol table,
    /// the first section of each name of [`ENV_NAMES`], the first
    /// `.eh_frame`, and the first relocation section for that.
    symtab: usize,
    env_sections: Vec<usize>,
    eh_frame: Option<usize>,
    eh_rel: Option<usize>,
}

impl<'a> Parsed<'a> {
    /// The member's symbols ([`Object::symbols`], without looking for the
    /// table again).
    fn symbols(&self) -> &[Symbol<'a>] {
        match self
            .obj
            .as_ref()
            .and_then(|o| o.sections.get(self.symtab))
            .map(|s| &s.data)
        {
            Some(Data::Symbols(s)) => s,
            _ => &[],
        }
    }
}

/// [`turbonop_par::map_costed`], or in order on this thread unless `par`.
fn costed<R: Send>(
    par: bool,
    len: usize,
    cost: impl Fn(usize) -> u64,
    f: impl Fn(usize) -> R + Sync,
) -> Vec<R> {
    if par {
        turbonop_par::map_costed(len, cost, f)
    } else {
        (0..len).map(f).collect()
    }
}

/// The shards the maps of names and units are built in.
const SHARDS: usize = 64;

/// A name's definitions in the library, summed up.
#[derive(Clone, Copy, Debug)]
struct Defined {
    /// The first one's member.
    first: usize,
    /// The hash of the unit every definition is a copy of; `None` if they
    /// are of different units, or one is outside any.
    copies: Option<u128>,
}

/// The environment sections a synthesized member copies from its first
/// member, in its order.
const ENV_NAMES: [&[u8]; 7] = [
    b".note.GNU-stack",
    b".note.gnu.property",
    b".comment",
    b".ARM.attributes",
    b".riscv.attributes",
    b".MIPS.abiflags",
    b".gnu.attributes",
];

fn is_c_identifier(name: &[u8]) -> bool {
    !name.is_empty()
        && !name[0].is_ascii_digit()
        && name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A section whose contents a link runs or acts on for being there:
/// initializer and terminator arrays (`.init_array`, `.fini_array`,
/// `.preinit_array`, with priorities, by type or by name), `.ctors` and
/// `.dtors`, and `.gnu.warning` (a warning for any reference to a name).
fn is_registration(s: &Section<'_>) -> bool {
    let name = &*s.name;
    matches!(
        s.kind,
        SectionType::INIT_ARRAY | SectionType::FINI_ARRAY | SectionType::PREINIT_ARRAY
    ) || name.starts_with(b".init_array")
        || name.starts_with(b".fini_array")
        || name.starts_with(b".preinit_array")
        || name.starts_with(b".ctors")
        || name.starts_with(b".dtors")
        || name.starts_with(b".gnu.warning")
}

fn is_debug(name: &[u8]) -> bool {
    name.starts_with(b".debug_")
}

/// What the user declared a section (`--sections`), if anything: by its
/// name, for the sections whose meaning isn't the linkers' by name or type
/// ([`is_registration`]'s are).
fn declared(s: &Section<'_>, sections: Sections<'_>) -> Option<SectionKind> {
    if is_registration(s) || is_debug(&s.name) {
        None
    } else {
        sections.kind(&s.name)
    }
}

/// The relocation sections of `obj`: (section, target section).
fn relocation_sections(obj: &Object<'_>) -> Vec<(usize, usize)> {
    obj.sections
        .iter()
        .enumerate()
        .filter(|(_, s)| s.is_relocations())
        .map(|(i, s)| (i, s.info as usize))
        .collect()
}

/// A section's relocations (none, if it holds none).
fn relocations<'o>(s: &'o Section<'_>) -> impl Iterator<Item = Relocation> + Clone + 'o {
    match &s.data {
        Data::Relocations(r) => Some(r.iter()),
        _ => None,
    }
    .into_iter()
    .flatten()
}

fn section_bytes<'o>(s: &'o Section<'_>) -> &'o [u8] {
    match &s.data {
        Data::Bytes(b) => b,
        _ => &[],
    }
}

fn environment(obj: &Object<'_>) -> u128 {
    let mut h = H128::new();
    // Class, byte order, version, and ABI version; not the OS ABI, which
    // GNU as sets to GNU in objects with STB_GNU_UNIQUE or STT_GNU_IFUNC
    // symbols (a synthesized member gets it by its own symbols).
    h.bytes(&obj.header.ident[identification::EI_CLASS..identification::EI_OSABI]);
    h.u64(u64::from(obj.header.ident[identification::EI_ABIVERSION]));
    h.u64(u64::from(obj.header.machine.0));
    h.u64(u64::from(obj.header.flags));
    for name in [
        &b".note.gnu.property"[..],
        b".note.GNU-stack",
        b".comment",
        b".ARM.attributes",
        b".riscv.attributes",
        b".MIPS.abiflags",
        b".gnu.attributes",
    ] {
        match obj.sections.iter().find(|s| &*s.name == name) {
            Some(s) => {
                h.u64(1);
                h.u64(s.flags);
                h.u64(u64::from(s.kind.0));
                h.bytes(section_bytes(s));
            }
            None => h.u64(0),
        }
    }
    h.finish()
}

/// Unit `ui`'s hash: its sections' contents, relocations (by what they
/// name), symbols, and FDEs, in the member's environment.
fn unit_hash(p: &Parsed<'_>, ui: usize) -> u128 {
    let Some(obj) = p.obj.as_ref() else {
        return 0;
    };
    let symbols = p.symbols();
    let u = &p.units[ui];
    let unit_sections = &u.sections;
    let mut h = H128::new();
    h.u128(p.env);
    if let Data::Group(g) = &obj.sections[u.group].data {
        h.u64(u64::from(g.flags));
    }
    let place = |sec: usize| unit_sections.iter().position(|&x| x == sec);
    let key = |h: &mut H128, si: u32| {
        let Some(sym) = symbols.get(si as usize) else {
            h.u64(u64::MAX);
            return;
        };
        if sym.bind() != SymbolBinding::LOCAL || si == 0 {
            h.u64(1);
            h.bytes(&sym.name);
            h.u64(u64::from(sym.bind().0));
        } else {
            h.u64(2);
            h.u64(place(sym.shndx as usize).map_or(u64::MAX, |x| x as u64));
            h.u64(sym.value);
            h.u64(u64::from(sym.kind().0));
        }
    };
    for &sec in unit_sections {
        let s = &obj.sections[sec];
        h.bytes(&s.name);
        h.u64(u64::from(s.kind.0));
        h.u64(s.flags);
        h.u64(s.addralign);
        h.u64(s.entsize);
        match &s.data {
            Data::Bytes(b) => h.bytes(b),
            Data::NoBits => h.u64(s.nobits_size),
            Data::Relocations(rs) => {
                h.u64(place(s.info as usize).map_or(u64::MAX, |x| x as u64));
                for r in rs {
                    let r = &r;
                    h.u64(r.offset);
                    h.u64(u64::from(obj.relocation_type(r)));
                    key(&mut h, obj.relocation_symbol(r).0);
                    h.u64(r.addend as u64);
                }
            }
            _ => h.u64(0xBAD),
        }
    }
    for s in u.symbols.iter().map(|&i| &symbols[i]) {
        h.bytes(&s.name);
        h.u64(u64::from(s.info));
        h.u64(u64::from(s.other));
        h.u64(place(s.shndx as usize).map_or(u64::MAX, |x| x as u64));
        h.u64(s.value);
        h.u64(s.size);
    }
    if let Some(eh) = p.eh.as_ref() {
        let data = section_bytes(&obj.sections[eh.section]);
        let record = |h: &mut H128, k: usize| {
            let rec = &eh.records[k];
            let b = &data[rec.start..rec.end()];
            h.bytes(&b[..rec.id_at]);
            h.bytes(&b[rec.id_at + 4..]);
            for rel in eh.rels(k) {
                h.u64(rel.offset - rec.start as u64);
                h.u64(u64::from(obj.relocation_type(rel)));
                key(h, obj.relocation_symbol(rel).0);
                h.u64(rel.addend as u64);
            }
        };
        for &f in &u.fdes {
            record(&mut h, f);
            if let Some(cie) = eh.cie(f) {
                record(&mut h, cie);
            }
        }
    }
    h.finish()
}

/// Reads one member and finds its units.
fn parse<'a>(input: &Input<'a>, sections: Sections<'_>) -> Parsed<'a> {
    let mut p = Parsed {
        obj: None,
        why_not: None,
        env: 0,
        side_effects: false,
        units: Vec::new(),
        defs: Vec::new(),
        eh: None,
        owner: Vec::new(),
        opaque: false,
        symtab: 0,
        env_sections: Vec::new(),
        eh_frame: None,
        eh_rel: None,
    };
    let data = input.data;
    if !data.starts_with(&identification::ELFMAG) {
        // Text and archives define nothing; bitcode, wasm, Mach-O, and
        // COFF objects, things this engine doesn't read.
        let coff = turbonop_core::from_bytes::<turbonop_coff::raw::FileHeader>(data).is_some_and(
            |header| {
                header.size_of_optional_header.get() == 0
                    && matches!(
                        turbonop_coff::Machine(header.machine.get()),
                        turbonop_coff::Machine::I386
                            | turbonop_coff::Machine::AMD64
                            | turbonop_coff::Machine::ARM64
                    )
            },
        );
        p.opaque = turbonop_bitcode::is_bitcode(data)
            || data.starts_with(turbonop_wasm::MAGIC)
            || matches!(
                turbonop_core::u32_le_at(data, 0),
                Some(turbonop_macho::magic::MH_MAGIC | turbonop_macho::magic::MH_MAGIC_64)
            )
            || coff;
        p.why_not = Some("not ELF".into());
        return p;
    }
    let obj = match Object::parse(data) {
        Ok(o) => o,
        Err(e) => {
            // Its definitions, as an index lists them, so that no name it
            // defines folds.
            match turbonop_elf::Elf::parse(data) {
                Ok(f) => {
                    for s in f.symbols().iter().skip(1) {
                        if s.bind != turbonop_elf::SymbolBinding::LOCAL
                            && s.shndx != turbonop_elf::section_index::UNDEF
                        {
                            p.defs.push((Cow::Owned(s.name.to_vec()), None));
                        }
                    }
                }
                Err(_) => p.opaque = true,
            }
            p.why_not = Some(format!("not read: {e}"));
            return p;
        }
    };
    if obj.header.kind != turbonop_elf::FileType::Relocatable {
        p.why_not = Some("not a relocatable object".into());
        return p;
    }
    // CREL sections (LLVM's compact relocations, `-Wa,--crel`) are read
    // as relocations when they decode into entries with addends (LLVM's
    // assembler always writes those); others leave the member as it is.
    if obj.sections.iter().any(|s| {
        s.kind == SectionType::CREL
            && !matches!(&s.data, Data::Relocations(r) if r.crel_addends() == Some(true))
    }) {
        p.why_not = Some("CREL relocations that don't decode, or without addends".into());
        return p;
    }
    if obj
        .sections
        .iter()
        .filter(|s| s.kind == SectionType::SYMTAB)
        .count()
        != 1
    {
        p.why_not = Some("not exactly one symbol table".into());
        return p;
    }
    let symtab = obj.symtab().map_or(0, SectionId::index);
    let symbols = obj.symbols();
    let n = obj.sections.len();
    p.env = environment(&obj);
    p.symtab = symtab;
    p.env_sections = ENV_NAMES
        .iter()
        .filter_map(|&name| obj.sections.iter().position(|s| &*s.name == name))
        .collect();
    p.eh_frame = obj.sections.iter().position(|s| &*s.name == b".eh_frame");

    // Each section's unit.
    let mut owner: Vec<Option<usize>> = vec![None; n];
    let mut units: Vec<Unit<'a>> = Vec::new();
    for (i, s) in obj.sections.iter().enumerate() {
        if let Data::Group(g) = &s.data
            && g.flags & group_flags::COMDAT != 0
            && s.link as usize == symtab
        {
            let u = units.len();
            let mut members = Vec::with_capacity(g.members.len());
            let mut ok = true;
            for &m in &g.members {
                let m = m.index();
                if m >= n || owner[m].is_some() {
                    ok = false;
                    break;
                }
                owner[m] = Some(u);
                members.push(m);
            }
            units.push(Unit {
                group: i,
                sections: members,
                names: Vec::new(),
                symbols: Vec::new(),
                key: 0,
                hash: 0,
                blocked: (!ok).then_some("its group's members are malformed"),
                fdes: Vec::new(),
                debug: false,
                comdat_refs: Vec::new(),
                bytes: 0,
            });
            owner[i] = Some(u);
        }
    }
    // Relocation sections for a unit's sections are the unit's.
    for (r, target) in relocation_sections(&obj) {
        if owner[r].is_none()
            && let Some(&Some(u)) = owner.get(target)
        {
            owner[r] = Some(u);
            units[u].sections.push(r);
        }
    }
    // Side effects, and initializer entries in groups.
    let mut registers = vec![false; units.len()];
    for (i, s) in obj.sections.iter().enumerate() {
        if let Some(u) = owner[i] {
            // An initializer or terminator entry in a group (clang's for an
            // inline variable or a template's static data member: the
            // variable's group holds its guard, its `__cxx_global_var_init`,
            // and its `.init_array` entry). Moved, it would run at the
            // synthesized member's place in the order, not its object's:
            // the initializers of one object keep their order. And loading
            // the member runs it, so the member has side effects.
            // (The reason is given after the others, so that it wins.)
            if is_registration(s) || declared(s, sections) == Some(SectionKind::Initializers) {
                registers[u] = true;
                p.side_effects = true;
            }
            continue;
        }
        let name = &*s.name;
        // (A C identifier's section is a table its users find by
        // `__start_` and `__stop_`, unless the user declared it data.)
        let table = match declared(s, sections) {
            Some(SectionKind::Initializers) => true,
            Some(SectionKind::Data) => false,
            None => is_c_identifier(name),
        };
        if is_registration(s) || table || s.flags & section_flags::GNU_RETAIN != 0 {
            p.side_effects = true;
        }
        if s.flags & section_flags::LINK_ORDER != 0
            && let Some(Some(u)) = owner.get(s.link as usize)
        {
            units[*u].blocked = Some("a section outside it is linked to one of its");
        }
    }
    // Definitions.
    let sym_owner = |s: &Symbol<'_>| -> Option<usize> {
        if s.in_section() {
            owner.get(s.shndx as usize).copied().flatten()
        } else {
            None
        }
    };
    for s in symbols.iter().skip(1) {
        if s.bind() != SymbolBinding::LOCAL && s.shndx != section_index::UNDEF {
            let u = sym_owner(s);
            p.defs.push((s.name.clone(), u));
            if let Some(u) = u {
                units[u].names.push(s.name.clone());
            }
        }
    }
    // References: from each unit to locals outside it; to a unit's locals
    // from outside it.
    for (r, target) in relocation_sections(&obj) {
        let from = owner[r];
        let target_name = obj.sections.get(target).map_or(&b""[..], |s| &*s.name);
        let debug = is_debug(target_name) && obj.sections[target].flags & section_flags::ALLOC == 0;
        let eh = target_name == b".eh_frame";
        for rel in relocations(&obj.sections[r]) {
            let rel = &rel;
            let si = obj.relocation_symbol(rel).index();
            let Some(sym) = symbols.get(si) else {
                if let Some(u) = from {
                    units[u].blocked = Some("a relocation names no symbol");
                }
                continue;
            };
            if si == 0 {
                continue;
            }
            if sym.bind() != SymbolBinding::LOCAL {
                // A name another unit of this member defines: it must move
                // too, or this unit stays (see `fold`).
                if let (Some(a), Some(b)) = (from, sym_owner(sym))
                    && a != b
                {
                    units[a].comdat_refs.push(sym.name.clone());
                }
                continue;
            }
            let to = sym_owner(sym);
            match (from, to) {
                (Some(a), Some(b)) if a == b => {}
                (Some(a), _) => units[a].blocked = Some("it reaches a local symbol outside it"),
                (None, Some(b)) if debug => {
                    if debug_reloc_size(obj.header.machine, obj.relocation_type(rel)).is_none() {
                        units[b].blocked =
                            Some("debug information refers to it in a way not tombstoned");
                    }
                    units[b].debug = true;
                }
                (None, Some(_)) if eh => {}
                (None, Some(b)) => {
                    units[b].blocked = Some("a local symbol of it is named from outside it");
                }
                (None, None) => {}
            }
        }
    }
    // FDEs.
    if let Some(eh) = obj.sections.iter().position(|s| &*s.name == b".eh_frame") {
        let big = obj.endian() == Endian::Big;
        match eh_frame::records(section_bytes(&obj.sections[eh]), big) {
            Some(records) => {
                // The relocations by offset, and each record's of them.
                let mut rels: Vec<Relocation> = relocation_sections(&obj)
                    .into_iter()
                    .filter(|&(_, t)| t == eh)
                    .flat_map(|(r, _)| relocations(&obj.sections[r]))
                    .collect();
                rels.sort_by_key(|r| r.offset);
                let ranges: Vec<std::ops::Range<usize>> = records
                    .iter()
                    .map(|rec| {
                        let lo = rels.partition_point(|r| (r.offset as usize) < rec.start);
                        let hi = rels.partition_point(|r| (r.offset as usize) < rec.end());
                        lo..hi
                    })
                    .collect();
                for (k, rec) in records.iter().enumerate() {
                    if rec.cie.is_none() {
                        continue;
                    }
                    let mut unit = None;
                    let mut others = Vec::new();
                    for rel in &rels[ranges[k].clone()] {
                        let at = rel.offset as usize;
                        let sym = symbols.get(obj.relocation_symbol(rel).index());
                        let to = sym
                            .filter(|s| s.bind() == SymbolBinding::LOCAL)
                            .and_then(&sym_owner);
                        if at == rec.pc_begin() {
                            unit = to;
                        } else {
                            others.push(to);
                        }
                    }
                    if let Some(u) = unit {
                        units[u].fdes.push(k);
                        if others.iter().any(|&o| o.is_some_and(|o| o != u)) {
                            units[u].blocked = Some("its FDE's LSDA is in another group");
                        }
                    } else {
                        for b in others.into_iter().flatten() {
                            units[b].blocked = Some("an FDE of another function names it");
                        }
                    }
                }
                p.eh = Some(Eh {
                    section: eh,
                    records,
                    rels,
                    ranges,
                });
            }
            None => {
                for u in &mut units {
                    u.blocked = Some("the member's .eh_frame doesn't parse");
                }
            }
        }
    }
    // Each unit's symbols, in order (looked up once: a member can hold
    // tens of thousands of units and of symbols).
    for (i, s) in symbols.iter().enumerate().skip(1) {
        if let Some(u) = sym_owner(s) {
            units[u].symbols.push(i);
        }
    }
    // Each unit's key, size, and whether a section of it can't move. (Its
    // hash is taken in `fold_parts`, only if another member has a unit of
    // its key.)
    let env = p.env;
    for (ui, u) in units.iter_mut().enumerate() {
        let mut k = H128::new();
        k.u128(env);
        if let Data::Group(g) = &obj.sections[u.group].data {
            k.u64(u64::from(g.flags));
        }
        let mut bytes = 0u64;
        let mut stays = u.blocked;
        for &sec in &u.sections {
            let s = &obj.sections[sec];
            k.bytes(&s.name);
            k.u64(u64::from(s.kind.0));
            k.u64(s.flags);
            match &s.data {
                Data::Bytes(b) => {
                    k.u64(b.len() as u64);
                    bytes += b.len() as u64;
                }
                Data::NoBits => k.u64(s.nobits_size),
                Data::Relocations(rs) => {
                    k.u64(rs.len() as u64);
                    bytes += rs.len() as u64 * 24;
                }
                _ => stays = Some("it holds a section of a kind not moved"),
            }
        }
        k.u64(u.symbols.len() as u64);
        k.u64(u.fdes.len() as u64);
        u.key = k.finish() as u64;
        u.bytes = bytes + 4 * (u.sections.len() as u64 + 1);
        u.blocked = if registers[ui] {
            Some("it holds initializer, terminator, or warning sections")
        } else {
            stays
        };
    }
    p.eh_rel = p.eh.as_ref().and_then(|eh| {
        relocation_sections(&obj)
            .into_iter()
            .find(|&(_, t)| t == eh.section)
            .map(|(r, _)| r)
    });
    p.owner = owner;
    p.units = units;
    p.obj = Some(obj);
    p
}

/// A symbol of a synthesized member: (local?, its index among those).
type Target = (bool, usize);

/// A copied section's relocations (or a group's signature), to renumber:
/// the section, its member, and each relocation with its target.
type FixUp = (usize, usize, Vec<(Relocation, usize, Target)>);

/// A synthesized member to make: its units (member, unit) and its anchor.
type Synthesis = (Vec<(usize, usize)>, Vec<u8>);

/// A rewritten member, and what rewriting it counted.
type Rewritten = Result<(Written, Report), String>;

/// Builds the anchor's name for a synthesized member of these units.
fn anchor_name(hashes: &[u128], env: u128) -> Vec<u8> {
    let mut h = H128::new();
    h.u128(env);
    for &x in hashes {
        h.u128(x);
    }
    format!("__turbonop.anchor.{:032x}", h.finish()).into_bytes()
}

/// Writes `value` (`size` bytes, in `endian`) at `at` in `bytes`.
pub(crate) fn put(bytes: &mut [u8], at: usize, size: usize, value: u64, endian: Endian) {
    let Some(place) = bytes.get_mut(at..at + size) else {
        return;
    };
    match endian {
        Endian::Little => place.copy_from_slice(&value.to_le_bytes()[..size]),
        Endian::Big => place.copy_from_slice(&value.to_be_bytes()[8 - size..]),
    }
}

/// The member `parsed` with the units `moved` (its indexes) taken out.
fn rewrite(
    parsed: &Parsed<'_>,
    moved: &[usize],
    anchors: &[Vec<u8>],
    input: &[u8],
    report: &mut Report,
) -> Result<Written, String> {
    let obj0 = parsed.obj.as_ref().ok_or("unread")?;
    let mut obj = obj0.clone();
    let n = obj.sections.len();
    let endian = obj.endian();
    let machine = obj.header.machine;
    let mut removed = vec![false; n];
    let mut moved_unit = vec![false; parsed.units.len()];
    for &u in moved {
        moved_unit[u] = true;
        let unit = &parsed.units[u];
        removed[unit.group] = true;
        for &s in &unit.sections {
            removed[s] = true;
        }
    }
    // (The member's symbols as read: `obj`'s are changed below.)
    let symbols: &[Symbol<'_>] = parsed.symbols();
    let in_removed =
        |s: &Symbol<'_>| s.in_section() && removed.get(s.shndx as usize).copied().unwrap_or(false);

    // .eh_frame without the moved units' FDEs.
    if let Some(eh) = &parsed.eh {
        let mut gone = vec![false; eh.records.len()];
        for &u in moved {
            for &f in &parsed.units[u].fdes {
                gone[f] = true;
            }
        }
        if gone.iter().any(|&g| g) {
            let records = &eh.records;
            let data = section_bytes(&obj.sections[eh.section]).to_vec();
            let big = endian == Endian::Big;
            let kept: Vec<usize> = (0..records.len()).filter(|&k| !gone[k]).collect();
            // Each kept record's place among the kept.
            let mut place = vec![usize::MAX; records.len()];
            for (i, &k) in kept.iter().enumerate() {
                place[k] = i;
            }
            let pieces: Vec<(&[u8], Option<usize>, usize)> = kept
                .iter()
                .map(|&k| {
                    let r = &records[k];
                    let cie = eh.cie(k).map(|c| place[c]).filter(|&c| c != usize::MAX);
                    (&data[r.start..r.end()], cie, r.id_at)
                })
                .collect();
            let (bytes, starts) = eh_frame::build(&pieces, big);
            // Bytes after the records (a terminator) stay at the end.
            let tail = records.last().map_or(0, eh_frame::Record::end);
            let mut bytes = bytes;
            bytes.extend_from_slice(&data[tail.min(data.len())..]);
            // The kept records' relocations, moved with them, in order.
            let mut out = Vec::with_capacity(eh.rels.len());
            for (i, &k) in kept.iter().enumerate() {
                let shift = starts[i] as u64;
                let start = records[k].start as u64;
                out.extend(eh.rels(k).iter().map(|rel| Relocation {
                    offset: rel.offset - start + shift,
                    ..*rel
                }));
            }
            // (One relocation section for .eh_frame: compilers write one.)
            let mut first = true;
            for (r, t) in relocation_sections(&obj) {
                if t != eh.section {
                    continue;
                }
                obj.sections[r].data = Data::Relocations(
                    if first {
                        std::mem::take(&mut out)
                    } else {
                        Vec::new()
                    }
                    .into(),
                );
                first = false;
            }
            obj.sections[eh.section].data = Data::Bytes(Cow::Owned(bytes));
        }
    }
    // Debug relocations to the moved units' locals: tombstones (section,
    // offset, size, value), in order.
    let mut tombstones: Vec<(usize, usize, usize, u64)> = Vec::new();
    for (r, t) in relocation_sections(&obj) {
        let Some(target) = obj.sections.get(t) else {
            continue;
        };
        if !is_debug(&target.name) || target.flags & section_flags::ALLOC != 0 || removed[t] {
            continue;
        }
        let value = tombstone(&target.name);
        let hit = |rel: &Relocation| {
            let si = obj0.relocation_symbol(rel).index();
            symbols
                .get(si)
                .is_some_and(|s| s.bind() == SymbolBinding::LOCAL && si != 0 && in_removed(s))
        };
        // (No pass first to see whether any is hit: renumbering the
        // symbols copies every relocation section anyway.)
        let Data::Relocations(mut rels) =
            std::mem::replace(&mut obj.sections[r].data, Data::NoBits)
        else {
            continue;
        };
        // (The section isn't copied: the tombstones are written over its
        // bytes as the member is, see `patched`.)
        let len = section_bytes(&obj.sections[t]).len();
        let mut bad = false;
        rels.retain(|rel| {
            if !hit(rel) {
                return true;
            }
            match debug_reloc_size(machine, obj0.relocation_type(rel)) {
                Some(size) => {
                    // (As `put` does: a tombstone past the end isn't.)
                    let at = rel.offset as usize;
                    if at.checked_add(size).is_some_and(|end| end <= len) {
                        tombstones.push((t, at, size, value));
                    }
                    report.tombstoned += 1;
                }
                None => bad = true,
            }
            false
        });
        if bad {
            return Err("a debug relocation not tombstoned".into());
        }
        obj.sections[r].data = Data::Relocations(rels);
    }
    // The symbols: moved definitions undefined, the moved locals gone.
    let mut keep_symbols = vec![true; symbols.len()];
    if let Some(table) = obj.symbols_mut() {
        for (i, s) in table.iter_mut().enumerate() {
            if i == 0 || !in_removed(s) {
                continue;
            }
            if s.bind() == SymbolBinding::LOCAL {
                keep_symbols[i] = false;
            } else {
                // A weak reference, of its type (STT_TLS must stay). Weak,
                // so that it loads nothing itself: the anchor loads the
                // synthesized member that defines it. (A strong one made
                // lld and mold take the name from the first library on the
                // command line with a copy of it, and load that member:
                // mold ranks a lazy definition by its file's place, and
                // lld meets the reference before the synthesized member,
                // at the archive's end, is known.)
                s.info = symbol_info(SymbolBinding::WEAK, s.kind());
                s.value = 0;
                s.size = 0;
                s.set_special(section_index::UNDEF);
            }
        }
        for a in anchors {
            table.push(Symbol {
                name: Cow::Owned(a.clone()),
                name_offset: 0,
                value: 0,
                size: 0,
                // Strong: a weak reference loads nothing.
                info: symbol_info(SymbolBinding::GLOBAL, SymbolType::NOTYPE),
                other: SymbolVisibility::HIDDEN.0,
                shndx: section_index::UNDEF,
                xindex: false,
            });
            keep_symbols.push(true);
        }
    }
    // (What stays refers to nothing removed: a unit's locals are named
    // from outside it only by `.eh_frame`'s FDEs and the debug sections'
    // relocations, which went above.)
    let renumbering = obj
        .retain(
            |id, _| !removed[id.index()],
            |id, _| keep_symbols[id.index()],
        )
        .map_err(|e| e.to_string())?;
    // The anchors first among the globals: lld and mold take an archive
    // member the moment a loaded object's undefined symbol meets a lazy
    // one, in symbol-table order, and the first library on the command line
    // with any definition of a name gives it. With the anchors first, the
    // synthesized members (which define the moved names) come in before
    // another library's copy of one of those names could be taken.
    let t = obj.symtab().ok_or("no symbol table")?;
    let count = obj.symbols().len();
    let first_global = (obj.sections[t.index()].info as usize).min(count);
    let from = count - anchors.len();
    let order: Vec<SymbolId> = (0..first_global)
        .chain(from..count)
        .chain(first_global..from)
        .map(|i| SymbolId(i as u32))
        .collect();
    let moved = obj.reorder_symbols(&order).map_err(|e| e.to_string())?;
    // Each old symbol's new index.
    let map = |old: u64| {
        let old = SymbolId(u32::try_from(old).ok()?);
        moved.symbol(renumbering.symbol(old)?)
    };
    // .llvm_addrsig: symbol indexes (ULEB128), renumbered.
    for s in &mut obj.sections {
        if s.kind == SectionType::LLVM_ADDRSIG
            && let Data::Bytes(b) = &s.data
        {
            let mut out = Vec::with_capacity(b.len());
            let mut at = 0;
            while at < b.len() {
                // (At most ten bytes.)
                let v = leb128::read_unsigned_bounded(b, &mut at, leb128::MAX_LEN_64)
                    .map_err(|_| "a malformed .llvm_addrsig")?;
                if let Some(new) = map(v) {
                    leb128::write_unsigned(&mut out, u64::from(new.0));
                }
            }
            s.data = Data::Bytes(Cow::Owned(out));
        }
    }
    let standard = match obj.class() {
        Class::Elf32 => size_of::<turbonop_elf::raw::Symbol32>(),
        Class::Elf64 => size_of::<turbonop_elf::raw::Symbol64>(),
    } as u64;
    // (What the index's reader, turbonop-elf, reads.)
    let readable = (obj.sections.len() as u64) < turbonop_elf::MAX_ENTRIES
        && (obj.symbols().len() as u64) < turbonop_elf::MAX_ENTRIES
        && obj.symtab().is_some_and(|t| {
            let entsize = obj.sections[t.index()].entsize;
            entsize == 0 || entsize == standard
        });
    let index = readable.then(|| Index {
        lto: obj
            .sections
            .iter()
            .any(|s| s.name.starts_with(b".gnu.lto_")),
        symbols: ObjectView::symbols(&&obj)
            .filter(|s| {
                s.definition != Definition::Undefined
                    && (s.binding != Binding::Local
                        || matches!(s.definition, Definition::Common { .. }))
            })
            .map(|s| IndexSymbol {
                name: s.name.to_vec(),
                symbol: ObjectSymbol { name: &[], ..s },
            })
            .collect(),
    });
    let parts = obj.write_parts().map_err(|e| e.to_string())?;
    // The tombstones at their places in the member.
    let mut at_member: Vec<(u64, usize, u64)> = Vec::with_capacity(tombstones.len());
    for &(t, at, size, value) in &tombstones {
        let new = renumbering
            .section(SectionId(t as u32))
            .ok_or("a tombstone in a section removed")?;
        at_member.push((parts.offsets[new.index()] + at as u64, size, value));
    }
    Ok(patched(input, parts, &at_member, endian, index))
}

/// The member written as `parts`, as a [`Written`] (parts of `input` where
/// they are its bytes), with `tombstones` (offset, size, value) written
/// over it in order.
fn patched(
    input: &[u8],
    parts: turbonop_elf_object::Parts<'_>,
    tombstones: &[(u64, usize, u64)],
    endian: Endian,
    index: Option<Index>,
) -> Written {
    let mut w = Written {
        size: parts.size,
        index,
        ..Written::default()
    };
    let range = input.as_ptr_range();
    let mut at = 0u64;
    // Each part's place in the member, and where its bytes are.
    let mut placed: Vec<(u64, Part)> = Vec::with_capacity(parts.parts.len());
    for p in parts.parts {
        let len = p.len();
        if len == 0 {
            continue;
        }
        let part = match p {
            Cow::Borrowed(b)
                if range.contains(&b.as_ptr()) && b.as_ptr_range().end <= range.end =>
            {
                Part::Input {
                    start: b.as_ptr() as usize - input.as_ptr() as usize,
                    len,
                }
            }
            other => {
                w.made.push(other.into_owned());
                Part::Made {
                    buffer: w.made.len() - 1,
                    start: 0,
                    len,
                }
            }
        };
        placed.push((at, part));
        at += len as u64;
    }
    if tombstones.is_empty() {
        w.parts = placed.into_iter().map(|(_, p)| p).collect();
        return w;
    }
    // The tombstones' stretches, overlapping ones merged: each stretch's
    // bytes are the member's there with its tombstones written in order.
    let mut order: Vec<usize> = (0..tombstones.len()).collect();
    order.sort_by_key(|&k| (tombstones[k].0, k));
    let mut stretches: Vec<(u64, u64, Vec<usize>)> = Vec::new();
    for k in order {
        let (off, size, _) = tombstones[k];
        let end = off + size as u64;
        match stretches.last_mut() {
            Some(last) if off < last.1 => {
                last.1 = last.1.max(end);
                last.2.push(k);
            }
            _ => stretches.push((off, end, vec![k])),
        }
    }
    // The member's bytes in [lo, hi), appended to `out`.
    let bytes_in =
        |placed: &[(u64, Part)], made: &[Vec<u8>], lo: u64, hi: u64, out: &mut Vec<u8>| {
            let mut i = placed.partition_point(|x| x.0 <= lo) - 1;
            let mut at = lo;
            while at < hi {
                let (start, part) = placed[i];
                let (bytes, len) = match part {
                    Part::Input { start, len } => (&input[start..], len),
                    Part::Made { buffer, start, len } => (&made[buffer][start..], len),
                };
                let from = (at - start) as usize;
                let to = len.min((hi - start) as usize);
                out.extend_from_slice(&bytes[from..to]);
                at = start + to as u64;
                i += 1;
            }
        };
    let buffer = w.made.len();
    let mut patch = Vec::new();
    let mut spans: Vec<(u64, u64, usize)> = Vec::with_capacity(stretches.len());
    for (lo, hi, mut ks) in stretches {
        ks.sort_unstable();
        let mut bytes: Vec<u8> = Vec::with_capacity((hi - lo) as usize);
        bytes_in(&placed, &w.made, lo, hi, &mut bytes);
        for k in ks {
            let (off, size, value) = tombstones[k];
            put(&mut bytes, (off - lo) as usize, size, value, endian);
        }
        spans.push((lo, hi, patch.len()));
        patch.extend_from_slice(&bytes);
    }
    // The parts, cut around the stretches.
    let mut out: Vec<Part> = Vec::with_capacity(placed.len() + 2 * spans.len());
    let cut = |p: Part, from: usize, len: usize| match p {
        Part::Input { start, .. } => Part::Input {
            start: start + from,
            len,
        },
        Part::Made { buffer, start, .. } => Part::Made {
            buffer,
            start: start + from,
            len,
        },
    };
    let mut next = spans.iter().peekable();
    for (i, &(start, part)) in placed.iter().enumerate() {
        let end = placed.get(i + 1).map_or(w.size, |x| x.0);
        let mut at = start;
        while at < end {
            match next.peek() {
                Some(&&(lo, hi, from)) if lo < end => {
                    if lo > at {
                        out.push(cut(part, (at - start) as usize, (lo - at) as usize));
                    }
                    if lo >= at {
                        // (A stretch is written whole where it starts.)
                        out.push(Part::Made {
                            buffer,
                            start: from,
                            len: (hi - lo) as usize,
                        });
                    }
                    at = at.max(hi);
                    if hi <= end {
                        next.next();
                    } else {
                        break;
                    }
                }
                _ => {
                    out.push(cut(part, (at - start) as usize, (end - at) as usize));
                    at = end;
                }
            }
        }
    }
    w.made.push(patch);
    w.parts = out;
    w
}

/// What a synthesized member's DWARF came to.
#[derive(Clone, Debug, Default)]
struct Debugged {
    /// Why it has none, if its units had some.
    dropped: Option<&'static str>,
    roots: usize,
    tombstoned: usize,
    bytes: u64,
}

/// A synthesized member holding `units` (each its member and its index
/// there), with their FDEs and CIEs, in the first one's environment. It is
/// synthesized member `me`; `moved_into` gives each moved name's
/// synthesized member, and `anchors` each one's anchor.
fn synthesize<'a>(
    parsed: &[Parsed<'a>],
    units: &[(usize, usize)],
    me: usize,
    moved_into: &Map<&[u8], usize>,
    anchors: &[Vec<u8>],
    debug: Option<&Result<dwarf::Source<'_>, &'static str>>,
) -> Result<(Vec<u8>, Debugged), String> {
    let anchor = &anchors[me];
    let mut deps: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    let (m0, _) = *units.first().ok_or("no units")?;
    let first = parsed[m0].obj.as_ref().ok_or("unread")?;
    let class = first.class();
    let endian = first.endian();
    let header: Header = first.header;
    let (symsize, relasize) = match class {
        Class::Elf32 => (16, 12),
        Class::Elf64 => (24, 24),
    };
    let mut sections: Vec<Section<'a>> = vec![Section {
        name: Cow::Borrowed(b""),
        name_offset: 0,
        kind: SectionType::NULL,
        flags: 0,
        addr: 0,
        link: 0,
        info: 0,
        addralign: 0,
        entsize: 0,
        nobits_size: 0,
        data: Data::NoBits,
    }];
    // Each (member, section) copied: its index here.
    let mut placed: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for &(m, u) in units {
        let obj = parsed[m].obj.as_ref().ok_or("unread")?;
        let unit = &parsed[m].units[u];
        let g = &obj.sections[unit.group];
        placed.insert((m, unit.group), sections.len());
        sections.push(g.clone());
        for &s in &unit.sections {
            placed.insert((m, s), sections.len());
            sections.push(obj.sections[s].clone());
        }
    }
    // SHF_LINK_ORDER links to the copies.
    for &(m, u) in units {
        let obj = parsed[m].obj.as_ref().ok_or("unread")?;
        for &s in &parsed[m].units[u].sections {
            let sec = &obj.sections[s];
            if sec.flags & section_flags::LINK_ORDER != 0 {
                let to = *placed
                    .get(&(m, sec.link as usize))
                    .ok_or("SHF_LINK_ORDER to a section not copied")?;
                sections[placed[&(m, s)]].link = to as u32;
            }
        }
    }
    // Environment sections.
    for &i in &parsed[m0].env_sections {
        let mut s = first.sections[i].clone();
        s.link = 0;
        sections.push(s);
    }
    // .eh_frame: the CIEs the FDEs name, then the FDEs.
    let eh_template = parsed[m0].eh_frame.map(|i| first.sections[i].clone());
    let mut eh_pieces: Vec<(usize, usize, bool)> = Vec::new(); // (member, record, is cie)
    // Each CIE copied: its place among the pieces.
    let mut cie_place: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for &(m, u) in units {
        if let Some(eh) = &parsed[m].eh {
            for &f in &parsed[m].units[u].fdes {
                if let Some(c) = eh.cie(f) {
                    cie_place.entry((m, c)).or_insert_with(|| {
                        eh_pieces.push((m, c, true));
                        eh_pieces.len() - 1
                    });
                }
            }
        }
    }
    let cies = eh_pieces.len();
    for &(m, u) in units {
        for &f in &parsed[m].units[u].fdes {
            eh_pieces.push((m, f, false));
        }
    }
    let eh_index = if eh_pieces.is_empty() {
        None
    } else {
        let mut s = eh_template.ok_or("FDEs without .eh_frame")?;
        s.link = 0;
        s.info = 0;
        sections.push(s);
        Some(sections.len() - 1)
    };
    // Its relocations, as the first member's (`.rela.eh_frame` or
    // `.rel.eh_frame`).
    let eh_rel_template = parsed[m0].eh_rel.map(|r| first.sections[r].clone());
    let rela_eh = match (eh_index, eh_rel_template) {
        (Some(eh), Some(mut s)) => {
            s.info = eh as u32;
            s.data = Data::Relocations(Vec::new().into());
            sections.push(s);
            Some(sections.len() - 1)
        }
        (Some(eh), None) => {
            sections.push(Section {
                name: Cow::Borrowed(b".rela.eh_frame"),
                name_offset: 0,
                kind: SectionType::RELA,
                flags: section_flags::INFO_LINK,
                addr: 0,
                link: 0,
                info: eh as u32,
                addralign: 8,
                entsize: relasize,
                nobits_size: 0,
                data: Data::Relocations(Vec::new().into()),
            });
            Some(sections.len() - 1)
        }
        _ => None,
    };
    // The units' DWARF (see the module's documentation).
    let mut debugged = Debugged::default();
    let built = match debug {
        _ if units.iter().any(|&(m, _)| m != m0) => Err("units of more than one member"),
        Some(Ok(src)) => {
            let moved: BTreeSet<usize> = units
                .iter()
                .flat_map(|&(m, u)| parsed[m].units[u].sections.iter().copied())
                .collect();
            dwarf::build(src, &moved, None)
        }
        Some(Err(e)) => Err(*e),
        None => Ok(None),
    };
    let built = match built {
        Ok(b) => b,
        Err(e) => {
            debugged.dropped = Some(e);
            None
        }
    };
    // Each output debug section's index here, and its relocations'.
    let mut debug_index: Vec<usize> = Vec::new();
    let mut debug_rela: Vec<Option<usize>> = Vec::new();
    if let Some(b) = &built {
        debugged.roots = b.roots;
        debugged.tombstoned = b.tombstoned;
        for s in &b.sections {
            if s.bytes.is_empty() && s.rels.is_empty() {
                debug_index.push(usize::MAX);
                debug_rela.push(None);
                continue;
            }
            debugged.bytes += s.bytes.len() as u64;
            sections.push(Section {
                name: Cow::Borrowed(s.name),
                name_offset: 0,
                kind: SectionType::PROGBITS,
                flags: if s.strings {
                    section_flags::MERGE | section_flags::STRINGS
                } else {
                    0
                },
                addr: 0,
                link: 0,
                info: 0,
                addralign: 1,
                entsize: u64::from(s.strings),
                nobits_size: 0,
                data: Data::Bytes(Cow::Owned(s.bytes.clone())),
            });
            let at = sections.len() - 1;
            debug_index.push(at);
            if s.rels.is_empty() {
                debug_rela.push(None);
                continue;
            }
            let mut name = b".rela".to_vec();
            name.extend_from_slice(s.name);
            sections.push(Section {
                name: Cow::Owned(name),
                name_offset: 0,
                kind: SectionType::RELA,
                flags: section_flags::INFO_LINK,
                addr: 0,
                link: 0,
                info: at as u32,
                addralign: 8,
                entsize: relasize,
                nobits_size: 0,
                data: Data::Relocations(Vec::new().into()),
            });
            debug_rela.push(Some(sections.len() - 1));
        }
    }
    let symtab = sections.len();
    sections.push(Section {
        name: Cow::Borrowed(b".symtab"),
        name_offset: 0,
        kind: SectionType::SYMTAB,
        flags: 0,
        addr: 0,
        link: (symtab + 1) as u32,
        info: 0,
        addralign: 8,
        entsize: symsize,
        nobits_size: 0,
        data: Data::Symbols(Vec::new()),
    });
    sections.push(Section {
        name: Cow::Borrowed(b".strtab"),
        name_offset: 0,
        kind: SectionType::STRTAB,
        flags: 0,
        addr: 0,
        link: 0,
        info: 0,
        addralign: 1,
        entsize: 0,
        nobits_size: 0,
        data: Data::Bytes(Cow::Borrowed(b"\0")),
    });
    sections.push(Section {
        name: Cow::Borrowed(b".shstrtab"),
        name_offset: 0,
        kind: SectionType::STRTAB,
        flags: 0,
        addr: 0,
        link: 0,
        info: 0,
        addralign: 1,
        entsize: 0,
        nobits_size: 0,
        data: Data::Bytes(Cow::Borrowed(b"\0")),
    });
    let shstrndx = sections.len() - 1;

    // Symbols: locals (sections' and the units'), then globals.
    let mut locals: Vec<Symbol<'a>> = vec![Symbol {
        name: Cow::Borrowed(b""),
        name_offset: 0,
        value: 0,
        size: 0,
        info: 0,
        other: 0,
        shndx: 0,
        xindex: false,
    }];
    let mut globals: Vec<Symbol<'a>> = Vec::new();
    // (member, old symbol) -> (local?, index in its list).
    let mut sym_map: BTreeMap<(usize, usize), (bool, usize)> = BTreeMap::new();
    let mut global_of: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    let mut section_symbol: BTreeMap<usize, usize> = BTreeMap::new();
    for &(m, u) in units {
        parsed[m].obj.as_ref().ok_or("unread")?;
        let all = parsed[m].symbols();
        // (The unit's own, found once by `parse`: a scan of every symbol
        // for each unit was quadratic in a large member.)
        for &i in &parsed[m].units[u].symbols {
            let s = &all[i];
            let new_sec = placed[&(m, s.shndx as usize)] as u32;
            let mut c = s.clone();
            c.set_section(SectionId(new_sec));
            if s.bind() == SymbolBinding::LOCAL {
                if s.kind() == SymbolType::SECTION {
                    let at = *section_symbol.entry(new_sec as usize).or_insert_with(|| {
                        locals.push(c.clone());
                        locals.len() - 1
                    });
                    sym_map.insert((m, i), (true, at));
                } else {
                    locals.push(c);
                    sym_map.insert((m, i), (true, locals.len() - 1));
                }
            } else {
                global_of.insert(s.name.to_vec(), globals.len());
                sym_map.insert((m, i), (false, globals.len()));
                globals.push(c);
            }
        }
    }
    // A section symbol for every copied section a relocation may name.
    let mut section_sym = |locals: &mut Vec<Symbol<'a>>, sec: usize| -> usize {
        *section_symbol.entry(sec).or_insert_with(|| {
            locals.push(Symbol {
                name: Cow::Borrowed(b""),
                name_offset: 0,
                value: 0,
                size: 0,
                info: symbol_info(SymbolBinding::LOCAL, SymbolType::SECTION),
                other: 0,
                shndx: sec as u32,
                xindex: sec as u32 >= turbonop_elf::section_index::LORESERVE,
            });
            locals.len() - 1
        })
    };
    // The symbol a relocation of member m names, here.
    let mut target = |locals: &mut Vec<Symbol<'a>>,
                      globals: &mut Vec<Symbol<'a>>,
                      m: usize,
                      si: usize|
     -> Result<(bool, usize), String> {
        if let Some(&t) = sym_map.get(&(m, si)) {
            return Ok(t);
        }
        let s = parsed[m]
            .symbols()
            .get(si)
            .ok_or("a relocation names no symbol")?;
        if si == 0 {
            return Ok((true, 0));
        }
        if s.bind() == SymbolBinding::LOCAL {
            // A section symbol of a copied section (a local symbol of a
            // unit is mapped already).
            if s.kind() == SymbolType::SECTION
                && let Some(&sec) = placed.get(&(m, s.shndx as usize))
            {
                return Ok((true, section_sym(locals, sec)));
            }
            return Err("a relocation names a local symbol not copied".into());
        }
        if let Some(&g) = global_of.get(&*s.name) {
            return Ok((false, g));
        }
        let mut u = s.clone();
        u.value = 0;
        u.size = 0;
        if let Some(&k) = moved_into.get(&*s.name)
            && k != me
        {
            // Moved into another synthesized member: a weak reference,
            // and that member's anchor (as a giver refers to it).
            u.info = symbol_info(SymbolBinding::WEAK, s.kind());
            deps.insert(k);
        } else if s.shndx != section_index::UNDEF {
            // Defined in its member but not moved: a strong reference, so
            // that it loads that member (a weak one wouldn't).
            u.info = symbol_info(SymbolBinding::GLOBAL, s.kind());
        }
        u.set_special(section_index::UNDEF);
        global_of.insert(s.name.to_vec(), globals.len());
        globals.push(u);
        Ok((false, globals.len() - 1))
    };
    // Relocations, groups' signatures, and .eh_frame.
    let mut fix_ups: Vec<FixUp> = Vec::new();
    for &(m, u) in units {
        let obj = parsed[m].obj.as_ref().ok_or("unread")?;
        let unit = &parsed[m].units[u];
        for &s in &unit.sections {
            let sec = &obj.sections[s];
            if let Data::Relocations(rs) = &sec.data {
                let mut out = Vec::with_capacity(rs.len());
                for r in rs {
                    let t = target(
                        &mut locals,
                        &mut globals,
                        m,
                        obj.relocation_symbol(r).index(),
                    )?;
                    out.push((r, m, t));
                }
                fix_ups.push((placed[&(m, s)], m, out));
            }
        }
        let g = &obj.sections[unit.group];
        let sig = target(&mut locals, &mut globals, m, g.info as usize)?;
        fix_ups.push((
            placed[&(m, unit.group)],
            m,
            vec![(
                Relocation {
                    offset: 0,
                    info: 0,
                    addend: 0,
                },
                m,
                sig,
            )],
        ));
    }
    let mut eh_relocs: Vec<(Relocation, (bool, usize))> = Vec::new();
    let eh_bytes;
    if let Some(eh) = eh_index {
        let big = endian == Endian::Big;
        let mut pieces: Vec<(Vec<u8>, Option<usize>, usize)> = Vec::new();
        let mut origin: Vec<(usize, usize)> = Vec::new();
        for &(m, rec, is_cie) in &eh_pieces {
            let e = parsed[m].eh.as_ref().ok_or("no records")?;
            let obj = parsed[m].obj.as_ref().ok_or("unread")?;
            let data = section_bytes(&obj.sections[e.section]);
            let r = &e.records[rec];
            let cie = if is_cie {
                None
            } else {
                let c = e.cie(rec).ok_or("an FDE without its CIE")?;
                Some(*cie_place.get(&(m, c)).ok_or("a CIE not copied")?)
            };
            pieces.push((data[r.start..r.end()].to_vec(), cie, r.id_at));
            origin.push((m, rec));
        }
        debug_assert!(cies <= pieces.len());
        let refs: Vec<(&[u8], Option<usize>, usize)> = pieces
            .iter()
            .map(|(b, c, i)| (b.as_slice(), *c, *i))
            .collect();
        let (bytes, starts) = eh_frame::build(&refs, big);
        eh_bytes = bytes;
        for (k, &(m, rec)) in origin.iter().enumerate() {
            let obj = parsed[m].obj.as_ref().ok_or("unread")?;
            let e = parsed[m].eh.as_ref().ok_or("no records")?;
            let start = e.records[rec].start as u64;
            for rel in e.rels(rec) {
                let tgt = target(
                    &mut locals,
                    &mut globals,
                    m,
                    obj.relocation_symbol(rel).index(),
                )?;
                eh_relocs.push((
                    Relocation {
                        offset: rel.offset - start + starts[k] as u64,
                        ..*rel
                    },
                    tgt,
                ));
            }
        }
        sections[eh].data = Data::Bytes(Cow::Owned(eh_bytes));
    }
    // The DWARF's relocations.
    if let Some(b) = &built {
        let symbols0 = parsed[m0].symbols();
        for (j, s) in b.sections.iter().enumerate() {
            let Some(rela) = debug_rela[j] else {
                continue;
            };
            let mut out = Vec::with_capacity(s.rels.len());
            for r in &s.rels {
                let t = match &r.target {
                    dwarf::Target::Section(sec) => {
                        let at = *placed
                            .get(&(m0, *sec))
                            .ok_or("debug information naming a section not copied")?;
                        (true, section_sym(&mut locals, at))
                    }
                    dwarf::Target::Debug(k) => {
                        let at = debug_index[*k];
                        if at == usize::MAX {
                            return Err("debug information naming an empty section".into());
                        }
                        (true, section_sym(&mut locals, at))
                    }
                    dwarf::Target::Global(si) => {
                        let sym = symbols0
                            .get(*si as usize)
                            .ok_or("debug information naming no symbol")?;
                        match global_of.get(&*sym.name) {
                            Some(&g) => (false, g),
                            None => {
                                // A weak reference: it loads nothing.
                                let mut u = sym.clone();
                                u.value = 0;
                                u.size = 0;
                                u.info = symbol_info(SymbolBinding::WEAK, sym.kind());
                                u.set_special(section_index::UNDEF);
                                global_of.insert(sym.name.to_vec(), globals.len());
                                globals.push(u);
                                (false, globals.len() - 1)
                            }
                        }
                    }
                };
                out.push((
                    Relocation {
                        offset: r.offset,
                        info: u64::from(r.rtype),
                        addend: r.addend,
                    },
                    m0,
                    t,
                ));
            }
            fix_ups.push((rela, m0, out));
        }
    }
    // The anchor.
    globals.push(Symbol {
        name: Cow::Owned(anchor.clone()),
        name_offset: 0,
        value: 0,
        size: 0,
        info: symbol_info(SymbolBinding::WEAK, SymbolType::NOTYPE),
        other: SymbolVisibility::HIDDEN.0,
        shndx: section_index::ABS,
        xindex: false,
    });
    // The anchors of the synthesized members this one's units refer into,
    // first among the globals (as givers have theirs).
    let refs: Vec<Symbol<'a>> = deps
        .iter()
        .map(|&k| Symbol {
            name: Cow::Owned(anchors[k].clone()),
            name_offset: 0,
            value: 0,
            size: 0,
            info: symbol_info(SymbolBinding::GLOBAL, SymbolType::NOTYPE),
            other: SymbolVisibility::HIDDEN.0,
            shndx: section_index::UNDEF,
            xindex: false,
        })
        .collect();
    let nrefs = refs.len();
    let nlocal = locals.len();
    let index = |(local, i): (bool, usize)| -> u32 {
        if local {
            i as u32
        } else {
            (nlocal + nrefs + i) as u32
        }
    };
    let globals: Vec<Symbol<'a>> = refs.into_iter().chain(globals).collect();
    // The OS ABI: GNU with STB_GNU_UNIQUE or STT_GNU_IFUNC symbols (as GNU
    // as sets it), else what the first member had without them.
    let mut header = header;
    let gnu = locals
        .iter()
        .chain(&globals)
        .any(|s| s.bind() == SymbolBinding::GNU_UNIQUE || s.kind() == SymbolType::GNU_IFUNC);
    let os_abi = &mut header.ident[identification::EI_OSABI];
    if gnu {
        *os_abi = OsAbi::GNU.0;
    } else if *os_abi == OsAbi::GNU.0 {
        *os_abi = OsAbi::NONE.0;
    }
    let mut obj = Object::new(header, sections);
    obj.shstrndx = shstrndx as u32;
    // Relocations and signatures with the final indexes.
    for (sec, _m, rels) in fix_ups {
        let is_group = matches!(obj.sections[sec].data, Data::Group(_));
        if is_group {
            let sig = rels.first().map_or(0, |&(_, _, t)| index(t));
            obj.sections[sec].info = sig;
            obj.sections[sec].link = symtab as u32;
            if let Data::Group(Group { members, .. }) = &mut obj.sections[sec].data {
                // Members renumbered (each copied right after its group).
                let base = sec as u32;
                let n = members.len() as u32;
                *members = (1..=n).map(|k| SectionId(base + k)).collect();
            }
            continue;
        }
        let mut out = Vec::with_capacity(rels.len());
        for (r, _, t) in rels {
            let mut r = r;
            obj.set_relocation_symbol(&mut r, SymbolId(index(t)));
            out.push(r);
        }
        obj.sections[sec].data = Data::Relocations(out.into());
        obj.sections[sec].link = symtab as u32;
    }
    // Relocation sections' targets.
    for &(m, u) in units {
        let parsed_obj = parsed[m].obj.as_ref().ok_or("unread")?;
        for &s in &parsed[m].units[u].sections {
            if parsed_obj.sections[s].is_relocations() {
                let t = parsed_obj.sections[s].info as usize;
                let new = *placed
                    .get(&(m, t))
                    .ok_or("a relocation section for a section not copied")?;
                obj.sections[placed[&(m, s)]].info = new as u32;
            }
        }
    }
    if let Some(r) = rela_eh {
        let mut out = Vec::with_capacity(eh_relocs.len());
        for (rel, t) in eh_relocs {
            let mut rel = rel;
            obj.set_relocation_symbol(&mut rel, SymbolId(index(t)));
            out.push(rel);
        }
        obj.sections[r].data = Data::Relocations(out.into());
        obj.sections[r].link = symtab as u32;
    }
    let mut all = locals;
    all.extend(globals);
    obj.sections[symtab].info = nlocal as u32;
    obj.sections[symtab].data = Data::Symbols(all);
    obj.write()
        .map(|b| (b, debugged))
        .map_err(|e| e.to_string())
}

/// Finds a split unit's `.dwo` file: given the skeleton unit's
/// `DW_AT_comp_dir` and `DW_AT_dwo_name`, its bytes.
pub type Dwo<'r> = &'r (dyn Fn(&[u8], &[u8]) -> Option<Vec<u8>> + Sync);

/// Folds the library `inputs` (split units' `.dwo` files not read: their
/// folded functions' synthesized members have no debug information).
pub fn fold(inputs: &[Input<'_>], options: &Options<'_>) -> (Vec<Output>, Report) {
    fold_with(inputs, options, &|_, _| None)
}

/// Folds the library `inputs`, reading split units' `.dwo` files with
/// `dwo`, so that synthesized members describe folded functions of split
/// units too (unsplit).
pub fn fold_with(
    inputs: &[Input<'_>],
    options: &Options<'_>,
    dwo: Dwo<'_>,
) -> (Vec<Output>, Report) {
    let (mut out, report) = fold_parts(inputs, options, dwo);
    for o in &mut out {
        if let (Some(w), Some(m)) = (o.written.take(), o.input) {
            o.data = Some(w.gather(inputs[m].data));
        }
    }
    (out, report)
}

/// [`fold_with`], each rewritten member given as parts
/// ([`Output::written`]): most of a member's bytes are its input's, and
/// are written from there.
pub fn fold_parts(
    inputs: &[Input<'_>],
    options: &Options<'_>,
    dwo: Dwo<'_>,
) -> (Vec<Output>, Report) {
    let mut report = Report {
        members: inputs.len(),
        ..Report::default()
    };
    let mut clock = std::time::Instant::now();
    let mut lap = |report: &mut Report, what: &'static str| {
        let now = std::time::Instant::now();
        report.phases.push((what, now - clock));
        clock = now;
    };
    // (Members' sizes differ a thousandfold: the largest are taken first.)
    let size = |m: usize| inputs[m].data.len() as u64;
    let parsed: Vec<Parsed<'_>> =
        turbonop_par::map_costed(inputs.len(), size, |m| parse(&inputs[m], options.sections));
    // Hashes, of the units another member has a unit of the same key of
    // (only those can have copies elsewhere); the rest get hashes of their
    // own, of their places. On every core, in shards of keys.
    let mut parsed = parsed;
    // (A small library's maps are built on one thread: starting threads
    // would cost more.)
    let big = parsed
        .iter()
        .map(|p| p.units.len() + p.defs.len())
        .sum::<usize>()
        >= 1 << 14;
    let shards_min = if big { 1 } else { SHARDS };
    {
        let shard_of = |key: u64| (key >> 32) as usize & (SHARDS - 1);
        let by_member: Vec<Vec<Vec<u64>>> = costed(
            big,
            parsed.len(),
            |m| parsed[m].units.len() as u64,
            |m| {
                let mut out: Vec<Vec<u64>> = vec![Vec::new(); SHARDS];
                for u in &parsed[m].units {
                    out[shard_of(u.key)].push(u.key);
                }
                out
            },
        );
        // Each shard's keys in two members or more.
        let shared: Vec<turbonop_hash::Set<u64>> =
            turbonop_par::map_range(SHARDS, shards_min, |k| {
                let mut first: Map<u64, usize> = Map::default();
                let mut shared = turbonop_hash::Set::default();
                for (m, shards) in by_member.iter().enumerate() {
                    for &key in &shards[k] {
                        if *first.entry(key).or_insert(m) != m {
                            shared.insert(key);
                        }
                    }
                }
                shared
            });
        let hashes: Vec<Vec<u128>> = costed(
            big,
            parsed.len(),
            |m| parsed[m].units.iter().map(|u| u.bytes).sum(),
            |m| {
                let p = &parsed[m];
                turbonop_par::map_range(p.units.len(), 4096, |ui| {
                    let key = p.units[ui].key;
                    if shared[shard_of(key)].contains(&key) {
                        unit_hash(p, ui)
                    } else {
                        let mut h = H128::new();
                        h.u64(0x6F77_6E00);
                        h.u64(m as u64);
                        h.u64(ui as u64);
                        h.finish()
                    }
                })
            },
        );
        for (p, hs) in parsed.iter_mut().zip(hashes) {
            for (u, h) in p.units.iter_mut().zip(hs) {
                u.hash = h;
            }
        }
    }
    lap(&mut report, "reading");
    for p in &parsed {
        if let Some(w) = &p.why_not {
            *report.passed.entry(w.clone()).or_default() += 1;
        }
        report.units += p.units.len();
    }
    if parsed.iter().any(|p| p.opaque) {
        *report
            .passed
            .entry("a member's definitions can't be read, so nothing folds".into())
            .or_default() += 1;
        return abandon(inputs, report);
    }
    // Every name's definitions, summed up: the first one's member, and
    // whether all are copies of one unit (its hash). Built in shards on
    // every core (a large library defines millions of names), each
    // shard's names' definitions taken in member order.
    // (Hash maps: looked up only, never walked, so their order is no
    // part of the output.)
    let state = turbonop_hash::State::default();
    // (Bits the maps' own hashing of a name, with the same seed, leaves
    // alone: a table's buckets are its low bits, its tags the top seven.)
    let shard_of = |name: &[u8]| {
        (std::hash::BuildHasher::hash_one(&state, name) >> 32) as usize & (SHARDS - 1)
    };
    let definers: Vec<Map<&[u8], Defined>> = {
        // Each member's definitions, by shard.
        // (Each member's: by shard, (name, its unit's hash).)
        type Defs<'n> = Vec<Vec<(&'n [u8], Option<u128>)>>;
        let by_member: Vec<Defs<'_>> = costed(
            big,
            parsed.len(),
            |m| parsed[m].defs.len() as u64,
            |m| {
                let p = &parsed[m];
                let mut out: Vec<Vec<(&[u8], Option<u128>)>> = vec![Vec::new(); SHARDS];
                for (name, u) in &p.defs {
                    out[shard_of(name)].push((&**name, u.map(|u| p.units[u].hash)));
                }
                out
            },
        );
        turbonop_par::map_range(SHARDS, shards_min, |k| {
            let mut map: Map<&[u8], Defined> = Map::default();
            for (m, shards) in by_member.iter().enumerate() {
                for &(name, unit) in &shards[k] {
                    map.entry(name)
                        .and_modify(|d| {
                            if d.copies != unit {
                                d.copies = None;
                            }
                        })
                        .or_insert(Defined {
                            first: m,
                            copies: unit,
                        });
                }
            }
            map
        })
    };
    let defined = |name: &[u8]| definers[shard_of(name)].get(name);
    // The copies of each unit, by hash, in member order; and the hashes in
    // the order of their first copies. (In shards on every core too.)
    let copies: Vec<Map<u128, Vec<(usize, usize)>>> = {
        let by_member: Vec<Vec<Vec<(u128, usize)>>> = costed(
            big,
            parsed.len(),
            |m| parsed[m].units.len() as u64,
            |m| {
                let mut out: Vec<Vec<(u128, usize)>> = vec![Vec::new(); SHARDS];
                for (u, unit) in parsed[m].units.iter().enumerate() {
                    out[(unit.hash as usize) & (SHARDS - 1)].push((unit.hash, u));
                }
                out
            },
        );
        turbonop_par::map_range(SHARDS, shards_min, |k| {
            let mut map: Map<u128, Vec<(usize, usize)>> = Map::default();
            for (m, shards) in by_member.iter().enumerate() {
                for &(h, u) in &shards[k] {
                    map.entry(h).or_default().push((m, u));
                }
            }
            map
        })
    };
    let copies_of = |h: u128| &copies[(h as usize) & (SHARDS - 1)][&h];
    let mut order: Vec<(usize, usize, u128)> = copies
        .iter()
        .flat_map(|c| c.iter().map(|(&h, list)| (list[0].0, list[0].1, h)))
        .collect();
    turbonop_par::sort_by(&mut order, Ord::cmp);
    // Which fold: each unit decided on every core, then counted in order.
    let decided: Vec<Option<Result<(), &'static str>>> =
        turbonop_par::map_range(order.len(), 1024, |k| {
            let h = order[k].2;
            let list = copies_of(h);
            let mut members: Vec<usize> = list.iter().map(|&(m, _)| m).collect();
            members.dedup();
            if members.len() < 2 {
                return None;
            }
            let (m0, u0) = list[0];
            let unit = &parsed[m0].units[u0];
            let why = list
                .iter()
                .find_map(|&(m, u)| parsed[m].units[u].blocked)
                .or_else(|| {
                    unit.names.iter().find_map(|n| {
                        let d = defined(n)?;
                        if d.copies != Some(h) {
                            return Some("its names have other definitions in the library");
                        }
                        (options.pull == Pull::Preserve && parsed[d.first].side_effects)
                            .then_some("the member the index sends its names to has side effects")
                    })
                })
                .or_else(|| unit.names.is_empty().then_some("it defines no name"));
            Some(why.map_or(Ok(()), Err))
        });
    let mut folded: Vec<(u128, Vec<(usize, usize)>)> = Vec::new();
    for (&(_, _, h), d) in order.iter().zip(decided) {
        let Some(d) = d else { continue };
        report.duplicated += 1;
        let list = copies_of(h);
        match d {
            Err(w) => *report.kept.entry(w).or_default() += list.len(),
            Ok(()) => folded.push((h, list.clone())),
        }
    }
    // A unit whose code names what another unit of its member defines folds
    // only if that one folds too. Otherwise the synthesized member would
    // refer to a name each giver resolved within itself, and a linker could
    // take it from another member (mold ranks lazy definitions by their
    // files' order, and made `libLLVMCore.a`'s `Core.cpp.o` live for an
    // inline function its givers each defined). The largest set of them
    // closed under that: each name of a folding unit belongs to that unit
    // alone (every definition of it is a copy), so a unit stays when a name
    // it needs belongs to none, and then so does every unit needing one of
    // its names, and so on.
    {
        let mut owner_of: Map<&[u8], usize> = Map::default();
        for (k, (_, list)) in folded.iter().enumerate() {
            let (m, u) = list[0];
            for n in &parsed[m].units[u].names {
                owner_of.insert(&**n, k);
            }
        }
        // Each one's units needed (`None`: one needed stays).
        let needs: Vec<Option<Vec<usize>>> = turbonop_par::map_range(folded.len(), 256, |k| {
            let mut v = Vec::new();
            for &(m, u) in &folded[k].1 {
                for n in &parsed[m].units[u].comdat_refs {
                    v.push(*owner_of.get(&**n)?);
                }
            }
            v.sort_unstable();
            v.dedup();
            Some(v)
        });
        let mut needed_by: Vec<Vec<usize>> = vec![Vec::new(); folded.len()];
        let mut stays: Vec<usize> = Vec::new();
        let mut gone = vec![false; folded.len()];
        for (k, n) in needs.iter().enumerate() {
            match n {
                Some(js) => {
                    for &j in js {
                        if j != k {
                            needed_by[j].push(k);
                        }
                    }
                }
                None => {
                    gone[k] = true;
                    stays.push(k);
                }
            }
        }
        while let Some(j) = stays.pop() {
            for &k in &needed_by[j] {
                if !gone[k] {
                    gone[k] = true;
                    stays.push(k);
                }
            }
        }
        let mut k = 0;
        folded.retain(|(_, list)| {
            let keep = !gone[k];
            k += 1;
            if !keep {
                *report
                    .kept
                    .entry("it calls a name of its member that stays")
                    .or_default() += list.len();
            }
            keep
        });
    }
    // Synthesized members: by the members that held copies, and the
    // environment.
    let mut groups: BTreeMap<(Vec<usize>, u128), Vec<usize>> = BTreeMap::new();
    let mut group_order: Vec<(Vec<usize>, u128)> = Vec::new();
    for (k, (_, list)) in folded.iter().enumerate() {
        let mut members: Vec<usize> = list.iter().map(|&(m, _)| m).collect();
        members.dedup();
        let env = parsed[list[0].0].env;
        let key = (members, env);
        let e = groups.entry(key.clone()).or_default();
        if e.is_empty() {
            group_order.push(key);
        }
        e.push(k);
    }
    // Each synthesized member's units (the survivors) and anchor.
    let mut synth: Vec<Synthesis> = Vec::new();
    let mut moved: Vec<Vec<usize>> = vec![Vec::new(); parsed.len()];
    let mut member_anchors: Vec<Vec<Vec<u8>>> = vec![Vec::new(); parsed.len()];
    for key in &group_order {
        let ks = &groups[key];
        let survivors: Vec<(usize, usize)> = ks.iter().map(|&k| folded[k].1[0]).collect();
        let hashes: Vec<u128> = ks.iter().map(|&k| folded[k].0).collect();
        let anchor = anchor_name(&hashes, key.1);
        for &k in ks {
            for &(m, u) in &folded[k].1 {
                moved[m].push(u);
                report.removed_bytes += parsed[m].units[u].bytes;
            }
            report.folded += 1;
            report.copies += folded[k].1.len();
        }
        for &m in &key.0 {
            member_anchors[m].push(anchor.clone());
        }
        synth.push((survivors, anchor));
    }
    lap(&mut report, "choosing");
    // Each moved name's synthesized member.
    let mut moved_into: Map<&[u8], usize> = Map::default();
    for (k, (units, _)) in synth.iter().enumerate() {
        for &(m, u) in units {
            for n in &parsed[m].units[u].names {
                moved_into.insert(&**n, k);
            }
        }
    }
    let anchors: Vec<Vec<u8>> = synth.iter().map(|(_, a)| a.clone()).collect();
    // The members whose DWARF synthesized members take from (the
    // survivors').
    let debug_members: Vec<usize> = synth
        .iter()
        .filter(|(units, _)| units.iter().any(|&(m, u)| parsed[m].units[u].debug))
        .map(|(units, _)| units[0].0)
        .collect::<BTreeSet<usize>>()
        .into_iter()
        .collect();
    // Rewrite the members, and read those members' DWARF (once each), on
    // every core, the dearest first: one pool of both, so that neither
    // waits on the other's largest member.
    enum Job<'p> {
        Rewritten(Option<Rewritten>),
        Read(Result<dwarf::Source<'p>, &'static str>),
    }
    let n = parsed.len();
    let jobs: Vec<Job<'_>> = turbonop_par::map_costed(
        n + debug_members.len(),
        |j| match j.checked_sub(n) {
            None if moved[j].is_empty() => 0,
            None => size(j),
            Some(k) => size(debug_members[k]),
        },
        |j| {
            let Some(k) = j.checked_sub(n) else {
                let m = j;
                if moved[m].is_empty() {
                    return Job::Rewritten(None);
                }
                let mut r = Report::default();
                return Job::Rewritten(Some(
                    rewrite(
                        &parsed[m],
                        &moved[m],
                        &member_anchors[m],
                        inputs[m].data,
                        &mut r,
                    )
                    .map(|b| (b, r)),
                ));
            };
            let m = debug_members[k];
            Job::Read(match parsed[m].obj.as_ref() {
                Some(obj) => dwarf::Source::new(obj, &parsed[m].owner, dwo),
                None => Err("unread"),
            })
        },
    );
    let mut rewritten: Vec<Option<Rewritten>> = Vec::with_capacity(n);
    let mut sources: Vec<Result<dwarf::Source<'_>, &'static str>> =
        Vec::with_capacity(debug_members.len());
    for job in jobs {
        match job {
            Job::Rewritten(r) => rewritten.push(r),
            Job::Read(s) => sources.push(s),
        }
    }
    lap(&mut report, "rewriting and reading DWARF");
    let source_of: BTreeMap<usize, &Result<dwarf::Source<'_>, &'static str>> =
        debug_members.iter().copied().zip(sources.iter()).collect();
    let made: Vec<Result<(Vec<u8>, Debugged), String>> = turbonop_par::map_costed(
        synth.len(),
        |k| {
            synth[k]
                .0
                .iter()
                .map(|&(m, u)| parsed[m].units[u].bytes)
                .sum()
        },
        |k| {
            let has_debug = synth[k].0.iter().any(|&(m, u)| parsed[m].units[u].debug);
            let src = if has_debug {
                synth[k]
                    .0
                    .first()
                    .and_then(|&(m, _)| source_of.get(&m).copied())
            } else {
                None
            };
            synthesize(&parsed, &synth[k].0, k, &moved_into, &anchors, src)
        },
    );
    lap(&mut report, "synthesizing");
    let mut out = Vec::with_capacity(inputs.len() + made.len());
    for (m, r) in rewritten.into_iter().enumerate() {
        match r {
            None => out.push(Output {
                name: inputs[m].name.to_vec(),
                data: None,
                written: None,
                input: Some(m),
            }),
            Some(Ok((written, sub))) => {
                report.tombstoned += sub.tombstoned;
                out.push(Output {
                    name: inputs[m].name.to_vec(),
                    data: None,
                    written: Some(written),
                    input: Some(m),
                });
            }
            Some(Err(e)) => {
                // Shouldn't happen: the member stays as it was, and so must
                // every unit it gave up (so the whole fold is abandoned).
                *report
                    .passed
                    .entry(format!("rewriting failed: {e}"))
                    .or_default() += 1;
                return abandon(inputs, report);
            }
        }
    }
    for (k, m) in made.into_iter().enumerate() {
        match m {
            Ok((bytes, d)) => {
                report.synthesized += 1;
                report.synthesized_bytes += bytes.len() as u64;
                let described = synth[k]
                    .0
                    .iter()
                    .filter(|&&(m, u)| parsed[m].units[u].debug)
                    .count();
                if described > 0 {
                    let why = match d.dropped {
                        Some(why) => Some(why),
                        None if d.bytes == 0 => {
                            Some("no DIE or line-table sequence describes them")
                        }
                        None => None,
                    };
                    match why {
                        Some(why) => {
                            report.debug_dropped += described;
                            *report.debug_dropped_why.entry(why).or_default() += described;
                        }
                        None => report.debug_moved += described,
                    }
                }
                report.debug_roots += d.roots;
                report.debug_tombstoned += d.tombstoned;
                report.debug_bytes += d.bytes;
                out.push(Output {
                    name: format!("__turbonop.{k}.o").into_bytes(),
                    data: Some(bytes),
                    written: None,
                    input: None,
                });
            }
            Err(e) => {
                *report
                    .passed
                    .entry(format!("synthesizing failed: {e}"))
                    .or_default() += 1;
                return abandon(inputs, report);
            }
        }
    }
    // What was read, freed on every core (a large library's is millions
    // of small allocations).
    drop(source_of);
    turbonop_par::map_into(sources, 1, drop);
    turbonop_par::map_into(copies, 1, drop);
    turbonop_par::map_into(definers, 1, drop);
    turbonop_par::map_into(parsed, 1, drop);
    (out, report)
}

/// The library as it was, when folding couldn't finish.
fn abandon(inputs: &[Input<'_>], mut report: Report) -> (Vec<Output>, Report) {
    report.folded = 0;
    report.copies = 0;
    report.synthesized = 0;
    report.removed_bytes = 0;
    report.synthesized_bytes = 0;
    let out = inputs
        .iter()
        .enumerate()
        .map(|(m, i)| Output {
            name: i.name.to_vec(),
            data: None,
            written: None,
            input: Some(m),
        })
        .collect();
    (out, report)
}

#[cfg(test)]
#[path = "elf_tests.rs"]
mod tests;
