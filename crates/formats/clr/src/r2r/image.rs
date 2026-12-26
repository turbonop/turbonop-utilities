//! A ReadyToRun image's tables, read: its native methods, the runtime
//! functions they are of, and what they import.

// (Places in a PE image, and counts of what it has, are 32 bits.)
#![allow(clippy::cast_possible_truncation)]

use std::ops::Range;

use turbonop_coff::Machine;
use turbonop_core::{Error, ErrorKind, Result, Rva};
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::exports::ExportTarget;

use super::native::{Nibbles, SparseArray, hash_entries, unsigned};
use super::signature::{Fixup, Method, Module, Operand, Reader};
use super::{ReadyToRunHeader, section};
use crate::metadata::Metadata;
use crate::reader::Cursor;
use crate::tables::{AssemblyRefRow, ModuleRow, TableId, Token};

/// The export that has a composite image's header.
const COMPOSITE_HEADER: &[u8] = b"RTR_HEADER";

/// A native function: a method's code, or one of its funclets (a handler
/// or a filter), or the cold part of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeFunction {
    /// Where its code starts.
    pub start: u32,
    /// Where it ends: as its table or its unwind information says; none, of
    /// a machine whose don't, or if they can't be so.
    pub end: Option<u32>,
    /// Its unwind information, which a method's first function's garbage
    /// collection information follows.
    pub unwind: u32,
}

/// Which code of a method a [`NativeMethod`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NativeKind {
    /// A method's that is not generic (nor its type), of the row its token
    /// says.
    Method,
    /// An instantiation's, or a method of another module.
    Instance,
    /// The stub that resumes an async method.
    ResumptionStub,
}

/// A method's native code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeMethod {
    /// Which code of it.
    pub kind: NativeKind,
    /// The method.
    pub method: Method,
    /// Its runtime functions: its body, then its funclets.
    pub functions: Range<u32>,
    /// Its cold ones, if its code is split.
    pub cold: Range<u32>,
    /// Where its fixups are listed, if it has any.
    fixups: Option<u32>,
}

/// A run of cells the runtime fills in, and what it fills them with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportSection {
    /// Where its cells are.
    pub rva: u32,
    /// Their size, together.
    pub size: u32,
    /// Its flags: 1, filled in as the image is loaded.
    pub flags: u16,
    /// What its cells are: 2, calls through stubs; 3, strings; 7, IL.
    pub ty: u8,
    /// A cell's size.
    pub cell_size: u8,
    /// Where its cells' signatures' places are, one a cell.
    pub signatures: u32,
    /// Where more of them is said (the references each call has live).
    pub auxiliary: u32,
}

impl ImportSection {
    /// How many cells it has.
    pub fn cells(&self) -> u32 {
        self.size / u32::from(self.cell_size.max(1))
    }
}

/// A cell of an [`ImportSection`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cell {
    /// Where it is.
    pub rva: u32,
    /// Its import section.
    pub section: u32,
    /// Where its signature is.
    pub signature: u32,
    /// The signature's size: 0, if it can't be read.
    pub signature_size: u32,
    /// What the runtime fills it with, if it can be read.
    pub fixup: Option<Fixup>,
}

/// An assembly of a composite image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Component {
    /// Its CLI header (none, if its IL isn't in the image).
    pub cli_header: (u32, u32),
    /// Its own ReadyToRun sections' list.
    pub sections: (u32, u32),
}

/// A ReadyToRun image, read.
#[derive(Debug)]
pub struct ReadyToRun<'d> {
    pe: ImageFile<'d>,
    header: ReadyToRunHeader,
    header_rva: u32,
    /// The rows of its own metadata's AssemblyRef table.
    assembly_refs: u32,
    manifest: Option<Metadata<'d>>,
    functions: Vec<RuntimeFunction>,
    methods: Vec<NativeMethod>,
    imports: Vec<ImportSection>,
    components: Vec<Component>,
    /// The components' own metadata, of those whose files were given.
    component_metadata: Vec<Option<Metadata<'d>>>,
    problems: Vec<Error>,
}

/// The raw data of the section `rva` is in, and `rva`'s place in it.
fn section_of<'d>(pe: &ImageFile<'d>, rva: u32) -> Result<(&'d [u8], usize)> {
    let bad = || {
        Error::new(
            ErrorKind::Malformed,
            u64::from(rva),
            "ReadyToRun address not in the file",
        )
    };
    let s = pe
        .sections()
        .iter()
        .find(|s| {
            rva.checked_sub(s.virtual_address.get())
                .is_some_and(|at| at < s.size_of_raw_data.get())
        })
        .ok_or_else(bad)?;
    let start = s.pointer_to_raw_data.get() as usize;
    let end = start.saturating_add(s.size_of_raw_data.get() as usize);
    let data = pe.data();
    let data = data.get(start..end.min(data.len())).ok_or_else(bad)?;
    let at = (rva - s.virtual_address.get()) as usize;
    if at >= data.len() {
        return Err(bad());
    }
    Ok((data, at))
}

/// A method's first runtime function, and where its fixups are listed, as
/// `data` has them at `at`.
fn entry_point(data: &[u8], at: usize) -> Result<(u32, Option<usize>)> {
    let (id, next) = unsigned(data, at)?;
    Ok(match id & 3 {
        // (They are the next thing, or some way back: many methods' are the
        // same.)
        1 => (id >> 2, Some(next)),
        3 => {
            let (back, _) = unsigned(data, next)?;
            let at = next.checked_sub(back as usize).ok_or(Error::new(
                ErrorKind::Malformed,
                next as u64,
                "ReadyToRun fixups",
            ))?;
            (id >> 2, Some(at))
        }
        _ => (id >> 1, None),
    })
}

impl<'d> ReadyToRun<'d> {
    /// The ReadyToRun image `pe` is, whose own metadata is `metadata`, and
    /// whose header the CLI header says is at `header`; or a composite
    /// one, whose header an export is. None, if it is neither.
    ///
    /// # Errors
    ///
    /// If its header is damaged. (What else is: see
    /// [`ReadyToRun::problems`].)
    pub fn read(
        pe: &ImageFile<'d>,
        metadata: Option<&Metadata<'d>>,
        header: Option<u32>,
    ) -> Result<Option<Self>> {
        let exported = || match pe.exports()?.find(COMPOSITE_HEADER)?.target {
            ExportTarget::Rva(rva) => Some(rva.get()),
            _ => None,
        };
        let Some(rva) = header.or_else(exported) else {
            return Ok(None);
        };
        let (data, at) = section_of(pe, rva)?;
        if !data[at..].starts_with(&super::READYTORUN_SIGNATURE.to_le_bytes()) {
            return Ok(None);
        }
        let mut image = Self {
            pe: *pe,
            header: ReadyToRunHeader::parse(&data[at..])?,
            header_rva: rva,
            assembly_refs: 0,
            manifest: None,
            functions: Vec::new(),
            methods: Vec::new(),
            imports: Vec::new(),
            components: Vec::new(),
            component_metadata: Vec::new(),
            problems: Vec::new(),
        };
        // (A composite image's own metadata is the manifest.)
        if let Some(md) = metadata
            && !image.is_composite()
        {
            image.assembly_refs = md.tables().rows(TableId::AssemblyRef);
        }
        image.read_tables();
        Ok(Some(image))
    }

    /// The PE image it is.
    pub fn pe(&self) -> &ImageFile<'d> {
        &self.pe
    }

    /// Its header.
    pub fn header(&self) -> &ReadyToRunHeader {
        &self.header
    }

    /// Where its header is.
    pub fn header_rva(&self) -> u32 {
        self.header_rva
    }

    /// The machine its code is for, and the system, if it isn't Windows.
    pub fn target(&self) -> (Machine, Option<&'static str>) {
        self.pe.machine().of_dotnet()
    }

    /// The metadata that names the assemblies its own doesn't.
    pub fn manifest(&self) -> Option<&Metadata<'d>> {
        self.manifest.as_ref()
    }

    /// Its runtime functions, by address.
    pub fn functions(&self) -> &[RuntimeFunction] {
        &self.functions
    }

    /// Its native methods, by their first runtime functions.
    pub fn methods(&self) -> &[NativeMethod] {
        &self.methods
    }

    /// Its import sections.
    pub fn imports(&self) -> &[ImportSection] {
        &self.imports
    }

    /// The assemblies of a composite image, in the order of their modules.
    pub fn components(&self) -> &[Component] {
        &self.components
    }

    /// The names of a composite image's assemblies, in the order of
    /// [`ReadyToRun::components`]: each is a file of its own, beside it.
    pub fn component_names(&self) -> Vec<String> {
        let Some(md) = &self.manifest else {
            return Vec::new();
        };
        let rows = md.tables().iter::<AssemblyRefRow>();
        rows.take(self.components.len())
            .map(|(_, row)| md.string(row.name).into_owned())
            .collect()
    }

    /// Has component `index`'s tokens named by `metadata`, if it is that
    /// component's: if its module's version ID is the one the image says.
    pub fn name_component(&mut self, index: usize, metadata: Metadata<'d>) -> bool {
        let ids = self.table(section::MANIFEST_ASSEMBLY_MVIDS);
        let ids = ids.ok().flatten().unwrap_or_default().as_chunks::<16>().0;
        let module = metadata.row::<ModuleRow>(1);
        let id = module.and_then(|m| metadata.guids().get(m.mvid).ok()?);
        let is_its = match (ids.get(index), id) {
            (Some(&known), Some(id)) => known == id.0 && known != [0; 16],
            _ => false,
        };
        if is_its && index < self.components.len() {
            self.component_metadata
                .resize_with(self.components.len(), || None);
            self.component_metadata[index] = Some(metadata);
        }
        is_its
    }

    /// The metadata of the component that `module` is, if it was given.
    pub fn component_metadata(&self, module: Module) -> Option<&Metadata<'d>> {
        let index = module.0.checked_sub(self.first_component())?;
        self.component_metadata.get(index as usize)?.as_ref()
    }

    /// The first component's module number.
    fn first_component(&self) -> u32 {
        1 + u32::from(self.counts_manifest())
    }

    /// What of it couldn't be read, or isn't as it must be.
    pub fn problems(&self) -> &[Error] {
        &self.problems
    }

    /// Whether it is a composite image: several assemblies' code in one.
    pub fn is_composite(&self) -> bool {
        self.header.section(section::COMPONENT_ASSEMBLIES).is_some()
    }

    /// The composite image that has this one's code, by its file's name.
    pub fn owner(&self) -> Option<String> {
        let s = self.header.section(section::OWNER_COMPOSITE_EXECUTABLE)?;
        let bytes = self.pe.bytes_at_rva(Rva(s.rva), s.size).ok()?;
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
    }

    /// Whether module numbers count the manifest metadata itself.
    fn counts_manifest(&self) -> bool {
        (self.header.major_version, self.header.minor_version) >= (6, 3)
    }

    /// The metadata that has `module`'s row in its AssemblyRef table, and
    /// the row: none, if the module is the image's own (0) or no assembly's
    /// ([`ReadyToRun::is_manifest`]).
    pub fn assembly_ref(&self, module: Module) -> Option<(bool, u32)> {
        let Some(row) = module.0.checked_sub(self.assembly_refs) else {
            return (module.0 > 0).then_some((false, module.0));
        };
        if row == 0 {
            return (module.0 > 0).then_some((false, module.0));
        }
        let row = row - u32::from(self.counts_manifest());
        (row > 0).then_some((true, row))
    }

    /// Whether `module` is the manifest metadata itself.
    pub fn is_manifest(&self, module: Module) -> bool {
        self.counts_manifest() && module.0 == self.assembly_refs.saturating_add(1)
    }

    fn read_tables(&mut self) {
        let table = |this: &mut Self, read: fn(&mut Self) -> Result<()>| {
            if let Err(e) = read(this) {
                this.problems.push(e);
            }
        };
        table(self, Self::read_manifest);
        table(self, Self::read_components);
        table(self, Self::read_functions);
        table(self, Self::read_methods);
        table(self, Self::read_instances);
        table(self, Self::read_imports);
        self.add_resumption_stubs();
        self.methods.sort_by_key(|m| m.functions.start);
        table(self, Self::end_methods);
    }

    /// The bytes of the section of type `ty`, if it has one.
    pub(super) fn table(&self, ty: u32) -> Result<Option<&'d [u8]>> {
        self.header
            .section(ty)
            .filter(|s| s.size > 0)
            .map(|s| self.pe.bytes_at_rva(Rva(s.rva), s.size))
            .transpose()
    }

    fn read_manifest(&mut self) -> Result<()> {
        if let Some(data) = self.table(section::MANIFEST_METADATA)? {
            self.manifest = Some(Metadata::parse(data)?);
        }
        Ok(())
    }

    fn read_components(&mut self) -> Result<()> {
        let Some(data) = self.table(section::COMPONENT_ASSEMBLIES)? else {
            return Ok(());
        };
        for c in data.as_chunks::<16>().0 {
            let mut c = Cursor::new(c);
            let mut pair = || Ok((c.u32("component assembly")?, c.u32("component assembly")?));
            self.components.push(Component {
                cli_header: pair()?,
                sections: pair()?,
            });
        }
        Ok(())
    }

    fn read_functions(&mut self) -> Result<()> {
        let Some(data) = self.table(section::RUNTIME_FUNCTIONS)? else {
            return Ok(());
        };
        let word = |b: &[u8], n: usize| {
            let at = n * 4;
            u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
        };
        let (machine, _) = self.target();
        self.functions = if machine == Machine::AMD64 {
            let entries = data.as_chunks::<12>().0.iter();
            entries
                .map(|e| RuntimeFunction {
                    start: word(e, 0),
                    end: Some(word(e, 1)).filter(|&end| end > word(e, 0)),
                    unwind: word(e, 2),
                })
                .collect()
        } else {
            // (Of Thumb code, an address's low bit says that it is.)
            let thumb = u32::from(machine == Machine::ARMNT);
            let entries = data.as_chunks::<8>().0;
            turbonop_par::map(entries, 4096, |e| {
                let (start, unwind) = (word(e, 0) & !thumb, word(e, 1));
                let size = self.function_size(machine, unwind);
                RuntimeFunction {
                    start,
                    end: size.and_then(|n| start.checked_add(n)),
                    unwind,
                }
            })
        };
        // (One that would go on into the next doesn't.)
        for i in 1..self.functions.len() {
            let next = self.functions[i].start;
            let this = &mut self.functions[i - 1];
            this.end = this.end.filter(|&end| end <= next || next < this.start);
        }
        let sorted = self.functions.is_sorted_by_key(|f| f.start);
        if !sorted {
            return Err(self.wrong(section::RUNTIME_FUNCTIONS, "ReadyToRun functions' order"));
        }
        Ok(())
    }

    /// The size of the function whose unwind information is at `unwind`, as
    /// that says.
    fn function_size(&self, machine: Machine, unwind: u32) -> Option<u32> {
        /// The version whose x86 functions have funclets, and so unwind
        /// information: a function's size. (Before, there was only garbage
        /// collection information, which begins with it too.)
        const X86_FUNCLETS: u16 = 14;
        let (data, at) = section_of(&self.pe, unwind).ok()?;
        let data = &data[at..];
        let word = || Some(u32::from_le_bytes(*data.first_chunk()?));
        /// The bits of an `.xdata` record's first word that are the
        /// function's size, in instructions.
        const LENGTH: u32 = (1 << 18) - 1;
        match machine {
            Machine::ARM64 => Some((word()? & LENGTH) * 4),
            Machine::ARMNT => Some((word()? & LENGTH) * 2),
            Machine::I386 if self.header.major_version >= X86_FUNCLETS => word(),
            Machine::I386 => {
                // (Seven bits a byte, the highest first, each but the last
                // with its top bit set.)
                let mut size = 0u32;
                for &b in data.get(..5)? {
                    size = size.checked_mul(128)? | u32::from(b & 0x7F);
                    if b & 0x80 == 0 {
                        return Some(size);
                    }
                }
                None
            }
            _ => None,
        }
        .filter(|&n| n > 0)
    }

    /// An error of the section of type `ty`.
    fn wrong(&self, ty: u32, what: &'static str) -> Error {
        let at = self.header.section(ty).map_or(0, |s| u64::from(s.rva));
        Error::new(ErrorKind::Malformed, at, what)
    }

    /// The methods that aren't generic, each at its row in its assembly's
    /// table.
    fn read_methods(&mut self) -> Result<()> {
        if self.components.is_empty() {
            if let Some(s) = self.header.section(section::METHOD_ENTRY_POINTS) {
                self.read_method_table(Module(0), s.rva)?;
            }
            return Ok(());
        }
        for (module, component) in (self.first_component()..).zip(self.components.clone()) {
            let (rva, size) = component.sections;
            let sections = self.pe.bytes_at_rva(Rva(rva), size)?;
            let own = ReadyToRunHeader::parse_component(sections)?;
            if let Some(s) = own.section(section::METHOD_ENTRY_POINTS) {
                self.read_method_table(Module(module), s.rva)?;
            }
        }
        Ok(())
    }

    fn read_method_table(&mut self, module: Module, rva: u32) -> Result<()> {
        let (data, at) = section_of(&self.pe, rva)?;
        let array = SparseArray::at(data, at)?;
        let base = rva - at as u32;
        for row in 0..array.len() {
            let Some(at) = array.get(row)? else { continue };
            let token = Token::new(TableId::MethodDef, row + 1);
            let method = Method::of(module, token);
            self.add_method(NativeKind::Method, method, data, base, at)?;
        }
        Ok(())
    }

    /// Adds the method whose entry point `data`, at `base`, has at `at`.
    fn add_method(
        &mut self,
        kind: NativeKind,
        method: Method,
        data: &[u8],
        base: u32,
        at: usize,
    ) -> Result<()> {
        let (first, fixups) = entry_point(data, at)?;
        if first as usize >= self.functions.len() {
            return Err(Error::new(
                ErrorKind::Malformed,
                u64::from(base) + at as u64,
                "ReadyToRun method's function",
            ));
        }
        self.methods.push(NativeMethod {
            kind,
            method,
            functions: first..first + 1,
            cold: 0..0,
            fixups: fixups.map(|at| base + at as u32),
        });
        Ok(())
    }

    /// The instantiations of generic methods, and of generic types'.
    fn read_instances(&mut self) -> Result<()> {
        let Some(s) = self.header.section(section::INSTANCE_ENTRY_POINTS) else {
            return Ok(());
        };
        if s.size == 0 {
            return Ok(());
        }
        let (data, at) = section_of(&self.pe, s.rva)?;
        let base = s.rva - at as u32;
        let version = self.header.major_version;
        let mut entries = hash_entries(data, at)?;
        // (Each is one method's: read in order, no byte is read twice.)
        entries.sort_unstable();
        let mut read = 0;
        for entry in entries {
            if entry < read {
                return Err(self.wrong(section::INSTANCE_ENTRY_POINTS, "ReadyToRun instances"));
            }
            let mut c = Reader::at(data, entry, version)?;
            let method = c.method(Module(0))?;
            read = c.pos();
            self.add_method(NativeKind::Instance, method, data, base, read)?;
        }
        Ok(())
    }

    fn read_imports(&mut self) -> Result<()> {
        let Some(data) = self.table(section::IMPORT_SECTIONS)? else {
            return Ok(());
        };
        let (machine, _) = self.target();
        let pointer = match machine {
            Machine::I386 | Machine::ARMNT => 4,
            _ => 8,
        };
        for entry in data.as_chunks::<20>().0 {
            let mut c = Cursor::new(entry);
            let what = "ReadyToRun import section";
            let s = ImportSection {
                rva: c.u32(what)?,
                size: c.u32(what)?,
                flags: c.u16(what)?,
                ty: c.u8(what)?,
                cell_size: match c.u8(what)? {
                    0 => pointer,
                    n => n,
                },
                signatures: c.u32(what)?,
                auxiliary: c.u32(what)?,
            };
            self.imports.push(s);
        }
        Ok(())
    }

    /// Where the signature of cell `cell` of import section `section` is.
    fn signature_of(&self, section: u32, cell: u32) -> Option<u32> {
        let s = self.imports.get(section as usize)?;
        if s.signatures == 0 || cell >= s.cells() {
            return None;
        }
        let at = s.signatures.checked_add(cell.checked_mul(4)?)?;
        let bytes = self.pe.bytes_at_rva(Rva(at), 4).ok()?;
        Some(u32::from_le_bytes(*bytes.first_chunk()?))
    }

    /// The fixup whose signature is at `rva`, in a section with `flags`,
    /// and how many bytes it is.
    fn fixup_at(&self, rva: u32, flags: u16) -> Result<(Fixup, usize)> {
        /// Before each signature is a map of the references a call through
        /// the cell has live.
        const GC_REF_MAP: u16 = 8;
        let (data, mut at) = section_of(&self.pe, rva)?;
        let start = at;
        if flags & GC_REF_MAP != 0 {
            // (Its last byte is the first without its top bit.)
            let more = data[at..].iter().take_while(|&&b| b & 0x80 != 0);
            at = at.saturating_add(more.count() + 1);
        }
        let mut c = Reader::at(data, at, self.header.major_version)?;
        let fixup = c.fixup()?;
        Ok((fixup, c.pos() - start))
    }

    /// Every cell the runtime fills in, and with what, by address.
    pub fn cells(&self) -> Vec<Cell> {
        let most = self.pe.data().len() as u64;
        let mut seen: turbonop_hash::Map<u32, Option<(Fixup, u32)>> = turbonop_hash::Map::default();
        // (A damaged image's signatures can be each other's ends: no more
        // of them is read than all the image could have a few times over.)
        let mut left = most.saturating_mul(4);
        let mut cells = Vec::new();
        for (section, s) in (0u32..).zip(&self.imports) {
            // (Its cells are in the image, each with a signature.)
            let count = u64::from(s.cells()).min(most / 4);
            for cell in 0..u32::try_from(count).unwrap_or(u32::MAX) {
                let Some(signature) = self.signature_of(section, cell) else {
                    break;
                };
                let Some(rva) = cell
                    .checked_mul(u32::from(s.cell_size))
                    .and_then(|at| s.rva.checked_add(at))
                else {
                    break;
                };
                if cells.len() as u64 > most {
                    return cells;
                }
                let fixup = seen.entry(signature).or_insert_with(|| {
                    if left == 0 {
                        return None;
                    }
                    let (fixup, size) = self.fixup_at(signature, s.flags).ok()?;
                    left = left.saturating_sub(size as u64);
                    Some((fixup, u32::try_from(size).ok()?))
                });
                cells.push(Cell {
                    rva,
                    section,
                    signature,
                    signature_size: fixup.as_ref().map_or(0, |f| f.1),
                    fixup: fixup.as_ref().map(|f| f.0.clone()),
                });
            }
        }
        cells.sort_by_key(|c| c.rva);
        cells
    }

    /// The cells the runtime fills in before `method` first runs: each an
    /// import section, and a cell of it.
    ///
    /// # Errors
    ///
    /// If its list is damaged.
    pub fn fixups(&self, method: &NativeMethod) -> Result<Vec<(u32, u32)>> {
        let Some(rva) = method.fixups else {
            return Ok(Vec::new());
        };
        let (data, at) = section_of(&self.pe, rva)?;
        let mut list = Nibbles::at(data, at);
        let mut cells = Vec::new();
        let mut section = list.unsigned()?;
        loop {
            let mut cell = list.unsigned()?;
            loop {
                // (So a list ends in one that is damaged: its cells are of
                // the import sections, and go up.)
                let known = self.imports.get(section as usize);
                if known.is_none_or(|s| cell >= s.cells()) {
                    return Err(Error::new(
                        ErrorKind::Malformed,
                        u64::from(rva),
                        "ReadyToRun fixup's cell",
                    ));
                }
                cells.push((section, cell));
                let more = list.unsigned()?;
                if more == 0 {
                    break;
                }
                cell = cell.saturating_add(more);
            }
            let more = list.unsigned()?;
            if more == 0 {
                return Ok(cells);
            }
            section = section.saturating_add(more);
        }
    }

    /// The stubs that resume async methods: each a method's fixup names.
    fn add_resumption_stubs(&mut self) {
        /// The version that has them first.
        const FIRST: u16 = 16;
        const RESUMPTION_STUB: u8 = 0x38;
        if self.header.major_version < FIRST {
            return;
        }
        let stubs: turbonop_hash::Map<(u32, u32), u32> = self
            .cells()
            .iter()
            .filter_map(|c| {
                let fixup = c.fixup.as_ref()?;
                let &[Operand::Address(rva)] = fixup.operands.as_slice() else {
                    return None;
                };
                let s = self.imports.get(c.section as usize)?;
                let cell = (c.rva - s.rva) / u32::from(s.cell_size.max(1));
                (fixup.kind == RESUMPTION_STUB).then_some(((c.section, cell), rva))
            })
            .collect();
        if stubs.is_empty() {
            return;
        }
        let mut found = Vec::new();
        for m in &self.methods {
            for cell in self.fixups(m).unwrap_or_default() {
                let Some(rva) = stubs.get(&cell) else {
                    continue;
                };
                if let Ok(i) = self.functions.binary_search_by_key(rva, |f| f.start) {
                    let i = i as u32;
                    found.push(NativeMethod {
                        kind: NativeKind::ResumptionStub,
                        method: m.method.clone(),
                        functions: i..i + 1,
                        cold: 0..0,
                        fixups: None,
                    });
                }
            }
        }
        self.methods.append(&mut found);
        self.methods
            .dedup_by(|a, b| a.kind == b.kind && a.functions == b.functions);
    }

    /// Ends each method where the next one, or the cold code, starts, and
    /// gives it its cold code.
    fn end_methods(&mut self) -> Result<()> {
        let count = self.functions.len() as u32;
        let map: Vec<(u32, u32)> = match self.table(section::HOT_COLD_MAP)? {
            Some(data) => {
                let word = u32::from_le_bytes;
                let pairs = data.as_chunks::<8>().0.iter();
                pairs
                    .map(|&[a, b, c, d, e, f, g, h]| (word([a, b, c, d]), word([e, f, g, h])))
                    .collect()
            }
            None => Vec::new(),
        };
        let cold = map.first().map_or(count, |m| m.0.min(count));
        let starts: Vec<u32> = self.methods.iter().map(|m| m.functions.start).collect();
        for m in &mut self.methods {
            let start = m.functions.start;
            let next = starts.partition_point(|&s| s <= start);
            let end = starts.get(next).copied().unwrap_or(count);
            m.functions.end = end.min(cold).max(start + 1);
            // (Each pair is the first of a method's cold functions, and its
            // first of all.)
            let Ok(i) = map.binary_search_by_key(&start, |m| m.1) else {
                continue;
            };
            let end = map.get(i + 1).map_or(count, |m| m.0.min(count));
            m.cold = map[i].0.min(end)..end;
        }
        Ok(())
    }

    /// The functions of `method`: its body, its funclets, and its cold
    /// ones.
    pub fn functions_of(&self, method: &NativeMethod) -> impl Iterator<Item = &RuntimeFunction> {
        let of = |r: &Range<u32>| {
            self.functions
                .get(r.start as usize..r.end as usize)
                .unwrap_or_default()
        };
        of(&method.functions).iter().chain(of(&method.cold))
    }
}
