//! What link.exe calls, in its order: that order matters, as the back end's
//! arrays hold what its earlier calls left there (a reference it doesn't
//! fill reads as link.exe's does only if its memory was used as link.exe
//! uses it).

use std::ffi::{CStr, c_void};
use std::path::Path;

use turbonop_coff::raw::Relocation;
use turbonop_coff::section_characteristics::CNT_UNINITIALIZED_DATA;
use turbonop_coff::{ComdatSelection, Machine, StorageClass};

use super::com::{Com, Guid, HResult, Interface, Memory, Wide};
use super::ours::{Notify, link_data, linker};
use super::tables::{
    ICOFFAuxSym, ICOFFObj, ICOFFSymRO, IEnumExternalFilenames2, ILinkDataRO, IObjFile2,
    IObjHandler6, IObjHandler9, IObjHandler10, IObjectContrib, IPublicSym, IPublicSym2,
    IPublicSym3, IPublicSym5, OBJECT_HANDLER_CLASS,
};
use crate::{
    Auxiliary, Error, Events, Generated, Handle, IlObject, Lists, Public, PublicKind, Section,
    Symbol, Token,
};

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetLastError() -> u32;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
}

/// The DLL the back end writes PDBs with, found beside it: link.exe names
/// it plainly, as it's beside link.exe itself, in the toolset's directory;
/// the back end needs the full path (a bare name fails with `E_FAIL`).
const PDB_DLL: &str = "mspdbcore.dll";

/// The back end's one export that link.exe looks up.
const ENTRY_POINT: &CStr = c"DllGetObjHandler";

/// The size of the block whose address is an object's [`Token`]. link.exe's
/// token is its own object's address, which the back end only gives back;
/// a zeroed block of our own works as well (docs/turbonop-link-c2.md, "A
/// link, call by call"). Its size, a page, isn't known to matter: the
/// back end hasn't been seen to read the block.
const TOKEN_BLOCK_SIZE: usize = 4096;

/// What `IObjFileForFile2` is given as the kind of object (an enumeration of
/// `objint.idl`'s): link.exe gave 0 in every test, and what else it may be
/// isn't known.
const OBJECT_KIND: u32 = 0;

/// The back end, loaded and initialized for one link.
pub struct Backend {
    handler: Com<IObjHandler6>,
    /// What the back end says.
    notify: &'static Notify,
    /// The objects that are open. (The first is asked for the generated
    /// code.)
    objects: Vec<Com<IObjFile2>>,
}

// SAFETY: the back end's objects have no thread of their own: they are used
// by one at a time, the one that has the `Backend`.
unsafe impl Send for Backend {}

impl Backend {
    /// Loads the back end `c2` and initializes it, as link.exe does, with
    /// `switches`; what it says goes to `events`.
    pub fn load(c2: &Path, switches: &[&str], events: Events) -> Result<Backend, Error> {
        let not_loaded = |error: u32| Error::NotLoaded {
            path: c2.to_owned(),
            error,
        };
        // (Whole, as the library's loading below needs it.)
        let path = std::path::absolute(c2)
            .map_err(|e| not_loaded(e.raw_os_error().unwrap_or(0).cast_unsigned()))?;
        let create = entry_point(&path)?;
        let mut handler = std::ptr::null_mut();
        // SAFETY: as link.exe calls it; what it gives has the interface it
        // was asked for.
        let (result, handler) = unsafe {
            let result = create(&OBJECT_HANDLER_CLASS, &IObjHandler6::ID, &raw mut handler);
            (result, Com::<IObjHandler6>::new(handler))
        };
        let handler = handler.filter(|_| result >= 0).ok_or(Error::Failed {
            what: "DllGetObjHandler",
            result,
        })?;

        let (linker, notify) = linker(events);
        let mut switches = Switches::new(switches)?;
        let (count, pointers) = switches.arguments();
        // SAFETY: as many strings as `count` says.
        unsafe { handler.init_with(&linker, 0, count, pointers) }
            .map_err(|cause| said(cause, notify))?;
        handler
            .query::<IObjHandler9>()?
            .set_pdb_dll(&Wide::new(path.with_file_name(PDB_DLL)))?;
        Ok(Backend {
            handler,
            notify,
            objects: Vec::new(),
        })
    }

    /// Opens the `/GL` object of `size` bytes at `offset` in `path` (a
    /// library's member is opened in the library): its publics and
    /// directives. `machine_known`: whether the link knows its machine yet
    /// (link.exe doesn't for its first file).
    pub fn open(
        &mut self,
        path: &Path,
        offset: u32,
        size: u32,
        machine_known: bool,
    ) -> Result<IlObject, Error> {
        self.open_object(path, offset, size, machine_known)
            .map_err(|cause| Error::InObject {
                path: path.to_owned(),
                cause: Box::new(cause),
            })
    }

    fn open_object(
        &mut self,
        path: &Path,
        offset: u32,
        size: u32,
        machine_known: bool,
    ) -> Result<IlObject, Error> {
        let block = Box::leak(vec![0u8; TOKEN_BLOCK_SIZE].into_boxed_slice());
        let token = Token(block.as_ptr() as u64);
        let machine = if machine_known {
            Machine::AMD64
        } else {
            Machine::UNKNOWN
        };
        let (object, _) = self
            .handler
            .open_object(
                &Wide::new(path),
                machine.0,
                offset,
                size,
                token,
                OBJECT_KIND,
            )
            .map_err(|cause| said(cause, self.notify))?;
        read_external_names(&object);
        object.machine()?;
        let _ = object.close_cache(0);
        let directives = object.directives()?.take_text()?;
        let listed = object.publics(token)?;
        let _ = listed.reset();
        let mut publics = Vec::new();
        while let (Some(public), 1..) = listed.next(1)? {
            publics.push(public.read()?);
            public.release();
        }
        listed.release();
        let _ = object.close_cache(0);
        self.objects.push(object);
        Ok(IlObject {
            publics,
            directives,
            token,
        })
    }

    /// Generates code for the objects that are open, with the back end's
    /// `switches` and link.exe's three `lists`.
    pub fn generate(&mut self, switches: &[&str], lists: &Lists) -> Result<Generated, Error> {
        let handler = self.handler.query::<IObjHandler10>()?;
        let mut switches = Switches::new(switches)?;
        let (count, pointers) = switches.arguments();
        let list = |handles: &[Handle]| {
            link_data(handles.iter().flat_map(|h| h.0.to_le_bytes()).collect())
        };
        // SAFETY: as many strings as `count` says.
        let (code_order, address_taken, _, _) = unsafe {
            handler.generate_with(
                count,
                pointers,
                &list(&lists.roots),
                &list(&lists.imports),
                &list(&lists.dead),
            )
        }
        .map_err(|cause| said(cause, self.notify))?;
        let code_order = section_numbers(code_order)?;
        let address_taken = section_numbers(address_taken)?;
        let first = self.objects.first().ok_or(Error::NoObjects)?;
        let mut generated = first.query::<ICOFFObj>()?.read()?;
        generated.code_order = code_order;
        generated.address_taken = address_taken;
        Ok(generated)
    }
}

/// `cause`, with a note of what the back end said (as it said it).
fn said(cause: Error, notify: &Notify) -> Error {
    Error::Said {
        cause: Box::new(cause),
        messages: notify.messages(),
    }
}

/// `DllGetObjHandler`: gives an object of the class asked for, as the
/// interface asked for.
type EntryPoint = unsafe extern "system" fn(*const Guid, *const Guid, *mut *mut c_void) -> HResult;

/// Loads the DLL `path` (whole), and finds its entry point.
fn entry_point(path: &Path) -> Result<EntryPoint, Error> {
    /// What it needs is looked for beside it first.
    const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 8;
    let name = Wide::new(path);
    // SAFETY: a NUL-terminated path.
    let module = unsafe {
        LoadLibraryExW(
            name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_WITH_ALTERED_SEARCH_PATH,
        )
    };
    if module.is_null() {
        return Err(Error::NotLoaded {
            path: path.to_owned(),
            // SAFETY: it takes nothing.
            error: unsafe { GetLastError() },
        });
    }
    // SAFETY: a module, and a NUL-terminated name.
    let found = unsafe { GetProcAddress(module, ENTRY_POINT.as_ptr().cast()) };
    if found.is_null() {
        return Err(Error::NotTheBackEnd {
            path: path.to_owned(),
        });
    }
    // SAFETY: HRESULT DllGetObjHandler(REFCLSID, REFIID, void**).
    Ok(unsafe { std::mem::transmute::<*mut c_void, EntryPoint>(found) })
}

/// Switches, as `argv` has them.
struct Switches {
    /// What `pointers` point into.
    _strings: Vec<Wide>,
    /// Each string's first unit.
    pointers: Vec<*const u16>,
    /// How many there are (`argc`).
    count: i32,
}

impl Switches {
    /// `switches`, as the back end takes them.
    fn new(switches: &[&str]) -> Result<Switches, Error> {
        let strings: Vec<Wide> = switches.iter().map(Wide::new).collect();
        Ok(Switches {
            pointers: strings.iter().map(Wide::as_ptr).collect(),
            count: i32::try_from(strings.len())
                .map_err(|_| Error::TooLarge("too many switches for the back end"))?,
            _strings: strings,
        })
    }

    /// `argc` and `argv`.
    fn arguments(&mut self) -> (i32, Memory<*const u16>) {
        (self.count, Memory(self.pointers.as_mut_ptr()))
    }
}

/// Asks for the files an object needs (a precompiled header's), as link.exe
/// does: for the calls' own sake.
fn read_external_names(object: &Com<IObjFile2>) {
    /// The most names asked for: more than any object has, so that the
    /// asking ends even if the back end's list doesn't.
    const MOST_NAMES: usize = 1024;
    let Ok(names) = object.external_names() else {
        return;
    };
    if let Ok(list) = names.query::<IEnumExternalFilenames2>() {
        let again = list.add_reference();
        let _ = list.reset();
        for _ in 0..MOST_NAMES {
            if !matches!(list.next(1), Ok((_, _, 1..))) {
                break;
            }
        }
        list.release();
        again.release();
    }
    names.release();
}

/// The section numbers of one of `CodeGen6`'s outputs, let go: records of an
/// object's token and a section's number.
fn section_numbers(output: Option<Com<ILinkDataRO>>) -> Result<Vec<u32>, Error> {
    /// A record's size: a token, then a section's number (12 bytes,
    /// unaligned: observed, docs/turbonop-link-c2.md).
    const RECORD: usize = size_of::<Token>() + size_of::<u32>();
    let Some(output) = output else {
        return Ok(Vec::new());
    };
    let bytes = output.bytes();
    output.release();
    let bytes = bytes?;
    let (records, _) = bytes.as_chunks::<RECORD>();
    let number = |record: &[u8; RECORD]| {
        let [.., a, b, c, d] = *record;
        u32::from_le_bytes([a, b, c, d])
    };
    Ok(records.iter().map(number).collect())
}

impl Com<ILinkDataRO> {
    /// Its bytes.
    pub fn bytes(&self) -> Result<Vec<u8>, Error> {
        let (bytes, count) = self.data_pointer()?;
        let count = usize::try_from(count).unwrap_or(0);
        if count == 0 || bytes.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: the object's buffer, of `count` bytes; it has it until it's
        // let go.
        Ok(unsafe { std::slice::from_raw_parts(bytes, count) }.to_vec())
    }

    /// Its bytes up to a NUL.
    fn text(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = self.bytes()?;
        if let Some(end) = bytes.iter().position(|&b| b == 0) {
            bytes.truncate(end);
        }
        Ok(bytes)
    }

    /// The same, and lets it go.
    fn take_text(self) -> Result<Vec<u8>, Error> {
        let text = self.text();
        self.release();
        text
    }
}

impl Com<IPublicSym> {
    /// What it says of itself, asked as link.exe asks.
    fn read(&self) -> Result<Public, Error> {
        let kind = PublicKind::from(self.kind()?);
        let handle = self.handle()?;
        let (is_comdat, selection) = self.comdat()?;
        let name = self.name()?;
        let text = name.text()?;
        if kind != PublicKind::Static {
            self.ask_module();
        }
        let size = if kind == PublicKind::Definition {
            self.size()?
        } else {
            0
        };
        let references = match kind {
            PublicKind::Definition | PublicKind::Data | PublicKind::Static => self.references()?,
            _ => Vec::new(),
        };
        let default = if kind == PublicKind::WeakAlias {
            Some(self.default_name()?.take_text()?)
        } else {
            None
        };
        name.release();
        Ok(Public {
            name: text,
            kind,
            handle,
            comdat: (is_comdat != 0).then_some(ComdatSelection(selection)),
            references,
            size,
            default,
        })
    }

    /// Asks for the C++ module it's in, as link.exe does of each public: for
    /// the call's own sake.
    fn ask_module(&self) {
        let Ok(public) = self.query::<IPublicSym5>() else {
            return;
        };
        if let Ok((_, _, _, Some(name))) = public.module() {
            name.release();
        }
        public.release();
    }

    fn size(&self) -> Result<u32, Error> {
        let public = self.query::<IPublicSym3>()?;
        let size = public.size();
        public.release();
        size
    }

    /// What it refers to.
    fn references(&self) -> Result<Vec<Handle>, Error> {
        let public = self.query::<IPublicSym2>()?;
        let references = public.reference_count().and_then(|count| {
            if count == 0 {
                return Ok(Vec::new());
            }
            // (The caller's buffer, through a pointer to it, as link.exe
            // gives its own.)
            let mut references = vec![Handle::NONE; count as usize];
            let mut list = references.as_mut_ptr();
            // SAFETY: room for `count` of them.
            unsafe { public.references_into(Memory(&raw mut list)) }?;
            Ok(references)
        });
        public.release();
        references
    }
}

impl Com<ICOFFObj> {
    /// The generated code (but its two orders).
    fn read(&self) -> Result<Generated, Error> {
        let sections = (1..=self.section_count()?)
            .map(|number| self.section(number)?.read())
            .collect::<Result<_, _>>()?;
        let mut object = Generated::new(sections);
        let symbols = self.symbols()?;
        let count = symbols.count()?;
        let mut index = 0;
        while index < count {
            let symbol = symbols.symbol(index)?;
            let (name, read) = symbol.read(&object.sections)?;
            object.add_symbol(&name, read);
            let records = 1 + u32::from(read.auxiliary_count);
            let Some(next) = next_symbol(index, records, symbols.after(&symbol).ok())? else {
                break;
            };
            index = next;
        }
        Ok(object)
    }
}

/// The index of the symbol after the one at `index`, whose `records` (it
/// and its auxiliary ones) come one after another, as they are written: the
/// relocations name symbols by these numbers. `after`, the back end's
/// answer, must agree if it is later. `None` past the last index there can
/// be.
fn next_symbol(index: u32, records: u32, after: Option<u32>) -> Result<Option<u32>, Error> {
    let following = index.checked_add(records);
    match after {
        Some(after) if after > index && Some(after) != following => Err(Error::Unexpected(
            format!("symbol {after} follows symbol {index}"),
        )),
        _ => Ok(following),
    }
}

impl Com<IObjectContrib> {
    fn read(&self) -> Result<Section, Error> {
        let size = self.size()?;
        let characteristics = self.characteristics()?;
        let relocation_count = self.relocation_count()?;
        let name = self.name()?.text()?;
        let contents = if size > 0 && characteristics & CNT_UNINITIALIZED_DATA == 0 {
            let mut contents = vec![0u8; size as usize];
            // SAFETY: a buffer of `size` bytes.
            let written = unsafe { self.contents_into(Memory(contents.as_mut_ptr()), size) }?;
            if written != size {
                return Err(Error::Unexpected(format!(
                    "{written} bytes of a section of {size}"
                )));
            }
            contents
        } else {
            Vec::new()
        };
        let relocations = if relocation_count > 0 {
            self.relocations()?.bytes()?
        } else {
            Vec::new()
        };
        if relocations.len() != relocation_count as usize * size_of::<Relocation>() {
            return Err(Error::Unexpected(format!(
                "{} bytes of {relocation_count} relocations",
                relocations.len()
            )));
        }
        Ok(Section {
            name,
            characteristics,
            size,
            contents,
            relocations,
        })
    }
}

impl Com<ICOFFSymRO> {
    /// Its name, and what it is, in an object of `sections`.
    fn read(&self, sections: &[Section]) -> Result<(Vec<u8>, Symbol), Error> {
        let auxiliary_count = self.auxiliary_count()?;
        let class = StorageClass(self.storage_class()?);
        let section = self.section()?;
        let kind = self.kind()?;
        let value = self.value()?;
        let name = self.name()?.text()?;
        let file = self.file().unwrap_or(Token::NONE);
        let mut symbol = Symbol {
            value,
            section,
            kind,
            class,
            file,
            auxiliary_count,
            auxiliary: Auxiliary::Blank,
        };
        if auxiliary_count > 0 {
            let records = self.auxiliaries()?;
            for i in 0..auxiliary_count {
                let (Some(record), 1..) = records.next(1)? else {
                    return Err(Error::Unexpected("an auxiliary record is missing".into()));
                };
                if i > 0 {
                    continue;
                }
                let its_section = usize::try_from(section)
                    .ok()
                    .and_then(|number| sections.get(number.checked_sub(1)?));
                let defines = class == StorageClass::STATIC
                    && value == 0
                    && its_section.is_some_and(|section| section.name == name);
                if defines {
                    symbol.auxiliary = record.read_section()?;
                } else if class == StorageClass::WEAK_EXTERNAL {
                    symbol.auxiliary = Auxiliary::Weak {
                        default: record.tag()?,
                        search: record.total_size()?,
                    };
                }
            }
        }
        Ok((name, symbol))
    }
}

impl Com<ICOFFAuxSym> {
    /// A section's definition.
    fn read_section(&self) -> Result<Auxiliary, Error> {
        // (Their low halves, as the record has them.)
        let half = |n: u32| (n & 0xFFFF) as u16;
        Ok(Auxiliary::Section {
            length: self.length()?,
            relocations: half(self.relocation_count()?),
            lines: half(self.line_count()?),
            checksum: self.checksum()?,
            number: self.section()?.cast_unsigned(),
            selection: ComdatSelection(self.selection()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The symbol after one is past its auxiliary records, if the back end
    /// agrees or doesn't say; and none is after the last index there can be
    /// (that was a panic).
    #[test]
    fn the_next_symbol_is_past_the_records() {
        assert_eq!(next_symbol(4, 2, None), Ok(Some(6)));
        assert_eq!(next_symbol(4, 2, Some(6)), Ok(Some(6)));
        assert_eq!(next_symbol(4, 2, Some(0)), Ok(Some(6)));
        assert!(next_symbol(4, 2, Some(5)).is_err());
        assert_eq!(next_symbol(u32::MAX - 1, 256, None), Ok(None));
        assert_eq!(next_symbol(u32::MAX - 1, 256, Some(3)), Ok(None));
        assert!(next_symbol(u32::MAX - 1, 256, Some(u32::MAX)).is_err());
    }
}
