//! A datum of a program: its bytes (as loaded), its section, its value read
//! as its type (from the debug information), and the slots its image's
//! base relocations say hold addresses, each named by what it points into.
//!
//! (Pointer slots are the image's: PE's base relocations, ELF's dynamic
//! and packed relocations, Mach-O's fixups. What the file holds in one may
//! not be the address: an ELF relocation's addend is in the relocation,
//! and a Mach-O chained fixup is packed. A WebAssembly module has none:
//! its pointers to data are addresses already, and those to functions are
//! places in its table.)

mod at;

pub use at::{DEFAULT_MOST_UNNAMED, Referrers, address_of};

use turbonop_debuginfo::TypeRef;
use turbonop_debuginfo::value::{self, Limits, Value, ValueKind};
use turbonop_image::ImageView;
use turbonop_program_model::symbols::{Symbol, SymbolKind};
use turbonop_program_model::text::{self, Text};

use crate::Program;

/// Names addresses: the symbol each is in, and how far into it
/// (`name+0x10`).
#[derive(Clone, Debug, Default)]
pub struct AddressNames {
    /// What a pointer's value is less its address in the image (see
    /// `turbonop_image::AnyImage::pointer_base`): the names are of
    /// pointers' values.
    base: u64,
    /// (rva, size, name), by address.
    symbols: Vec<(u64, u64, String)>,
    /// The functions among them whose pointers' low bit is set, if any are
    /// (32-bit ARM's T32 code): their addresses.
    t32: Vec<u64>,
}

impl AddressNames {
    /// Names by `symbols` (relative to `base`).
    pub fn new(base: u64, symbols: &[Symbol]) -> Self {
        let mut list: Vec<(u64, u64, String)> = symbols
            .iter()
            .filter(|s| !s.folded)
            .map(|s| (s.addr, s.size.vm.max(s.size.file), s.name.clone()))
            .collect();
        list.sort_by_key(|s| s.0);
        Self {
            base,
            symbols: list,
            t32: Vec::new(),
        }
    }

    /// In `image`: 32-bit ARM's pointers to functions of T32 code have their
    /// low bit set, and are to the functions.
    #[must_use]
    pub fn of_image(mut self, image: &turbonop_image::AnyImage<'_>) -> Self {
        if image.arch() == turbonop_core::Arch::Arm {
            let t32 = turbonop_image::ThumbCode::of(image);
            let sections = image.sections();
            let code = |at: u64| {
                sections.iter().any(|s| {
                    s.flags.contains(turbonop_image::SectionFlags::EXECUTE)
                        && at.checked_sub(s.address).is_some_and(|o| o < s.vm_size)
                })
            };
            let starts = self.symbols.iter().map(|s| s.0);
            self.t32 = starts.filter(|&at| t32.at(at) && code(at)).collect();
        }
        self
    }

    /// The symbol a pointer's value `va` (a virtual address) is in, and
    /// the offset into it.
    pub fn name(&self, va: u64) -> Option<String> {
        // (Below the base: past every symbol, as it wraps.)
        let rva = va.wrapping_sub(self.base);
        let i = self
            .symbols
            .partition_point(|s| s.0 <= rva)
            .checked_sub(1)?;
        let (at, size, name) = &self.symbols[i];
        let off = rva - at;
        if off == 0 || off == 1 && self.t32.binary_search(at).is_ok() {
            Some(name.clone())
        } else if off < (*size).max(1) {
            Some(format!("{name}+{off:#x}"))
        } else {
            None
        }
    }
}

/// A slot holding an address (by the base relocations; or, in an image with
/// none, by what it holds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pointer {
    /// From the start of the datum.
    pub offset: u64,
    /// Its width in bytes.
    pub size: u64,
    /// The address it holds (0: an import's, which the loader finds).
    pub target: u64,
    /// What that address is in, or the import it is the address of.
    pub name: Option<String>,
    /// The text there, if nothing names it.
    pub text: Option<String>,
    /// Whether nothing says it is an address: what it holds is one in the
    /// image.
    pub likely: bool,
}

/// Gives the pointers in `value` what they hold once loaded: what the
/// loader writes in each slot of `pointers` (by offset), and the function
/// a WebAssembly module's function pointer calls (`functions`: the
/// function at each place of its table, by place), its address less
/// `base`.
fn resolve(value: &mut Value, pointers: &[Pointer], functions: &[(u64, u64)], base: u64) {
    let mut stack = vec![value];
    while let Some(v) = stack.pop() {
        let slot = pointers
            .binary_search_by_key(&v.offset, |p| p.offset)
            .ok()
            .map(|i| &pointers[i]);
        let is_pointer = matches!(
            v.kind,
            ValueKind::Pointer | ValueKind::VfPtr | ValueKind::VbPtr
        );
        if is_pointer && let Some(p) = slot.filter(|p| p.size == v.size) {
            if p.target != 0 {
                v.text = format!("{:#x}", p.target);
                v.pointer = Some(p.target);
            } else if let Some(name) = &p.name {
                v.text = format!("(imported) {name}");
                v.pointer = None;
            }
        } else if v.to_code
            && let Some(place) = v.pointer
            && let Ok(i) = functions.binary_search_by_key(&place, |f| f.0)
        {
            v.pointer = Some(base.wrapping_add(functions[i].1));
        }
        stack.extend(&mut v.children);
    }
}

/// A datum, read.
#[derive(Clone, Debug)]
pub struct Datum {
    /// Its symbol's name.
    pub name: String,
    /// Its symbol's kind (`None`: it has no symbol).
    pub kind: Option<SymbolKind>,
    /// Its address, in the image's convention (an RVA for PE).
    pub rva: u64,
    /// Its virtual address (at the image's preferred base).
    pub address: u64,
    /// The section it is in.
    pub section: String,
    /// Its size (in memory, or in the file if more).
    pub size: u64,
    /// Its bytes in the file (the rest are zeros when loaded).
    pub file_size: u64,
    /// The bytes read (up to the maximum asked for).
    pub bytes: Vec<u8>,
    /// Its value as its type, if the debug information gives one.
    pub value: Option<Value>,
    /// The slots in it the loader writes addresses into; in an image with no
    /// such slots, those that hold an address in it.
    pub pointers: Vec<Pointer>,
    /// If it has no type, the text found in its bytes.
    pub text: Vec<Text>,
    /// If it was asked for by an address, how far into it that is.
    pub into: Option<u64>,
}

/// What is to be read.
#[derive(Clone, Debug)]
struct Target {
    name: String,
    kind: Option<SymbolKind>,
    rva: u64,
    /// Its size, and how much of that is in the file.
    size: u64,
    file_size: u64,
}

/// Whether a symbol of this kind is code.
pub fn is_code(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Function
            | SymbolKind::PrimaryBlock
            | SymbolKind::SeparatedBlock
            | SymbolKind::Thunk
            | SymbolKind::NativeCode
            | SymbolKind::IlCode
    )
}

impl Program<'_> {
    /// The imports whose addresses the loader writes in the image, by the
    /// address of the slot each fills: demangled, with their library if
    /// the format says.
    pub fn import_names(&self) -> Vec<(u64, String)> {
        let prefix = self.image.symbol_prefix();
        let mut demangler = turbonop_demangle::Demangler::new();
        let mut out: Vec<(u64, String)> = self
            .image
            .import_slots()
            .into_iter()
            .map(|s| {
                let name = match s.imported {
                    turbonop_image::Imported::Name(n) => demangler.source_name(
                        &String::from_utf8_lossy(n),
                        turbonop_demangle::msvc::flags::NO_PTR64,
                        prefix,
                    ),
                    _ => s.qualified_name(),
                };
                (s.address, name)
            })
            .collect();
        out.sort_by_key(|i| i.0);
        out
    }

    /// Names for this program's addresses.
    ///
    /// # Errors
    ///
    /// If the debug information is damaged.
    pub fn address_names(&self) -> Result<AddressNames, crate::Error> {
        Ok(AddressNames::new(self.image.pointer_base(), self.symbols()?).of_image(&self.image))
    }

    /// The datum named `name` (see [`turbonop_program_model::lookup`]), its first
    /// `max` bytes read, and of its value the first `elements` of each
    /// array and the usual limits' ([`Limits`]); or, without `elements`,
    /// all of it.
    ///
    /// # Errors
    ///
    /// If there is no such datum (or the name is code's), or the debug
    /// information is damaged.
    pub fn datum(
        &self,
        name: &str,
        max: u64,
        elements: Option<usize>,
    ) -> Result<Datum, crate::Error> {
        let syms = self.symbols()?;
        let candidates: Vec<&Symbol> = syms
            .iter()
            .filter(|s| !is_code(s.kind) && !s.folded && s.size.vm.max(s.size.file) > 0)
            .collect();
        // (Several of one name, a `static` of each of several files or one in
        // each of a static library's objects, are none of them it.)
        let mut named = candidates.iter().filter(|s| s.name == name);
        let target = match (named.next(), named.next()) {
            (Some(s), None) => *s,
            _ => {
                if syms.iter().any(|s| s.name == name && is_code(s.kind)) {
                    return Err(crate::Error::IsCode {
                        path: self.path.to_path_buf(),
                        name: name.to_string(),
                    });
                }
                let mut alone = turbonop_program_model::lookup::Lookup::new(name);
                alone.offer_all(
                    &candidates,
                    |s| (s.addr, s.name.as_str()),
                    |i| candidates[i],
                );
                let base = self.image.image_base();
                let found = alone.take().map_err(|e| e.told_apart(base));
                found.map_err(|e| crate::Error::NoDatum {
                    path: self.path.to_path_buf(),
                    why: if self.debug.is_none() && e.candidates.is_empty() {
                        format!(
                            "{} (it has no debug information: only what its own symbols name can be asked for)",
                            e.describe("datum")
                        )
                    } else {
                        e.describe("datum")
                    },
                })?
            }
        };
        self.read(&Target::of(target), max, elements)
    }

    /// Reads `target`: see [`Program::datum`].
    fn read(
        &self,
        target: &Target,
        max: u64,
        elements: Option<usize>,
    ) -> Result<Datum, crate::Error> {
        let syms = self.symbols()?;
        let (rva, size) = (target.rva, target.size);
        let read = size.min(max);
        // Its bytes: those in the file, then zeros (as loaded).
        let in_file = target.file_size.min(read);
        let mut bytes = if in_file > 0 {
            self.image
                .bytes_at(rva, in_file)
                .map(<[u8]>::to_vec)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        // (`max` bounds it: the caller's choice of how much to hold.)
        bytes.resize(usize::try_from(read).unwrap_or(usize::MAX), 0);
        let base = self.image.pointer_base();
        let section = self
            .model()?
            .sections
            .iter()
            .find(|s| rva >= s.addr && rva - s.addr < s.size.vm.max(s.size.file))
            .map(|s| s.name.clone())
            .unwrap_or_default();
        // Its type: the debug information's variable at its address.
        let debug_syms = self
            .debug
            .symbols()
            .map_err(crate::Error::format(self.debug_path))?;
        let ti = debug_syms
            .iter()
            .filter(|d| d.addr == rva && d.type_index != 0)
            .min_by_key(|d| {
                (
                    d.name != target.name,
                    d.kind != turbonop_debuginfo::SymbolKind::Data,
                )
            })
            .map(|d| TypeRef(d.type_index))
            // (A .NET method's has no form a value could be read by.)
            .filter(|_| !(target.is_code() && self.debug.clr().is_some()));
        // The slots the loader writes addresses into.
        let names = AddressNames::new(base, syms).of_image(&self.image);
        let imports = self.import_names();
        let mut pointers = Vec::new();
        let slots = self.image.pointer_slots();
        let big = self.image.endian() == turbonop_core::Endian::Big;
        let first = slots.partition_point(|p| p.address < rva);
        for slot in &slots[first..] {
            let (at, w) = (slot.address, u64::from(slot.width));
            if at.saturating_add(w) > rva + read {
                break;
            }
            let off = at - rva;
            // The address it holds: the image's say (a relocation's
            // addend), else its bytes. (Within `bytes`, whose length is a
            // usize: these fit.)
            let (from, to) = (
                usize::try_from(off).unwrap_or(0),
                usize::try_from(off + w).unwrap_or(0),
            );
            let fold = |v: u64, x: &u8| (v << 8) | u64::from(*x);
            let held = match big {
                true => bytes[from..to].iter().fold(0u64, fold),
                false => bytes[from..to].iter().rev().fold(0u64, fold),
            };
            let import = imports.binary_search_by_key(&at, |i| i.0).ok();
            let (target, name) = match (slot.target, import) {
                (Some(t), _) => {
                    let v = base.wrapping_add(t);
                    (v, names.name(v))
                }
                (None, Some(i)) => (0, Some(imports[i].1.clone())),
                (None, None) => (held, None),
            };
            let text = match name {
                None if target != 0 => self.pointed_text(target),
                _ => None,
            };
            pointers.push(Pointer {
                offset: off,
                size: w,
                target,
                name,
                text,
                likely: false,
            });
        }
        if self.image.holds_pointers_in_place(&slots) && !target.is_code() {
            let likely = self.likely_pointers(rva, &bytes, &names)?;
            // (The slots are in order.)
            let said: Vec<u64> = pointers.iter().map(|p| p.offset).collect();
            let rest = likely.into_iter();
            pointers.extend(rest.filter(|p| said.binary_search(&p.offset).is_err()));
        }
        pointers.sort_by_key(|p| p.offset);
        let value = ti.map(|ty| {
            let limits = match elements {
                Some(elements) => Limits {
                    elements,
                    ..Limits::default()
                },
                None => Limits::whole(bytes.len()),
            };
            let mut v = value::read(&self.debug, ty, &bytes, limits);
            resolve(&mut v, &pointers, &self.image.function_table(), base);
            v
        });
        Ok(Datum {
            name: target.name.clone(),
            kind: target.kind,
            rva,
            address: self.image.shown_address(rva),
            section,
            size,
            file_size: target.file_size,
            text: match value {
                None if !target.is_code() => text::all(&bytes),
                _ => Vec::new(),
            },
            bytes,
            value,
            pointers,
            into: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use turbonop_program_model::Size;

    fn sym(addr: u64, size: u64, name: &str, folded: bool) -> Symbol {
        Symbol {
            addr,
            size: Size {
                file: size,
                vm: size,
            },
            kind: SymbolKind::Data,
            folded,
            name: name.into(),
            compiland: None,
            file_static: false,
        }
    }

    #[test]
    fn addresses_by_the_symbol_they_are_in() {
        let names = AddressNames::new(
            0x1_4000_0000,
            &[
                sym(0x2000, 0x10, "table", false),
                sym(0x1000, 8, "first", false),
                sym(0x1000, 8, "folded", true),
                sym(0x3000, 0, "empty", false),
            ],
        );
        assert_eq!(names.name(0x1_4000_1000).as_deref(), Some("first"));
        assert_eq!(names.name(0x1_4000_2008).as_deref(), Some("table+0x8"));
        // Past a symbol's end, before the next: nothing.
        assert_eq!(names.name(0x1_4000_2010), None);
        // A symbol of no size still names its own address.
        assert_eq!(names.name(0x1_4000_3000).as_deref(), Some("empty"));
        // Before the image, or before its first symbol.
        assert_eq!(names.name(0x1000), None);
        assert_eq!(names.name(0x1_4000_0010), None);
    }
}
