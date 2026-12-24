//! A program's data by its address, whether or not anything names it: in a
//! stripped image, its bytes, the text and the addresses recognized in
//! them, and what refers to it.

use std::sync::Arc;

use turbonop_image::{FileType, Format, ImageView as _, WASM_MEMORY};
use turbonop_program_model::symbols::Symbol;
use turbonop_program_model::text::{self, Text};
use turbonop_references::xref::{self, Edge, Unnamed, Xref};

use super::{AddressNames, Datum, Pointer, Target, is_code};
use crate::{Error, Program, cache};

/// How much of what nothing names is read, unless asked otherwise.
pub const DEFAULT_MOST_UNNAMED: u64 = 256;

/// The longest text looked for at an address, or at what a pointer holds.
const LONGEST_TEXT: u64 = 1 << 16;

/// An address asked for as text: hexadecimal, after `0x`, or beginning
/// with a digit (as no name does).
pub fn address_of(name: &str) -> Option<u64> {
    let first = name.bytes().next()?;
    first
        .is_ascii_digit()
        .then(|| crate::addresses::hexadecimal(name))?
}

/// A program's references, and those of its nodes that refer to something,
/// each with how.
pub type Referrers = (Arc<Xref>, Vec<(u32, Edge)>);

impl Program<'_> {
    /// Where `address` is in the image, as its symbols have addresses:
    /// relative to its start; or, if nothing is there, as its tools show
    /// it (a PE image's, at its preferred base). In a WebAssembly module, a
    /// place in its linear memory; or, if none of its data is there, in its
    /// code section.
    ///
    /// # Errors
    ///
    /// If its debug information is damaged.
    pub fn place(&self, address: u64) -> Result<Option<u64>, Error> {
        let sections = &self.model()?.sections;
        let memory = (self.image.format() == Format::Wasm)
            .then(|| WASM_MEMORY.checked_add(address))
            .flatten();
        let based = address.checked_sub(self.image.image_base());
        Ok([memory, Some(address), based]
            .into_iter()
            .flatten()
            .find(|&a| {
                sections
                    .iter()
                    .any(|s| a >= s.addr && a - s.addr < s.size.vm.max(s.size.file))
            }))
    }

    /// The symbol `rva` is in, the smallest if several are around it.
    ///
    /// # Errors
    ///
    /// If its debug information is damaged.
    pub fn symbol_around(&self, rva: u64) -> Result<Option<&Symbol>, Error> {
        let extent = |s: &Symbol| s.size.vm.max(s.size.file);
        let around = |s: &&Symbol| !s.folded && rva >= s.addr && rva - s.addr < extent(s);
        Ok(self
            .symbols()?
            .iter()
            .filter(around)
            .min_by_key(|s| extent(s)))
    }

    /// The function `address` is in: relative to the image's start; or, if
    /// none is there, as its tools show it.
    ///
    /// # Errors
    ///
    /// If its debug information is damaged.
    pub fn function_at(&self, address: u64) -> Result<Option<&Symbol>, Error> {
        let sections = &self.model()?.sections;
        let based = address.checked_sub(self.image.image_base());
        for at in [Some(address), based].into_iter().flatten() {
            let code = sections
                .iter()
                .any(|s| s.code() && at >= s.addr && at - s.addr < s.size.vm.max(s.size.file));
            if code && let Some(s) = self.symbol_around(at)? {
                return Ok(Some(s));
            }
        }
        Ok(None)
    }

    /// The datum at `address` (see [`Program::place`]): the one its symbols
    /// have around it, whole; or, where nothing names one, what is there, to
    /// the end of the text it begins, or to the next thing that has a name.
    /// `max`: the most bytes of it to read, if not the usual
    /// (`named`'s, of what has a name, [`DEFAULT_MOST_UNNAMED`] of what has
    /// none). `elements`: as [`Program::datum`]'s.
    ///
    /// # Errors
    ///
    /// If no section of the image has the address, or its debug information
    /// is damaged.
    pub fn datum_at(
        &self,
        address: u64,
        max: Option<u64>,
        named: u64,
        elements: Option<usize>,
    ) -> Result<Datum, Error> {
        let rva = self.place(address)?.ok_or_else(|| Error::NoDatum {
            path: self.path.to_path_buf(),
            why: format!("no section of it is at {address:#x}"),
        })?;
        if let Some(s) = self.symbol_around(rva)? {
            let (into, max) = (rva - s.addr, max.unwrap_or(named));
            let whole = Target::of(s);
            let target = if into < max {
                whole
            } else {
                // (Farther into it than is read: from there.)
                Target {
                    name: format!("{}+{into:#x}", s.name),
                    rva,
                    size: whole.size - into,
                    file_size: whole.file_size.saturating_sub(into),
                    ..whole
                }
            };
            let start = target.rva;
            let mut datum = self.read(&target, max, elements)?;
            datum.into = Some(rva - start);
            return Ok(datum);
        }
        let target = self.unnamed(rva)?;
        let mut datum = self.read(&target, max.unwrap_or(DEFAULT_MOST_UNNAMED), elements)?;
        datum.into = Some(0);
        Ok(datum)
    }

    /// What is at `rva`, which no symbol is around.
    fn unnamed(&self, rva: u64) -> Result<Target, Error> {
        let model = self.model()?;
        let extent = |s: &turbonop_program_model::Section| s.size.vm.max(s.size.file);
        let section = model
            .sections
            .iter()
            .find(|s| rva >= s.addr && rva - s.addr < extent(s));
        let (name, end, file_end) = match section {
            Some(s) => (
                s.name.as_str(),
                s.addr.saturating_add(extent(s)),
                s.addr.saturating_add(contents(s)),
            ),
            None => ("", rva, rva),
        };
        let symbols = self.symbols()?;
        let next = symbols[symbols.partition_point(|s| s.addr <= rva)..]
            .iter()
            .find(|s| !s.folded)
            .map_or(end, |s| s.addr.min(end));
        let mut size = next - rva;
        let mut file_size = file_end.saturating_sub(rva).min(size);
        if let Some(text) = self.text_at(rva, size) {
            size = text.size as u64;
            file_size = size;
        }
        Ok(Target {
            name: format!(
                "[unnamed data in {name} at {:#x}]",
                self.image.shown_address(rva)
            ),
            kind: None,
            rva,
            size,
            file_size,
        })
    }

    /// The text at `rva`, if some begins there, and ends within `most`.
    fn text_at(&self, rva: u64, most: u64) -> Option<Text> {
        let sections = &self.model().ok()?.sections;
        let s = sections
            .iter()
            .find(|s| rva >= s.addr && rva - s.addr < contents(s))?;
        let there = contents(s) - (rva - s.addr);
        let most = most.min(there).min(LONGEST_TEXT);
        let bytes = self.image.bytes_at(rva, most)?;
        text::first(bytes).filter(|t| t.terminated)
    }

    /// The text a pointer's value `target` is the address of.
    pub(super) fn pointed_text(&self, target: u64) -> Option<String> {
        let rva = target.wrapping_sub(self.image.pointer_base());
        self.text_at(rva, LONGEST_TEXT).map(|t| t.text)
    }

    /// The words of `bytes`, at `rva`, that are addresses in the image, if
    /// nothing in it says which are (a static executable; a PE image linked
    /// `/FIXED`; a WebAssembly module, whose words must be the address of
    /// something with a name, or of text: any small number is an address in
    /// one).
    pub(super) fn likely_pointers(
        &self,
        rva: u64,
        bytes: &[u8],
        names: &AddressNames,
    ) -> Result<Vec<Pointer>, Error> {
        let width = u64::from(self.image.arch().pointer_size().unwrap_or(8));
        let wasm = self.image.format() == Format::Wasm;
        // (Nor does a .NET assembly's data hold any: its IL names it by
        // tokens, and the runtime decides where it is.)
        if self.debug.clr().is_some()
            || self.debug.bytecode().is_some()
            || self.debug.bitcode().is_some()
            || self.image.kind() != FileType::Linked
            || !matches!(width, 4 | 8)
        {
            return Ok(Vec::new());
        }
        let size: usize = if width == 4 { 4 } else { 8 };
        let base = self.image.pointer_base();
        let big = self.image.endian() == turbonop_core::Endian::Big;
        let sections = &self.model()?.sections;
        let skipped = rva.wrapping_neg() % width;
        let words = usize::try_from(skipped)
            .ok()
            .and_then(|s| bytes.get(s..))
            .unwrap_or_default()
            .chunks_exact(size);
        let mut out = Vec::new();
        for (i, word) in words.enumerate() {
            let fold = |v: u64, x: &u8| v << 8 | u64::from(*x);
            let value = if big {
                word.iter().fold(0, fold)
            } else {
                word.iter().rev().fold(0, fold)
            };
            let to = value.wrapping_sub(base);
            let inside = value != 0
                && sections
                    .iter()
                    .any(|s| to >= s.addr && to - s.addr < s.size.vm);
            if !inside {
                continue;
            }
            let name = names.name(value);
            let text = match name {
                Some(_) => None,
                None => self.pointed_text(value),
            };
            if wasm && name.is_none() && text.is_none() {
                continue;
            }
            out.push(Pointer {
                offset: skipped + i as u64 * width,
                size: width,
                target: value,
                name,
                text,
                likely: true,
            });
        }
        Ok(out)
    }

    /// What refers to the datum `d` (of one nothing names, to its first word,
    /// or its text): nodes of the graph given with them, each once, and how.
    ///
    /// # Errors
    ///
    /// If the debug information is damaged, or the image's format has no
    /// such graph.
    pub fn references_to(&self, d: &Datum) -> Result<Referrers, Error> {
        /// The longest word.
        const WORD: u64 = 8;
        if d.kind.is_some() {
            let x = self.references()?;
            let from = x.graph.node_at(d.rva).map(|n| x.graph.referrers(n));
            return Ok((Arc::clone(x), from.unwrap_or_default().to_vec()));
        }
        // (The graph of what has names, and what holds pointers, doesn't
        // tell what refers to one address of the rest from what refers to
        // another's. This one answers of them all, so it is kept.)
        let (model, symbols) = (self.model()?, self.symbols()?);
        let build = || {
            xref::build(&self.image, &self.debug, model, symbols, Unnamed::All)
                .map_err(|why| self.no_references(why))
        };
        let what = "references to every address";
        let x = cache::remember(&self.files(), self.slice, what, build)?;
        let text = d.text.first().filter(|t| t.offset == 0);
        let size = text.map_or(WORD, |t| t.size as u64).min(d.size).max(1);
        let nodes = x.graph.nodes();
        // (A node begins at each address something refers to.)
        let first = nodes.partition_point(|n| n.start < d.rva);
        let end = d.rva.saturating_add(size);
        let last = first + nodes[first..].partition_point(|n| n.start < end);
        let index = |i: usize| u32::try_from(i).unwrap_or(u32::MAX);
        let its = index(first)..index(last);
        let mut from: Vec<(u32, Edge)> = its
            .clone()
            .flat_map(|n| x.graph.referrers(n))
            .copied()
            .filter(|(n, _)| !its.contains(n))
            .collect();
        from.sort_unstable();
        from.dedup_by_key(|f| f.0);
        Ok((x, from))
    }
}

/// How much of a section's contents is in the file. (A PE section's bytes
/// there are padded past them.)
fn contents(s: &turbonop_program_model::Section) -> u64 {
    match s.size.vm {
        0 => s.size.file,
        vm => s.size.file.min(vm),
    }
}

impl Target {
    /// `symbol`'s.
    pub(super) fn of(symbol: &Symbol) -> Self {
        Target {
            name: symbol.name.clone(),
            kind: Some(symbol.kind),
            rva: symbol.addr,
            size: symbol.size.vm.max(symbol.size.file),
            file_size: symbol.size.file,
        }
    }

    /// Whether it is a function's code.
    pub(super) fn is_code(&self) -> bool {
        self.kind.is_some_and(is_code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_and_names() {
        assert_eq!(address_of("0x1000"), Some(0x1000));
        assert_eq!(address_of("140002000"), Some(0x1_4000_2000));
        // What a name could be is a name.
        for name in ["add", "beef", "", "0x", "0xzz", "::a"] {
            assert_eq!(address_of(name), None, "{name}");
        }
    }
}
