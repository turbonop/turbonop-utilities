//! A program that .NET compiled ahead of time (Native AOT), as debug
//! information: what the image keeps for its runtime names its methods and
//! types as .NET does, and says which bytes are whose, whether or not there
//! is a PDB (or DWARF) too. That says the rest: the runtime's own code, in
//! C++, the lines, the variables.
//!
//! A compiland is a type, and its library the assembly that declares it: the
//! compiler makes one object of all of them. What no type has (the
//! runtime's tables, string literals) is [`TABLES`]'.

use std::sync::OnceLock;

use turbonop_native_aot::{Function, NativeAot};

use crate::{Compiland, Contribution, DebugInfo, Frame, Symbol};

mod layouts;
mod names;
mod parts;

/// The compiland, and the library, of what the runtime's tables take.
pub const TABLES: &str = "[Native AOT]";

/// Where a function's code is, as the image records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FunctionExtent {
    /// Its address.
    pub start: u64,
    /// Where it ends, its exception handlers' code too.
    pub end: u64,
}

/// What an image has of how to unwind some code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnwindData {
    /// The function's address.
    pub function: u64,
    /// Where it starts.
    pub start: u64,
    /// Where what the system reads of it ends, and the runtime's own begins:
    /// where the garbage collector finds references, and the like.
    pub runtime: u64,
    /// Where that ends.
    pub end: u64,
}

/// What the image's own tables say of its functions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extents {
    /// By address, one of each.
    pub functions: Vec<FunctionExtent>,
    /// In any order.
    pub unwind: Vec<UnwindData>,
}

/// Such a program, with the debug information that its image has besides.
pub struct NativeAotInfo<'data> {
    debug: DebugInfo<'data>,
    program: NativeAot<'data>,
    extents: Extents,
    parts: OnceLock<turbonop_core::Result<Parts>>,
}

/// What it is made of.
#[derive(Clone, Debug, Default)]
struct Parts {
    compilands: Vec<Compiland>,
    /// How many of them, the first, are the debug information's own.
    own: usize,
    /// The namespaces of the others, in their order.
    namespaces: Vec<String>,
    contributions: Vec<Contribution>,
    symbols: Vec<Symbol>,
    /// What the compiler calls the types.
    names: names::Names,
    /// The types that a variable has a reference to, by their names, and how
    /// large an object of each class is, from where a reference to it points.
    references: turbonop_hash::Map<String, Option<u64>>,
}

impl<'data> NativeAotInfo<'data> {
    /// `program`, with `debug`, its image's debug information
    /// ([`DebugInfo::none`] for a stripped one), and where the image says
    /// its functions are.
    pub fn new(debug: DebugInfo<'data>, program: NativeAot<'data>, extents: Extents) -> Self {
        Self {
            debug,
            program,
            extents,
            parts: OnceLock::new(),
        }
    }

    /// The image's own debug information.
    pub fn debug(&self) -> &DebugInfo<'data> {
        &self.debug
    }

    pub(crate) fn debug_mut(&mut self) -> &mut DebugInfo<'data> {
        &mut self.debug
    }

    /// What the image keeps for its runtime.
    pub fn program(&self) -> &NativeAot<'data> {
        &self.program
    }

    fn parts(&self) -> turbonop_core::Result<&Parts> {
        let parts = turbonop_par::once(&self.parts, || {
            parts::parts(&self.debug, &self.program, &self.extents)
        });
        parts.as_ref().map_err(Clone::clone)
    }

    pub(crate) fn compilands(&self) -> turbonop_core::Result<Vec<Compiland>> {
        Ok(self.parts()?.compilands.clone())
    }

    pub(crate) fn contributions(&self) -> turbonop_core::Result<Vec<Contribution>> {
        Ok(self.parts()?.contributions.clone())
    }

    pub(crate) fn symbols(&self) -> turbonop_core::Result<Vec<Symbol>> {
        Ok(self.parts()?.symbols.clone())
    }

    /// `all`, one for each compiland of the image's debug information, with
    /// `rest` for each type's.
    pub(crate) fn extended<T: Clone>(
        &self,
        mut all: Vec<T>,
        rest: T,
    ) -> turbonop_core::Result<Vec<T>> {
        let parts = self.parts()?;
        all.resize(parts.compilands.len(), rest);
        Ok(all)
    }

    /// Whether `compiland` is a type, or the runtime's tables: its functions
    /// are named with their signatures.
    pub fn is_type(&self, compiland: Option<u32>) -> bool {
        compiland.is_some() && self.own(compiland).is_none()
    }

    /// The namespace of what each part of the image is of, by address
    /// (start, end): [`GLOBAL_NAMESPACE`](crate::clr_backend::GLOBAL_NAMESPACE) for a type in none, and
    /// [`TABLES`] for what no type has.
    ///
    /// # Errors
    ///
    /// If the image's debug information is damaged.
    pub fn namespaces(&self) -> turbonop_core::Result<Vec<(u64, u64, &str)>> {
        let parts = self.parts()?;
        let of = |c: &Contribution| {
            let i = (c.compiland as usize).checked_sub(parts.own)?;
            let namespace = parts.namespaces.get(i)?;
            Some((c.addr, c.addr.saturating_add(c.size), namespace.as_str()))
        };
        Ok(parts.contributions.iter().filter_map(of).collect())
    }

    /// `compiland`, if it is one of the image's debug information's: a
    /// type's code is in whichever that has it in.
    pub(crate) fn own(&self, compiland: Option<u32>) -> Option<u32> {
        let own = self.parts().map_or(0, |p| p.own);
        compiland.filter(|&c| (c as usize) < own)
    }

    /// The method whose code `address` is in, and where it starts.
    pub fn function_at(&self, address: u64) -> Option<&Function> {
        let i = self
            .extents
            .functions
            .partition_point(|f| f.start <= address);
        let extent = self.extents.functions.get(i.checked_sub(1)?)?;
        if address >= extent.end {
            return None;
        }
        let functions = self.program.functions();
        let first = functions.partition_point(|f| f.address < extent.start);
        // (Of several of the same code, the one that carries its size.)
        let here = functions.iter().skip(first);
        here.take_while(|f| f.address == extent.start)
            .min_by_key(|f| f.name.to_string())
    }

    /// `frames`, of `address`, with its method named as .NET does.
    pub(crate) fn named(&self, address: u64, mut frames: Vec<Frame>) -> Vec<Frame> {
        let Some(function) = self.function_at(address) else {
            return frames;
        };
        if frames.last().is_none_or(|f| f.inlined) {
            frames.push(Frame::default());
        }
        if let Some(frame) = frames.last_mut() {
            let name = &function.name;
            frame.function = format!("{}::{}{}", name.owner, name.name, name.generics);
            frame.decorated = false;
            frame.start = Some(function.address);
        }
        frames
    }
}
