//! What a ReadyToRun image says was inlined into its methods, for a runtime
//! to know what else to compile anew when a method's IL changes: which
//! methods into which, not where in their code, nor how often.
//!
//! It names methods without their type arguments: which of several instances
//! of a method something was inlined into isn't said. Nor are inlined methods
//! that are never to change (`[NonVersionable]`).

use std::cell::OnceCell;

use turbonop_core::{Error, ErrorKind, Result};
use turbonop_hash::Map;

use super::image::{Cell, ReadyToRun};
use super::native::{hash_entries, unsigned};
use super::signature::{Method, Module, Operand};
use super::{flags, section};
use crate::Token;
use crate::tables::TableId;

/// A method, and what it was inlined into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inlined {
    /// The method.
    pub inlinee: Method,
    /// The methods with its code in theirs.
    pub inliners: Vec<Method>,
}

/// The import section whose cells are methods' IL.
const IL_BODIES: u8 = 7;

/// The method that row `rid` of MethodDef is, of `module`.
fn defined(module: Module, rid: u32) -> Method {
    Method::of(module, Token::new(TableId::MethodDef, rid))
}

/// The integers of a table's entries, each of which has as many as its first
/// one says.
struct Entries<'d> {
    data: &'d [u8],
    at: usize,
    /// How many of the entry's are still to come.
    left: u32,
    /// How many more there can be in all: entries don't overlap, but a
    /// damaged table's do.
    most: usize,
}

impl<'d> Entries<'d> {
    fn of(data: &'d [u8]) -> Self {
        Self {
            data,
            at: 0,
            left: 0,
            most: data.len(),
        }
    }

    /// Goes to the entry at `at`.
    fn start(&mut self, at: usize) -> Result<()> {
        (self.left, self.at) = unsigned(self.data, at)?;
        Ok(())
    }

    fn next(&mut self) -> Result<u32> {
        self.left = self.left.checked_sub(1).ok_or_else(|| self.damaged())?;
        self.most = self.most.checked_sub(1).ok_or_else(|| self.damaged())?;
        let (value, next) = unsigned(self.data, self.at)?;
        self.at = next;
        Ok(value)
    }

    fn damaged(&self) -> Error {
        let what = "ReadyToRun inlining information";
        Error::new(ErrorKind::Malformed, self.at as u64, what)
    }

    /// `sum` with `delta` added to it.
    fn sum(&self, sum: u32, delta: u32) -> Result<u32> {
        sum.checked_add(delta).ok_or_else(|| self.damaged())
    }
}

/// What was inlined, and into what: none, if the image doesn't say.
///
/// # Errors
///
/// If what it says is damaged.
pub fn inlined(image: &ReadyToRun<'_>) -> Result<Vec<Inlined>> {
    let mut found = Vec::new();
    if let Some(data) = image.table(section::INLINING_INFO2)? {
        let mut entries = Entries::of(data);
        for at in hash_entries(data, 0)? {
            entries.start(at)?;
            found.push(older(&mut entries)?);
        }
    }
    if let Some(data) = image.table(section::CROSS_MODULE_INLINE_INFO)? {
        let mut entries = Entries::of(data);
        let by_il = OnceCell::new();
        for at in hash_entries(data, 0)? {
            entries.start(at)?;
            found.push(newer(image, &mut entries, &by_il)?);
        }
    }
    Ok(found)
}

/// The methods whose IL `image`'s cells of it are, by the cells' numbers in
/// their section.
fn by_il(image: &ReadyToRun<'_>) -> Map<u32, Method> {
    let method = |cell: Cell| {
        let its = image.imports().get(cell.section as usize)?;
        let at = cell.rva.checked_sub(its.rva)? / u32::from(its.cell_size.max(1));
        let operands = cell.fixup.filter(|_| its.ty == IL_BODIES)?.operands;
        let method = operands.into_iter().find_map(|o| match o {
            Operand::Method(method) => Some(method),
            _ => None,
        });
        Some((at, method?))
    };
    image.cells().into_iter().filter_map(method).collect()
}

/// An entry as older images (.NET 6's) have it: the method's row, then each inliner's
/// less the one's before, each with a bit that says whether its module
/// follows.
fn older(e: &mut Entries<'_>) -> Result<Inlined> {
    let method = |e: &mut Entries<'_>, row: u32, has_module: bool| -> Result<Method> {
        let module = if has_module { e.next()? } else { 0 };
        Ok(defined(Module(module), row))
    };
    let first = e.next()?;
    let inlinee = method(e, first >> 1, first & 1 != 0)?;
    let mut inliners = Vec::new();
    let mut row = 0;
    while e.left > 0 {
        let next = e.next()?;
        row = e.sum(row, next >> 1)?;
        inliners.push(method(e, row, next & 1 != 0)?);
    }
    Ok(Inlined { inlinee, inliners })
}

/// An entry as .NET 8 and later write it: the method's row, or the cell
/// with its IL (`cells`), if it may be of another version; then those of the
/// inliners given by such cells, and the others' rows, each less the one's
/// before.
fn newer(
    image: &ReadyToRun<'_>,
    e: &mut Entries<'_>,
    cells: &OnceCell<Map<u32, Method>>,
) -> Result<Inlined> {
    /// The method is given by its IL's cell.
    const BY_IL: u32 = 1;
    /// Some inliners are, too.
    const HAS_BY_IL: u32 = 2;
    let has_modules = image.header().flags & flags::MULTIMODULE_VERSION_BUBBLE != 0;
    let of_cell = |e: &Entries<'_>, cell: u32| {
        let method = cells.get_or_init(|| by_il(image)).get(&cell).cloned();
        method.ok_or_else(|| e.damaged())
    };
    let first = e.next()?;
    let (row, mut own) = (first >> 2, Module(0));
    let inlinee = if first & BY_IL != 0 {
        of_cell(e, row)?
    } else {
        if has_modules {
            own = Module(e.next()?);
        }
        defined(own, row)
    };
    let mut inliners = Vec::new();
    if first & HAS_BY_IL != 0 {
        for _ in 0..e.next()? {
            let cell = e.next()?;
            inliners.push(of_cell(e, cell)?);
        }
    }
    let mut row = 0;
    while e.left > 0 {
        let next = e.next()?;
        // (Of the inlined one's module, if it isn't said.)
        let (delta, module) = match (has_modules, next & 1) {
            (false, _) => (next, own),
            (true, 0) => (next >> 1, own),
            (true, _) => (next >> 1, Module(e.next()?)),
        };
        row = e.sum(row, delta)?;
        inliners.push(defined(module, row));
    }
    Ok(Inlined { inlinee, inliners })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Entries as the older images have them, each integer a byte of twice
    /// its value: how many follow, then row 6 (of module 1, in the second),
    /// inlined into rows 2 and 5 (into row 2 alone).
    const OLDER: [u8; 8] = [6, 24, 8, 12, 6, 26, 2, 8];

    #[test]
    fn older_entries() {
        let mut entries = Entries::of(&OLDER);
        let mut read = |at| {
            entries.start(at).unwrap();
            older(&mut entries)
        };
        let own = |rid| defined(Module(0), rid);
        assert_eq!(
            read(0).unwrap(),
            Inlined {
                inlinee: own(6),
                inliners: vec![own(2), own(5)],
            }
        );
        assert_eq!(
            read(4).unwrap(),
            Inlined {
                inlinee: defined(Module(1), 6),
                inliners: vec![own(2)],
            }
        );
        // One entry again and again, which no table has: not without end.
        assert!(read(0).is_err());
    }
}
