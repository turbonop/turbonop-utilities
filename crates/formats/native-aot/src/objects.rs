//! The objects that the compiler made: the program's string literals, and
//! what its static constructors would have made, where the compiler could
//! run them itself.
//!
//! They follow each other as on the garbage collector's heap, each a word
//! the runtime uses, a pointer to its type's method table, and its fields
//! (an array's or a string's length first), aligned as a pointer is.

use crate::header::section;
use crate::program::NativeAot;

/// An object in the image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrozenObject {
    /// Where a reference to it points: at its method table's pointer.
    pub address: u64,
    /// Where it starts, and ends.
    pub start: u64,
    pub end: u64,
    /// Its type's method table.
    pub table: u64,
    /// How many elements an array has, or characters a string.
    pub len: Option<u32>,
}

/// A string is as long as this at most (2^30 characters, which .NET limits
/// one to).
const LONGEST: u64 = 1 << 31;

impl NativeAot<'_> {
    /// The objects in the image, by address; as many as can be read.
    pub fn frozen_objects(&self) -> Vec<FrozenObject> {
        let region = self.header().section(section::FROZEN_OBJECT_REGION);
        let Some((start, size)) = region.and_then(|r| Some((r.address, r.size?))) else {
            return Vec::new();
        };
        let word = u64::from(self.memory().pointer_size());
        let end = start.saturating_add(size);
        let mut objects = Vec::new();
        let mut at = start;
        while at < end {
            let Some(object) = self.frozen_object(at, word).filter(|o| o.end <= end) else {
                break;
            };
            at = object.end.next_multiple_of(word);
            objects.push(object);
        }
        objects
    }

    /// The object that starts at `start`.
    fn frozen_object(&self, start: u64, word: u64) -> Option<FrozenObject> {
        let address = start.checked_add(word)?;
        // (The region ends in a null.)
        let table = self.pointer(address).ok()??;
        // (Any type's: that of a string has no element's.)
        let flags = self.word(table).ok()?;
        let base = u64::from(self.word(table + 4).ok()?);
        let has_elements = flags & crate::method_table::flags::HAS_COMPONENT_SIZE != 0;
        let len = if has_elements {
            Some(self.word(address + word).ok()?)
        } else {
            None
        };
        let elements = u64::from(flags & 0xFFFF) * u64::from(len.unwrap_or(0));
        let size = base.checked_add(elements)?;
        if size < 2 * word || size > LONGEST {
            return None;
        }
        Some(FrozenObject {
            address,
            start,
            end: start.checked_add(size)?,
            table,
            len,
        })
    }

    /// The text of `object`, if it is a string.
    pub fn string(&self, object: &FrozenObject) -> Option<String> {
        let table = self.type_at(object.table)?;
        let identity = table.identity.as_ref()?;
        if identity.name != "System.String" || table.name.as_ref() != Some(&identity.name) {
            return None;
        }
        let word = u64::from(self.memory().pointer_size());
        let first = object.address + word + 4;
        let units: Option<Vec<u16>> = (0..u64::from(object.len?))
            .map(|i| self.array(first + 2 * i).ok().map(u16::from_le_bytes))
            .collect();
        Some(turbonop_clr::names::quote_utf16(units?))
    }
}
