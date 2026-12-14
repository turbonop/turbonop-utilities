//! Places in the link's lists, a type for each list, so that one list's
//! can't be taken for another's, nor for an address or a size.

use std::marker::PhantomData;
use std::num::NonZeroU32;
use std::ops::{Index, IndexMut};

/// A place in a list: 4 bytes, and 4 in an `Option` too.
pub trait Place: Copy + Ord {
    /// The place `i` (from 0).
    fn new(i: usize) -> Self;

    /// Its number (from 0).
    fn index(self) -> usize;
}

/// Declares places' types.
macro_rules! places {
    ($($(#[$attribute:meta])* $name:ident;)*) => {$(
        $(#[$attribute])*
        // (Its number and one: 0 is an `Option`'s `None`.)
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(NonZeroU32);

        impl Place for $name {
            #[inline]
            fn new(i: usize) -> Self {
                Self::from_raw(crate::n32(i))
            }

            #[inline]
            fn index(self) -> usize {
                self.raw() as usize
            }
        }

        impl $name {
            /// Place `i`, as a file or a table of numbers has it.
            #[inline]
            pub fn from_raw(i: u32) -> Self {
                // (A list has fewer than 4 billion things.)
                Self(NonZeroU32::MIN.saturating_add(i))
            }

            /// Its number, for a file or a table of numbers.
            #[inline]
            pub fn raw(self) -> u32 {
                self.0.get() - 1
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}({})", stringify!($name), self.raw())
            }
        }
    )*};
}

places! {
    /// A loaded file's, in [`Resolved::files`](crate::resolve::Resolved).
    FileId;
    /// A section's in its object (from 0: COFF numbers them from 1), in
    /// [`Object::sections`](crate::object::Object).
    SectionId;
    /// A symbol's in its object's table, in
    /// [`Object::symbols`](crate::object::Object).
    SymbolId;
    /// A unit's: an object of the PDB's, or a part of one
    /// ([`Units::list`](crate::pdb_units::Units)).
    UnitId;
    /// A chunk's, in [`Layout::chunks`](crate::layout::Layout).
    ChunkId;
    /// A DLL's among those the import tables have, in
    /// [`Layout::dlls`](crate::layout::Layout).
    DllId;
    /// A delay-loaded DLL's, in
    /// [`Layout::delay_dlls`](crate::layout::Layout).
    DelayDllId;
    /// A global symbol's, in [`Resolved::globals`](crate::resolve::Resolved).
    GlobalId;
}

/// A list of `T`s whose places are `I`s.
pub struct List<I, T> {
    items: Vec<T>,
    places: PhantomData<fn(I) -> I>,
}

impl<I: Place, T> List<I, T> {
    /// The places of what it holds.
    pub fn places(&self) -> impl DoubleEndedIterator<Item = I> + ExactSizeIterator + use<I, T> {
        (0..self.items.len()).map(I::new)
    }

    /// What it holds, each with its place.
    pub fn enumerate(&self) -> impl DoubleEndedIterator<Item = (I, &T)> + ExactSizeIterator {
        self.items.iter().enumerate().map(|(i, x)| (I::new(i), x))
    }

    /// What it holds, each with its place, to change.
    pub fn enumerate_mut(
        &mut self,
    ) -> impl DoubleEndedIterator<Item = (I, &mut T)> + ExactSizeIterator {
        let places = (0..self.items.len()).map(I::new);
        places.zip(&mut self.items)
    }

    /// What `f` makes of each place, in order: worked out on every core,
    /// `run` places at a time.
    pub fn map_places<R: Send>(&self, run: usize, f: impl Fn(I) -> R + Sync) -> List<I, R> {
        turbonop_par::map_range(self.items.len(), run, |i| f(I::new(i))).into()
    }

    /// What `f` makes of each thing it holds, as a list by the same places.
    pub fn map<R>(&self, f: impl FnMut(&T) -> R) -> List<I, R> {
        self.items.iter().map(f).collect()
    }

    /// Where the first is that `is` is true of.
    pub fn position(&self, is: impl FnMut(&T) -> bool) -> Option<I> {
        self.items.iter().position(is).map(I::new)
    }

    /// What is at `at`, if the list is that long.
    #[inline]
    pub fn get(&self, at: I) -> Option<&T> {
        self.items.get(at.index())
    }

    /// What is at `at`, if the list is that long.
    pub fn get_mut(&mut self, at: I) -> Option<&mut T> {
        self.items.get_mut(at.index())
    }

    /// As long a list, of `value`s.
    pub fn filled<R: Clone>(&self, value: R) -> List<I, R> {
        vec![value; self.items.len()].into()
    }

    /// The place of what is added next.
    pub fn next_place(&self) -> I {
        I::new(self.items.len())
    }

    /// Adds `item`: its place.
    #[inline]
    pub fn push(&mut self, item: T) -> I {
        let at = I::new(self.items.len());
        self.items.push(item);
        at
    }

    /// An empty list with room for `n`.
    pub fn with_capacity(n: usize) -> Self {
        Vec::with_capacity(n).into()
    }

    /// Room for `n` more.
    pub fn reserve(&mut self, n: usize) {
        self.items.reserve(n);
    }
}

impl<I, T> List<I, T> {
    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        self.items.iter()
    }

    pub fn iter_mut(&mut self) -> std::slice::IterMut<'_, T> {
        self.items.iter_mut()
    }

    pub fn as_slice(&self) -> &[T] {
        &self.items
    }

    pub fn last_mut(&mut self) -> Option<&mut T> {
        self.items.last_mut()
    }
}

impl<I: Place, T> Index<I> for List<I, T> {
    type Output = T;

    #[inline]
    fn index(&self, at: I) -> &T {
        &self.items[at.index()]
    }
}

impl<I: Place, T> IndexMut<I> for List<I, T> {
    #[inline]
    fn index_mut(&mut self, at: I) -> &mut T {
        &mut self.items[at.index()]
    }
}

impl<I, T: Clone> Clone for List<I, T> {
    fn clone(&self) -> Self {
        Self::from(self.items.clone())
    }
}

impl<I, T: PartialEq> PartialEq for List<I, T> {
    fn eq(&self, other: &Self) -> bool {
        self.items == other.items
    }
}

impl<I, T: Eq> Eq for List<I, T> {}

impl SymbolId {
    /// The symbol `relocation` refers to.
    #[inline]
    pub fn of(relocation: &turbonop_coff::raw::Relocation) -> Self {
        Self::from_raw(relocation.symbol_table_index.get())
    }
}

impl<I, T> Default for List<I, T> {
    fn default() -> Self {
        Self::from(Vec::new())
    }
}

impl<I, T> From<Vec<T>> for List<I, T> {
    fn from(items: Vec<T>) -> Self {
        Self {
            items,
            places: PhantomData,
        }
    }
}

impl<I, T> FromIterator<T> for List<I, T> {
    fn from_iter<Items: IntoIterator<Item = T>>(items: Items) -> Self {
        Self::from(Vec::from_iter(items))
    }
}

impl<I, T> IntoIterator for List<I, T> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.into_iter()
    }
}

impl<'l, I, T> IntoIterator for &'l List<I, T> {
    type Item = &'l T;
    type IntoIter = std::slice::Iter<'l, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'l, I, T> IntoIterator for &'l mut List<I, T> {
    type Item = &'l mut T;
    type IntoIter = std::slice::IterMut<'l, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

impl<I, T: std::fmt::Debug> std::fmt::Debug for List<I, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.items.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_numbers_in_order_in_four_bytes() {
        assert_eq!(size_of::<Option<GlobalId>>(), 4);
        for i in [0, 1, 1000, u32::MAX - 1] {
            assert_eq!(GlobalId::from_raw(i).raw(), i);
        }
        assert!(GlobalId::new(1) < GlobalId::new(2));
        assert_eq!(format!("{:?}", GlobalId::new(3)), "GlobalId(3)");
    }

    #[test]
    fn a_list_is_indexed_by_its_places() {
        let mut list: List<GlobalId, char> = "ab".chars().collect();
        let c = list.push('c');
        assert_eq!((c.index(), list[c], list.len()), (2, 'c', 3));
        list[c] = 'd';
        let all: Vec<_> = list.enumerate().map(|(i, &x)| (i.raw(), x)).collect();
        assert_eq!(all, [(0, 'a'), (1, 'b'), (2, 'd')]);
        assert!(list.places().eq(list.enumerate().map(|(i, _)| i)));
    }
}
