// SPDX-License-Identifier: Apache-2.0
//! A library of `paths.rs`: a type with a parameter, and a trait.
#![no_std]

pub mod lists {
    pub struct List<T> {
        pub of: [T; 4],
        pub count: usize,
    }

    impl<T: Copy> List<T> {
        #[inline(never)]
        pub fn new(one: T) -> Self {
            List { of: [one; 4], count: 4 }
        }

        #[inline(never)]
        pub fn last(&self) -> Option<T> {
            self.of.get(self.count.wrapping_sub(1)).copied()
        }
    }

    #[inline(never)]
    pub fn count_of<T>(list: &List<T>) -> usize {
        list.count
    }
}

pub mod prices {
    pub trait Price {
        fn price(&self) -> u32;
        fn twice(&self) -> u32 {
            self.price().wrapping_mul(2)
        }
    }

    #[inline(never)]
    pub fn total(all: &[&dyn Price]) -> u32 {
        all.iter().fold(0, |sum, p| sum.wrapping_add(p.twice()))
    }
}
