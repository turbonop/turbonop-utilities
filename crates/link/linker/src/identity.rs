//! Identities: what names a thing in one link and in the next, each kind of
//! thing's a type of its own, though all are the same 128-bit hash.

/// An identity of any kind, as a file's reader reads one.
pub trait Identity: Copy {
    /// The one whose bytes in a file are `bytes`.
    fn from_le_bytes(bytes: [u8; 16]) -> Self;
}

macro_rules! hashed {
    ($($(#[$doc:meta])* $name:ident;)*) => {$(
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(u128);

        impl $name {
            /// None: no [`stable_hash`] is 0.
            #[allow(dead_code, reason = "a library's member is always some member")]
            pub const NONE: $name = $name(0);

            /// `parts`' ([`stable_hash`]).
            pub fn of(parts: &[&[u8]]) -> $name {
                $name(stable_hash(parts))
            }

            /// Its bytes, in a file.
            #[inline]
            pub const fn to_le_bytes(self) -> [u8; 16] {
                self.0.to_le_bytes()
            }

            /// The one whose bytes in a file are `bytes`.
            #[inline]
            pub const fn from_le_bytes(bytes: [u8; 16]) -> $name {
                $name(u128::from_le_bytes(bytes))
            }
        }

        impl Identity for $name {
            #[inline]
            fn from_le_bytes(bytes: [u8; 16]) -> $name {
                $name::from_le_bytes(bytes)
            }
        }
    )*};
}

hashed! {
    /// What names a contribution (see [`crate::incremental`]): a file's
    /// section, or what the linker makes.
    ContributionId;
    /// What names an object: its path, or its library and its place there.
    ObjectKey;
    /// What names a library's member in it, whatever its place: its name,
    /// and its ordinal among those of that name.
    MemberId;
    /// What names a link, in the side files it writes.
    LinkId;
    /// A symbol's name's hash, or a section's.
    NameHash;
    /// A hash of what may change from one link to the next: an object's
    /// bytes or shape, a section's layout, the options.
    ContentHash;
}

impl ContributionId {
    /// Its top byte, spread evenly over those of many.
    #[inline]
    pub const fn top_byte(self) -> u8 {
        self.0.to_be_bytes()[0]
    }
}

impl ContentHash {
    /// What stands for a hash where none is needed: `n`.
    #[inline]
    pub const fn numbered(n: u32) -> ContentHash {
        ContentHash(n as u128)
    }

    /// The hash of a set with `part` too, if the set's is `self`: their sum,
    /// whatever their order.
    #[inline]
    pub const fn with(self, part: ContentHash) -> ContentHash {
        ContentHash(self.0.wrapping_add(part.0))
    }

    /// The hash of a set without `part`, if the set's is `self`.
    #[inline]
    pub const fn without(self, part: ContentHash) -> ContentHash {
        ContentHash(self.0.wrapping_sub(part.0))
    }
}

/// A stable hash of `parts` (the same in every process, unlike
/// `turbonop_hash`'s, which is seeded for each): two lanes of
/// multiply-and-rotate over each part's length and bytes. (Each lane by
/// its own rotation: a word's top bits' change is otherwise the same in
/// both, and one change of the next word undoes it.) Never 0.
pub fn stable_hash(parts: &[&[u8]]) -> u128 {
    const K: [(u64, u32); 2] = [(0x9E37_79B9_7F4A_7C15, 29), (0xC2B2_AE3D_27D4_EB4F, 37)];
    let mut h = [0x243F_6A88_85A3_08D3u64, 0x1319_8A2E_0370_7344u64];
    let mut mix = |w: u64| {
        for (lane, (k, by)) in h.iter_mut().zip(K) {
            *lane = (*lane ^ w).wrapping_mul(k).rotate_left(by);
        }
    };
    for part in parts {
        mix(part.len() as u64);
        let (words, tail) = part.as_chunks::<8>();
        for w in words {
            mix(u64::from_le_bytes(*w));
        }
        let mut last = [0u8; 8];
        last[..tail.len()].copy_from_slice(tail);
        mix(u64::from_le_bytes(last));
    }
    let fold = |x: u64| {
        let x = (x ^ (x >> 33)).wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        x ^ (x >> 33)
    };
    let id = (u128::from(fold(h[0])) << 64) | u128::from(fold(h[1]));
    id.max(1)
}

/// Identities by number, for tests.
#[cfg(test)]
pub mod numbered {
    use super::{ContentHash, ContributionId, LinkId, MemberId, NameHash, ObjectKey};

    pub const fn contribution(n: u128) -> ContributionId {
        ContributionId(n)
    }

    pub const fn key(n: u128) -> ObjectKey {
        ObjectKey(n)
    }

    pub const fn member(n: u128) -> MemberId {
        MemberId(n)
    }

    pub const fn link(n: u128) -> LinkId {
        LinkId(n)
    }

    pub const fn name(n: u128) -> NameHash {
        NameHash(n)
    }

    pub const fn hash(n: u128) -> ContentHash {
        ContentHash(n)
    }
}
