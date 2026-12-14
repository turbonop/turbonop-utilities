//! Identities: what names a thing in one link and in the next.

/// A contribution's identity (see the module's description): a stable
/// 128-bit hash of what names it; 0 for none.
pub type Id = u128;

/// A stable hash of `parts` (the same in every process, unlike
/// `turbonop_hash`'s, which is seeded for each): two lanes of
/// multiply-and-rotate over each part's length and bytes. (Each lane by
/// its own rotation: a word's top bits' change is otherwise the same in
/// both, and one change of the next word undoes it.)
pub fn stable_id(parts: &[&[u8]]) -> Id {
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
