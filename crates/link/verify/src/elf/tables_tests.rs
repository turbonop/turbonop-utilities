//! LSDAs read from crafted bytes.

use super::*;

/// The unsigned LEB128 encoding of `v`.
fn uleb(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// The signed LEB128 encoding of `v`.
fn sleb(mut v: i64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        if (v == 0 && byte & 0x40 == 0) || (v == -1 && byte & 0x40 != 0) {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// `DW_EH_PE_omit`, `DW_EH_PE_udata4`, and `DW_EH_PE_udata8`.
const OMIT: u8 = 0xFF;
const UDATA4: u8 = 0x03;
const UDATA8: u8 = 0x04;

/// An LSDA: no landing-pad base, a type table `types` bytes after its
/// offset (if any), and one call site of `action`, then `actions` (the
/// action table) and `rest`.
fn lsda(types: Option<u64>, action: u64, actions: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut v = vec![OMIT];
    match types {
        Some(t) => {
            v.push(UDATA4);
            v.extend(uleb(t));
        }
        None => v.push(OMIT),
    }
    v.push(UDATA4);
    let mut site = Vec::new();
    for x in [0u32, 4, 0] {
        site.extend(x.to_le_bytes());
    }
    site.extend(uleb(action));
    v.extend(uleb(site.len() as u64));
    v.extend(site);
    v.extend(actions);
    v.extend(rest);
    v
}

fn text(data: &[u8], func: u64) -> Option<String> {
    lsda_text_in(data, 0x1000, 0, 8, func, &|v| format!("{v:#x}"))
}

#[test]
fn crafted_lsdas_are_read_without_overflow() {
    // A type table past the end of the address space.
    assert_eq!(text(&lsda(Some(u64::MAX), 0, &[], &[]), 0), None);
    // An action past it.
    assert_eq!(text(&lsda(None, u64::MAX, &[], &[]), 0), None);
    // An action whose next one is past it.
    let mut chain = sleb(1);
    chain.extend(sleb(i64::MAX));
    assert_eq!(text(&lsda(None, 1, &chain, &[]), 0), None);
    // An exception specification at the most negative filter.
    let mut chain = sleb(i64::MIN);
    chain.extend(sleb(0));
    assert_eq!(text(&lsda(Some(16), 1, &chain, &[0; 16]), 0), None);
    // A specification naming a type entry past the start.
    let mut chain = sleb(-1);
    chain.extend(sleb(0));
    let mut types = vec![0; 4];
    types.extend(uleb(u64::MAX));
    // (The table ends after the call-site encoding, length, and site,
    // the action table, and one entry: where the specification's list
    // starts.)
    let end = 1 + 1 + 13 + chain.len() as u64 + 4;
    assert_eq!(text(&lsda(Some(end), 1, &chain, &types), 0), None);
    // A landing-pad base far from the function.
    let mut v = vec![UDATA8];
    v.extend((1u64 << 63).to_le_bytes());
    v.extend([OMIT, UDATA4, 0]);
    assert!(text(&v, 1).is_some());
}
