//! What the methods of a file of bytecode do, to compare: their
//! instructions, with what they name by name.

use turbonop_debuginfo::bytecode_backend::{Body, BytecodeInfo, Method};
use turbonop_fingerprint::Item;
use turbonop_hash::Map;

/// The fingerprint of the method whose code is at `address`: its
/// instructions, where each goes (from itself), and its handlers. (What it
/// calls is part of it by name: a method whose callee changed is the same.)
pub fn code(info: &BytecodeInfo<'_>, address: u64) -> Option<Item> {
    let method = info.method_at(address)?;
    Some(of_body(info, method, &info.body(method)?))
}

/// [`code`], of every method, by address.
pub fn codes(info: &BytecodeInfo<'_>) -> Map<u64, Item> {
    let all = info.each_body(|m, body| (m.size > 0).then(|| (m.addr, of_body(info, m, &body))));
    all.into_iter().flatten().collect()
}

fn of_body(info: &BytecodeInfo<'_>, m: &Method, body: &Body) -> Item {
    let mut own = Vec::new();
    for i in &body.instructions {
        // (A method's number is its place in a table: the name is what it
        // is.)
        own.extend_from_slice(info.unnumbered(m, &i.text).as_bytes());
        own.push(0);
        for t in &i.targets {
            own.extend_from_slice(&t.wrapping_sub(i.offset).to_le_bytes());
        }
        for k in &i.keys {
            own.extend_from_slice(&k.to_le_bytes());
        }
    }
    for h in &body.handlers {
        for at in [h.start, h.end, h.handler] {
            own.extend_from_slice(&at.to_le_bytes());
        }
        own.extend_from_slice(h.catches.as_deref().unwrap_or_default().as_bytes());
        own.push(0);
    }
    // (What didn't decode, as it is.)
    let decoded = body.instructions.last().map_or(0, |i| i.offset + i.size);
    own.extend_from_slice(body.bytes.get(decoded as usize..).unwrap_or_default());
    turbonop_fingerprint::data(&own, own.len() as u64, &[])
}
