//! A DEX file's code, as its virtual machine runs it: what its registers
//! hold.

use turbonop_dex::insn::{self, Format, Instruction, Kind};
use turbonop_dex::{CodeItem, Dex};

use super::super::{Method, Named, dex};
use super::{Held, Machine, Passed, Search, Source, State};

struct Code<'c, 'd> {
    code: &'c CodeItem<'d>,
}

impl Code<'_, '_> {
    fn at(&self, offset: u32) -> Option<Instruction> {
        insn::decode_at(self.code.insns, offset / 2).ok()
    }
}

/// The instructions that only read the register their first operand is, or
/// whose first operand is none: the starts of their names. (Any other puts
/// something in it.)
const READS: [&str; 17] = [
    "nop",
    "return",
    "monitor-",
    "check-cast",
    "throw",
    "goto",
    "packed-switch",
    "sparse-switch",
    "fill-array-data",
    "filled-new-array",
    "if-",
    "aput",
    "iput",
    "sput",
    "invoke-",
    "execute-inline",
    "unused",
];

/// Whether `name`'s first operand is a pair of registers that it puts
/// something in.
fn is_pair(name: &str) -> bool {
    let wide = ["wide", "long", "double"].iter().any(|w| name.contains(w));
    wide && !name.starts_with("cmp") && !name.ends_with("-to-int") && !name.ends_with("-to-float")
}

impl Machine for Code<'_, '_> {
    fn registers(&self) -> usize {
        usize::from(self.code.registers_size)
    }

    fn first_argument(&self) -> usize {
        usize::from(self.code.registers_size.saturating_sub(self.code.ins_size))
    }

    fn step(&self, offset: u32, state: &mut State) {
        let Some(i) = self.at(offset).filter(|i| i.kind == Kind::Op) else {
            return;
        };
        let name = i.info().name;
        if name.starts_with("move-object") {
            state.set(i.a, state.get(i.b32()));
        } else if name.starts_with("const-string") {
            state.set(
                i.a,
                i.index()
                    .map_or_else(Held::other, |s| Held::of(Source::Text(s))),
            );
        } else if !READS.iter().any(|r| name.starts_with(r)) {
            state.set(i.a, Held::other());
            if is_pair(name) {
                state.set(i.a.saturating_add(1), Held::other());
            }
        }
    }

    fn argument(&self, offset: u32, slot: u32, state: &State) -> Held {
        let register = || {
            let i = self.at(offset)?;
            match i.format() {
                Format::F3rc | Format::F4rcc if slot < i.a => i.c.checked_add(slot),
                Format::F35c | Format::F45cc => {
                    let slot = usize::try_from(slot).ok()?;
                    i.arg_registers().get(slot).map(|&r| u32::from(r))
                }
                _ => None,
            }
        };
        register().map_or_else(Held::other, |r| state.get(r))
    }
}

/// The calls that `methods`, of the DEX file at `at` of `data`, make of what
/// is looked for.
pub(super) fn passed(
    data: &[u8],
    at: usize,
    methods: &[(u32, &Method)],
    search: &Search<'_>,
) -> Vec<Passed> {
    let Ok(file) = Dex::parse_at(data, at) else {
        return Vec::new();
    };
    // The methods of the names wanted. (Few, or none, of many.)
    let names: Vec<Vec<u8>> = search
        .names
        .iter()
        .map(|n| turbonop_dex::mutf8::encode(n))
        .collect();
    let is_named = |m: &u32| {
        let name = file.method(*m).and_then(|m| file.string_bytes(m.name_idx));
        name.is_ok_and(|n| names.iter().any(|w| w == n))
    };
    let named: std::collections::BTreeSet<u32> =
        (0..file.method_count()).filter(is_named).collect();
    if named.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for &(index, method) in methods {
        let Ok(code) = file.code_item(method.code_off) else {
            continue;
        };
        let mut calls = Vec::new();
        for i in insn::decode(code.insns).map_while(Result::ok) {
            let called = i.index().filter(|m| named.contains(m));
            let Some(called) = called.filter(|_| i.info().name.starts_with("invoke-")) else {
                continue;
            };
            let wanted = dex::named(&file, called, |named: &Named<'_>| {
                (search.is)(method, named)
            });
            let wanted = wanted.unwrap_or_default().into_iter();
            calls.extend(wanted.map(|w| (dex::bytes(i.address), w)));
        }
        if calls.is_empty() {
            continue;
        }
        let Some(body) = dex::body(&file, method) else {
            continue;
        };
        let machine = Code { code: &code };
        let text = |s: u32| file.string(s).ok();
        found.extend(search.of(index, &body, &machine, &calls, &text));
    }
    found
}
