//! Compiles tables/aarch32.txt (tools/arm32/extract.py's output) into
//! decode tables: each encoding's fixed bits, "should be" bits, and
//! conditions (an ASL subset of bit slices, patterns, `==`, `!=`, `IN`,
//! `!`, `&&`, `||`), bucketed by some of each instruction set's bits; its
//! operands' fields; and the operand rules its template names.

// (Field widths and table sizes are small; the casts are bounded.)
#![allow(clippy::cast_possible_truncation)]

use std::fmt::Write as _;

mod effects;

#[derive(Default)]
struct Enc {
    name: String,
    iset: String,
    width: u32,
    bits: String,
    sb: String,
    cond: Option<String>,
    feat: String,
    asm: String,
    /// The aliases' templates (for their mnemonics).
    aliases: Vec<String>,
    /// Whether each alias holds only outside an IT block (a 16-bit
    /// encoding's flag-setting form).
    alias_outside_it: Vec<bool>,
    /// Its fields: name, (hi, lo).
    fields: Vec<(String, (u32, u32))>,
    /// Its operands: display, and the fields they are encoded in.
    operands: Vec<(String, Vec<String>)>,
    /// When it doesn't decode, though its bits and condition match
    /// (tables/aarch32-decode.txt's `undefined` and `unpredictable`): ASL
    /// conditions.
    undefined: Vec<String>,
    /// Bits no operand reads whose other values are UNPREDICTABLE
    /// (tables/aarch32-decode.txt's `choice`).
    choices: u32,
}

/// An operand rule: its display (`<Rd>`), and its text (a rule) or its
/// alternatives (a choice).
struct Rule {
    id: String,
    display: String,
    text: Option<String>,
    alts: Vec<(String, String)>,
}

fn parse(src: &str) -> (Vec<Enc>, Vec<Rule>) {
    let mut out: Vec<Enc> = Vec::new();
    let mut rules: Vec<Rule> = Vec::new();
    let mut in_alias = false;
    let mut in_rule = false;
    let mut alias_when = String::new();
    for line in src.lines() {
        if let Some(rest) = line.strip_prefix("rule ") {
            let mut it = rest.splitn(3, ' ');
            rules.push(Rule {
                id: it.next().unwrap().into(),
                display: it.next().unwrap_or("-").into(),
                text: Some(it.next().unwrap_or("").into()),
                alts: Vec::new(),
            });
            in_rule = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("choice ") {
            let mut it = rest.splitn(2, ' ');
            rules.push(Rule {
                id: it.next().unwrap().into(),
                display: it.next().unwrap_or("-").into(),
                text: None,
                alts: Vec::new(),
            });
            in_rule = true;
            continue;
        }
        if in_rule && let Some(rest) = line.strip_prefix("  alt ") {
            let (name, text) = rest.split_once(' ').unwrap_or((rest, ""));
            rules
                .last_mut()
                .unwrap()
                .alts
                .push((name.into(), text.into()));
            continue;
        }
        if let Some(rest) = line.strip_prefix("enc ") {
            let mut it = rest.split_whitespace();
            out.push(Enc {
                name: it.next().unwrap().into(),
                iset: it.next().unwrap().into(),
                width: it.next().unwrap().parse().unwrap(),
                ..Enc::default()
            });
            in_alias = false;
            in_rule = false;
        } else if line.starts_with("alias ") {
            in_alias = true;
            alias_when.clear();
        } else if let Some(rest) = line.strip_prefix("  ") {
            let e = out.last_mut().expect("a line before any encoding");
            let (key, value) = rest.split_once(' ').unwrap_or((rest, ""));
            match (in_alias, key) {
                (false, "bits") => e.bits = value.into(),
                (false, "sb") => e.sb = value.into(),
                (false, "cond") => e.cond = Some(value.into()),
                (false, "feat") => e.feat = value.into(),
                (false, "asm") => e.asm = value.into(),
                (true, "asm") => {
                    e.aliases.push(value.into());
                    e.alias_outside_it
                        .push(alias_when.contains("!(InITBlock())"));
                }
                (true, "when") => alias_when = value.into(),
                (false, "fields") => {
                    for f in value.split_whitespace() {
                        let (name, range) = f.split_once('=').unwrap();
                        let (hi, lo) = range.split_once(':').unwrap_or((range, range));
                        e.fields
                            .push((name.into(), (hi.parse().unwrap(), lo.parse().unwrap())));
                    }
                }
                (false, "in") => {
                    let mut it = value.split_whitespace();
                    let display = it.next().unwrap().to_string();
                    e.operands.push((display, it.map(String::from).collect()));
                }
                _ => {}
            }
        }
    }
    (out, rules)
}

/// (mask, value) of a pattern of 0, 1, and x, most significant first.
fn mask_value(p: &str) -> (u32, u32) {
    let (mut m, mut v) = (0u32, 0u32);
    for c in p.chars() {
        m <<= 1;
        v <<= 1;
        match c {
            '0' => m |= 1,
            '1' => {
                m |= 1;
                v |= 1;
            }
            _ => {}
        }
    }
    (m, v)
}

/// A condition, compiled to a Rust expression of `w`.
struct Cond<'a> {
    s: &'a [u8],
    i: usize,
}

impl Cond<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i] == b' ' {
            self.i += 1;
        }
    }
    fn eat(&mut self, t: &str) -> bool {
        self.ws();
        if self.s[self.i..].starts_with(t.as_bytes()) {
            self.i += t.len();
            true
        } else {
            false
        }
    }
    fn or(&mut self) -> String {
        let mut e = self.and();
        while self.eat("||") {
            e = format!("({e} || {})", self.and());
        }
        e
    }
    fn and(&mut self) -> String {
        let mut e = self.unary();
        while self.eat("&&") {
            e = format!("({e} && {})", self.unary());
        }
        e
    }
    fn unary(&mut self) -> String {
        if self.eat("!") {
            return format!("!{}", self.primary());
        }
        self.primary()
    }
    /// `(expr)`, or a comparison of a slice.
    fn primary(&mut self) -> String {
        self.ws();
        if self.s[self.i] == b'(' {
            // A parenthesized expression, or a comparison whose left side
            // is a slice.
            let save = self.i;
            self.i += 1;
            self.ws();
            if self.s[self.i] == b'[' {
                let c = self.comparison();
                if self.eat(")") {
                    return c;
                }
                self.i = save;
            } else {
                self.i = save;
            }
            self.i += 1;
            let e = self.or();
            assert!(self.eat(")"), "expected ) at {}", self.i);
            return format!("({e})");
        }
        if self.s[self.i..].starts_with(b"UInt(") {
            return self.int_comparison();
        }
        if self.eat("TRUE") {
            return "true".into();
        }
        if self.eat("FALSE") {
            return "false".into();
        }
        self.comparison()
    }
    fn slice(&mut self) -> (u32, u32) {
        assert!(self.eat("["));
        let hi = self.number();
        assert!(self.eat(":"));
        let lo = self.number();
        assert!(self.eat("]"));
        (hi, lo)
    }
    fn number(&mut self) -> u32 {
        self.ws();
        let start = self.i;
        while self.s.get(self.i).is_some_and(u8::is_ascii_digit) {
            self.i += 1;
        }
        std::str::from_utf8(&self.s[start..self.i])
            .unwrap()
            .parse()
            .unwrap()
    }
    fn pattern(&mut self) -> String {
        self.ws();
        assert_eq!(self.s[self.i], b'\'');
        self.i += 1;
        let start = self.i;
        while self.s[self.i] != b'\'' {
            self.i += 1;
        }
        let p = std::str::from_utf8(&self.s[start..self.i])
            .unwrap()
            .to_string();
        self.i += 1;
        p
    }
    /// Slices of the word, concatenated (`[22:22] :: [15:12]`): their
    /// value, and its width.
    fn slices(&mut self) -> (String, u32) {
        let (hi, lo) = self.slice();
        let mut e = format!("((w >> {lo}) & {:#x})", (1u64 << (hi - lo + 1)) - 1);
        let mut width = hi - lo + 1;
        while self.eat("::") {
            let (hi, lo) = self.slice();
            let n = hi - lo + 1;
            e = format!("({e} << {n} | ((w >> {lo}) & {:#x}))", (1u64 << n) - 1);
            width += n;
        }
        (e, width)
    }
    /// An integer: `UInt(slices)` or a number, summed.
    fn int(&mut self) -> String {
        let mut e = self.int_term();
        while self.eat("+") {
            e = format!("({e} + {})", self.int_term());
        }
        e
    }
    fn int_term(&mut self) -> String {
        if self.eat("UInt(") {
            let (e, _) = self.slices();
            assert!(self.eat(")"), "expected ) at {}", self.i);
            e
        } else {
            self.number().to_string()
        }
    }
    /// A comparison of integers (`UInt([7:1]) > 16`).
    fn int_comparison(&mut self) -> String {
        let left = self.int();
        let op = ["<=", ">=", "==", "!=", "<", ">"]
            .into_iter()
            .find(|op| self.eat(op))
            .unwrap_or_else(|| panic!("expected a comparison at {}", self.i));
        let right = self.int();
        format!("({left} {op} {right})")
    }
    fn comparison(&mut self) -> String {
        let (field, width) = self.slices();
        let test = |p: &str| -> String {
            assert_eq!(p.len() as u32, width, "pattern width");
            let (m, v) = mask_value(p);
            format!("({field} & {m:#x} == {v:#x})")
        };
        if self.eat("==") {
            let p = self.pattern();
            test(&p)
        } else if self.eat("!=") {
            let p = self.pattern();
            format!("!{}", test(&p))
        } else if self.eat("IN") {
            assert!(self.eat("{"));
            let mut patterns = vec![self.pattern()];
            while self.eat(",") {
                patterns.push(self.pattern());
            }
            assert!(self.eat("}"));
            // Up to 6 bits: one test of a set of the values (the banked
            // registers' and the data types' lists are long).
            if width <= 6 && patterns.len() > 1 {
                let mut set = 0u64;
                for p in &patterns {
                    assert_eq!(p.len() as u32, width, "pattern width");
                    let (m, v) = mask_value(p);
                    for x in 0..1u64 << width {
                        if x as u32 & m == v {
                            set |= 1 << x;
                        }
                    }
                }
                return format!("(({set:#x}u64 >> {field}) & 1 != 0)");
            }
            let alts: Vec<String> = patterns.iter().map(|p| test(p)).collect();
            format!("({})", alts.join(" || "))
        } else {
            panic!("expected a comparison at {}", self.i)
        }
    }
}

fn compile(cond: &str) -> String {
    let mut c = Cond {
        s: cond.as_bytes(),
        i: 0,
    };
    let e = c.or();
    c.ws();
    assert_eq!(c.i, c.s.len(), "trailing input in {cond}");
    e
}

/// The bits each instruction set's buckets are keyed by (hi, lo).
fn bucket_bits(table: &str) -> (u32, u32) {
    match table {
        "A32" => (27, 20),
        "T16" => (15, 8),
        _ => (31, 20),
    }
}

pub fn main(dest: &std::path::Path) {
    let src = std::fs::read_to_string("tables/aarch32.txt").unwrap();
    let (mut encs, mut rules) = parse(&src);
    let decode = std::fs::read_to_string("tables/aarch32-decode.txt").unwrap();
    supplement(&decode, &mut encs, &mut rules);
    let mut out = String::new();
    let mut conds: Vec<String> = Vec::new();
    // What the encodings refer to by index, each once (see src/lib.rs's
    // `Encoding`): their names and templates in one string, and their
    // features, aliases, operands, and fields in tables of their own.
    // The rules, by ID; a template's references to them (`%{Rd__4}`) are
    // a character each, U+0100 + the rule's index (see src/format.rs).
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    rules.dedup_by(|a, b| a.id == b.id);
    let rule_index: std::collections::HashMap<&str, usize> = rules
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id.as_str(), i))
        .collect();
    assert!(rules.len() < 0x700, "rule references are U+0100..=U+07FF");
    let encode = |template: &str| -> String {
        assert!(template.is_ascii(), "{template}");
        let mut out = String::with_capacity(template.len());
        let mut rest = template;
        while let Some(at) = rest.find("%{") {
            out.push_str(&rest[..at]);
            let end = rest[at..].find('}').map_or(rest.len(), |e| at + e);
            let id = &rest[at + 2..end];
            // (An ID no rule has: an index past them, which formats as
            // nothing, as the ID did.)
            let i = rule_index.get(id).copied().unwrap_or(rules.len());
            out.push(char::from_u32(0x100 + i as u32).unwrap());
            rest = &rest[(end + 1).min(rest.len())..];
        }
        out.push_str(rest);
        out
    };
    // Templates once each.
    let mut templates: std::collections::HashMap<String, (usize, usize)> =
        std::collections::HashMap::new();
    let mut text = String::new();
    let mut features: Vec<String> = Vec::new();
    let mut alias_lists: Vec<String> = Vec::new();
    let mut operand_lists: Vec<String> = Vec::new();
    let mut field_lists: Vec<String> = Vec::new();
    fn intern(list: &mut Vec<String>, item: String) -> usize {
        list.iter().position(|x| *x == item).unwrap_or_else(|| {
            list.push(item);
            list.len() - 1
        })
    }
    // Every encoding in one table (A32, then T16, then T32), each set's
    // buckets indexing it: an encoding's index is its opcode.
    let order = ordered(&encs);
    writeln!(
        out,
        "pub(crate) static ENCODINGS: [Encoding; {}] = [",
        order.len()
    )
    .unwrap();
    let mut buckets_out = String::new();
    let mut first = 0usize;
    for (table, keep) in [
        ("A32", (|e: &Enc| e.iset == "A32") as fn(&Enc) -> bool),
        ("T16", |e: &Enc| e.iset == "T32" && e.width == 16),
        ("T32", |e: &Enc| e.iset == "T32" && e.width == 32),
    ] {
        let list: Vec<&Enc> = encs.iter().filter(|e| keep(e)).collect();
        // Each encoding's condition's index (`NONE`, u16::MAX: none), for
        // the buckets.
        let mut conds_of: Vec<u16> = Vec::new();
        for e in &list {
            let (m, v) = mask_value(&e.bits);
            let (sm, sv) = if e.sb.is_empty() {
                (0, 0)
            } else {
                mask_value(&e.sb)
            };
            let (cond, _) = full_condition(e, &rules);
            conds_of.push(cond.map_or(u16::MAX, |c| {
                let code = compile(&c);
                let n = conds.iter().position(|x| *x == code).unwrap_or_else(|| {
                    conds.push(code);
                    conds.len() - 1
                });
                n as u16
            }));
            let aliases: Vec<String> = e.aliases.iter().map(|a| format!("{a:?}")).collect();
            // Operands: their fields' bits (hi, lo), most significant
            // first; those of fields the encoding doesn't have, left out.
            let operands: Vec<String> = e
                .operands
                .iter()
                .filter_map(|(display, names)| {
                    let bits: Option<Vec<String>> = names
                        .iter()
                        .map(|n| {
                            e.fields
                                .iter()
                                .find(|f| f.0 == *n)
                                .map(|f| format!("({}, {})", f.1.0, f.1.1))
                        })
                        .collect();
                    Some(format!("({display:?}, &[{}])", bits?.join(", ")))
                })
                .collect();
            let fields: Vec<String> = e
                .fields
                .iter()
                .map(|(n, (h, l))| format!("({n:?}, {h}, {l})"))
                .collect();
            let name_at = text.len();
            text.push_str(&e.name);
            let asm = encode(&e.asm);
            let (asm_at, asm_len) = *templates.entry(asm).or_insert_with_key(|asm| {
                let at = text.len();
                text.push_str(asm);
                (at, asm.len())
            });
            assert!(e.name.len() <= 255 && asm_len <= 0xFFFF && text.len() <= u32::MAX as usize);
            let feature = intern(&mut features, format!("{:?}", e.feat));
            let aliases = intern(&mut alias_lists, format!("&[{}]", aliases.join(", ")));
            let operands = intern(&mut operand_lists, format!("&[{}]", operands.join(", ")));
            let fields = intern(&mut field_lists, format!("&[{}]", fields.join(", ")));
            writeln!(
                out,
                "    Encoding {{ name_at: {name_at}, name_len: {}, mask: {m:#x}, value: {v:#x}, sb_mask: {sm:#x}, sb_value: {sv:#x}, feature: {feature}, asm_at: {asm_at}, asm_len: {}, aliases: {aliases}, operands: {operands}, fields: {fields} }},",
                e.name.len(),
                asm_len,
            )
            .unwrap();
        }
        // Buckets: for each value of the key bits, the encodings that can
        // match, most fixed bits first (then in table order).
        let (hi, lo) = bucket_bits(table);
        let n = 1u32 << (hi - lo + 1);
        let key_mask = (((1u64 << (hi - lo + 1)) - 1) as u32) << lo;
        let mut buckets: Vec<Vec<(u32, u32, u16, u16)>> = Vec::new();
        for k in 0..n {
            let kv = k << lo;
            let mut ids: Vec<(u32, usize)> = list
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    let (m, v) = mask_value(&e.bits);
                    (kv ^ v) & m & key_mask == 0
                })
                .map(|(i, e)| (mask_value(&e.bits).0.count_ones(), i))
                .collect();
            ids.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            // Bit 15: no later encoding in the bucket can match a word
            // whose fixed bits this one's match, so its condition failing
            // ends the search (a word that is UNDEFINED, say).
            let bits: Vec<(u32, u32)> = ids
                .iter()
                .map(|&(_, i)| mask_value(&list[i].bits))
                .collect();
            let bucket = ids
                .iter()
                .enumerate()
                .map(|(j, &(_, i))| {
                    let (m, v) = bits[j];
                    let last = bits[j + 1..].iter().all(|&(m2, v2)| (v ^ v2) & m & m2 != 0);
                    let id = (first + i) as u16;
                    assert!(id < 0x8000);
                    // (The bits the Arm ARM requires besides, a Q
                    // register's even number: in the candidate's test.)
                    let (_, (rm, rv)) = full_condition(list[i], &rules);
                    (
                        m | rm,
                        v | rv,
                        conds_of[i],
                        if last { id | 0x8000 } else { id },
                    )
                })
                .collect();
            buckets.push(bucket);
        }
        // All the buckets in one array, and where each starts (the last,
        // the end).
        let mut starts = vec![0usize];
        for b in &buckets {
            starts.push(starts.last().unwrap() + b.len());
        }
        assert!(*starts.last().unwrap() <= 0xFFFF);
        let flat: Vec<String> = buckets
            .concat()
            .iter()
            .map(|&(m, v, cond, id)| {
                let cond = if cond == u16::MAX {
                    "NONE".to_string()
                } else {
                    cond.to_string()
                };
                format!("({m:#x}, {v:#x}, {cond}, {id})")
            })
            .collect();
        writeln!(
            buckets_out,
            "pub(crate) static {table}_BUCKETS: [(u32, u32, u16, u16); {}] = [{}];",
            flat.len(),
            flat.join(", ")
        )
        .unwrap();
        writeln!(
            buckets_out,
            "pub(crate) static {table}_STARTS: [u16; {}] = {starts:?};",
            starts.len()
        )
        .unwrap();
        writeln!(
            buckets_out,
            "pub(crate) const {table}_KEY: (u32, u32) = ({lo}, {:#x});",
            (1u32 << (hi - lo + 1)) - 1
        )
        .unwrap();
        writeln!(
            buckets_out,
            "pub(crate) const {table}_START: usize = {first};"
        )
        .unwrap();
        first += list.len();
    }
    writeln!(out, "];").unwrap();
    out.push_str(&buckets_out);
    semantics(&order, &rules, &mut out);
    writeln!(out, "pub(crate) static TEXT: &str = {text:?};").unwrap();
    for (name, ty, list) in [
        ("FEATURES", "&str", &features),
        ("ALIASES", "&[&str]", &alias_lists),
        ("OPERANDS", "&[(&str, &[(u8, u8)])]", &operand_lists),
        ("FIELDS", "&[(&str, u8, u8)]", &field_lists),
    ] {
        assert!(list.len() < 0xFFFF);
        writeln!(
            out,
            "pub(crate) static {name}: [{ty}; {}] = [{}];",
            list.len(),
            list.join(", ")
        )
        .unwrap();
    }
    assert!(conds.len() < 0xFFFF);
    let names: Vec<String> = (0..conds.len()).map(|n| format!("cond_{n}")).collect();
    writeln!(
        out,
        "pub(crate) static CONDS: [fn(u32) -> bool; {}] = [{}];",
        conds.len(),
        names.join(", ")
    )
    .unwrap();
    for (n, code) in conds.iter().enumerate() {
        writeln!(out, "#[allow(unused_parens, clippy::nonminimal_bool, clippy::precedence)]\nfn cond_{n}(w: u32) -> bool {{ {code} }}").unwrap();
    }
    // An index of the rules by a hash of their IDs (open addressing,
    // twice as many slots as rules): `rule` finds one in a step or two
    // rather than a binary search of string comparisons.
    let slots = (rules.len() * 2).next_power_of_two().max(16);
    let mut index = vec![u16::MAX; slots];
    for (i, r) in rules.iter().enumerate() {
        let mut s = rule_hash(&r.id) as usize & (slots - 1);
        while index[s] != u16::MAX {
            s = (s + 1) & (slots - 1);
        }
        index[s] = u16::try_from(i).unwrap();
    }
    writeln!(
        out,
        "pub(crate) static RULE_INDEX: [u16; {slots}] = {index:?};"
    )
    .unwrap();
    writeln!(out, "pub(crate) static RULES: [Rule; {}] = [", rules.len()).unwrap();
    for r in &rules {
        let alts: Vec<String> = r
            .alts
            .iter()
            .map(|(n, t)| format!("({n:?}, {t:?})"))
            .collect();
        writeln!(
            out,
            "    Rule {{ id: {:?}, display: {:?}, text: {:?}, alts: &[{}] }},",
            r.id,
            r.display,
            r.text,
            alts.join(", ")
        )
        .unwrap();
    }
    writeln!(out, "];").unwrap();
    std::fs::write(dest, out).unwrap();
}

/// The hash `rule` indexes rule IDs by (FNV-1a; src/lib.rs's `rule_hash`).
fn rule_hash(id: &str) -> u32 {
    id.bytes().fold(0x811c_9dc5u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

/// The encodings in opcode order: A32, then T16, then T32.
fn ordered(encs: &[Enc]) -> Vec<&Enc> {
    let mut out: Vec<&Enc> = encs.iter().filter(|e| e.iset == "A32").collect();
    out.extend(encs.iter().filter(|e| e.iset == "T32" && e.width == 16));
    out.extend(encs.iter().filter(|e| e.iset == "T32" && e.width == 32));
    out
}

/// An operand of a machine instruction, as the generator classifies it
/// (src/operand.rs's `Spec`): its kind, a parameter, its fields' bits, and
/// where the template shows it.
#[derive(Clone, Debug)]
struct Spec {
    kind: &'static str,
    param: u32,
    fields: Vec<(u32, u32)>,
    /// Its place in the template (for the order of operands).
    at: usize,
    display: String,
}

// (src/operand.rs's `Transform`s and `Layout`s, by number.)
const PLAIN: u32 = 0;
const TIMES2: u32 = 1;
const TIMES4: u32 = 2;
const PLUS1: u32 = 3;
const ZERO_IS_32: u32 = 4;
const MOD_IMM_A32: u32 = 5;
const MOD_IMM_T32: u32 = 6;
/// (A `Transform`'s flags: a field a relocation fills, MOVW's and MOVT's.)
const MOVE_LOW: u32 = 0x10;
const MOVE_HIGH: u32 = 0x20;

/// Label layouts (src/operand.rs's `Layout`).
const LAYOUTS: &[&str] = &[
    "A32Branch",
    "A32BranchExchange",
    "T32Branch",
    "T32BranchExchange",
    "T32ConditionalBranch",
    "T16ConditionalBranch",
    "T16Branch",
    "T16CompareBranch",
    "A32Literal",
    "A32LiteralSplit",
    "T32Literal",
    "LiteralTimes4",
    "LiteralTimes2",
    "T16Literal",
    "A32AddressAdd",
    "A32AddressSubtract",
    "T32AddressAdd",
    "T32AddressSubtract",
];

fn layout(name: &str) -> u32 {
    LAYOUTS.iter().position(|l| *l == name).unwrap() as u32
}

const GPRS: &[&str] = &[
    "<Rd>", "<Rn>", "<Rm>", "<Rt>", "<Rs>", "<Ra>", "<RdLo>", "<RdHi>", "<Rdn>", "<Rdm>", "<Rt2>",
];

/// The rule a template refers to for each display, and where first.
fn template_refs<'a>(asm: &str, rules: &'a [Rule]) -> Vec<(usize, &'a Rule)> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(p) = asm[at..].find("%{") {
        let start = at + p + 2;
        let end = asm[start..].find('}').map_or(asm.len(), |e| start + e);
        let id = &asm[start..end];
        if let Some(r) = rules.iter().find(|r| r.id == id) {
            out.push((at + p, r));
        }
        at = end;
    }
    out
}

/// Where the template first shows `display` (`usize::MAX`: not at all).
fn position(asm: &str, rules: &[Rule], display: &str) -> usize {
    match display {
        "!" => asm
            .find("{!}")
            .or_else(|| asm.find('!'))
            .unwrap_or(usize::MAX),
        "+/-" => ["{-}", "{+/-}", "{+}"]
            .iter()
            .filter_map(|t| asm.find(t))
            .min()
            .unwrap_or(usize::MAX),
        _ => template_refs(asm, rules)
            .iter()
            .find(|(_, r)| r.display == display)
            .map_or(usize::MAX, |(p, _)| *p),
    }
}

/// The display of the operand the template writes right after a sign
/// (`{-}%{Rm}`, `#{-}%{imm}`).
fn signed_display(asm: &str, rules: &[Rule]) -> Option<String> {
    for t in ["{-}%{", "{+/-}%{", "{+}%{"] {
        if let Some(p) = asm.find(t) {
            let start = p + t.len();
            let end = asm[start..].find('}')? + start;
            let id = &asm[start..end];
            return rules.iter().find(|r| r.id == id).map(|r| r.display.clone());
        }
    }
    None
}

fn field(e: &Enc, name: &str) -> Option<(u32, u32)> {
    e.fields.iter().find(|f| f.0 == name).map(|f| f.1)
}

/// A label's layout, and its fields in the layout's order.
fn label_layout(e: &Enc) -> (u32, Vec<(u32, u32)>) {
    let n = e.name.as_str();
    let f = |x: &str| field(e, x).unwrap_or_else(|| panic!("{n}: no field {x}"));
    let has = |x: &str| field(e, x).is_some();
    let (l, names): (&str, Vec<&str>) = match n {
        "B_A1" | "BL_i_A1" => ("A32Branch", vec!["imm24"]),
        "BL_i_A2" => ("A32BranchExchange", vec!["imm24", "H"]),
        "B_T4" | "BL_i_T1" => ("T32Branch", vec!["S", "J1", "J2", "imm10", "imm11"]),
        "BL_i_T2" => (
            "T32BranchExchange",
            vec!["S", "J1", "J2", "imm10H", "imm10L"],
        ),
        "B_T3" => (
            "T32ConditionalBranch",
            vec!["S", "J2", "J1", "imm6", "imm11"],
        ),
        "B_T1" => ("T16ConditionalBranch", vec!["imm8"]),
        "B_T2" => ("T16Branch", vec!["imm11"]),
        "CBZ_T1" | "CBNZ_T1" => ("T16CompareBranch", vec!["i", "imm5"]),
        "ADR_A1" => ("A32AddressAdd", vec!["imm12"]),
        "ADR_A2" => ("A32AddressSubtract", vec!["imm12"]),
        "ADR_T1" | "LDR_l_T1" => ("T16Literal", vec!["imm8"]),
        "ADR_T3" => ("T32AddressAdd", vec!["i", "imm3", "imm8"]),
        "ADR_T2" => ("T32AddressSubtract", vec!["i", "imm3", "imm8"]),
        _ if has("imm4H") => ("A32LiteralSplit", vec!["U", "imm4H", "imm4L"]),
        _ if has("imm12") && e.iset == "A32" => ("A32Literal", vec!["U", "imm12"]),
        _ if has("imm12") => ("T32Literal", vec!["U", "imm12"]),
        _ if n.starts_with("VLDR") && n.ends_with("_H") => ("LiteralTimes2", vec!["U", "imm8"]),
        _ if has("imm8") => ("LiteralTimes4", vec!["U", "imm8"]),
        _ => panic!("{n}: a label of no known layout"),
    };
    (layout(l), names.iter().map(|x| f(x)).collect())
}

/// An immediate's transform (and flags), by its encoding and display.
fn transform(e: &Enc, display: &str) -> u32 {
    let n = e.name.as_str();
    let has = |x: &str| field(e, x).is_some();
    match display {
        "<const>" if e.iset == "A32" => MOD_IMM_A32,
        "<const>" => MOD_IMM_T32,
        "<width>" if has("widthm1") => PLUS1,
        "<imm16>" if n.starts_with("MOVT") => MOVE_HIGH,
        "<imm16>" if n == "MOV_i_A2" || n == "MOV_i_T3" => MOVE_LOW,
        "<imm>" if n.starts_with("SSAT") => PLUS1,
        "<imm>" | "<amount>" if n.starts_with("PKHTB") => ZERO_IS_32,
        "<amount>" if n.contains("_ASR") => ZERO_IS_32,
        "<imm>" if n.starts_with("VLDR") || n.starts_with("VSTR") => {
            if n.ends_with("_H") {
                TIMES2
            } else {
                TIMES4
            }
        }
        "<imm>" if n.starts_with("LDC") || n.starts_with("STC") => TIMES4,
        "<imm>" | "<imm8>"
            if matches!(
                n,
                "LDR_i_T1"
                    | "STR_i_T1"
                    | "LDR_i_T2"
                    | "STR_i_T2"
                    | "ADD_SP_i_T1"
                    | "ADD_SP_i_T2"
                    | "SUB_SP_i_T1"
                    | "STREX_T1"
                    | "LDREX_T1"
            ) || n.starts_with("LDRD_i_T1")
                || n.starts_with("STRD_i_T1") =>
        {
            TIMES4
        }
        "<imm7>" if n.starts_with("ADD_SP_i_T2") || n.starts_with("SUB_SP_i_T1") => TIMES4,
        "<imm>" if matches!(n, "LDRH_i_T1" | "STRH_i_T1") => TIMES2,
        _ => PLAIN,
    }
}

/// Whether an encoding is Advanced SIMD's or floating point's, whose
/// immediates and choices aren't interpreted (their fields' bits).
fn simd(e: &Enc) -> bool {
    let n = e.name.as_str();
    (n.starts_with('V')
        || n.starts_with("AES")
        || n.starts_with("SHA")
        || n.starts_with("FLDM")
        || n.starts_with("FSTM"))
        && !(n.starts_with("VLDR") || n.starts_with("VSTR"))
}

/// A template operand: its display, its fields' bits, and their names.
type Operand = (String, Vec<(u32, u32)>, Vec<String>);

/// The machine instruction operands of encoding `e`.
fn specs(e: &Enc, rules: &[Rule]) -> Vec<Spec> {
    let n = e.name.as_str();
    let asm = e.asm.as_str();
    let refs = template_refs(asm, rules);
    let rule_of = |display: &str| refs.iter().find(|(_, r)| r.display == display).map(|x| x.1);
    // The template's operands, from the "in" lines: display, fields.
    let mut ins: Vec<Operand> = Vec::new();
    for (display, names) in &e.operands {
        let bits: Option<Vec<(u32, u32)>> = names.iter().map(|x| field(e, x)).collect();
        if let Some(bits) = bits {
            ins.push((display.clone(), bits, names.clone()));
        }
    }
    let get = |ins: &[Operand], d: &str| ins.iter().find(|x| x.0 == d).cloned();
    let mut out: Vec<Spec> = Vec::new();
    let mut taken: Vec<String> = Vec::new();
    let spec = |kind: &'static str, param: u32, fields: Vec<(u32, u32)>, display: &str| Spec {
        kind,
        param,
        fields,
        at: position(asm, rules, display),
        display: display.into(),
    };
    let has_index = ins.iter().any(|x| x.0 == "<index>");
    // A sign: of an immediate or a label (merged into it), or of an index
    // register (an operand of its own).
    let sign = get(&ins, "+/-");
    let signed = signed_display(asm, rules);
    let label = get(&ins, "<label>").is_some() || refs.iter().any(|(_, r)| r.display == "<label>");
    if label {
        let (l, fields) = label_layout(e);
        out.push(spec("Label", l, fields, "<label>"));
        taken.push("<label>".into());
        // (The literal layouts read U themselves.)
        if LAYOUTS[l as usize].contains("Literal") && !n.contains("_T1") || n == "LDR_l_T2" {
            taken.push("+/-".into());
        }
        if field(e, "U").is_some() && LAYOUTS[l as usize].contains("Literal") {
            taken.push("+/-".into());
        }
    }
    // Shifts: a type and an amount, or a type and a register.
    if let Some(shift) = get(&ins, "<shift>") {
        if let Some(amount) = get(&ins, "<amount>") {
            let one = shift.1.len() == 1 && shift.1[0].0 == shift.1[0].1;
            let mut fields = shift.1.clone();
            fields.extend(amount.1);
            out.push(spec("Shift", u32::from(one), fields, "<shift>"));
            taken.push("<amount>".into());
        } else if let Some(rs) = get(&ins, "<Rs>") {
            let mut fields = shift.1.clone();
            fields.extend(rs.1);
            out.push(spec("RegisterShift", 0, fields, "<shift>"));
            taken.push("<Rs>".into());
        } else {
            // (A32's register offsets: the amount in imm5, which no "in"
            // line gives.)
            match field(e, "imm5") {
                Some(imm5) if shift.1.len() == 1 => {
                    let mut fields = shift.1.clone();
                    fields.push(imm5);
                    out.push(spec("Shift", 0, fields, "<shift>"));
                }
                _ => out.push(spec("Field", 0, shift.1.clone(), "<shift>")),
            }
        }
        taken.push("<shift>".into());
    }
    for (display, bits, names) in &ins {
        if taken.contains(display) {
            continue;
        }
        let d = display.as_str();
        let rule = rule_of(d);
        let choice = rule.is_some_and(|r| r.text.is_none());
        let s = match d {
            "+/-" => {
                // Merged into the immediate it signs, if any.
                match &signed {
                    Some(s) if !GPRS.contains(&s.as_str()) && s != "<label>" => continue,
                    _ => spec("Subtract", 0, bits.clone(), d),
                }
            }
            "!" => spec("Writeback", 0, bits.clone(), d),
            "<c>" | "<cond>" => spec("Condition", 0, bits.clone(), d),
            "<Rt2>" if get(&ins, "<Rt>").is_some_and(|r| r.1 == *bits) => {
                spec("GprNext", 0, bits.clone(), d)
            }
            // (Rm given twice, the second a copy: REV's, CLZ's.)
            "<Rm>" if matches!(n, "REV_T2" | "REV16_T2" | "REVSH_T2" | "RBIT_T1" | "CLZ_T1") => {
                let mut fields = bits.clone();
                fields.push((19, 16));
                spec("Gpr", 1, fields, d)
            }
            "<Rdm>" if n == "ADD_SP_r_T1" => spec("Gpr", 0, vec![(7, 7), (2, 0)], d),
            "<spec_reg>" if field(e, "R").is_some() => {
                spec("Field", 0, vec![field(e, "R").unwrap(), bits[0]], d)
            }
            _ if GPRS.contains(&d) => spec("Gpr", 0, bits.clone(), d),
            "<Sm1>" if get(&ins, "<Sm>").is_some_and(|r| r.1 == *bits) => {
                spec("SregNext", 0, bits.clone(), d)
            }
            "<Sd>" | "<Sn>" | "<Sm>" | "<Sdm>" | "<Sm1>" if !has_index => {
                spec("Sreg", 0, bits.clone(), d)
            }
            "<Dd>" | "<Dn>" | "<Dm>" | "<Ddm>" if !has_index => spec("Dreg", 0, bits.clone(), d),
            // (Not VDUP's Q, which is fixed: the register is D:Vd.)
            "<Qd>" | "<Qn>" | "<Qm>" => spec(
                "Qreg",
                0,
                bits.iter()
                    .zip(names)
                    .filter(|(_, x)| *x != "Q")
                    .map(|(b, _)| *b)
                    .collect(),
                d,
            ),
            "<width>" if names.iter().any(|x| x == "msb") => {
                // (The msb, then the lsb: the width is their difference.)
                let mut fields = bits.clone();
                fields.extend(["lsb", "imm3", "imm2"].iter().filter_map(|x| field(e, x)));
                spec("BitfieldWidth", 0, fields, d)
            }
            _ if choice || simd(e) => spec("Field", 0, bits.clone(), d),
            _ => {
                let t = transform(e, d);
                // Signed by U, if the template signs it.
                if sign.is_some() && signed.as_deref() == Some(d) {
                    let mut fields = vec![field(e, "U").unwrap()];
                    fields.extend(bits.iter().copied());
                    spec("SignedImmediate", t, fields, d)
                } else {
                    spec("Immediate", t, bits.clone(), d)
                }
            }
        };
        out.push(s);
    }
    // What the template shows that no "in" line gives: register lists,
    // T32's long branches' labels (above), IT's mask.
    for (_, r) in &refs {
        let d = r.display.as_str();
        if out.iter().any(|s| s.display == d) || ins.iter().any(|x| x.0 == d) {
            continue;
        }
        let f = |x: &str| field(e, x);
        let s = match d {
            "<registers>" | "<registers_with_pc>" | "<registers_without_pc>"
                if f("register_list").is_some() =>
            {
                let mut fields = vec![f("register_list").unwrap()];
                // (An extra bit: LR's, the PC's; or the PC implied.)
                let mut param = 0;
                for (x, reg) in [("P", 15), ("M", 14)] {
                    if let Some(b) = f(x)
                        && e.iset == "T32"
                        && b.0 == b.1
                        && b.0 > f("register_list").unwrap().0
                    {
                        // (T16: one bit above an 8-bit list.)
                        fields.push(b);
                        param = param << 4 | reg;
                    } else if let Some(b) = f(x)
                        && b.0 == b.1
                        && e.width == 32
                        && e.iset == "T32"
                    {
                        fields.push(b);
                        param = param << 4 | reg;
                    }
                }
                // (PUSH's bit 8 is LR's, POP's the PC's.)
                if n.starts_with("PUSH") {
                    fields.truncate(1);
                    fields.push(f("M").unwrap());
                    param = 14;
                } else if n.starts_with("POP") {
                    fields.truncate(1);
                    fields.push(f("P").unwrap());
                    param = 15;
                }
                if d == "<registers_with_pc>" {
                    param = 0xFF;
                }
                spec("List", param, fields, d)
            }
            "<registers>" | "<dreglist>" | "<sreglist>" | "<list>"
                if f("imm8").is_some()
                    && (n.starts_with("VLDM")
                        || n.starts_with("VSTM")
                        || n.starts_with("VPUSH")
                        || n.starts_with("VPOP")
                        || n.starts_with("FLDM")
                        || n.starts_with("FSTM")) =>
            {
                // D registers (size 11) as D:Vd, two words each; S as Vd:D.
                let double = field(e, "size").is_some_and(|_| {
                    let s = e.bits.as_bytes();
                    let (hi, lo) = field(e, "size").unwrap();
                    let at = |b: u32| s[(e.width - 1 - b) as usize];
                    at(hi) == b'1' && at(lo) == b'1'
                }) || d == "<dreglist>";
                let fields = if double {
                    vec![f("D").unwrap(), f("Vd").unwrap(), f("imm8").unwrap()]
                } else {
                    vec![f("Vd").unwrap(), f("D").unwrap(), f("imm8").unwrap()]
                };
                spec("VfpList", u32::from(double), fields, d)
            }
            "<list>" | "<registers>" if n.starts_with("VTB") => spec(
                "Field",
                0,
                ["N", "Vn", "len"].iter().filter_map(|x| f(x)).collect(),
                d,
            ),
            "<list>" | "<registers>" => spec(
                "Field",
                0,
                ["D", "Vd", "T", "itype"]
                    .iter()
                    .filter_map(|x| f(x))
                    .collect(),
                d,
            ),
            "<cond>" if n == "IT_T1" => spec("Condition", 0, vec![f("firstcond").unwrap()], d),
            "<x>" if n == "IT_T1" => spec("Field", 0, vec![f("mask").unwrap()], d),
            "<imm>" | "<type>" | "<y>" | "<z>" | "<size>" | "<dt>" | "<fbits>" => continue,
            _ => continue,
        };
        out.push(s);
    }
    // (Fields given twice: once is enough; the List's extras are its own.)
    out.sort_by_key(|s| s.at);
    // The other bits that matter, which no "in" line gives (CPS's flags and
    // mode, VCVT's fbits, VMOV's imm4, VSHLL's shift, VLD3's and
    // VST3's lane): an operand of their own, last.
    let other = other_bits(e, &out);
    if other != 0 {
        let mut fields = Vec::new();
        let mut b = 31i32;
        while b >= 0 {
            if other >> b & 1 == 1 {
                let hi = b;
                while b >= 0 && other >> b & 1 == 1 {
                    b -= 1;
                }
                fields.push((hi as u32, (b + 1) as u32));
            } else {
                b -= 1;
            }
        }
        out.push(Spec {
            kind: "Field",
            param: 1,
            fields,
            at: usize::MAX,
            display: "other".into(),
        });
    }
    out
}

/// How control leaves an encoding (src/isa.rs's `FlowKind`): its kind
/// and the low bits of the fields it depends on (crates/analysis/flow's
/// former `arm32_flow`, by name here, not at run time).
fn flow(e: &Enc) -> (&'static str, u32, u32) {
    let n = e.name.as_str();
    let lo = |x: &str| field(e, x).map_or(0, |f| f.1);
    if n.starts_with("BL_i") {
        return ("Call", 0, 0);
    }
    if n.starts_with("BLX_r") {
        return ("CallRegister", lo("Rm"), 0);
    }
    if n == "B_T1" || n == "B_T3" {
        return ("ConditionalJump", 0, 0);
    }
    if n.starts_with("B_") {
        return ("Jump", 0, 0);
    }
    if n.starts_with("CBZ") || n.starts_with("CBNZ") {
        return ("ConditionalJump", 0, 0);
    }
    if n.starts_with("BX_") {
        return ("BranchExchange", lo("Rm"), 0);
    }
    if n.starts_with("TBB") || n.starts_with("TBH") {
        return ("Table", 0, 0);
    }
    if n.starts_with("UDF") || n.starts_with("BKPT") {
        return ("Trap", 0, 0);
    }
    if n.starts_with("SVC") {
        return ("SystemCall", 0, 0);
    }
    if n.starts_with("POP") || n.starts_with("LDM") {
        let list = field(e, "register_list");
        let pc = match list {
            Some((15, 0)) => Some(15),
            _ if e.iset == "T32" => field(e, "P").map(|f| f.0),
            _ => None,
        };
        if let Some(pc) = pc {
            return ("LoadMultiple", pc, 0);
        }
    }
    if (n.starts_with("LDR_i") || n.starts_with("LDR_r") || n.starts_with("LDR_l"))
        && field(e, "Rt").is_some()
    {
        return ("LoadPc", lo("Rt"), lo("Rn"));
    }
    if ["ERET", "RFE", "SUBS_PC"].iter().any(|x| n.starts_with(x)) {
        return ("ExceptionReturn", 0, 0);
    }
    if n.starts_with("HVC") || n.starts_with("SMC") {
        return ("SystemCall", 0, 0);
    }
    if n.starts_with("MOV_r") && e.width == 32 && field(e, "Rd").is_some() {
        return ("MovePc", lo("Rd"), lo("Rm"));
    }
    if n == "MOV_r_T1" {
        return ("MovePcNarrow", 0, 0);
    }
    if n == "ADD_r_T2" {
        return ("ComputePcNarrow", 0, 0);
    }
    // A32's data processing: a write of the PC is a jump (T32's is
    // UNPREDICTABLE, or another encoding).
    let computes = [
        "ADD", "SUB", "RSB", "AND", "ORR", "EOR", "BIC", "ADC", "SBC", "RSC", "MVN", "MOV_i",
        "MOVS", "ADR",
    ];
    if e.iset == "A32" && computes.iter().any(|c| n.starts_with(c)) && field(e, "Rd").is_some() {
        // (Setting flags, the return from an exception.)
        let exception = n.split('_').next().is_some_and(|m| m.ends_with('S'));
        return ("ComputePc", lo("Rd"), u32::from(exception));
    }
    ("Next", 0, 0)
}

/// A 16-bit encoding's 32-bit equivalent (outside an IT block, and inside
/// one), and for each of its operands where the 16-bit one's comes from:
/// src/encode.rs's `Source`s.
fn partner(
    narrow: &Enc,
    narrow_specs: &[Spec],
    order: &[&Enc],
    all_specs: &[Vec<Spec>],
    inside: bool,
) -> Option<(usize, Vec<String>)> {
    let n = narrow.name.as_str();
    let (base, _) = n.split_once("_T").unwrap_or((n, ""));
    // Flag-setting outside an IT block, as its S alias says.
    let mnemonic = base.split('_').next().unwrap();
    let flags = narrow
        .aliases
        .iter()
        .zip(&narrow.alias_outside_it)
        .any(|(a, &outside)| outside && a.starts_with(&format!("{mnemonic}S")));
    let rest = &base[mnemonic.len()..];
    let wanted: Vec<String> = match n {
        "PUSH_T1" => vec!["STMDB".into()],
        "POP_T1" => vec!["LDM".into()],

        _ if flags && !inside => vec![format!("{mnemonic}S{rest}")],
        _ if flags => vec![base.to_string()],
        _ => vec![base.to_string()],
    };
    let candidates: Vec<usize> = order
        .iter()
        .enumerate()
        .filter(|(_, w)| w.iset == "T32" && w.width == 32)
        .filter(|(_, w)| {
            let (b, suffix) = w.name.split_once("_T").unwrap_or((&w.name, ""));
            // (`_AS`: an encoding the A-profile has, as the 16-bit one.)
            let suffix = suffix
                .strip_suffix("_AS")
                .filter(|_| n.ends_with("_AS"))
                .unwrap_or(suffix);
            wanted.iter().any(|x| x == b) && suffix.chars().all(|c| c.is_ascii_digit())
        })
        .map(|(i, _)| i)
        .collect();
    let lit_sp = narrow.asm.contains("SP");
    let lit_zero = narrow.asm.contains("#0");
    let lit_bang = narrow.asm.contains("!,");
    'candidate: for c in candidates {
        let wide = &all_specs[c];
        let mut map = Vec::new();
        let mut used = vec![false; narrow_specs.len()];
        for w in wide {
            let find = |ds: &[&str]| {
                narrow_specs
                    .iter()
                    .position(|s| ds.contains(&s.display.as_str()))
            };
            let source = match (w.kind, w.display.as_str()) {
                (_, "<Rd>") => find(&["<Rd>", "<Rdn>", "<Rdm>"]),
                (_, "<Rn>") => find(&["<Rn>", "<Rdn>"]),
                (_, "<Rm>") => find(&["<Rm>", "<Rdm>"]),
                ("Immediate" | "SignedImmediate", _) => narrow_specs
                    .iter()
                    .position(|s| s.kind == "Immediate" || s.kind == "SignedImmediate"),
                (k, d) => narrow_specs
                    .iter()
                    .position(|s| s.display == d && s.kind == k)
                    .or_else(|| narrow_specs.iter().position(|s| s.kind == k && k == "List")),
            };
            let entry = match (source, w.kind, w.display.as_str()) {
                (Some(j), _, _) => {
                    used[j] = true;
                    format!("Source::Narrow({j})")
                }
                (None, "Gpr", "<Rd>" | "<Rn>") if lit_sp || n == "PUSH_T1" || n == "POP_T1" => {
                    "Source::Register(13)".into()
                }
                (None, "Writeback", _) if lit_bang || n == "PUSH_T1" || n == "POP_T1" => {
                    "Source::Writeback".into()
                }
                // (LDM's writes back where its register isn't listed.)
                (None, "Writeback", _) if n == "LDM_T1" => {
                    let at = |k: &str| narrow_specs.iter().position(|s| s.kind == k).unwrap();
                    format!("Source::WritebackUnlisted({}, {})", at("Gpr"), at("List"))
                }
                (None, "Shift", _) => "Source::NoShift".into(),
                (None, "Field", _) => "Source::Zero".into(),
                (None, "Immediate", _) if lit_zero || n.contains("_r_T1") => "Source::Zero".into(),
                (None, "RegisterShift", _) if n.starts_with("MOV_rr_T1_") => {
                    let t = ["LSL", "LSR", "ASR", "ROR"]
                        .iter()
                        .position(|x| n.ends_with(x))
                        .unwrap();
                    let rs = narrow_specs
                        .iter()
                        .position(|s| s.display == "<Rs>")
                        .unwrap();
                    used[rs] = true;
                    format!("Source::RegisterShift({t}, {rs})")
                }
                _ => continue 'candidate,
            };
            map.push(entry);
        }
        // Every narrow operand given to the wide encoding.
        if used.iter().all(|&u| u) {
            return Some((c, map));
        }
    }
    None
}

/// The opcodes, operand specs, flows, and 16-bit encodings' partners.
fn semantics(order: &[&Enc], rules: &[Rule], out: &mut String) {
    // Opcodes: each encoding's name, uppercased.
    writeln!(
        out,
        "/// Every opcode: an encoding of Arm's specification, by its name."
    )
    .unwrap();
    writeln!(out, "pub mod opcodes {{\n    use crate::Opcode;").unwrap();
    let mut names = std::collections::HashSet::new();
    for (i, e) in order.iter().enumerate() {
        let c = e.name.to_uppercase();
        assert!(names.insert(c.clone()), "two opcodes named {c}");
        writeln!(
            out,
            "    /// `{}`.\n    pub const {c}: Opcode = Opcode({i});",
            e.name
        )
        .unwrap();
    }
    writeln!(out, "}}").unwrap();
    writeln!(out, "pub(crate) const OPCODES: usize = {};", order.len()).unwrap();
    // Operand specs, each list once.
    let all: Vec<Vec<Spec>> = order.iter().map(|e| specs(e, rules)).collect();
    let mut lists: Vec<String> = Vec::new();
    let mut index = Vec::new();
    let mut max = 0;
    for (e, s) in order.iter().zip(&all) {
        max = max.max(s.len());
        let text: Vec<String> = s
            .iter()
            .map(|s| {
                let fields: Vec<String> = s
                    .fields
                    .iter()
                    .map(|(h, l)| format!("({h}, {l})"))
                    .collect();
                let param = if s.kind == "Label" {
                    format!("Layout::{} as u8", LAYOUTS[s.param as usize])
                } else {
                    s.param.to_string()
                };
                format!(
                    "Spec {{ kind: Kind::{}, param: {param}, fields: &[{}] }}",
                    s.kind,
                    fields.join(", ")
                )
            })
            .collect();
        let _ = e;
        let item = format!("&[{}]", text.join(", "));
        let k = lists.iter().position(|x| *x == item).unwrap_or_else(|| {
            lists.push(item);
            lists.len() - 1
        });
        index.push(k);
    }
    writeln!(out, "pub(crate) const MAX_SPECS: usize = {max};").unwrap();
    writeln!(
        out,
        "pub(crate) static SPEC_LISTS: [&[Spec]; {}] = [{}];",
        lists.len(),
        lists.join(", ")
    )
    .unwrap();
    writeln!(
        out,
        "pub(crate) static SPECS: [u16; {}] = {index:?};",
        index.len()
    )
    .unwrap();
    effects::write(order, &all, rules, out);
    // Flows.
    let flows: Vec<String> = order
        .iter()
        .map(|e| {
            let (k, a, b) = flow(e);
            format!("Flow(FlowKind::{k}, {a}, {b})")
        })
        .collect();
    writeln!(
        out,
        "pub(crate) static FLOWS: [Flow; {}] = [{}];",
        flows.len(),
        flows.join(", ")
    )
    .unwrap();
    // Partners.
    let t16: Vec<usize> = (0..order.len())
        .filter(|&i| order[i].iset == "T32" && order[i].width == 16)
        .collect();
    let mut partners = Vec::new();
    for &i in &t16 {
        let mut p = Vec::new();
        for inside in [false, true] {
            match partner(order[i], &all[i], order, &all, inside) {
                Some((c, map)) => {
                    eprintln!(
                        "{} ({}): {} {:?}",
                        order[i].name,
                        if inside { "in IT" } else { "outside" },
                        order[c].name,
                        map
                    );
                    p.push(format!("({c}, &[{}])", map.join(", ")));
                }
                None => {
                    eprintln!(
                        "{} ({}): none",
                        order[i].name,
                        if inside { "in IT" } else { "outside" }
                    );
                    p.push("(NO_PARTNER, &[])".into());
                }
            }
        }
        partners.push(format!("[{}]", p.join(", ")));
    }
    writeln!(
        out,
        "pub(crate) static PARTNERS: [[(u16, &[Source]); 2]; {}] = [{}];",
        partners.len(),
        partners.join(", ")
    )
    .unwrap();
    // The canonical values of bits no operand reads.
    let defaults: Vec<u32> = order
        .iter()
        .zip(&all)
        .map(|(e, s)| defaults(e, s))
        .collect();
    writeln!(
        out,
        "pub(crate) static DEFAULTS: [u32; {}] = {defaults:?};",
        defaults.len()
    )
    .unwrap();
    // Bits no operand reads (encoding choices), for review.
    for (e, s) in order.iter().zip(&all) {
        let free = unread(e, s);
        if free != 0 {
            eprintln!("unread {} {free:#010x} {}", e.name, e.asm);
        }
    }
}

/// The bits of encoding `e` that are neither fixed, should-be bits, nor
/// any of `specs`' fields.
fn unread(e: &Enc, specs: &[Spec]) -> u32 {
    let (m, _) = mask_value(&e.bits);
    let (sm, _) = if e.sb.is_empty() {
        (0, 0)
    } else {
        mask_value(&e.sb)
    };
    let mut covered = 0u32;
    for s in specs {
        for &(h, l) in &s.fields {
            covered |= (((1u64 << (h - l + 1)) - 1) as u32) << l;
        }
    }
    let width = if e.width == 16 { 0xFFFF } else { u32::MAX };
    width & !m & !sm & !covered
}

/// Encoding choices: bits no operand reads whose other values the
/// architecture calls UNPREDICTABLE or UNDEFINED (A32's condition of an
/// unconditional instruction, a literal's P and W, BLX's H, Advanced
/// SIMD's fixed sizes and Q).
fn choice_bits(e: &Enc) -> u32 {
    let n = e.name.as_str();
    let mut bits = 0;
    if e.iset == "A32" {
        bits |= 0xF000_0000;
    }
    if n.contains("_l_") || n.ends_with("_l") {
        bits |= 1 << 24 | 1 << 21;
    }
    if n == "BL_i_T2" {
        bits |= 1;
    }
    bits |= e.choices;
    if [
        "SHA", "AES", "VCNT", "VMVN_r", "VCVT_sh", "VCVT_hs", "VPADD_i", "VPADD_f",
    ]
    .iter()
    .any(|p| n.starts_with(p))
    {
        bits |= 0x000C_0040;
    }
    bits
}

/// The bits an operand of its own holds (see `specs`).
fn other_bits(e: &Enc, specs: &[Spec]) -> u32 {
    unread(e, specs) & !choice_bits(e)
}

/// The canonical value of bits no operand reads, where not 0: AL in an
/// unconditional A32 instruction's condition, LR in SUBS PC, LR's Rn, a
/// literal's P.
fn defaults(e: &Enc, specs: &[Spec]) -> u32 {
    let free = unread(e, specs);
    let mut d = 0;
    if e.iset == "A32" && free & 0xF000_0000 == 0xF000_0000 {
        d |= 0xE000_0000;
    }
    if e.name == "SUBS_PC_T5_AS" {
        d |= 0xE_0000;
    }
    // Fixed sizes and Q as LLVM encodes them: SHA's three-register forms
    // Q, its two-register ones size 0b10, VCVT's between half and single
    // precision size 0b01.
    if ["SHA1C", "SHA1M", "SHA1P", "SHA1SU0", "SHA256H", "SHA256SU1"]
        .iter()
        .any(|p| e.name.starts_with(p))
    {
        d |= 0x40 & free;
    }
    if ["SHA1H", "SHA1SU1", "SHA256SU0"]
        .iter()
        .any(|p| e.name.starts_with(p))
    {
        d |= 0x8_0000 & free;
    }
    if e.name.starts_with("VCVT_hs") || e.name.starts_with("VCVT_sh") {
        d |= 0x4_0000 & free;
    }
    // A literal's P: an offset, not post-indexed.
    let n = e.name.as_str();
    if (n.contains("_l_") || n.ends_with("_l")) && free & 1 << 24 != 0 {
        d |= 1 << 24;
    }
    d
}

/// The field values a choice's alternative is named for (src/format.rs's
/// `alt_bits`): (mask, value, width).
fn alt_bits(name: &str) -> Option<(u32, u32, u32)> {
    let name = match name.rfind("__") {
        Some(i) if name[i + 2..].bytes().all(|b| b.is_ascii_digit()) => &name[..i],
        _ => name,
    };
    let (body, _) = name.rsplit_once('_')?;
    let (mut m, mut v, mut width) = (0u32, 0u32, 0u32);
    let mut any = false;
    for part in body.split('_') {
        if !part.is_empty() && part.bytes().all(|b| matches!(b, b'0' | b'1' | b'x')) {
            for b in part.bytes() {
                m <<= 1;
                v <<= 1;
                if b != b'x' {
                    m |= 1;
                    v |= u32::from(b - b'0');
                }
                width += 1;
            }
            any = true;
        }
    }
    any.then_some((m, v, width))
}

/// Whether a choice has an alternative for `v` (of `width` bits), as
/// src/format.rs's `choice` picks one: one with syntax (not one whose
/// text is `UNPREDICTABLE`, the banked registers' R:M:M1 0 0 0111).
fn choice_has(r: &Rule, v: u32, width: u32) -> bool {
    let named = r.alts.iter().any(|(name, text)| {
        text != "UNPREDICTABLE" && alt_bits(name).is_some_and(|(m, b, w)| w <= width && v & m == b)
    });
    let by_place =
        r.alts.iter().all(|(name, _)| alt_bits(name).is_none()) && (v as usize) < r.alts.len();
    named || by_place
}

/// Applies tables/aarch32-decode.txt to the encodings and rules: what the
/// Arm ARM's decode pseudocode says that AARCHMRS doesn't carry. Its
/// lines:
///
/// ```text
/// # A comment.
/// NAME...                      encodings, by name (`VLD1_1_A1*`: those
///                              starting so), each matching at least one;
///   undefined EXPR             ... UNDEFINED when (ASL subset, with
///                              `UInt(slices)`, `+`, and `<` `>` `<=`
///                              `>=` on integers);
///   unpredictable EXPR         ... CONSTRAINED UNPREDICTABLE, with no
///                              assembler syntax, when (not decoded);
///   choice MASK                ... bits no operand reads whose other
///                              values are UNPREDICTABLE (hexadecimal).
/// values RULE                  a choice's alternatives' field values,
///   ID BITS                    ... each's (it is renamed for them);
///   + BITS TEXT                ... and alternatives of its own (a rule
///                              with text becomes a choice).
/// ```
fn supplement(src: &str, encs: &mut [Enc], rules: &mut [Rule]) {
    let mut names: Vec<String> = Vec::new();
    let mut rule: Option<usize> = None;
    for (number, line) in src.lines().enumerate() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = |what: &str| format!("tables/aarch32-decode.txt:{}: {what}", number + 1);
        if let Some(body) = line.strip_prefix("  ") {
            let (key, value) = body.split_once(' ').unwrap_or((body, ""));
            if let Some(r) = rule {
                let r = &mut rules[r];
                if key == "+" {
                    // (A rule with text becomes a choice.)
                    r.text = None;
                    let (bits, text) = value.split_once(' ').unwrap_or((value, ""));
                    r.alts.push((
                        format!("alt_{bits}_{}", text.replace(['#', ' '], "")),
                        text.into(),
                    ));
                } else {
                    let alt = r
                        .alts
                        .iter_mut()
                        .find(|a| a.0 == key)
                        .unwrap_or_else(|| panic!("{}", at("no such alternative")));
                    alt.0 = format!("alt_{value}_{}", alt.1);
                }
                continue;
            }
            let matching = encs.iter_mut().filter(|e| {
                names.iter().any(|n| match n.strip_suffix('*') {
                    Some(prefix) => e.name.starts_with(prefix),
                    None => e.name == *n,
                })
            });
            match key {
                "undefined" | "unpredictable" => {
                    compile(value);
                    for e in matching {
                        e.undefined.push(value.into());
                    }
                }
                "choice" => {
                    let bits = u32::from_str_radix(value.trim_start_matches("0x"), 16)
                        .unwrap_or_else(|_| panic!("{}", at("a mask")));
                    for e in matching {
                        e.choices |= bits;
                    }
                }
                _ => panic!("{}", at("unknown line")),
            }
            continue;
        }
        if let Some(id) = line.strip_prefix("values ") {
            rule = Some(
                rules
                    .iter()
                    .position(|r| r.id == id)
                    .unwrap_or_else(|| panic!("{}", at("no such rule"))),
            );
            continue;
        }
        rule = None;
        names = line.split_whitespace().map(String::from).collect();
        for n in &names {
            let found = encs.iter().any(|e| match n.strip_suffix('*') {
                Some(prefix) => e.name.starts_with(prefix),
                None => e.name == *n,
            });
            assert!(found, "{}", at(&format!("no encoding {n}")));
        }
    }
}

/// When encoding `e` decodes: its condition, and not when the Arm ARM
/// makes it UNDEFINED (tables/aarch32-decode.txt's, a quadword register's
/// odd number, an Advanced SIMD data type no alternative of its choice
/// names) or CONSTRAINED UNPREDICTABLE without syntax. The single bits
/// that must not be 1 or 0 come apart, as a mask and value the word must
/// match (tested without a call); the rest is the condition.
fn full_condition(e: &Enc, rules: &[Rule]) -> (Option<String>, (u32, u32)) {
    let mut not: Vec<String> = e.undefined.clone();
    // Quadword registers: `if Q == '1' && (Vd<0> == '1' || ...) then
    // UNDEFINED` (the low bit of D:Vd).
    for s in specs(e, rules) {
        if s.kind == "Qreg"
            && let Some(&(_, lo)) = s.fields.last()
        {
            not.push(format!("[{lo}:{lo}] == '1'"));
        }
    }
    // Data types: Advanced SIMD's reserved sizes are UNDEFINED (`if size
    // == '11' then UNDEFINED`), where the choice names every alternative
    // by its fields' bits. Banked registers: the values with no name are
    // UNPREDICTABLE with no assembler syntax, so not decoded.
    let simd = simd(e);
    for (_, r) in template_refs(&e.asm, rules) {
        let (checked, widest) = match r.display.as_str() {
            "<dt>" | "<dt1>" | "<dt2>" | "<size>" => (simd, 5),
            "<banked_reg>" => (true, 6),
            _ => (false, 0),
        };
        if !checked || r.text.is_some() || r.alts.iter().any(|(name, _)| alt_bits(name).is_none()) {
            continue;
        }
        let Some((_, names)) = e.operands.iter().find(|o| o.0 == r.display) else {
            continue;
        };
        let Some(bits) = names
            .iter()
            .map(|x| field(e, x))
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        let width: u32 = bits.iter().map(|(h, l)| h - l + 1).sum();
        if width > widest {
            continue;
        }
        let missing: Vec<String> = (0..1u32 << width)
            .filter(|&v| !choice_has(r, v, width))
            .map(|v| format!("'{v:0w$b}'", w = width as usize))
            .collect();
        if !missing.is_empty() {
            let slices: Vec<String> = bits.iter().map(|(h, l)| format!("[{h}:{l}]")).collect();
            not.push(format!(
                "{} IN {{{}}}",
                slices.join(" :: "),
                missing.join(", ")
            ));
        }
    }
    let (mut mask, mut value) = (0u32, 0u32);
    not.retain(|x| {
        let bit = x
            .strip_prefix('[')
            .and_then(|x| x.split_once(':'))
            .and_then(|(hi, rest)| {
                let (lo, rest) = rest.split_once(']')?;
                let b = match rest {
                    " == '1'" => 0,
                    " == '0'" => 1,
                    _ => return None,
                };
                (hi == lo).then(|| (hi.parse::<u32>().ok(), b))
            });
        match bit {
            Some((Some(n), b)) => {
                // (Both values excluded: it never decodes; left a condition.)
                if mask >> n & 1 != 0 && value >> n & 1 != b {
                    return true;
                }
                mask |= 1 << n;
                value |= b << n;
                false
            }
            _ => true,
        }
    });
    // (32-bit T32: `!([28:25] IN {'00xx'})`, the first halfword not a
    // 16-bit B's, always holds; left out, many need no condition at all.)
    let mut parts: Vec<String> = e
        .cond
        .iter()
        .filter_map(|c| {
            const NOT_B: &str = "!(([28:25] IN {'00xx'}))";
            if e.iset != "T32" || e.width != 32 {
                return Some(c.clone());
            }
            match c.strip_prefix(NOT_B) {
                Some("") => None,
                Some(rest) => rest
                    .strip_prefix(" && ")
                    .map(str::to_string)
                    .or(Some(c.clone())),
                None => Some(c.clone()),
            }
        })
        .collect();
    parts.extend(not.iter().map(|x| format!("!({x})")));
    (
        (!parts.is_empty()).then(|| parts.join(" && ")),
        (mask, value),
    )
}
