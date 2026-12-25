//! Functions: their declarations, and their bodies a line at a time.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use std::collections::HashMap;

use turbonop_llvm_module::types::llvm_name;
use turbonop_llvm_module::{
    Attribute, Function, FunctionBody, FunctionRecords, Linkage, Local, Type, UnnamedAddr,
    Visibility,
};

use super::names;
use super::{Line, LineKind, ModuleText, Style, Writer};

/// The column a block's predecessors are written at.
const PREDECESSORS: usize = 50;

/// A function's values' and blocks' names, with their `%`.
#[derive(Debug, Default)]
pub(super) struct Locals {
    /// Each local value's, from the body's first (a constant's is empty).
    pub(super) values: Vec<String>,
    /// Each basic block's.
    pub(super) blocks: Vec<String>,
}

impl Locals {
    /// `body`'s names; numbers for those without, or, by name, for all.
    pub(super) fn new(body: &FunctionBody<'_>, style: Style) -> Self {
        let named = style == Style::Assembly;
        let value_names: HashMap<u32, &[u8]> = body
            .value_names
            .iter()
            .filter(|_| named)
            .map(|(v, n)| (*v, n.as_slice()))
            .collect();
        let block_names: HashMap<u32, &[u8]> = body
            .block_names
            .iter()
            .filter(|_| named)
            .map(|(b, n)| (*b, n.as_slice()))
            .collect();
        let mut slot = 0u32;
        let mut number = |name: Option<&&[u8]>| match name {
            Some(n) if !n.is_empty() => llvm_name('%', n),
            _ if style == Style::Shapes => String::from("%_"),
            _ => {
                slot += 1;
                format!("%{}", slot - 1)
            }
        };
        let mut values = alloc::vec![String::new(); body.locals.len()];
        let id = |i: usize| {
            body.first_local
                .wrapping_add(u32::try_from(i).unwrap_or(u32::MAX))
        };
        let mut results = HashMap::new();
        for (i, l) in body.locals.iter().enumerate() {
            match l {
                Local::Argument(_) => values[i] = number(value_names.get(&id(i))),
                Local::Instruction(n) => {
                    results.insert(*n, i);
                }
                Local::Constant(_) => {}
            }
        }
        let mut blocks: Vec<String> = Vec::new();
        for (n, i) in (0u32..).zip(&body.instructions) {
            while blocks.len() <= i.block as usize {
                let index = u32::try_from(blocks.len()).unwrap_or(u32::MAX);
                blocks.push(number(block_names.get(&index)));
            }
            if let Some(&at) = results.get(&n) {
                values[at] = number(value_names.get(&id(at)));
            }
        }
        Self { values, blocks }
    }
}

impl<'d> ModuleText<'_, 'd> {
    /// Function `function`'s text (an index into the module's functions),
    /// a line at a time; nothing if there's no such function.
    pub fn function(&self, function: usize) -> Vec<Line> {
        self.lines(function, false)
    }

    /// [`function`](Self::function), as a listing with labels and source
    /// lines of its own has it: blocks are `L<index>`, and instructions'
    /// source locations are left out.
    pub fn listing(&self, function: usize) -> Vec<Line> {
        self.lines(function, true)
    }

    /// The first line of function `function`'s text alone, for a line of
    /// a list: `define void @f(i32 %0)`, with no `{`.
    pub fn signature(&self, function: usize) -> Option<String> {
        let f = self.module.functions.get(function)?;
        let mut w = self.writer(f.body);
        w.signature(f, w.body.is_some());
        let mut text = w.out.text;
        if let Some(line) = text.strip_suffix(" {") {
            text.truncate(line.len());
        }
        Some(text)
    }

    fn lines(&self, function: usize, is_listing: bool) -> Vec<Line> {
        let Some(f) = self.module.functions.get(function) else {
            return Vec::new();
        };
        let body = f.body.and_then(|b| self.module.bodies.get(b));
        let mut w = self.writer(f.body);
        if is_listing {
            w.is_listing = true;
            for (b, name) in w.locals.blocks.iter_mut().enumerate() {
                *name = format!("L{b}");
            }
        }
        let mut lines = Vec::new();
        w.attributes_comment(f, &mut lines);
        w.signature(f, body.is_some());
        lines.push(Line {
            kind: LineKind::Signature,
            text: core::mem::take(&mut w.out.text),
        });
        if let (Some(body), Some(index)) = (body, f.body) {
            let records = self.module.function_records(self.stream, body);
            w.body(index, body, &records, &mut lines);
            lines.push(Line {
                kind: LineKind::End,
                text: String::from("}"),
            });
        }
        lines
    }

    /// The names of the function's basic blocks, as its text has them
    /// (`%entry`), by index.
    pub fn block_names(&self, body: &FunctionBody<'d>) -> Vec<String> {
        Locals::new(body, self.style).blocks
    }
}

impl<'d> Writer<'_, '_, 'd> {
    /// `; Function Attrs: ...`, if it has any but strings.
    fn attributes_comment(&mut self, f: &Function<'_>, lines: &mut Vec<Line>) {
        if self.text.by_name() {
            return;
        }
        let Some(group) = self.attributes(f.attributes).function else {
            return;
        };
        let known: Vec<Attribute> = group
            .attributes
            .iter()
            .filter(|a| !matches!(a, Attribute::String(..)))
            .cloned()
            .collect();
        if known.is_empty() {
            return;
        }
        self.out.push("; Function Attrs: ");
        self.attribute_set(&known, false);
        lines.push(Line {
            kind: LineKind::Comment,
            text: core::mem::take(&mut self.out.text),
        });
    }

    /// `dso_local `, where the linkage and visibility don't imply it.
    pub(super) fn dso_local(&mut self, dso_local: bool, linkage: Linkage, visibility: Visibility) {
        let implied = linkage.is_local()
            || (visibility != Visibility::Default && linkage != Linkage::ExternalWeak);
        if dso_local && !implied {
            self.out.push("dso_local ");
        }
    }

    /// `word `, if there's one.
    pub(super) fn word(&mut self, word: &str) {
        if !word.is_empty() {
            self.out.push(word);
            self.out.push(" ");
        }
    }

    /// A string property: `, section "x"`, or ` section "x"`.
    pub(super) fn property(&mut self, prefix: &str, value: Option<&[u8]>) {
        if let Some(v) = value.filter(|v| !v.is_empty()) {
            self.out.push(prefix);
            self.out.push(" ");
            self.out.quoted(v);
        }
    }

    /// ` comdat`, and its name if not `name`.
    pub(super) fn comdat(&mut self, comdat: Option<usize>, name: &[u8]) {
        if let Some(c) = comdat.and_then(|c| self.module().comdats.get(c)) {
            self.out.push(" comdat");
            if *c.name != *name {
                self.out.push("(");
                self.out.push(&llvm_name('$', &c.name));
                self.out.push(")");
            }
        }
    }

    /// A calling convention other than C's.
    pub(super) fn calling_convention(&mut self, convention: u32) {
        match names::calling_convention(u64::from(convention)) {
            // (LLVM writes a space after these two's, and one more.)
            Some(n @ ("avr_intrcc" | "avr_signalcc")) => self.out.format(format_args!("{n} ")),
            Some(n) => self.out.push(n),
            None => self.out.format(format_args!("cc{convention}")),
        }
    }

    /// `define ... {`, or `declare ...`.
    fn signature(&mut self, f: &Function<'d>, defined: bool) {
        let attachments: Vec<(u32, u32)> = match self.body {
            Some(b) => b.attachments.clone(),
            None => self.global_attachments(f.value),
        };
        if defined {
            self.out.push("define ");
        } else {
            self.out.push("declare");
            self.attachments(&attachments, " ");
            self.out.push(" ");
        }
        self.word(f.linkage.name());
        self.dso_local(f.dso_local, f.linkage, f.visibility);
        self.word(f.visibility.name());
        self.word(dll_storage(f.dll_storage));
        if f.calling_conv != 0 {
            self.calling_convention(f.calling_conv);
            self.out.push(" ");
        }
        let attributes = self.attributes(f.attributes);
        if let Some(g) = attributes.returned {
            self.attribute_set(&g.attributes, false);
            self.out.push(" ");
        }
        let (ret, params, vararg) = match self.find_type(f.function_type) {
            Some(Type::Function {
                ret,
                params,
                vararg,
            }) => (*ret, params.as_slice(), *vararg),
            _ => (f.function_type, &[][..], false),
        };
        self.ty(ret);
        self.out.push(" ");
        self.global_name(f.value);
        self.out.push("(");
        self.list(params.iter().enumerate(), ", ", |w, (i, p)| {
            w.ty(*p);
            if let Some(g) = attributes.parameter(i) {
                w.out.push(" ");
                w.attribute_set(&g.attributes, false);
            }
            if defined {
                w.out.push(" ");
                let name = w.locals.values.get(i).cloned().unwrap_or_default();
                w.out.push(&name);
            }
        });
        if vararg {
            self.out
                .push(if params.is_empty() { "..." } else { ", ..." });
        }
        self.out.push(")");
        match unnamed_address(f.unnamed_addr) {
            "" => {}
            word => self.out.format(format_args!(" {word}")),
        }
        if f.address_space != 0 || self.module().program_address_space() != 0 {
            self.out
                .format(format_args!(" addrspace({})", f.address_space));
        }
        if let Some(g) = attributes.function {
            self.attribute_group(g);
        }
        self.property(" section", f.section.as_deref());
        self.property(" partition", f.partition.as_deref());
        self.comdat(f.comdat, &f.name);
        if let Some(a) = f.alignment {
            self.out.format(format_args!(" align {a}"));
        }
        if let Some(a) = f.preferred_alignment {
            self.out.format(format_args!(" prefalign({a})"));
        }
        self.property(" gc", f.gc.as_deref());
        for (word, v) in [
            (" prefix ", f.prefix),
            (" prologue ", f.prologue),
            (" personality ", f.personality),
        ] {
            if let Some(v) = v {
                self.out.push(word);
                self.typed_value(v);
            }
        }
        if defined {
            self.attachments(&attachments, " ");
            self.out.push(" {");
        }
    }

    fn body(
        &mut self,
        index: usize,
        body: &FunctionBody<'d>,
        records: &FunctionRecords,
        lines: &mut Vec<Line>,
    ) {
        let numbering = &self.text.numbering;
        let locations = numbering.locations(index).filter(|_| !self.is_listing);
        let details = super::instruction::Details::new(self.module(), body, records);
        let predecessors = predecessors(body, records, self.text.by_name());
        let mut block = None;
        for (n, i) in (0u32..).zip(&body.instructions) {
            if self.out.full() {
                break;
            }
            if block != Some(i.block) {
                block = Some(i.block);
                self.label(i.block, body, &predecessors, lines);
            }
            if !self.text.by_name() {
                for r in details.debug_records(n) {
                    self.out.push("    ");
                    self.debug_record(records, r);
                    lines.push(Line {
                        kind: LineKind::DebugRecord(n),
                        text: core::mem::take(&mut self.out.text),
                    });
                }
            }
            self.instruction(body, n, records, &details, locations);
            lines.push(Line {
                kind: LineKind::Instruction(n),
                text: core::mem::take(&mut self.out.text),
            });
        }
    }

    fn label(
        &mut self,
        block: u32,
        body: &FunctionBody<'_>,
        predecessors: &HashMap<u32, Vec<u32>>,
        lines: &mut Vec<Line>,
    ) {
        let named = !self.text.by_name()
            && body
                .block_names
                .iter()
                .any(|(b, n)| *b == block && !n.is_empty());
        if block == 0 && !named {
            return;
        }
        let name = self.locals.blocks.get(block as usize).cloned();
        let name = name.as_deref().map(|n| n.strip_prefix('%').unwrap_or(n));
        let mut text = format!("{}:", name.unwrap_or("<badref>"));
        // (By name, no predecessors: their order is that of uses, which
        // differs between modules.)
        if block != 0 && !self.text.by_name() {
            let width = text.chars().count();
            text.extend(core::iter::repeat_n(
                ' ',
                PREDECESSORS.saturating_sub(width).max(1),
            ));
            self.out.push(&text);
            match predecessors.get(&block) {
                None => self.out.push("; No predecessors!"),
                Some(from) => {
                    self.out.push("; preds = ");
                    self.list(from, ", ", |w, b| w.block(*b));
                }
            }
            text = core::mem::take(&mut self.out.text);
        }
        lines.push(Line {
            kind: LineKind::Label(block),
            text,
        });
    }

    /// Basic block `b`'s name.
    pub(super) fn block(&mut self, b: u32) {
        match self.locals.blocks.get(b as usize) {
            Some(n) => self.out.push(n),
            None => self.out.push("<badref>"),
        }
    }

    /// `label %b`.
    pub(super) fn label_operand(&mut self, b: u32) {
        self.out.push("label ");
        self.block(b);
    }
}

/// Each block's predecessors, in the order of LLVM's use lists: the last use
/// first, unless the file has another order, which a text by name leaves out.
fn predecessors(
    body: &FunctionBody<'_>,
    records: &FunctionRecords,
    by_name: bool,
) -> HashMap<u32, Vec<u32>> {
    let mut from: HashMap<u32, Vec<u32>> = HashMap::new();
    for (n, i) in body.instructions.iter().enumerate().rev() {
        if i.opcode.is_terminator() {
            for b in body.successors(n) {
                from.entry(b).or_default().push(i.block);
            }
        }
    }
    if by_name {
        return from;
    }
    for (block, order) in &records.block_uses {
        // (Constants' uses of a block are its first, so they're last.)
        if let Some(uses) = from.get_mut(block)
            && order.len() >= uses.len()
        {
            let mut sorted: Vec<(u32, u32)> = order.iter().copied().zip(uses.drain(..)).collect();
            sorted.sort_unstable_by_key(|(place, _)| *place);
            uses.extend(sorted.into_iter().map(|(_, b)| b));
        }
    }
    from
}

/// A DLL storage class's keyword.
pub(super) fn dll_storage(d: turbonop_llvm_module::DllStorage) -> &'static str {
    match d {
        turbonop_llvm_module::DllStorage::Default => "",
        turbonop_llvm_module::DllStorage::Import => "dllimport",
        turbonop_llvm_module::DllStorage::Export => "dllexport",
    }
}

/// An `unnamed_addr`'s keyword.
pub(super) fn unnamed_address(u: UnnamedAddr) -> &'static str {
    match u {
        UnnamedAddr::None => "",
        UnnamedAddr::Global => "unnamed_addr",
        UnnamedAddr::Local => "local_unnamed_addr",
    }
}
