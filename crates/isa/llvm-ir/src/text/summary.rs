//! A module's summary (`^0 = module: ...`), as llvm-dis writes it after the
//! module.

use alloc::vec::Vec;
use std::collections::{BTreeMap, HashMap};

use md5::{Digest as _, Md5};
use turbonop_llvm_module::{
    AliasKind, FUNCTION_FLAGS, Linkage, Module, Summary, SummaryCall, SummaryEntry, SummaryKind,
    TypeUses, VirtualCall,
};

use super::{ModuleText, Writer};

/// The profile's words for how often a call runs.
const HOTNESS: [&str; 5] = ["unknown", "cold", "none", "hot", "critical"];

/// The global values with one GUID (one, but for a damaged file).
#[derive(Default)]
struct Named<'s> {
    /// Their value ID.
    value: u32,
    entries: Vec<&'s SummaryEntry>,
}

/// The number LLVM knows a global value by in every module: the first eight
/// bytes of its name's MD5; a local one's name is with its file's.
fn guid(name: &[u8], is_local: bool, source_filename: &[u8]) -> u64 {
    let mut hash = Md5::new();
    if is_local {
        hash.update(if source_filename.is_empty() {
            b"<unknown>"
        } else {
            source_filename
        });
        hash.update(b";");
    }
    // (`\x01`: the name isn't to be mangled.)
    hash.update(name.strip_prefix(b"\x01").unwrap_or(name));
    let hash: [u8; 16] = hash.finalize().into();
    hash.first_chunk::<8>()
        .map_or(0, |first| u64::from_le_bytes(*first))
}

/// Each global value's ID and linkage: the variables, functions, and
/// aliases (an ifunc isn't in an index).
fn global_values<'m>(m: &'m Module<'_>) -> impl Iterator<Item = (u32, Linkage)> + 'm {
    let aliases = m.aliases.iter().filter(|a| a.kind == AliasKind::Alias);
    m.globals
        .iter()
        .map(|g| (g.value, g.linkage))
        .chain(m.functions.iter().map(|f| (f.value, f.linkage)))
        .chain(aliases.map(|a| (a.value, a.linkage)))
}

impl ModuleText<'_, '_> {
    /// Writes the module's summary, if it has one, to `sink`. `name` is the
    /// file's.
    pub(super) fn summary(&self, name: &str, sink: &mut dyn FnMut(&str)) {
        let m = self.module;
        let Some(summary) = &m.summary else { return };
        let mut entries: HashMap<u32, Vec<&SummaryEntry>> = HashMap::new();
        for e in &summary.entries {
            entries.entry(e.value).or_default().push(e);
        }
        let mut by_guid: BTreeMap<u64, Named<'_>> = BTreeMap::new();
        let mut guids: HashMap<u32, u64> = HashMap::new();
        for (value, linkage) in global_values(m) {
            let name = m.value_name(value).unwrap_or_default();
            let written = m.guids.get(value as usize).filter(|g| **g != 0);
            let guid = written
                .copied()
                .unwrap_or_else(|| guid(name, linkage.is_local(), &m.source_filename));
            guids.insert(value, guid);
            let named = by_guid.entry(guid).or_default();
            named.value = value;
            named
                .entries
                .extend(entries.remove(&value).unwrap_or_default());
        }
        // (The module itself is `^0`.)
        let slots: HashMap<u64, usize> = by_guid.keys().copied().zip(1..).collect();
        let slot = |value: u32| Some(*slots.get(guids.get(&value)?)?);

        let mut w = self.writer(None);
        w.out.push("\n^0 = module: (path: ");
        w.out.quoted(name.as_bytes());
        w.out.push(", hash: (");
        w.list(m.hash.unwrap_or_default(), ", ", |w, n| {
            w.out.format(format_args!("{n}"));
        });
        w.out.push("))\n");
        for ((guid, named), n) in by_guid.iter().zip(1..) {
            let name = m.value_name(named.value).unwrap_or_default();
            if name.is_empty() {
                w.out.format(format_args!("^{n} = gv: (guid: {guid}"));
            } else {
                w.out.format(format_args!("^{n} = gv: (name: "));
                w.out.quoted(name);
            }
            if !named.entries.is_empty() {
                w.out.push(", summaries: (");
                w.list(&named.entries, ", ", |w, e| w.summary_entry(e, &slot));
                w.out.push(")");
            }
            w.out.push(")");
            if !name.is_empty() {
                w.out.format(format_args!(" ; guid = {guid}"));
            }
            w.out.push("\n");
            sink(&core::mem::take(&mut w.out.text));
        }
        let mut types: Vec<_> = summary.vtable_types.iter().collect();
        types.sort_by_key(|t| t.name);
        let first = by_guid.len().saturating_add(1);
        for (t, n) in types.iter().zip(first..) {
            w.out
                .format(format_args!("^{n} = typeidCompatibleVTable: (name: "));
            w.out.quoted(t.name);
            w.out.push(", summary: (");
            w.list(&t.vtables, ", ", |w, (at, vtable)| {
                w.out.format(format_args!("(offset: {at}, "));
                w.slot(*vtable, &slot);
                w.out.push(")");
            });
            let guid = guid(t.name, false, b"");
            w.out.format(format_args!(")) ; guid = {guid}\n"));
            sink(&core::mem::take(&mut w.out.text));
        }
        w.summary_end(summary, first.saturating_add(types.len()));
        sink(&w.out.text);
    }
}

impl Writer<'_, '_, '_> {
    /// What follows the global values, from slot `next`.
    fn summary_end(&mut self, summary: &Summary<'_>, mut next: usize) {
        if let Some(flags) = summary.flags.filter(|f| *f != 0) {
            self.out.format(format_args!("^{next} = flags: {flags}\n"));
            next += 1;
        }
        let blocks = summary.block_count.unwrap_or(0);
        self.out
            .format(format_args!("^{next} = blockcount: {blocks}\n"));
        if summary.unread > 0 {
            self.out.format(format_args!(
                "; {} of the summary's records aren't written\n",
                summary.unread
            ));
        }
    }

    /// `^N`: the global value `value`.
    fn slot(&mut self, value: u32, slot: &dyn Fn(u32) -> Option<usize>) {
        match slot(value) {
            Some(n) => self.out.format(format_args!("^{n}")),
            None => self.out.push("<badref>"),
        }
    }

    /// `name: 0` or `name: 1`.
    fn bit(&mut self, name: &str, is_set: bool) {
        self.out
            .format(format_args!("{name}: {}", u8::from(is_set)));
    }

    /// What the summary says of a global value.
    fn summary_entry(&mut self, e: &SummaryEntry, slot: &dyn Fn(u32) -> Option<usize>) {
        self.out.push(match e.kind {
            SummaryKind::Function { .. } => "function: (",
            SummaryKind::Variable { .. } => "variable: (",
            SummaryKind::Alias { .. } => "alias: (",
        });
        let or = |name: &'static str, default| if name.is_empty() { default } else { name };
        self.out.format(format_args!(
            "module: ^0, flags: (linkage: {}, visibility: {}",
            or(e.linkage().name(), "external"),
            or(e.visibility().name(), "default")
        ));
        for (name, is_set) in [
            (", notEligibleToImport", e.is_not_importable()),
            (", live", e.is_live()),
            (", dsoLocal", e.is_dso_local()),
            (", canAutoHide", e.can_auto_hide()),
        ] {
            self.bit(name, is_set);
        }
        self.out.push(if e.is_imported_as_declaration() {
            ", importType: declaration"
        } else {
            ", importType: definition"
        });
        self.bit(", noRenameOnPromotion", e.is_not_renamed());
        self.out.push(")");
        match &e.kind {
            SummaryKind::Function {
                instructions,
                flags,
                calls,
                types,
            } => {
                self.out.format(format_args!(", insts: {instructions}"));
                if flags & ((1 << FUNCTION_FLAGS.len()) - 1) != 0 {
                    self.out.push(", funcFlags: (");
                    self.list(FUNCTION_FLAGS.iter().enumerate(), ", ", |w, (i, name)| {
                        w.bit(name, (flags >> i) & 1 != 0);
                    });
                    self.out.push(")");
                }
                if !calls.is_empty() {
                    self.out.push(", calls: (");
                    self.list(calls, ", ", |w, c| w.summary_call(c, slot));
                    self.out.push(")");
                }
                if !types.is_empty() {
                    self.type_uses(types);
                }
            }
            SummaryKind::Variable { flags, functions } => {
                self.out.push(", varFlags: (");
                self.bit("readonly", flags & 1 != 0);
                self.bit(", writeonly", flags & 2 != 0);
                self.bit(", constant", flags & 4 != 0);
                if functions.is_empty() {
                    self.out.push(")");
                } else {
                    let visibility = (flags >> 3) & 3;
                    self.out
                        .format(format_args!(", vcall_visibility: {visibility})"));
                    self.out.push(", vTableFuncs: (");
                    self.list(functions, ", ", |w, (f, at)| {
                        w.out.push("(virtFunc: ");
                        w.slot(*f, slot);
                        w.out.format(format_args!(", offset: {at})"));
                    });
                    self.out.push(")");
                }
            }
            SummaryKind::Alias { aliasee } => {
                self.out.push(", aliasee: ");
                self.slot(*aliasee, slot);
            }
        }
        self.summary_references(e, slot);
        self.out.push(")");
    }

    fn type_uses(&mut self, types: &TypeUses) {
        self.out.push(", typeIdInfo: (");
        let mut separator = "";
        if !types.tests.is_empty() {
            self.out.push("typeTests: (");
            self.list(&types.tests, ", ", |w, t| w.out.format(format_args!("{t}")));
            self.out.push(")");
            separator = ", ";
        }
        for (name, calls, is_constant) in [
            ("typeTestAssumeVCalls", &types.assumed_calls, false),
            ("typeCheckedLoadVCalls", &types.checked_calls, false),
            (
                "typeTestAssumeConstVCalls",
                &types.assumed_constant_calls,
                true,
            ),
            (
                "typeCheckedLoadConstVCalls",
                &types.checked_constant_calls,
                true,
            ),
        ] {
            if calls.is_empty() {
                continue;
            }
            self.out.format(format_args!("{separator}{name}: ("));
            separator = ", ";
            self.list(calls, ", ", |w, c| w.virtual_call(c, is_constant));
            self.out.push(")");
        }
        self.out.push(")");
    }

    fn virtual_call(&mut self, c: &VirtualCall, is_constant: bool) {
        self.out.push(if is_constant {
            "(vFuncId: ("
        } else {
            "vFuncId: ("
        });
        self.out
            .format(format_args!("guid: {}, offset: {})", c.type_guid, c.offset));
        if !c.arguments.is_empty() {
            self.out.push(", args: (");
            self.list(&c.arguments, ", ", |w, a| w.out.format(format_args!("{a}")));
            self.out.push(")");
        }
        if is_constant {
            self.out.push(")");
        }
    }

    fn summary_call(&mut self, c: &SummaryCall, slot: &dyn Fn(u32) -> Option<usize>) {
        self.out.push("(callee: ");
        self.slot(c.callee, slot);
        if c.hotness != 0 {
            let hotness = HOTNESS.get(usize::from(c.hotness)).unwrap_or(&"invalid");
            self.out.format(format_args!(", hotness: {hotness}"));
        } else if c.relative_frequency != 0 {
            let frequency = c.relative_frequency;
            self.out.format(format_args!(", relbf: {frequency}"));
        }
        if c.is_tail {
            self.out.push(", tail: 1");
        }
        if c.is_indirect {
            self.out.push(", indirect: 1");
        }
        self.out.push(")");
    }

    fn summary_references(&mut self, e: &SummaryEntry, slot: &dyn Fn(u32) -> Option<usize>) {
        if e.references.is_empty() {
            return;
        }
        let written = e.references.len().saturating_sub(e.write_only);
        let read = written.saturating_sub(e.read_only);
        self.out.push(", refs: (");
        self.list(e.references.iter().enumerate(), ", ", |w, (i, r)| {
            if i >= written {
                w.out.push("writeonly ");
            } else if i >= read {
                w.out.push("readonly ");
            }
            w.slot(*r, slot);
        });
        self.out.push(")");
    }
}
