//! A module's text: everything but its functions, and all of it.

use alloc::string::String;
use alloc::vec::Vec;
use std::collections::HashSet;

use turbonop_llvm_module::types::llvm_name;
use turbonop_llvm_module::{Alias, AliasKind, GlobalVar, Linkage, ThreadLocal, ValueRef};

use super::function::{dll_storage, unnamed_address};
use super::{Line, LineKind, ModuleText, Writer};

impl ModuleText<'_, '_> {
    /// The text of global variable, alias, or ifunc `value` (a value ID): its
    /// definition or declaration, in one line. None for another value.
    pub fn global(&self, value: u32) -> Option<String> {
        let mut w = self.writer(None);
        w.global(value).then_some(w.out.text)
    }

    /// Writes the module, as llvm-dis writes it for the file `name`, a part
    /// at a time.
    pub fn write(&self, name: &str, sink: &mut dyn FnMut(&str)) {
        let m = self.module;
        let mut w = self.writer(None);
        w.header(name);
        w.structures();
        w.comdats();
        sink(&core::mem::take(&mut w.out.text));
        let aliases = |kind| {
            let of = m.aliases.iter().filter(move |a| a.kind == kind);
            of.map(|a| a.value).collect()
        };
        w.section(m.globals.iter().map(|g| g.value).collect(), sink);
        w.section(aliases(AliasKind::Alias), sink);
        w.section(aliases(AliasKind::IFunc), sink);
        for f in 0..m.functions.len() {
            sink("\n");
            sink(&join(&self.function(f)));
        }
        if !self.attribute_sets.is_empty() {
            w.out.push("\n");
        }
        for (i, set) in self.attribute_sets.iter().enumerate() {
            w.out.format(format_args!("attributes #{i} = {{ "));
            w.attribute_set(set, true);
            w.out.push(" }\n");
        }
        if !m.metadata.named.is_empty() {
            w.out.push("\n");
        }
        for (name, nodes) in &m.metadata.named {
            w.out.push("!");
            w.metadata_name(name);
            w.out.push(" = !{");
            w.list(nodes, ", ", |w, n| w.metadata_reference(*n));
            w.out.push("}\n");
        }
        sink(&core::mem::take(&mut w.out.text));
        self.nodes(sink);
        self.summary(name, sink);
    }

    /// The numbered metadata nodes.
    fn nodes(&self, sink: &mut dyn FnMut(&str)) {
        let order = &self.numbering.order;
        if !order.is_empty() {
            sink("\n");
        }
        // The nodes of one function come together, mostly.
        let mut current: Option<(Option<usize>, Writer<'_, '_, '_>)> = None;
        for (n, &node) in order.iter().enumerate() {
            let body = node.0;
            if current.as_ref().is_none_or(|(b, _)| *b != body) {
                current = Some((body, self.writer(body)));
            }
            let Some((_, w)) = &mut current else { continue };
            w.out.format(format_args!("!{n} = "));
            if let Some((code, ops)) = self.numbering.record(self.module, node) {
                w.node_body(code, ops);
            }
            w.out.push("\n");
            sink(&core::mem::take(&mut w.out.text));
        }
    }
}

/// A function's lines as one text: a blank line before each block but the
/// first.
pub fn join(lines: &[Line]) -> String {
    let mut s = String::new();
    for l in lines {
        if matches!(l.kind, LineKind::Label(b) if b != 0) {
            s.push('\n');
        }
        s.push_str(&l.text);
        s.push('\n');
    }
    s
}

impl<'d> Writer<'_, '_, 'd> {
    /// The lines of global values `values`, after a blank one.
    fn section(&mut self, values: Vec<u32>, sink: &mut dyn FnMut(&str)) {
        if !values.is_empty() {
            sink("\n");
        }
        for v in values {
            self.global(v);
            self.out.push("\n");
            sink(&core::mem::take(&mut self.out.text));
        }
    }

    /// Variable, alias, or ifunc `v`'s line. False if it's none of them.
    fn global(&mut self, v: u32) -> bool {
        let m = self.module();
        match m.value(v) {
            Some(ValueRef::Global(g)) => m.globals.get(g).map(|g| self.variable(g)),
            Some(ValueRef::Alias(a)) => m.aliases.get(a).map(|a| self.alias(a)),
            _ => None,
        }
        .is_some()
    }

    fn header(&mut self, name: &str) {
        let m = self.module();
        if !name.is_empty() && !name.contains('\n') {
            self.out.format(format_args!("; ModuleID = '{name}'\n"));
        }
        if !m.source_filename.is_empty() {
            self.out.push("source_filename = ");
            self.out.quoted(&m.source_filename);
            self.out.push("\n");
        }
        for (name, value) in [("datalayout", &m.datalayout), ("triple", &m.triple)] {
            if !value.is_empty() {
                self.out.format(format_args!("target {name} = "));
                self.out.quoted(value);
                self.out.push("\n");
            }
        }
        if !m.asm.is_empty() {
            self.out.push("\n");
        }
        for fragment in &m.asm {
            self.out.push("module asm");
            for (i, (name, value)) in fragment.properties.iter().enumerate() {
                self.out.push(if i == 0 { "(" } else { ", " });
                self.out.push(&alloc::string::String::from_utf8_lossy(name));
                self.out.push(": ");
                self.out.quoted(value);
            }
            self.out.push(if fragment.properties.is_empty() {
                "\n"
            } else {
                ")\n"
            });
            let mut asm = fragment.text.as_slice();
            while !asm.is_empty() {
                let end = asm.iter().position(|&c| c == b'\n');
                let (line, rest) = match end {
                    Some(e) => (&asm[..e], &asm[e + 1..]),
                    None => (asm, &[][..]),
                };
                self.out.push("    ");
                self.out.quoted(line);
                self.out.push("\n");
                asm = rest;
            }
        }
    }

    fn structures(&mut self) {
        let text = self.text;
        if !text.structures.is_empty() {
            self.out.push("\n");
        }
        for (i, &id) in text.structures.iter().enumerate() {
            let Some(t) = self.module().types.get(id) else {
                continue;
            };
            if i < text.unnamed_structures() {
                self.out.format(format_args!("%{i}"));
            } else {
                self.ty(id);
            }
            self.out.push(" = type ");
            self.structure_body(t);
            self.out.push("\n");
        }
    }

    /// The comdats, each where the first global value in it is: the
    /// functions', then the variables'.
    fn comdats(&mut self) {
        let m = self.module();
        let mut seen = HashSet::new();
        let functions = m.functions.iter().filter_map(|f| f.comdat);
        for c in functions.chain(m.globals.iter().filter_map(|g| g.comdat)) {
            if !seen.insert(c) {
                continue;
            }
            if let Some(comdat) = m.comdats.get(c) {
                let name = llvm_name('$', &comdat.name);
                let kind = comdat.selection_name();
                self.out.format(format_args!("\n{name} = comdat {kind}\n"));
            }
        }
    }

    fn thread_local(&mut self, t: ThreadLocal) {
        self.word(match t {
            ThreadLocal::None => "",
            ThreadLocal::GeneralDynamic => "thread_local",
            ThreadLocal::LocalDynamic => "thread_local(localdynamic)",
            ThreadLocal::InitialExec => "thread_local(initialexec)",
            ThreadLocal::LocalExec => "thread_local(localexec)",
        });
    }

    fn variable(&mut self, g: &GlobalVar<'d>) {
        self.defined_name(g.value);
        self.out.push(" = ");
        if g.initializer.is_none() && g.linkage == Linkage::External {
            self.out.push("external ");
        }
        self.word(g.linkage.name());
        self.dso_local(g.dso_local, g.linkage, g.visibility);
        self.word(g.visibility.name());
        self.word(dll_storage(g.dll_storage));
        self.thread_local(g.thread_local);
        self.word(unnamed_address(g.unnamed_addr));
        if g.address_space != 0 {
            self.out
                .format(format_args!("addrspace({}) ", g.address_space));
        }
        if g.externally_initialized {
            self.out.push("externally_initialized ");
        }
        self.out
            .push(if g.constant { "constant " } else { "global " });
        self.ty(g.value_type);
        if let Some(v) = g.initializer {
            self.out.push(" ");
            self.value(v);
        }
        self.property(", section", g.section.as_deref());
        self.property(", partition", g.partition.as_deref());
        let model = match g.code_model {
            1 => "tiny",
            2 => "small",
            3 => "kernel",
            4 => "medium",
            5 => "large",
            _ => "",
        };
        self.property(", code_model", Some(model.as_bytes()));
        for (bit, name) in [
            (0, ", no_sanitize_address"),
            (1, ", no_sanitize_hwaddress"),
            (2, ", sanitize_memtag"),
            (3, ", sanitize_address_dyninit"),
        ] {
            if g.sanitizer >> bit & 1 != 0 {
                self.out.push(name);
            }
        }
        if g.comdat.is_some() {
            self.out.push(",");
            self.comdat(g.comdat, &g.name);
        }
        if let Some(a) = g.alignment {
            self.out.format(format_args!(", align {a}"));
        }
        let attachments = self.global_attachments(g.value);
        self.attachments(&attachments, ", ");
        // A variable's attributes are for all of it: whichever they're for.
        let groups = self.module().attribute_list(g.attributes);
        if let Some(group) = groups.first().filter(|g| !g.attributes.is_empty()) {
            self.attribute_group(group);
        }
    }

    fn alias(&mut self, a: &Alias<'d>) {
        self.defined_name(a.value);
        self.out.push(" = ");
        self.word(a.linkage.name());
        self.dso_local(a.dso_local, a.linkage, a.visibility);
        self.word(a.visibility.name());
        if a.kind == AliasKind::Alias {
            self.word(dll_storage(a.dll_storage));
            self.thread_local(a.thread_local);
            self.word(unnamed_address(a.unnamed_addr));
            self.out.push("alias ");
        } else {
            self.out.push("ifunc ");
        }
        self.ty(a.value_type);
        self.out.push(", ");
        // (An expression's type is left out.)
        let expression = self
            .constant_of(a.target)
            .is_some_and(|c| !c.operands().is_empty());
        if expression {
            self.value(a.target);
        } else {
            self.typed_value(a.target);
        }
        self.property(", partition", a.partition.as_deref());
        if a.kind == AliasKind::IFunc {
            let attachments = self.global_attachments(a.value);
            self.attachments(&attachments, ", ");
        }
    }

    /// The name a global is defined by: its own, whatever it holds.
    fn defined_name(&mut self, v: u32) {
        let name = self.module().value_name(v).filter(|n| !n.is_empty());
        match (name, self.text.unnamed.get(&v)) {
            (Some(n), _) => self.out.push(&llvm_name('@', n)),
            (None, Some(n)) => self.out.push(n),
            (None, None) => self.out.push("<badref>"),
        }
    }
}
