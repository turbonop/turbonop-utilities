//! Attributes, each as javap shows it.

use super::*;

impl<'d> Javap<'_, 'd> {
    pub(super) fn write_attribute(
        &mut self,
        a: &Attribute<'d>,
        args_size: Option<&str>,
        code: Option<&Code<'d>>,
    ) {
        let w = |s: &mut Self, t: &str| s.w.line(t);
        match &a.value {
            AttributeValue::ConstantValue(i) => {
                let t = format!("ConstantValue: {}", self.constant_text(*i));
                w(self, &t);
            }
            AttributeValue::Code(c) => self.write_code(c, args_size.unwrap_or("?")),
            AttributeValue::StackMapTable(frames) => {
                w(
                    self,
                    &format!("StackMapTable: number_of_entries = {}", frames.len()),
                );
                self.w.indent(1);
                for f in frames {
                    self.write_frame(f);
                }
                self.w.indent(-1);
            }
            AttributeValue::Exceptions(e) => {
                w(self, "Exceptions:");
                self.w.indent(1);
                let list: Vec<String> = e.iter().map(|&c| self.class_java_name(c)).collect();
                let t = format!("throws {}", list.join(", "));
                w(self, &t);
                self.w.indent(-1);
            }
            AttributeValue::InnerClasses(v) => self.write_inner_classes(v),
            AttributeValue::EnclosingMethod { class, method } => {
                self.write_enclosing_method(*class, *method);
            }
            AttributeValue::Synthetic => w(self, "Synthetic: true"),
            AttributeValue::Deprecated => w(self, "Deprecated: true"),
            AttributeValue::Signature(i) => {
                self.w.print(&format!("Signature: #{i}"));
                self.w.tab();
                let t = format!("// {}", self.utf8(*i));
                w(self, &t);
            }
            AttributeValue::SourceFile(i) => {
                let t = format!("SourceFile: \"{}\"", self.utf8(*i));
                w(self, &t);
            }
            AttributeValue::SourceDebugExtension(d) => {
                w(self, "SourceDebugExtension:");
                self.w.indent(1);
                let text = decode_modified_utf8(d);
                for l in text.split(['\r', '\n']).filter(|l| !l.is_empty()) {
                    w(self, l);
                }
                self.w.indent(-1);
            }
            AttributeValue::LineNumberTable(v) => {
                w(self, "LineNumberTable:");
                self.w.indent(1);
                for l in v {
                    w(self, &format!("line {}: {}", l.line, l.start_pc));
                }
                self.w.indent(-1);
            }
            AttributeValue::LocalVariableTable(v) => self.write_locals("LocalVariableTable:", v),
            AttributeValue::LocalVariableTypeTable(v) => {
                self.write_locals("LocalVariableTypeTable:", v);
            }
            AttributeValue::RuntimeVisibleAnnotations(v) => {
                self.write_annotations("RuntimeVisibleAnnotations:", v);
            }
            AttributeValue::RuntimeInvisibleAnnotations(v) => {
                self.write_annotations("RuntimeInvisibleAnnotations:", v);
            }
            AttributeValue::RuntimeVisibleParameterAnnotations(v) => {
                self.write_parameter_annotations("RuntimeVisibleParameterAnnotations:", v);
            }
            AttributeValue::RuntimeInvisibleParameterAnnotations(v) => {
                self.write_parameter_annotations("RuntimeInvisibleParameterAnnotations:", v);
            }
            AttributeValue::RuntimeVisibleTypeAnnotations(v) => {
                self.write_type_annotations("RuntimeVisibleTypeAnnotations:", v, code);
            }
            AttributeValue::RuntimeInvisibleTypeAnnotations(v) => {
                self.write_type_annotations("RuntimeInvisibleTypeAnnotations:", v, code);
            }
            AttributeValue::AnnotationDefault(v) => {
                w(self, "AnnotationDefault:");
                self.w.indent(1);
                self.w.print("default_value: ");
                self.write_element_value_both(v);
                self.w.indent(-1);
                self.w.println();
            }
            AttributeValue::BootstrapMethods(v) => self.write_bootstrap_methods(v),
            AttributeValue::MethodParameters(v) => self.write_method_parameters(v),
            AttributeValue::Module(m) => self.write_module(m),
            AttributeValue::ModulePackages(v) => self.write_module_packages(v),
            AttributeValue::ModuleMainClass(c) => {
                self.w.print(&format!("ModuleMainClass: #{c}"));
                self.w.tab();
                let t = format!("// {}", self.class_java_name(*c));
                w(self, &t);
            }
            AttributeValue::NestHost(c) => {
                let t = format!("NestHost: {}", self.constant_text(*c));
                w(self, &t);
            }
            AttributeValue::NestMembers(v) => self.write_class_list("NestMembers:", v),
            AttributeValue::PermittedSubclasses(v) => {
                self.write_class_list("PermittedSubclasses:", v);
            }
            AttributeValue::Record(v) => self.write_record(v),
            AttributeValue::ModuleHashes { algorithm, hashes } => {
                self.write_module_hashes(*algorithm, hashes);
            }
            AttributeValue::ModuleTarget(i) => self.write_module_target(*i),
            AttributeValue::ModuleResolution(f) => self.write_module_resolution(*f),
            AttributeValue::CharacterRangeTable(v) => self.write_character_ranges(v),
            // (javap's writer holds these as a line it never ends, so they
            // never appear.)
            AttributeValue::SourceId(_) | AttributeValue::CompilationId(_) => {}
            AttributeValue::Unknown => self.write_raw(a, Some("unknown attribute")),
            AttributeValue::Malformed(e) => self.write_raw(a, Some(&e.to_string())),
        }
    }

    /// An attribute javap shows as bytes: its name, length, and hex.
    pub(super) fn write_raw(&mut self, a: &Attribute<'d>, reason: Option<&str>) {
        let name = self.cp.utf8(a.name_index).map_or_else(
            |_| format!("attribute name = #{}", a.name_index),
            std::borrow::Cow::into_owned,
        );
        let mut s = format!("  {name}: length = 0x{:X}", a.data.len());
        if let Some(r) = reason {
            let _ = write!(s, " ({r})");
        }
        self.w.line(&s);
        self.w.print("   ");
        for (i, b) in a.data.iter().enumerate() {
            self.w.print(&format!("{b:02X}"));
            if (i + 1) % 16 == 0 {
                self.w.println();
                self.w.print("   ");
            } else {
                self.w.print(" ");
            }
        }
        self.w.println();
    }

    pub(super) fn write_class_list(&mut self, head: &str, v: &[u16]) {
        self.w.line(head);
        self.w.indent(1);
        for &c in v {
            let t = self.string_value(c);
            self.w.line(&t);
        }
        self.w.indent(-1);
    }

    /// The classes declared in, or enclosing, this one.
    fn write_inner_classes(&mut self, v: &[InnerClass]) {
        let w = |s: &mut Self, t: &str| s.w.line(t);
        if v.is_empty() {
            return;
        }
        w(self, "InnerClasses:");
        self.w.indent(1);
        for ic in v {
            let f = if ic.flags & access::INTERFACE != 0 {
                ic.flags & !access::ABSTRACT
            } else {
                ic.flags
            };
            let mut s = modifiers(f, FlagKind::InnerClass);
            if ic.inner_name != 0 {
                let _ = write!(s, "#{}= ", ic.inner_name);
            }
            let _ = write!(s, "#{}", ic.inner_class);
            if ic.outer_class != 0 {
                let _ = write!(s, " of #{}", ic.outer_class);
            }
            s.push(';');
            self.w.print(&s);
            self.w.tab();
            let mut c = String::from("// ");
            if ic.inner_name != 0 {
                let _ = write!(c, "{}=", self.utf8(ic.inner_name));
            }
            c.push_str(&self.constant_text(ic.inner_class));
            if ic.outer_class != 0 {
                let _ = write!(c, " of {}", self.constant_text(ic.outer_class));
            }
            w(self, &c);
        }
        self.w.indent(-1);
    }

    /// The method a local class is declared in.
    fn write_enclosing_method(&mut self, class: u16, method: u16) {
        let w = |s: &mut Self, t: &str| s.w.line(t);
        self.w
            .print(&format!("EnclosingMethod: #{class}.#{method}"));
        self.w.tab();
        let mut s = format!("// {}", self.class_java_name(class));
        if method != 0 {
            let n = match self.cp.name_and_type(method) {
                Ok((n, _)) => n.into_owned(),
                Err(e) => err_text(&e),
            };
            let _ = write!(s, ".{n}");
        }
        w(self, &s);
    }

    /// The bootstrap methods, with their arguments.
    fn write_bootstrap_methods(&mut self, v: &[BootstrapMethod]) {
        let w = |s: &mut Self, t: &str| s.w.line(t);
        w(self, "BootstrapMethods:");
        for (i, b) in v.iter().enumerate() {
            self.w.indent(1);
            let t = format!("{i}: #{} {}", b.method_ref, self.string_value(b.method_ref));
            w(self, &t);
            self.w.indent(1);
            w(self, "Method arguments:");
            self.w.indent(1);
            for &arg in &b.arguments {
                let t = format!("#{arg} {}", self.string_value(arg));
                w(self, &t);
            }
            self.w.indent(-3);
        }
    }

    /// The parameters' names and flags.
    fn write_method_parameters(&mut self, v: &[MethodParameter]) {
        let w = |s: &mut Self, t: &str| s.w.line(t);
        w(self, "MethodParameters:");
        self.w.indent(1);
        w(self, &format!("{:<31}{}", "Name", "Flags"));
        for p in v {
            let name = if p.name == 0 {
                "<no name>".to_string()
            } else {
                self.string_value(p.name)
            };
            let mut flags = String::new();
            if p.flags & access::FINAL != 0 {
                flags.push_str("final ");
            }
            if p.flags & access::MANDATED != 0 {
                flags.push_str("mandated ");
            }
            if p.flags & access::SYNTHETIC != 0 {
                flags.push_str("synthetic");
            }
            w(self, &format!("{name:<31}{flags}"));
        }
        self.w.indent(-1);
    }

    /// A record's components.
    fn write_record(&mut self, v: &[RecordComponent<'d>]) {
        let w = |s: &mut Self, t: &str| s.w.line(t);
        w(self, "Record:");
        self.w.indent(1);
        for rc in v {
            let t = self.field_type_text(&rc.attributes, rc.descriptor);
            let n = self.utf8(rc.name);
            w(self, &format!("{t} {n};"));
            self.w.indent(1);
            let d = self.utf8(rc.descriptor);
            w(self, &format!("descriptor: {d}"));
            self.write_attributes(&rc.attributes, None);
            self.w.println();
            self.w.indent(-1);
        }
        self.w.indent(-1);
    }

    /// The source range of each run of code.
    fn write_character_ranges(&mut self, v: &[CharacterRange]) {
        let w = |s: &mut Self, t: &str| s.w.line(t);
        w(self, "CharacterRangeTable:");
        self.w.indent(1);
        for e in v {
            self.w.print(&format!(
                "    {:2}, {:2}, {:6x}, {:6x}, {:4x}",
                e.start_pc, e.end_pc, e.character_range_start, e.character_range_end, e.flags
            ));
            self.w.tab();
            let mut s = format!(
                "// {:2}, {:2}, {:4}:{:02}, {:4}:{:02}",
                e.start_pc,
                e.end_pc,
                e.character_range_start >> 10,
                e.character_range_start & 0x3FF,
                e.character_range_end >> 10,
                e.character_range_end & 0x3FF
            );
            for (bit, n) in [
                (0x0001, ", statement"),
                (0x0002, ", block"),
                (0x0004, ", assignment"),
                (0x0008, ", flow-controller"),
                (0x0010, ", flow-target"),
                (0x0020, ", invoke"),
                (0x0040, ", create"),
                (0x0080, ", branch-true"),
                (0x0100, ", branch-false"),
            ] {
                if e.flags & bit != 0 {
                    s.push_str(n);
                }
            }
            w(self, &s);
        }
        self.w.indent(-1);
    }
}
