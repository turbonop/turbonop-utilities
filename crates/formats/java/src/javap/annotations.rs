//! Annotations: each by its indices, then as Java writes it.

use super::*;

impl<'d> Javap<'_, 'd> {
    pub(super) fn write_annotations(&mut self, head: &str, v: &[Annotation]) {
        self.w.line(head);
        self.w.indent(1);
        for (i, a) in v.iter().enumerate() {
            self.w.print(&format!("{i}: "));
            self.write_annotation_both(a);
            self.w.println();
        }
        self.w.indent(-1);
    }

    pub(super) fn write_parameter_annotations(&mut self, head: &str, v: &[Vec<Annotation>]) {
        self.w.line(head);
        self.w.indent(1);
        for (p, list) in v.iter().enumerate() {
            self.w.line(&format!("parameter {p}: "));
            self.w.indent(1);
            for (i, a) in list.iter().enumerate() {
                self.w.print(&format!("{i}: "));
                self.write_annotation_both(a);
                self.w.println();
            }
            self.w.indent(-1);
        }
        self.w.indent(-1);
    }

    pub(super) fn write_type_annotations(
        &mut self,
        head: &str,
        v: &[TypeAnnotation],
        _code: Option<&Code<'d>>,
    ) {
        self.w.line(head);
        self.w.indent(1);
        for (i, t) in v.iter().enumerate() {
            self.w.print(&format!("{i}: "));
            self.write_annotation(&t.annotation, false);
            self.w.print(": ");
            let pos = self.position_text(t);
            self.w.print(&pos);
            self.w.println();
            self.w.indent(1);
            self.write_annotation(&t.annotation, true);
            self.w.indent(-1);
            self.w.println();
        }
        self.w.indent(-1);
    }

    pub(super) fn position_text(&self, t: &TypeAnnotation) -> String {
        let mut s = target_type_name(t.target_type)
            .map_or_else(|| format!("UNKNOWN({:#x})", t.target_type), str::to_string);
        match &t.target {
            TargetInfo::Offset { offset } => {
                let _ = write!(s, ", offset={offset}");
            }
            TargetInfo::LocalVariable(ranges) => {
                s.push_str(", {");
                for (i, r) in ranges.iter().enumerate() {
                    if i != 0 {
                        s.push_str("; ");
                    }
                    let _ = write!(
                        s,
                        "start_pc={}, length={}, index={}",
                        r.start_pc, r.length, r.index
                    );
                }
                s.push('}');
            }
            TargetInfo::Catch { index } => {
                let _ = write!(s, ", exception_index={index}");
            }
            TargetInfo::TypeParameter { index } => {
                let _ = write!(s, ", param_index={index}");
            }
            TargetInfo::TypeParameterBound { param, bound } => {
                let _ = write!(s, ", param_index={param}, bound_index={bound}");
            }
            TargetInfo::Supertype { index } => {
                let _ = write!(s, ", type_index={index}");
            }
            TargetInfo::Throws { index } => {
                let _ = write!(s, ", type_index={index}");
            }
            TargetInfo::FormalParameter { index } => {
                let _ = write!(s, ", param_index={index}");
            }
            TargetInfo::TypeArgument { offset, index } => {
                let _ = write!(s, ", offset={offset}, type_index={index}");
            }
            TargetInfo::Empty => {}
        }
        if !t.path.is_empty() {
            let steps: Vec<String> = t
                .path
                .iter()
                .map(|p| match p.kind {
                    0 => "ARRAY".to_string(),
                    1 => "INNER_TYPE".to_string(),
                    2 => "WILDCARD".to_string(),
                    _ => format!("TYPE_ARGUMENT({})", p.argument_index),
                })
                .collect();
            let _ = write!(s, ", location=[{}]", steps.join(", "));
        }
        s
    }

    /// An annotation twice, as javap writes one: indices, then (indented)
    /// resolved.
    pub(super) fn write_annotation_both(&mut self, a: &Annotation) {
        self.write_annotation(a, false);
        self.w.println();
        self.w.indent(1);
        self.write_annotation(a, true);
        self.w.indent(-1);
    }

    pub(super) fn write_element_value_both(&mut self, v: &ElementValue) {
        self.write_element_value(v, false);
        self.w.println();
        self.w.indent(1);
        self.write_element_value(v, true);
        self.w.indent(-1);
    }

    pub(super) fn write_annotation(&mut self, a: &Annotation, resolve: bool) {
        if resolve {
            let t = self.utf8(a.type_index);
            let d = parse_field_descriptor(&t)
                .map_or_else(|_| format!("#{}", a.type_index), |t| t.to_string());
            self.w.print(&d);
            if !a.elements.is_empty() {
                self.w.line("(");
                self.w.indent(1);
                for (n, v) in &a.elements {
                    let name = self.string_value(*n);
                    self.w.print(&format!("{name}="));
                    self.write_element_value(v, true);
                    self.w.println();
                }
                self.w.indent(-1);
                self.w.print(")");
            }
        } else {
            self.w.print(&format!("#{}(", a.type_index));
            for (i, (n, v)) in a.elements.iter().enumerate() {
                if i > 0 {
                    self.w.print(",");
                }
                self.w.print(&format!("#{n}="));
                self.write_element_value(v, false);
            }
            self.w.print(")");
        }
    }

    pub(super) fn write_element_value(&mut self, v: &ElementValue, resolve: bool) {
        match v {
            ElementValue::Const { tag: t, index } => {
                if !resolve {
                    self.w.print(&format!("{}#{index}", char::from(*t)));
                    return;
                }
                let s = match t {
                    b'B' => format!("(byte) {}", self.string_value(*index)),
                    b'C' => match self.cp.get(*index) {
                        Some(Constant::Integer(c)) => {
                            let ch = char::from_u32((*c as u32) & 0xFFFF).unwrap_or('\u{FFFD}');
                            format!("'{ch}'")
                        }
                        _ => format!("'{}'", self.string_value(*index)),
                    },
                    b'S' => format!("(short) {}", self.string_value(*index)),
                    b'Z' => match self.cp.get(*index) {
                        Some(Constant::Integer(z)) => (*z != 0).to_string(),
                        _ => self.string_value(*index),
                    },
                    b's' => format!("\"{}\"", self.string_value(*index)),
                    _ => self.string_value(*index),
                };
                self.w.print(&s);
            }
            ElementValue::Enum {
                type_name,
                const_name,
            } => {
                if resolve {
                    let s = format!(
                        "{}.{}",
                        self.string_value(*type_name),
                        self.string_value(*const_name)
                    );
                    self.w.print(&s);
                } else {
                    self.w.print(&format!("e#{type_name}.#{const_name}"));
                }
            }
            ElementValue::Class(i) => {
                if resolve {
                    let s = format!("class {}", self.string_value(*i));
                    self.w.print(&s);
                } else {
                    self.w.print(&format!("c#{i}"));
                }
            }
            ElementValue::Annotation(a) => {
                self.w.print("@");
                self.write_annotation(a, resolve);
            }
            ElementValue::Array(values) => {
                self.w.print("[");
                for (i, v) in values.iter().enumerate() {
                    if i > 0 {
                        self.w.print(",");
                    }
                    self.write_element_value(v, resolve);
                }
                self.w.print("]");
            }
        }
    }
}
