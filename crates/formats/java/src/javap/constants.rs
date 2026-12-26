//! The constant pool, and what its entries come to.

use super::*;

impl<'d> Javap<'_, 'd> {
    /// javap's `stringValue`: an entry's text.
    pub(super) fn string_value(&self, i: u16) -> String {
        self.string_value_depth(i, 0)
    }

    pub(super) fn string_value_depth(&self, i: u16, depth: usize) -> String {
        if depth > 8 {
            return format!("<#{i}>");
        }
        let cp = self.cp;
        let Some(c) = cp.get(i) else {
            return format!("<invalid constant #{i}>");
        };
        let class = |n: u16| match cp.get(n) {
            Some(Constant::Class { name }) => check_name(&self.utf8(*name)),
            _ => format!("<invalid class #{n}>"),
        };
        match *c {
            Constant::Unusable => format!("<#{i}>"),
            Constant::Utf8(b) => escape_utf8(&decode_modified_utf8(b)),
            Constant::Integer(v) => v.to_string(),
            Constant::Float(bits) => format!("{}f", java_float(f32::from_bits(bits))),
            Constant::Long(v) => format!("{v}l"),
            Constant::Double(bits) => format!("{}d", java_double(f64::from_bits(bits))),
            Constant::Class { name } => check_name(&self.utf8(name)),
            Constant::String { string } => self.string_value_depth(string, depth + 1),
            Constant::Fieldref {
                class: c,
                name_and_type,
            }
            | Constant::Methodref {
                class: c,
                name_and_type,
            }
            | Constant::InterfaceMethodref {
                class: c,
                name_and_type,
            } => format!(
                "{}.{}",
                class(c),
                self.string_value_depth(name_and_type, depth + 1)
            ),
            Constant::NameAndType { name, descriptor } => {
                format!("{}:{}", check_name(&self.utf8(name)), self.utf8(descriptor))
            }
            Constant::MethodHandle { kind, reference } => format!(
                "{} {}",
                ref_kind_name(kind).map_or_else(|| format!("<kind {kind}>"), str::to_string),
                self.string_value_depth(reference, depth + 1)
            ),
            Constant::MethodType { descriptor } => self.utf8(descriptor),
            Constant::Dynamic {
                bootstrap,
                name_and_type,
            }
            | Constant::InvokeDynamic {
                bootstrap,
                name_and_type,
            } => format!(
                "#{bootstrap}:{}",
                self.string_value_depth(name_and_type, depth + 1)
            ),
            Constant::Module { name } | Constant::Package { name } => check_name(&self.utf8(name)),
        }
    }

    /// javap's constant writer's `write`: a tag word and the text, with
    /// references to this class's own members shortened.
    pub(super) fn constant_text(&self, i: u16) -> String {
        if i == 0 {
            return "#0".into();
        }
        let Some(c) = self.cp.get(i) else {
            return format!("#{i}");
        };
        let mut shown = i;
        if let Constant::Fieldref {
            class,
            name_and_type,
        }
        | Constant::Methodref {
            class,
            name_and_type,
        }
        | Constant::InterfaceMethodref {
            class,
            name_and_type,
        } = *c
            && class == self.cf.this_class
        {
            shown = name_and_type;
        }
        let word = match c.tag() {
            tag::UTF8 => "Utf8",
            tag::INTEGER => "int",
            tag::FLOAT => "float",
            tag::LONG => "long",
            tag::DOUBLE => "double",
            tag::CLASS => "class",
            tag::STRING => "String",
            tag::FIELDREF => "Field",
            tag::METHOD_HANDLE => "MethodHandle",
            tag::METHOD_TYPE => "MethodType",
            tag::METHODREF => "Method",
            tag::INTERFACE_METHODREF => "InterfaceMethod",
            tag::INVOKE_DYNAMIC => "InvokeDynamic",
            tag::DYNAMIC => "Dynamic",
            tag::NAME_AND_TYPE => "NameAndType",
            tag::MODULE => "Module",
            tag::PACKAGE => "Package",
            _ => "(unknown tag)",
        };
        format!("{word} {}", self.string_value(shown))
    }

    pub(super) fn write_constant_pool(&mut self) {
        self.w.line("Constant pool:");
        self.w.indent(1);
        let count = self.cp.count();
        let width = count.to_string().len() + 1;
        let mut i = 1usize;
        while i < count {
            let index = u16::try_from(i).unwrap_or(u16::MAX);
            let Some(c) = self.cp.get(index).copied() else {
                i += 1;
                continue;
            };
            let head = format!("{:>width$} = {:<18} ", format!("#{i}"), c.tag_name());
            self.w.print(&head);
            let sv = self.string_value(index);
            match c {
                Constant::Utf8(_)
                | Constant::Integer(_)
                | Constant::Float(_)
                | Constant::Long(_)
                | Constant::Double(_) => self.w.line(&sv),
                Constant::Class { name: n }
                | Constant::Module { name: n }
                | Constant::Package { name: n } => {
                    self.w.print(&format!("#{n}"));
                    self.w.tab();
                    self.w.line(&format!("// {sv}"));
                }
                Constant::String { string } => {
                    self.w.print(&format!("#{string}"));
                    self.w.tab();
                    self.w.line(&format!("// {sv}"));
                }
                Constant::Fieldref {
                    class,
                    name_and_type,
                }
                | Constant::Methodref {
                    class,
                    name_and_type,
                }
                | Constant::InterfaceMethodref {
                    class,
                    name_and_type,
                } => {
                    self.w.print(&format!("#{class}.#{name_and_type}"));
                    self.w.tab();
                    self.w.line(&format!("// {sv}"));
                }
                Constant::NameAndType { name, descriptor } => {
                    self.w.print(&format!("#{name}:#{descriptor}"));
                    self.w.tab();
                    self.w.line(&format!("// {sv}"));
                }
                Constant::MethodHandle { kind, reference } => {
                    self.w.print(&format!("{kind}:#{reference}"));
                    self.w.tab();
                    self.w.line(&format!("// {sv}"));
                }
                Constant::MethodType { descriptor } => {
                    self.w.print(&format!("#{descriptor}"));
                    self.w.tab();
                    self.w.line(&format!("//  {sv}"));
                }
                Constant::Dynamic {
                    bootstrap,
                    name_and_type,
                }
                | Constant::InvokeDynamic {
                    bootstrap,
                    name_and_type,
                } => {
                    self.w.print(&format!("#{bootstrap}:#{name_and_type}"));
                    self.w.tab();
                    self.w.line(&format!("// {sv}"));
                }
                Constant::Unusable => self.w.println(),
            }
            i += if matches!(c, Constant::Long(_) | Constant::Double(_)) {
                2
            } else {
                1
            };
        }
        self.w.indent(-1);
    }
}
