//! A class written as JDK 21's `javap -v -p` writes it: the declaration,
//! versions and flags, the constant pool with each entry resolved, every
//! field and method with its attributes (code disassembled, constant pool
//! references resolved to names), and the class's attributes.
//!
//! The lines javap writes about the file rather than the class (its path,
//! modification time, size, and checksum) are left to the caller
//! ([`Options::file_header`]).

mod annotations;
mod attributes;
mod code;
mod constants;
mod module;
mod names;
mod writer;

use std::fmt::Write as _;

use crate::access::{self, FlagKind, flag_names, modifiers};
use crate::annotations::{Annotation, ElementValue, TargetInfo, TypeAnnotation, target_type_name};
use crate::attributes::{
    Attribute, AttributeValue, AttributesExt, BootstrapMethod, CharacterRange, Code, InnerClass,
    LocalVariable, MethodParameter, Module, RecordComponent,
};
use crate::bytecode::{self, Operand, array_type_name};
use crate::class::{ClassFile, Member};
use crate::constant_pool::{Constant, ConstantPool, decode_modified_utf8, ref_kind_name, tag};
use crate::stackmap::{FrameKind, StackMapFrame, VerificationType};
use crate::types::{
    AnySignature, Type, parse_any_signature, parse_field_descriptor, parse_method_descriptor,
};

use names::*;
use writer::Writer;

/// What to write besides the class.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Lines to write first (javap's `Classfile ...`, `Last modified ...`,
    /// `SHA-256 checksum ...`; all but the first indented one level).
    pub file_header: Vec<String>,
}

struct Javap<'a, 'd> {
    cf: &'a ClassFile<'d>,
    cp: &'a ConstantPool<'d>,
    w: Writer,
}

fn err_text(e: &turbonop_core::Error) -> String {
    format!("<{e}>")
}

impl<'d> Javap<'_, 'd> {
    fn utf8(&self, i: u16) -> String {
        self.cp
            .utf8(i)
            .map_or_else(|e| err_text(&e), std::borrow::Cow::into_owned)
    }

    fn class_java_name(&self, i: u16) -> String {
        match self.cp.class_name(i) {
            Ok(n) => n.replace('/', "."),
            Err(e) => err_text(&e),
        }
    }

    fn write(mut self, options: &Options) -> String {
        let cf = self.cf;
        for (i, l) in options.file_header.iter().enumerate() {
            if i == 1 {
                self.w.indent(1);
            }
            self.w.line(l);
        }
        if options.file_header.len() <= 1 {
            self.w.indent(1);
        }
        if let Some(sf) = cf.attributes.find_map(|v| match v {
            AttributeValue::SourceFile(i) => Some(*i),
            _ => None,
        }) {
            let s = format!("Compiled from \"{}\"", self.utf8(sf));
            self.w.line(&s);
        }
        self.w.indent(-1);
        self.write_declaration();
        self.w.println();
        self.w.indent(1);
        self.w.line(&format!("minor version: {}", cf.minor_version));
        self.w.line(&format!("major version: {}", cf.major_version));
        let flags = flag_names(cf.access_flags, FlagKind::Class);
        self.w.line(&format!(
            "flags: (0x{:04x}) {}",
            cf.access_flags,
            flags.join(", ")
        ));
        self.w.print(&format!("this_class: #{}", cf.this_class));
        if cf.this_class != 0 {
            self.w.tab();
            let s = format!("// {}", self.string_value(cf.this_class));
            self.w.print(&s);
        }
        self.w.println();
        self.w.print(&format!("super_class: #{}", cf.super_class));
        if cf.super_class != 0 {
            self.w.tab();
            let s = format!("// {}", self.string_value(cf.super_class));
            self.w.print(&s);
        }
        self.w.println();
        self.w.line(&format!(
            "interfaces: {}, fields: {}, methods: {}, attributes: {}",
            cf.interfaces.len(),
            cf.fields.len(),
            cf.methods.len(),
            cf.attributes.len()
        ));
        self.w.indent(-1);
        self.write_constant_pool();
        self.w.line("{");
        self.w.indent(1);
        for f in &cf.fields {
            self.write_field(f);
        }
        for (i, m) in cf.methods.iter().enumerate() {
            if i > 0 {
                self.w.println();
            }
            self.write_method(m);
        }
        self.w.indent(-1);
        self.w.line("}");
        self.write_attributes(&cf.attributes, None);
        self.w.out
    }

    fn write_declaration(&mut self) {
        let cf = self.cf;
        let class_flags = if cf.is_interface() {
            cf.access_flags & !access::ABSTRACT
        } else {
            cf.access_flags
        };
        let mods: String = [
            (access::PUBLIC, "public "),
            (access::FINAL, "final "),
            (access::ABSTRACT, "abstract "),
        ]
        .iter()
        .filter(|(b, _)| class_flags & b != 0)
        .map(|(_, s)| *s)
        .collect();
        self.w.print(&mods);
        if cf.is_module() {
            let module = cf.attributes.find_map(|v| match v {
                AttributeValue::Module(m) => Some(m),
                _ => None,
            });
            if let Some(m) = module {
                let name = match self.cp.get(m.name) {
                    Some(Constant::Module { name }) => self.utf8(*name),
                    _ => self.utf8(m.name),
                };
                if m.flags & access::OPEN != 0 {
                    self.w.print("open ");
                }
                self.w.print("module ");
                self.w.print(&name.replace('/', "."));
                if m.version != 0 {
                    let v = self.utf8(m.version);
                    self.w.print(&format!("@{v}"));
                }
                return;
            }
            let n = self.class_java_name(cf.this_class);
            self.w.print(&format!("class {n}"));
            return;
        }
        if cf.is_interface() {
            self.w.print("interface ");
        } else {
            self.w.print("class ");
        }
        let name = self.class_java_name(cf.this_class);
        self.w.print(&name);
        let sig = cf.attributes.signature().map(|i| self.utf8(i));
        let parsed = sig.as_deref().map(parse_any_signature);
        match parsed {
            None | Some(Err(_)) => {
                if !cf.is_interface() && cf.super_class != 0 {
                    let s = self.class_java_name(cf.super_class);
                    if s != "java.lang.Object" {
                        self.w.print(&format!(" extends {s}"));
                    }
                }
                for (i, &iface) in cf.interfaces.iter().enumerate() {
                    let sep = match (i, cf.is_interface()) {
                        (0, false) => " implements ",
                        (0, true) => " extends ",
                        _ => ",",
                    };
                    let n = self.class_java_name(iface);
                    self.w.print(&format!("{sep}{n}"));
                }
            }
            Some(Ok(AnySignature::Class(c))) => {
                let mut s = crate::types::type_params_text(&c.type_params, true);
                // (javap writes `extends java.lang.Object` when verbose.)
                let _ = write!(s, " extends {}", c.superclass);
                if !c.interfaces.is_empty() {
                    let list: Vec<String> = c.interfaces.iter().map(ToString::to_string).collect();
                    let word = if cf.is_interface() {
                        " extends "
                    } else {
                        " implements "
                    };
                    let _ = write!(s, "{word}{}", list.join(", "));
                }
                self.w.print(&s);
            }
            Some(Ok(AnySignature::Field(t))) => {
                self.w.print(&format!(" extends {t}"));
            }
            Some(Ok(AnySignature::Method(_))) => {}
        }
    }

    /// A field type from a descriptor, or the signature's when there is one.
    fn field_type_text(&self, attrs: &[Attribute<'d>], descriptor: u16) -> String {
        if let Some(s) = attrs.signature().map(|i| self.utf8(i))
            && let Ok(AnySignature::Field(t)) = parse_any_signature(&s)
        {
            return t.to_string();
        }
        let d = self.utf8(descriptor);
        parse_field_descriptor(&d).map_or_else(|e| err_text(&e), |t| t.to_string())
    }

    fn write_field(&mut self, f: &Member<'d>) {
        let mods = modifiers(f.access_flags, FlagKind::Field);
        let t = self.field_type_text(&f.attributes, f.descriptor_index);
        let name = self.utf8(f.name_index);
        self.w.line(&format!("{mods}{t} {name};"));
        self.w.indent(1);
        let d = self.utf8(f.descriptor_index);
        self.w.line(&format!("descriptor: {d}"));
        self.w.line(&format!(
            "flags: (0x{:04x}) {}",
            f.access_flags,
            flag_names(f.access_flags, FlagKind::Field).join(", ")
        ));
        self.write_attributes(&f.attributes, None);
        self.w.indent(-1);
        self.w.println();
    }

    fn write_method(&mut self, m: &Member<'d>) {
        let cf = self.cf;
        let mut mods = modifiers(m.access_flags, FlagKind::Method);
        let name = self.utf8(m.name_index);
        // An interface's methods with bodies (but static and private ones)
        // are default methods, from Java 8's class files.
        if cf.is_interface()
            && m.access_flags & (access::ABSTRACT | access::STATIC | access::PRIVATE) == 0
            && name != "<clinit>"
            && cf.major_version >= 52
        {
            mods.push_str("default ");
        }
        let desc = self.utf8(m.descriptor_index);
        let sig = m.attributes.signature().map(|i| self.utf8(i));
        let msig = match sig.as_deref().map(parse_any_signature) {
            Some(Ok(AnySignature::Method(ms))) => Some(ms),
            _ => None,
        };
        let mut s = mods;
        let (ret, params) = if let Some(ms) = &msig {
            let tp = crate::types::type_params_text(&ms.type_params, true);
            if !tp.is_empty() {
                s.push_str(&tp);
                s.push(' ');
            }
            let list: Vec<String> = ms.params.iter().map(ToString::to_string).collect();
            (ms.result.to_string(), format!("({})", list.join(", ")))
        } else {
            match parse_method_descriptor(&desc) {
                Ok(d) => (d.result.to_string(), d.params_text()),
                Err(e) => (err_text(&e), String::new()),
            }
        };
        let params = if m.access_flags & access::VARARGS != 0 {
            match params.rfind("[]") {
                Some(i) if i > 0 => format!("{}...{}", &params[..i], &params[i + 2..]),
                _ => params,
            }
        } else {
            params
        };
        match &*name {
            "<init>" => {
                s.push_str(&self.class_java_name(cf.this_class));
                s.push_str(&params);
            }
            "<clinit>" => s.push_str("{}"),
            _ => {
                let _ = write!(s, "{ret} {name}{params}");
            }
        }
        let exceptions = m.attributes.find_map(|v| match v {
            AttributeValue::Exceptions(e) => Some(e),
            _ => None,
        });
        if let Some(e) = exceptions {
            s.push_str(" throws ");
            match msig.as_ref().filter(|ms| !ms.throws.is_empty()) {
                Some(ms) => {
                    // (javap writes a signature's thrown types as they are,
                    // slashes and all.)
                    let list: Vec<String> = ms.throws.iter().map(raw_type).collect();
                    s.push_str(&list.join(", "));
                }
                None => {
                    let list: Vec<String> = e.iter().map(|&c| self.class_java_name(c)).collect();
                    s.push_str(&list.join(", "));
                }
            }
        }
        s.push(';');
        self.w.line(&s);
        self.w.indent(1);
        self.w.line(&format!("descriptor: {desc}"));
        self.w.line(&format!(
            "flags: (0x{:04x}) {}",
            m.access_flags,
            flag_names(m.access_flags, FlagKind::Method).join(", ")
        ));
        let args = parse_method_descriptor(&desc).map_or_else(
            |e| err_text(&e),
            |d| (d.params.len() + usize::from(m.access_flags & access::STATIC == 0)).to_string(),
        );
        self.write_attributes(&m.attributes, Some(&args));
        self.w.indent(-1);
    }

    fn write_attributes(&mut self, attrs: &[Attribute<'d>], args_size: Option<&str>) {
        for a in attrs {
            self.write_attribute(a, args_size, None);
        }
    }
}

/// `cf` as `javap -v -p` writes it.
pub fn render(cf: &ClassFile<'_>, options: &Options) -> String {
    Javap {
        cf,
        cp: &cf.constant_pool,
        w: Writer::new(),
    }
    .write(options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_as_java_writes_them() {
        for (v, s) in [
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (1.0, "1.0"),
            (2.25, "2.25"),
            (1234567890123.0, "1.234567890123E12"),
            (1e7, "1.0E7"),
            (9_999_999.0, "9999999.0"),
            (0.001, "0.001"),
            (0.0001, "1.0E-4"),
            (4.9e-324, "4.9E-324"),
            (f64::MAX, "1.7976931348623157E308"),
            (100.0, "100.0"),
            (0.1, "0.1"),
            (-12.5, "-12.5"),
        ] {
            assert_eq!(java_double(v), s, "{v}");
        }
        assert_eq!(java_double(f64::NAN), "NaN");
        assert_eq!(java_double(f64::NEG_INFINITY), "-Infinity");
        for (v, s) in [
            (1.5f32, "1.5"),
            (3.0, "3.0"),
            (0.1, "0.1"),
            (1e10, "1.0E10"),
            (-0.0, "-0.0"),
        ] {
            assert_eq!(java_float(v), s, "{v}");
        }
        assert_eq!(java_float(f32::NAN), "NaN");
        assert_eq!(java_float(f32::INFINITY), "Infinity");
    }

    #[test]
    fn names_and_escapes() {
        assert_eq!(check_name("java/lang/Object"), "java/lang/Object");
        assert_eq!(check_name("<init>"), "\"<init>\"");
        assert_eq!(check_name("[Ljava/lang/String;"), "\"[Ljava/lang/String;\"");
        assert_eq!(check_name("module-info"), "\"module-info\"");
        assert_eq!(check_name("java.base"), "\"java.base\"");
        assert_eq!(check_name("a\"b"), "\"a\\\"b\"");
        assert_eq!(check_name(""), "\"\"");
        assert_eq!(check_name("$a/_b1"), "$a/_b1");
        assert_eq!(check_name("1a"), "\"1a\"");
        assert_eq!(escape_utf8("a\"b\\\t\u{1}'é"), "a\\\"b\\\\\\t\\u0001\\'é");
    }

    #[test]
    fn the_writer_holds_spaces_and_sets_tabs() {
        let mut w = Writer::new();
        w.indent(1);
        w.print("x: #1   ");
        w.tab();
        w.print("// c");
        w.println();
        w.print("trailing   ");
        w.println();
        w.indent(-1);
        w.print("a\nb");
        w.println();
        assert_eq!(
            w.out,
            format!("  x: #1{}// c\n  trailing\na\nb\n", " ".repeat(3 + 42 - 7))
        );
    }
}
