//! What of a class uses each of its constants: a method or field alone, or
//! the class (by itself, or several of its members), or nothing.
//!
//! A constant is used by what names it, and by what uses a constant that
//! does (a method that calls another uses its Methodref, and that one's
//! class, name, and descriptor). A bootstrap method's constants are used by
//! what uses a call site or dynamic constant of it.

use crate::ClassFile;
use crate::annotations::{Annotation, ElementValue};
use crate::attributes::{Attribute, AttributeValue, Exports, RecordComponent};
use crate::bytecode::{self, Operand};
use crate::constant_pool::Constant;
use crate::stackmap::{FrameKind, StackMapFrame, VerificationType};

/// What uses a constant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum User {
    /// Nothing.
    #[default]
    None,
    /// A field alone (its index).
    Field(u16),
    /// A method alone (its index).
    Method(u16),
    /// The class itself, or several of its members.
    Class,
}

impl User {
    /// What uses what this and `other` do.
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::None, one) | (one, Self::None) => one,
            (a, b) if a == b => a,
            _ => Self::Class,
        }
    }
}

/// What uses each constant of `class`, by index. None if that can't be
/// known: the class has an attribute that isn't, or code or an attribute
/// that can't be read, any of which may name a constant.
pub fn constant_users(class: &ClassFile<'_>) -> Option<Vec<User>> {
    let pool = &class.constant_pool;
    let mut found = Users {
        class,
        users: vec![User::None; pool.count()],
        bootstraps: &[],
        bootstrap_users: Vec::new(),
        owner: User::Class,
        waiting: Vec::new(),
    };
    for a in &class.attributes {
        if let AttributeValue::BootstrapMethods(b) = &a.value {
            found.bootstraps = b;
            found.bootstrap_users = vec![User::None; b.len()];
        }
    }
    found.all([class.this_class, class.super_class]);
    found.all(class.interfaces.iter().copied());
    found.attributes(&class.attributes)?;
    let members = [
        (&class.fields, User::Field as fn(u16) -> User),
        (&class.methods, User::Method),
    ];
    for (members, owner) in members {
        for (i, m) in members.iter().enumerate() {
            found.owner = owner(u16::try_from(i).ok()?);
            found.all([m.name_index, m.descriptor_index]);
            found.attributes(&m.attributes)?;
        }
    }
    Some(found.users)
}

struct Users<'a, 'd> {
    class: &'a ClassFile<'d>,
    users: Vec<User>,
    bootstraps: &'a [crate::attributes::BootstrapMethod],
    bootstrap_users: Vec<User>,
    /// Whose the constants that are being gone through are.
    owner: User,
    /// Constants to go through.
    waiting: Vec<u16>,
}

impl Users<'_, '_> {
    fn all(&mut self, constants: impl IntoIterator<Item = u16>) {
        for c in constants {
            self.one(c);
        }
    }

    /// Constant `index`, and those it names. (0 is none.)
    fn one(&mut self, index: u16) {
        self.waiting.push(index);
        while let Some(index) = self.waiting.pop() {
            let Some(user) = self.users.get_mut(usize::from(index)) else {
                continue;
            };
            let both = user.and(self.owner);
            // (What it names is already used by all that uses it.)
            if both == *user {
                continue;
            }
            *user = both;
            let Some(constant) = self.class.constant_pool.get(index) else {
                continue;
            };
            match *constant {
                Constant::Class { name }
                | Constant::Module { name }
                | Constant::Package { name } => {
                    self.waiting.push(name);
                }
                Constant::String { string: a } | Constant::MethodType { descriptor: a } => {
                    self.waiting.push(a);
                }
                Constant::MethodHandle { reference, .. } => self.waiting.push(reference),
                Constant::Fieldref {
                    class: a,
                    name_and_type: b,
                }
                | Constant::Methodref {
                    class: a,
                    name_and_type: b,
                }
                | Constant::InterfaceMethodref {
                    class: a,
                    name_and_type: b,
                }
                | Constant::NameAndType {
                    name: a,
                    descriptor: b,
                } => self.waiting.extend([a, b]),
                Constant::Dynamic {
                    bootstrap,
                    name_and_type,
                }
                | Constant::InvokeDynamic {
                    bootstrap,
                    name_and_type,
                } => {
                    self.waiting.push(name_and_type);
                    self.bootstrap(usize::from(bootstrap));
                }
                Constant::Unusable
                | Constant::Utf8(_)
                | Constant::Integer(_)
                | Constant::Float(_)
                | Constant::Long(_)
                | Constant::Double(_) => {}
            }
        }
    }

    /// Bootstrap method `index`'s constants. (Many call sites may be of
    /// one.)
    fn bootstrap(&mut self, index: usize) {
        let Some(user) = self.bootstrap_users.get_mut(index) else {
            return;
        };
        let both = user.and(self.owner);
        if both != *user {
            *user = both;
            let b = &self.bootstraps[index];
            self.waiting.push(b.method_ref);
            self.waiting.extend(&b.arguments);
        }
    }

    fn attributes(&mut self, all: &[Attribute<'_>]) -> Option<()> {
        all.iter().try_for_each(|a| self.attribute(a))
    }

    fn attribute(&mut self, attribute: &Attribute<'_>) -> Option<()> {
        use AttributeValue as V;
        self.one(attribute.name_index);
        match &attribute.value {
            V::Unknown | V::Malformed(_) => return None,
            V::ConstantValue(c)
            | V::Signature(c)
            | V::SourceFile(c)
            | V::ModuleMainClass(c)
            | V::NestHost(c)
            | V::ModuleTarget(c)
            | V::SourceId(c)
            | V::CompilationId(c) => self.one(*c),
            V::Exceptions(all)
            | V::ModulePackages(all)
            | V::NestMembers(all)
            | V::PermittedSubclasses(all) => self.all(all.iter().copied()),
            V::EnclosingMethod { class, method } => self.all([*class, *method]),
            V::Code(code) => {
                for i in bytecode::decode(code.code) {
                    match i.ok()?.operand {
                        Operand::Constant(c)
                        | Operand::InvokeInterface { index: c, .. }
                        | Operand::InvokeDynamic { index: c }
                        | Operand::MultiANewArray { index: c, .. } => self.one(c),
                        _ => {}
                    }
                }
                self.all(code.exception_table.iter().map(|h| h.catch_type));
                self.attributes(&code.attributes)?;
            }
            V::StackMapTable(frames) => frames.iter().for_each(|f| self.frame(f)),
            V::InnerClasses(all) => {
                for c in all {
                    self.all([c.inner_class, c.outer_class, c.inner_name]);
                }
            }
            V::LocalVariableTable(all) | V::LocalVariableTypeTable(all) => {
                for l in all {
                    self.all([l.name, l.descriptor]);
                }
            }
            V::RuntimeVisibleAnnotations(all) | V::RuntimeInvisibleAnnotations(all) => {
                self.annotations(all);
            }
            V::RuntimeVisibleParameterAnnotations(all)
            | V::RuntimeInvisibleParameterAnnotations(all) => {
                all.iter().for_each(|a| self.annotations(a));
            }
            V::RuntimeVisibleTypeAnnotations(all) | V::RuntimeInvisibleTypeAnnotations(all) => {
                all.iter().for_each(|a| self.annotation(&a.annotation));
            }
            V::AnnotationDefault(value) => self.element(value),
            V::MethodParameters(all) => self.all(all.iter().map(|p| p.name)),
            V::Module(m) => {
                self.all([m.name, m.version]);
                for r in &m.requires {
                    self.all([r.module, r.version]);
                }
                for Exports { package, to, .. } in m.exports.iter().chain(&m.opens) {
                    self.one(*package);
                    self.all(to.iter().copied());
                }
                self.all(m.uses.iter().copied());
                for p in &m.provides {
                    self.one(p.service);
                    self.all(p.with.iter().copied());
                }
            }
            V::Record(all) => {
                for RecordComponent {
                    name,
                    descriptor,
                    attributes,
                } in all
                {
                    self.all([*name, *descriptor]);
                    self.attributes(attributes)?;
                }
            }
            V::ModuleHashes { algorithm, hashes } => {
                self.one(*algorithm);
                self.all(hashes.iter().map(|h| h.0));
            }
            // (Bootstrap methods are gone through as they are used.)
            V::BootstrapMethods(_)
            | V::Synthetic
            | V::Deprecated
            | V::SourceDebugExtension(_)
            | V::LineNumberTable(_)
            | V::ModuleResolution(_)
            | V::CharacterRangeTable(_) => {}
        }
        Some(())
    }

    fn frame(&mut self, frame: &StackMapFrame) {
        let mut types = |all: &[VerificationType]| {
            for t in all {
                if let VerificationType::Object(c) = t {
                    self.one(*c);
                }
            }
        };
        match &frame.kind {
            FrameKind::Same | FrameKind::Chop(_) => {}
            FrameKind::SameLocals1StackItem(t) => types(std::slice::from_ref(t)),
            FrameKind::Append(locals) => types(locals),
            FrameKind::Full { locals, stack } => {
                types(locals);
                types(stack);
            }
        }
    }

    fn annotations(&mut self, all: &[Annotation]) {
        all.iter().for_each(|a| self.annotation(a));
    }

    fn annotation(&mut self, annotation: &Annotation) {
        self.one(annotation.type_index);
        for (name, value) in &annotation.elements {
            self.one(*name);
            self.element(value);
        }
    }

    fn element(&mut self, value: &ElementValue) {
        match value {
            ElementValue::Const { index, .. } | ElementValue::Class(index) => self.one(*index),
            ElementValue::Enum {
                type_name,
                const_name,
            } => self.all([*type_name, *const_name]),
            ElementValue::Annotation(a) => self.annotation(a),
            ElementValue::Array(all) => all.iter().for_each(|v| self.element(v)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn users_of(name: &str, check: impl Fn(&ClassFile<'_>, &[User])) {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/java/main/");
        let data = std::fs::read(format!("{root}{name}")).unwrap();
        let class = ClassFile::parse(&data).unwrap();
        check(&class, &constant_users(&class).unwrap());
    }

    /// What javap says of Color.class: `describe` alone names the
    /// constants of what it calls; the class, and `values`, both name
    /// `$VALUES`; and nothing is unused.
    #[test]
    fn users_of_an_enum() {
        users_of("fixture/Color.class", |class, users| {
            let pool = &class.constant_pool;
            let of = |text: &str| {
                let is = |c: &Constant<'_>| matches!(c, Constant::Utf8(t) if *t == text.as_bytes());
                users[pool.entries().iter().position(is).unwrap()]
            };
            let method = |name: &str| {
                let is = |m: &crate::Member<'_>| m.name(pool).unwrap() == name;
                User::Method(u16::try_from(class.methods.iter().position(is).unwrap()).unwrap())
            };
            assert_eq!(of("describe"), method("describe"));
            assert_eq!(of("valueOf"), method("valueOf"));
            assert_eq!(of("rgb"), User::Class);
            assert_eq!(of("Color.java"), User::Class);
            assert_eq!(of("Code"), User::Class);
            for (constant, user) in pool.entries().iter().zip(users) {
                assert!(
                    *user != User::None || *constant == Constant::Unusable,
                    "{constant:?}"
                );
            }
        });
    }

    /// Constants are laid end to end, as large as they say.
    #[test]
    fn constants_fill_their_pool() {
        for name in ["Color", "Everything", "Generics", "Wide"] {
            users_of(&format!("fixture/{name}.class"), |class, _| {
                let pool = class.layout().constant_pool.clone();
                let all = class.constant_pool.entries().iter();
                // (The count is before them.)
                let end = all.fold(pool.start + 2, |at, c| at + c.size());
                assert_eq!(end, pool.end, "{name}");
            });
        }
    }

    /// Every fixture javac wrote uses all of its constants.
    #[test]
    fn the_fixtures_use_their_constants() {
        for name in [
            "Everything",
            "Annotated",
            "Generics",
            "Inners",
            "Point",
            "Wide",
        ] {
            users_of(&format!("fixture/{name}.class"), |class, users| {
                let all = class.constant_pool.entries().iter().zip(users);
                let unused = all.filter(|(c, u)| **c != Constant::Unusable && **u == User::None);
                assert_eq!(unused.count(), 0, "{name}");
                assert!(users.iter().any(|u| matches!(u, User::Method(_))), "{name}");
            });
        }
    }
}
