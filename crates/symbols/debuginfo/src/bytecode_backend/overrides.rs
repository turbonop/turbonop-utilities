//! Which methods override which, by the classes a file of bytecode has: what
//! a call of a virtual method, or an interface's, may come to.

use super::{BytecodeInfo, Class, Contents, Member, Method, index, separated};

const PUBLIC: u32 = 1;
const PRIVATE: u32 = 2;
const PROTECTED: u32 = 4;
const STATIC: u32 = 8;
const FINAL: u32 = 0x10;
const INTERFACE: u32 = 0x200;

/// How many classes a class is taken to inherit from at most.
const MOST_ANCESTORS: usize = 256;
/// How many methods are looked for in all, about: real files' are fewer, and
/// a hostile one's would have no end.
const MOST_LOOKED_FOR: usize = 50_000_000;

/// A method, and one that overrides it (or implements it, if it is an
/// interface's): both as indices into [`Contents::methods`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Override {
    /// The one that is overridden.
    pub base: u32,
    /// The one that runs in its place.
    pub by: u32,
}

/// What a class inherits from, of what the file has: the nearest first.
struct Ancestors {
    classes: Vec<u32>,
    interfaces: Vec<u32>,
}

impl BytecodeInfo<'_> {
    /// Every method that another of the file overrides, with each that does,
    /// in order: its superclasses' and interfaces', by name and descriptor;
    /// and an interface's method that a class has from a superclass that
    /// doesn't implement the interface itself. (What is of classes that the
    /// file doesn't have isn't known.)
    pub fn overrides(&self) -> Vec<Override> {
        let contents = self.contents();
        let mut of_class: Vec<Vec<u32>> = vec![Vec::new(); contents.classes.len()];
        for (i, m) in contents.methods.iter().enumerate() {
            if m.access & (STATIC | PRIVATE) == 0
                && !m.simple.starts_with('<')
                && let Some(all) = of_class.get_mut(m.class as usize)
            {
                all.push(index(i));
            }
        }
        let most = (MOST_LOOKED_FOR / of_class.len().max(1)).max(1024);
        let found = turbonop_par::map_range(of_class.len(), 64, |class| {
            self.of_class(index(class), &of_class, most)
        });
        let mut found = found.concat();
        found.sort_unstable();
        found.dedup();
        found
    }

    fn of_class(&self, class: u32, methods: &[Vec<u32>], most: usize) -> Vec<Override> {
        let contents = self.contents();
        let own = &methods[class as usize];
        let is_interface = contents.classes[class as usize].access & INTERFACE != 0;
        let ancestors = self.ancestors(class);
        let mut left = most;
        let mut out = Vec::new();
        let mut look = |class: u32, key: &str| {
            left = left.checked_sub(1)?;
            match self.members().get(&(class, key.to_string())) {
                Some(Member::Method(m)) => Some(*m),
                _ => None,
            }
        };
        for &by in own {
            let method = &contents.methods[by as usize];
            let key = key(method);
            for &a in ancestors.classes.iter().chain(&ancestors.interfaces) {
                if let Some(base) = look(a, &key)
                    && is_overridable(contents, base, method.class)
                {
                    out.push(Override { base, by });
                }
            }
        }
        if is_interface {
            return out;
        }
        // (What it has from a superclass for its interfaces.)
        for base in ancestors
            .interfaces
            .iter()
            .flat_map(|&i| &methods[i as usize])
        {
            let key = key(&contents.methods[*base as usize]);
            if look(class, &key).is_some() {
                continue;
            }
            let inherited = ancestors.classes.iter().find_map(|&a| look(a, &key));
            if let Some(by) = inherited
                && contents.methods[by as usize].access & (PUBLIC | STATIC) == PUBLIC
            {
                out.push(Override { base: *base, by });
            }
        }
        out
    }

    fn ancestors(&self, class: u32) -> Ancestors {
        let all = &self.contents().classes;
        let mut found = vec![class];
        let mut at = 0;
        while at < found.len() {
            let from = &all[found[at] as usize];
            for name in &from.supers {
                if found.len() < MOST_ANCESTORS
                    && let Some(s) = self.class_named(name, from)
                    && !found.contains(&s)
                {
                    found.push(s);
                }
            }
            at += 1;
        }
        let rest = found.into_iter().skip(1);
        let (interfaces, classes) = rest.partition(|&c| is_interface(&all[c as usize]));
        Ancestors {
            classes,
            interfaces,
        }
    }
}

fn is_interface(class: &Class) -> bool {
    class.access & INTERFACE != 0
}

/// As [`BytecodeInfo::members`] has it.
fn key(method: &Method) -> String {
    format!("{}{}", method.simple, separated(&method.descriptor))
}

/// Whether a method of class `by` with the name and descriptor of `base`, an
/// ancestor's, overrides it.
fn is_overridable(contents: &Contents, base: u32, by: u32) -> bool {
    let method = &contents.methods[base as usize];
    if method.access & (STATIC | PRIVATE | FINAL) != 0 {
        return false;
    }
    let package = |class: u32| &contents.classes[class as usize].package;
    method.access & (PUBLIC | PROTECTED) != 0 || package(method.class) == package(by)
}
