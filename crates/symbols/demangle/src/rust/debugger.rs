//! Rust's types, as rustc names them for Microsoft's debuggers.
//!
//! For a target whose debug information is a PDB, rustc spells types' names
//! so that a debugger that reads C++ can parse them: `ref$<str$>` for
//! `&str`, `enum2$<core::option::Option<u8> >` for `core::option::Option<u8>`.
//! [`type_name`] reads such a name back: the result is what rustc gives the
//! same type in DWARF.
//!
//! | spelled | in Rust |
//! |---|---|
//! | `enum2$<E>` | `E` |
//! | `tuple$<A,B>` | `(A, B)` |
//! | `ref$<T>`, `ref_mut$<T>` | `&T`, `&mut T` |
//! | `ptr_const$<T>`, `ptr_mut$<T>` | `*const T`, `*mut T` |
//! | `slice2$<T>`, `array$<T,3>`, `str$`, `never$` | `[T]`, `[T; 3]`, `str`, `!` |
//! | `dyn$<Fn<tuple$<A>,assoc$<Output,B> >,Send>` | `(dyn Fn<(A), Output=B> + Send)` |
//! | `R (*)(A,B)`, `void (*)()` | `fn(A, B) -> R`, `fn()` |
//! | `f::closure_env$0`, `impl$2` | `f::{closure_env#0}`, `{impl#2}` |
//! | `impl$<T, Trait>::vtable$` | `<T as Trait>::{vtable}` |
//!
//! (A function pointer's spelling leaves out `unsafe` and `extern "C"`, and
//! so does what is read from it.)

use alloc::string::String;

/// How deep types nest in a name that is read.
const MAX_DEPTH: u32 = 128;

/// The Rust name of the type that rustc spells `name` for a debugger of
/// C++; `None` if that isn't how it spells any (such a name is best shown as
/// it is).
pub fn type_name(name: &str) -> Option<String> {
    let mut p = Parser {
        rest: name,
        out: String::with_capacity(name.len()),
    };
    p.ty(0)?;
    p.rest.is_empty().then_some(p.out)
}

/// The types spelled as one word and one type in brackets: what is written
/// before the type, and after it.
const WRAPPERS: [(&str, &str, &str); 6] = [
    ("enum2$<", "", ""),
    ("ref$<", "&", ""),
    ("ref_mut$<", "&mut ", ""),
    ("ptr_const$<", "*const ", ""),
    ("ptr_mut$<", "*mut ", ""),
    ("slice2$<", "[", "]"),
];

/// Reads a name from its start, writing what it reads in Rust's spelling.
/// Each function is `None` where the name isn't as rustc writes it.
struct Parser<'a> {
    rest: &'a str,
    out: String,
}

impl Parser<'_> {
    fn eat(&mut self, text: &str) -> bool {
        match self.rest.strip_prefix(text) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn expect(&mut self, text: &str) -> Option<()> {
        self.eat(text).then_some(())
    }

    /// The end of a list in angle brackets: ` >` after another's end.
    fn close(&mut self) -> Option<()> {
        self.eat(" ");
        self.expect(">")
    }

    /// A type, and `(*)(...)` after it if it is what a function pointer
    /// returns.
    fn ty(&mut self, depth: u32) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        let start = self.out.len();
        let nothing = self.rest.starts_with("void (*)(");
        if nothing {
            self.expect("void")?;
        } else {
            self.primary(depth)?;
        }
        // (One returned by another: `R (*)(A) (*)(B)`.)
        let mut returned_by = depth;
        while self.eat(" (*)(") {
            returned_by += 1;
            if returned_by > MAX_DEPTH {
                return None;
            }
            let returned = self.out.split_off(start);
            self.out.push_str("fn(");
            if !self.eat(")") {
                loop {
                    self.ty(depth + 1)?;
                    if self.eat(")") {
                        break;
                    }
                    self.comma()?;
                }
            }
            self.out.push(')');
            if !returned.is_empty() {
                self.out.push_str(" -> ");
                self.out.push_str(&returned);
            }
        }
        Some(())
    }

    fn comma(&mut self) -> Option<()> {
        self.expect(",")?;
        self.eat(" ");
        self.out.push_str(", ");
        Some(())
    }

    /// A type that is no function pointer.
    fn primary(&mut self, depth: u32) -> Option<()> {
        for (word, before, after) in WRAPPERS {
            if self.eat(word) {
                self.out.push_str(before);
                self.ty(depth + 1)?;
                self.close()?;
                self.out.push_str(after);
                // (An enum's variants' structures are named inside it.)
                return if word == "enum2$<" && self.eat("::") {
                    self.out.push_str("::");
                    self.path(depth)
                } else {
                    Some(())
                };
            }
        }
        if self.eat("tuple$<") {
            self.out.push('(');
            if !self.eat(">") {
                loop {
                    self.ty(depth + 1)?;
                    if self.close().is_some() {
                        break;
                    }
                    self.comma()?;
                }
            }
            self.out.push(')');
            return Some(());
        }
        if self.eat("array$<") {
            self.out.push('[');
            self.ty(depth + 1)?;
            self.expect(",")?;
            self.out.push_str("; ");
            self.constant()?;
            self.close()?;
            self.out.push(']');
            return Some(());
        }
        if self.eat("dyn$<") {
            return self.trait_object(depth);
        }
        if self.eat("impl$<") {
            self.out.push('<');
            self.ty(depth + 1)?;
            self.expect(", ")?;
            self.out.push_str(" as ");
            self.ty(depth + 1)?;
            self.close()?;
            self.out.push('>');
            let which = if self.eat("::vtable_type$") {
                "::{vtable_type}"
            } else {
                self.expect("::vtable$")?;
                "::{vtable}"
            };
            self.out.push_str(which);
            return Some(());
        }
        for (word, name) in [("str$", "str"), ("never$", "!")] {
            if self.eat(word) {
                self.out.push_str(name);
                return Some(());
            }
        }
        self.path(depth)
    }

    /// The traits of a trait object, past `dyn$<`.
    fn trait_object(&mut self, depth: u32) -> Option<()> {
        let start = self.out.len();
        self.out.push_str("dyn ");
        let mut traits = 1;
        loop {
            self.path(depth + 1)?;
            if self.close().is_some() {
                break;
            }
            self.expect(",")?;
            self.out.push_str(" + ");
            traits += 1;
        }
        if traits > 1 {
            self.out.insert(start, '(');
            self.out.push(')');
        }
        Some(())
    }

    /// `a::b<C,D>::e$0`, a type's or a trait's.
    fn path(&mut self, depth: u32) -> Option<()> {
        loop {
            self.segment()?;
            if self.eat("<") {
                self.out.push('<');
                loop {
                    self.argument(depth + 1)?;
                    if self.close().is_some() {
                        break;
                    }
                    self.comma()?;
                }
                self.out.push('>');
            }
            if !self.eat("::") {
                return Some(());
            }
            self.out.push_str("::");
        }
    }

    /// One generic argument: a type, a constant, or (a trait object's) an
    /// associated type.
    fn argument(&mut self, depth: u32) -> Option<()> {
        if self.eat("assoc$<") {
            self.segment()?;
            self.expect(",")?;
            self.out.push('=');
            self.ty(depth)?;
            return self.close();
        }
        if self
            .rest
            .starts_with(|c: char| c == '-' || c.is_ascii_digit())
        {
            return self.constant();
        }
        self.ty(depth)
    }

    /// A constant: a number, or a hash of what it is.
    fn constant(&mut self) -> Option<()> {
        if self.rest.starts_with("CONST$") {
            return self.segment();
        }
        if self.eat("-") {
            self.out.push('-');
        }
        let digits = self.word(|c| c.is_ascii_digit())?;
        self.out.push_str(digits);
        Some(())
    }

    /// A name, or one rustc made up: `closure_env$0`.
    fn segment(&mut self) -> Option<()> {
        let name = self.word(|c| c == '_' || c.is_alphanumeric())?;
        if name.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        if self.eat("$") {
            let digits = match name {
                "CONST" => self.word(|c| c.is_ascii_hexdigit())?,
                _ => self.word(|c| c.is_ascii_digit())?,
            };
            for part in ["{", name, "#", digits, "}"] {
                self.out.push_str(part);
            }
        } else {
            self.out.push_str(name);
        }
        Some(())
    }
}

impl<'a> Parser<'a> {
    /// The characters that `is` is true of, one at least.
    fn word(&mut self, is: impl Fn(char) -> bool) -> Option<&'a str> {
        let end = self.rest.find(|c| !is(c)).unwrap_or(self.rest.len());
        let (word, rest) = self.rest.split_at(end);
        self.rest = rest;
        (!word.is_empty()).then_some(word)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each spelling, as rustc writes it in a PDB, and what it writes in
    /// DWARF for the same type.
    #[test]
    fn as_in_dwarf() {
        for (spelled, rust) in [
            ("str$", "str"),
            ("never$", "!"),
            ("u8", "u8"),
            ("tuple$<>", "()"),
            ("tuple$<usize>", "(usize)"),
            ("tuple$<u32,ref$<str$> >", "(u32, &str)"),
            ("ref$<slice2$<u8> >", "&[u8]"),
            ("ref_mut$<array$<u8,8> >", "&mut [u8; 8]"),
            ("ptr_const$<ptr_mut$<i8> >", "*const *mut i8"),
            (
                "enum2$<core::option::Option<alloc::string::String> >",
                "core::option::Option<alloc::string::String>",
            ),
            (
                "enum2$<core::option::Option<enum2$<core::option::Option<bool> > > >::Some",
                "core::option::Option<core::option::Option<bool>>::Some",
            ),
            (
                "std::collections::hash::map::HashMap<u64,u64,s::State,alloc::alloc::Global>",
                "std::collections::hash::map::HashMap<u64, u64, s::State, alloc::alloc::Global>",
            ),
            (
                "a::Matrix<f32,3,-1,true,CONST$3b9ac9ff>",
                "a::Matrix<f32, 3, -1, true, {CONST#3b9ac9ff}>",
            ),
            (
                "alloc::vec::impl$22::extend_trusted::closure_env$0<u8>",
                "alloc::vec::{impl#22}::extend_trusted::{closure_env#0}<u8>",
            ),
            (
                "enum2$<enums::wait::async_fn_env$0>",
                "enums::wait::{async_fn_env#0}",
            ),
            ("dyn$<core::any::Any>", "dyn core::any::Any"),
            (
                "ref_mut$<dyn$<core::any::Any,core::marker::Send> >",
                "&mut (dyn core::any::Any + core::marker::Send)",
            ),
            (
                "ref$<dyn$<core::ops::function::Fn<tuple$<ref$<str$> >,assoc$<Output,bool> > > >",
                "&dyn core::ops::function::Fn<(&str), Output=bool>",
            ),
            (
                "dyn$<core::iter::Iterator<assoc$<Item,tuple$<A,B> > > >",
                "dyn core::iter::Iterator<Item=(A, B)>",
            ),
            ("void (*)()", "fn()"),
            ("ref$<str$> (*)(ref$<str$>,u8)", "fn(&str, u8) -> &str"),
            (
                "core::marker::PhantomData<ref$<tuple$<> > (*)(ref$<tuple$<> >)>",
                "core::marker::PhantomData<fn(&()) -> &()>",
            ),
            ("void (*)(u8) (*)()", "fn() -> fn(u8)"),
            (
                "impl$<ref$<u32>, core::fmt::Debug>::vtable_type$",
                "<&u32 as core::fmt::Debug>::{vtable_type}",
            ),
            (
                "impl$<a::closure_env$0<u8>, core::ops::FnMut<tuple$<usize> > >::vtable$",
                "<a::{closure_env#0}<u8> as core::ops::FnMut<(usize)>>::{vtable}",
            ),
            ("krate::Caf\u{e9}<u8>", "krate::Caf\u{e9}<u8>"),
        ] {
            assert_eq!(type_name(spelled).as_deref(), Some(rust), "{spelled}");
        }
    }

    /// What isn't rustc's spelling of a type, or is cut short, isn't read.
    #[test]
    fn anything_else() {
        for name in [
            "",
            " ",
            "void *",
            "unsigned int",
            "const T *",
            "T&",
            "&str",
            "[u8]",
            "`anonymous namespace'::T",
            "<unnamed-tag>",
            "C<int,char *>",
            "ref$<str$",
            "ref$<str$> ",
            "ref$<>",
            "ref$",
            "ref$<u8,u8>",
            "tuple$<u8,>",
            "tuple$<,u8>",
            "array$<u8>",
            "array$<u8,T>",
            "enum$<core::option::Option<u8>, 1, 16, Some>",
            "dyn$<>",
            "impl$<u8, A>::other$",
            "impl$<u8,A>",
            "a::",
            "::a",
            "a::<u8>",
            "a$",
            "a$x",
            "3a",
            "a b",
            "u8 (*)(",
            "u8 (*)(u8",
            "u8 (*)(,)",
            "assoc$<Item,u8>",
            "A<assoc$<Item> >",
            "A>",
        ] {
            assert_eq!(type_name(name), None, "{name:?}");
        }
        // Each start of a name of everything: read as a shorter one, or not.
        let all = "enum2$<a::B<tuple$<ref$<str$>,array$<u8,3> >,dyn$<C<assoc$<D,never$> >,E>,\
                   void (*)(ptr_mut$<u8>),CONST$1f,-3> >::closure_env$0";
        assert!(type_name(all).is_some());
        for end in 0..all.len() {
            let _ = type_name(&all[..end]);
        }
    }

    /// Nesting has a limit, and what passes it takes no longer than reading
    /// it.
    #[test]
    fn deep() {
        let nested = |n: usize| "ref$<".repeat(n) + "u8" + &" >".repeat(n);
        assert_eq!(type_name(&nested(100)), Some("&".repeat(100) + "u8"));
        assert_eq!(type_name(&nested(100_000)), None);
        let returned = |n: usize| String::from("u8") + &" (*)()".repeat(n);
        assert!(type_name(&returned(100)).is_some());
        assert_eq!(type_name(&returned(100_000)), None);
        assert_eq!(type_name(&"a<".repeat(100_000)), None);
        assert_eq!(type_name(&"dyn$<a<".repeat(100_000)), None);
        assert_eq!(type_name(&"impl$<".repeat(100_000)), None);
        assert!(type_name(&("a::".repeat(100_000) + "a")).is_some());
    }
}
