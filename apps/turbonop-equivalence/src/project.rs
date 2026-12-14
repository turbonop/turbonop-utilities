//! A generated C++ program, and the edits a developer makes to one between
//! links: functions grown, shrunk, changed, added and removed; globals,
//! thread-locals, imports, a class's virtual function, a shared struct's
//! layout; inline functions of which each unit that calls one has a copy;
//! translation units added and removed.
//!
//! Each unit is a source file of its own; what an edit leaves alone emits
//! the same text, so only what changed is compiled again.

use std::fmt::Write as _;

/// A seeded random sequence (SplitMix64): the same seed, the same edits.
#[derive(Clone, Debug)]
pub struct Random(u64);

impl Random {
    pub fn new(seed: u64) -> Random {
        Random(seed)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number below `n` (`n` > 0).
    pub fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap_or(0)
    }

    /// A number below `n` (`n` > 0).
    pub fn number(&mut self, n: u32) -> u32 {
        u32::try_from(self.next() % u64::from(n)).unwrap_or(0)
    }

    /// Whether a 1-in-`n` chance came up.
    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

/// Functions of kernel32 a unit may call (an import added or removed).
const IMPORTS: &[&str] = &[
    "GetCurrentProcessId",
    "GetCurrentThreadId",
    "GetTickCount",
    "GetLastError",
    "GetCurrentProcessorNumber",
];

/// The shared header's inline functions: each unit that calls one has a copy
/// of it (and of its static, its string, its unwind information), the link
/// one. Never changed: an edit changes who has them.
const INLINES: &[(&str, &str)] = &[
    (
        "shared_inline",
        "__declspec(noinline) inline int shared_inline(int x) {
    int r = seed(x) + g_shared.last;
    for (int i = 0; i < (x & 7); ++i) r += seed(r + i);
    return r + \"inline\"[r & 3];
}
",
    ),
    (
        "shared_static",
        "__declspec(noinline) inline int shared_static(int x) {
    static int once = seed(5);
    return x + once++ + seed(x);
}
",
    ),
    (
        "shared_template<3>",
        "template <int N> __declspec(noinline) int shared_template(int x) {
    switch (x & 7) {
    case 0: return seed(x) + N;
    case 1: return seed(N) - x;
    case 2: return x * N;
    case 3: return seed(x * N);
    case 4: return x ^ N;
    case 5: return seed(x - N) * 3;
    default: return N;
    }
}
",
    ),
];

#[derive(Clone, Debug)]
pub struct Function {
    /// Its name's number, never reused in the unit.
    pub id: u32,
    /// Which body (constants, and whether it switches).
    pub variant: u32,
    /// How many statements it has.
    pub size: u32,
    /// Whether it has a function-local static (initialized once, thread
    /// safely: the CRT's thread-local epoch).
    pub local_static: bool,
}

#[derive(Clone, Debug)]
pub struct Global {
    pub id: u32,
    /// Its elements (a power of two).
    pub len: u32,
    /// What they're initialized from.
    pub value: u32,
    /// Constant (read-only data) or not.
    pub constant: bool,
}

#[derive(Clone, Debug)]
pub struct Unit {
    /// Its name's number (`u{id}.cpp`), never reused in the project.
    pub id: u32,
    pub functions: Vec<Function>,
    pub globals: Vec<Global>,
    /// Its thread-locals' numbers.
    pub thread_locals: Vec<u32>,
    /// Its globals initialized at run time (`seed`'s result, a dynamic
    /// initializer each: the object's `.CRT$XCU` pointers), by number.
    pub initializers: Vec<u32>,
    /// Which of [`IMPORTS`] it calls, if any.
    pub import: Option<usize>,
    /// Which of [`INLINES`] it calls (a bit each), and so has a copy of.
    pub inlines: u32,
    /// Its class's virtual function's body.
    pub class_variant: u32,
    /// Its string literals' text.
    pub strings: u32,
    /// The static library it's archived in (its index), if it isn't
    /// linked as an object of its own.
    pub library: Option<usize>,
    /// The next number for a function, global or thread-local.
    next: u32,
}

/// The program: `main.cpp`, `shared.h`, and the units.
#[derive(Clone, Debug)]
pub struct Project {
    pub units: Vec<Unit>,
    /// The shared struct's extra fields (its layout, which every unit
    /// reads).
    pub layout: u32,
    /// Declarations in the shared header nothing uses.
    declarations: u32,
    next_unit: u32,
}

/// One edit, as it's described in a sequence's log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edit {
    ChangeFunction,
    GrowFunction,
    ShrinkFunction,
    AddFunction,
    RemoveFunction,
    AddLocalStatic,
    AddGlobal,
    RemoveGlobal,
    ChangeGlobal,
    GrowGlobal,
    AddThreadLocal,
    RemoveThreadLocal,
    AddInitializer,
    RemoveInitializer,
    ToggleImport,
    ToggleInline,
    ChangeClass,
    ChangeString,
    ChangeLayout,
    /// A declaration more in the shared header: every source compiled
    /// again, to the same code.
    ChangeHeader,
    AddUnit,
    RemoveUnit,
}

impl Edit {
    pub const ALL: &[Edit] = &[
        Edit::ChangeFunction,
        Edit::GrowFunction,
        Edit::ShrinkFunction,
        Edit::AddFunction,
        Edit::RemoveFunction,
        Edit::AddLocalStatic,
        Edit::AddGlobal,
        Edit::RemoveGlobal,
        Edit::ChangeGlobal,
        Edit::GrowGlobal,
        Edit::AddThreadLocal,
        Edit::RemoveThreadLocal,
        Edit::ToggleImport,
        Edit::ToggleInline,
        Edit::ChangeClass,
        Edit::ChangeString,
        Edit::ChangeLayout,
        Edit::ChangeHeader,
        Edit::AddUnit,
        Edit::RemoveUnit,
        Edit::AddInitializer,
        Edit::RemoveInitializer,
    ];

    /// How often it's chosen, relative to the others: a developer's loop
    /// is mostly functions changed.
    fn weight(self) -> usize {
        match self {
            Edit::ChangeFunction => 12,
            Edit::GrowFunction | Edit::ShrinkFunction => 6,
            Edit::AddFunction | Edit::RemoveFunction => 3,
            Edit::ChangeGlobal | Edit::ChangeString | Edit::ChangeClass => 3,
            Edit::ChangeLayout => 1,
            _ => 2,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Edit::ChangeFunction => "change-function",
            Edit::GrowFunction => "grow-function",
            Edit::ShrinkFunction => "shrink-function",
            Edit::AddFunction => "add-function",
            Edit::RemoveFunction => "remove-function",
            Edit::AddLocalStatic => "add-local-static",
            Edit::AddGlobal => "add-global",
            Edit::RemoveGlobal => "remove-global",
            Edit::ChangeGlobal => "change-global",
            Edit::GrowGlobal => "grow-global",
            Edit::AddThreadLocal => "add-thread-local",
            Edit::RemoveThreadLocal => "remove-thread-local",
            Edit::AddInitializer => "add-initializer",
            Edit::RemoveInitializer => "remove-initializer",
            Edit::ToggleImport => "toggle-import",
            Edit::ToggleInline => "toggle-inline",
            Edit::ChangeClass => "change-class",
            Edit::ChangeString => "change-string",
            Edit::ChangeLayout => "change-layout",
            Edit::AddUnit => "add-unit",
            Edit::ChangeHeader => "change-header",
            Edit::RemoveUnit => "remove-unit",
        }
    }

    /// The edit `name` names (see [`Edit::name`]).
    pub fn from_name(name: &str) -> Option<Edit> {
        Edit::ALL.iter().copied().find(|e| e.name() == name)
    }

    /// A random edit, weighted.
    pub fn pick(r: &mut Random) -> Edit {
        let total: usize = Edit::ALL.iter().map(|e| e.weight()).sum();
        let mut n = r.below(total);
        for &e in Edit::ALL {
            if n < e.weight() {
                return e;
            }
            n -= e.weight();
        }
        Edit::ChangeFunction
    }
}

impl Unit {
    fn new(id: u32, r: &mut Random) -> Unit {
        let mut u = Unit {
            id,
            functions: Vec::new(),
            globals: Vec::new(),
            thread_locals: Vec::new(),
            initializers: Vec::new(),
            import: r.one_in(3).then(|| r.below(IMPORTS.len())),
            inlines: r.number(1 << INLINES.len()),
            class_variant: r.number(1000),
            strings: r.number(1000),
            library: None,
            next: 0,
        };
        for _ in 0..2 + r.below(6) {
            u.add_function(r);
        }
        for _ in 0..r.below(3) {
            u.add_global(r);
        }
        for _ in 0..r.below(2) {
            u.add_thread_local();
        }
        for _ in 0..r.below(3) {
            u.add_initializer();
        }
        u
    }

    fn number(&mut self) -> u32 {
        self.next += 1;
        self.next
    }

    fn add_function(&mut self, r: &mut Random) {
        let id = self.number();
        self.functions.push(Function {
            id,
            variant: r.number(1000),
            size: 1 + r.number(24),
            local_static: r.one_in(8),
        });
    }

    fn add_global(&mut self, r: &mut Random) {
        let id = self.number();
        self.globals.push(Global {
            id,
            len: 1 << r.below(7),
            value: r.number(1000),
            constant: r.one_in(2),
        });
    }

    fn add_thread_local(&mut self) {
        let id = self.number();
        self.thread_locals.push(id);
    }

    fn add_initializer(&mut self) {
        let id = self.number();
        self.initializers.push(id);
    }

    /// The unit's source.
    fn source(&self) -> String {
        let k = self.id;
        let mut s = String::new();
        s.push_str("#include \"shared.h\"\n\n");
        if let Some(i) = self.import {
            let _ = writeln!(
                s,
                "extern \"C\" __declspec(dllimport) unsigned long __stdcall {}(void);\n",
                IMPORTS[i]
            );
        }
        for g in &self.globals {
            let values: Vec<String> = (0..g.len)
                .map(|i| ((g.value.wrapping_mul(31).wrapping_add(i * 7)) % 1000).to_string())
                .collect();
            let _ = writeln!(
                s,
                "{}int u{k}_g{}[{}] = {{{}}};",
                if g.constant { "const " } else { "" },
                g.id,
                g.len,
                values.join(", ")
            );
        }
        for t in &self.thread_locals {
            let _ = writeln!(s, "thread_local int u{k}_t{t} = {t};");
        }
        for d in &self.initializers {
            let _ = writeln!(s, "int u{k}_d{d} = seed({d});");
        }
        s.push('\n');
        for f in &self.functions {
            self.function(&mut s, f);
        }
        // The class: a virtual function, through its vtable.
        let _ = writeln!(
            s,
            "struct Impl{k} : Base {{\n    int run(int x) override {{ return x * {} + {}; }}\n}};\n",
            3 + self.class_variant % 7,
            self.class_variant
        );
        // The anchor: what main calls; it reaches every function.
        let _ = writeln!(
            s,
            "int u{k}_anchor(int x) {{\n    static Impl{k} impl;\n    Base& b = impl;\n    int r = b.run(x) + g_shared.last;"
        );
        if let Some(i) = self.import {
            // (Called, its result kept from the exit code: a process id or a
            // tick count differs from run to run, and both images run.)
            let _ = writeln!(
                s,
                "    static volatile unsigned long long sink;\n    sink = {}();",
                IMPORTS[i]
            );
        }
        for f in &self.functions {
            let _ = writeln!(s, "    r += u{k}_f{}(r & 0xff);", f.id);
        }
        for d in &self.initializers {
            let _ = writeln!(s, "    r += u{k}_d{d};");
        }
        for (i, (name, _)) in INLINES.iter().enumerate() {
            if self.inlines & 1 << i != 0 {
                let _ = writeln!(s, "    r += {name}(r & 0xff);");
            }
        }
        s.push_str("    return r;\n}\n");
        s
    }

    fn function(&self, s: &mut String, f: &Function) {
        let k = self.id;
        let v = f.variant;
        let _ = writeln!(s, "int u{k}_f{}(int x) {{", f.id);
        let _ = writeln!(s, "    int r = x * {} + {};", 3 + v % 11, v);
        if f.local_static {
            let _ = writeln!(s, "    static int once = seed(x + {v});\n    r += once;");
        }
        for i in 0..f.size {
            let c = v.wrapping_mul(2654435761).wrapping_add(i * 977) % 100_000;
            let _ = match i % 4 {
                0 => writeln!(s, "    r = (r ^ (r >> {})) + {c};", 1 + i % 7),
                1 => writeln!(s, "    r = r * {} - {c};", 3 + i % 5),
                2 => writeln!(
                    s,
                    "    if (r & {}) r += {c}; else r -= {};",
                    1 << (i % 8),
                    c / 3
                ),
                _ => writeln!(s, "    r += \"s{}_{}\"[r & 3];", self.strings, i),
            };
        }
        if v.is_multiple_of(3) {
            s.push_str("    switch (r & 7) {\n");
            for case in 0..6 {
                let _ = writeln!(s, "    case {case}: r += {}; break;", (v + case * 13) % 97);
            }
            s.push_str("    default: r -= 5; break;\n    }\n");
        }
        if !self.globals.is_empty() {
            let g = &self.globals[(v as usize) % self.globals.len()];
            let _ = writeln!(s, "    r += u{k}_g{}[r & {}];", g.id, g.len - 1);
        }
        if !self.thread_locals.is_empty() {
            let t = self.thread_locals[(v as usize) % self.thread_locals.len()];
            let _ = writeln!(s, "    u{k}_t{t} += r & 1;\n    r += u{k}_t{t};");
        }
        s.push_str("    return r;\n}\n\n");
    }
}

impl Project {
    pub fn new(r: &mut Random, units: usize) -> Project {
        let mut p = Project {
            units: Vec::new(),
            layout: r.number(4),
            declarations: 0,
            next_unit: 0,
        };
        for _ in 0..units.max(1) {
            p.add_unit(r);
        }
        p
    }

    /// Puts `count` of the units (chosen from `r`) in static libraries:
    /// one, or (from two units on, half the time) two, each with at least
    /// one. main reaches every unit's anchor, so each member is pulled in.
    pub fn put_in_libraries(&mut self, r: &mut Random, count: usize) {
        let count = count.min(self.units.len());
        let two = count >= 2 && r.one_in(2);
        let mut free: Vec<usize> = (0..self.units.len()).collect();
        for n in 0..count {
            let i = free.remove(r.below(free.len()));
            self.units[i].library = Some(match (two, n) {
                (false, _) => 0,
                (true, 0 | 1) => n,
                (true, _) => r.below(2),
            });
        }
    }

    /// The libraries' members (each a unit's number), each library's in
    /// the units' order; a library with none left is empty.
    pub fn libraries(&self) -> Vec<Vec<u32>> {
        let mut out: Vec<Vec<u32>> = Vec::new();
        for u in &self.units {
            if let Some(l) = u.library {
                if out.len() <= l {
                    out.resize(l + 1, Vec::new());
                }
                out[l].push(u.id);
            }
        }
        out
    }

    fn add_unit(&mut self, r: &mut Random) {
        self.next_unit += 1;
        let u = Unit::new(self.next_unit, r);
        self.units.push(u);
    }

    /// Applies `e` (or, where it can't apply, something it can: a
    /// removal from nothing is an addition), returning what was done.
    pub fn apply(&mut self, e: Edit, r: &mut Random) -> Edit {
        if e == Edit::ChangeLayout {
            self.layout = (self.layout + 1 + r.number(3)) % 6;
            return e;
        }
        if e == Edit::ChangeHeader {
            self.declarations += 1;
            return e;
        }
        if e == Edit::AddUnit || (e == Edit::RemoveUnit && self.units.len() <= 1) {
            self.add_unit(r);
            return Edit::AddUnit;
        }
        if e == Edit::RemoveUnit {
            let i = r.below(self.units.len());
            self.units.remove(i);
            return e;
        }
        let i = r.below(self.units.len());
        let u = &mut self.units[i];
        let f = r.below(u.functions.len());
        match e {
            Edit::ChangeFunction => u.functions[f].variant += 1 + r.number(5),
            Edit::GrowFunction => u.functions[f].size += 1 + r.number(16),
            Edit::ShrinkFunction if u.functions[f].size > 1 => {
                u.functions[f].size -= 1 + r.number(u.functions[f].size - 1);
            }
            Edit::ShrinkFunction => {
                u.functions[f].size += 4;
                return Edit::GrowFunction;
            }
            Edit::AddFunction => u.add_function(r),
            Edit::RemoveFunction if u.functions.len() > 1 => {
                u.functions.remove(f);
            }
            Edit::RemoveFunction => {
                u.add_function(r);
                return Edit::AddFunction;
            }
            Edit::AddLocalStatic => u.functions[f].local_static = !u.functions[f].local_static,
            Edit::AddGlobal => u.add_global(r),
            Edit::RemoveGlobal | Edit::ChangeGlobal | Edit::GrowGlobal if u.globals.is_empty() => {
                u.add_global(r);
                return Edit::AddGlobal;
            }
            Edit::RemoveGlobal => {
                let g = r.below(u.globals.len());
                u.globals.remove(g);
            }
            Edit::ChangeGlobal => {
                let g = r.below(u.globals.len());
                u.globals[g].value += 1;
            }
            Edit::GrowGlobal => {
                let g = r.below(u.globals.len());
                u.globals[g].len = (u.globals[g].len * 2).min(1 << 12);
            }
            Edit::AddThreadLocal => u.add_thread_local(),
            Edit::RemoveThreadLocal if u.thread_locals.is_empty() => {
                u.add_thread_local();
                return Edit::AddThreadLocal;
            }
            Edit::RemoveThreadLocal => {
                let t = r.below(u.thread_locals.len());
                u.thread_locals.remove(t);
            }
            Edit::AddInitializer => u.add_initializer(),
            Edit::RemoveInitializer if u.initializers.is_empty() => {
                u.add_initializer();
                return Edit::AddInitializer;
            }
            Edit::RemoveInitializer => {
                let d = r.below(u.initializers.len());
                u.initializers.remove(d);
            }
            Edit::ToggleImport => {
                u.import = match u.import {
                    // (Half the time another function of the DLL: its
                    // imports change, the DLLs it imports from don't.)
                    Some(i) if r.one_in(2) => {
                        Some((i + 1 + r.below(IMPORTS.len() - 1)) % IMPORTS.len())
                    }
                    Some(_) => None,
                    None => Some(r.below(IMPORTS.len())),
                }
            }
            Edit::ToggleInline => u.inlines ^= 1 << r.below(INLINES.len()),
            Edit::ChangeClass => u.class_variant += 1,
            Edit::ChangeString => u.strings += 1,
            Edit::ChangeLayout | Edit::ChangeHeader | Edit::AddUnit | Edit::RemoveUnit => {
                unreachable!()
            }
        }
        e
    }

    /// Every source file: (name, text).
    pub fn sources(&self) -> Vec<(String, String)> {
        let mut out = Vec::with_capacity(self.units.len() + 2);
        let mut h = String::new();
        h.push_str("#pragma once\n\nstruct Shared {\n    int first;\n");
        for i in 0..self.layout {
            let _ = writeln!(h, "    int extra{i};");
        }
        h.push_str("    int last;\n};\nextern Shared g_shared;\n\n");
        h.push_str(
            "struct Base {\n    virtual ~Base() {}\n    virtual int run(int x) = 0;\n};\n\n",
        );
        h.push_str("int seed(int x);\n\n");
        for (_, text) in INLINES {
            h.push_str(text);
        }
        for d in 0..self.declarations {
            let _ = writeln!(h, "int unused{d}(int x);");
        }
        out.push(("shared.h".to_owned(), h));
        let mut m = String::new();
        m.push_str("#include \"shared.h\"\n\nShared g_shared = {1};\n\n");
        // (Here and not in the header: a unit added or removed leaves the
        // others' objects as they were, as a patch that gives a removed
        // unit's inline functions to another needs.)
        for u in &self.units {
            let _ = writeln!(m, "int u{}_anchor(int x);", u.id);
        }
        m.push_str("int seed(int x) { return x * 7 + g_shared.first; }\n\n");
        m.push_str("int main(int argc, char**) {\n    int r = argc;\n");
        for u in &self.units {
            let _ = writeln!(m, "    r += u{}_anchor(r);", u.id);
        }
        m.push_str("    return r & 0x7f;\n}\n");
        out.push(("main.cpp".to_owned(), m));
        for u in &self.units {
            out.push((format!("u{}.cpp", u.id), u.source()));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_put_in_libraries_are_as_many_as_asked_and_seeded() {
        for seed in 0..64 {
            let mut p = Project::new(&mut Random::new(seed), 6);
            p.put_in_libraries(&mut Random::new(seed), 4);
            let libraries = p.libraries();
            assert!((1..=2).contains(&libraries.len()));
            assert!(libraries.iter().all(|l| !l.is_empty()));
            assert_eq!(libraries.iter().map(Vec::len).sum::<usize>(), 4);
            // (Each library's members in the units' order.)
            assert!(libraries.iter().all(|l| l.is_sorted()));
            let mut again = Project::new(&mut Random::new(seed), 6);
            again.put_in_libraries(&mut Random::new(seed), 4);
            assert_eq!(again.libraries(), libraries);
        }
        let mut p = Project::new(&mut Random::new(1), 3);
        p.put_in_libraries(&mut Random::new(1), 9);
        assert_eq!(p.libraries().iter().map(Vec::len).sum::<usize>(), 3);
    }

    /// A unit removed changes only main: the others' sources, and the
    /// header they include, stay as they were.
    #[test]
    fn a_unit_removed_leaves_the_others() {
        let mut r = Random::new(7);
        let mut p = Project::new(&mut r, 5);
        let before = p.sources();
        assert_eq!(p.apply(Edit::RemoveUnit, &mut r), Edit::RemoveUnit);
        let after = p.sources();
        assert_eq!(after.len(), before.len() - 1);
        for (name, text) in &after {
            let (_, was) = before.iter().find(|(n, _)| n == name).unwrap();
            assert_eq!(text != was, name == "main.cpp", "{name}");
        }
    }

    #[test]
    fn main_reaches_every_unit_in_a_library() {
        let mut p = Project::new(&mut Random::new(5), 5);
        p.put_in_libraries(&mut Random::new(5), 3);
        let sources = p.sources();
        let main = &sources.iter().find(|(n, _)| n == "main.cpp").unwrap().1;
        for u in p.libraries().iter().flatten() {
            assert!(main.contains(&format!("u{u}_anchor(")));
        }
    }
}
