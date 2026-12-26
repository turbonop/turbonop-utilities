//! A module's declaration, and the attributes about it.

use super::*;

impl<'d> Javap<'_, 'd> {
    pub(super) fn write_module(&mut self, m: &Module) {
        let w = |s: &mut Self, t: &str| s.w.line(t);
        w(self, "Module:");
        self.w.indent(1);
        self.w.print(&format!("#{},{:x}", m.name, m.flags));
        self.w.tab();
        let mut s = format!("// {}", self.string_value(m.name));
        for (bit, n) in [
            (access::OPEN, " ACC_OPEN"),
            (access::MANDATED, " ACC_MANDATED"),
            (access::SYNTHETIC, " ACC_SYNTHETIC"),
        ] {
            if m.flags & bit != 0 {
                s.push_str(n);
            }
        }
        w(self, &s);
        self.write_index_line(m.version);
        self.w.print(&m.requires.len().to_string());
        self.w.tab();
        w(self, "// requires");
        self.w.indent(1);
        for r in &m.requires {
            self.w.print(&format!("#{},{:x}", r.module, r.flags));
            self.w.tab();
            let mut s = format!("// {}", self.string_value(r.module));
            for (bit, n) in [
                (access::TRANSITIVE, " ACC_TRANSITIVE"),
                (access::STATIC_PHASE, " ACC_STATIC_PHASE"),
                (access::SYNTHETIC, " ACC_SYNTHETIC"),
                (access::MANDATED, " ACC_MANDATED"),
            ] {
                if r.flags & bit != 0 {
                    s.push_str(n);
                }
            }
            w(self, &s);
            self.write_index_line(r.version);
        }
        self.w.indent(-1);
        for (list, word) in [(&m.exports, "exports"), (&m.opens, "opens")] {
            self.w.print(&list.len().to_string());
            self.w.tab();
            w(self, &format!("// {word}"));
            self.w.indent(1);
            for e in list {
                self.w.print(&format!("#{},{:x}", e.package, e.flags));
                self.w.tab();
                let mut s = format!("// {}", self.string_value(e.package));
                if e.flags & access::MANDATED != 0 {
                    s.push_str(" ACC_MANDATED");
                }
                if e.flags & access::SYNTHETIC != 0 {
                    s.push_str(" ACC_SYNTHETIC");
                }
                if e.to.is_empty() {
                    w(self, &s);
                } else {
                    let _ = write!(s, " to ... {}", e.to.len());
                    w(self, &s);
                    self.w.indent(1);
                    for &t in &e.to {
                        self.w.print(&format!("#{t}"));
                        self.w.tab();
                        let s = format!("// ... to {}", self.string_value(t));
                        w(self, &s);
                    }
                    self.w.indent(-1);
                }
            }
            self.w.indent(-1);
        }
        self.w.print(&m.uses.len().to_string());
        self.w.tab();
        w(self, "// uses");
        self.w.indent(1);
        for &u in &m.uses {
            self.w.print(&format!("#{u}"));
            self.w.tab();
            let s = format!("// {}", self.string_value(u));
            w(self, &s);
        }
        self.w.indent(-1);
        self.w.print(&m.provides.len().to_string());
        self.w.tab();
        w(self, "// provides");
        self.w.indent(1);
        for p in &m.provides {
            self.w.print(&format!("#{}", p.service));
            self.w.tab();
            let s = format!(
                "// {} with ... {}",
                self.string_value(p.service),
                p.with.len()
            );
            w(self, &s);
            self.w.indent(1);
            for &c in &p.with {
                self.w.print(&format!("#{c}"));
                self.w.tab();
                let s = format!("// ... with {}", self.string_value(c));
                w(self, &s);
            }
            self.w.indent(-1);
        }
        self.w.indent(-1);
        self.w.indent(-1);
    }

    pub(super) fn write_index_line(&mut self, i: u16) {
        self.w.print(&format!("#{i}"));
        if i != 0 {
            self.w.tab();
            let s = format!("// {}", self.string_value(i));
            self.w.print(&s);
        }
        self.w.println();
    }

    /// A module's packages.
    pub(super) fn write_module_packages(&mut self, v: &[u16]) {
        let w = |s: &mut Self, t: &str| s.w.line(t);
        w(self, "ModulePackages:");
        self.w.indent(1);
        for &p in v {
            self.w.print(&format!("#{p}"));
            self.w.tab();
            let n = match self.cp.module_or_package_name(p) {
                Ok(n) => n.replace('/', "."),
                Err(e) => err_text(&e),
            };
            w(self, &format!("// {n}"));
        }
        self.w.indent(-1);
    }

    /// The hashes of the modules that need this one.
    pub(super) fn write_module_hashes(&mut self, algorithm: u16, hashes: &[(u16, &[u8])]) {
        let w = |s: &mut Self, t: &str| s.w.line(t);
        w(self, "ModuleHashes:");
        self.w.indent(1);
        self.w.print(&format!("algorithm: #{algorithm}"));
        self.w.tab();
        let t = format!("// {}", self.utf8(algorithm));
        w(self, &t);
        self.w.print(&hashes.len().to_string());
        self.w.tab();
        w(self, "// hashes");
        for (m, h) in hashes {
            self.w.print(&format!("#{m}"));
            self.w.tab();
            let t = format!("// {}", self.string_value(*m));
            w(self, &t);
            w(self, &format!("hash_length: {}", h.len()));
            let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
            w(self, &format!("hash: [{hex}]"));
        }
        self.w.indent(-1);
    }

    /// The platform a module is for.
    pub(super) fn write_module_target(&mut self, i: u16) {
        let w = |s: &mut Self, t: &str| s.w.line(t);
        w(self, "ModuleTarget:");
        self.w.indent(1);
        self.w.print(&format!("target_platform: #{i}"));
        if i != 0 {
            self.w.tab();
            let t = format!("// {}", self.utf8(i));
            self.w.print(&t);
        }
        self.w.println();
        self.w.indent(-1);
    }

    /// How a module is resolved.
    pub(super) fn write_module_resolution(&mut self, f: u16) {
        let w = |s: &mut Self, t: &str| s.w.line(t);
        w(self, "ModuleResolution:");
        self.w.indent(1);
        self.w.print(&format!("{f:x}"));
        self.w.tab();
        let mut s = String::from("//");
        for (bit, n) in [
            (1, " DO_NOT_RESOLVE_BY_DEFAULT"),
            (2, " WARN_DEPRECATED"),
            (4, " WARN_DEPRECATED_FOR_REMOVAL"),
            (8, " WARN_INCUBATING"),
        ] {
            if f & bit != 0 {
                s.push_str(n);
            }
        }
        w(self, &s);
        self.w.indent(-1);
    }
}
