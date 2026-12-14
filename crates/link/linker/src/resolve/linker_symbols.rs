//! The symbols the linker defines itself.

use super::{Def, GuardSymbol, Linker, Synthetic};

/// The symbols the linker defines, for objects that refer to them.
pub(super) const SYNTHETIC: &[&[u8]] = &[
    b"__guard_fids_count",
    b"__guard_fids_table",
    b"__guard_flags",
    b"__guard_iat_count",
    b"__guard_iat_table",
    b"__guard_longjmp_count",
    b"__guard_longjmp_table",
    b"__guard_eh_cont_count",
    b"__guard_eh_cont_table",
    b"__enclave_config",
    b"__dynamic_value_reloc_table",
    b"__CHPEMetadata",
];

impl Linker {
    /// Names the linker's symbols, before any object's: `__ImageBase` and
    /// the few others it always defines, and those it defines when nothing
    /// else does.
    pub fn name_linker_symbols(&mut self) {
        let image_base = self.intern_symbol(b"__ImageBase");
        self.globals[image_base as usize].def = Def::Synthetic(Synthetic::ImageBase);
        let volatile = self.intern_symbol(b"__volatile_metadata");
        self.globals[volatile as usize].def = Def::Synthetic(Synthetic::VolatileMetadata);
        // What the linker defines when nothing else does (after the libraries
        // were searched: a library's definition wins, as the CRT's of
        // __guard_xfg_check_icall_fptr).
        for &name in SYNTHETIC {
            let g = self.intern_symbol(name);
            self.globals[g as usize].optional = true;
        }
        // x86's SafeSEH table and its count (the load configuration's), which
        // the layout makes (named alike on every machine: `___safe_se_...`).
        if self.config.target_machine().is_x86() {
            for (name, what) in [
                (&b"___safe_se_handler_table"[..], Synthetic::SafeSehTable),
                (b"___safe_se_handler_count", Synthetic::SafeSehCount),
            ] {
                let g = self.intern(name);
                self.globals[g as usize].def = Def::Synthetic(what);
            }
        }
    }

    /// Defines those of the linker's symbols that objects refer to and
    /// nothing defines, the libraries searched.
    pub fn define_linker_symbols(&mut self) {
        for &name in SYNTHETIC {
            if let Some(g) = self.names.get(&self.config.symbol(name)[..])
                && self.globals[g as usize].def == Def::Undefined
            {
                // (With /GUARD's kinds, the flags, and the tables the layout
                // builds.)
                let guard = GuardSymbol::of(name).filter(|symbol| {
                    self.config.guard_tables()
                        || (self.config.guarded() && *symbol == GuardSymbol::Flags)
                });
                self.globals[g as usize].def =
                    Def::Synthetic(guard.map_or(Synthetic::Zero, Synthetic::Guard));
            }
        }
        // __guard_flags without /GUARD: "instrumented" (0x100) if an
        // object was compiled for it, as link.exe sets it.
        if !self.config.guarded()
            && let Some(g) = self.names.get(&self.config.symbol(b"__guard_flags")[..])
            && self.globals[g as usize].def == Def::Synthetic(Synthetic::Zero)
            && super::instrumented(&self.config, &self.files)
        {
            self.globals[g as usize].def = Def::Synthetic(Synthetic::Instrumented);
        }
    }
}
