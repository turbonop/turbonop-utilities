//! The integration tests, as one binary. Most check link.exe's rules that
//! turbonop-link follows, each on a small link of objects (and libraries)
//! made here: what link.exe 14.52 does with the same inputs, found by
//! experiment, is what each test expects.

use turbonop_global_alloc as _;

mod absolute;
mod alternate;
mod args;
mod arm64;
mod common;
mod exports;
mod fixups;
mod folding;
mod guard;
mod image;
mod imports;
mod ltcg;
mod map;
mod messages;
mod outputs;
mod pdb;
mod relink;
mod relinked_programs;
mod relocations;
mod sections;
mod symbols;
mod types;
mod whole_archive;
mod x86;

#[test]
fn default_threads_spares_some_sibling_threads() {
    use turbonop_linker::default_threads;
    use turbonop_process::Cores;
    let smt = Cores {
        physical: 16,
        logical: 32,
    };
    assert_eq!(default_threads(32, smt), 28);
    assert_eq!(default_threads(8, smt), 7);
    assert_eq!(default_threads(1, smt), 1);
    let plain = Cores {
        physical: 8,
        logical: 8,
    };
    assert_eq!(default_threads(8, plain), 8);
    let unknown = Cores {
        physical: 0,
        logical: 0,
    };
    assert_eq!(default_threads(12, unknown), 12);
}
