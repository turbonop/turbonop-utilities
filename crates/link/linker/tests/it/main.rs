//! The integration tests, as one binary.

use turbonop_global_alloc as _;

mod absolute;
mod alternate;
mod args;
mod ltcg;
mod whole_archive;

#[test]
fn default_threads_spares_some_sibling_threads() {
    use turbonop_linker::default_threads;
    use turbonop_process::Cores;
    let smt = Cores {
        physical: 16,
        logical: 32,
    };
    assert_eq!(default_threads(32, smt), 26);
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
