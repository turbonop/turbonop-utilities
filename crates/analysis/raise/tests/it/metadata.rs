//! Layer 3's metadata regenerated: testdata's objects lowered with each
//! function's blocks shuffled and its `.pdata`, unwind information, EH
//! tables and `.debug$S` regenerated. Every object lowers, writes, and
//! raises again to functions; in the original order it is the same bytes.
//! What had to stay in its original order is counted by reason.

use std::collections::BTreeMap;

use turbonop_raise::coff;
use turbonop_raise::function::{self, shuffle_placed};

use crate::function::objects;

#[test]
fn shuffled_with_metadata_lowers_and_raises_again() {
    let objects = objects();
    let results = turbonop_par::map_balanced(&objects, 1, |(name, data)| {
        let fm = function::raise(coff::raise(data).map_err(|e| format!("{name}: {e}"))?)
            .map_err(|e| format!("{name}: {e}"))?;
        let same = fm
            .lower_with_metadata(&fm.identity())
            .map_err(|e| format!("{name}: {e}"))?;
        let bytes = coff::lower(&same.module).map_err(|e| format!("{name}: {e}"))?;
        if bytes != *data {
            return Err(format!("{name}: in order, differs"));
        }
        let mut kept: BTreeMap<String, u64> = BTreeMap::new();
        let mut moved = 0u64;
        let placements = fm.placements().map_err(|e| format!("{name}: {e}"))?;
        for seed in [1, 2, 3] {
            let orders: Vec<Vec<usize>> = fm
                .functions
                .iter()
                .zip(&placements)
                .map(|(f, p)| shuffle_placed(f, p, seed))
                .collect();
            let lowered = fm
                .lower_with_metadata(&orders)
                .map_err(|e| format!("{name} seed {seed}: {e}"))?;
            for k in &lowered.kept {
                *kept.entry(k.reason.to_string()).or_default() += 1;
                if std::env::var_os("SHOW_KEPT").is_some() {
                    let f = &fm.functions[k.function];
                    let symbol = f.symbols.first().map(|s| {
                        String::from_utf8_lossy(&fm.module.symbols[s.0 as usize].name).into_owned()
                    });
                    eprintln!(
                        "kept {name} {symbol:?} section {}: {}",
                        f.section.0 + 1,
                        k.reason
                    );
                }
            }
            moved += lowered.maps.iter().filter(|m| m.is_some()).count() as u64;
            let out =
                coff::lower(&lowered.module).map_err(|e| format!("{name} seed {seed}: {e}"))?;
            let again = coff::raise(&out).map_err(|e| format!("{name} seed {seed}: raise: {e}"))?;
            function::raise(again).map_err(|e| format!("{name} seed {seed}: functions: {e}"))?;
        }
        Ok((moved, kept))
    });
    let mut moved = 0;
    let mut kept: BTreeMap<String, u64> = BTreeMap::new();
    let mut failures = Vec::new();
    for r in results {
        match r {
            Ok((m, k)) => {
                moved += m;
                for (reason, n) in k {
                    *kept.entry(reason).or_default() += n;
                }
            }
            Err(e) => failures.push(e),
        }
    }
    eprintln!("moved {moved}; kept {kept:#?}");
    for f in failures.iter().take(20) {
        eprintln!("{f}");
    }
    assert!(failures.is_empty(), "{} failed", failures.len());
    assert!(moved > 1000);
}
