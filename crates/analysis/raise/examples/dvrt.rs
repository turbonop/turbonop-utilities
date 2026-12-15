//! Which dynamic value relocation table (DVRT) kinds the images under some
//! directories hold, and where: counts only, read only, nothing run.
//!
//!     cargo run --release -p turbonop-raise --example dvrt -- <directory>...

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use turbonop_pe_image::load_config::field;
use turbonop_pe_image::relocation::dynamic_symbol;
use turbonop_pe_image::{ImageFile, directory};

use turbonop_global_alloc as _;

fn walk(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        let Ok(t) = e.file_type() else { continue };
        let path = e.path();
        if t.is_dir() {
            walk(&path, out);
        } else if t.is_file() {
            out.push(path);
        }
    }
}

#[derive(Default)]
struct Totals {
    counts: BTreeMap<String, u64>,
    examples: BTreeMap<String, Vec<String>>,
}

impl Totals {
    fn add(&mut self, key: String, n: u64, example: Option<&Path>) {
        *self.counts.entry(key.clone()).or_default() += n;
        if let Some(p) = example {
            let e = self.examples.entry(key).or_default();
            if e.len() < 2 {
                e.push(p.display().to_string());
            }
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn one(path: &Path, data: &[u8], t: &mut Totals, examples: bool) {
    let Ok(file) = ImageFile::parse(data) else {
        return;
    };
    let ex = examples.then_some(path);
    let machine = format!("{:?}", file.machine());
    t.add(format!("images {machine}"), 1, None);
    let Some(config) = file.load_config() else {
        return;
    };
    let hybrid = config
        .get(field::CHPE_METADATA_POINTER)
        .is_some_and(|v| v != 0);
    if hybrid {
        t.add(format!("hybrid {machine}"), 1, ex);
    }
    let set = |f| config.get(f).is_some_and(|v| v != 0);
    let has = set(field::DYNAMIC_VALUE_RELOC_TABLE)
        || set(field::DYNAMIC_VALUE_RELOC_TABLE_OFFSET)
        || set(field::DYNAMIC_VALUE_RELOC_TABLE_SECTION);
    if !has {
        return;
    }
    t.add(format!("dvrt {machine}"), 1, None);
    if set(field::DYNAMIC_VALUE_RELOC_TABLE) {
        t.add("dvrt pointer: VA".into(), 1, ex);
    } else {
        t.add("dvrt pointer: section+offset".into(), 1, None);
    }
    let Some(table) = config.dynamic_relocations() else {
        t.add("dvrt doesn't read".into(), 1, ex);
        return;
    };
    t.add(format!("dvrt version {}", table.version), 1, None);
    match table.read() {
        Some(_) => t.add("dvrt read whole, writes back the same".into(), 1, None),
        None => t.add("dvrt doesn't read whole".into(), 1, ex),
    }
    // Where it is.
    let sections = file.sections();
    let section = config
        .get(field::DYNAMIC_VALUE_RELOC_TABLE_SECTION)
        .unwrap_or(0);
    let offset = config
        .get(field::DYNAMIC_VALUE_RELOC_TABLE_OFFSET)
        .unwrap_or(0);
    let reloc = file.data_directory(directory::BASERELOC);
    if let Some(s) = usize::try_from(section)
        .ok()
        .and_then(|k| k.checked_sub(1))
        .and_then(|k| sections.get(k))
    {
        let name = String::from_utf8_lossy(&s.name)
            .trim_end_matches('\0')
            .to_string();
        let rva = s.virtual_address.get() + offset as u32;
        t.add(format!("dvrt in section {name}"), 1, None);
        if let Some(r) = reloc {
            let (ra, rs) = (r.virtual_address.get(), r.size.get());
            let dsize = 8 + file.u32_at_rva(turbonop_core::Rva(rva + 4)).unwrap_or(0);
            let rel = if rva + dsize == ra {
                "just before"
            } else if ra + rs == rva {
                "just after"
            } else if rva >= ra && rva < ra + rs {
                "inside"
            } else if rva < ra {
                "before (gap)"
            } else {
                "after (gap)"
            };
            t.add(format!("dvrt {rel} base relocations"), 1, ex);
            t.add(
                format!("dvrt offset in its section 0: {}", offset == 0),
                1,
                None,
            );
            let end_in_section = rva + dsize - s.virtual_address.get();
            t.add(
                format!(
                    "dvrt end aligned to 4: {}, 8: {}",
                    end_in_section % 4 == 0,
                    end_in_section % 8 == 0
                ),
                1,
                None,
            );
        }
    }
    for e in table.iter() {
        let name = dynamic_symbol::name(e.symbol).unwrap_or("other");
        let name = name.trim_start_matches("IMAGE_DYNAMIC_RELOCATION_");
        t.add(format!("kind {name} ({machine}) images"), 1, ex);
        if table.version >= 2 {
            t.add(
                format!(
                    "kind {name} header {} bytes, group {}, flags {}",
                    e.header.len(),
                    e.symbol_group,
                    e.flags
                ),
                1,
                None,
            );
        }
        if e.symbol == dynamic_symbol::FUNCTION_OVERRIDE {
            if let Some(o) = e.function_overrides() {
                let n = o.iter().count();
                t.add(format!("kind {name} overrides"), n as u64, None);
                for f in o.iter() {
                    let sites: usize = f.blocks().map(|b| b.entries_u16().len()).sum();
                    t.add(format!("kind {name} override sites"), sites as u64, None);
                    t.add(
                        format!("kind {name} override rvas"),
                        f.rvas().count() as u64,
                        None,
                    );
                }
                t.add(format!("kind {name} bdd bytes"), o.bdd_size() as u64, None);
            }
            continue;
        }
        let wide = matches!(
            e.symbol,
            dynamic_symbol::GUARD_IMPORT_CONTROL_TRANSFER
                | dynamic_symbol::ARM64_KERNEL_IMPORT_CALL_TRANSFER
        );
        for b in e.blocks() {
            t.add(format!("kind {name} blocks"), 1, None);
            let entries: Vec<u32> = if wide {
                b.entries_u32().collect()
            } else {
                b.entries_u16().iter().map(|v| u32::from(v.get())).collect()
            };
            for (i, v) in entries.iter().enumerate() {
                if !wide && *v == 0 && i + 1 == entries.len() {
                    t.add(format!("kind {name} padding entries"), 1, None);
                    continue;
                }
                let offset = v & 0xFFF;
                let rva = b.page.get() + offset;
                t.add(format!("kind {name} fixups"), 1, None);
                let high = v >> 12;
                if e.symbol != dynamic_symbol::ARM64X {
                    let bits = match e.symbol {
                        dynamic_symbol::GUARD_IMPORT_CONTROL_TRANSFER => {
                            format!("indirect_call {}", high & 1)
                        }
                        dynamic_symbol::GUARD_INDIR_CONTROL_TRANSFER => {
                            format!("bits {:04b}", high & 0xF)
                        }
                        dynamic_symbol::GUARD_SWITCHTABLE_BRANCH => "reg".into(),
                        _ => format!("high {high:x}"),
                    };
                    t.add(format!("kind {name} {bits}"), 1, None);
                }
                let in_code = sections.iter().any(|s| {
                    s.characteristics.get() & 0x2000_0000 != 0
                        && rva >= s.virtual_address.get()
                        && rva < s.virtual_address.get() + s.virtual_size.get()
                });
                t.add(format!("kind {name} site in code: {in_code}"), 1, None);
                if in_code && e.symbol != dynamic_symbol::ARM64X {
                    if let Ok(bytes) = file.bytes_at_rva(turbonop_core::Rva(rva), 16) {
                        let n = match e.symbol {
                            dynamic_symbol::GUARD_IMPORT_CONTROL_TRANSFER => 12,
                            _ => 8,
                        };
                        t.add(format!("kind {name} bytes {}", hex(&bytes[..n])), 1, None);
                    }
                    // Bytes just before.
                    if let Ok(bytes) =
                        file.bytes_at_rva(turbonop_core::Rva(rva.saturating_sub(3)), 3)
                    {
                        t.add(format!("kind {name} before {}", hex(bytes)), 1, None);
                    }
                }
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let examples = args.iter().any(|a| a == "--examples");
    let mut files = Vec::new();
    for r in args.iter().filter(|a| !a.starts_with("--")) {
        walk(Path::new(r), &mut files);
    }
    let next = AtomicUsize::new(0);
    let totals = Mutex::new(Totals::default());
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let mut mine = Totals::default();
                loop {
                    let k = next.fetch_add(1, Ordering::Relaxed);
                    let Some(path) = files.get(k) else { break };
                    let Ok(data) = std::fs::read(path) else {
                        continue;
                    };
                    if data.len() < 64 || &data[..2] != b"MZ" {
                        continue;
                    }
                    one(path, &data, &mut mine, examples);
                }
                let mut t = totals.lock().unwrap();
                for (k, v) in mine.counts {
                    *t.counts.entry(k).or_default() += v;
                }
                for (k, v) in mine.examples {
                    let e = t.examples.entry(k).or_default();
                    for x in v {
                        if e.len() < 2 {
                            e.push(x);
                        }
                    }
                }
            });
        }
    });
    let t = totals.into_inner().unwrap();
    for (k, v) in &t.counts {
        println!("{v:>10}  {k}");
        if let Some(e) = t.examples.get(k) {
            for x in e {
                println!("              {x}");
            }
        }
    }
}
