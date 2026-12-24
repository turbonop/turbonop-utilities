//! Sweeps every code section of each image given, linearly, as the
//! sweep reads its architecture (`sweep_in`), and reports how fast: the
//! best of 5 rounds, each about 4 million instructions, in ns per
//! instruction. A path ending `:thumb` is 32-bit ARM's T32 code.
//!
//!     cargo run --release -p turbonop-isa-code --example sweep_throughput -- \
//!         testdata/sizebench/bin/PEParser.Tests.Dllx64.dll

use turbonop_global_alloc as _;

use turbonop_image::{AnyImage, ImageView, SectionFlags};
use turbonop_isa_code::{Mode, sweep_in};

fn main() {
    for arg in std::env::args().skip(1) {
        let (path, thumb) = match arg.strip_suffix(":thumb") {
            Some(p) => (p.to_owned(), true),
            None => (arg.clone(), false),
        };
        let data = std::fs::read(&path).expect("read");
        let image = AnyImage::parse(&data).expect("parse");
        let arch = image.arch();
        let mode = Mode {
            big: image.endian() == turbonop_core::Endian::Big,
            mips_flags: image.elf().map(|e| e.header().flags),
            global_pointer: None,
            ..Mode::default()
        };
        let code: Vec<(u64, &[u8])> = image
            .sections()
            .iter()
            .filter(|s| {
                s.flags.contains(SectionFlags::EXECUTE) || s.flags.contains(SectionFlags::CODE)
            })
            .filter_map(|s| Some((s.address, image.section_data(s)?)))
            .collect();
        use turbonop_core::Arch as A;
        let micromips = mode.mips_flags.is_some_and(|f| f & 0x0200_0000 != 0);
        let step = match arch {
            A::X86 | A::X64 => 1,
            A::RiscV32 | A::RiscV64 => 2,
            A::Arm if thumb => 2,
            A::Mips | A::Mips64 if micromips => 2,
            _ => 4,
        };
        let once = || {
            let mut n = 0usize;
            for &(address, bytes) in &code {
                let mut at = 0usize;
                while at < bytes.len() {
                    let pc = address + at as u64 + u64::from(thumb);
                    let (insns, stop) = sweep_in(arch, mode, &bytes[at..], pc);
                    n += insns.len();
                    at = match stop {
                        Some(s) => {
                            usize::try_from((s & !u64::from(thumb)) - address)
                                .unwrap_or(bytes.len())
                                + step
                        }
                        None => bytes.len(),
                    };
                }
            }
            n
        };
        let per = once().max(1);
        let reps = (4_000_000 / per).max(1);
        let mut best = f64::MAX;
        for _ in 0..5 {
            let t = std::time::Instant::now();
            let mut total = 0;
            for _ in 0..reps {
                total += std::hint::black_box(once());
            }
            best = best.min(t.elapsed().as_nanos() as f64 / total as f64);
        }
        println!(
            "{:<12} {per:>8} instructions  {best:6.2} ns  {path}",
            arch.name()
        );
    }
}
