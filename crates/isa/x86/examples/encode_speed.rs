//! How fast x86 instructions are decoded, made machine instructions, and
//! encoded: over the code of PE images (their largest executable
//! sections, linear sweeps), on one thread, the time per instruction of
//! decoding, of `machine_instruction`, of `encode` at the same place, and
//! of `lengths`; the best of `runs` runs.
//!
//!     cargo run --release -p turbonop-x86 --example encode_speed -- [runs] [image...]
//!
//! Without images, every x64 and x86 PE image under testdata.
//!
//! `--digest` instead prints a digest of what the encoder does (machine
//! instructions, and the bytes, fixups, errors, and lengths of encoding
//! them and changed ones, at their place and elsewhere, resolved and not)
//! over those images and random instructions in each mode: the same
//! digest before and after a change to the encoder is the same behaviour.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    reason = "offsets and random bits narrowed; timings"
)]

use turbonop_global_alloc as _;

use std::hash::{DefaultHasher, Hash, Hasher};
use std::hint::black_box;
use std::time::{Duration, Instant};

use turbonop_isa::{
    Encode, Isa, Label, Numeric, Reference, Referent, Relation, Resolver, SymbolId, Symbolizer,
    Unresolved,
};
use turbonop_x86::{
    EncodedInstruction, Features, ImmediateOperand, MachineInstruction, MachineOperand,
    MemoryOperand, MemorySize, Mode, Number, Register, RegisterClass, X86,
};

/// The largest executable section of a PE image: its bytes, its RVA, and
/// whether the image is 64-bit.
fn code(image: &[u8]) -> Option<(&[u8], u64, bool)> {
    let u16_at = |o: usize| Some(u16::from_le_bytes(image.get(o..o + 2)?.try_into().ok()?));
    let u32_at = |o: usize| Some(u32::from_le_bytes(image.get(o..o + 4)?.try_into().ok()?));
    let pe = usize::try_from(u32_at(0x3C)?).ok()?;
    let machine = u16_at(pe + 4)?;
    let sections = usize::from(u16_at(pe + 6)?);
    let optional = usize::from(u16_at(pe + 20)?);
    let first = pe + 24 + optional;
    let mut best: Option<(&[u8], u64)> = None;
    for s in 0..sections {
        let h = first + s * 40;
        let rva = u64::from(u32_at(h + 12)?);
        let size = usize::try_from(u32_at(h + 16)?).ok()?;
        let offset = usize::try_from(u32_at(h + 20)?).ok()?;
        let flags = u32_at(h + 36)?;
        if flags & 0x2000_0000 != 0 && best.is_none_or(|b| b.0.len() < size) {
            best = Some((image.get(offset..offset + size)?, rva));
        }
    }
    let (bytes, rva) = best?;
    match machine {
        0x8664 => Some((bytes, rva, true)),
        0x14C => Some((bytes, rva, false)),
        _ => None,
    }
}

/// The PE images under `path`.
fn walk(path: &std::path::Path, out: &mut Vec<String>) {
    if path.is_dir() {
        for e in std::fs::read_dir(path).into_iter().flatten().flatten() {
            walk(&e.path(), out);
        }
    } else if path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
        ["exe", "dll", "sys"]
            .iter()
            .any(|x| e.eq_ignore_ascii_case(x))
    }) {
        out.push(path.display().to_string());
    }
}

/// The images' code: each one's mode, its bytes, and where they are.
fn images(paths: &[String]) -> Vec<(Mode, Vec<u8>, u64)> {
    let mut out = Vec::new();
    for path in paths {
        let data = std::fs::read(path).unwrap_or_default();
        if let Some((bytes, rva, is64)) = code(&data) {
            let (mode, base) = if is64 {
                (Mode::Bits64, 0x1_8000_0000)
            } else {
                (Mode::Bits32, 0x1000_0000)
            };
            out.push((mode, bytes.to_vec(), base + rva));
        }
    }
    out
}

/// Each instruction of a linear sweep: its bytes' offset and its place.
fn sweep(isa: &X86, bytes: &[u8], place: u64) -> Vec<(usize, u64)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        match isa.decode(&(), &bytes[at..], place + at as u64) {
            Ok(i) => {
                out.push((at, place + at as u64));
                at += X86::len(&i).max(1);
            }
            Err(_) => at += 1,
        }
    }
    out
}

#[derive(Default, Clone, Copy)]
struct Times {
    decode: Duration,
    machine: Duration,
    encode: Duration,
    lengths: Duration,
}

impl Times {
    fn best(self, t: Times) -> Times {
        Times {
            decode: self.decode.min(t.decode),
            machine: self.machine.min(t.machine),
            encode: self.encode.min(t.encode),
            lengths: self.lengths.min(t.lengths),
        }
    }
}

fn run(code: &[(Mode, Vec<u8>, u64)], sweeps: &[Vec<(usize, u64)>]) -> Times {
    let mut t = Times::default();
    let mut decoded: Vec<(EncodedInstruction, u64)> = Vec::new();
    let mut machines: Vec<(MachineInstruction, u64)> = Vec::new();
    for ((mode, bytes, _), sweep) in code.iter().zip(sweeps) {
        let isa = X86::new(*mode, Features::default());
        decoded.clear();
        let began = Instant::now();
        for &(at, place) in sweep {
            if let Ok(i) = isa.decode(&(), &bytes[at..], place) {
                decoded.push((i, place));
            }
        }
        t.decode += began.elapsed();
        machines.clear();
        let began = Instant::now();
        for (i, place) in &decoded {
            machines.push((isa.machine_instruction(&(), i, *place, &Numeric), *place));
        }
        t.machine += began.elapsed();
        let mut out = [0u8; 15];
        let began = Instant::now();
        for (m, place) in &machines {
            let _ = black_box(isa.encode(&(), m, *place, &Numeric, &mut out, |_| {}));
        }
        t.encode += began.elapsed();
        let began = Instant::now();
        for (m, _) in &machines {
            black_box(isa.lengths(&(), m));
        }
        t.lengths += began.elapsed();
    }
    t
}

/// Names fields with a relocation (every fifth place) as symbols, and
/// addresses as labels: as raising an object does.
struct Relocated;

impl Symbolizer for Relocated {
    fn number(&self, at: u64, _: i64) -> Option<Reference> {
        (at.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 61 == 0)
            .then(|| Reference::address(Referent::Symbol(SymbolId((at % 97) as u32)), 0))
    }

    fn address(&self, address: u64) -> Reference {
        Reference::to(Label(address as u32))
    }
}

/// Resolves labels (at their numbers) and the image; not symbols.
struct Labels;

impl Resolver for Labels {
    fn value(&self, r: &Reference) -> Option<i64> {
        match (r.referent, r.relation) {
            (Referent::Label(l), Relation::Address) => Some(i64::from(l.0).wrapping_add(r.addend)),
            (Referent::Image, Relation::Address | Relation::ImageRelative) => Some(r.addend),
            _ => None,
        }
    }
}

/// A xorshift stream.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn register(&mut self) -> Register {
        const CLASSES: [RegisterClass; 12] = [
            RegisterClass::Gpr8,
            RegisterClass::Gpr8High,
            RegisterClass::Gpr16,
            RegisterClass::Gpr32,
            RegisterClass::Gpr64,
            RegisterClass::Segment,
            RegisterClass::Xmm,
            RegisterClass::Ymm,
            RegisterClass::Zmm,
            RegisterClass::Mask,
            RegisterClass::Ip,
            RegisterClass::Mmx,
        ];
        let class = CLASSES[self.below(CLASSES.len() as u64) as usize];
        Register::new(class, self.below(20) as u8)
    }

    fn number(&mut self) -> Number {
        match self.below(4) {
            0 => Number::Reference(Reference::to(Label(self.below(1 << 20) as u32))),
            1 => Number::Reference(Reference::address(Referent::Symbol(SymbolId(3)), 0)),
            _ => Number::Constant(self.next() as i64 >> self.below(64)),
        }
    }

    fn operand(&mut self, like: Option<MachineOperand>) -> MachineOperand {
        const SIZES: [MemorySize; 6] = [
            MemorySize::None,
            MemorySize::Byte,
            MemorySize::Dword,
            MemorySize::Qword,
            MemorySize::Xmmword,
            MemorySize::Zmmword,
        ];
        // Mostly small changes to what was there.
        match like {
            Some(MachineOperand::Register(r)) if self.below(2) == 0 => {
                return Register::new(r.class(), self.below(32) as u8).into();
            }
            Some(MachineOperand::Memory(mut m)) if self.below(2) == 0 => {
                m.displacement = self.number();
                return m.into();
            }
            Some(MachineOperand::Immediate(mut i)) if self.below(2) == 0 => {
                i.value = self.number();
                return i.into();
            }
            Some(MachineOperand::Target(_)) if self.below(2) == 0 => {
                if let Number::Reference(r) = self.number() {
                    return MachineOperand::Target(r);
                }
            }
            _ => {}
        }
        match self.below(4) {
            0 | 1 => self.register().into(),
            2 => MemoryOperand {
                segment: (self.below(4) == 0).then(|| self.register()),
                base: (self.below(4) != 0).then(|| self.register()),
                index: (self.below(2) == 0).then(|| self.register()),
                scale: [1, 2, 4, 8, 3][self.below(5) as usize],
                displacement: self.number(),
                size: SIZES[self.below(SIZES.len() as u64) as usize],
                address_size: [2, 4, 8][self.below(3) as usize],
                broadcast: 0,
            }
            .into(),
            _ => MachineOperand::Immediate(ImmediateOperand {
                value: self.number(),
                size: [1, 2, 4, 8][self.below(4) as usize],
            }),
        }
    }
}

/// Random byte strings that decode in `mode`, half of them with prefixes.
fn random(isa: &X86, seed: u64, count: usize) -> Vec<Vec<u8>> {
    const PREFIXES: [u8; 16] = [
        0x66, 0x67, 0xF2, 0xF3, 0xF0, 0x2E, 0x3E, 0x26, 0x36, 0x64, 0x65, 0x40, 0x48, 0x41, 0x4F,
        0x44,
    ];
    let mut r = Random(seed | 1);
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let mut bytes = [0u8; 15];
        for chunk in bytes.chunks_mut(8) {
            let x = r.next().to_le_bytes();
            chunk.copy_from_slice(&x[..chunk.len()]);
        }
        let x = r.next();
        if x & 1 != 0 {
            for k in 0..(x >> 1) as usize % 4 {
                bytes[k] = PREFIXES[(x >> (8 + 4 * k)) as usize % PREFIXES.len()];
            }
        }
        if isa.decode(&(), &bytes, 0x40_1000).is_ok() {
            out.push(bytes.to_vec());
        }
    }
    out
}

/// What a machine instruction says, without how it is held.
fn describe(m: &MachineInstruction, h: &mut DefaultHasher) {
    format!(
        "{:?} {:?} {} {:?} {} {:?} {} {} {:?} {} {} {:?}",
        m.mnemonic(),
        m.operands().as_slice(),
        m.prefixes(),
        m.mask(),
        m.zeroing(),
        m.rounding(),
        m.suppress_all_exceptions(),
        m.no_flags(),
        m.default_flags(),
        m.operand_size(),
        m.address_size(),
        m.encoding(),
    )
    .hash(h);
}

/// Encodes `m` every way the digest asks, into `h`.
fn encodings(isa: &X86, m: &MachineInstruction, place: u64, h: &mut DefaultHasher) {
    let mut out = [0u8; 15];
    for at in [
        place,
        place.wrapping_add(0x1_0000),
        place.wrapping_sub(0x7F),
    ] {
        for resolver in [&Numeric as &dyn Resolver, &Unresolved, &Labels] {
            let mut fixups = Vec::new();
            let r = isa.encode(&(), m, at, resolver, &mut out, |f| fixups.push(f));
            match r {
                Ok(e) => (&out[..X86::len(&e)], format!("{e:?} {fixups:?}")).hash(h),
                Err(e) => format!("{e:?}").hash(h),
            }
        }
    }
    // Too little room.
    let mut short = [0u8; 2];
    format!(
        "{:?}",
        isa.encode(&(), m, place, &Numeric, &mut short, |_| {})
            .map(|e| X86::len(&e))
    )
    .hash(h);
    let l = isa.lengths(&(), m);
    (l.shortest, l.longest).hash(h);
}

/// The digest of one instruction's bytes at `place`.
fn digest_one(isa: &X86, bytes: &[u8], place: u64, r: &mut Random, h: &mut DefaultHasher) {
    let Ok(i) = isa.decode(&(), bytes, place) else {
        return;
    };
    for symbols in [&Numeric as &dyn Symbolizer, &Relocated] {
        let m = isa.machine_instruction(&(), &i, place, symbols);
        describe(&m, h);
        encodings(isa, &m, place, h);
        encodings(isa, &m.canonical(), place, h);
        // Changed: an operand, the decorations, the sizes.
        let mut c = m;
        let k = r.below(u64::from(m.operand_count().max(1) as u32)) as usize;
        let like = c.operand(k);
        let _ = c.set_operand(k, r.operand(like));
        describe(&c, h);
        encodings(isa, &c, place, h);
        let mut c = m;
        match r.below(6) {
            0 => c.set_operand_size([0, 2, 4, 8][r.below(4) as usize]),
            1 => c.set_address_size([0, 2, 4, 8][r.below(4) as usize]),
            2 => c.set_prefixes(c.prefixes() ^ 1 << r.below(12)),
            3 => c.set_mask(Some(r.below(8) as u8)),
            4 => c.set_no_flags(!c.no_flags()),
            _ => c.set_mnemonic(
                isa.decode(&(), &[0x90], 0)
                    .map_or(m.mnemonic(), |n| n.mnemonic()),
            ),
        }
        encodings(isa, &c, place, h);
    }
}

/// The digest of everything, on every core: each chunk's hashed, in order.
fn digest(code: &[(Mode, Vec<u8>, u64)]) -> u64 {
    let mut cases: Vec<(Mode, Vec<u8>, u64)> = Vec::new();
    for (mode, bytes, place) in code {
        let isa = X86::new(*mode, Features::default());
        for (at, p) in sweep(&isa, bytes, *place) {
            let end = (at + 15).min(bytes.len());
            cases.push((*mode, bytes[at..end].to_vec(), p));
        }
    }
    for (mode, seed) in [
        (Mode::Bits64, 0x9E37_79B9_7F4A_7C15u64),
        (Mode::Bits32, 0xC2B2_AE3D_27D4_EB4F),
        (Mode::Bits16, 0x1656_67B1_9E37_79F9),
    ] {
        let isa = X86::new(mode, Features::default());
        for b in random(&isa, seed, 100_000) {
            cases.push((mode, b, 0x40_1000));
        }
    }
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let chunk = cases.len().div_ceil(threads * 8).max(1);
    let chunks: Vec<&[(Mode, Vec<u8>, u64)]> = cases.chunks(chunk).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut hashes = vec![0u64; chunks.len()];
    let results = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(part) = chunks.get(k) else { break };
                    let mut h = DefaultHasher::new();
                    let mut r = Random(0x2545_F491_4F6C_DD1D ^ k as u64);
                    for (mode, bytes, place) in *part {
                        let isa = X86::new(*mode, Features::default());
                        digest_one(&isa, bytes, *place, &mut r, &mut h);
                    }
                    if let Ok(mut v) = results.lock() {
                        v.push((k, h.finish()));
                    }
                }
            });
        }
    });
    for (k, x) in results.into_inner().unwrap_or_default() {
        hashes[k] = x;
    }
    eprintln!("{} cases", cases.len());
    let mut h = DefaultHasher::new();
    hashes.hash(&mut h);
    h.finish()
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let digesting = args.iter().any(|a| a == "--digest");
    args.retain(|a| a != "--digest");
    let runs = args
        .first()
        .and_then(|s| s.parse::<usize>().ok())
        .inspect(|_| {
            args.remove(0);
        })
        .unwrap_or(5)
        .max(1);
    if args.is_empty() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata");
        walk(std::path::Path::new(root), &mut args);
        args.sort();
    }
    let code = images(&args);
    if digesting {
        println!("digest {:016x}", digest(&code));
        return;
    }
    let sweeps: Vec<Vec<(usize, u64)>> = code
        .iter()
        .map(|(mode, bytes, place)| sweep(&X86::new(*mode, Features::default()), bytes, *place))
        .collect();
    let count: usize = sweeps.iter().map(Vec::len).sum();
    let mut best: Option<Times> = None;
    for _ in 0..runs {
        let t = run(&code, &sweeps);
        best = Some(best.map_or(t, |b| b.best(t)));
    }
    let b = best.unwrap_or_default();
    let per = |d: Duration| d.as_nanos() as f64 / count.max(1) as f64;
    println!(
        "{count} instructions, best of {runs}: decode {:.1} ns, machine_instruction {:.1} ns, encode {:.1} ns, lengths {:.1} ns; size {} bytes",
        per(b.decode),
        per(b.machine),
        per(b.encode),
        per(b.lengths),
        size_of::<MachineInstruction>()
    );
}
