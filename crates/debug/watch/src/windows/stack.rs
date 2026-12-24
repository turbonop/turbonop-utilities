//! Who called the loader: the thread's stack, walked from the message it is
//! giving out to the first module that isn't the loader's own.

use std::path::{Path, PathBuf};
use std::process::Child;

use turbonop_core::Arch;
use turbonop_image::{AnyImage, ImageView as _};
use turbonop_mmap::Mmap;
use turbonop_unwind::Memory;
use turbonop_unwind::any::{self, Method, registers_of};
use turbonop_unwind::dwarf_cfi::Registers;

use super::sys::{self, Context};
use crate::Asker;

/// The most frames walked: the loader's own are a dozen or two.
const MAX_FRAMES: usize = 64;

/// A module loaded in the process.
pub(super) struct Module {
    pub(super) base: u64,
    size: u64,
    pub(super) path: PathBuf,
    /// Whether it is one of those through which others call the loader.
    of_loader: bool,
    /// Its file, once a walk has come to it.
    file: std::cell::OnceCell<Option<Mmap>>,
}

impl Module {
    pub(super) fn new(base: u64, size: u64, path: PathBuf) -> Module {
        let of_loader = path.file_name().is_some_and(|n| {
            ["ntdll.dll", "kernelbase.dll", "kernel32.dll", "wow64.dll"]
                .iter()
                .any(|l| n.eq_ignore_ascii_case(l))
        });
        Module {
            base,
            size,
            path,
            of_loader,
            file: std::cell::OnceCell::new(),
        }
    }

    fn contains(&self, address: u64) -> bool {
        address.wrapping_sub(self.base) < self.size
    }

    fn file(&self) -> Option<&Mmap> {
        self.file
            .get_or_init(|| Mmap::open(Path::new(&self.path)).ok())
            .as_ref()
    }
}

/// How large the image at `base` is, by its headers.
pub(super) fn size_at(process: &Child, base: u64) -> Option<u64> {
    let u32_at = |at: u64| {
        let mut bytes = [0; 4];
        sys::read(process, at, &mut bytes).then(|| u32::from_le_bytes(bytes))
    };
    // (IMAGE_DOS_HEADER's e_lfanew; the optional header's SizeOfImage, at the
    // same place in both kinds.)
    let headers = base.checked_add(u64::from(u32_at(base.checked_add(0x3c)?)?))?;
    u32_at(headers.checked_add(24 + 56)?).map(u64::from)
}

struct Process<'a>(&'a Child);

impl Memory for Process<'_> {
    fn read(&self, address: u64, buf: &mut [u8]) -> bool {
        sys::read(self.0, address, buf)
    }
}

/// Who called the loader, on the thread whose handle this is: the first module
/// up its stack that isn't the loader's. `None` if the stack can't be walked so
/// far.
pub(super) fn asker(
    process: &Child,
    modules: &[Module],
    thread: u64,
    wow64: bool,
) -> Option<Asker> {
    if wow64 {
        by_frame_pointers(process, modules, thread)
    } else {
        by_unwind_data(process, modules, thread)
    }
}

/// The module at `address`, a return address's; and whether it is the caller
/// looked for.
fn found(modules: &[Module], address: u64, certain: bool) -> Option<Option<Asker>> {
    let module = modules
        .iter()
        .find(|m| m.contains(address.wrapping_sub(1)))?;
    Some((!module.of_loader).then(|| Asker {
        module: module.path.clone(),
        rva: Some(address - module.base),
        certain,
    }))
}

fn by_unwind_data(process: &Child, modules: &[Module], thread: u64) -> Option<Asker> {
    let mut registers = Registers::default();
    let arch = if cfg!(target_arch = "aarch64") {
        // CONTEXT_ARM64 | CONTROL | INTEGER: X0 to X30 at 8, SP, PC.
        let context = Context::of(thread, false, 0, 0x0040_0003)?;
        for n in 0..31 {
            registers.set(n, Some(context.u64(8 + 8 * usize::from(n))));
        }
        registers.set(31, Some(context.u64(0x100)));
        registers.set(32, Some(context.u64(0x108)));
        Arch::Arm64
    } else {
        // CONTEXT_AMD64 | CONTROL | INTEGER: from 0x78, RAX, RCX, RDX, RBX,
        // RSP, RBP, RSI, RDI, R8 to R15, RIP; here by DWARF's numbers.
        let context = Context::of(thread, false, 0x30, 0x0010_0003)?;
        for (i, n) in [0, 2, 1, 3, 7, 6, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15, 16]
            .into_iter()
            .enumerate()
        {
            registers.set(n, Some(context.u64(0x78 + 8 * i)));
        }
        Arch::X64
    };
    let (pc, _) = registers_of(arch)?;
    let mut caller = false;
    for _ in 0..MAX_FRAMES {
        let at = registers.get(pc)?;
        let module = modules
            .iter()
            .find(|m| m.contains(at.wrapping_sub(u64::from(caller))))?;
        let data = module.file()?;
        let image = AnyImage::parse(data).ok()?;
        if image.arch() != arch {
            return None;
        }
        let frame = any::unwind(
            &image,
            module.base,
            caller,
            &mut registers,
            &Process(process),
        )
        .ok()?;
        // (A function without unwind data calls nothing, so only the first can
        // be one.)
        if caller && frame.method == Method::Leaf {
            return None;
        }
        let back = frame.frame.return_address.filter(|&a| a != 0)?;
        if let Some(asker) = found(modules, back, true)? {
            return Some(asker);
        }
        registers.set(pc, Some(back));
        caller = true;
    }
    None
}

/// In a 32-bit process, by the chain that EBP begins: the system's own
/// libraries keep it.
fn by_frame_pointers(process: &Child, modules: &[Module], thread: u64) -> Option<Asker> {
    // WOW64_CONTEXT_i386 | CONTROL: EBP at 0xb4.
    let context = Context::of(thread, true, 0, 0x0001_0001)?;
    let mut frame = u64::from(context.u32(0xb4));
    for _ in 0..MAX_FRAMES {
        let mut record = [0; 8];
        if !sys::read(process, frame, &mut record) {
            return None;
        }
        let word = |at: usize| {
            u64::from(u32::from_le_bytes([
                record[at],
                record[at + 1],
                record[at + 2],
                record[at + 3],
            ]))
        };
        if let Some(asker) = found(modules, word(4), false)? {
            return Some(asker);
        }
        // (Up the stack, always.)
        if word(0) <= frame {
            return None;
        }
        frame = word(0);
    }
    None
}
